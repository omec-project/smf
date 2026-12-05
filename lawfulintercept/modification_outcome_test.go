// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	smfctx "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/lisequence"
	"github.com/omec-project/util/li/store"
	"github.com/omec-project/util/li/types"
	"github.com/omec-project/util/li/x1"
	"github.com/omec-project/util/li/x2x3"
	"github.com/wmnsk/go-pfcp/ie"
)

// duplicatingSession is a session whose forwarding FARs are marked as a sent LI
// modification leaves them: `RULE_CREATE`, because
// BuildPfcpSessionModificationRequest clears `RULE_UPDATE` on everything it encodes.
//
// That is the state the retry has to work from, and the reason a re-derivation cannot: the
// marker that selects these FARs is gone, and the SMF-side `Dupl` bit already equals what
// the tasking implies, so `applyCC` finds nothing changed.
func duplicatingSession(t *testing.T) *smfctx.SMContext {
	t.Helper()

	sc := pooledSession(t, testSUPI, 1)
	node := smfctx.NewDataPathNode()
	node.UPF = &smfctx.UPF{NodeID: upfNode(trigNodeA)}
	node.UpLinkTunnel.PDR["default"] = &smfctx.PDR{
		FAR: &smfctx.FAR{
			ApplyAction: smfctx.ApplyAction{Forw: true, Dupl: true},
			State:       smfctx.RULE_CREATE,
		},
	}
	sc.Tunnel = &smfctx.UPTunnel{DataPathPool: smfctx.DataPathPool{
		1: &smfctx.DataPath{FirstDPNode: node, IsDefaultPath: true, Activated: true},
	}}
	sc.PFCPContext = map[string]*smfctx.PFCPSessionContext{}
	// Allocated the way the session path allocates it, which is what registers the session
	// in the SEID index. The answer to a modification carries the SEID and nothing else, so
	// a session not in that index is one the retry cannot find — and the test would then
	// pass against a retry that never ran.
	sc.AllocateLocalSEIDForDataPath(sc.Tunnel.DataPathPool[1])
	sc.PFCPContext[trigNodeA].RemoteSEID = 0x2632898145f4d191

	return sc
}

// outcomeFixture is a subsystem whose PFCP modifications are counted rather than sent, with
// a real reporter pointed at a stub ADMF.
// be shaped by which assertions happen to need it today.
//
//nolint:unparam // the subsystem is the thing under test; a fixture that withheld it would
func outcomeFixture(t *testing.T) (*subsystem, *admfStub, func() int) {
	t.Helper()

	admf := newADMFStub(t)
	sub := &subsystem{
		store:    store.New(),
		neID:     testNEID,
		ids:      x2x3.NewIdentity(testNEID, smfInterceptionPoint),
		reporter: x1.NewReporter(admf.srv.URL, testADMFID, testNEID, admf.clientTLS()),
	}
	waitForScans(t, sub)
	prevBackoff := modificationRetryBackoff
	modificationRetryBackoff = time.Millisecond
	t.Cleanup(func() { modificationRetryBackoff = prevBackoff })

	var (
		mu   sync.Mutex
		sent int
	)
	restore := sessionModifier
	sessionModifier = func(*smfctx.SMContext) error {
		mu.Lock()
		defer mu.Unlock()
		sent++

		return nil
	}
	t.Cleanup(func() { sessionModifier = restore })

	active.Store(sub)
	t.Cleanup(func() { active.Store(nil) })

	return sub, admf, func() int {
		mu.Lock()
		defer mu.Unlock()

		return sent
	}
}

// answerAndWait delivers a PFCP answer to an LI modification and waits for any re-send it
// started, which runs on its own goroutine.
func answerAndWait(sub *subsystem, req lisequence.Request, cause uint8, answered bool) {
	ModificationAnswered(req, cause, answered)
	sub.resends.Wait()
}

// The answer can arrive on the goroutine that sent the modification while it still holds the
// session lock: with the UPF adapter, the response is dispatched inline. Handling a refusal
// there must not wait for that lock, or the sender waits on itself and the session is wedged
// for every later procedure.
func TestARefusalAnsweredUnderTheSessionLockDoesNotWaitForIt(t *testing.T) {
	sub, _, sent := outcomeFixture(t)
	sc := duplicatingSession(t)

	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: true,
	}

	sc.SMLock.Lock()
	done := make(chan struct{})
	go func() {
		ModificationAnswered(req, ie.CauseRequestRejected, true)
		close(done)
	}()
	select {
	case <-done:
		sc.SMLock.Unlock()
	case <-time.After(2 * time.Second):
		// Released before failing, so the stuck handler can finish and the test ends.
		sc.SMLock.Unlock()
		<-done
		sub.resends.Wait()
		t.Fatal("handling a refused LI modification waited for the session lock its sender holds")
	}

	sub.resends.Wait()
	if n := sent(); n != 1 {
		t.Errorf("the refusal produced %d re-sends once the lock was released, want 1", n)
	}
}

// TestARefusedDuplicationIsRetriedAndThenReported is the whole of *the SMF acts on the
// answer to its own PFCP modifications*.
//
// The `lisequence` guard exists so an LI-initiated response cannot complete a subscriber's
// concurrent procedure, which is right and required. It must still read the Cause: the send
// itself cleared the `RULE_UPDATE` marker `ModifySessionForLI` selects on, and `applyCC`
// will not set it again because the SMF-side `Dupl` bit already matches the tasking, so a
// refusal nobody reads leaves the element holding a task it reports as intercepting and a
// datapath that declined it, with nothing to re-send and nothing reported.
//
// Two properties. The refusal is retried, which requires the marker to be re-established.
// And a datapath that keeps refusing is reported rather than asked forever, because it is
// refusing for a reason this element cannot fix.
func TestARefusedDuplicationIsRetriedAndThenReported(t *testing.T) {
	sub, admf, sent := outcomeFixture(t)
	sc := duplicatingSession(t)

	// The session has to be findable by the SEID the answer carries, which is how the
	// response handler correlates it.
	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: true,
	}

	// The datapath refuses.
	answerAndWait(sub, req, ie.CauseRequestRejected, true)

	if n := sent(); n != 1 {
		t.Fatalf("a refused duplication produced %d re-sends, want 1: the element recorded the "+
			"change as made and had nothing left to re-send, so the interception never started", n)
	}
	// The marker is back, which is the half a re-derivation cannot supply.
	sc.SMLock.Lock()
	marked := 0
	forEachForwardingFAR(sc, func(far *smfctx.FAR) {
		if far.State == smfctx.RULE_UPDATE {
			marked++
		}
	})
	sc.SMLock.Unlock()
	if marked == 0 {
		t.Error("the re-send carried nothing: the FAR state the send cleared was not " +
			"re-established, so ModifySessionForLI selects no FAR at all")
	}

	// It keeps refusing. Past the bound the element stops asking and tells the ADMF, because
	// a retry loop against a datapath that will not apply it has no exit.
	for range maxModificationAttempts {
		// Each answer leaves the FARs marked again, as the send would.
		sc.SMLock.Lock()
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })
		sc.SMLock.Unlock()
		answerAndWait(sub, req, ie.CauseRequestRejected, true)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(strings.Join(admf.received(), "\n"), "duplicationRefused") {
			// And it stopped asking.
			before := sent()
			answerAndWait(sub, req, ie.CauseRequestRejected, true)
			if after := sent(); after > before+1 {
				t.Errorf("the element sent %d more modifications after giving up", after-before)
			}

			return
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("a datapath that kept refusing an acknowledged interception was reported to "+
		"nobody:\n%s", strings.Join(admf.received(), "\n"))
}

// TestARefusedWithdrawalIsNotBelieved is the other direction, and the one whose silence is
// worse. A refused activation is an interception that is not running; a refused withdrawal
// is content still being duplicated under authority that has gone, which nothing downstream
// can tell from content that is authorised.
func TestARefusedWithdrawalIsNotBelieved(t *testing.T) {
	sub, admf, sent := outcomeFixture(t)
	sc := duplicatingSession(t)

	// The withdrawal: the FARs were sent with Dupl cleared.
	sc.SMLock.Lock()
	forEachForwardingFAR(sc, func(far *smfctx.FAR) {
		far.ApplyAction.Dupl = false
		far.State = smfctx.RULE_CREATE
	})
	sc.SMLock.Unlock()

	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: false,
	}

	answerAndWait(sub, req, ie.CauseRequestRejected, true)

	if n := sent(); n != 1 {
		t.Fatalf("a refused withdrawal produced %d re-sends, want 1: the element believes "+
			"duplication is off while the datapath is still copying a subject's traffic", n)
	}

	for range maxModificationAttempts {
		sc.SMLock.Lock()
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })
		sc.SMLock.Unlock()
		answerAndWait(sub, req, ie.CauseRequestRejected, true)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		// Under its own condition, taskingWithdrawalFailed, and not duplicationRefused.
		if joined := strings.Join(admf.received(), "\n"); strings.Contains(joined, "taskingWithdrawalFailed") {
			if strings.Contains(joined, "duplicationRefused") {
				t.Errorf("a refused withdrawal was reported as a refused duplication:\n%s", joined)
			}
			if !strings.Contains(joined, "withdrawn") && !strings.Contains(joined, "authority") {
				t.Errorf("the report does not distinguish a refused withdrawal from a refused "+
					"activation; they need opposite actions:\n%s", joined)
			}

			return
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("a refused withdrawal was reported to nobody:\n%s", strings.Join(admf.received(), "\n"))
}

// TestAnUnansweredModificationIsTreatedAsRefused: silence is not a lesser case. A refusal
// says the datapath declined; silence says this element does not know — and it recorded the
// duplication as applied before it sent. Over-applying duplication is visible to the CC-POI
// as content it can attribute; under-applying it is silent, so the ambiguous case resolves
// toward retry.
func TestAnUnansweredModificationIsTreatedAsRefused(t *testing.T) {
	sub, _, sent := outcomeFixture(t)
	sc := duplicatingSession(t)

	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: true,
	}

	// answered=false: no Cause could be read, or none arrived.
	answerAndWait(sub, req, 0, false)

	if n := sent(); n != 1 {
		t.Errorf("an unanswered duplication produced %d re-sends, want 1", n)
	}
}

// TestAnAcceptedModificationIsLeftAlone keeps the fix from becoming a re-send loop on the
// ordinary path: the datapath took it, so there is nothing to do.
func TestAnAcceptedModificationIsLeftAlone(t *testing.T) {
	sub, admf, sent := outcomeFixture(t)
	sc := duplicatingSession(t)

	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: true,
	}

	answerAndWait(sub, req, ie.CauseRequestAccepted, true)

	if n := sent(); n != 0 {
		t.Errorf("an accepted modification produced %d re-sends, want 0", n)
	}
	time.Sleep(100 * time.Millisecond)
	if joined := strings.Join(admf.received(), "\n"); strings.Contains(joined, "duplicationRefused") {
		t.Errorf("an accepted modification was reported as refused:\n%s", joined)
	}
}

// TestARefusedDuplicationIsAttributedToItsWarrant is the half the element-scoped report cannot
// carry.
//
// An NE-level report may name no target and no warrant, which is the channel's rule and is
// correct. It does not mean the condition cannot be attributed at all: told only that *some*
// content interception this element triggers is not running, a LIPF holding several warrants
// has a condition nobody can act on. `triggerFaulty` attributes its condition for the same
// reason, on a different path.
//
// It can be attributed: a task report is scoped to a warrant by construction, and the SEID the
// answer carries names the session, which names the warrants covering it.
func TestARefusedDuplicationIsAttributedToItsWarrant(t *testing.T) {
	sub, admf, _ := outcomeFixture(t)
	sc := duplicatingSession(t)

	warrant := types.InterceptTask{
		XID:      testXIDCovering,
		Products: []types.ProductType{types.ProductCC},
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
	}

	if !sub.store.Activate(warrant) {
		t.Fatal("Activate failed")
	}

	req := lisequence.Request{
		SEID:        sc.PFCPContext[trigNodeA].LocalSEID,
		NodeID:      trigNodeA,
		Duplicating: true,
	}

	// The datapath refuses until the element gives up.
	for range maxModificationAttempts + 1 {
		sc.SMLock.Lock()
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })
		sc.SMLock.Unlock()
		answerAndWait(sub, req, ie.CauseRequestRejected, true)
	}

	faults := sub.taskFaults(warrant.XID)
	if len(faults) != 1 || !strings.Contains(faults[0].ErrorDescription, "did not apply") {
		t.Fatalf("a datapath that refused an acknowledged interception is not a fault of the warrant "+
			"covering the session, so a LIPF holding several warrants cannot tell which one stopped. "+
			"Faults: %+v; element reports:\n%s", faults, strings.Join(admf.received(), "\n"))
	}

	// State, not a push: a later modification the datapath applies ends it, and the watcher
	// then retracts the fault (TS 103 221-1 clause 6.5.2.1).
	answerAndWait(sub, req, ie.CauseRequestAccepted, true)

	if f := sub.taskFaults(warrant.XID); len(f) != 0 {
		t.Errorf("the warrant still reports %+v after a modification for the session applied", f)
	}
}

// TestTwoRefusingUPFsAreRetriedWithinTheBound covers a session duplicated at two UPFs that both
// refuse. A re-send for one UPF's refusal goes to that UPF only. And a UPF given up on is not
// retried on its answers again: its FARs are left owed, so the other UPF's next re-send carries
// them, and counting that refusal afresh restarted its attempts, which carried the other's owed
// FARs in turn, without end.
//
// The answers are given by the test, in the one order that reaches the loop, rather than inline:
// inline, the two UPFs' re-sends race, and the loop showed in about one run in five.
func TestTwoRefusingUPFsAreRetriedWithinTheBound(t *testing.T) {
	sub, _, _ := outcomeFixture(t)

	sc := pooledSession(t, testSUPI, 1)
	a, b := smfctx.NewDataPathNode(), smfctx.NewDataPathNode()
	a.UPF = &smfctx.UPF{NodeID: upfNode(trigNodeA)}
	b.UPF = &smfctx.UPF{NodeID: upfNode(trigNodeB)}
	for i, node := range []*smfctx.DataPathNode{a, b} {
		node.UpLinkTunnel.PDR["default"] = &smfctx.PDR{FAR: &smfctx.FAR{
			FARID:       uint32(i + 1),
			ApplyAction: smfctx.ApplyAction{Forw: true, Dupl: true},
			State:       smfctx.RULE_UPDATE,
		}}
	}
	a.DownLinkTunnel.SrcEndPoint, b.UpLinkTunnel.SrcEndPoint = b, a
	sc.Tunnel = &smfctx.UPTunnel{DataPathPool: smfctx.DataPathPool{
		1: &smfctx.DataPath{FirstDPNode: a, IsDefaultPath: true, Activated: true},
	}}
	sc.PFCPContext = map[string]*smfctx.PFCPSessionContext{}
	sc.AllocateLocalSEIDForDataPath(sc.Tunnel.DataPathPool[1])
	reqAt := func(ip string) lisequence.Request {
		return lisequence.Request{SEID: sc.PFCPContext[ip].LocalSEID, NodeID: ip, Duplicating: true}
	}
	ipA, ipB := a.GetNodeIP(), b.GetNodeIP()

	// The modifier as ModifySessionForLI and the send behave: one modification per UPF with a
	// RULE_UPDATE FAR, which the send marks RULE_CREATE. It records where each went; the test
	// answers.
	var (
		mu     sync.Mutex
		sentTo = map[string]int{}
	)
	sessionModifier = func(sc *smfctx.SMContext) error {
		for _, ip := range []string{ipA, ipB} {
			forEachForwardingFARAt(sc, ip, func(far *smfctx.FAR) {
				if far.State == smfctx.RULE_UPDATE {
					far.State = smfctx.RULE_CREATE
					mu.Lock()
					sentTo[ip]++
					mu.Unlock()
				}
			})
		}

		return nil
	}
	sent := func(ip string) int {
		mu.Lock()
		defer mu.Unlock()

		return sentTo[ip]
	}

	// The first modification, to both UPFs.
	sc.SMLock.Lock()
	sub.modifySession(sc)
	sc.SMLock.Unlock()

	// A refuses every attempt, and is given up on, its FARs left owed.
	for range maxModificationAttempts {
		answerAndWait(sub, reqAt(ipA), ie.CauseRequestRejected, true)
	}
	if !sub.givenUp(reqAt(ipA)) {
		t.Fatal("A was not given up on after refusing every attempt")
	}
	if n := sent(ipA); n != maxModificationAttempts {
		t.Fatalf("A was sent %d modifications, want %d", n, maxModificationAttempts)
	}

	// B refuses once. Its re-send carries A's owed FARs.
	answerAndWait(sub, reqAt(ipB), ie.CauseRequestRejected, true)
	if n := sent(ipA); n != maxModificationAttempts+1 {
		t.Fatalf("B's re-send carried A %d times in all, want %d: the owed FARs were not left owed",
			n, maxModificationAttempts+1)
	}

	// A refuses what B's re-send carried. Not retried: A was given up on.
	answerAndWait(sub, reqAt(ipA), ie.CauseRequestRejected, true)
	if n := sent(ipA); n != maxModificationAttempts+1 {
		t.Errorf("A, given up on, was re-sent on its next refusal (%d sends): its attempts were "+
			"counted afresh, and with B's re-sends carrying its owed FARs the re-sends never stop", n)
	}

	// B runs out too, and the re-sends stop.
	answerAndWait(sub, reqAt(ipB), ie.CauseRequestRejected, true)
	answerAndWait(sub, reqAt(ipA), ie.CauseRequestRejected, true)
	answerAndWait(sub, reqAt(ipB), ie.CauseRequestRejected, true)
	if !sub.givenUp(reqAt(ipB)) {
		t.Error("B was not given up on after refusing every attempt")
	}
	if total := sent(ipA) + sent(ipB); total > 1+2*maxModificationAttempts+2 {
		t.Errorf("two refusing UPFs took %d sends, want at most %d", total, 1+2*maxModificationAttempts+2)
	}
}

// A modification given up on leaves its FARs owed. The build cleared their RULE_UPDATE and the
// SMF-side Dupl bit already says what the tasking wants, so without that nothing would send them
// again and the datapath would keep whatever duplication it has for the rest of the session. A
// later LI pass over the session carries them, though it changes nothing itself. The same holds
// for each way a modification is not applied: refused, unanswered, or not sent.
func TestAModificationGivenUpOnIsLeftForTheNextPass(t *testing.T) {
	sub, _, sent := outcomeFixture(t)
	// The builder clears the marker of every FAR it encodes, which is what leaves nothing owed.
	sessionModifier = func(sc *smfctx.SMContext) error {
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })

		return nil
	}
	sc := duplicatingSession(t)
	req := lisequence.Request{SEID: sc.PFCPContext[trigNodeA].LocalSEID, NodeID: trigNodeA, Duplicating: true}

	for range maxModificationAttempts {
		answerAndWait(sub, req, 0, false)
	}

	owed := func() bool {
		sc.SMLock.Lock()
		defer sc.SMLock.Unlock()

		return farUpdateOwed(sc)
	}
	if !owed() {
		t.Fatal("after giving up, no FAR is owed: nothing will send the duplication again")
	}

	// A warrant covering the session that wants what the FARs already say: applyCC changes
	// nothing, and the pass sends the owed FARs all the same.
	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}
	if !sub.store.Activate(task) {
		t.Fatal("activating the warrant")
	}
	var passed atomic.Int32
	sessionModifier = func(sc *smfctx.SMContext) error {
		passed.Add(1)
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })

		return nil
	}
	sub.reportStartOfInterception(task, nil)
	sub.scans.Wait()

	if passed.Load() != 1 {
		t.Errorf("the LI pass sent %d modifications for the owed FARs, want 1 (%d sent before)", passed.Load(), sent())
	}
}

// A refusal or a failed send is re-sent after a wait, not at once: a send that fails at once (no
// PFCP socket, an adapter refusing the connection) used all three attempts within a millisecond.
// The wait is taken without the session lock.
func TestARetryWaitsWithoutTheSessionLock(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	modificationRetryBackoff = 150 * time.Millisecond
	sc := duplicatingSession(t)
	req := lisequence.Request{SEID: sc.PFCPContext[trigNodeA].LocalSEID, NodeID: trigNodeA, Duplicating: true}

	// Each wait: can the session lock be taken while it lasts? Probed 40 ms into the 150 ms wait,
	// so not at its start, where the answer that started this retry may still be inside the
	// re-send that holds the lock, which releases it as it returns. Held through the wait, it
	// would be taken only once the wait ended, over 100 ms later.
	var (
		lockHeld atomic.Int32
		probes   sync.WaitGroup
	)
	duringRetryWait = func(lisequence.Request) {
		probes.Add(1)
		go func() {
			defer probes.Done()
			time.Sleep(40 * time.Millisecond)
			start := time.Now()
			sc.SMLock.Lock()
			waited := time.Since(start)
			sc.SMLock.Unlock()
			if waited > 75*time.Millisecond {
				lockHeld.Add(1)
			}
		}()
	}
	t.Cleanup(func() { duringRetryWait = nil })

	// Every send fails at once and is handed back as not applied, as send.go hands it over.
	sends := make(chan time.Time, maxModificationAttempts)
	sessionModifier = func(sc *smfctx.SMContext) error {
		sends <- time.Now()
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })
		ModificationAnswered(req, 0, false)

		return nil
	}

	start := time.Now()
	ModificationAnswered(req, 0, false)
	var times []time.Time
	for range maxModificationAttempts - 1 {
		select {
		case at := <-sends:
			times = append(times, at)
		case <-time.After(5 * time.Second):
			t.Fatalf("%d re-sends after 5 s, want %d", len(times), maxModificationAttempts-1)
		}
	}
	sub.resends.Wait()
	probes.Wait()

	if n := lockHeld.Load(); n != 0 {
		t.Errorf("the session lock could not be taken during %d retry waits", n)
	}
	if gap := times[0].Sub(start); gap < 150*time.Millisecond {
		t.Errorf("the first re-send came %v after the failure, want at least 150ms", gap)
	}
	if gap := times[1].Sub(times[0]); gap < 300*time.Millisecond {
		t.Errorf("the second re-send came %v after the first, want at least 300ms", gap)
	}
}
