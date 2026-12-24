// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	restarted = "10.30.0.1"
	untouched = "10.30.0.2"
)

func sessionOn(t *testing.T, supi string, psi int32, nodeIPs ...string) *context.SMContext {
	t.Helper()
	smContext := context.NewSMContext(supi, psi)
	// The pool is package-global, and the restoration sweeps range all of it: a session left in it is
	// swept again by every later test, and under -count by every iteration after this one.
	t.Cleanup(func() { context.RemoveSMContext(smContext.Ref) })
	smContext.Tunnel = &context.UPTunnel{DataPathPool: context.DataPathPool{}}
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	for i, ip := range nodeIPs {
		smContext.PFCPContext[ip] = &context.PFCPSessionContext{
			NodeID:     *context.NewNodeID(ip),
			LocalSEID:  uint64(500 + i),
			RemoteSEID: uint64(900 + i),
		}
	}
	return smContext
}

// Clearing the remote identifier is the whole trigger: the activation path sends an establishment
// rather than a modification when it is zero, which is the correct message for a node holding no
// session.
func TestReissueClearsTheRemoteIdentifierForThatNodeOnly(t *testing.T) {
	smContext := sessionOn(t, "imsi-208930000000101", 1, restarted, untouched)

	if reissue(smContext, *context.NewNodeID(restarted), restarted) != reissueSent {
		t.Fatalf("expected the session to be re-issued")
	}
	if got := smContext.PFCPContext[restarted].RemoteSEID; got != 0 {
		t.Errorf("remote identifier for the restarted node is %d, want 0 — the activation path will "+
			"send a modification to a node that holds no session", got)
	}
	if got := smContext.PFCPContext[untouched].RemoteSEID; got == 0 {
		t.Errorf("remote identifier for a node that did not restart was cleared; its session is intact " +
			"and re-establishing it would replace working forwarding state")
	}
}

// The snapshot bounds which sessions are candidates; this decides whether each still should be.
func TestReissueSkipsASessionReleasedSinceTheSnapshot(t *testing.T) {
	smContext := sessionOn(t, "imsi-208930000000102", 2, restarted)
	smContext.ChangeState(context.SmStateRelease)

	if reissue(smContext, *context.NewNodeID(restarted), restarted) == reissueSent {
		t.Errorf("a session being released was re-issued; restoration must not resurrect it")
	}
}

func TestReissueSkipsASessionNoLongerOnThatNode(t *testing.T) {
	smContext := sessionOn(t, "imsi-208930000000103", 3, untouched)

	if reissue(smContext, *context.NewNodeID(restarted), restarted) == reissueSent {
		t.Errorf("a session that is not anchored on the restarted node was re-issued")
	}
}

// A session caught without a tunnel must not panic the goroutine that is repairing an outage.
func TestReissueSurvivesASessionWithNoTunnel(t *testing.T) {
	smContext := sessionOn(t, "imsi-208930000000104", 4, restarted)
	smContext.Tunnel = nil

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("restoration panicked on a session with no tunnel: %v", r)
		}
	}()
	if reissue(smContext, *context.NewNodeID(restarted), restarted) == reissueSent {
		t.Errorf("a session with no tunnel was counted as re-issued")
	}
}

// A session whose remote identifier is still unset was never established: the establishment
// response is what sets it. Those are the ones that could not be restored.
func TestStillUnansweredIdentifiesOnlyTheSessionsTheNodeDidNotAccept(t *testing.T) {
	answered := sessionOn(t, "imsi-208930000000105", 5, restarted)
	unanswered := sessionOn(t, "imsi-208930000000106", 6, restarted)
	unanswered.PFCPContext[restarted].RemoteSEID = 0
	elsewhere := sessionOn(t, "imsi-208930000000107", 7, untouched)

	if got := outcomeOf(answered, *context.NewNodeID(restarted)); got != waveAnswered {
		t.Errorf("a session the node acknowledged classified as %v, want waveAnswered", got)
	}
	if got := outcomeOf(unanswered, *context.NewNodeID(restarted)); got != waveUnanswered {
		t.Errorf("a session the node did not answer for classified as %v, want waveUnanswered", got)
	}
	if got := outcomeOf(elsewhere, *context.NewNodeID(restarted)); got != waveGone {
		t.Errorf("a session anchored on another node classified as %v, want waveGone", got)
	}
}

// A node restarting during its own restoration is not a remote case: it is what an
// under-provisioned or crash-looping node does, and restoration adds load exactly when it is least
// able to take it. Everything the run in progress is working from describes an incarnation that is
// already gone.
func TestASecondRestartSupersedesTheRestorationInProgress(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.9")
	nodeIP := nodeID.ResolveNodeIdToIp().String()

	first := &restorationRun{}
	restorationsInProgress.Store(nodeIP, first)
	defer restorationsInProgress.Delete(nodeIP)

	if first.isSuperseded() {
		t.Fatalf("precondition: a fresh run must not be superseded")
	}

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	if !first.isSuperseded() {
		t.Errorf("the restoration in progress was not superseded by a second restart; it would go on " +
			"installing sessions derived from an incarnation the node has already discarded, and " +
			"finish by reporting a restoration that did not happen")
	}
}

// The replacement must actually take over, or a third restart would supersede a run that is no
// longer the current one and leave the second running against stale state.
func TestTheSupersedingRunReplacesTheOneItAbandoned(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.10")
	nodeIP := nodeID.ResolveNodeIdToIp().String()

	first := &restorationRun{}
	restorationsInProgress.Store(nodeIP, first)
	defer restorationsInProgress.Delete(nodeIP)

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	current, ok := restorationsInProgress.Load(nodeIP)
	if !ok {
		t.Fatalf("no restoration recorded for the node after a second restart")
	}
	if current == any(first) {
		t.Errorf("the abandoned run is still recorded as the current one")
	}
}

// The bound exists because every session anchored on the node needs re-installing at the same
// moment and the node has just started. Issuing them as fast as they can be generated points the
// whole population at a cold node, and one that falls over under that load restarts again.
func TestOutstandingRequestsNeverExceedTheBound(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.20"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)

	const population = 40
	sessions := make([]*context.SMContext, 0, population)
	for i := range population {
		sessions = append(sessions, sessionOn(t, fmt.Sprintf("imsi-2089300000005%02d", i), int32(i+1), nodeIP))
	}

	// Stand in for the UPF: answer each issued establishment shortly after it is sent, so the run
	// progresses through its waves the way it would against a live node.
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			for _, smContext := range sessions {
				smContext.SMLock.Lock()
				if c, ok := smContext.PFCPContext[nodeIP]; ok && c.RemoteSEID == 0 {
					c.RemoteSEID = 4242
				}
				smContext.SMLock.Unlock()
			}
			time.Sleep(time.Millisecond)
		}
	}()

	// Sample how many are outstanding while the run proceeds.
	peak := int32(0)
	watching := make(chan struct{})
	go func() {
		defer close(watching)
		for {
			select {
			case <-done:
				return
			default:
			}
			outstanding := int32(outstandingIn(sessions, nodeIP))
			for {
				current := atomic.LoadInt32(&peak)
				if outstanding <= current || atomic.CompareAndSwapInt32(&peak, current, outstanding) {
					break
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()

	restoreSessions(nodeID, nodeIP, &restorationRun{})

	if got := int(atomic.LoadInt32(&peak)); got > maxRestorationsInFlight {
		t.Errorf("%d requests were outstanding at once, bound is %d; a population of %d was pointed at a "+
			"node that had just restarted", got, maxRestorationsInFlight, population)
	}
}

// A node refusing everything must produce a bounded attempt, not a loop that keeps a cold node
// under load until it falls over again.
func TestARefusingNodeStopsTheRunRatherThanLoopingOverThePopulation(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.21"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)

	// The population is large enough that a run stopping early and one working through all of it
	// are clearly distinguishable by how many sessions were ever attempted: 200 sessions is 25
	// waves at maxRestorationsInFlight, against the 2 waves (16 sessions) the run should attempt
	// before giving up.
	const population = 200
	sessions := make([]*context.SMContext, population)
	for i := range population {
		sessions[i] = sessionOn(t, fmt.Sprintf("imsi-208930000006%03d", i), int32(i+1), nodeIP)
	}

	restoreSessions(nodeID, nodeIP, &restorationRun{}) // nothing answers

	// reissue clears RemoteSEID as the first step of sending an establishment, before anything is
	// waited on for an answer, so a session with RemoteSEID still set was never attempted. Counting
	// this directly, rather than bounding the run's wall-clock time, is unaffected by the scheduler
	// jitter `-race`/`-count` stress adds, which a timing budget cannot reliably tolerate without
	// also tolerating a regression that works through far more of the population than it should.
	attempted := 0
	for _, smContext := range sessions {
		smContext.SMLock.Lock()
		if smContext.PFCPContext[nodeIP].RemoteSEID == 0 {
			attempted++
		}
		smContext.SMLock.Unlock()
	}

	wantMaxAttempted := maxConsecutiveFailedWaves * maxRestorationsInFlight
	if attempted > wantMaxAttempted {
		t.Errorf("%d of %d sessions were attempted against a node answering nothing, want at most %d "+
			"(%d unanswered wave(s) of %d sessions each); the run should stop rather than work "+
			"through the population", attempted, population, wantMaxAttempted, maxConsecutiveFailedWaves,
			maxRestorationsInFlight)
	}
}

// The pacing timings are shortened for the whole package, in init.
//
// Not per test and not under sync.Once: a restoration runs on its own goroutine and outlives the
// test that started it, so any write after the first test begins races with a run still reading
// them. init runs before any test and before any such goroutine exists, which removes the race
// rather than narrowing it. This package already has a TestMain, so that seat is taken.
func init() {
	restorationSettleTimeout = 60 * time.Millisecond
	restorationPollInterval = 2 * time.Millisecond
	associationWaitTimeout = 200 * time.Millisecond
	enumerationWindow = 200 * time.Millisecond
}

func restoreQuickly(t *testing.T) {
	t.Helper() // timings are set in init; the call is kept so each test says it depends on them
}

// waitForBackgroundRestorations blocks until every goroutine RestoreSessionsOnUPF has spawned so
// far has returned.
//
// RestoreSessionsOnUPF hands the actual work to a goroutine and returns immediately, so a test that
// calls it and moves on can leave that goroutine still running - not because it is slow, but simply
// because the Go scheduler had not yet given it a timeslice. It then executes concurrently with
// whatever the next test does, including another test's context.NewUPF() call touching the same
// package-level UPF registry this goroutine reads via RetrieveUPFNodeByNodeID. That is exactly the
// "DATA RACE" seen under -race between this file's tests and context.NewUPF/RetrieveUPFNodeByNodeID:
// not a bug in the production code on either side of it, but two tests' goroutines that were never
// made to wait for one another.
func waitForBackgroundRestorations(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		restorationGoroutines.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a background restoration goroutine did not finish within the test timeout")
	}
}

// A restoration works from the set of sessions that existed when the restart was observed. The run
// that supersedes it must take its own snapshot: a session established between the two restarts
// belongs to the incarnation now current, and one enumerated by the abandoned run may since have
// gone. Reusing the earlier list would repair the wrong population.
func TestTheSupersedingRunTakesItsOwnSnapshot(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.30"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)
	restorationsInProgress.Delete(nodeIP)
	defer restorationsInProgress.Delete(nodeIP)

	before := sessionOn(t, "imsi-208930000000701", 1, nodeIP)

	// A run is already under way for the earlier incarnation.
	abandoned := &restorationRun{}
	restorationsInProgress.Store(nodeIP, abandoned)

	// The node restarts again, and a session appears that the abandoned run never saw.
	after := sessionOn(t, "imsi-208930000000702", 2, nodeIP)
	after.PFCPContext[nodeIP].RemoteSEID = 7777

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	if !abandoned.isSuperseded() {
		t.Fatalf("precondition: the run in progress should have been superseded")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		after.SMLock.Lock()
		picked := after.PFCPContext[nodeIP].RemoteSEID == 0
		after.SMLock.Unlock()
		if picked {
			return // the superseding run enumerated it, so it took a fresh snapshot
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("a session that appeared after the abandoned run started was never re-issued; the " +
		"superseding run reused the earlier snapshot and left it on an incarnation that is gone")
	_ = before
}

// A session that has been released must not still read as active, or the control plane reports a
// working service that does not exist -- the state this whole change exists to end.
func TestAReleasedSessionDoesNotStillReadAsActive(t *testing.T) {
	smContext := sessionOn(t, "imsi-208930000000703", 3, restarted)
	if smContext.SMContextState == context.SmStateRelease {
		t.Fatalf("precondition: the session should start active")
	}

	if err := releaseOneSession(smContext, nil); err == nil {
		t.Logf("release completed without error")
	}

	if smContext.SMContextState != context.SmStateRelease {
		t.Errorf("state is %v after release, want %v; a session reported as active while carrying "+
			"nothing is undiagnosable from the control plane", smContext.SMContextState, context.SmStateRelease)
	}
}

// A released session must also stop being resolvable, or the SMF can still find and act on a
// session Kafka consumers were already told (via the terminal Del markReleasedAndBuild's
// ChangeState(SmStateRelease) publishes) had been deleted.
func TestAReleasedSessionIsNoLongerResolvable(t *testing.T) {
	const (
		supi = "imsi-208930000000704"
		psi  = int32(4)
	)
	smContext := sessionOn(t, supi, psi, restarted)
	ref := smContext.Ref

	if err := releaseOneSession(smContext, nil); err == nil {
		t.Logf("release completed without error")
	}

	if got := context.GetSMContext(ref); got != nil {
		t.Errorf("the session is still resolvable by ref after being released; the pool/canonicalRef entries were not removed")
	}
	if got, err := context.ResolveRef(supi, psi); err == nil {
		t.Errorf("the session is still resolvable by its canonical identifier after being released, got ref %q; the canonicalRef entry was not removed", got)
	}
}

// associatedUpfAt registers a UPF for the node in the associated state, which restoration requires
// before it will issue anything: a session establishment sent while the association is down is
// rejected, and a rejection is indistinguishable from a session the UPF will not accept.
func associatedUpfAt(t *testing.T, nodeIP string) {
	t.Helper()
	nodeID := context.NewNodeID(nodeIP)
	upf := context.NewUPF(nodeID, nil)
	// The registry is package-global: a UPF left in it is ranged over by every later lookup and
	// removal, so under -count each iteration would run slower than the one before.
	t.Cleanup(func() { context.RemoveUPFNodeByNodeID(*nodeID) })
	upf.UPFStatus = context.AssociatedSetUpSuccess
	upf.RecoveryTimeStamp = context.RecoveryTimeStamp{RecoveryTimeStamp: time.Now()}
}

// A node that is slow but willing must make the run take longer, not make it issue more at once.
// The bound exists so a restarted UPF is not handed its whole population in one burst; a node that
// answers slowly is exactly the case where a run that widened instead of waiting would do the most
// damage, since the sessions already outstanding are the ones it is struggling with.
func TestASlowNodeReducesThroughputRatherThanRaisingConcurrency(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.21"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)

	// Three full waves, and an answer delay well inside the settle timeout so the node reads as slow
	// rather than as refusing -- a refusing node is a different behaviour, tested separately.
	const population = 24
	const answerDelay = 25 * time.Millisecond
	sessions := make([]*context.SMContext, 0, population)
	for i := range population {
		sessions = append(sessions, sessionOn(t, fmt.Sprintf("imsi-2089300000006%02d", i), int32(i+1), nodeIP))
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		firstSeen := make(map[*context.SMContext]time.Time)
		for {
			select {
			case <-done:
				return
			default:
			}
			for _, smContext := range sessions {
				smContext.SMLock.Lock()
				if c, ok := smContext.PFCPContext[nodeIP]; ok && c.RemoteSEID == 0 {
					seen, ok := firstSeen[smContext]
					if !ok {
						firstSeen[smContext] = time.Now()
					} else if time.Since(seen) >= answerDelay {
						c.RemoteSEID = 4242
						delete(firstSeen, smContext)
					}
				}
				smContext.SMLock.Unlock()
			}
			time.Sleep(time.Millisecond)
		}
	}()

	peak := int32(0)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			outstanding := int32(outstandingIn(sessions, nodeIP))
			for {
				current := atomic.LoadInt32(&peak)
				if outstanding <= current || atomic.CompareAndSwapInt32(&peak, current, outstanding) {
					break
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()

	start := time.Now()
	restoreSessions(nodeID, nodeIP, &restorationRun{})
	elapsed := time.Since(start)

	if got := int(atomic.LoadInt32(&peak)); got > maxRestorationsInFlight {
		t.Errorf("a slow node drew %d outstanding requests, bound is %d; the run widened instead of "+
			"waiting, which is the opposite of what the bound is for", got, maxRestorationsInFlight)
	}
	// The waves cannot overlap, so the run cannot finish faster than the node answers. Checked at two
	// waves rather than three to leave room for scheduling, while still being far more than a run
	// that issued everything at once would take.
	if floor := 2 * answerDelay; elapsed < floor {
		t.Errorf("the run finished in %v against a node taking %v per wave; it cannot have waited for "+
			"the waves it issued (expected at least %v)", elapsed, answerDelay, floor)
	}
}

// A sweep that finds every session locked reports a fault. When this run displaced another, that is
// not a fault -- the displaced run abandons at its next checkpoint but can still hold a session's
// lock until then -- and reporting it as one sent a real diagnosis down the wrong path.
func TestARunRecordsThatItDisplacedAnother(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.11")
	nodeIP := nodeID.ResolveNodeIdToIp().String()

	restorationsInProgress.Store(nodeIP, &restorationRun{})
	defer restorationsInProgress.Delete(nodeIP)

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	current, ok := restorationsInProgress.Load(nodeIP)
	if !ok {
		t.Fatalf("no restoration recorded for the node after a second restart")
	}
	run, ok := current.(*restorationRun)
	if !ok {
		t.Fatalf("what was recorded for the node is not a restoration run")
	}
	if !run.displacedAPriorRun {
		t.Errorf("a run that displaced another did not record it; a locked-out sweep will be reported " +
			"as a fault when it is two runs handing over")
	}
}

// The converse: a first restart has displaced nothing, so a sweep that finds everything locked there
// really is unexplained and must keep saying so.
func TestAFirstRunRecordsThatItDisplacedNothing(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.12")
	nodeIP := nodeID.ResolveNodeIdToIp().String()
	defer restorationsInProgress.Delete(nodeIP)

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	current, ok := restorationsInProgress.Load(nodeIP)
	if !ok {
		return // the run finished and removed itself; it displaced nothing either way
	}
	if run, ok := current.(*restorationRun); ok && run.displacedAPriorRun {
		t.Errorf("a first restoration recorded that it displaced another")
	}
}

// The wave loop must not be stoppable by a session's lock. SMLock is held across network calls
// elsewhere in this codebase, so a blocking acquire here is an unbounded wait: on a cluster it hung
// a run at 50 sessions, which never logged completion and left the population unrestored.
func TestAWaveIsNotBlockedByASessionWhoseLockIsHeld(t *testing.T) {
	nodeIP := "10.30.0.30"
	held := sessionOn(t, "imsi-208930000000070", 1, nodeIP)
	free := sessionOn(t, "imsi-208930000000071", 2, nodeIP)

	held.SMLock.Lock()
	defer held.SMLock.Unlock()

	returned := make(chan waveOutcome, 1)
	go func() { returned <- outcomeOf(held, *context.NewNodeID(nodeIP)) }()

	select {
	case got := <-returned:
		if got == waveUnanswered {
			t.Errorf("a session whose lock could not be taken was reported unanswered; it would be " +
				"released as unrestorable on evidence nobody looked at")
		}
		if got != waveUnknown {
			t.Errorf("classified as %v, want waveUnknown -- nothing can be known about a session whose "+
				"lock is held", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("classifying a session whose lock was held blocked; the wave loop cannot finish")
	}
	if got := outcomeOf(free, *context.NewNodeID(nodeIP)); got == waveUnknown {
		t.Errorf("a session whose lock was free could not be classified")
	}
}

// One restart, seen on two exchanges, must produce one restoration. Both exchanges are meant to
// reach this function -- the spec requires every path that can observe a restart to act on it -- so
// the duplicate has to be recognised here rather than prevented by silencing a path.
func TestTheSameRestartSeenTwiceStartsOneRestoration(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.40")
	nodeIP := nodeID.ResolveNodeIdToIp().String()
	defer restorationsInProgress.Delete(nodeIP)

	recovery := time.Now()
	first := &restorationRun{recovery: recovery}
	restorationsInProgress.Store(nodeIP, first)

	RestoreSessionsOnUPF(nodeID, recovery)
	defer waitForBackgroundRestorations(t)

	current, ok := restorationsInProgress.Load(nodeIP)
	if !ok {
		t.Fatalf("no restoration recorded for the node")
	}
	if current != any(first) {
		t.Errorf("the run in progress was replaced by a second one for the same restart; the two " +
			"displace each other and at scale neither finishes")
	}
	if first.isSuperseded() {
		t.Errorf("the run repairing this restart was abandoned on seeing the same restart again")
	}
}

// A node that really has restarted again must still displace the run in progress, which is working
// from an incarnation that no longer exists.
func TestADifferentRestartStillSupersedes(t *testing.T) {
	nodeID := *context.NewNodeID("10.30.0.41")
	nodeIP := nodeID.ResolveNodeIdToIp().String()
	defer restorationsInProgress.Delete(nodeIP)

	first := &restorationRun{recovery: time.Now().Add(-time.Minute)}
	restorationsInProgress.Store(nodeIP, first)

	RestoreSessionsOnUPF(nodeID, time.Now())
	defer waitForBackgroundRestorations(t)

	if !first.isSuperseded() {
		t.Errorf("a genuine second restart did not abandon the run repairing the first; it would " +
			"re-install rules against an incarnation that has already discarded them")
	}
	current, _ := restorationsInProgress.Load(nodeIP)
	if current == any(first) {
		t.Errorf("the abandoned run is still recorded as the current one")
	}
}

// "Nothing anchored here" and "nothing here could be looked at" are opposite outcomes, and only one
// of them is good news. On a cluster at 20 sessions the sweep found every session locked, logged an
// error saying so, and then logged that there was nothing to restore and set the unrestored gauge to
// zero -- two adjacent lines telling opposite stories, with the metric agreeing with the wrong one.
// A population that could not be examined is exactly as dead as before.
func TestASweepThatCouldNotLookAtAnySessionDoesNotReportNothingToRestore(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.50"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)

	locked := sessionOn(t, "imsi-208930000000080", 1, nodeIP)
	locked.SMLock.Lock()
	defer locked.SMLock.Unlock()

	_, unexaminable, _ := enumerateWithRetry(nodeID, nodeIP, &restorationRun{})

	if len(unexaminable) == 0 {
		t.Fatalf("the sweep reported nothing unexaminable while a session's lock was held; the caller " +
			"cannot then tell an empty node from one it could not examine")
	}
	if attributableTo(nodeIP, unexaminable) != 0 {
		t.Errorf("a session never seen anchored here was attributed to this node; a UPF with nothing on " +
			"it would report sessions it does not have")
	}
	rememberAnchored(nodeIP, []*context.SMContext{locked})
	if attributableTo(nodeIP, unexaminable) != 1 {
		t.Errorf("a session last seen anchored here was not attributed to it, so a population stranded " +
			"behind held locks would be reported as absent")
	}
}

// The converse must keep working: a node with nothing on it really has nothing to restore, and must
// not be reported as a population that could not be examined.
func TestASweepOfAnEmptyNodeReportsNothingLocked(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.51"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)

	anchored, unexaminable, _ := enumerateWithRetry(nodeID, nodeIP, &restorationRun{})

	if len(anchored) != 0 || len(unexaminable) != 0 {
		t.Errorf("an empty node reported %d anchored and %d unexaminable; it should report neither",
			len(anchored), len(unexaminable))
	}
}

// Restoration sends establishments and waits on the remote identifier, not on the response channel,
// so the responses it causes are never taken. The channel holds one value, and
// HandlePfcpSessionEstablishmentResponse sends into it while holding SMLock -- so the second
// restoration of a session finds it full, the handler's send blocks forever, and the session's lock
// is never released again. On a cluster that left 20 of 20 sessions permanently unrestorable.
func TestReissueLeavesRoomForTheResponseItWillCause(t *testing.T) {
	nodeIP := "10.30.0.60"
	smContext := sessionOn(t, "imsi-208930000000090", 1, nodeIP)

	// Stand in for the response to a previous restoration, which nothing consumed.
	smContext.SBIPFCPCommunicationChan <- context.SessionEstablishSuccess

	reissue(smContext, *context.NewNodeID(nodeIP), nodeIP)

	// The handler sends without selecting, so the only thing that keeps it from blocking is room in
	// the buffer. A non-blocking send standing in for it must therefore succeed.
	select {
	case smContext.SBIPFCPCommunicationChan <- context.SessionEstablishSuccess:
	default:
		t.Errorf("no room for the response this establishment will cause; the handler sends while " +
			"holding SMLock, so it would block there forever and the session could never be restored again")
	}
}

// A modification's or a revert's verdict is not drained: the session waits on it. Verdicts are queued
// only for the request a session waits on, so one in the channel while it waits is that request's
// answer, queued before its waiter read it. Drained, the waiter waited for good.
func TestReissueLeavesTheVerdictOfAnAwaitedModification(t *testing.T) {
	for _, tc := range []struct {
		name  string
		await func(*context.SMContext)
		want  reissueOutcome
	}{
		{"modification", func(sm *context.SMContext) { sm.SMContextState = context.SmStatePfcpModify }, reissueSent},
		{"revert", func(sm *context.SMContext) { sm.RevertOwed.Store(true) }, reissueDeferred},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodeIP := "10.30.0.61"
			smContext := sessionOn(t, "imsi-208930000000091", 2, nodeIP)
			smContext.SMLock.Lock()
			tc.await(smContext)
			smContext.SMLock.Unlock()
			smContext.SBIPFCPCommunicationChan <- context.SessionUpdateFailed

			if got := reissue(smContext, *context.NewNodeID(nodeIP), nodeIP); got != tc.want {
				t.Errorf("the restoration's outcome is %d, want %d", got, tc.want)
			}

			select {
			case verdict := <-smContext.SBIPFCPCommunicationChan:
				if verdict != context.SessionUpdateFailed {
					t.Errorf("the waiter reads %v, want its own SessionUpdateFailed", verdict)
				}
			default:
				t.Error("the restoration drained the awaited verdict, and its waiter would wait for good")
			}
		})
	}
}

// A wave in which nothing could be examined must not read as a wave that succeeded. The check used
// to skip sessions whose lock it could not take and then treat the empty result as "all answered",
// so a batch that was entirely busy was counted as restored without anything having been looked at.
func TestAWaveWhereNothingCanBeExaminedReportsNoneRestored(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.70"
	a := sessionOn(t, "imsi-208930000000100", 1, nodeIP)
	b := sessionOn(t, "imsi-208930000000101", 2, nodeIP)
	a.SMLock.Lock()
	b.SMLock.Lock()
	defer a.SMLock.Unlock()
	defer b.SMLock.Unlock()

	settled := settleWave([]*context.SMContext{a, b}, *context.NewNodeID(nodeIP))

	if settled.answered != 0 {
		t.Errorf("%d session(s) counted as restored, but neither could be examined", settled.answered)
	}
	if settled.unknown != 2 {
		t.Errorf("%d session(s) reported as unexaminable, want 2", settled.unknown)
	}
	if len(settled.unanswered) != 0 {
		t.Errorf("%d session(s) would be released, on evidence nobody could gather", len(settled.unanswered))
	}
}

// The set a wave returns for release can only contain sessions the wave was given. The wave loop
// passes it only what reissue actually sent, so a session that was skipped -- busy, purged, without
// a tunnel -- cannot be torn down on the strength of a silence about a request never made.
func TestAWaveNeverReturnsASessionItWasNotGiven(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.71"
	sent := sessionOn(t, "imsi-208930000000102", 1, nodeIP)
	sent.PFCPContext[nodeIP].RemoteSEID = 0
	skipped := sessionOn(t, "imsi-208930000000103", 2, nodeIP)
	skipped.PFCPContext[nodeIP].RemoteSEID = 0

	settled := settleWave([]*context.SMContext{sent}, *context.NewNodeID(nodeIP))

	for _, s := range settled.unanswered {
		if s == skipped {
			t.Fatalf("a session the wave was never given came back in the release set")
		}
	}
	if len(settled.unanswered) != 1 || settled.unanswered[0] != sent {
		t.Errorf("expected exactly the session that was sent, got %d", len(settled.unanswered))
	}
}

// A session that has moved off this node in the meantime is neither restored nor unrestorable. It
// used to be indistinguishable from one the node had answered, which inflated the restored count.
func TestASessionThatLeftTheNodeIsNotCountedAsRestored(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.72"
	gone := sessionOn(t, "imsi-208930000000104", 1, "10.30.0.99")

	settled := settleWave([]*context.SMContext{gone}, *context.NewNodeID(nodeIP))

	if settled.answered != 0 {
		t.Errorf("a session anchored elsewhere was counted as restored on %s", nodeIP)
	}
	if settled.gone != 1 {
		t.Errorf("gone=%d, want 1", settled.gone)
	}
}

// releaseOneSession recovers from panics, which means a lock leaked on a panicking path is invisible
// -- the release merely reports an error, and every later sweep silently finds that session
// unexaminable for the rest of the process's life. Removing the session, which the release does with
// SMLock held, reads every PFCP session entry it holds and panics on one that is missing, so this is
// reachable.
func TestAPanicWhileReleasingDoesNotLeaveTheSessionLocked(t *testing.T) {
	nodeIP := "10.30.0.80"
	smContext := sessionOn(t, "imsi-208930000000110", 1, nodeIP)

	// A session the release takes for live, holding an entry with nothing in it: removal reads each
	// entry's SEID, and panics on this one with SMLock held.
	const malformed = "10.30.0.81"
	smContext.SMLock.Lock()
	smContext.SMContextState = context.SmStateActive
	smContext.PFCPContext[malformed] = nil
	smContext.SMLock.Unlock()
	// Registered after sessionOn's, so it runs first: the session's own removal reads the entries too.
	t.Cleanup(func() {
		smContext.SMLock.Lock()
		delete(smContext.PFCPContext, malformed)
		smContext.SMLock.Unlock()
	})

	err := releaseOneSession(smContext, nil)
	// The panic, and where: an ordinary failure of the release would also return an error, without
	// the lock ever being at stake.
	if err == nil || !strings.Contains(err.Error(), "panicked") || !strings.Contains(err.Error(), "RemoveSMContextLocked") {
		t.Errorf("the release returned %v, want the panic recovered from removing the session", err)
	}

	if !smContext.SMLock.TryLock() {
		// Let go of it for the release, so that the session's cleanup, which takes it, can finish.
		smContext.SMLock.Unlock()
		t.Fatalf("the session's lock was not released; every later sweep would skip it as unexaminable " +
			"and it could never be restored or released again")
	}
	smContext.SMLock.Unlock()
}

// outstandingIn observes a run in progress from the outside. The wave loop itself uses settleWave,
// which distinguishes states this does not.
func outstandingIn(batch []*context.SMContext, nodeIP string) int {
	outstanding := 0
	for _, smContext := range batch {
		if outcomeOf(smContext, *context.NewNodeID(nodeIP)) == waveUnanswered {
			outstanding++
		}
	}
	return outstanding
}

// The sweep is scoped to the restart it repairs. A session the restarted incarnation acknowledged
// -- the UE re-attached while the restart was being detected -- is already on the node, and
// re-establishing it gives the live session a second SEID there. The session filter lives in
// context; this pins that the run's own recovery timestamp is what reaches it.
func TestASweepLeavesAloneASessionTheRestartedNodeAlreadyHolds(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.52"
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)
	restart := time.Unix(1_790_000_000, 0)

	recreated := sessionOn(t, "imsi-208930000000082", 1, nodeIP)
	recreated.SMLock.Lock()
	recreated.PFCPContext[nodeIP].AcknowledgedAtRecovery = restart
	recreated.SMLock.Unlock()

	anchored, _, _ := enumerateWithRetry(nodeID, nodeIP, &restorationRun{recovery: restart})

	for _, s := range anchored {
		if s == recreated {
			t.Fatalf("the sweep for the restart at %v offered a session that restart's own incarnation "+
				"acknowledged; restoring it gives the live session a second SEID on the node", restart)
		}
	}
}

// A session whose policy update has a request out is restored by the same run once the exchange is
// over: the node's restart is noticed once, so no later sweep would come for it.
func TestARunComesBackToASessionWhosePolicyUpdateWasOut(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.71"
	associatedUpfAt(t, nodeIP)
	busy := sessionOn(t, "imsi-208930000000171", 1, nodeIP)
	idle := sessionOn(t, "imsi-208930000000172", 2, nodeIP)
	busy.SMLock.Lock()
	busy.RuleExchangeOut = true
	busy.SMLock.Unlock()

	// The node accepts an establishment as soon as it is sent; the exchange ends once the other session
	// has been restored, which shows the run did not hold that one back.
	done := make(chan struct{})
	defer close(done)
	// It leaves the locks alone until the run has found the sessions: the sweep does not wait for a lock,
	// and one held just then left its session out of the run.
	sessionsLastSeenOn.Delete(nodeIP)
	t.Cleanup(func() { sessionsLastSeenOn.Delete(nodeIP) })
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
			if _, swept := sessionsLastSeenOn.Load(nodeIP); !swept {
				continue
			}
			idle.SMLock.Lock()
			restored := false
			if c := idle.PFCPContext[nodeIP]; c.RemoteSEID == 0 {
				c.RemoteSEID = 4242
			} else {
				restored = c.RemoteSEID == 4242
			}
			idle.SMLock.Unlock()
			busy.SMLock.Lock()
			if c := busy.PFCPContext[nodeIP]; c.RemoteSEID == 0 {
				if busy.RuleExchangeOut {
					t.Error("the session was re-established while its policy update's request was out")
				}
				c.RemoteSEID = 4242
			} else if restored {
				busy.RuleExchangeOut = false
			}
			busy.SMLock.Unlock()
		}
	}()

	restoreSessions(*context.NewNodeID(nodeIP), nodeIP, &restorationRun{})

	for _, smContext := range []*context.SMContext{idle, busy} {
		smContext.SMLock.Lock()
		if got := smContext.PFCPContext[nodeIP].RemoteSEID; got != 4242 {
			t.Errorf("%s has remote SEID %d after the run, want the one its new establishment was given", smContext.Identifier, got)
		}
		smContext.SMLock.Unlock()
	}
}

// An exchange that never ends does not hold the run for good, and its session is not released: nothing
// was learned about it.
func TestARunGivesUpOnAnExchangeThatDoesNotEnd(t *testing.T) {
	restoreQuickly(t)
	original := ruleExchangeWaitTimeout
	t.Cleanup(func() { ruleExchangeWaitTimeout = original })
	ruleExchangeWaitTimeout = 50 * time.Millisecond

	nodeIP := "10.30.0.72"
	associatedUpfAt(t, nodeIP)
	stuck := sessionOn(t, "imsi-208930000000173", 1, nodeIP)
	stuck.SMLock.Lock()
	stuck.RuleExchangeOut = true
	before := stuck.PFCPContext[nodeIP].RemoteSEID
	stuck.SMLock.Unlock()

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		restoreSessions(*context.NewNodeID(nodeIP), nodeIP, &restorationRun{})
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the run still waits for an exchange that does not end")
	}

	stuck.SMLock.Lock()
	defer stuck.SMLock.Unlock()
	if got := stuck.PFCPContext[nodeIP].RemoteSEID; got != before {
		t.Errorf("the session's remote SEID is %d, want %d: it was not to be re-established", got, before)
	}
	if context.GetSMContext(stuck.Ref) == nil {
		t.Error("the run released a session it had learned nothing about")
	}
	if got := unrestoredSessions(t, nodeIP); got != 1 {
		t.Errorf("the unrestored gauge reads %v after the run, want 1: the session is without service", got)
	}
}

// An accepted update goes on to hold the session's lock while its Command is handed to the AMF. A run
// that comes back to the session then, and cannot have the lock, still comes back again.
func TestARunComesBackToADeferredSessionItFindsBusy(t *testing.T) {
	restoreQuickly(t)
	nodeIP := "10.30.0.73"
	associatedUpfAt(t, nodeIP)
	smContext := sessionOn(t, "imsi-208930000000174", 1, nodeIP)
	deferred := make(chan struct{})
	var once sync.Once
	smContext.SMLock.Lock()
	smContext.RuleExchangeOut = true
	smContext.SubPfcpLog = zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zapcore.EncoderConfig{}),
		zapcore.AddSync(io.Discard), zapcore.InfoLevel), zap.Hooks(func(entry zapcore.Entry) error {
		if strings.Contains(entry.Message, "PFCP exchange is out") {
			once.Do(func() { close(deferred) })
		}
		return nil
	})).Sugar()
	smContext.SMLock.Unlock()

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-deferred:
		case <-stop:
			return
		}
		smContext.SMLock.Lock()
		smContext.RuleExchangeOut = false
		time.Sleep(3 * lockAcquireTimeout)
		smContext.SMLock.Unlock()
		// The node accepts the establishment once it is sent.
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			smContext.SMLock.Lock()
			if c := smContext.PFCPContext[nodeIP]; c.RemoteSEID == 0 {
				c.RemoteSEID = 4242
			}
			smContext.SMLock.Unlock()
		}
	}()
	restoreSessions(*context.NewNodeID(nodeIP), nodeIP, &restorationRun{})
	close(stop)
	<-stopped

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	if got := smContext.PFCPContext[nodeIP].RemoteSEID; got != 4242 {
		t.Errorf("the session has remote SEID %d after the run, want the one its new establishment was given", got)
	}
}

// A session that is not to be restored is not waited for, though its exchange never ended: one its
// subscriber replaced while the request was out gets no answer.
func TestASessionThatIsGoneIsNotDeferred(t *testing.T) {
	for name, gone := range map[string]func(*context.SMContext){
		"replaced":        func(sm *context.SMContext) { sm.LocalPurged.Store(true) },
		"released":        func(sm *context.SMContext) { sm.SMContextState = context.SmStateRelease },
		"release pending": func(sm *context.SMContext) { sm.NwReleasePending = true },
	} {
		t.Run(name, func(t *testing.T) {
			smContext := sessionOn(t, "imsi-208930000000175", 1, restarted)
			smContext.SMLock.Lock()
			smContext.RuleExchangeOut = true
			gone(smContext)
			smContext.SMLock.Unlock()
			if got := reissue(smContext, *context.NewNodeID(restarted), restarted); got != reissueSkipped {
				t.Errorf("the restoration's outcome is %d, want the session skipped", got)
			}
		})
	}
}

// unrestoredSessions is what the unrestored-sessions gauge reads for a node.
func unrestoredSessions(t *testing.T, nodeIP string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gathering the metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "smf_upf_unrestored_sessions" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetValue() == nodeIP {
					return metric.GetGauge().GetValue()
				}
			}
		}
	}
	t.Fatalf("no unrestored-sessions gauge for %s", nodeIP)
	return 0
}
