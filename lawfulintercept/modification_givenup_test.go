// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	smfctx "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/lisequence"
	"github.com/omec-project/util/li/types"
	"github.com/wmnsk/go-pfcp/ie"
)

// countingModifier installs a session modifier that behaves as the send does, clearing the marker
// of every FAR it carries, and counts the modifications.
func countingModifier(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	sessionModifier = func(sc *smfctx.SMContext) error {
		n.Add(1)
		forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_CREATE })

		return nil
	}

	return &n
}

func reqOf(sc *smfctx.SMContext, duplicating bool) lisequence.Request {
	return lisequence.Request{SEID: sc.PFCPContext[trigNodeA].LocalSEID, NodeID: trigNodeA, Duplicating: duplicating}
}

// giveUp makes the element give up on req, by the route the given answer takes.
func giveUp(sub *subsystem, answer func()) {
	for range maxModificationAttempts {
		answer()
		sub.resends.Wait()
	}
}

func ccTaskFor(supi string) types.InterceptTask {
	return types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: supi}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}
}

// Each way a modification is not applied reaches the given-up state: a refusal, an answer that
// never came (the sweep), and a send that never left (send.go hands it over as unanswered).
func TestEveryRouteReachesTheGivenUpState(t *testing.T) {
	for name, route := range map[string]func(*subsystem, lisequence.Request){
		"refused":    func(_ *subsystem, req lisequence.Request) { ModificationAnswered(req, ie.CauseRequestRejected, true) },
		"unanswered": func(sub *subsystem, req lisequence.Request) { sub.sweepModifications([]lisequence.Request{req}) },
		"not sent":   func(_ *subsystem, req lisequence.Request) { ModificationAnswered(req, 0, false) },
	} {
		t.Run(name, func(t *testing.T) {
			sub, _, _ := outcomeFixture(t)
			countingModifier(t)
			sc := duplicatingSession(t)
			req := reqOf(sc, true)

			giveUp(sub, func() { route(sub, req) })

			if !sub.givenUp(req) {
				t.Errorf("after %d %s answers the modification is not given up on", maxModificationAttempts, name)
			}
		})
	}
}

// A modification that applies ends the given-up state and the fault it recorded.
func TestAnAppliedModificationEndsTheGivenUpState(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)
	giveUp(sub, func() { ModificationAnswered(req, 0, false) })

	ModificationAnswered(req, ie.CauseRequestAccepted, true)
	sub.resends.Wait()

	if sub.givenUp(req) {
		t.Error("an applied modification left the given-up state")
	}
	sub.modMu.Lock()
	n := len(sub.modFailed)
	sub.modMu.Unlock()
	if n != 0 {
		t.Errorf("%d recorded failures after a modification applied", n)
	}
}

// A withdrawal refused at a UPF already given up on is reported, though it is not retried: no
// warrant covers the session once withdrawn, so no task fault can carry it, and duplication may
// be continuing without authority.
func TestAWithdrawalRefusedAfterAGivenUpActivationIsReported(t *testing.T) {
	sub, admf, _ := outcomeFixture(t)
	countingModifier(t)
	sc := duplicatingSession(t)
	giveUp(sub, func() { ModificationAnswered(reqOf(sc, true), ie.CauseRequestRejected, true) })

	ModificationAnswered(reqOf(sc, false), ie.CauseRequestRejected, true)
	sub.resends.Wait()

	if got := admf.await(t, "taskingWithdrawalFailed"); !strings.Contains(strings.Join(got, "\n"), "taskingWithdrawalFailed") {
		t.Errorf("the refused withdrawal was not reported:\n%s", strings.Join(got, "\n"))
	}
}

// A modification given up on is sent again on a timer, at most once a minute, so a UPF that
// recovers without restarting gets the owed FARs and the fault clears.
func TestAGivenUpModificationIsRetriedOnATimer(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	sent := countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)
	giveUp(sub, func() { ModificationAnswered(req, ie.CauseRequestRejected, true) })
	before := sent.Load()

	sub.retryGivenUp(time.Now().Add(givenUpRetryInterval / 2))
	sub.resends.Wait()
	if n := sent.Load() - before; n != 0 {
		t.Fatalf("retried %d times within a minute of giving up", n)
	}

	sub.retryGivenUp(time.Now().Add(givenUpRetryInterval + time.Second))
	sub.resends.Wait()
	if n := sent.Load() - before; n != 1 {
		t.Fatalf("retried %d times a minute after giving up, want once", n)
	}

	ModificationAnswered(req, ie.CauseRequestAccepted, true)
	if sub.givenUp(req) {
		t.Error("the retry applied and the given-up state remained")
	}
}

// A change to the warrants covering a session re-derives its duplication, and what was given up on
// under the earlier tasking is forgotten: the pass's modification is a new one, retried in full,
// and a later warrant does not inherit the earlier fault.
func TestAWarrantChangeForgetsTheGivenUpState(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)
	giveUp(sub, func() { ModificationAnswered(req, ie.CauseRequestRejected, true) })

	task := ccTaskFor("262019876543210")
	if !sub.store.Activate(task) {
		t.Fatal("activating the warrant")
	}
	sub.reportStartOfInterception(task, nil)
	sub.scans.Wait()

	if sub.givenUp(req) {
		t.Error("a new warrant covering the session inherited the given-up state")
	}
}

// A re-send that finds nothing to send forgets its attempts: they belong to a modification that
// another path has sent.
func TestAResendThatFindsNothingForgetsItsAttempts(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)
	sub.attemptsFor(req)

	// Still owed: another path will send it.
	sc.SMLock.Lock()
	forEachForwardingFAR(sc, func(far *smfctx.FAR) { far.State = smfctx.RULE_UPDATE })
	sc.SMLock.Unlock()
	sub.resend(req)

	sub.modMu.Lock()
	n := sub.modAttempts[keyOf(req)]
	sub.modMu.Unlock()
	if n != 0 {
		t.Errorf("%d attempts still counted after a re-send that sent nothing", n)
	}
}

// A session whose PFCP session is being deleted while a retry waits is the release's: the retry
// sends nothing and reports nothing, and a give-up leaves nothing owed on it.
func TestARetryForASessionBeingReleasedIsDropped(t *testing.T) {
	sub, admf, _ := outcomeFixture(t)
	sent := countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)

	duringRetryWait = func(lisequence.Request) {
		sc.SMLock.Lock()
		sc.SMContextState = smfctx.SmStatePfcpRelease
		sc.SMLock.Unlock()
	}
	t.Cleanup(func() { duringRetryWait = nil })

	ModificationAnswered(req, ie.CauseRequestRejected, true)
	sub.resends.Wait()

	if n := sent.Load(); n != 0 {
		t.Errorf("the retry sent %d modifications for a session being released", n)
	}
	if got := admf.received(); len(got) != 0 {
		t.Errorf("the dropped retry was reported:\n%s", strings.Join(got, "\n"))
	}

	sub.noteModificationFailed(req, notAppliedDetail(req))
	sub.leaveForTheNextPass(req)
	sc.SMLock.Lock()
	owed := farUpdateOwed(sc)
	sc.SMLock.Unlock()
	if owed {
		t.Error("a give-up left FARs owed on a session being released")
	}
}

// A give-up's marking that runs after a modification applied marks nothing: there is nothing owed.
// (One that runs after a warrant change finds nothing to mark either, but because the warrant
// change marked and sent the FARs itself; see TestAWarrantChangeAheadOfAGiveUpsMarkingSendsTheFARs.)
func TestALateGiveUpMarksNothingThatApplied(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)

	sub.noteModificationFailed(req, notAppliedDetail(req))
	ModificationAnswered(req, ie.CauseRequestAccepted, true)
	sub.leaveForTheNextPass(req)

	sc.SMLock.Lock()
	owed := farUpdateOwed(sc)
	sc.SMLock.Unlock()
	if owed {
		t.Error("a give-up marked FARs owed after a modification for them applied")
	}
}

// A warrant change that reaches a session between a give-up and the give-up's marking, which runs
// on its own goroutine, sends the FARs the give-up left. The warrant change forgets the given-up
// state, so the marking that runs after it does nothing; and it finds the session's duplication
// unchanged, so unless the FARs are marked owed before the state goes, nothing sends them and the
// duplication the UPF never applied is owed by nobody. The interleaving is the test's: the give-up's
// synchronous half, the warrant change, then the marking.
func TestAWarrantChangeAheadOfAGiveUpsMarkingSendsTheFARs(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	sent := countingModifier(t)
	sc := duplicatingSession(t)
	req := reqOf(sc, true)

	sub.noteModificationFailed(req, notAppliedDetail(req))

	task := ccTaskFor("262019876543210")
	if !sub.store.Activate(task) {
		t.Fatal("activating the warrant")
	}
	sub.reportStartOfInterception(task, nil)
	sub.scans.Wait()

	sub.leaveForTheNextPass(req)

	sc.SMLock.Lock()
	owed := farUpdateOwed(sc)
	sc.SMLock.Unlock()
	if n := sent.Load(); n != 1 && !owed {
		t.Errorf("the warrant change sent %d modifications and left nothing owed: the duplication "+
			"the given-up modification did not apply is sent by nobody", n)
	}
}

// Each LI pass sends a session's owed FARs even where it changes nothing itself: the restore, the
// withdrawal's scan, and the modification's scan of the sessions the previous task covered.
func TestEveryLIPassSendsOwedFARs(t *testing.T) {
	owe := func(sc *smfctx.SMContext, dupl bool) {
		sc.SMLock.Lock()
		forEachForwardingFAR(sc, func(far *smfctx.FAR) {
			far.ApplyAction.Dupl = dupl
			far.State = smfctx.RULE_UPDATE
		})
		sc.SMLock.Unlock()
	}

	t.Run("restore", func(t *testing.T) {
		sub, _, _ := outcomeFixture(t)
		sent := countingModifier(t)
		sc := duplicatingSession(t)
		sub.store.Activate(ccTaskFor("262019876543210"))
		owe(sc, true)

		sub.applyToRestored(sc, time.Now())

		if n := sent.Load(); n != 1 {
			t.Errorf("the restore sent %d modifications for owed FARs, want 1", n)
		}
	})

	t.Run("withdrawal", func(t *testing.T) {
		sub, _, _ := outcomeFixture(t)
		sent := countingModifier(t)
		sc := duplicatingSession(t)
		owe(sc, false)

		sub.reportDeactivation(ccTaskFor("262019876543210"))
		sub.scans.Wait()

		if n := sent.Load(); n != 1 {
			t.Errorf("the withdrawal's scan sent %d modifications for owed FARs, want 1", n)
		}
	})

	t.Run("modification", func(t *testing.T) {
		sub, _, _ := outcomeFixture(t)
		sent := countingModifier(t)
		sc := duplicatingSession(t)
		owe(sc, false)
		prev := ccTaskFor("262019876543210")
		next := ccTaskFor("262019876543299")
		sub.store.Activate(next)

		sub.modifyInterception(prev, next)
		sub.scans.Wait()

		if n := sent.Load(); n != 1 {
			t.Errorf("the modification's scan sent %d modifications for owed FARs, want 1", n)
		}
	})
}

// A subsystem that is no longer the active one stops sweeping: what it would sweep and send again
// belongs to the active one. Left running, the sweep of a subsystem an earlier initialisation
// started went on re-sending its given-up modifications.
func TestASweepStopsWhenItsSubsystemIsReplaced(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	active.Store(&subsystem{})

	done := make(chan struct{})
	go func() {
		sub.watchModificationsEvery(time.Millisecond, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep of a replaced subsystem is still running")
	}
}
