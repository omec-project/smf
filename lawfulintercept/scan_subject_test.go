// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"testing"

	smfctx "github.com/omec-project/smf/context"
	"github.com/omec-project/util/li/store"
	"github.com/omec-project/util/li/types"
)

// TestARetargetMidScanStopsDeliveringForThePreviousSubject is the subject half of
// "product is delivered only under authority that still names the subject".
//
// The scan re-reads the task before every record, which establishes that the warrant still
// exists and — since the record is built from what the store now holds — which products it
// wants and where its product goes. It did not establish that the warrant still names *this*
// subject. So a ModifyTask that retargets a warrant mid-scan left the remaining sessions
// producing records about the previous subject, delivered under the warrant's own identifier
// to the new subject's agency: well-formed, correctly attributed, and about somebody the
// warrant no longer covers.
//
// Driven through the deterministic seam rather than by racing an X1 request against the
// scan: the window between one record and the next is a few instructions wide.
func TestARetargetMidScanStopsDeliveringForThePreviousSubject(t *testing.T) {
	const (
		subject    = "262019876543210"
		retargeted = "262010000000001"
	)

	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: subject}},
		Products: []types.ProductType{types.ProductIRI},
		State:    types.TaskActive,
	}

	// Three sessions of the one subject, so there are records after the first.
	sub, st, snd := scanFixture(t, task, 3)

	// Between the first record and the second, the ADMF retargets the warrant. From that
	// point the task names a different subject, and every remaining session belongs to the
	// previous one.
	retarget := task
	retarget.Targets = []types.TargetIdentifier{{Type: types.TargetSUPI, Value: retargeted}}

	beforeScanRecord = func() {
		// Activate over a held XID is how a modification reaches the store — the same
		// path x1's ModifyTask takes.
		if !st.Activate(retarget) {
			t.Error("re-activating the retargeted task failed")
		}
		// Once: the remaining sessions must all be refused, not just the next one.
		beforeScanRecord = nil
	}
	t.Cleanup(func() { beforeScanRecord = nil })

	sub.reportStartOfInterception(task, nil)
	sub.scans.Wait()

	// At most the one record that went out before the retarget. Anything more is a record
	// about the previous subject delivered under a warrant that has been retargeted.
	if n := snd.count(); n > 1 {
		t.Errorf("the scan delivered %d records for a subject the warrant no longer names, want at "+
			"most 1 (the one already in flight when it was retargeted): each is a well-formed "+
			"record about the wrong person, sent to the new subject's agency under the warrant's "+
			"own identifier", n)
	}
}

// TestAScanStillDeliversWhileTheSubjectIsNamed keeps the check from becoming a scan that
// delivers nothing: a warrant whose targets do not move produces a record for every session
// it covers.
func TestAScanStillDeliversWhileTheSubjectIsNamed(t *testing.T) {
	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductIRI},
		State:    types.TaskActive,
	}

	sub, _, snd := scanFixture(t, task, 3)

	sub.reportStartOfInterception(task, nil)
	sub.scans.Wait()

	if n := snd.count(); n != 3 {
		t.Errorf("the scan delivered %d records for three covered sessions, want 3", n)
	}
}

// TestAScanSkipsASessionThatEndedAfterItWasMatched: the scan matches sessions in one pass and
// acts on them in another, and a session can end in between. A restoration's release leaves the
// session's tunnel in place, so nothing downstream notices: the scan would emit a record for a
// session already reported released, and could claim a trigger nothing withdraws again.
func TestAScanSkipsASessionThatEndedAfterItWasMatched(t *testing.T) {
	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductIRI},
		State:    types.TaskActive,
	}

	// SmStateRelease as markReleasedAndBuild ends a session; SmStatePfcpRelease as an N4-timeout
	// release does, which untasks the session and then waits for the deletion with the lock free.
	for _, state := range []smfctx.SMContextState{smfctx.SmStateRelease, smfctx.SmStatePfcpRelease} {
		t.Run(state.String(), func(t *testing.T) {
			sub, _, snd := scanFixture(t, task, 3)

			// After the first record, every matched session ends: the state changes under the
			// lock, and the tunnel stays.
			beforeScanRecord = func() {
				smfctx.RangeSMContexts(func(sc *smfctx.SMContext) bool {
					sc.SMLock.Lock()
					sc.SMContextState = state
					sc.SMLock.Unlock()

					return true
				})
				beforeScanRecord = nil
			}
			t.Cleanup(func() { beforeScanRecord = nil })

			sub.reportStartOfInterception(task, nil)
			sub.scans.Wait()

			if n := snd.count(); n > 1 {
				t.Errorf("the scan delivered %d records, want at most 1 (the one before the sessions "+
					"ended): each later one reports interception starting on a session already released", n)
			}
		})
	}
}

// A session whose user-plane revert failed is marked SmStatePfcpRelease and stays up, so it is
// not ended: its traffic still flows, and a warrant covering it still applies.
func TestASessionWhoseRevertFailedIsNotEnded(t *testing.T) {
	for _, c := range []struct {
		state        smfctx.SMContextState
		revertFailed bool
		want         bool
	}{
		{smfctx.SmStateActive, false, false},
		{smfctx.SmStateRelease, false, true},
		{smfctx.SmStatePfcpRelease, false, true},
		{smfctx.SmStatePfcpRelease, true, false},
	} {
		sc := &smfctx.SMContext{SMContextState: c.state, RevertFailed: c.revertFailed}
		if got := ended(sc); got != c.want {
			t.Errorf("ended(state %v, revert failed %v) = %v, want %v", c.state, c.revertFailed, got, c.want)
		}
	}
}

// TestAWarrantChangedWhileTheScanWaitsForTheSessionIsReadAgain: a subscriber's own procedure can
// hold the session's lock for seconds, and the scan waits for it. A withdrawal or a retarget that
// lands in that wait must be what the scan acts on once it holds the lock: read before the wait,
// the warrant authorised a record and a trigger for a session it no longer covered,
// or no longer existed to cover. The change is made at the seam just before the lock is taken,
// and the scan's own work — what reportStartOfInterception builds and changes — must not run.
func TestAWarrantChangedWhileTheScanWaitsForTheSessionIsReadAgain(t *testing.T) {
	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductIRI},
		State:    types.TaskActive,
	}
	retarget := task
	retarget.Targets = []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262010000000001"}}

	for _, tc := range []struct {
		name   string
		change func(st *store.Store)
	}{
		{"withdrawn", func(st *store.Store) { st.Deactivate(task.XID) }},
		{"retargeted", func(st *store.Store) { st.Activate(retarget) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub, st, snd := scanFixture(t, task, 1)

			beforeScanLock = func() {
				tc.change(st)
				beforeScanLock = nil
			}
			t.Cleanup(func() { beforeScanLock = nil })

			var acted int
			sub.scanSessions(task, func(*smfctx.SMContext) any {
				acted++

				return nil
			})
			sub.scans.Wait()

			if acted != 0 {
				t.Errorf("the scan acted on the session under a warrant %s while it waited for the "+
					"session's lock", tc.name)
			}
			if n := snd.count(); n != 0 {
				t.Errorf("the scan delivered %d records under a warrant %s while it waited", n, tc.name)
			}
		})
	}
}
