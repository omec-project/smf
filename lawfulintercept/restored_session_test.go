// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"testing"

	smfctx "github.com/omec-project/smf/context"
	"github.com/omec-project/util/li/types"
)

// After a restart of this element a session is in the pool only once a request names it, so a
// warrant provisioned before then has a scan that finds nothing for its target. The session that
// comes back must still be duplicated and triggered: otherwise its content is not intercepted for
// the rest of the session, under a warrant this element acknowledged, and nothing says so.
func TestASessionRestoredAfterItsWarrantIsIntercepted(t *testing.T) {
	poi := newFakePOI(t)
	sub := triggerSubsystem(t, poi)
	active.Store(sub)
	t.Cleanup(func() { active.Store(nil) })

	// The warrant arrives while the session is only in the datastore: its scan finds nothing.
	if !sub.store.Activate(types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}) {
		t.Fatal("activating the warrant")
	}

	// The session comes back, with no duplication: it is not stored.
	sc := sessionServedBy(testSUPI, trigNodeA)
	far := onlyFAR(t, sc)
	far.ApplyAction.Forw = true

	SessionRestored(sc)
	sub.scans.Wait()

	awaitMessages(t, poi, "ActivateTaskRequest", 1)
	sc.SMLock.Lock()
	dupl := far.ApplyAction.Dupl
	sc.SMLock.Unlock()
	if !dupl {
		t.Error("the restored session's forwarding FAR does not duplicate under the warrant that covers it")
	}
}

// A restored session that is being released is the release's, as it is for a scan.
func TestASessionRestoredForItsReleaseIsLeftAlone(t *testing.T) {
	poi := newFakePOI(t)
	sub := triggerSubsystem(t, poi)
	active.Store(sub)
	t.Cleanup(func() { active.Store(nil) })

	if !sub.store.Activate(types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}) {
		t.Fatal("activating the warrant")
	}

	for _, state := range []smfctx.SMContextState{smfctx.SmStateRelease, smfctx.SmStatePfcpRelease} {
		sc := sessionServedBy(testSUPI, trigNodeA)
		far := onlyFAR(t, sc)
		far.ApplyAction.Forw = true
		sc.SMContextState = state

		SessionRestored(sc)
		sub.scans.Wait()

		if far.ApplyAction.Dupl {
			t.Errorf("a restored session in state %v was set to duplicate", state)
		}
	}
	if n := len(poi.elements("ActivateTaskRequest", "SEID")); n != 0 {
		t.Errorf("%d triggers were installed for restored sessions being released", n)
	}
}

// onlyFAR returns the one FAR sessionServedBy gives a session.
func onlyFAR(t *testing.T, sc *smfctx.SMContext) *smfctx.FAR {
	t.Helper()
	for _, dp := range sc.Tunnel.DataPathPool {
		for _, pdr := range dp.FirstDPNode.UpLinkTunnel.PDR {
			return pdr.FAR
		}
	}
	t.Fatal("the session has no FAR")

	return nil
}
