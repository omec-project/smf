// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"testing"

	smf_context "github.com/omec-project/smf/context"
)

// A policy update leaves the session active, except one released while the update was carried out:
// the UE answered the Command that it has no such session.
func TestAPolicyUpdateDoesNotReactivateAReleasedSession(t *testing.T) {
	for state, want := range map[smf_context.SMContextState]smf_context.SMContextState{
		smf_context.SmStateActive:     smf_context.SmStateActive,
		smf_context.SmStatePfcpModify: smf_context.SmStateActive,
		smf_context.SmStateRelease:    smf_context.SmStateRelease,
	} {
		if got := stateAfterPolicyUpdate(&smf_context.SMContext{SMContextState: state}); got != want {
			t.Errorf("from %v: %v, want %v", state, got, want)
		}
	}
}
