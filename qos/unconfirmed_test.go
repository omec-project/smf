// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// What the radio has not confirmed is not in force because the record says so: deciding it again is a
// change, until it is committed again.
func TestARepeatedDecisionRedrivesAnUnconfirmedFlow(t *testing.T) {
	data := committedVoiceSession(t)
	data.SmCtxtQosData.MarkUnconfirmed("2")

	update := BuildSmPolicyUpdate(data, voiceDecision(voiceGbr))
	if update.QosFlowUpdate.GetModified()["2"] == nil {
		t.Fatal("the repeated decision does not change the unconfirmed flow")
	}

	// Computing a revert applies the update to a copy, which must leave the session's marks alone.
	RevertOf(data, update)
	if !data.SmCtxtQosData.Unconfirmed["2"] {
		t.Error("computing a revert confirmed the flow")
	}

	if err := CommitSmPolicyDecision(data, update); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if !BuildSmPolicyUpdate(data, voiceDecision(voiceGbr)).ChangesNothing() {
		t.Error("the flow is still driven again after it was committed")
	}
}

func TestCheckRuleIDs(t *testing.T) {
	for _, tc := range []struct {
		ruleID  string
		qosRefs []string
		wantErr bool
	}{
		{"2", []string{"2"}, false},
		{"255", []string{"2"}, false},
		{"256", []string{"2"}, true},
		{"audio", []string{"2"}, true},
		{"audio", nil, false},
	} {
		rule := models.NewPccRule(tc.ruleID)
		rule.SetRefQosData(tc.qosRefs)
		update := &PolicyUpdate{PccRuleUpdate: GetPccRulesUpdate(map[string]*models.PccRule{tc.ruleID: rule}, nil)}
		if err := CheckRuleIDs(update); (err != nil) != tc.wantErr {
			t.Errorf("rule %q on QoS data %v: error = %v, want one: %v", tc.ruleID, tc.qosRefs, err, tc.wantErr)
		}
	}
	if err := CheckRuleIDs(nil); err != nil {
		t.Errorf("no update: %v", err)
	}
}
