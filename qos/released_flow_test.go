// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// releasedVoiceSession is a session whose voice rule was deleted: its flow is released, and its QoS data,
// which the PCF did not delete, is still on the record.
func releasedVoiceSession(t *testing.T) *SmCtxtPolicyData {
	t.Helper()

	data := committedVoiceSession(t)
	deletion := &models.SmPolicyDecision{PccRules: map[string]*models.PccRule{"2": nil}}
	update := BuildSmPolicyUpdate(data, deletion)
	if update.OrphanedFlows["2"] == nil {
		t.Fatal("deleting the only rule of flow 2 does not release it")
	}
	if err := CommitSmPolicyDecision(data, update); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if data.SmCtxtQosData.QosData["2"] == nil {
		t.Fatal("the QoS data went with the rule")
	}

	return data
}

// A rule that uses a released flow again needs the flow created: with the same QoS data, with changed
// data, and with none, as a PCF need not repeat data it has not deleted (TS 29.512 clause 4.2.6.2.1).
func TestAReleasedFlowIsCreatedWhenARuleUsesItAgain(t *testing.T) {
	withoutQosData := voiceDecision(voiceGbr)
	withoutQosData.QosDecs = nil

	for name, decision := range map[string]*models.SmPolicyDecision{
		"the same QoS data":    voiceDecision(voiceGbr),
		"changed QoS data":     voiceDecision("256 Kbps"),
		"QoS data left unsaid": withoutQosData,
	} {
		t.Run(name, func(t *testing.T) {
			data := releasedVoiceSession(t)
			update := BuildSmPolicyUpdate(data, decision)

			if update.QosFlowUpdate.GetAdded()["2"] == nil || len(update.QosFlowUpdate.GetModified()) != 0 {
				t.Fatalf("added %v, modified %v; want flow 2 created", update.QosFlowUpdate.GetAdded(), update.QosFlowUpdate.GetModified())
			}
			if rules := BuildQosRulesPDUMod(update); len(rules) != 1 || rules[0].QFI != 2 {
				t.Errorf("QoS rules for the UE = %+v, want one on flow 2", rules)
			}

			// A revert computed from the update leaves the session's own record of the flow alone.
			RevertOf(data, update)
			if !data.SmCtxtQosData.Released["2"] {
				t.Error("computing a revert marked the flow as created")
			}

			if err := CommitSmPolicyDecision(data, update); err != nil {
				t.Fatalf("commit failed: %v", err)
			}
			if !BuildSmPolicyUpdate(data, decision).ChangesNothing() {
				t.Error("the flow is created again after it was committed")
			}
		})
	}
}

// The PCF deleting the QoS data of a flow that is gone already only changes the record.
func TestDeletingTheQosDataOfAReleasedFlowIsNotSignalled(t *testing.T) {
	data := releasedVoiceSession(t)
	update := BuildSmPolicyUpdate(data, &models.SmPolicyDecision{QosDecs: &map[string]*models.QosData{"2": nil}})

	if !update.ChangesNothing() {
		t.Error("the UE or the radio would be told to delete a flow it does not have")
	}
	if err := CommitSmPolicyDecision(data, update); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if data.SmCtxtQosData.QosData["2"] != nil || data.SmCtxtQosData.Released["2"] {
		t.Error("the deleted QoS data is still on the record")
	}
}

// The PCF changing the QoS data of a flow that is gone, with no rule on it, creates no flow.
func TestChangingTheQosDataOfAReleasedFlowIsNotSignalled(t *testing.T) {
	data := releasedVoiceSession(t)
	changed := voiceDecision("256 Kbps")
	changed.PccRules = nil
	update := BuildSmPolicyUpdate(data, changed)

	if !update.ChangesNothing() {
		t.Error("the UE and the radio would be told of a flow without a rule")
	}
	if err := CommitSmPolicyDecision(data, update); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if got := data.SmCtxtQosData.QosData["2"].GetGbrUl(); got != "256 Kbps" || !data.SmCtxtQosData.Released["2"] {
		t.Errorf("recorded rate %q, released %v; want the new rate, released", got, data.SmCtxtQosData.Released["2"])
	}
}

// The radio refusing a released flow that a rule uses again leaves its QoS data as it was decided, with
// the flow released, whichever of the two answers comes first: a later rule can refer to it alone.
func TestARefusedReactivationKeepsTheQosData(t *testing.T) {
	ruleOnly := voiceDecision(voiceGbr)
	ruleOnly.QosDecs = nil

	for name, tc := range map[string]struct {
		decision *models.SmPolicyDecision
		wantRate string
	}{
		"the same QoS data":    {voiceDecision(voiceGbr), voiceGbr},
		"changed QoS data":     {voiceDecision("256 Kbps"), "256 Kbps"},
		"QoS data left unsaid": {ruleOnly, voiceGbr},
	} {
		for _, ueFirst := range []bool{false, true} {
			t.Run(name+map[bool]string{false: ", radio first", true: ", UE first"}[ueFirst], func(t *testing.T) {
				data := releasedVoiceSession(t)
				update := BuildSmPolicyUpdate(data, tc.decision)
				commit := func(update *PolicyUpdate) {
					if err := CommitSmPolicyDecision(data, update); err != nil {
						t.Fatalf("commit failed: %v", err)
					}
				}

				var corrective *PolicyUpdate
				if ueFirst {
					commit(update)
					corrective = update.RemoveFlows(map[uint8]bool{2: true})
				} else {
					corrective = update.RemoveFlows(map[uint8]bool{2: true})
					commit(update)
				}
				if content := BuildAuthorizedQosFlowDescriptions(corrective).Content; !bytes.Contains(content, []byte{2, QFDOpDelete}) {
					t.Errorf("flow descriptions % x do not delete flow 2", content)
				}
				commit(corrective)

				if rate := data.SmCtxtQosData.QosData["2"].GetGbrUl(); rate != tc.wantRate || !data.SmCtxtQosData.Released["2"] {
					t.Errorf("recorded rate %q, released %v; want %q, released", rate, data.SmCtxtQosData.Released["2"], tc.wantRate)
				}
				if data.SmCtxtPccRules.PccRules["2"] != nil {
					t.Error("the refused rule is on the record")
				}
				if BuildSmPolicyUpdate(data, ruleOnly).QosFlowUpdate.GetAdded()["2"] == nil {
					t.Error("a rule that refers to the QoS data again does not create the flow")
				}
			})
		}
	}
}

// A flow left without a rule is released whatever else the decision carries.
func TestAFlowWithoutARuleIsReleasedInAMixedDecision(t *testing.T) {
	ruleOn := func(ruleID, qosID string) *models.PccRule {
		rule := models.NewPccRule(ruleID)
		rule.SetRefQosData([]string{qosID})
		return rule
	}
	faster := func(id string) *models.QosData {
		qosData := models.NewQosData(id)
		qosData.SetMaxbrDl("2 Mbps")
		return qosData
	}

	for _, tc := range []struct {
		name         string
		rules        map[string]*models.PccRule
		qosDecs      map[string]*models.QosData
		orphaned     []string
		modified     []string
		recordedRate string // of QoS data 2
		gone         bool   // QoS data 2
	}{
		{"another flow changed", map[string]*models.PccRule{"2": nil}, map[string]*models.QosData{"3": faster("3")}, []string{"2"}, []string{"3"}, "", false},
		{"its own data changed", map[string]*models.PccRule{"2": nil}, map[string]*models.QosData{"2": faster("2")}, []string{"2"}, nil, "2 Mbps", false},
		{"its data deleted", map[string]*models.PccRule{"2": nil}, map[string]*models.QosData{"2": nil}, nil, nil, "", true},
		{"its rule moved", map[string]*models.PccRule{"2": ruleOn("2", "3")}, nil, []string{"2"}, nil, "", false},
		{"another rule put on it", map[string]*models.PccRule{"2": nil, "4": ruleOn("4", "2")}, map[string]*models.QosData{"3": faster("3")}, nil, []string{"3"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data SmCtxtPolicyData
			data.Initialize()
			for _, id := range []string{"2", "3"} {
				data.SmCtxtPccRules.PccRules[id] = ruleOn(id, id)
				data.SmCtxtQosData.QosData[id] = models.NewQosData(id)
			}
			decision := &models.SmPolicyDecision{PccRules: tc.rules}
			decision.SetQosDecs(tc.qosDecs)
			update := BuildSmPolicyUpdate(&data, decision)

			if got := slices.Sorted(maps.Keys(update.OrphanedFlows)); !slices.Equal(got, tc.orphaned) {
				t.Errorf("orphaned flows = %v, want %v", got, tc.orphaned)
			}
			if got := slices.Sorted(maps.Keys(update.QosFlowUpdate.GetModified())); !slices.Equal(got, tc.modified) {
				t.Errorf("modified flows = %v, want %v", got, tc.modified)
			}
			deletes := bytes.Count(BuildAuthorizedQosFlowDescriptions(update).Content, []byte{2, QFDOpDelete})
			if want := len(tc.orphaned) + map[bool]int{true: 1}[tc.gone]; deletes != want {
				t.Errorf("the UE is told %d times to delete flow 2, want %d", deletes, want)
			}

			if err := CommitSmPolicyDecision(&data, update); err != nil {
				t.Fatalf("commit failed: %v", err)
			}
			if released := data.SmCtxtQosData.Released["2"]; released != (len(tc.orphaned) > 0) {
				t.Errorf("flow 2 released = %v", released)
			}
			if flow := data.SmCtxtQosData.QosData["2"]; (flow == nil) != tc.gone || flow.GetMaxbrDl() != tc.recordedRate {
				t.Errorf("QoS data 2 on the record = %+v", flow)
			}
		})
	}
}
