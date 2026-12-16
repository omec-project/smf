// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// changeRefused is the report of a change to rule 5 the radio refused: the rule stays as it was.
const changeRefused = "ACTIVE RES_ALLO_FAIL [5]"

// captureRuleReports replaces the send to the PCF, and gives each report as "status failure-code rules".
func captureRuleReports(t *testing.T) *[]string {
	t.Helper()

	original := sendRuleReports
	t.Cleanup(func() { sendRuleReports = original })

	var sent []string
	sendRuleReports = func(_ *smf_context.SMContext, reports []models.RuleReport) {
		for _, report := range reports {
			sent = append(sent, fmt.Sprintf("%s %s %v", report.GetRuleStatus(), report.GetFailureCode(), report.GetPccRuleIds()))
		}
	}

	return &sent
}

func ruleOn(ruleID, qosID string) *models.PccRule {
	rule := models.NewPccRule(ruleID)
	rule.SetRefQosData([]string{qosID})
	return rule
}

// callSession is a session with a call being set up: rule 2 on flow 2 and rule 3 on flow 3 are added,
// beside an established rule 5 on flow 5, whose rate changes. The PCF asks to be told of the
// allocation of rules 2 and 3.
func callSession(t *testing.T) *smf_context.SMContext {
	t.Helper()

	// The correction a refusal starts is not under test, and queued it would outlive the test.
	originalQueue, originalRestore := queueSessionTask, restoreUserPlaneAsync
	t.Cleanup(func() { queueSessionTask, restoreUserPlaneAsync = originalQueue, originalRestore })
	queueSessionTask = func(*smf_context.SMContext, func()) {}
	restoreUserPlaneAsync = func(*smf_context.SMContext, *qos.PolicyUpdate) {}

	smContext := modifyingCommittableSmContext(t)
	smContext.SmPolicyData.SmCtxtPccRules.PccRules["5"] = ruleOn("5", "5")
	smContext.SmPolicyData.SmCtxtQosData.QosData["5"] = models.NewQosData("5")

	changed := models.NewQosData("5")
	changed.SetMaxbrDl("2 Mbps")
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"2": ruleOn("2", "2"), "3": ruleOn("3", "3")})
	decision.SetQosDecs(map[string]*models.QosData{"2": models.NewQosData("2"), "3": models.NewQosData("3"), "5": changed})
	decision.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"2", "3"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

	return smContext
}

// The outcome is the same whichever of the two answers comes first, and is reported once, at the later.
func TestModificationOutcomeIsReportedWhenBothHaveAnswered(t *testing.T) {
	for _, tc := range []struct {
		name              string
		accepted, refused []int64
		want              []string
	}{
		{"all allocated", []int64{2, 3, 5}, nil, []string{"ACTIVE  [2 3]"}},
		{"one added flow refused", []int64{2, 5}, []int64{3}, []string{"ACTIVE  [2]", "INACTIVE RES_ALLO_FAIL [3]"}},
		{"a change refused", []int64{2, 3}, []int64{5}, []string{"ACTIVE  [2 3]", changeRefused}},
		{"all refused", nil, []int64{2, 3, 5}, []string{"INACTIVE RES_ALLO_FAIL [2 3]", changeRefused}},
	} {
		for _, ueFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, UE first %v", tc.name, ueFirst), func(t *testing.T) {
				sent := captureRuleReports(t)
				smContext := callSession(t)
				radio := func() { deliverModifyResponse(t, smContext, craftModifyResponseTransfer(t, tc.accepted, tc.refused)) }
				ue := func() { deliverModificationComplete(t, smContext) }

				first, second := radio, ue
				if ueFirst {
					first, second = ue, radio
				}
				first()
				if len(*sent) != 0 {
					t.Fatalf("reported %v after one answer of two", *sent)
				}
				second()

				if !slices.Equal(*sent, tc.want) {
					t.Errorf("reports = %q, want %q", *sent, tc.want)
				}
			})
		}
	}
}

// A modification the radio refuses outright applied nothing.
func TestAnAbandonedModificationIsReportedAsFailed(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := callSession(t)

	deliverModifyFailure(t, smContext)

	want := []string{"INACTIVE RES_ALLO_FAIL [2 3]", changeRefused}
	if !slices.Equal(*sent, want) {
		t.Errorf("reports = %q, want %q", *sent, want)
	}
}

// A user plane that does not take the modification is the SMF's or the UPF's failure, not the access
// network's.
func TestAnUnprogrammedModificationIsReportedAsFailed(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := withTunnel(callSession(t))
	update := smContext.SmPolicyUpdates[0]
	smContext.SmPolicyUpdates = nil
	smContext.ChangeState(smf_context.SmStateActive)

	original := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = original })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error { return fmt.Errorf("no answer") }

	if err := ApplyModification(smContext, update); err == nil {
		t.Fatal("the modification did not fail")
	}

	want := []string{"INACTIVE NF_MAL [2 3]", "ACTIVE NF_MAL [5]"}
	if !slices.Equal(*sent, want) {
		t.Errorf("reports = %q, want %q", *sent, want)
	}
}

// The PCF did not ask, so success is not reported; nor is anything about a correction, whose rules
// were already reported when the radio refused them.
func TestOutcomesNotOwedAreNotReported(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := callSession(t)
	update := smContext.SmPolicyUpdates[0]

	reportAbandonedLocked(smContext, &qos.PolicyUpdate{PccRuleUpdate: update.PccRuleUpdate, Corrective: true}, models.FAILURECODE_NF_MAL)
	reportAbandonedLocked(smContext, nil, models.FAILURECODE_NF_MAL)
	update.SmPolicyDecision.SetLastReqRuleData(nil)
	reportAnsweredLocked(smContext, update, radioAnswer{})

	if len(*sent) != 0 {
		t.Errorf("reports = %q, want none", *sent)
	}
}

// heldCallDecision closes the downlink gate of rule 5, and changes nothing else.
func heldCallDecision() *models.SmPolicyDecision {
	held := models.NewTrafficControlData("5")
	held.SetFlowStatus(models.FLOWSTATUS_ENABLED_UPLINK)
	decision := models.NewSmPolicyDecision()
	decision.SetTraffContDecs(map[string]*models.TrafficControlData{"5": held})
	return decision
}

// Changing the traffic control data a rule refers to modifies the rule (TS 29.512 clause 4.2.6.2.1), so
// a call the SMF could not put on hold is reported.
func TestAFailedGateChangeIsReported(t *testing.T) {
	for _, ueFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("UE first %v", ueFirst), func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := callSession(t)
			smContext.SmPolicyData.SmCtxtPccRules.PccRules["5"].SetRefTcData([]string{"5"})
			smContext.SmPolicyData.SmCtxtTCData.TrafficControlData["5"] = models.NewTrafficControlData("5")
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, heldCallDecision())}

			if ueFirst {
				deliverModificationComplete(t, smContext)
			}
			deliverModifyFailure(t, smContext)

			if want := []string{changeRefused}; !slices.Equal(*sent, want) {
				t.Errorf("reports = %q, want %q", *sent, want)
			}
		})
	}
}

// A change the radio refused is not in force for being on the record. Decided again, it is asked of the
// radio again and not reported as allocated; a decision that only asks about the rule gets no success.
func TestARefusedChangeIsNotLaterReportedAsAllocated(t *testing.T) {
	for _, ueFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("UE first %v", ueFirst), func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := callSession(t)
			changed := smContext.SmPolicyUpdates[0].SmPolicyDecision.GetQosDecs()["5"]
			radio := func() { deliverModifyResponse(t, smContext, craftModifyResponseTransfer(t, []int64{2, 3}, []int64{5})) }
			if ueFirst {
				deliverModificationComplete(t, smContext)
				radio()
			} else {
				radio()
				deliverModificationComplete(t, smContext)
			}
			*sent = nil

			asking := models.NewSmPolicyDecision()
			asking.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
				[]string{"5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
			reportAnsweredLocked(smContext, qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, asking), radioAnswer{committed: true})
			if len(*sent) != 0 {
				t.Errorf("reports = %q for a change the radio refused, want none", *sent)
			}

			asking.SetQosDecs(map[string]*models.QosData{"5": changed})
			if qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, asking).ChangesNothing() {
				t.Error("the refused change, decided again, would not be asked of the radio")
			}
		})
	}
}

// A rule added on a flow the session already has adds no flow to refuse. When the radio refuses the
// whole modification it goes all the same, whichever answer comes first.
func TestARuleOnAnEstablishedFlowGoesWithARefusedModification(t *testing.T) {
	for _, ueFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("UE first %v", ueFirst), func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := callSession(t)
			decision := models.NewSmPolicyDecision()
			decision.SetPccRules(map[string]*models.PccRule{"6": ruleOn("6", "5")})
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

			var corrective *qos.PolicyUpdate
			original := applyModification
			t.Cleanup(func() { applyModification = original })
			applyModification = func(_ *smf_context.SMContext, u *qos.PolicyUpdate) error {
				corrective = u
				return nil
			}
			queueSessionTask = func(_ *smf_context.SMContext, task func()) { task() }

			if ueFirst {
				deliverModificationComplete(t, smContext)
			}
			deliverModifyFailure(t, smContext)

			if want := []string{"INACTIVE RES_ALLO_FAIL [6]"}; !slices.Equal(*sent, want) {
				t.Errorf("reports = %q, want %q", *sent, want)
			}
			if ueFirst && corrective.PccRuleUpdate.GetDelPccRuleUpdate()["6"] == nil {
				t.Error("the rule the PCF was told is inactive is not withdrawn from the session")
			}
		})
	}
}

// The radio never answers. The flows may be there, so nothing is withdrawn, but the PCF is told that
// they are not confirmed.
func TestAModificationTheRadioNeverAnswersIsReported(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := callSession(t)
	smContext.T3591Value = 10 * time.Millisecond

	deliverModificationComplete(t, smContext)

	deadline := time.Now().Add(5 * time.Second)
	for waiting := true; waiting; {
		if time.Now().After(deadline) {
			t.Fatal("the SMF is still waiting for the radio")
		}
		time.Sleep(time.Millisecond)
		smContext.SMLock.Lock()
		waiting = smContext.RanAnswerPending
		smContext.SMLock.Unlock()
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	if want := []string{"ACTIVE RES_ALLO_FAIL [2 3 5]"}; !slices.Equal(*sent, want) {
		t.Errorf("reports = %q, want %q", *sent, want)
	}
	if smContext.SmPolicyData.SmCtxtPccRules.PccRules["2"] == nil {
		t.Error("a rule the radio may have built was withdrawn")
	}
}

// The PCF was answered when the decision was held. A session that goes on without it says so, and one
// being released does not.
func TestAHeldDecisionThatIsDroppedIsReported(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state smf_context.SMContextState
		want  []string
	}{
		{"the session goes on", smf_context.SmStateActive, []string{"INACTIVE NF_MAL [2 3]", "ACTIVE NF_MAL [5]"}},
		{"the session is released", smf_context.SmStateInActivePending, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := withTunnel(callSession(t))
			smContext.DeferredPolicyDecisions = []*models.SmPolicyDecision{smContext.SmPolicyUpdates[0].SmPolicyDecision}
			smContext.SmPolicyUpdates = nil
			smContext.NwModificationPending, smContext.RanAnswerPending = false, false
			smContext.RevertFailed = true
			smContext.ChangeState(tc.state)

			runDeferredModification(smContext)

			if !slices.Equal(*sent, tc.want) {
				t.Errorf("reports = %q, want %q", *sent, tc.want)
			}
		})
	}
}

// A rule the UE cannot be given is not given to the user plane either, nor reported as allocated.
func TestARuleWithNoUsableIdentifierIsRefusedAndReported(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := withTunnel(callSession(t))
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"voice": ruleOn("voice", "5")})
	update := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)
	smContext.SmPolicyUpdates = nil
	smContext.ChangeState(smf_context.SmStateActive)

	original := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = original })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		t.Error("the user plane was programmed")
		return nil
	}

	if err := ApplyModification(smContext, update); err == nil {
		t.Error("the modification did not fail")
	}
	if want := []string{"INACTIVE NF_MAL [voice]"}; !slices.Equal(*sent, want) {
		t.Errorf("reports = %q, want %q", *sent, want)
	}
}
