// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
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
	sendRuleReports = func(_ *smf_context.SMContext, reports []models.RuleReport, _ *qos.PolicyUpdate) {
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
			reportAnsweredLocked(smContext, qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, asking), radioAnswer{})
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

// One modification adds rule 6 on flow 5 and changes flow 5, and the radio refuses the whole of it. Rule 6
// is withdrawn, so it is never reported as active, whichever answer comes first; rule 5 stays as it was.
func TestARuleOnAChangedFlowGoesWithARefusedModification(t *testing.T) {
	for _, ueFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("UE first %v", ueFirst), func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := callSession(t)
			changed := models.NewQosData("5")
			changed.SetMaxbrDl("2 Mbps")
			decision := models.NewSmPolicyDecision()
			decision.SetPccRules(map[string]*models.PccRule{"6": ruleOn("6", "5")})
			decision.SetQosDecs(map[string]*models.QosData{"5": changed})
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

			if ueFirst {
				deliverModificationComplete(t, smContext)
			}
			deliverModifyFailure(t, smContext)

			if want := []string{"INACTIVE RES_ALLO_FAIL [6]", changeRefused}; !slices.Equal(*sent, want) {
				t.Errorf("reports = %q, want %q", *sent, want)
			}
		})
	}
}

// A rule moved to a new flow that the radio refuses is withdrawn with the flow, its earlier version
// included, so it is reported as inactive whichever answer comes first.
func TestARuleMovedToARefusedFlowIsReportedAsWithdrawn(t *testing.T) {
	for _, ueFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("UE first %v", ueFirst), func(t *testing.T) {
			sent := captureRuleReports(t)
			smContext := callSession(t)
			decision := models.NewSmPolicyDecision()
			decision.SetPccRules(map[string]*models.PccRule{"5": ruleOn("5", "7")})
			decision.SetQosDecs(map[string]*models.QosData{"7": models.NewQosData("7")})
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

			var corrective *qos.PolicyUpdate
			original := applyModification
			t.Cleanup(func() { applyModification = original })
			applyModification = func(_ *smf_context.SMContext, u *qos.PolicyUpdate) error {
				corrective = u
				return nil
			}
			queueSessionTask = func(_ *smf_context.SMContext, task func()) { task() }

			radio := func() { deliverModifyResponse(t, smContext, craftModifyResponseTransfer(t, nil, []int64{7})) }
			if ueFirst {
				deliverModificationComplete(t, smContext)
				radio()
			} else {
				radio()
				deliverModificationComplete(t, smContext)
			}

			if corrective.PccRuleUpdate.GetDelPccRuleUpdate()["5"] == nil {
				t.Fatal("the rule is not withdrawn, so this test is about nothing")
			}
			if want := []string{"INACTIVE RES_ALLO_FAIL [5]"}; !slices.Equal(*sent, want) {
				t.Errorf("reports = %q, want %q", *sent, want)
			}
		})
	}
}

// What the PCF changes in its answer to a report is applied behind the modification in progress; what
// it only repeats is not, or a refused change would be asked for and refused without end.
func TestTheAnswerToAReportIsApplied(t *testing.T) {
	removal := func() *models.SmPolicyDecision {
		decision := models.NewSmPolicyDecision()
		decision.SetPccRules(map[string]*models.PccRule{"5": nil})
		return decision
	}
	lowerRate := func(reported *qos.PolicyUpdate) *models.SmPolicyDecision {
		lower := models.NewQosData("3")
		lower.SetMaxbrDl("1 Mbps")
		decision := models.NewSmPolicyDecision()
		decision.SetPccRules(map[string]*models.PccRule{"3": reported.SmPolicyDecision.GetPccRules()["3"]})
		decision.SetQosDecs(map[string]*models.QosData{"3": lower})
		return decision
	}
	absent := models.NewSmPolicyDecision()
	absent.SetPccRules(map[string]*models.PccRule{"9": nil})

	for _, tc := range []struct {
		name         string
		answersOne   bool
		answer       func(*qos.PolicyUpdate) *models.SmPolicyDecision
		wantRules    []string
		wantNothing  bool
		sessionState smf_context.SMContextState
	}{
		{name: "a removal", answer: func(*qos.PolicyUpdate) *models.SmPolicyDecision { return removal() }, wantRules: []string{"5"}},
		{
			name: "a removal, to an answer's own report", answersOne: true,
			answer: func(*qos.PolicyUpdate) *models.SmPolicyDecision { return removal() }, wantRules: []string{"5"},
		},
		{name: "the refused decision again", answer: func(u *qos.PolicyUpdate) *models.SmPolicyDecision { return u.SmPolicyDecision }, wantNothing: true},
		{name: "another attempt at a lower rate", answer: lowerRate, wantRules: []string{"3"}},
		{name: "another attempt, to an answer's own report", answersOne: true, answer: lowerRate, wantNothing: true},
		{name: "a removal of what the session does not have yet", answer: func(*qos.PolicyUpdate) *models.SmPolicyDecision { return absent }, wantRules: []string{"9"}},
		{name: "nothing", answer: func(*qos.PolicyUpdate) *models.SmPolicyDecision { return models.NewSmPolicyDecision() }, wantNothing: true},
		{
			name: "a removal, the session released", answer: func(*qos.PolicyUpdate) *models.SmPolicyDecision { return removal() }, wantNothing: true,
			sessionState: smf_context.SmStateRelease,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smContext := withTunnel(callSession(t))
			if tc.sessionState != smf_context.SmStateInit {
				smContext.SMContextState = tc.sessionState
			}
			reported := smContext.SmPolicyUpdates[0]
			reported.AnswersReport = tc.answersOne

			// What the session reports of the update: the rules it asked about and the one it changed.
			reports := []models.RuleReport{*models.NewRuleReport([]string{"2", "3", "5"}, models.RULESTATUS_INACTIVE)}
			applyReportAnswer(smContext, reported, reports, tc.answer(reported))

			held := smContext.DeferredPolicyDecisions
			if tc.wantNothing {
				if len(held) != 0 {
					t.Fatalf("held %v, want nothing to apply", held[0].Decision.GetPccRules())
				}
				return
			}
			if len(held) != 1 || held[0].Reported != reported || !deferredUpdateLocked(smContext, held[0]).AnswersReport {
				t.Fatalf("%d decisions held, want the answer, marked as one", len(held))
			}
			// Its own report is judged with the rules reported before it in the chain.
			if got := slices.Sorted(maps.Keys(deferredUpdateLocked(smContext, held[0]).AnsweredRules)); !slices.Equal(got, []string{"2", "3", "5"}) {
				t.Errorf("rules answered before the answer's update = %v, want [2 3 5]", got)
			}
			if got := slices.Sorted(maps.Keys(held[0].Decision.GetPccRules())); !slices.Equal(got, tc.wantRules) {
				t.Errorf("rules to apply = %v, want %v", got, tc.wantRules)
			}
		})
	}
}

// A rule the PCF removes in its answer is withdrawn from the user plane and the record once the
// modification it answered is over.
func TestARemovalInTheAnswerToAReportIsCarriedOut(t *testing.T) {
	s := newDeferralSession(t)
	s.sm.SmPolicyData.Initialize()
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules["5"] = ruleOn("5", "5")
	s.sm.SmPolicyData.SmCtxtQosData.QosData["5"] = models.NewQosData("5")
	removal := models.NewSmPolicyDecision()
	removal.SetPccRules(map[string]*models.PccRule{"5": nil})

	applyReportAnswer(s.sm, &qos.PolicyUpdate{SmPolicyDecision: models.NewSmPolicyDecision()}, nil, removal)

	s.waitForSend(t, "the removal")
	s.waitUntilArmed(t, 1)
	s.sm.SMLock.Lock()
	defer s.sm.SMLock.Unlock()
	if len(s.sm.SmPolicyUpdates) != 1 || s.sm.SmPolicyUpdates[0].PccRuleUpdate.GetDelPccRuleUpdate()["5"] == nil {
		t.Error("the modification sent does not remove the rule")
	}
}

// What an answer changes is judged when its turn comes, not when it arrives: it can remove a rule that a
// modification in progress is still adding, or QoS data that only the record has.
func TestTheAnswerToAReportIsJudgedInItsTurn(t *testing.T) {
	smContext := withTunnel(callSession(t))
	smContext.SMContextState = smf_context.SmStateActive
	smContext.NwModificationPending = true
	smContext.SmPolicyData.SmCtxtQosData.QosData["7"] = models.NewQosData("7")
	smContext.SmPolicyData.SmCtxtQosData.Released = map[string]bool{"7": true}
	earlier := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, models.NewSmPolicyDecision())
	rules, qosData := models.NewSmPolicyDecision(), models.NewSmPolicyDecision()
	rules.SetPccRules(map[string]*models.PccRule{"3": nil})
	qosData.SetQosDecs(map[string]*models.QosData{"7": nil})

	applyReportAnswer(smContext, earlier, nil, rules)
	applyReportAnswer(smContext, earlier, nil, qosData)

	if len(smContext.DeferredPolicyDecisions) != 2 {
		t.Fatalf("%d decisions held, want both answers", len(smContext.DeferredPolicyDecisions))
	}
	if err := smContext.CommitSmPolicyDecisionLocked(true); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	smContext.NwModificationPending, smContext.RanAnswerPending = false, false
	if deferredUpdateLocked(smContext, smContext.DeferredPolicyDecisions[0]).PccRuleUpdate.GetDelPccRuleUpdate()["3"] == nil {
		t.Error("the rule the PCF removed stays")
	}

	smContext.DeferredPolicyDecisions = smContext.DeferredPolicyDecisions[1:]
	runDeferredModification(smContext)
	if smContext.SmPolicyData.SmCtxtQosData.QosData["7"] != nil {
		t.Error("the QoS data the PCF deleted stays on the record")
	}
}

// The PCF tries a failed rule again with other packet filters, and does not repeat the QoS data and the
// traffic control data, which have not changed. The session dropped both with the failed modification, so
// they are taken from it; what the session has by then is left alone.
func TestARetryWithoutItsUnchangedDataFindsIt(t *testing.T) {
	smContext := withTunnel(callSession(t))
	rule := func(precedence int32) *models.PccRule {
		rule := ruleOn("6", "6")
		rule.SetRefTcData([]string{"6"})
		rule.SetPrecedence(precedence)
		return rule
	}
	onHold := models.NewTrafficControlData("6")
	onHold.SetFlowStatus(models.FLOWSTATUS_DISABLED)
	decision, answer := models.NewSmPolicyDecision(), models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"6": rule(10)})
	decision.SetQosDecs(map[string]*models.QosData{"6": models.NewQosData("6")})
	decision.SetTraffContDecs(map[string]*models.TrafficControlData{"6": onHold})
	answer.SetPccRules(map[string]*models.PccRule{"6": rule(20)})
	failed := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)
	smContext.SmPolicyUpdates = nil

	applyReportAnswer(smContext, failed, []models.RuleReport{*models.NewRuleReport([]string{"6"}, models.RULESTATUS_INACTIVE)}, answer)
	if len(smContext.DeferredPolicyDecisions) != 1 {
		t.Fatalf("%d decisions held, want the retry", len(smContext.DeferredPolicyDecisions))
	}
	held := smContext.DeferredPolicyDecisions[0]

	retry := deferredUpdateLocked(smContext, held)
	if retry.QosFlowUpdate.GetAdded()["6"] == nil {
		t.Error("the flow of the rule is not created")
	}
	if tc := qos.DecidedTcData(retry.SmPolicyDecision, &smContext.SmPolicyData, "6"); tc.GetFlowStatus() != models.FLOWSTATUS_DISABLED {
		t.Errorf("flow status %q, want the rule's gates closed", tc.GetFlowStatus())
	}
	if answer.HasQosDecs() || answer.HasTraffContDecs() {
		t.Error("the PCF's answer was modified")
	}

	newer := models.NewQosData("6")
	newer.SetMaxbrDl("2 Mbps")
	smContext.SmPolicyData.SmCtxtQosData.QosData["6"] = newer
	if flows := deferredUpdateLocked(smContext, held).QosFlowUpdate; len(flows.GetAdded())+len(flows.GetModified()) != 0 {
		t.Error("the QoS data the session has is replaced by the older one")
	}
}

// Reports reach the PCF in the order of the outcomes, the next only once the answer to the one before has
// been taken, and the caller, which holds SMLock, waits for none of it.
func TestRuleReportsAreSentInOrder(t *testing.T) {
	smContext := withTunnel(callSession(t))
	smContext.SMContextState = smf_context.SmStateActive
	smContext.NwModificationPending = true
	update := smContext.SmPolicyUpdates[0]

	original := updateRuleReports
	t.Cleanup(func() { updateRuleReports = original })
	arrived, answer := make(chan string), make(chan error)
	updateRuleReports = func(_ *smf_context.SMContext, reports []models.RuleReport) (*models.SmPolicyDecision, int, error) {
		arrived <- reports[0].GetPccRuleIds()[0]
		if err := <-answer; err != nil {
			return nil, 0, err
		}
		decision := models.NewSmPolicyDecision()
		decision.SetPccRules(map[string]*models.PccRule{"5": nil})
		return decision, 200, nil
	}
	next := func() string {
		select {
		case ruleID := <-arrived:
			return ruleID
		case <-time.After(5 * time.Second):
			t.Fatal("no report was sent")
			return ""
		}
	}

	smContext.SMLock.Lock()
	for _, ruleID := range []string{"1", "2", "3", "4"} {
		sendRuleReports(smContext, []models.RuleReport{*models.NewRuleReport([]string{ruleID}, models.RULESTATUS_ACTIVE)}, update)
	}
	smContext.SMLock.Unlock()

	if got := next(); got != "1" {
		t.Fatalf("rule %s was sent first", got)
	}
	select {
	case got := <-arrived:
		t.Fatalf("rule %s was sent before the first was answered", got)
	case <-time.After(20 * time.Millisecond):
	}
	answer <- nil
	if got := next(); got != "2" {
		t.Fatalf("rule %s was sent second", got)
	}
	smContext.SMLock.Lock()
	if len(smContext.DeferredPolicyDecisions) != 1 {
		t.Error("the second report was sent before the answer to the first was taken")
	}
	smContext.SMLock.Unlock()
	// A report that fails does not hold back the ones behind it.
	answer <- fmt.Errorf("no answer")
	if got := next(); got != "3" {
		t.Fatalf("rule %s was sent third", got)
	}

	// The session is released with its rules: nothing more is reported.
	smContext.SMLock.Lock()
	smContext.SMContextState = smf_context.SmStateRelease
	smContext.SMLock.Unlock()
	answer <- nil
	deadline := time.Now().Add(5 * time.Second)
	for sending := true; sending; {
		select {
		case got := <-arrived:
			t.Fatalf("rule %s was reported for a released session", got)
		case <-time.After(time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the sender did not stop")
		}
		smContext.SMLock.Lock()
		sending = smContext.SendingRuleReports
		smContext.SMLock.Unlock()
	}
}

// The radio never answers. The flows may be there, so nothing is withdrawn, but the PCF is told that
// they are not confirmed.
//
// The marks are stored: the transaction that brought the UE's completion stored the session before them.
func TestAModificationTheRadioNeverAnswersIsReported(t *testing.T) {
	originalStore, originalConfig := storeSmContext, factory.SmfConfig
	t.Cleanup(func() { storeSmContext, factory.SmfConfig = originalStore, originalConfig })
	config := factory.Configuration{}
	if originalConfig.Configuration != nil {
		config = *originalConfig.Configuration
	}
	config.EnableDbStore = true
	factory.SmfConfig.Configuration = &config
	stored := make(chan map[string]bool, 1)
	storeSmContext = func(smContext *smf_context.SMContext) {
		smContext.SMLock.Lock()
		defer smContext.SMLock.Unlock()
		stored <- maps.Clone(smContext.SmPolicyData.SmCtxtQosData.Unconfirmed)
	}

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

	select {
	case marks := <-stored:
		if !marks["2"] || !marks["3"] || !marks["5"] {
			t.Errorf("stored as unconfirmed: %v, want the QoS data of rules 2, 3 and 5", marks)
		}
	case <-time.After(5 * time.Second):
		t.Error("the session was not stored")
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
			smContext.DeferredPolicyDecisions = []smf_context.DeferredPolicyDecision{{Decision: smContext.SmPolicyUpdates[0].SmPolicyDecision}}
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

// A change the radio never answers is unconfirmed on every flow it touches, one with no PCC rule to fail too:
// the default flow of a session established without any.
func TestAnUnansweredChangeOfAFlowWithoutARuleIsUnconfirmed(t *testing.T) {
	sent := captureRuleReports(t)
	smContext := modifyingCommittableSmContext(t)
	defaultFlow := models.NewQosData("1")
	defaultFlow.SetDefQosFlowIndication(true)
	smContext.SmPolicyData.SmCtxtQosData.QosData["1"] = defaultFlow

	changed := models.NewQosData("1")
	changed.SetDefQosFlowIndication(true)
	changed.SetMaxbrDl("2 Mbps")
	decision := models.NewSmPolicyDecision()
	decision.SetQosDecs(map[string]*models.QosData{"1": changed})
	update := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)
	if update.QosFlowUpdate.GetModified()["1"] == nil {
		t.Fatal("the decision does not change the default flow")
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	reportUnansweredLocked(smContext, update)

	if !smContext.SmPolicyData.SmCtxtQosData.Unconfirmed["1"] {
		t.Errorf("unconfirmed: %v, want the default flow", smContext.SmPolicyData.SmCtxtQosData.Unconfirmed)
	}
	if len(*sent) != 0 {
		t.Errorf("reports = %q, want none: no PCC rule changed", *sent)
	}
}
