// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

const allowChgID, cirChgID = "allow-chg", "cir-chg"

func chargingData(chgID string, ratingGroup int32) *models.ChargingData {
	chg := models.NewChargingData(chgID)
	chg.SetRatingGroup(ratingGroup)
	return chg
}

// withChargingData has the two-rule session's rules refer to charging data of their own, rating
// groups 10 and 20, as committed with the decision that established them.
func (s *twoRuleSession) withChargingData() {
	s.allowRule.SetRefChgData([]string{allowChgID})
	s.cirRule.SetRefChgData([]string{cirChgID})
	allowRule, cirRule := s.allowRule, s.cirRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[allowRuleID] = &allowRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &cirRule
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[allowChgID] = chargingData(allowChgID, 10)
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID] = chargingData(cirChgID, 20)
}

// chargingDecision is the session's whole decision again, as the PCF sends it, with chgDecs as given.
func (s *twoRuleSession) chargingDecision(chgDecs map[string]*models.ChargingData) *models.SmPolicyDecision {
	allowRule, cirRule := s.allowRule, s.cirRule
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{allowRuleID: &allowRule, cirRuleID: &cirRule})
	decision.SetQosDecs(map[string]*models.QosData{allowQosID: &s.allowQos, cirQosID: &s.cirQosSent})
	if chgDecs != nil {
		decision.SetChgDecs(chgDecs)
	}
	return roundTrip(decision)
}

// sendsNothing has the test fail on a send to the user plane or to the UE.
func sendsNothing(t *testing.T) {
	t.Helper()
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		t.Error("a change to charging data alone was sent to the user plane")
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		t.Error("the UE was sent a Modification Command for a change to charging data alone")
		return nil
	}
}

// A decision whose only change is the charging data a rule refers to -- here the dedicated rule,
// whose identifier is not a QoS rule identifier, re-pointed at other charging data -- has nothing for
// the UE, the radio or the user plane, none of which carries charging data. It is committed as a
// decision that changes nothing is. Before, the rule was taken for modified: it was requalified and
// the UE sent a Modification Command that changed nothing.
func TestARuleRepointedAtOtherChargingDataIsRecordedWithoutAModification(t *testing.T) {
	const otherChgID = "other-chg"
	sendsNothing(t)
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[otherChgID] = chargingData(otherChgID, 30)

	s.cirRule.SetRefChgData([]string{otherChgID})
	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.chargingDecision(nil))
	if !update.ChangesOnlyCharging() {
		t.Fatal("a rule re-pointed at other charging data does not read as a charging-only update")
	}
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if got := s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID].GetRefChgData(); !slices.Equal(got, []string{otherChgID}) {
		t.Errorf("the committed rule refers to charging data %v, want %v", got, []string{otherChgID})
	}
	if len(s.sm.SmPolicyUpdates) != 0 || s.sm.NwModificationPending {
		t.Errorf("the decision is left pending (%d updates, pending %v)", len(s.sm.SmPolicyUpdates), s.sm.NwModificationPending)
	}
}

// A decision that changes only charging data, the rating group of the dedicated rule's here, is
// committed with it, without a modification.
func TestAChargingDataChangeIsRecordedWithoutAModification(t *testing.T) {
	sendsNothing(t)
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.chargingDecision(map[string]*models.ChargingData{
		cirChgID: chargingData(cirChgID, 21),
	}))
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if rg := s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID].GetRatingGroup(); rg != 21 {
		t.Errorf("the committed charging data is on rating group %d, want 21", rg)
	}
}

// A decision that changes only charging data and asks to be told of the dedicated rule's resource
// allocation is answered, as a decision that changes nothing is: the rule's resources are the ones
// the session has.
func TestAChargingOnlyUpdateReportsTheAllocationItIsAskedAbout(t *testing.T) {
	sendsNothing(t)
	sent := captureRuleReports(t)
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()

	decision := s.chargingDecision(map[string]*models.ChargingData{cirChgID: chargingData(cirChgID, 21)})
	decision.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{cirRuleID}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if want := fmt.Sprintf("%s  [%s]", models.RULESTATUS_ACTIVE, cirRuleID); !slices.Equal(*sent, []string{want}) {
		t.Errorf("reports sent = %q, want %q", *sent, want)
	}
}

// A change to the charging data a rule refers to modifies the rule (TS 29.512 clause 4.2.6.2.1), so
// an update that fails reports it failed (clause 4.2.3.16) beside the rules it changes otherwise:
// here the user plane refuses an update that changes the dedicated rule's rate and the catch-all's
// charging data, and both rules stay as they were.
func TestAFailedUpdateReportsTheRuleWhoseChargingDataItChanges(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		return fmt.Errorf("pfcp modification failure")
	}
	sent := captureRuleReports(t)
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()

	decision := s.rateChange()
	decision.SetChgDecs(map[string]*models.ChargingData{allowChgID: chargingData(allowChgID, 11)})
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
		t.Fatal("the refused update was reported as applied")
	}

	// One report: the update failed as a whole.
	want := fmt.Sprintf("%s %s [%s %s]", models.RULESTATUS_ACTIVE, models.FAILURECODE_NF_MAL, allowRuleID, cirRuleID)
	if !slices.Equal(*sent, []string{want}) {
		t.Errorf("reports sent = %q, want %q", *sent, want)
	}
}

// A charging-only decision is recorded before anything a modification procedure starts with: the
// session's modification generation, its state and the user plane it waits on are left as they are,
// as for a decision that changes nothing, and the decision held behind it is started. Taken through
// the procedure's start, it bumped the generation, which made the end of an earlier procedure leave
// the session in PfcpModify, and emptied the user plane an awaited modification waited on.
func TestAChargingOnlyDecisionLeavesTheModificationInFlightAlone(t *testing.T) {
	sendsNothing(t)
	original := queueSessionTask
	t.Cleanup(func() { queueSessionTask = original })
	queued := 0
	queueSessionTask = func(*smf_context.SMContext, func()) { queued++ }

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()
	s.sm.SMContextState = smf_context.SmStatePfcpModify
	s.sm.NwModificationGen = 7
	s.sm.NwModificationUnsent = true
	s.sm.PendingUPF = smf_context.PendingUPF{upfNodeIP: true}
	s.sm.DeferredPolicyDecisions = append(s.sm.DeferredPolicyDecisions, smf_context.DeferredPolicyDecision{Decision: s.rateChange()})

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.chargingDecision(map[string]*models.ChargingData{
		cirChgID: chargingData(cirChgID, 21),
	}))
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if s.sm.NwModificationGen != 7 || s.sm.SMContextState != smf_context.SmStatePfcpModify || !s.sm.PendingUPF[upfNodeIP] {
		t.Errorf("generation %d, state %v, waiting on %v; want 7, PfcpModify, %s", s.sm.NwModificationGen,
			s.sm.SMContextState, s.sm.PendingUPF, upfNodeIP)
	}
	if s.sm.NwModificationUnsent {
		t.Error("the session is left with a modification marked unsent")
	}
	if queued != 1 {
		t.Errorf("%d held decisions started, want 1", queued)
	}
}

// In an update that changes something else as well, a rule whose only change is its charging data --
// here the catch-all, whose identifier is not a QoS rule identifier, re-pointed beside a rate change
// of the dedicated rule -- is neither requalified nor refused for its identifier: the UE is not told
// of the change.
func TestARuleRepointedBesideAnotherChangeIsNotRequalified(t *testing.T) {
	const otherChgID = "other-chg"
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	var sent *pfcpParam
	sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
		sent = p
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withChargingData()
	// The rate change sends the UE a Command, under T3591: stopped here, so that its expiries do not
	// run into later tests.
	t.Cleanup(func() {
		s.sm.SMLock.Lock()
		s.sm.StopT3591()
		s.sm.SMLock.Unlock()
	})
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[otherChgID] = chargingData(otherChgID, 30)
	allowQERs := []*smf_context.QER{s.allowULQER, s.allowDLQER}

	s.allowRule.SetRefChgData([]string{otherChgID})
	decision := s.rateChange()
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if sent == nil {
		t.Fatal("the rate change was not sent to the user plane")
	}
	if !slices.Contains(s.allowUL.QER, allowQERs[0]) || !slices.Contains(s.allowDL.QER, allowQERs[1]) {
		t.Errorf("the re-pointed rule was requalified: its PDRs carry %v and %v, want %v", s.allowUL.QER, s.allowDL.QER, allowQERs)
	}
}
