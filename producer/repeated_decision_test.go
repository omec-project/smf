// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
)

// imsVoiceDecision is the decision the PCF sends for an IMS voice call: the voice PCC rule, its
// GBR QoS data and the session rule of the IMS DNN. The AF re-authorizes the call more than once
// (the SDP offer, the answer), and every time the PCF sends the same decision again.
func imsVoiceDecision() *models.SmPolicyDecision {
	flowInformation_1 := models.NewFlowInformation()
	flowInformation_1.SetFlowDescription("permit out 17 from 10.0.0.5 50000 to 192.168.200.1 49152")
	flowInformation_1.SetFlowDirection(models.FLOWDIRECTIONRM_BIDIRECTIONAL)
	flowInformation_2 := models.NewFlowInformation()
	flowInformation_2.SetFlowDescription("permit out 17 from 192.168.200.1 49152 to 10.0.0.5 50000")
	flowInformation_2.SetFlowDirection(models.FLOWDIRECTIONRM_BIDIRECTIONAL)

	pccRule := models.NewPccRule("2")
	pccRule.SetPrecedence(100)
	pccRule.SetRefQosData([]string{"2"})
	pccRule.SetFlowInfos([]models.FlowInformation{*flowInformation_1, *flowInformation_2})

	qosData := models.NewQosData("2")
	qosData.SetVar5qi(1)
	qosData.SetGbrUl("128 Kbps")
	qosData.SetGbrDl("128 Kbps")

	sessRules := map[string]*models.SessionRule{"ims-1": {
		SessRuleId:   "ims-1",
		AuthSessAmbr: &models.Ambr{Uplink: "2530 Kbps", Downlink: "3850 Kbps"},
	}}

	return roundTrip(&models.SmPolicyDecision{
		PccRules:  map[string]*models.PccRule{"2": pccRule},
		QosDecs:   &map[string]*models.QosData{"2": qosData},
		SessRules: &sessRules,
	})
}

// A decision that repeats what the UE has already acknowledged changes nothing, and is recorded
// without a modification procedure. Run as one, it reached the UE as a Command whose Authorized QoS
// flow descriptions IE was empty, which the UE discarded without answering: T3591 then
// retransmitted it, decisions behind it were held, and the IMS call it re-authorized failed. Before
// the UE's acknowledgement committed anything, the repeat compared against the establishment's
// policy and went out as a full addition, which is why this only appeared once it did.
func TestARepeatedPolicyDecisionIsRecordedWithoutAProcedure(t *testing.T) {
	s := newDeferralSession(t)
	var commands atomic.Int32
	sendQosN1N2TransferMsg = func(sm *smf_context.SMContext) error {
		commands.Add(1)
		return commandHandedToTheAMF(sm)
	}
	s.sm.SmPolicyData.Initialize()

	notify := func(decision *models.SmPolicyDecision) int {
		t.Helper()
		txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: decision}, Ctxt: s.sm}
		if err := HandleSMPolicyUpdateNotify(txn); err != nil {
			t.Fatalf("HandleSMPolicyUpdateNotify returned an error: %v", err)
		}
		return txn.Rsp.(*httpwrapper.Response).Status
	}

	// The call is set up, and the UE acknowledges it: the PDU SESSION MODIFICATION COMPLETE handler
	// stops T3591 and commits, under the session lock.
	notify(imsVoiceDecision())
	s.waitForSend(t, "the voice flow")
	s.sm.SMLock.Lock()
	s.sm.StopT3591()
	if err := s.sm.CommitSmPolicyDecisionLocked(true); err != nil {
		t.Fatalf("committing the acknowledged modification: %v", err)
	}
	s.sm.SMLock.Unlock()
	if got := commands.Load(); got != 1 {
		t.Fatalf("%d Commands were sent for the voice flow, want 1", got)
	}

	// The AF re-authorizes the call, and the PCF sends the same decision again.
	if status := notify(imsVoiceDecision()); status != http.StatusOK {
		t.Errorf("the PCF was answered %d for the repeated decision, want 200", status)
	}
	s.expectNoSend(t, "the repeated decision")
	if got := commands.Load(); got != 1 {
		t.Errorf("the repeated decision sent the UE a Command (%d sent in all)", got)
	}

	s.sm.SMLock.Lock()
	pending, timer, state := s.sm.NwModificationPending, s.sm.T3591, s.sm.SMContextState
	left := len(s.sm.SmPolicyUpdates)
	_, voice := s.sm.SmPolicyData.SmCtxtPccRules.PccRules["2"]
	s.sm.SMLock.Unlock()
	if pending || timer != nil {
		t.Errorf("the repeated decision left a procedure running (pending %v, T3591 armed %v)", pending, timer != nil)
	}
	if state != smf_context.SmStateActive {
		t.Errorf("the session is %s after the repeated decision, want Active", state)
	}
	if left != 0 {
		t.Errorf("the repeated decision was left pending (%d updates), where a later answer would commit it", left)
	}
	if !voice {
		t.Error("the voice rule is no longer committed")
	}

	// And the session is free for the next real change: it is applied at once, not held.
	if status := notify(changingDecision()); status != http.StatusOK {
		t.Errorf("the next decision was answered %d, want 200: it was held behind a procedure that never ran", status)
	}
	s.waitForSend(t, "the decision after the repeat")
	s.waitUntilArmed(t, 2)
}
