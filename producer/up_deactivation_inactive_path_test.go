// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
)

// recordModifications replaces the PFCP send with one that records the FARs of every modification
// it is asked to send, and answers nothing itself: the verdict the session's channel already holds
// is what ends the wait.
func recordModifications(t *testing.T) *[][]*smf_context.FAR {
	t.Helper()

	sent := [][]*smf_context.FAR{}

	send := sendModificationRequest
	sendModificationRequest = func(_ smf_context.NodeID, _ *smf_context.SMContext, _ []*smf_context.PDR,
		fars []*smf_context.FAR, _ []*smf_context.BAR, _ []*smf_context.QER, _ []*smf_context.URR, _ []*smf_context.PDR,
		_ []*smf_context.FAR, _ []*smf_context.QER, _ []*smf_context.URR, _ uint16,
	) error {
		sent = append(sent, fars)
		return nil
	}
	t.Cleanup(func() { sendModificationRequest = send })

	return &sent
}

// addPathThatNeverActivated gives the session a second data path as one whose activation failed
// leaves it: not activated, its downlink PDR still in its tunnel. It returns that PDR's FAR, which
// the user plane never received.
func addPathThatNeverActivated(smContext *smf_context.SMContext) *smf_context.FAR {
	neverSent := &smf_context.FAR{FARID: 2}
	node := smf_context.NewDataPathNode()
	node.UPF = smContext.Tunnel.DataPathPool[1].FirstDPNode.UPF
	node.DownLinkTunnel.PDR["default"] = &smf_context.PDR{FAR: neverSent}

	inactive := smf_context.NewDataPath()
	inactive.FirstDPNode = node
	smContext.Tunnel.DataPathPool[2] = inactive

	return neverSent
}

// A data path that is not activated has no rules on the user plane: one whose activation failed
// keeps its downlink PDRs in its tunnel, but they were never sent. Deactivating the user plane
// connection must not send an Update FAR for them -- the UPF holds no such FAR, and TS 29.244
// clause 6.3.3.3 has it reject the whole modification, the buffering of the activated path's
// downlink with it.
func TestAUpDeactivationUpdatesOnlyTheFARsOfActivatedPaths(t *testing.T) {
	smContext := sessionTheUserPlaneAnswers(t, smf_context.SessionUpdateSuccess)
	sent := recordModifications(t)

	activeFAR := smContext.Tunnel.DataPathPool[1].FirstDPNode.DownLinkTunnel.PDR["default"].FAR
	neverSent := addPathThatNeverActivated(smContext)

	deactivateUpConnection(t, smContext)

	if len(*sent) != 1 || len((*sent)[0]) != 1 || (*sent)[0][0] != activeFAR {
		t.Fatalf("the modifications carried FARs %+v, want one carrying only the activated path's", *sent)
	}

	if neverSent.State != smf_context.RULE_INITIAL {
		t.Errorf("the FAR of the path that is not activated is in state %v, want it left RULE_INITIAL", neverSent.State)
	}
}

// deactivateUpConnection sends the session the AMF's update deactivating its user plane
// connection, as an AN release does, and returns the transaction holding the answer.
func deactivateUpConnection(t *testing.T, smContext *smf_context.SMContext) *transaction.Transaction {
	t.Helper()

	request := models.UpdateSmContextRequest{}
	data := models.NewSmContextUpdateData()
	data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
	request.SetJsonData(*data)

	txn := &transaction.Transaction{Req: request, Ctxt: smContext}
	awaitHandler(t, func() {
		if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
			t.Errorf("the update was not answered: %v", err)
		}
	})

	return txn
}

// With no activated path there is no downlink rule on the user plane to buffer. A modification sent
// anyway changes nothing, and is answered "Session context not found" if no path ever activated --
// which turned a deactivation with no work into an error answer carrying a PDU Session Release
// Command. None is sent: the deactivation is accepted and the session left active.
func TestAUpDeactivationWithNoActivatedPathSendsNoModification(t *testing.T) {
	smContext := sessionTheUserPlaneAnswers(t, smf_context.SessionUpdateSuccess)
	sent := recordModifications(t)

	smContext.Tunnel.DataPathPool[1].Activated = false
	neverSent := addPathThatNeverActivated(smContext)

	txn := deactivateUpConnection(t, smContext)

	if len(*sent) != 0 {
		t.Fatalf("%d modifications were sent for a session with no activated path, want none", len(*sent))
	}

	if neverSent.State != smf_context.RULE_INITIAL {
		t.Errorf("the FAR of the path that is not activated is in state %v, want it left RULE_INITIAL", neverSent.State)
	}

	rsp, ok := txn.Rsp.(*httpwrapper.Response)
	if !ok || rsp.Status != http.StatusOK {
		t.Fatalf("the update was answered with %+v, want 200", txn.Rsp)
	}

	body, ok := rsp.Body.(models.UpdateSmContext200Response)
	if !ok {
		t.Fatalf("the update was answered with a body of type %T, want UpdateSmContext200Response", rsp.Body)
	}

	jsonData := body.GetJsonData()
	if got := jsonData.GetUpCnxState(); got != models.UPCNXSTATE_DEACTIVATED {
		t.Errorf("the answer carries UP connection state %v, want %v", got, models.UPCNXSTATE_DEACTIVATED)
	}

	if smContext.SMContextState != smf_context.SmStateActive {
		t.Errorf("state = %s, want the session left active", smContext.SMContextState)
	}

	if !smContext.PendingUPFIsEmpty() {
		t.Errorf("PendingUPF = %v, want nothing awaited", smContext.PendingUPF)
	}

	// The verdict the fixture queued is still there: nothing read the session's channel.
	if got := len(smContext.SBIPFCPCommunicationChan); got != 1 {
		t.Errorf("the session's PFCP channel holds %d answers, want the queued one left unread", got)
	}
}

// The same holds for the drop a paging failure asks for: an Update FAR for a rule the UPF never
// received has the whole modification rejected, and the activated path's downlink is not dropped.
func TestAPagingFailureDropsOnlyTheDownlinkOfActivatedPaths(t *testing.T) {
	smContext := sessionTheUserPlaneAnswers(t, smf_context.SessionUpdateSuccess)
	sent := recordModifications(t)

	activeFAR := smContext.Tunnel.DataPathPool[1].FirstDPNode.DownLinkTunnel.PDR["default"].FAR
	neverSent := addPathThatNeverActivated(smContext)

	txn := &transaction.Transaction{Ctxt: smContext}
	awaitHandler(t, func() {
		if err := HandlePduSessN1N2TransFailInd(txn); err != nil {
			t.Errorf("handling the failure notification: %v", err)
		}
	})

	if len(*sent) != 1 || len((*sent)[0]) != 1 || (*sent)[0][0] != activeFAR {
		t.Fatalf("the modifications carried FARs %+v, want one carrying only the activated path's", *sent)
	}

	if !activeFAR.ApplyAction.Drop || activeFAR.ApplyAction.Forw || activeFAR.ApplyAction.Buff {
		t.Errorf("the activated path's FAR has apply action %+v, want it dropping", activeFAR.ApplyAction)
	}

	if neverSent.State != smf_context.RULE_INITIAL || neverSent.ApplyAction.Drop {
		t.Errorf("the FAR of the path that is not activated was changed: state %v, apply action %+v",
			neverSent.State, neverSent.ApplyAction)
	}

	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusNoContent {
		t.Errorf("the notification was answered with %+v, want 204", txn.Rsp)
	}
}

// With no activated path there is no downlink rule on the user plane to drop. A modification sent
// anyway changes nothing, and is answered "Session context not found" if the default path never
// activated, so none is sent: the notification is answered at once and the session left as it was.
func TestAPagingFailureWithNoActivatedPathSendsNoModification(t *testing.T) {
	smContext := sessionTheUserPlaneAnswers(t, smf_context.SessionUpdateSuccess)
	sent := recordModifications(t)

	smContext.Tunnel.DataPathPool[1].Activated = false
	neverSent := addPathThatNeverActivated(smContext)

	txn := &transaction.Transaction{Ctxt: smContext}
	awaitHandler(t, func() {
		if err := HandlePduSessN1N2TransFailInd(txn); err != nil {
			t.Errorf("handling the failure notification: %v", err)
		}
	})

	if len(*sent) != 0 {
		t.Fatalf("%d modifications were sent for a session with no activated path, want none", len(*sent))
	}

	if neverSent.State != smf_context.RULE_INITIAL {
		t.Errorf("the FAR of the path that is not activated is in state %v, want it left RULE_INITIAL", neverSent.State)
	}

	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusNoContent {
		t.Errorf("the notification was answered with %+v, want 204", txn.Rsp)
	}

	if smContext.SMContextState != smf_context.SmStateActive {
		t.Errorf("state = %s, want the session left active", smContext.SMContextState)
	}

	if !smContext.PendingUPFIsEmpty() {
		t.Errorf("PendingUPF = %v, want nothing awaited", smContext.PendingUPF)
	}

	// The verdict the fixture queued is still there: nothing read the session's channel.
	if got := len(smContext.SBIPFCPCommunicationChan); got != 1 {
		t.Errorf("the session's PFCP channel holds %d answers, want the queued one left unread", got)
	}
}
