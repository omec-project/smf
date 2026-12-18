// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"testing"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
)

const statusTestPti = 7

// sendStatus drives a 5GSM STATUS through the update the AMF sends for it, lock included, and returns
// the answer to the AMF.
func sendStatus(t *testing.T, smContext *smf_context.SMContext, pduSessionID, pti, cause uint8) models.UpdateSmContext200Response {
	t.Helper()

	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypeStatus5GSM)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.Status5GSM = nasMessage.NewStatus5GSM(0x0)
	m.Status5GSM.SetMessageType(nas.MsgTypeStatus5GSM)
	m.Status5GSM.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.Status5GSM.SetPDUSessionID(pduSessionID)
	m.Status5GSM.SetPTI(pti)
	m.Status5GSM.SetCauseValue(cause)
	buf, err := m.PlainNasEncode()
	if err != nil {
		t.Fatalf("could not encode a 5GSM STATUS: %v", err)
	}

	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, buf))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
		t.Fatalf("the update carrying the status failed: %v", err)
	}
	if txn.Rsp == nil {
		t.Fatal("the AMF was given no answer")
	}
	answer, ok := txn.Rsp.(*httpwrapper.Response)
	if !ok {
		t.Fatalf("the AMF was answered with a %T", txn.Rsp)
	}
	response, ok := answer.Body.(models.UpdateSmContext200Response)
	if !ok {
		t.Fatalf("the AMF was answered with a %T", answer.Body)
	}

	return response
}

// statusSession is an active session that is being modified by the network, with what a 5GSM STATUS
// sets off recorded: the AMF notifications, and the updates put back on the user plane.
func statusSession(t *testing.T) (smContext *smf_context.SMContext, notified *int, reverted *[]*qos.PolicyUpdate) {
	t.Helper()

	notified, reverted = new(int), &[]*qos.PolicyUpdate{}
	originalNotify, originalRestore := notifyReleased, restoreUserPlaneAsync
	t.Cleanup(func() { notifyReleased, restoreUserPlaneAsync = originalNotify, originalRestore })
	notifyReleased = func(*smf_context.SMContext) { *notified++ }
	restoreUserPlaneAsync = func(_ *smf_context.SMContext, update *qos.PolicyUpdate) { *reverted = append(*reverted, update) }

	smContext = smf_context.NewSMContext("imsi-208930100007790", 10)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	smContext.SMContextState = smf_context.SmStateActive
	smContext.Tunnel = &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{}}
	smContext.Pti = statusTestPti
	smContext.NwModificationPending = true
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{SmPolicyDecision: models.NewSmPolicyDecision()}}

	return smContext, notified, reverted
}

// What a 5GSM STATUS does is decided by its cause (TS 24.501 clause 6.5.3).
func TestA5GSMStatusIsActedOnByItsCause(t *testing.T) {
	const (
		ignored = iota
		aborted
		released
	)
	for name, tc := range map[string]struct {
		pduSessionID, pti, cause uint8
		want                     int
	}{
		"no such session":                    {10, smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity, released},
		"no such session, for another":       {11, smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity, ignored},
		"PTI mismatch on the command":        {10, smf_context.PTI, nasMessage.Cause5GSMPTIMismatch, aborted},
		"PTI mismatch on the accept":         {10, statusTestPti, nasMessage.Cause5GSMPTIMismatch, released},
		"PTI mismatch on nothing known":      {10, statusTestPti + 1, nasMessage.Cause5GSMPTIMismatch, ignored},
		"invalid PTI on the command":         {10, smf_context.PTI, nasMessage.Cause5GSMInvalidPTIValue, aborted},
		"invalid PTI on nothing known":       {10, statusTestPti, nasMessage.Cause5GSMInvalidPTIValue, ignored},
		"invalid mandatory information":      {10, statusTestPti + 1, nasMessage.Cause5GSMInvalidMandatoryInformation, aborted},
		"message type not implemented":       {10, smf_context.PTI, nasMessage.Cause5GSMMessageTypeNonExistentOrNotImplemented, aborted},
		"a cause left to the implementation": {10, smf_context.PTI, nasMessage.Cause5GSMSemanticallyIncorrectMessage, ignored},
		"abort asked for by another session": {11, smf_context.PTI, nasMessage.Cause5GSMInvalidMandatoryInformation, ignored},
	} {
		t.Run(name, func(t *testing.T) {
			smContext, notified, reverted := statusSession(t)
			pending := smContext.SmPolicyUpdates[0]

			response := sendStatus(t, smContext, tc.pduSessionID, tc.pti, tc.cause)

			got := ignored
			switch {
			case smf_context.GetSMContext(smContext.Ref) == nil:
				got = released
			case !smContext.NwModificationPending:
				got = aborted
			}
			if got != tc.want {
				t.Fatalf("outcome %d, want %d (0 ignored, 1 aborted, 2 released)", got, tc.want)
			}

			jsonData := response.GetJsonData()
			releases := jsonData.GetN2SmInfoType() == models.N2SMINFOTYPE_PDU_RES_REL_CMD && response.HasBinaryDataN2SmInformation()
			if want := tc.want == released; releases != want || (*notified == 1) != want {
				t.Errorf("radio asked to release: %v, AMF notified %d times; want %v for both", releases, *notified, want)
			}
			if response.HasBinaryDataN1SmMessage() {
				t.Error("the UE was sent a message, which a local release does not")
			}
			wantState := smf_context.SmStateActive
			if tc.want == released {
				wantState = smf_context.SmStateRelease
				if smContext.Tunnel != nil {
					t.Error("the user plane was not released")
				}
			}
			if smContext.SMContextState != wantState {
				t.Errorf("state %v, want %v", smContext.SMContextState, wantState)
			}
			if tc.want == aborted {
				if len(*reverted) != 1 || (*reverted)[0] != pending {
					t.Errorf("put back %v on the user plane, want the modification given up on", *reverted)
				}
			} else if len(*reverted) != 0 {
				t.Error("the user plane was put back for a modification that was not given up on")
			}
		})
	}
}

// A status that finds no Command of the network's to be about changes nothing, and neither does one that
// gives up on a Command while the next one is not sent yet: it answers an earlier Command.
func TestA5GSMStatusAboutNoCommandInProgressIsIgnored(t *testing.T) {
	for name, tc := range map[string]struct {
		pending, unsent bool
		cause           uint8
	}{
		"abort with none pending":  {false, false, nasMessage.Cause5GSMPTIMismatch},
		"abort before it was sent": {true, true, nasMessage.Cause5GSMPTIMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			smContext, notified, reverted := statusSession(t)
			smContext.NwModificationPending, smContext.NwModificationUnsent = tc.pending, tc.unsent

			sendStatus(t, smContext, 10, smf_context.PTI, tc.cause)

			if smf_context.GetSMContext(smContext.Ref) == nil || *notified != 0 || len(*reverted) != 0 {
				t.Error("the session was released or its modification given up on")
			}
			if smContext.NwModificationPending != tc.pending {
				t.Error("the modification was ended")
			}
		})
	}
}

// The UE says that it has no such session while a correction of the last modification waits to start. The
// session is released then, and not left to the UE's answer to a Command that may never be sent; the
// correction finds it gone.
func TestAReleaseDoesNotWaitForAQueuedCorrection(t *testing.T) {
	smContext, notified, _ := statusSession(t)
	smContext.NwModificationPending, smContext.SmPolicyUpdates = false, nil
	original := queueSessionTask
	t.Cleanup(func() { queueSessionTask = original })
	var correction func()
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { correction = task }
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		t.Error("the user plane of a released session was modified")
		return nil
	}
	smContext.SMLock.Lock()
	realignSession(smContext, &smf_context.PendingRealignment{RefusedQFIs: []int64{3}}, &qos.PolicyUpdate{Corrective: true})
	smContext.SMLock.Unlock()
	if correction == nil || !smContext.NwModificationUnsent {
		t.Fatal("no correction is waiting to start")
	}

	sendStatus(t, smContext, 10, smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity)

	if smf_context.GetSMContext(smContext.Ref) != nil || *notified != 1 {
		t.Fatalf("the session was not released, and the AMF was notified %d times", *notified)
	}
	correction()
	if smContext.SMContextState != smf_context.SmStateRelease {
		t.Errorf("state %v after the correction's turn, want the session to stay released", smContext.SMContextState)
	}
}

// The release holds SMLock while it waits for the user plane, so the wait is bounded.
func TestALocalReleaseBoundsItsWaitForTheUserPlane(t *testing.T) {
	smContext, _, _ := statusSession(t)
	original := newRollbackVerdictTimer
	t.Cleanup(func() { newRollbackVerdictTimer = original })
	var bound time.Duration
	newRollbackVerdictTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		bound = d
		expired := make(chan time.Time, 1)
		expired <- time.Time{}
		return expired, func() bool { return true }
	}

	sendStatus(t, smContext, 10, smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity)

	if bound != rollbackVerdictTimeout {
		t.Errorf("the wait is bounded by %s, want %s", bound, rollbackVerdictTimeout)
	}
	if smf_context.GetSMContext(smContext.Ref) != nil {
		t.Error("the session was not released")
	}
}

// The UE can say that it has no such session before the transfer of the Command returns. The session
// is gone then, and the procedure that sent the Command must not make it active or arm its timer.
func TestAReleaseDuringTheTransferIsNotUndone(t *testing.T) {
	smContext, _, _ := statusSession(t)
	smContext.NwModificationPending, smContext.SmPolicyUpdates = false, nil
	originalPfcp, originalTransfer := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalTransfer })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error { return nil }
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		smContext.SMLock.Lock()
		smContext.NwModificationUnsent = false
		smContext.SMLock.Unlock()
		sendStatus(t, smContext, 10, smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity)
		return nil
	}

	txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: changingDecision()}, Ctxt: smContext}
	if err := HandleSMPolicyUpdateNotify(txn); err != nil {
		t.Fatal(err)
	}

	if smContext.SMContextState != smf_context.SmStateRelease {
		t.Errorf("state %v, want the session to stay released", smContext.SMContextState)
	}
	if smContext.T3591 != nil {
		t.Error("T3591 was armed for a session that is gone")
	}
}
