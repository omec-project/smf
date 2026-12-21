// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/ngap/v2/aper"
	"github.com/omec-project/ngap/v2/ngapType"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/transaction"
)

// liModifications records the modification records, successful and failed, by swapping the
// package seams.
type liModifications struct {
	modified       int
	rejects        []liReject
	commandRejects []uint8
}

type liReject struct {
	pduSessionID int32
	cause        uint8
}

func captureLIModifications(t *testing.T) *liModifications {
	t.Helper()
	c := &liModifications{}
	modification, reject, commandReject := liReportModification, liReportModificationReject, liReportModificationCommandReject
	liReportModification = func(*smf_context.SMContext) { c.modified++ }
	liReportModificationReject = func(_ *smf_context.SMContext, pduSessionID int32, cause uint8) {
		c.rejects = append(c.rejects, liReject{pduSessionID: pduSessionID, cause: cause})
	}
	liReportModificationCommandReject = func(_ *smf_context.SMContext, cause uint8) {
		c.commandRejects = append(c.commandRejects, cause)
	}
	t.Cleanup(func() {
		liReportModification, liReportModificationReject, liReportModificationCommandReject = modification, reject, commandReject
	})

	return c
}

// The PFCP modifications that activate or deactivate the user plane are not PDU session
// modifications (TS 33.128 clause 6.2.3.2.3), so they are reported neither as one nor, when the
// user plane does not carry them out, as a failed one: either would be evidence of a procedure
// that did not take place.
func TestAUserPlaneChangeIsNotReportedAsAModification(t *testing.T) {
	verdicts := append([]smf_context.PFCPSessionResponseStatus{smf_context.SessionUpdateSuccess}, failedModificationVerdicts...)
	for _, verdict := range verdicts {
		t.Run(verdict.String(), func(t *testing.T) {
			calls := captureLIModifications(t)
			smContext := sessionTheUserPlaneAnswers(t, verdict)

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

			if len(smContext.SBIPFCPCommunicationChan) != 0 {
				t.Fatal("the answer was never read: the test did not reach the path it is about")
			}
			if calls.modified != 0 || len(calls.rejects) != 0 {
				t.Errorf("modification records = %d and failed-modification records = %d for a user-plane "+
					"deactivation, want none", calls.modified, len(calls.rejects))
			}
		})
	}
}

// targetGTPTunnel is the target gNB's downlink tunnel an N2 transfer names.
func targetGTPTunnel() ngapType.UPTransportLayerInformation {
	tunnel := ngapType.UPTransportLayerInformation{
		Present:   ngapType.UPTransportLayerInformationPresentGTPTunnel,
		GTPTunnel: &ngapType.GTPTunnel{},
	}
	tunnel.GTPTunnel.TransportLayerAddress.Value = aper.BitString{Bytes: net.ParseIP("10.200.0.7").To4(), BitLength: 32}
	tunnel.GTPTunnel.GTPTEID.Value = aper.OctetString{0, 0, 0, 9}

	return tunnel
}

func encodeTransfer(t *testing.T, transfer any) []byte {
	t.Helper()
	buf, err := aper.MarshalWithParams(transfer, "valueExt")
	if err != nil {
		t.Fatalf("encoding the N2 transfer: %v", err)
	}

	return buf
}

// The N2 updates the AMF sends for a handover, as the tests below drive them: an Xn handover's
// Path Switch Request, and the target's acknowledgement that prepares an N2 handover.
func pathSwitchRequest(t *testing.T) models.UpdateSmContextRequest {
	transfer := ngapType.PathSwitchRequestTransfer{DLNGUUPTNLInformation: targetGTPTunnel()}
	transfer.QosFlowAcceptedList.List = []ngapType.QosFlowAcceptedItem{{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1}}}

	request := models.UpdateSmContextRequest{}
	data := models.NewSmContextUpdateData()
	data.SetN2SmInfoType(models.N2SMINFOTYPE_PATH_SWITCH_REQ)
	request.SetJsonData(*data)
	request.SetBinaryDataN2SmInformation(n1SmMessageFile(t, encodeTransfer(t, transfer)))

	return request
}

func handoverPrepared(t *testing.T) models.UpdateSmContextRequest {
	transfer := ngapType.HandoverRequestAcknowledgeTransfer{DLNGUUPTNLInformation: targetGTPTunnel()}
	transfer.QosFlowSetupResponseList.List = []ngapType.QosFlowItemWithDataForwarding{{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1}}}

	request := models.UpdateSmContextRequest{}
	data := models.NewSmContextUpdateData()
	data.SetHoState(models.HOSTATE_PREPARED)
	request.SetJsonData(*data)
	request.SetBinaryDataN2SmInformation(n1SmMessageFile(t, encodeTransfer(t, transfer)))

	return request
}

func establishmentSetupResponse(t *testing.T) models.UpdateSmContextRequest {
	transfer := ngapType.PDUSessionResourceSetupResponseTransfer{}
	transfer.DLQosFlowPerTNLInformation.UPTransportLayerInformation = targetGTPTunnel()
	transfer.DLQosFlowPerTNLInformation.AssociatedQosFlowList.List = []ngapType.AssociatedQosFlowItem{
		{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1}},
	}

	request := models.UpdateSmContextRequest{}
	data := models.NewSmContextUpdateData()
	data.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_SETUP_RSP)
	request.SetJsonData(*data)
	request.SetBinaryDataN2SmInformation(n1SmMessageFile(t, encodeTransfer(t, transfer)))

	return request
}

// sendN2 delivers an N2 update to a session the user plane answers with verdict, and returns the
// records it drew.
func sendN2(t *testing.T, verdict smf_context.PFCPSessionResponseStatus,
	build func(*testing.T) models.UpdateSmContextRequest,
) (*liModifications, *smf_context.SMContext) {
	t.Helper()
	calls := captureLIModifications(t)
	smContext := sessionTheUserPlaneAnswers(t, verdict)
	for _, dp := range smContext.Tunnel.DataPathPool {
		for _, pdr := range dp.FirstDPNode.DownLinkTunnel.PDR {
			pdr.FAR.ForwardingParameters = &smf_context.ForwardingParameters{}
		}
	}

	txn := &transaction.Transaction{Req: build(t), Ctxt: smContext}
	awaitHandler(t, func() {
		// A failed modification is answered with an error, which is what some cases drive.
		if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
			t.Logf("the update was answered with an error: %v", err)
		}
	})

	if len(smContext.SBIPFCPCommunicationChan) != 0 {
		t.Fatal("the answer was never read: the test did not reach the path it is about")
	}

	return calls, smContext
}

// A handover modifies the PDU session (TS 33.128 clause 6.2.3.2.3, the handover cases of TS 23.502
// clauses 4.9.1.2 and 4.9.1.3). It is reported once the user plane has carried out the
// modification, before the AMF is answered, and reported failed when the user plane does not.
func TestAHandoverIsReportedAsAModification(t *testing.T) {
	for name, build := range map[string]func(*testing.T) models.UpdateSmContextRequest{
		"Xn path switch":       pathSwitchRequest,
		"N2 handover prepared": handoverPrepared,
	} {
		for _, tc := range []struct {
			verdict      smf_context.PFCPSessionResponseStatus
			wantModified int
			wantRejects  int
		}{
			{smf_context.SessionUpdateSuccess, 1, 0},
			{failedModificationVerdicts[0], 0, 1},
			{failedModificationVerdicts[1], 0, 1},
		} {
			t.Run(name+"/"+tc.verdict.String(), func(t *testing.T) {
				calls, smContext := sendN2(t, tc.verdict, build)

				if calls.modified != tc.wantModified || len(calls.rejects) != tc.wantRejects {
					t.Fatalf("modification records = %d and failed-modification records = %d, want %d and %d",
						calls.modified, len(calls.rejects), tc.wantModified, tc.wantRejects)
				}
				for _, r := range calls.rejects {
					if r.pduSessionID != smContext.PDUSessionID || r.cause != nasMessage.Cause5GSMRequestRejectedUnspecified {
						t.Errorf("failed-modification record names session %d with cause %d, want %d and %d",
							r.pduSessionID, r.cause, smContext.PDUSessionID, nasMessage.Cause5GSMRequestRejectedUnspecified)
					}
				}
			})
		}
	}
}

// The N2 resource setup response that completes an establishment, or a service request, sends a
// PFCP modification too, and is not a PDU session modification either.
func TestASetupResponseIsNotReportedAsAModification(t *testing.T) {
	verdicts := append([]smf_context.PFCPSessionResponseStatus{smf_context.SessionUpdateSuccess}, failedModificationVerdicts...)
	for _, verdict := range verdicts {
		t.Run(verdict.String(), func(t *testing.T) {
			calls, _ := sendN2(t, verdict, establishmentSetupResponse)

			if calls.modified != 0 || len(calls.rejects) != 0 {
				t.Errorf("modification records = %d and failed-modification records = %d for a setup response, want none",
					calls.modified, len(calls.rejects))
			}
		})
	}
}

// A network-requested modification is reported when the UE completes it and the session is back to
// PDU SESSION ACTIVE (TS 33.128 clause 6.2.3.2.3), once. A second Complete answers a Command whose
// procedure has ended, and reports nothing.
func TestANetworkModificationIsReportedWhenTheUECompletesIt(t *testing.T) {
	calls := captureLIModifications(t)
	s := newDeferralSession(t)

	s.notify(t)
	s.waitForSend(t, "the modification")
	s.waitUntilArmed(t, 1)
	if calls.modified != 0 {
		t.Fatalf("modification records = %d before the UE completed the modification, want 0", calls.modified)
	}

	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	if calls.modified != 1 {
		t.Fatalf("modification records = %d once the UE completed the modification, want 1", calls.modified)
	}

	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	if calls.modified != 1 || len(calls.rejects) != 0 {
		t.Errorf("modification records = %d and failed-modification records = %d after a repeated Complete, want 1 and 0",
			calls.modified, len(calls.rejects))
	}
}

// The UE refusing a network-requested modification is a failed modification (TS 33.128 clause
// 6.2.3.2.6), reported with the cause the UE gave.
func TestAModificationCommandRejectIsReported(t *testing.T) {
	calls := captureLIModifications(t)
	s := newDeferralSession(t)

	s.notify(t)
	s.waitForSend(t, "the modification")
	s.waitUntilArmed(t, 1)

	s.answer(t, nas.MsgTypePDUSessionModificationCommandReject)

	if calls.modified != 0 || len(calls.rejects) != 0 {
		t.Errorf("modification records = %d and network-refused records = %d for a modification the UE refused, want 0 and 0",
			calls.modified, len(calls.rejects))
	}
	if len(calls.commandRejects) != 1 || calls.commandRejects[0] != nasMessage.Cause5GSMRequestRejectedUnspecified {
		t.Errorf("Command Reject records = %v, want one with cause %d", calls.commandRejects,
			nasMessage.Cause5GSMRequestRejectedUnspecified)
	}
}

// The SMF refusing a UE-requested modification is a failed modification (TS 33.128 clause
// 6.2.3.2.6), reported with the cause the reject carries and the PDU session identity the request
// named.
func TestARefusedUeModificationIsReported(t *testing.T) {
	const pti = uint8(7)
	for _, tc := range []struct {
		name      string
		requested int32
		want      uint8
	}{
		{"its own session", 10, nasMessage.Cause5GSMServiceOptionNotSupported},
		{"another session", 11, nasMessage.Cause5GSMInvalidPDUSessionIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := captureLIModifications(t)

			postUpdateSmContext(t, craftModificationRequest(t, tc.requested, pti), activeSmContext(10))

			want := liReject{pduSessionID: tc.requested, cause: tc.want}
			if len(calls.rejects) != 1 || calls.rejects[0] != want {
				t.Errorf("failed-modification records = %+v, want [%+v]", calls.rejects, want)
			}
		})
	}
}
