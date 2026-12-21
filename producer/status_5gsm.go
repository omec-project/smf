// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"net/http"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/util"
)

// handle5GSMStatus acts on a 5GSM STATUS from the UE, by the cause it carries (TS 24.501 clause
// 6.5.3). Ignored, the Command it answers was retransmitted until T3591 gave up, and a session the UE
// no longer has was kept. The caller holds SMLock.
func handle5GSMStatus(smContext *context.SMContext, response *models.UpdateSmContext200Response, status *nasMessage.Status5GSM) {
	pduSessionID, pti, cause := int32(status.GetPDUSessionID()), status.GetPTI(), status.GetCauseValue()
	smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, 5GSM STATUS received for pdu session %d (pti %d), 5GSM cause %d, state %s",
		pduSessionID, pti, cause, smContext.SMContextState.String())

	// TS 24.501 clause 7.3.2 d): a message for another session than the one it reached is ignored.
	if pduSessionID != smContext.PDUSessionID {
		smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the 5GSM STATUS is not for this session, %d; ignoring it", smContext.PDUSessionID)
		return
	}

	// A release awaiting the UE's answer is a procedure these causes end and whose T3592 they stop
	// (TS 24.501 clause 6.5.3). The SMF has already decided the session goes, so ending the release
	// is releasing the session locally, as T3592's last expiry would.
	if smContext.NwReleasePending && statusEndsRelease(cause, pti, smContext.ReleasePti) {
		smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the 5GSM STATUS ends the release in progress")
		releaseLocallyLocked(smContext, response)
		return
	}

	switch cause {
	case nasMessage.Cause5GSMInvalidPDUSessionIdentity:
		releaseLocallyLocked(smContext, response)

	case nasMessage.Cause5GSMPTIMismatch:
		// The identity of the UE's own request, which the Establishment Accept carried. A release the
		// UE has requested since has replaced it, and then the session is on its way out already. So
		// is a session whose release is pending: Pti may by then hold a refused request's identity,
		// and a #47 about that must not end the release (the check above has taken the one that can).
		if pti != context.PTI && pti == smContext.Pti && !isSmContextInactive(smContext.SMContextState) && !smContext.NwReleasePending {
			releaseLocallyLocked(smContext, response)
			return
		}
		abortModificationOnStatusLocked(smContext, pti, cause)

	case nasMessage.Cause5GSMInvalidPTIValue:
		abortModificationOnStatusLocked(smContext, pti, cause)

	case nasMessage.Cause5GSMInvalidMandatoryInformation, nasMessage.Cause5GSMMessageTypeNonExistentOrNotImplemented:
		// These end the procedure related to the PTI or to the PDU session, so the PTI need not match.
		abortModificationOnStatusLocked(smContext, context.PTI, cause)

	default:
		// Left to the implementation by TS 24.501 clause 6.5.3: a procedure in progress runs on, and
		// ends with the UE's answer or with its timer.
	}
}

// statusEndsRelease reports whether a 5GSM STATUS ends a release whose Command carried releasePti
// (TS 24.501 clause 6.5.3): #47 and #81 end the procedure of the PTI they carry, #43, #96 and #97
// the procedure of the PDU session whatever the PTI.
func statusEndsRelease(cause, pti, releasePti uint8) bool {
	switch cause {
	case nasMessage.Cause5GSMPTIMismatch, nasMessage.Cause5GSMInvalidPTIValue:
		return pti == releasePti
	case nasMessage.Cause5GSMInvalidPDUSessionIdentity,
		nasMessage.Cause5GSMInvalidMandatoryInformation,
		nasMessage.Cause5GSMMessageTypeNonExistentOrNotImplemented:
		return true
	default:
		return false
	}
}

// abortModificationOnStatusLocked abandons the network-requested modification in progress, as a
// Modification Command Reject does. Every Command carries the core-initiated PTI, so a status with
// another is about no procedure of the network. The caller holds SMLock.
func abortModificationOnStatusLocked(smContext *context.SMContext, pti, cause uint8) {
	if pti != context.PTI || !smContext.NwModificationPending {
		smContext.SubPduSessLog.Warnln("PDUSessionSMContextUpdate, the 5GSM STATUS is about no procedure in progress; ignoring it")
		return
	}
	if smContext.NwModificationUnsent {
		smContext.SubPduSessLog.Warnln("PDUSessionSMContextUpdate, the 5GSM STATUS arrived before this modification's Command was sent; it is about an earlier one, ignoring it")
		return
	}

	abandonModificationUnderLock(smContext, "5gsm_status", fmt.Sprintf("5gsm_cause_%d", cause))
}

// releaseLocallyLocked releases a PDU session the UE does not have, without NAS signalling to it (TS
// 24.501 clause 6.5.3, cause #43). The policy association, the user plane and the context are
// removed, the radio is asked to release its resources, and the AMF is told that the session is gone.
// The caller holds SMLock, so neither the PCF nor the user plane is waited for without a bound: the
// session goes whether or not they answer.
//
// A modification whose Command is not sent yet does not hold it back. It is a correction waiting to
// start: the status is handled in the session's transaction slot, which a modification that is being
// programmed holds itself, so no other exchange is on the session's one PFCP channel. The correction
// finds the session released when its turn comes, and is dropped (ApplyModification).
func releaseLocallyLocked(smContext *context.SMContext, response *models.UpdateSmContext200Response) {
	if smContext.SMContextState == context.SmStateRelease {
		return
	}
	smContext.SubPduSessLog.Warnln("PDUSessionSMContextUpdate, the UE does not have this PDU session; releasing it locally")

	// Best effort: the session goes whether or not the radio can be asked to release its resources.
	if releaseSessionLocallyLocked(smContext) {
		addN2ReleaseCommand(smContext, response)
	}

	jsonData := response.GetJsonData()
	jsonData.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
	response.SetJsonData(jsonData)

	context.RemoveSMContextLocked(smContext)
	notifyReleased(smContext)
}

// releaseSessionLocallyLocked ends the session's NAS timers, terminates its policy association and
// releases its user plane, waiting a bounded time for the user plane's verdict. It reports whether
// there was a user plane to release, so that a caller with a response to fill can ask the radio to
// release its resources too. The caller holds SMLock and removes the context afterwards.
func releaseSessionLocallyLocked(smContext *context.SMContext) (hadUserPlane bool) {
	// Lawful Interception IRI-POI: the session ends here, and owes the release record and the
	// withdrawal of its triggers, ahead of the user plane as on every other release path. A release
	// that reported both when it began reports nothing more; the ones that reach here with neither
	// done are a 5GSM STATUS saying the UE has no such session, T3592's last expiry, and the Release
	// Complete of a Command that answered a modification the SMF could not carry out. Silent no-op
	// unless LI is configured.
	reportAndUntask(smContext)

	smContext.StopT3591()
	smContext.StopT3592()

	terminatePolicyAssociation(smContext, models.NewReleaseSmContextRequest())

	if smContext.Tunnel == nil {
		return false
	}
	smContext.ChangeState(context.SmStatePfcpRelease)
	if err := releaseTunnelBounded(smContext); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, PFCP session release failed: %v", err)
	}
	return true
}

// terminatePolicyAssociation is the policy association termination a local release makes, behind a
// seam so that a test can see it without a PCF.
var terminatePolicyAssociation = deleteSmPolicyAssociationLocked

// notifyReleased tells the AMF that the session is gone. Not waited for: the AMF takes what concerns
// a UE in turn, and it is still waiting for the answer to the update that carried the UE's message.
// A seam, so that a test sees the notification and does not leave it running.
var notifyReleased = func(smContext *context.SMContext) {
	uri, log := smContext.SmStatusNotifyUri, smContext.SubPduSessLog
	go func() {
		if problemDetails, err := consumer.SendSMContextStatusNotification(uri); err != nil || problemDetails != nil {
			log.Warnf("SM context status notification failed: %+v, %v", problemDetails, err)
		}
	}()
}

// stageN2Payload writes the N2 release request's payload file, behind a seam so that a test can
// have it fail on its own.
var stageN2Payload = util.CreatePayloadTempFile

// addN2ReleaseCommand puts in response the command for the radio to release the session's resources,
// and reports whether it could.
func addN2ReleaseCommand(smContext *context.SMContext, response *models.UpdateSmContext200Response) (added bool) {
	buf, err := context.BuildPDUSessionResourceReleaseCommandTransfer(smContext)
	if err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build PDUSessionResourceReleaseCommandTransfer failed: %+v", err)
		return false
	}
	tmpFile, err := stageN2Payload(buf)
	if err != nil {
		smContext.SubPduSessLog.Errorln(err)
		return false
	}
	response.SetBinaryDataN2SmInformation(tmpFile)
	jsonData := response.GetJsonData()
	jsonData.SetN2SmInfo(models.RefToBinaryData{ContentId: "PDUResourceReleaseCommand"})
	jsonData.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_REL_CMD)
	response.SetJsonData(jsonData)
	return true
}

// deleteSmPolicyAssociationLocked terminates the session's policy association, and counts it. A
// failure is logged: the session goes all the same. The caller holds SMLock.
func deleteSmPolicyAssociationLocked(smContext *context.SMContext, request *models.ReleaseSmContextRequest) {
	nfInstanceID, operation := context.SMF_Self().NfInstanceID, string(svcmsgtypes.SmPolicyAssociationDelete)
	metrics.IncrementSvcPcfMsgStats(nfInstanceID, operation, "Out", "", "")
	httpStatus, err := consumer.SendSMPolicyAssociationDelete(smContext, request)
	if err != nil {
		metrics.IncrementSvcPcfMsgStats(nfInstanceID, operation, "In", http.StatusText(httpStatus), err.Error())
		smContext.SubCtxLog.Errorf("SM policy delete error [%v]", err)
		return
	}
	metrics.IncrementSvcPcfMsgStats(nfInstanceID, operation, "In", http.StatusText(httpStatus), "")
	smContext.SubCtxLog.Infof("SM policy delete success with http status [%v]", httpStatus)
}
