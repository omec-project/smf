// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/smferrors"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/smf/util"
	"github.com/omec-project/util/httpwrapper"
)

type pfcpAction struct {
	sendPfcpModify, sendPfcpDelete bool
	// armT3592 asks for T3592 to be started for the pending release once the update has finished
	// its PFCP work and its answer, which carries the Release Command, is ready to go to the AMF.
	// Started earlier, a slow PFCP deletion would use up the first interval before the Command had
	// even left, and the first retransmission would follow it at once.
	armT3592 bool
	// handover marks the PFCP modification as a handover's (an Xn path switch, or an N2
	// handover's preparation), which TS 33.128 clause 6.2.3.2.3 counts as a PDU session
	// modification. The other modifications this path sends activate or deactivate the user plane
	// or complete an establishment, and are not reported as one.
	handover bool
}

type pfcpParam struct {
	pdrList   []*context.PDR
	farList   []*context.FAR
	barList   []*context.BAR
	qerList   []*context.QER
	removePDR []*context.PDR // Add for teardown
	removeFAR []*context.FAR
	removeQER []*context.QER
	// What BuildPfcpParam could not build. It logs and skips a rule it cannot program, so the
	// lists above can be short of the update, or empty, with nothing in them saying so.
	unbuilt []error
	// The established PDRs the build changed in place, as they were before, for a modification
	// the user plane does not accept to put back.
	requalified []requalifiedPDR
	// The QERs BuildPfcpParam allocated, by UPF and identifier, other than the added rules' own: those
	// are found on the rules' PDRs, and these need not be on any once the build is taken back.
	builtQERs map[*context.UPF]map[uint32]*context.QER
}

// recordBuilt records that the build allocated qer from upf's pool.
func (p *pfcpParam) recordBuilt(upf *context.UPF, qer *context.QER) {
	if p.builtQERs == nil {
		p.builtQERs = map[*context.UPF]map[uint32]*context.QER{}
	}
	if p.builtQERs[upf] == nil {
		p.builtQERs[upf] = map[uint32]*context.QER{}
	}
	p.builtQERs[upf][qer.QERID] = qer
}

// requalifiedPDR is an established PDR the build changed, with what it carried before.
type requalifiedPDR struct {
	pdr        *context.PDR
	qer        []*context.QER
	precedence uint32
	state      context.RuleState
	localFTeid *context.FTEID
}

func buildAccessForwardingParameters(smContext *context.SMContext,
	current *context.ForwardingParameters,
) *context.ForwardingParameters {
	forwardingParameters := &context.ForwardingParameters{
		DestinationInterface: context.DestinationInterface{
			InterfaceValue: context.DestinationInterfaceAccess,
		},
		NetworkInstance: []byte(smContext.Dnn),
	}

	if current != nil {
		forwardingParameters.PFCPSMReqFlags = current.PFCPSMReqFlags
		forwardingParameters.ForwardingPolicyID = current.ForwardingPolicyID
		if current.OuterHeaderCreation != nil {
			outerHeaderCreation := *current.OuterHeaderCreation
			forwardingParameters.OuterHeaderCreation = &outerHeaderCreation
		}
	}

	if forwardingParameters.OuterHeaderCreation == nil &&
		smContext.Tunnel != nil && smContext.Tunnel.ANInformation.IPAddress != nil {
		forwardingParameters.OuterHeaderCreation = &context.OuterHeaderCreation{
			OuterHeaderCreationDescription: context.OuterHeaderCreationGtpUUdpIpv4,
			Teid:                           smContext.Tunnel.ANInformation.TEID,
			Ipv4Address:                    smContext.Tunnel.ANInformation.IPAddress.To4(),
		}
	}

	return forwardingParameters
}

// collectHoFARsForPFCPModify iterates over activated data path DL FARs that are
// marked RULE_UPDATE (set by HandleHandoverRequestAcknowledgeTransfer) and
// accumulates them into param. It returns a PendingUPF map; the caller should
// assign it to smContext.PendingUPF only when a PFCP modify will be sent.
func collectHoFARsForPFCPModify(smContext *context.SMContext, param *pfcpParam) context.PendingUPF {
	pendingUPF := make(context.PendingUPF)
	if smContext.Tunnel == nil {
		return pendingUPF
	}
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		if !dataPath.Activated {
			continue
		}
		ANUPF := dataPath.FirstDPNode
		for _, DLPDR := range ANUPF.DownLinkTunnel.PDR {
			if DLPDR.FAR.State != context.RULE_UPDATE {
				continue
			}
			param.pdrList = append(param.pdrList, DLPDR)
			param.farList = append(param.farList, DLPDR.FAR)
			pendingUPF[smContext.PFCPContextKeyOrAddress(ANUPF.UPF.NodeID)] = true
		}
	}
	return pendingUPF
}

func readBinaryN2SmInformation(file *os.File) ([]byte, error) {
	if file == nil {
		return nil, nil
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	return io.ReadAll(file)
}

func HandleUpdateN1Msg(txn *transaction.Transaction, response *models.UpdateSmContext200Response, pfcpAction *pfcpAction) error {
	body := txn.Req.(models.UpdateSmContextRequest)
	smContext := txn.Ctxt.(*context.SMContext)

	if body.HasBinaryDataN1SmMessage() {
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, Binary Data N1 SmMessage isn't nil")
		file := body.GetBinaryDataN1SmMessage()
		if file == nil {
			err := fmt.Errorf("binary N1 SM message payload is nil")
			errBody := models.NewUpdateSmContext400Response()
			errBody.SetJsonData(models.SmContextUpdateError{Error: smferrors.N1SmError})
			txn.Rsp = &httpwrapper.Response{
				Status: http.StatusForbidden,
				Body:   errBody,
			}
			return err
		}
		m := nas.NewMessage()
		_, err := file.Seek(0, io.SeekStart) // Ensure the file pointer is at the beginning
		if err != nil {
			errBody := models.NewUpdateSmContext400Response()
			errBody.SetJsonData(models.SmContextUpdateError{Error: smferrors.N1SmError})
			txn.Rsp = &httpwrapper.Response{
				Status: http.StatusForbidden,
				Body:   errBody,
			}
			return err
		}
		fileContents, err := io.ReadAll(file)
		if err != nil {
			smContext.SubPduSessLog.Errorf("read file error: %+v", err)
			errBody := models.NewUpdateSmContext400Response()
			errBody.SetJsonData(models.SmContextUpdateError{Error: smferrors.N1SmError})
			txn.Rsp = &httpwrapper.Response{
				Status: http.StatusForbidden,
				Body:   errBody,
			}
			return err
		}
		err = m.GsmMessageDecode(&fileContents)
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, Update SM Context Request N1SmMessage:", m)
		if err != nil {
			smContext.SubPduSessLog.Error(err)
			errBody := models.NewUpdateSmContext400Response()
			errBody.SetJsonData(models.SmContextUpdateError{Error: smferrors.N1SmError})
			txn.Rsp = &httpwrapper.Response{
				Status: http.StatusForbidden,
				Body:   errBody,
			}
			return err
		}
		switch m.GsmHeader.GetMessageType() {
		case nas.MsgTypePDUSessionReleaseRequest:
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N1 Msg PDU Session Release Request received")
			pduSessIDRelReq := int32(m.PDUSessionReleaseRequest.GetPDUSessionID())
			smContext.SubPduSessLog.Debugln("PDU Session ID in Rel Req:", pduSessIDRelReq)
			// The session is being released. Checked before the PTI is recorded below, so that a
			// refused request cannot change the PTI the release's Command carries.
			if smContext.NwReleasePending && pduSessIDRelReq == smContext.PDUSessionID {
				if m.PDUSessionReleaseRequest.GetPTI() == smContext.ReleasePti {
					// The UE repeating the request the Command answers (its T3582 expired, TS 24.501
					// subclause 6.4.3.5 item a), so the Command did not reach it. That is the same
					// procedure, not a collision: send the Command again now rather than wait for
					// T3592, which keeps running so that the release still ends in bounded time.
					smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, retransmitted PDU Session Release Request during the release: resending Release Command")
					// The N2 release request goes again only while the radio has not answered it, as for
					// T3592's copies (TS 23.502 clause 4.3.4.2 step 3b).
					// One that cannot be staged is refused, as for the first Command; T3592 goes on.
					if !buildPDUSessionReleaseN1N2(smContext, response, smContext.ReleasePti, releaseCarriesN2(smContext)) {
						return refuseUnstagedReleaseCommand(smContext, txn, response)
					}
					break
				}
				// A new request: TS 24.501 subclause 6.3.3.5 item c) has it ignored, and the
				// network's release goes on.
				smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, ignoring PDU Session Release Request for pdu session %d: its release is in progress (TS 24.501 subclause 6.3.3.5 item c)",
					pduSessIDRelReq)
				break
			}
			// Record the procedure transaction identity before the PDU session id is compared: the
			// mismatch branch answers with a release reject built from the SM context but never
			// reaches HandlePDUSessionReleaseRequest, which is otherwise the only place it is
			// stored, so the reject would carry an identity the UE cannot match to its request.
			smContext.Pti = m.PDUSessionReleaseRequest.GetPTI()
			pduSessIDSmCxt := smContext.PDUSessionID
			smContext.SubPduSessLog.Debugln("PDU Session ID in SM Context:", pduSessIDSmCxt)
			if smContext.SMContextState != context.SmStateActive {
				// Wait till the state becomes SmStateActive again
				// TODO: implement sleep wait in concurrent architecture
				smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, SM Context State[%v] should be SmStateActive", smContext.SMContextState.String())
			}
			if pduSessIDRelReq == pduSessIDSmCxt {
				if isSmContextInactive(smContext.SMContextState) {
					if smContext.SMContextState == context.SmStateInActivePending {
						// The release is already in progress but this process has no record of it: the
						// context was restored without it. HandlePDUSessionReleaseRequest (UE IP
						// release) and the PFCP delete it triggers below must only run once, but the
						// UE only retransmits here because the first PDU Session Release Command
						// (TS 24.501 clause 6.3.3.3) never reached it, e.g. it was lost over the air.
						// Resend the N1/N2 Release Command so the retry can still complete the
						// handshake, without repeating the cleanup or disturbing the state the
						// pending PFCP delete answer still needs, and start T3592 for it.
						smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, retransmitted PDU Session Release Request: resending Release Command, SM context state[%v]",
							smContext.SMContextState.String())
						// A Command that could not be staged is answered as for a new request: the UE's
						// T3582 repeats the request, and nothing is left without a Command or T3592.
						if !buildPDUSessionReleaseN1N2(smContext, response, smContext.Pti, releaseCarriesN2(smContext)) {
							return refuseUnstagedReleaseCommand(smContext, txn, response)
						}
						if beginReleaseLocked(smContext, smContext.Pti) {
							pfcpAction.armT3592 = true
						}
						break
					}
					if smContext.SMContextState == context.SmStateInit {
						// TS 24.501 subclause 6.4.2.6 item b): a session that was never established has
						// no release to resend, but the request still needs a NAS answer -- #43 invalid
						// PDU session identity -- or the UE's own release procedure retransmits until
						// its timer expires. State stays SmStateInit: there is nothing to clean up.
						smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, rejecting PDU Session Release Request for a never-established session: SM context state[%v]",
							smContext.SMContextState.String())
						// Lawful Interception IRI-POI: a refused release, as on the mismatched
						// identity below, reported with the cause the reject carries.
						liReportReleaseReject(smContext, pduSessIDRelReq, smferrors.ErrorCause["InvalidPDUSessionIdentity"])
						buildPDUSessionReleaseReject(smContext, response, pduSessIDRelReq, "InvalidPDUSessionIdentity")
						break
					}
					// SmStateRelease: the N1 PDUSessionReleaseComplete handler or the N2
					// duplicate-session-ID handler above already removed the context earlier in this
					// same update. This guard only applies to a release request naming the session the
					// context actually holds: a mismatched identity must still fall through to the
					// reject branch below regardless of state.
					smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring PDU Session Release Request: SM context state[%v] has no active user plane",
						smContext.SMContextState.String())
					break
				}
				// TS 24.501 subclause 6.4.3.3: the network answers with its own release procedure,
				// whose Command starts T3592 (subclause 6.3.3.2) once the update's PFCP work is done.
				// The Command is staged before anything is torn down: without it the session would be
				// released with no Command to the UE and no T3592 to end it, and held for good. A
				// failure leaves the session as it was, and the UE's T3582 repeats the request
				// (subclause 6.4.3.5 item a).
				releasePti := m.PDUSessionReleaseRequest.GetPTI()
				if !buildPDUSessionReleaseN1N2(smContext, response, releasePti, releaseCarriesN2(smContext)) {
					return refuseUnstagedReleaseCommand(smContext, txn, response)
				}
				// Recorded, and stored, while the session still holds its UE address: the user plane's
				// rules for it go only with the PFCP deletion below, and a restart in between must find
				// the address reserved, not free to give to another UE while those rules still forward
				// its traffic. The address is freed after.
				if beginReleaseLocked(smContext, releasePti) {
					pfcpAction.armT3592 = true
				}
				smContext.HandlePDUSessionReleaseRequest(m.PDUSessionReleaseRequest)

				if smContext.Tunnel != nil {
					smContext.ChangeState(context.SmStatePfcpModify)
					smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
					// Send release to UPF
					// releaseTunnel(smContext)
					pfcpAction.sendPfcpDelete = true
				} else {
					smContext.ChangeState(context.SmStateModify)
					smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
				}
			} else {
				smContext.SubPduSessLog.Errorf("Invalid PDU Session ID")
				// Same cause key the reject is built from, so the record and the
				// wire cannot disagree.
				liReportReleaseReject(smContext, pduSessIDRelReq, smferrors.ErrorCause["InvalidPDUSessionIdentity"])
				buildPDUSessionReleaseReject(smContext, response, pduSessIDRelReq, "InvalidPDUSessionIdentity")
				// A session being released keeps its state: SmStateModify would have the update end
				// with it marked active, though its release and T3592 go on.
				if smContext.NwReleasePending {
					break
				}
				smContext.ChangeState(context.SmStateModify)
				smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
			}
		case nas.MsgTypePDUSessionModificationRequest:
			// TS 23.502 subclause 4.3.3.2 step 3a: the refusal goes back in the UpdateSmContext
			// response. BuildAndSendQosN1N2TransferMsg is the step 3b helper for a
			// network-requested modification and must not be used here.
			pduSessIDModReq := int32(m.PDUSessionModificationRequest.GetPDUSessionID())
			pti := m.PDUSessionModificationRequest.GetPTI()
			logModificationRequestCause(smContext, m.PDUSessionModificationRequest)

			// TS 24.501 subclause 6.3.2.5 item d: a UE request for the session the network is
			// already modifying is disregarded, not refused. The network's own procedure carries
			// on as if the request had never arrived — so no reject, no state change, and T3591
			// keeps running. Refusing here would answer a procedure the UE is entitled to have
			// ignored, and the UE would apply the back-off #32 asks for on a session that is
			// about to change anyway.
			// Read directly: HandlePDUSessionSMContextUpdate holds SMLock across this whole
			// function, and taking it again would deadlock the session permanently.
			sessionID, state := smContext.PDUSessionID, smContext.SMContextState
			// TS 24.501 subclause 6.3.3.5 item b): a UE request for the session the network is
			// releasing is likewise disregarded while the release awaits the UE's answer.
			if smContext.NwReleasePending && pduSessIDModReq == sessionID {
				smContext.SubPduSessLog.Infof(
					"PDUSessionSMContextUpdate, N1 Msg PDU Session Modification Request received for pdu session %d (pti %d) while the network is releasing it; disregarding it per TS 24.501 subclause 6.3.3.5 item b",
					pduSessIDModReq, pti)
				break
			}
			// NwModificationPending and not modificationInProgressLocked: TS 24.501 subclause
			// 6.3.2.5 d) is about the network's procedure in PDU SESSION MODIFICATION PENDING,
			// which ends with the UE's own answer. Waiting for the radio's answer after that is this
			// SMF's own N2-side ordering, and the UE's request is no collision with it.
			collision := smContext.NwModificationPending && pduSessIDModReq == sessionID
			if collision {
				// Sub-item i would have the URSP rule enforcement reports IE consumed before
				// ignoring the rest. github.com/omec-project/nas/v2 does not decode that IE — the
				// message struct has no field for it — so no report can reach this point and
				// sub-item ii is the whole of the reachable behaviour.
				smContext.SubPduSessLog.Infof(
					"PDUSessionSMContextUpdate, N1 Msg PDU Session Modification Request received for pdu session %d (pti %d) while the network is modifying it; disregarding it per TS 24.501 subclause 6.3.2.5 item d",
					pduSessIDModReq, pti)
				break
			}

			// Decided from the snapshot taken above rather than re-read: the state is written under
			// SMLock by other goroutines, and choosing the cause from one value while logging
			// another would make the log unusable for exactly the case worth investigating.
			// Each arm passes its cause as a literal rather than assigning one variable, so that
			// the error-key scan in smferrors can enumerate the keys this path uses.
			var refusal error
			switch {
			case pduSessIDModReq != sessionID:
				// An identity the SMF does not hold for this context.
				refusal = refuseUeRequestedModification(smContext, response, pduSessIDModReq, pti, state,
					"InvalidPDUSessionIdentity")
			case state == context.SmStateInit, state == context.SmStateInActivePending:
				// Established but on the way out, or never established. TS 24.501 subclause
				// 6.4.2.6 item b: an inactive PDU session identity takes #43, not the refusal.
				refusal = refuseUeRequestedModification(smContext, response, pduSessIDModReq, pti, state,
					"InvalidPDUSessionIdentity")
			default:
				refusal = refuseUeRequestedModification(smContext, response, pduSessIDModReq, pti, state,
					"ModificationNotSupported")
			}
			if refusal != nil {
				return refusal
			}

		case nas.MsgTypePDUSessionModificationComplete:
			smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, N1 Msg PDU Session Modification Complete received")
			// A modification the release ended is not committed by a late answer to it.
			if smContext.NwReleasePending {
				smContext.SubPduSessLog.Warnln("PDUSessionSMContextUpdate, the Modification Complete arrived during the release; ignoring it")
				break
			}
			// Another session's answer must not end this session's procedure. TS 24.501 subclause
			// 7.3.2 d) has the network ignore a 5GSM message whose PDU session identity does not
			// match an existing PDU session, and this context is the session the message reached.
			if id := int32(m.PDUSessionModificationComplete.GetPDUSessionID()); id != smContext.PDUSessionID {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Modification Complete carries PDU session ID %d, not this session's %d; ignoring it",
					id, smContext.PDUSessionID)
				break
			}
			// Nor does an answer to a procedure the network is not running. Every Command it sends carries
			// the core-initiated PTI, and TS 24.501 subclause 7.3.1 a) has an answer whose PTI matches no
			// PTI in use refused with 5GSM STATUS cause 47, which this SMF has no message path for.
			if pti := m.PDUSessionModificationComplete.GetPTI(); pti != context.PTI {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Modification Complete carries PTI %d, not the Command's %d; ignoring it",
					pti, context.PTI)
				break
			}
			// Nor may a late answer to an earlier Command end a procedure whose own Command has not
			// gone out: the UE has nothing of this one to answer yet.
			if smContext.NwModificationPending && smContext.NwModificationUnsent {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, a Modification Complete arrived before this modification's Command was sent; it answers an earlier one, ignoring it")
				break
			}
			// The modification is complete only now. Committing on the UE's acknowledgement rather
			// than when the command was sent is what keeps the SMF's record of the session in step
			// with what the UE is actually running, so the next modification computes its delta
			// against the parameters in force.
			//
			// Stopping the timer and taking the realignment marker happen together, under one hold
			// of the lock. Where the radio access network established only part of this
			// modification, what it established is what the session has, so the pending update is
			// pruned to that before it becomes the record — committing the whole of it would record
			// flows that do not exist. Releasing the lock between the two would let a modification
			// starting on another goroutine replace the pending update in the gap, and this would
			// then prune and commit that one instead.
			// SMLock is already held by HandlePDUSessionSMContextUpdate for the whole of this
			// function, so nothing here may take it. Everything below is therefore one atomic
			// section by construction rather than by locking.
			// Read before StopT3591, which ends the modification: a Complete with none pending answers a
			// Command whose procedure is over, and reports nothing.
			modified := smContext.NwModificationPending
			smContext.StopT3591()
			realign := smContext.Realign
			smContext.Realign = nil
			var corrective *qos.PolicyUpdate
			// Both have answered once the radio has, so the PCF is told the outcome -- before the
			// refused flows are pruned, as the report names what was refused.
			if len(smContext.SmPolicyUpdates) > 0 && !smContext.RanAnswerPending {
				answer := radioAnswer{}
				if realign != nil {
					answer.refusedQFIs = realign.RefusedQFIs
				}
				reportAnsweredLocked(smContext, smContext.SmPolicyUpdates[0], answer)
			}
			if realign != nil && len(smContext.SmPolicyUpdates) > 0 {
				corrective = smContext.SmPolicyUpdates[0].RemoveFlows(qos.RefusedFlowSet(realign.RefusedQFIs))
			}

			// The radio may not have answered yet: on a short link the UE completes first, and then
			// there is no realignment marker to read and the update below is committed whole. The
			// answer that follows would have nothing left to prune, so what it needs is kept for it
			// here -- this is the same object the commit is about to record, and the correction is
			// built from it by handleModifyResponse instead of by this branch.
			if realign == nil && smContext.RanAnswerPending && len(smContext.SmPolicyUpdates) > 0 {
				smContext.CommittedBeforeRanAnswer = smContext.SmPolicyUpdates[0]
			}
			// The procedure is not over until the radio answers, and a held decision waits for that
			// answer too -- but only for a bounded time.
			if realign == nil && smContext.RanAnswerPending {
				armRanAnswerGuardLocked(smContext)
			}

			if err := smContext.CommitSmPolicyDecisionLocked(true); err != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, committing the modification failed: %v", err)
			}
			// Lawful Interception IRI-POI: the UE has completed a network-requested modification and
			// the session is back to PDU SESSION ACTIVE (TS 33.128 clause 6.2.3.2.3).
			if modified {
				liReportModification(smContext)
			}

			// A radio that refused part of the modification needs the UE corrected first, and the
			// correction is a modification of its own: it goes ahead of any decision held behind
			// this one, which starts once the correction ends.
			if realign != nil {
				realignSession(smContext, realign, corrective)
			} else {
				startDeferredModificationLocked(smContext)
			}

		case nas.MsgTypePDUSessionModificationCommandReject:
			// Nor abandoned by one: the release has ended it already, without a revert.
			if smContext.NwReleasePending {
				smContext.SubPduSessLog.Warnln("PDUSessionSMContextUpdate, the Modification Command Reject arrived during the release; ignoring it")
				break
			}
			// As for the Complete above: another session's reject, or one to a procedure the network is not
			// running, must not abandon this procedure.
			if id := int32(m.PDUSessionModificationCommandReject.GetPDUSessionID()); id != smContext.PDUSessionID {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Modification Command Reject carries PDU session ID %d, not this session's %d; ignoring it",
					id, smContext.PDUSessionID)
				break
			}
			if pti := m.PDUSessionModificationCommandReject.GetPTI(); pti != context.PTI {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Modification Command Reject carries PTI %d, not the Command's %d; ignoring it",
					pti, context.PTI)
				break
			}
			// A Complete with nothing pending commits nothing, so it is left to run. A reject with
			// nothing pending would still report an abandonment and put the session back to Active: it
			// answers a copy of a Command whose procedure has already ended, typically in the quiet
			// interval after a retransmission.
			if !smContext.NwModificationPending {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, a Modification Command Reject, 5GSM cause %d, arrived with no modification pending; it answers a Command whose procedure has ended, ignoring it",
					m.PDUSessionModificationCommandReject.GetCauseValue())
				break
			}
			if smContext.NwModificationUnsent {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, a Modification Command Reject arrived before this modification's Command was sent; it answers an earlier one, ignoring it")
				break
			}
			cause := m.PDUSessionModificationCommandReject.GetCauseValue()
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, N1 Msg PDU Session Modification Command Reject received, 5GSM cause %d", cause)
			// Lawful Interception IRI-POI: the UE refused the modification (TS 33.128 clause 6.2.3.2.6).
			liReportModificationCommandReject(smContext, cause)
			smContext.StopT3591()
			// The UE will not apply the parameters it was given. This is an abandonment with its
			// own cause rather than a timeout, and it is reported on the same path as one, so that
			// a modification the network could not apply is countable however it failed.
			abandonModificationUnderLock(smContext, "command_reject", fmt.Sprintf("5gsm_cause_%d", cause))

		case nas.MsgTypePDUSessionReleaseComplete:
			smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, N1 Msg PDU Session Release Complete received")
			// Another session's answer must not release this one (TS 24.501 subclause 7.3.2 d).
			if id := int32(m.PDUSessionReleaseComplete.GetPDUSessionID()); id != smContext.PDUSessionID {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Release Complete carries PDU session ID %d, not this session's %d; ignoring it",
					id, smContext.PDUSessionID)
				break
			}
			// Nor an answer whose PTI is not the pending Command's, nor one when no Command is pending:
			// TS 24.501 subclause 7.3.1 a) would have either answered with 5GSM STATUS #47, which this
			// SMF has no message path for. A late or unsolicited Complete must not tear down a session
			// in use. The one exception is a context restored in SmStateInActivePending with no release
			// recorded: a record written before the release was persisted, whose Command's PTI is
			// unknown, and it takes the answer as before. A context this process holds records every
			// Command it sends, and SmStateInActivePending alone does not say one was sent: the radio's
			// release response puts a session there too.
			pti := m.PDUSessionReleaseComplete.GetPTI()
			answers := smContext.NwReleasePending && pti == smContext.ReleasePti ||
				!smContext.NwReleasePending && smContext.RestoredFromStore() &&
					smContext.SMContextState == context.SmStateInActivePending
			if !answers {
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Release Complete (PTI %d) answers no pending Command (release pending %v, PTI %d, SM context state[%v]); ignoring it",
					pti, smContext.NwReleasePending, smContext.ReleasePti, smContext.SMContextState.String())
				break
			}
			if smContext.SMContextState != context.SmStateInActivePending {
				// Wait till the state becomes SmStateActive again
				// TODO: implement sleep wait in concurrent architecture
				smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, SMContext State[%v] should be SmStateInActivePending State", smContext.SMContextState.String())
			}
			// Send Release Notify to AMF
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, send Update SmContext Response")
			jsonData := response.GetJsonData()
			jsonData.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
			response.SetJsonData(jsonData)
			// The policy association goes now (TS 23.502 clause 4.3.4.2 step 12), and so does the
			// UPF session where none was deleted yet: a release the SMF started because the user plane
			// failed a modification still holds it. releaseSessionLocallyLocked skips the user plane
			// when there is none left.
			releaseSessionLocallyLocked(smContext)
			// This is the UE's confirmation that the release procedure it started has completed
			// (TS 23.502 clause 4.3.4), and it stops T3592 (TS 24.501 subclause 6.3.3.3), which
			// RemoveSMContextLocked does. So the session is torn down here rather than left
			// registered in SmStateInit forever: RemoveSMContextLocked both removes the pool/
			// canonicalRef entries and publishes the terminal Kafka event via its own
			// ChangeState(SmStateRelease). RemoveSMContextLocked, not RemoveSMContext, since
			// HandlePDUSessionSMContextUpdate already holds smContext.SMLock and it is not
			// reentrant. releaseSessionLocallyLocked has reported the release to Lawful Interception
			// and withdrawn the session's triggers, before the user plane.
			context.RemoveSMContextLocked(smContext)
			// And the AMF is told that the SM context is released (TS 23.502 clause 4.3.4.2 step 11),
			// which upCnxState DEACTIVATED in the answer does not say. Sent on its own goroutine.
			notifyReleased(smContext)
			smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, SMContext Status Notification sent")

		case nas.MsgTypeStatus5GSM:
			handle5GSMStatus(smContext, response, m.Status5GSM)

		default:
			// Every unhandled type before this branch existed was decoded, debug-logged and
			// dropped, and the SMF answered 200 with no N1 or N2 content. The UE then retransmits
			// until its timer expires and gives up, which looks like a UE fault. Log loudly so the
			// next missing case is found from a log line rather than from a packet capture.
			smContext.SubPduSessLog.Errorf(
				"PDUSessionSMContextUpdate, unhandled N1 SM message type 0x%02x; the SMF will answer with no N1 content and the UE will retransmit until it gives up",
				m.GsmHeader.GetMessageType())
		}
	} else {
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, Binary Data N1 SmMessage is nil")
	}

	return nil
}

// isSessionGoing reports whether the session is inactive (isSmContextInactive) or is being released
// by a Command still awaiting the UE's answer. A release after a failed modification leaves the
// session in SmStateActive with its tunnel attached, so the state alone does not say it is going.
// Updates that would set up, move or reprogram the user plane are not acted on for such a session:
// TS 24.501 subclause 6.3.3.5 has the release proceed, and item d) names re-establishing the user
// plane. Release acknowledgements are not guarded by this.
func isSessionGoing(smContext *context.SMContext) bool {
	return isSmContextInactive(smContext.SMContextState) || smContext.NwReleasePending
}

// isSmContextInactive reports whether the SM context has no established (or surviving) user
// plane: Init (never established), InActivePending (being torn down) and Release (just removed
// by an earlier phase of this same update, e.g. an N1 PDUSessionReleaseComplete). UpCnxState,
// HoState and the N2 PDU session resource setup responses handled below all assume an active
// user plane per TS 23.502 clause 4.2.3/4.9; running them against one of these states can
// reactivate a session mid-teardown or dereference a Tunnel releaseTunnel has already cleared.
func isSmContextInactive(state context.SMContextState) bool {
	switch state {
	case context.SmStateInit, context.SmStateInActivePending, context.SmStateRelease:
		return true
	default:
		return false
	}
}

// buildPDUSessionReleaseN1N2 fills response with the GSM PDU Session Release Command (N1) and the
// matching PDUSessionResourceReleaseCommandTransfer (N2) that TS 23.502 clause 4.3.4 has the AMF
// relay together to the UE/gNB. Used both for the first PDU Session Release Request and, without
// the cleanup that must only run once, to resend the same pair on a retransmission that never saw
// either arrive. The Command carries pti: the request's for the first, and the pending release's for
// a resend, which a refused request in between must not change. withN2 asks for the N2 request too.
// It reports whether everything asked for was put in the response, which is what T3592 is started
// for; the caller cleans up what was staged when it was not.
func buildPDUSessionReleaseN1N2(smContext *context.SMContext, response *models.UpdateSmContext200Response, pti uint8, withN2 bool) (staged bool) {
	n1Added := false
	if buf, err := context.BuildGSMPDUSessionReleaseCommandWithPTI(smContext, pti); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build GSM PDUSessionReleaseCommand failed: %+v", err)
	} else {
		tmpFile, err := util.CreatePayloadTempFile(buf)
		if err != nil {
			smContext.SubPduSessLog.Errorln(err)
		} else {
			response.SetBinaryDataN1SmMessage(tmpFile)
			var refToBinaryData models.RefToBinaryData
			refToBinaryData.SetContentId("PDUSessionReleaseCommand")
			jsonData := response.GetJsonData()
			jsonData.SetN1SmMsg(refToBinaryData)
			response.SetJsonData(jsonData)
			n1Added = true
		}
	}

	// The N2 request asked for is part of the Command: without it the radio keeps the session's
	// resources, and a Release Complete arriving before T3592's next copy -- which would carry it --
	// ends the release with them held.
	n2Added := !withN2 || addN2ReleaseCommand(smContext, response)
	return n1Added && n2Added
}

// refuseUnstagedReleaseCommand answers a PDU Session Release Request whose Command could not be
// staged: anything staged is removed, the session is left as it was, and the UE's T3582 repeats the
// request (TS 24.501 clause 6.4.3.5 item a).
func refuseUnstagedReleaseCommand(smContext *context.SMContext, txn *transaction.Transaction, response *models.UpdateSmContext200Response) error {
	util.CleanupMultipartTempFiles(response)
	err := fmt.Errorf("the PDU Session Release Command could not be staged")
	smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, %v; leaving the session for the UE to ask again", err)
	errBody := models.NewUpdateSmContext400Response()
	errBody.SetJsonData(models.SmContextUpdateError{Error: smferrors.NewExtProblemDetailsSystemFailure()})
	txn.Rsp = &httpwrapper.Response{Status: http.StatusInternalServerError, Body: errBody}
	return err
}

// buildPDUSessionReleaseReject fills response with a GSM PDU Session Release Reject (N1) carrying
// cause, the TS 24.501 clause 6.4.2.6 answer a release request naming the wrong or a
// never-established PDU session must get instead of being silently dropped.
func buildPDUSessionReleaseReject(smContext *context.SMContext, response *models.UpdateSmContext200Response, pduSessionID int32, cause string) {
	if buf, err := context.BuildGSMPDUSessionReleaseRejectWithCause(smContext, pduSessionID, cause); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build GSM PDUSessionReleaseReject failed: %+v", err)
	} else {
		tmpFile, err := util.CreatePayloadTempFile(buf)
		if err != nil {
			smContext.SubPduSessLog.Errorln(err)
		} else {
			response.SetBinaryDataN1SmMessage(tmpFile)
			var refToBinaryData models.RefToBinaryData
			refToBinaryData.SetContentId(context.PDU_SESS_REL_REJECT)

			jsonData := response.GetJsonData()
			jsonData.SetN1SmMsg(refToBinaryData)
			response.SetJsonData(jsonData)
		}
	}
}

func HandleUpCnxState(txn *transaction.Transaction, response *models.UpdateSmContext200Response, pfcpAction *pfcpAction, pfcpParam *pfcpParam) error {
	body := txn.Req.(models.UpdateSmContextRequest)
	smContext := txn.Ctxt.(*context.SMContext)
	smContextUpdateData := body.GetJsonData()

	switch smContextUpdateData.GetUpCnxState() {
	case models.UPCNXSTATE_ACTIVATING:
		// Nor while a release awaits the UE's answer: TS 24.501 subclause 6.3.3.5 item d) has the
		// SMF not re-establish the user plane and proceed with the release.
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring UP cnx state %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetUpCnxState(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, UP cnx state %v received", smContextUpdateData.GetUpCnxState())
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, SMContext State[%v] should be SmStateActive State", smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		jd := response.GetJsonData()
		jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "PDUSessionResourceSetupRequestTransfer"})
		jd.SetUpCnxState(models.UPCNXSTATE_ACTIVATING)
		jd.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_SETUP_REQ)
		response.SetJsonData(jd)

		n2Buf, err := context.BuildPDUSessionResourceSetupRequestTransfer(smContext)
		if err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build PDUSession Resource Setup Request Transfer Error(%s)", err.Error())
			return err
		}
		smContext.UpCnxState = models.UPCNXSTATE_ACTIVATING

		tmpFile, err := util.CreatePayloadTempFile(n2Buf)
		if err != nil {
			smContext.SubPduSessLog.Errorln(err)
			return err
		}
		response.SetBinaryDataN2SmInformation(tmpFile)
	case models.UPCNXSTATE_DEACTIVATED:
		// A session whose release awaits the UE's answer has its user plane left as it is, but the
		// deactivation is recorded: the radio no longer holds the session, and T3592's copies of the
		// Command then go without the N2 release request (TS 23.502 clause 4.3.4.2 step 3b).
		if smContext.NwReleasePending && smContext.SMContextState != context.SmStateRelease {
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, UP cnx state %v received during the release; recording it without modifying the user plane",
				smContextUpdateData.GetUpCnxState())
			smContext.UpCnxState = models.UPCNXSTATE_DEACTIVATED
			jd := response.GetJsonData()
			jd.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
			response.SetJsonData(jd)
			break
		}
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring UP cnx state %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetUpCnxState(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, UP cnx state %v received", smContextUpdateData.GetUpCnxState())
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes Active again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, SMContext State[%v] should be Active State", smContext.SMContextState.String())
		}
		if smContext.Tunnel != nil {
			smContext.ChangeState(context.SmStateModify)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
			jd := response.GetJsonData()
			jd.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
			response.SetJsonData(jd)
			reqJsonData := body.GetJsonData()
			smContext.UpCnxState = reqJsonData.GetUpCnxState()
			smContext.UeLocation = reqJsonData.UeLocation
			// TODO: Deactivate N2 downlink tunnel
			// Set FAR and An, N3 Release Info
			farList := []*context.FAR{}
			smContext.ResetPendingUPF(nil)
			for _, dataPath := range smContext.Tunnel.DataPathPool {
				// A path that is not activated has no rules on the user plane -- one whose
				// activation failed keeps its downlink PDRs here, but they were never sent -- so
				// an Update FAR for them names rules the UPF does not hold, and TS 29.244 clause
				// 6.3.3.3 has it reject the whole modification.
				if !dataPath.Activated {
					continue
				}
				ANUPF := dataPath.FirstDPNode
				for _, DLPDR := range ANUPF.DownLinkTunnel.PDR {
					if DLPDR == nil {
						smContext.SubPduSessLog.Errorf("AN Release Error")
					} else {
						DLPDR.FAR.State = context.RULE_UPDATE
						DLPDR.FAR.ApplyAction.Forw = false
						DLPDR.FAR.ApplyAction.Buff = true
						DLPDR.FAR.ApplyAction.Nocp = true
						// Set DL Tunnel info to nil
						if DLPDR.FAR.ForwardingParameters != nil {
							DLPDR.FAR.ForwardingParameters.OuterHeaderCreation = nil
						}
						smContext.AddPendingUPF(smContext.PFCPContextKeyOrAddress(ANUPF.UPF.NodeID))
						farList = append(farList, DLPDR.FAR)
					}
				}
			}

			if len(farList) == 0 {
				// No activated path holds a downlink rule, so there is nothing on the user plane
				// to buffer. A modification carrying no rule changes nothing, and when no path
				// was ever activated the UPF may hold no session for it at all and answer
				// "Session context not found" (TS 29.244 clause 6.3.3.3) -- turning a release
				// with no work into an error answer carrying a PDU Session Release Command. Left
				// in SmStateModify, the update is accepted without PFCP and the session settles
				// back to SmStateActive.
				smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, no activated data path holds a downlink rule; no PFCP modification to send")
				break
			}

			pfcpParam.farList = append(pfcpParam.farList, farList...)

			pfcpAction.sendPfcpModify = true
			smContext.ChangeState(context.SmStatePfcpModify)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		}
	}
	return nil
}

func HandleUpdateHoState(txn *transaction.Transaction, response *models.UpdateSmContext200Response, pfcpAction *pfcpAction, pfcpParam *pfcpParam) error {
	body := txn.Req.(models.UpdateSmContextRequest)
	smContext := txn.Ctxt.(*context.SMContext)
	smContextUpdateData := body.GetJsonData()

	switch smContextUpdateData.GetHoState() {
	case models.HOSTATE_PREPARING:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring Ho state %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetHoState(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, Ho state %v received", smContextUpdateData.GetHoState())
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, in HoState_PREPARING")
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be SmStateActive",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		smContext.HoState = models.HOSTATE_PREPARING
		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		if err := context.HandleHandoverRequiredTransfer(fileBytes, smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, handle HandoverRequiredTransfer failed: %+v", err)
		}

		if n2Buf, err := context.BuildPDUSessionResourceSetupRequestTransfer(smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build PDUSession Resource Setup Request Transfer Error(%s)", err.Error())
		} else {
			tmpFile, err := util.CreatePayloadTempFile(n2Buf)
			if err != nil {
				smContext.SubPduSessLog.Errorln(err)
				return err
			}

			response.SetBinaryDataN2SmInformation(tmpFile)
		}
		jd := response.GetJsonData()
		jd.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_SETUP_REQ)
		jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "PDU_RES_SETUP_REQ"})
		jd.SetHoState(models.HOSTATE_PREPARING)
		response.SetJsonData(jd)
	case models.HOSTATE_PREPARED:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring Ho state %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetHoState(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, Ho state %v received", smContextUpdateData.GetHoState())
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, in HoState_PREPARED")
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state [%v] should be SmStateActive",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		smContext.HoState = models.HOSTATE_PREPARED
		jd := response.GetJsonData()
		jd.SetHoState(models.HOSTATE_PREPARED)
		response.SetJsonData(jd)
		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		if err := context.HandleHandoverRequestAcknowledgeTransfer(fileBytes, smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, handle HandoverRequestAcknowledgeTransfer failed: %+v", err)
		}

		// Trigger PFCP session modification so the UPF DL path is switched to the
		// target gNB (3GPP TS 23.502 §4.9.1.3.3, steps 9a/10a).
		// The FAR OuterHeaderCreation fields were just populated by
		// HandleHandoverRequestAcknowledgeTransfer above.
		pendingUPF := collectHoFARsForPFCPModify(smContext, pfcpParam)
		if len(pendingUPF) > 0 {
			smContext.MergePendingUPF(pendingUPF)
			pfcpAction.sendPfcpModify = true
			pfcpAction.handover = true
			smContext.ChangeState(context.SmStatePfcpModify)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		}

		if n2Buf, err := context.BuildHandoverCommandTransfer(smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build PDUSession Resource Setup Request Transfer Error(%s)", err.Error())
		} else {
			tmpFile, err := util.CreatePayloadTempFile(n2Buf)
			if err != nil {
				smContext.SubPduSessLog.Errorf("failed to create temp file: %v", err)
			} else {
				response.SetBinaryDataN2SmInformation(tmpFile)
				jd := response.GetJsonData()
				jd.SetN2SmInfoType(models.N2SMINFOTYPE_HANDOVER_CMD)
				jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "HANDOVER_CMD"})
				response.SetJsonData(jd)
			}
		}
	case models.HOSTATE_COMPLETED:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring Ho state %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetHoState(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, Ho state %v received", smContextUpdateData.GetHoState())
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, in HoState_COMPLETED")
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be SmStateActive",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		smContext.HoState = models.HOSTATE_COMPLETED
		jd := response.GetJsonData()
		jd.SetHoState(models.HOSTATE_COMPLETED)
		response.SetJsonData(jd)
	}
	return nil
}

func HandleUpdateCause(txn *transaction.Transaction, response *models.UpdateSmContext200Response, pfcpAction *pfcpAction) error {
	body := txn.Req.(models.UpdateSmContextRequest)
	smContext := txn.Ctxt.(*context.SMContext)
	smContextUpdateData := body.GetJsonData()

	switch smContextUpdateData.GetCause() {
	case models.CAUSE_REL_DUE_TO_DUPLICATE_SESSION_ID:
		if isSmContextInactive(smContext.SMContextState) {
			// SendPfcpSessionReleaseReq always waits on SBIPFCPCommunicationChan after calling
			// releaseTunnel; with no tunnel left to delete, releaseTunnel sends nothing and that
			// wait never returns, hanging this update while it still holds smContext.SMLock.
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring update cause %v: SM context state[%v] has no active user plane",
				smContextUpdateData.GetCause(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, update cause %v received", smContextUpdateData.GetCause())
		//* release PDU Session Here
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be SmStateActive",
				smContext.SMContextState.String())
		}

		jd := response.GetJsonData()
		jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "PDUResourceReleaseCommand"})
		jd.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_REL_CMD)
		response.SetJsonData(jd)
		smContext.PDUSessionRelease_DUE_TO_DUP_PDU_ID = true

		buf, err := context.BuildPDUSessionResourceReleaseCommandTransfer(smContext)
		if err != nil {
			smContext.SubPduSessLog.Errorf("build PDU Session Resource Release Command Transfer failed: %+v", err)
			return err
		}
		tmpFile, err := util.CreatePayloadTempFile(buf)
		if err != nil {
			smContext.SubPduSessLog.Error(err)
			return err
		}
		response.SetBinaryDataN2SmInformation(tmpFile)

		smContext.SubCtxLog.Infof("PDUSessionSMContextUpdate, Cause_REL_DUE_TO_DUPLICATE_SESSION_ID")

		smContext.ChangeState(context.SmStatePfcpModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())

		// releaseTunnel(smContext)
		pfcpAction.sendPfcpDelete = true
	}

	return nil
}

func HandleUpdateN2Msg(txn *transaction.Transaction, response *models.UpdateSmContext200Response, pfcpAction *pfcpAction, pfcpParam *pfcpParam) error {
	body := txn.Req.(models.UpdateSmContextRequest)
	smContext := txn.Ctxt.(*context.SMContext)
	smContextUpdateData := body.GetJsonData()
	tunnel := smContext.Tunnel

	switch smContextUpdateData.GetN2SmInfoType() {
	case models.N2SMINFOTYPE_PDU_RES_MOD_RSP:
		return handleModifyResponse(smContext, body)

	case models.N2SMINFOTYPE_PDU_RES_MOD_FAIL:
		return handleModifyFailure(smContext, body)

	case models.N2SMINFOTYPE_PDU_RES_SETUP_RSP:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring N2 SM info type %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetN2SmInfoType(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes Active again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be Active",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		pdrList := []*context.PDR{}
		farList := []*context.FAR{}

		smContext.ResetPendingUPF(nil)
		for _, dataPath := range tunnel.DataPathPool {
			if dataPath.Activated {
				ANUPF := dataPath.FirstDPNode
				for _, DLPDR := range ANUPF.DownLinkTunnel.PDR {
					DLPDR.FAR.ApplyAction = context.ApplyAction{Buff: false, Drop: false, Dupl: false, Forw: true, Nocp: false}
					DLPDR.FAR.ForwardingParameters = buildAccessForwardingParameters(
						smContext,
						DLPDR.FAR.ForwardingParameters,
					)

					DLPDR.State = context.RULE_UPDATE
					DLPDR.FAR.State = context.RULE_UPDATE

					pdrList = append(pdrList, DLPDR)
					farList = append(farList, DLPDR.FAR)

					smContext.AddPendingUPF(smContext.PFCPContextKeyOrAddress(ANUPF.UPF.NodeID))
				}
			}
		}
		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		if len(fileBytes) > 0 {
			if err := context.
				HandlePDUSessionResourceSetupResponseTransfer(fileBytes, smContext); err != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, handle PDUSessionResourceSetupResponseTransfer failed: %+v", err)
			}
		}

		if len(farList) == 0 {
			// No activated path holds a downlink rule to forward to the access network, so the
			// modification would carry nothing (TS 29.244 clause 6.3.3.3). Left in
			// SmStateModify, the update is accepted without PFCP and the session settles back to
			// SmStateActive.
			smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, no activated data path holds a downlink rule; no PFCP modification to send")
			break
		}

		pfcpParam.pdrList = append(pfcpParam.pdrList, pdrList...)
		pfcpParam.farList = append(pfcpParam.farList, farList...)

		pfcpAction.sendPfcpModify = true
		smContext.ChangeState(context.SmStatePfcpModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
	case models.N2SMINFOTYPE_PDU_RES_SETUP_FAIL:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring N2 SM info type %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetN2SmInfoType(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		// The payload is a PDU Session Resource Setup Unsuccessful Transfer (TS 38.413 clause
		// 9.3.4.16), not a Setup Response Transfer, so it carries a cause and no tunnel.
		// TODO: act on the refusal. During establishment the SMF shall reject the PDU session and
		// release the N4 session (TS 23.502 clause 4.3.2.2.1 step 15); during a Service Request it
		// may release the PDU session or deactivate its user plane connection (TS 23.502 clause
		// 4.2.3.2 step 15).
		if len(fileBytes) > 0 {
			if _, err := context.
				HandlePDUSessionResourceSetupUnsuccessfulTransfer(fileBytes, smContext); err != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, handle PDUSessionResourceSetupUnsuccessfulTransfer failed: %+v", err)
			}
		}
	case models.N2SMINFOTYPE_PDU_RES_REL_RSP:
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 PDUSession Release Complete ")
		if smContext.PDUSessionRelease_DUE_TO_DUP_PDU_ID {
			if smContext.SMContextState != context.SmStateInActivePending {
				// Wait till the state becomes Active again
				// TODO: implement sleep wait in concurrent architecture
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be ActivePending",
					smContext.SMContextState.String())
			}
			smContext.ChangeState(context.SmStateInit)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, send Update SmContext Response")
			jd := response.GetJsonData()
			jd.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
			response.SetJsonData(jd)

			smContext.PDUSessionRelease_DUE_TO_DUP_PDU_ID = false

			// Lawful Interception IRI-POI: a duplicate PDU session identifier ends
			// this session, so it owes the release record and the withdrawal of the
			// triggers it held — a trigger left installed here keeps the CC-TF
			// keeping its POI alive, which is what disables that POI's fail-safe.
			// Before RemoveSMContextLocked, while the session can still be read. Silent
			// no-op unless LI is configured.
			reportAndUntask(smContext)
			// RemoveSMContextLocked, not RemoveSMContext, since HandlePDUSessionSMContextUpdate
			// already holds smContext.SMLock and it is not reentrant.
			context.RemoveSMContextLocked(smContext)
			problemDetails, err := consumer.SendSMContextStatusNotification(smContext.SmStatusNotifyUri)
			if problemDetails != nil || err != nil {
				if problemDetails != nil {
					smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, send SMContext Status Notification Problem[%+v]", problemDetails)
				}

				if err != nil {
					smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, send SMContext Status Notification Error[%v]", err)
				}
			} else {
				smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, send SMContext Status Notification successfully")
			}
		} else { // normal case
			if smContext.SMContextState != context.SmStateInActivePending {
				// Wait till the state becomes Active again
				// TODO: implement sleep wait in concurrent architecture
				smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be ActivePending",
					smContext.SMContextState.String())
			}
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, send Update SmContext Response")
			smContext.ChangeState(context.SmStateInActivePending)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
			// The radio has released the session's resources, so the user plane connection is no
			// longer activated: a Release Command repeated from here goes without the N2 release
			// request (TS 23.502 clause 4.3.4.2 step 3b).
			smContext.UpCnxState = models.UPCNXSTATE_DEACTIVATED
		}
	case models.N2SMINFOTYPE_PATH_SWITCH_REQ:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring N2 SM info type %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetN2SmInfoType(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextUpdate, handle Path Switch Request")
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes Active again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be Active",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())

		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		if len(fileBytes) == 0 {
			return fmt.Errorf("missing PATH_SWITCH_REQ N2 binary payload")
		}
		if err := context.HandlePathSwitchRequestTransfer(fileBytes, smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, handle PathSwitchRequestTransfer: %+v", err)
			return err
		}

		if n2Buf, err := context.BuildPathSwitchRequestAcknowledgeTransfer(smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build Path Switch Transfer Error(%+v)", err)
		} else {
			tmpFile, err := util.CreatePayloadTempFile(n2Buf)
			if err != nil {
				smContext.SubPduSessLog.Errorln(err)
				return err
			}
			response.SetBinaryDataN2SmInformation(tmpFile)
		}
		jd := response.GetJsonData()
		jd.SetN2SmInfoType(models.N2SMINFOTYPE_PATH_SWITCH_REQ_ACK)
		jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "PATH_SWITCH_REQ_ACK"})
		response.SetJsonData(jd)

		pdrList := []*context.PDR{}
		farList := []*context.FAR{}
		smContext.ResetPendingUPF(nil)
		for _, dataPath := range tunnel.DataPathPool {
			if dataPath.Activated {
				ANUPF := dataPath.FirstDPNode
				for _, DLPDR := range ANUPF.DownLinkTunnel.PDR {
					pdrList = append(pdrList, DLPDR)
					farList = append(farList, DLPDR.FAR)

					smContext.AddPendingUPF(smContext.PFCPContextKeyOrAddress(ANUPF.UPF.NodeID))
				}
			}
		}

		if len(farList) == 0 {
			// No activated path holds a downlink rule to switch to the target access network, so
			// the modification would carry nothing (TS 29.244 clause 6.3.3.3). Left in
			// SmStateModify, the update is accepted without PFCP -- its Path Switch Request
			// Acknowledge still answered -- and the session settles back to SmStateActive.
			smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, no activated data path holds a downlink rule; no PFCP modification to send")
			break
		}

		pfcpParam.pdrList = append(pfcpParam.pdrList, pdrList...)
		pfcpParam.farList = append(pfcpParam.farList, farList...)

		pfcpAction.sendPfcpModify = true
		pfcpAction.handover = true
		smContext.ChangeState(context.SmStatePfcpModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
	case models.N2SMINFOTYPE_PATH_SWITCH_SETUP_FAIL:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring N2 SM info type %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetN2SmInfoType(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be SmStateActive",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
		if err != nil {
			smContext.SubCtxLog.Errorf("failed to read file: %v", err)
			return err
		}
		if err := context.HandlePathSwitchRequestSetupFailedTransfer(fileBytes, smContext); err != nil {
			smContext.SubPduSessLog.Error()
		}
	case models.N2SMINFOTYPE_HANDOVER_REQUIRED:
		if isSessionGoing(smContext) {
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, ignoring N2 SM info type %v: SM context state[%v] has no active user plane or is being released",
				smContextUpdateData.GetN2SmInfoType(), smContext.SMContextState.String())
			break
		}
		smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, N2 SM info type %v received",
			smContextUpdateData.GetN2SmInfoType())
		if smContext.SMContextState != context.SmStateActive {
			// Wait till the state becomes SmStateActive again
			// TODO: implement sleep wait in concurrent architecture
			smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext state[%v] should be SmStateActive",
				smContext.SMContextState.String())
		}
		smContext.ChangeState(context.SmStateModify)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		jd := response.GetJsonData()
		jd.SetN2SmInfo(models.RefToBinaryData{ContentId: "Handover"})
		response.SetJsonData(jd)
	}

	return nil
}

// ranAnswerIsExpected reports whether this session is still waiting for the radio's answer to a
// modification, and clears the wait if it is.
//
// The radio's answer is only an answer while the question stands. T3591 can abandon a modification
// before the response arrives, and the session then sits on the parameters it had -- realigning it
// from a stale response would start a corrective modification for a change nobody made, and a
// stale failure would stop the timer and discard the update belonging to whatever modification is
// running by then.
//
// What this cannot separate is a stale answer arriving while a *newer* modification is in flight:
// the response carries no identity beyond the session, so at this interface it is indistinguishable
// from the new one's. That one stays open.
//
// The caller must hold SMLock, which every N2 update handler already does -- HandlePDUSessionSMContextUpdate
// takes it for the whole dispatch, and SMLock is not reentrant, so taking it here wedges the
// session instead of guarding it. That is not hypothetical: it deadlocked every modify-response
// test on the first draft of this guard.
func ranAnswerIsExpectedLocked(smContext *context.SMContext) bool {
	return smContext.RanAnswerPending
}

// ranAnswerTakenLocked consumes the expectation, once the answer has been read and decoded rather
// than when it arrived. Clearing on arrival meant a response the SMF could not decode took the
// expectation with it, and the radio's next attempt -- or the valid answer behind a malformed one
// -- was then ignored as belonging to no modification, leaving a partial acceptance with nothing
// to realign it. The whole path runs under SMLock, so no second answer is being decoded meanwhile.
func ranAnswerTakenLocked(smContext *context.SMContext) {
	smContext.RanAnswerPending = false
}

// handleModifyResponse acts on what the radio access network made of a modification. A response
// means the radio passed the Command to the UE, so a refusal of some or all of the flows means the UE
// was told about flows that were not established, and it is owed a further modification saying
// which are actually in force — a distinct procedure, not a retry, because the parameters it carries
// describe what exists rather than what was attempted.
func handleModifyResponse(smContext *context.SMContext, body models.UpdateSmContextRequest) error {
	if !ranAnswerIsExpectedLocked(smContext) {
		smContext.SubPduSessLog.Warnln("a modify response arrived for a modification this session is not waiting on; ignoring it")
		return nil
	}

	// The radio's answer ends the modification when the UE has already completed it, and a policy
	// decision held behind the modification then starts. It is queued as a session task, so it waits
	// for any revert owed, and a correction this answer calls for goes first, since it marks the
	// session pending.
	defer startDeferredModificationLocked(smContext)

	fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
	if err != nil {
		smContext.SubPduSessLog.Errorf("reading the modify response failed: %v", err)
		return err
	}

	result, err := context.HandlePDUSessionResourceModifyResponseTransfer(fileBytes, smContext)
	if err != nil {
		smContext.SubPduSessLog.Errorf("decoding the modify response failed: %v", err)
		return err
	}

	ranAnswerTakenLocked(smContext)

	// A modification the UE has already completed was committed whole, including whatever this
	// answer refuses. Nothing downstream will read a realignment marker for it -- the completion
	// that reads one has been and gone -- so the correction is built and started here instead.
	if committed := smContext.CommittedBeforeRanAnswer; committed != nil {
		smContext.CommittedBeforeRanAnswer = nil
		correctCommittedModification(smContext, committed, result, false)
		return nil
	}

	// A response says the session was modified. TS 38.413 subclause 8.2.3.2 has the radio pass the
	// Command to the UE only if at least one request in the transfer succeeded, which is what puts
	// the session in the response rather than in the failed list, and a request for an added or
	// changed flow also carries the session AMBR. TS 23.502 clause 4.3.3.2 step 7 draws the same line:
	// the SMF assumes the Command was not forwarded only when no part of the request succeeded. So a
	// response refusing every listed flow still means the UE has the Command and will answer it. It is realigned like a partial refusal and
	// waits for that answer, and the releases, which the answer does not list, are committed with the
	// rest. Abandoning instead left the UE on flows the session no longer had, and let a held decision
	// start whose Command a late answer to this one would then have answered. Only the failure
	// message, for which the radio does not pass the Command on, abandons (handleModifyFailure).
	switch {
	case result.WhollyRejected():
		smContext.SubPduSessLog.Warnf("radio access network established none of the added or modified flows %v; realigning the UE once it answers",
			result.RejectedQFIs)
		realignAfterPartialRejection(smContext, result)

	case result.PartiallyRejected():
		smContext.SubPduSessLog.Warnf("radio access network established flows %v and refused %v; realigning the UE",
			result.AcceptedQFIs, result.RejectedQFIs)
		realignAfterPartialRejection(smContext, result)

	default:
		smContext.SubPduSessLog.Infof("radio access network established all modified flows %v", result.AcceptedQFIs)
	}

	return nil
}

// handleModifyFailure acts on the radio access network refusing a modification outright, which
// it reports as a failure rather than as a response. Then the radio does not pass the Command to the
// UE (TS 38.413 subclause 8.2.3.2), so unless the UE has already completed the modification, it is
// abandoned: the UE has nothing of it to answer, beyond a copy T3591 retransmitted, whose late answer
// the quiet interval after a retransmission already waits out.
func handleModifyFailure(smContext *context.SMContext, body models.UpdateSmContextRequest) error {
	if !ranAnswerIsExpectedLocked(smContext) {
		smContext.SubPduSessLog.Warnln("a modify failure arrived for a modification this session is not waiting on; ignoring it")
		return nil
	}

	// As in handleModifyResponse: the answer can end the modification, and a held decision starts.
	defer startDeferredModificationLocked(smContext)

	fileBytes, err := readBinaryN2SmInformation(body.GetBinaryDataN2SmInformation())
	if err != nil {
		smContext.SubPduSessLog.Errorf("reading the modify failure failed: %v", err)
		return err
	}

	cause, err := context.HandlePDUSessionResourceModifyUnsuccessfulTransfer(fileBytes, smContext)
	if err != nil {
		smContext.SubPduSessLog.Errorf("decoding the modify failure failed: %v", err)
		return err
	}

	// Taken here, as on the response path, and not left to the abandonment below to clear as a side
	// effect of what it does: the correction further down returns instead of abandoning, and would
	// otherwise leave the expectation standing with nothing in flight to meet it. A stray or
	// repeated answer would then pass the gate at the top of this function and abandon a session
	// running no modification at all.
	ranAnswerTakenLocked(smContext)

	smContext.StopT3591()

	// Same order as handleModifyResponse has to answer, and the same remedy. A modification the UE
	// has already completed was committed whole, and the abandonment below has nothing to discard:
	// the pending update it would have dropped was popped by that commit. Refusing the modification
	// outright therefore left every flow of it in force, on the record, on the UE and in the user
	// plane. Withdrawing the flows and rules it added takes those back out; what it changed is left as
	// it is, as RemoveFlows leaves it on any refusal.
	if committed := smContext.CommittedBeforeRanAnswer; committed != nil {
		smContext.CommittedBeforeRanAnswer = nil
		correctCommittedModification(smContext, committed, context.ModifyResponse{RejectedQFIs: flowsCarriedBy(committed)}, true)

		return nil
	}

	abandonModificationUnderLock(smContext, "ran_whole_rejection", fmt.Sprintf("ngap_cause_present_%d", cause.Present))

	return nil
}

// flowsCarriedBy names every flow an update asked for, read the way RemoveFlows reads them so the
// two agree on which identifier belongs to which entry. A modify failure refuses the modification
// as a whole rather than flow by flow, so this is what "all of it" means for one.
func flowsCarriedBy(update *qos.PolicyUpdate) []int64 {
	if update == nil || update.QosFlowUpdate == nil {
		return nil
	}

	var flows []int64

	for _, entries := range []map[string]*models.QosData{
		update.QosFlowUpdate.GetAdded(),
		update.QosFlowUpdate.GetModified(),
	} {
		for _, entry := range entries {
			flowID, err := qos.ParseQosFlowId(entry.GetQosId())
			if err != nil {
				continue
			}

			flows = append(flows, int64(flowID))
		}
	}

	return flows
}

// correctCommittedModification answers a radio response that arrived after the UE had already
// acknowledged the modification, and so after it was committed in full.
//
// The ordinary order lets the completion prune the pending update to what the radio established,
// so the record is right before it is written and only the UE and user plane need correcting. In
// this order the record is wrong as well: it names flows the radio refused. All three are put back
// by the same corrective modification -- a deletion is an ordinary modification, and committing
// its own result is what takes those flows off the record -- so this differs from the pruning path
// only in where the deletions come from, which is the update the completion committed.
//
// A response refusing every flow is corrected the same way, as it is in the other order;
// withdrawing the flows the modification added takes them back out. Flows it changed stay on the
// changed parameters on the UE and in the user plane.
//
// wholly says the radio refused the modification itself, and not flows of it: then the PCC rules it
// added on flows the session already had are withdrawn as well.
func correctCommittedModification(smContext *context.SMContext, committed *qos.PolicyUpdate, result context.ModifyResponse, wholly bool) {
	reportAnsweredLocked(smContext, committed, radioAnswer{refusedQFIs: result.RejectedQFIs, wholly: wholly})

	if len(result.RejectedQFIs) == 0 && !wholly {
		smContext.SubPduSessLog.Infof("radio access network established all modified flows %v", result.AcceptedQFIs)
		return
	}

	refused := qos.RefusedFlowSet(result.RejectedQFIs)
	var corrective *qos.PolicyUpdate
	if wholly {
		corrective = committed.WithdrawRefused(refused)
	} else {
		corrective = committed.RemoveFlows(refused)
	}
	// The record has the update, so a flow whose rules it deleted, and whose rules it added are
	// withdrawn now, is left with none.
	corrective.ReleaseOrphanedFlows(&smContext.SmPolicyData)

	if corrective == nil && len(result.RejectedQFIs) == 0 {
		// A modification that only released flows or changed session-level parameters or rules has
		// nothing to withdraw, and putting those back would take the record from before it, which
		// the committed update does not carry. Said here rather than reported as an acceptance.
		smContext.SubPduSessLog.Warnf("radio access network refused a modification the UE had already completed, which added no flow or rule; nothing is withdrawn, and what it released or changed for the session stays in force")
		return
	}
	if corrective != nil {
		smContext.SubPduSessLog.Warnf("radio access network refused flows %v for a modification the UE had already completed; withdrawing the ones it added from the session, the UE and the user plane",
			result.RejectedQFIs)
	}

	realignSession(smContext, &context.PendingRealignment{
		EstablishedQFIs: result.AcceptedQFIs,
		RefusedQFIs:     result.RejectedQFIs,
	}, corrective)
}

// realignAfterPartialRejection records that the UE's view of the session is wider than what the
// radio access network established. The corrective modification runs once the UE has
// acknowledged the first one, per TS 23.502 clause 4.3.3.2, which places it after step 11.
func realignAfterPartialRejection(smContext *context.SMContext, result context.ModifyResponse) {
	smContext.Realign = &context.PendingRealignment{
		EstablishedQFIs: result.AcceptedQFIs,
		RefusedQFIs:     result.RejectedQFIs,
	}
}

// realignSession brings the session into agreement with what the radio access network actually
// established, after a modification it accepted only part of.
//
// The record is already correct by this point: the pending update was pruned to the established
// flows before it was committed. What is left wrong is the UE, which acknowledged a wider set of
// parameters than the session has, and the user plane, which was programmed before the radio
// answered and still carries rules for flows that were never built. A downlink packet matching
// one of those is classified onto a QoS flow with no radio bearer and dropped, rather than
// falling back — so both halves matter.
//
// Both are corrected by one ordinary modification carrying the deletions. TS 23.502 clause
// 4.3.3.2 calls for a further procedure rather than a retry of the one that was partly accepted,
// and a deletion *is* such a procedure — so it goes through ApplyModification like any other
// instead of this function rebuilding the user plane and sending N1N2 itself. It did both by hand
// before, and got both wrong: the rebuild ran after the pruned update had been committed and so
// programmed nothing, and the user-plane call blocked forever on a response the triggering
// transaction had already taken.
//
// It runs as a task in the session's transaction queue: the transaction that brought the
// acknowledgement is the session's active one for its whole life, so the correction cannot start
// until that has ended and the user plane's response channel is free.
func realignSession(smContext *context.SMContext, realign *context.PendingRealignment, corrective *qos.PolicyUpdate) {
	smContext.SubPduSessLog.Warnf("realigning session: radio access network established %v and refused %v",
		realign.EstablishedQFIs, realign.RefusedQFIs)

	if corrective == nil {
		// Nothing to delete: no refused flow was one the update added. Either the refused flows were
		// not in the update being committed, or the radio refused only changes to established flows,
		// which it keeps and RemoveFlows leaves in place. Worth saying, because the alternative
		// reading is that the correction was skipped.
		smContext.SubPduSessLog.Infof("no flows to withdraw; the radio refused no flow this modification added")
		startDeferredModificationLocked(smContext)
		return
	}

	// The correction is committed to from here, though it starts later: a policy decision arriving
	// meanwhile is held behind it, and the modification it corrects -- whose transfer call may not
	// have returned yet -- leaves the session to it. Its Command is not out yet, so an answer
	// arriving meanwhile is a late one to an earlier Command and is ignored.
	smContext.NwModificationPending = true
	smContext.NwModificationGen++
	smContext.NwModificationUnsent = true

	// Like a held decision, the correction waits out the interval in which the UE may still answer
	// another copy of the Command it corrects -- one retransmitted, or one AMF re-discovery
	// delivered twice. Such an answer, taken as the correction's, would commit it unanswered.
	wait := smContext.NwModificationQuietFor
	if wait > 0 {
		smContext.NwModificationQuietFor = 0
		smContext.NwModificationQuietUntil = time.Now().Add(wait)
	}
	if remaining := time.Until(smContext.NwModificationQuietUntil); remaining > wait {
		wait = remaining
	}

	refused := realign.RefusedQFIs
	start := func() {
		// Queued in the session's transaction slot, for two reasons. The caller is the UE's
		// completion, whose state machine sets Active after this returns, and a correction already in
		// SmStatePfcpModify by then would never see the user plane's answer. And a correction that
		// cannot be delivered is reverted, which has to happen inside the queue for the reason
		// abandonIfCurrent's expiry is queued.
		queueSessionTask(smContext, correct(smContext, corrective, refused))
	}
	if wait > 0 {
		smContext.SubPduSessLog.Infof("the Command being corrected may still be answered from another copy; starting the correction in %s", wait)
		time.AfterFunc(wait, start)

		return
	}
	start()
}

// correct is the correction's own work, run in the session's queue.
func correct(smContext *context.SMContext, corrective *qos.PolicyUpdate, refused []int64) func() {
	return func() {
		if err := applyModification(smContext, corrective); err != nil {
			if errors.Is(err, errSessionNotModifiable) {
				smContext.SubPduSessLog.Infof("not withdrawing the refused flows %v: %v", refused, err)
				return
			}
			smContext.SubPduSessLog.Errorf("withdrawing the refused flows %v failed: %v; the UE still believes they exist and downlink traffic matching them will be dropped",
				refused, err)
			metrics.IncrementModificationAbandonedStats("realignment", "ue_not_corrected")
			return
		}
		smContext.SubPduSessLog.Infof("corrective modification sent, withdrawing flows %v", refused)
	}
}

// maxLoggedRequestBytes bounds what is logged of each element of a UE's request, whose size the UE
// chooses. It is enough for the few rules or flows a UE asks to have deleted.
const maxLoggedRequestBytes = 64

// logModificationRequestCause logs the 5GSM cause a UE-requested modification carries, if any, and
// what it asks for. A UE that finds an error in the QoS rules or flows it was given completes that
// modification and then asks for them to be deleted, with the error as the cause (TS 24.501 clause
// 6.3.2.4). Without the cause in the log, that looks like any other request.
func logModificationRequestCause(smContext *context.SMContext, request *nasMessage.PDUSessionModificationRequest) {
	cause := request.Cause5GSM
	if cause == nil {
		return
	}

	var rules, flows []byte
	if requested := request.RequestedQosRules; requested != nil {
		rules = requested.GetQoSRules()
	}
	if requested := request.RequestedQosFlowDescriptions; requested != nil {
		flows = requested.GetQoSFlowDescriptions()
	}
	smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, the Modification Request (pti %d) reports 5GSM cause %d; requested QoS rules [%x], QoS flow descriptions [%x]",
		request.GetPTI(), cause.GetCauseValue(),
		rules[:min(len(rules), maxLoggedRequestBytes)], flows[:min(len(flows), maxLoggedRequestBytes)])
}

// refuseUeRequestedModification answers a UE-requested PDU session modification with a
// MODIFICATION REJECT carrying cause, attached to the UpdateSmContext response per TS 23.502
// subclause 4.3.3.2 step 3a.
//
// The cause arrives as a parameter rather than being computed at the builder call, which is what
// lets the error-key scan in smferrors account for every key that reaches the tables: a key it
// cannot enumerate would make it report the remaining literals as though the set were complete.
//
// A reject that cannot be built or written is returned as an error, with no response set, so the
// AMF is answered with a system failure. Answering 200 with no N1 message would leave the request
// as unanswered as it was before this refusal existed.
func refuseUeRequestedModification(smContext *context.SMContext,
	response *models.UpdateSmContext200Response, pduSessionID int32, pti uint8,
	state context.SMContextState, cause string,
) error {
	smContext.SubPduSessLog.Warnf(
		"PDUSessionSMContextUpdate, N1 Msg PDU Session Modification Request received for pdu session %d (pti %d), state %s; refusing with %s",
		pduSessionID, pti, state.String(), cause)

	buf, err := context.BuildGSMPDUSessionModificationRejectWithCause(pduSessionID, pti, cause)
	if err != nil {
		return fmt.Errorf("build GSM PDUSessionModificationReject: %w", err)
	}
	tmpFile, err := util.CreatePayloadTempFile(buf)
	if err != nil {
		return fmt.Errorf("write GSM PDUSessionModificationReject: %w", err)
	}
	response.SetBinaryDataN1SmMessage(tmpFile)
	jsonData := response.GetJsonData()
	jsonData.SetN1SmMsg(models.RefToBinaryData{ContentId: "PDUSessionModificationReject"})
	response.SetJsonData(jsonData)

	// Lawful Interception IRI-POI: the SMF refuses the UE's modification (TS 33.128 clause
	// 6.2.3.2.6), naming the session the request named, with the cause the reject carries.
	liReportModificationReject(smContext, pduSessionID, smferrors.ErrorCause[cause])

	return nil
}
