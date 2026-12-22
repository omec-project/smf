// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"context"
	"fmt"
	"net"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/lawfulintercept"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/pfcp/ies"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/omec-project/smf/producer"
	"github.com/omec-project/smf/util"
	mi "github.com/omec-project/util/metricinfo"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// missingMandatoryIE is the metric reason for a message that lacks an IE its type requires.
const missingMandatoryIE = "missing_mandatory_ie"

func FindUEIPAddress(createdPDRIEs []*ie.IE) net.IP {
	for _, createdPDRIE := range createdPDRIEs {
		ueIPAddress, err := createdPDRIE.UEIPAddress()
		if err == nil {
			return ueIPAddress.IPv4Address
		}
	}
	return nil
}

func FindFTEID(createdPDRIEs []*ie.IE) (*ie.FTEIDFields, error) {
	for _, createdPDRIE := range createdPDRIEs {
		teid, err := createdPDRIE.FTEID()
		if err == nil {
			return teid, nil
		}
	}
	return nil, fmt.Errorf("FTEID not found in CreatedPDR")
}

// POIRestarted is the Lawful Interception notification this package raises when a UPF reports
// no established association: what that point of interception holds is no longer knowable, so
// the tasking this element believes it holds there is discarded.
//
// A detected restart does not raise it. Those paths call smf_context.OnRestart, which the LI
// wiring wraps so the same discard is settled before any session is restored; see
// lawfulintercept.GateRestoration.
//
// Reached through a package variable so a test can substitute it; in production it is
// lawfulintercept.POIRestarted itself.
var POIRestarted = lawfulintercept.POIRestarted

func HandlePfcpHeartbeatRequest(msg *udp.Message) {
	_, ok := msg.PfcpMessage.(*message.HeartbeatRequest)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for heartbeat request")
		return
	}
	logger.PfcpLog.Infof("handle PFCP Heartbeat Request")
	err := pfcp_message.SendHeartbeatResponse(msg.RemoteAddr, msg.PfcpMessage.Sequence())
	if err != nil {
		logger.PfcpLog.Errorf("failed to send PFCP Heartbeat Response: %+v", err)
	}
}

func HandlePfcpHeartbeatResponse(msg *udp.Message) {
	rsp, ok := msg.PfcpMessage.(*message.HeartbeatResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for heartbeat response")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Heartbeat Response")

	// Get NodeId from Seq:NodeId Map
	seq := rsp.Sequence()
	nodeID := pfcp_message.FetchPfcpTxn(seq)

	if nodeID == nil {
		logger.PfcpLog.Errorf("no pending pfcp heartbeat response for sequence no: %v", seq)
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", "invalid_seqno")
		return
	}

	logger.PfcpLog.Debugf("handle pfcp heartbeat response seq[%d] with NodeID[%v, %s]", seq, nodeID, nodeID.ResolveNodeIdToIp().String())

	upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID)
	if upf == nil {
		logger.PfcpLog.Errorf("can not find UPF[%s]", nodeID.ResolveNodeIdToIp().String())
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", "unknown_upf")
		return
	}
	upf.UpfLock.Lock()
	defer upf.UpfLock.Unlock()

	// The decoder does not enforce mandatory IEs, so an absent one is a nil pointer, and the IE
	// accessors read the pointer's Type before anything else.
	if rsp.RecoveryTimeStamp == nil {
		logger.PfcpLog.Errorln("PFCP Heartbeat Response missing RecoveryTimeStamp")
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", missingMandatoryIE)
		return
	}
	rspRecoveryTimeStamp, err := rsp.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse RecoveryTimeStamp: %+v", err)
		return
	}

	if upf.RecoveryTimeStamp.RecoveryTimeStamp.IsZero() {
		upf.RecoveryTimeStamp = smf_context.RecoveryTimeStamp{
			RecoveryTimeStamp: rspRecoveryTimeStamp,
		}
	} else if upf.HasRestarted(rspRecoveryTimeStamp) {
		// change UPF state to not associated so that
		// PFCP Association can be initiated again
		upf.UPFStatus = smf_context.NotAssociated
		logger.PfcpLog.Warnf("PFCP Heartbeat Response, upf [%v] recovery timestamp changed, previous [%v], new [%v] ", upf.NodeID, upf.RecoveryTimeStamp, *rsp.RecoveryTimeStamp)

		if smf_context.OnRestart != nil {
			smf_context.OnRestart(upf.NodeID, rspRecoveryTimeStamp)
		}

		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", "RecoveryTimeStamp_mismatch")
	}

	if *factory.SmfConfig.Configuration.KafkaInfo.EnableKafka {
		// Send Metric event
		upfStatus := mi.MetricEvent{
			EventType: mi.CNfStatusEvt,
			NfStatusData: mi.CNfStatus{
				NfType:   mi.NfTypeUPF,
				NfStatus: mi.NfStatusConnected, NfName: string(upf.NodeID.NodeIdValue),
			},
		}
		err := metrics.StatWriter.PublishNfStatusEvent(upfStatus)
		if err != nil {
			logger.PfcpLog.Errorf("failed to publish NfStatusEvent: %+v", err)
		}
	}

	upf.NHeartBeat = 0 // reset Heartbeat attempt to 0
}

func SetUpfInactive(nodeID smf_context.NodeID, msgTypeName string) {
	upf := smf_context.RetrieveUPFNodeByNodeID(nodeID)
	if upf == nil {
		logger.PfcpLog.Errorf("can not find UPF[%s]", nodeID.ResolveNodeIdToIp().String())
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, msgTypeName, "In", "Failure", "unknown_upf")
		return
	}

	upf.UpfLock.Lock()
	defer upf.UpfLock.Unlock()
	// Every establishment in flight when the association went is answered this way, and only
	// the first answer is the loss. A UPF not associated already was declared so by a path that
	// has already told Lawful Interception, or will before any session is restored there: the
	// heartbeat loss, this function, or a detected restart (smf_context.OnRestart).
	lost := upf.UPFStatus == smf_context.AssociatedSetUpSuccess
	upf.UPFStatus = smf_context.NotAssociated
	upf.NHeartBeat = 0 // reset Heartbeat attempt to 0

	// Lawful Interception: this UPF has stopped answering, so what it holds is no longer
	// knowable and the claims this element keeps for it are worse than useless — they make the
	// planning path skip every triple as already claimed, and they keep this element telling a
	// POI it may not be reaching that its triggering function is present, which is what
	// disables that POI's own fail-safe.
	//
	// The adapter's twin of this function raises it too. Without it here, on the native path a
	// UPF reporting no established association would be discovered only by the next probe
	// cycle. Only one of the two runs in a deployment, so a remedy present in one of them alone
	// would depend on enableUPFAdapter.
	//
	// Once per loss, as the heartbeat path tells it: each telling discards what the keepalive
	// round has re-installed at the POI since, and starts its reconciliation over.
	if lost {
		POIRestarted(upf.NodeID)
	}
}

func HandlePfcpPfdManagementRequest(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP PFD Management Request handling is not implemented")
}

func HandlePfcpPfdManagementResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP PFD Management Response handling is not implemented")
}

func HandlePfcpAssociationSetupRequest(msg *udp.Message) {
	req, ok := msg.PfcpMessage.(*message.AssociationSetupRequest)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for association setup request")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Association Setup Request")

	nodeIDIE := req.NodeID
	if nodeIDIE == nil {
		logger.PfcpLog.Errorln("pfcp association needs NodeID")
		return
	}

	nodeIDStr, err := req.NodeID.NodeID()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse NodeID IE: %+v", err)
		return
	}

	logger.PfcpLog.Infof("handle PFCP Association Setup Request with NodeID[%s]", nodeIDStr)

	nodeID := smf_context.NewNodeID(nodeIDStr)

	if req.RecoveryTimeStamp == nil {
		logger.PfcpLog.Errorf("PFCP Association Setup Request from NodeID[%s] missing RecoveryTimeStamp", nodeIDStr)
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, req.MessageTypeName(), "In", "Failure", missingMandatoryIE)
		return
	}
	recoveryTimestamp, err := req.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse RecoveryTimeStamp: %+v", err)
		return
	}

	upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID)
	if upf == nil {
		logger.PfcpLog.Errorf("can not find UPF[%s]", nodeIDStr)
		return
	}

	upf.UpfLock.Lock()
	defer upf.UpfLock.Unlock()

	// A UPF that restarted announces itself with this message, carrying a recovery timestamp
	// it did not have before. That is the path a crash takes, because the node is back before
	// its absence has been noticed. Compare before the overwrite below: afterwards the
	// evidence of the restart is gone, and what replaces it is the state that hides it — a
	// current timestamp, a healthy-looking association, and sessions reported as active that
	// the UPF knows nothing about.
	if upf.HasRestarted(recoveryTimestamp) {
		logger.PfcpLog.Warnf("PFCP Association Setup Request, upf [%v] recovery timestamp changed, previous [%v], new [%v]",
			upf.NodeID, upf.RecoveryTimeStamp.RecoveryTimeStamp, recoveryTimestamp)
		// Its requests are new whatever their sequence numbers; see udp.ForgetResponsesTo.
		if msg.RemoteAddr != nil {
			udp.ForgetResponsesTo(msg.RemoteAddr.IP)
		}
		if smf_context.OnRestart != nil {
			smf_context.OnRestart(upf.NodeID, recoveryTimestamp)
		}
	}

	upf.RecoveryTimeStamp = smf_context.RecoveryTimeStamp{
		RecoveryTimeStamp: recoveryTimestamp,
	}
	// Retention is asked for in a request this element sends, so an association the node set up
	// carries no answer to it.
	upf.SessionsRetained = false
	upf.NHeartBeat = 0 // reset Heartbeat attempt to 0

	// An association the node sets up carries its features in the request (TS 29.244 Table
	// 7.4.4.1-1), and the response the SMF sends carries none back. An IE that cannot be decoded
	// leaves no features recorded but does not refuse the association: every feature is optional.
	if err = ies.RecordUPFunctionFeatures(upf, req.UPFunctionFeatures); err != nil {
		logger.PfcpLog.Warnf("failed to get UPFunctionFeatures: %+v", err)
	}
	logger.PfcpLog.Debugf("handle PFCP Association Setup Request, UPFunctionFeatures= %+v", upf.UPFunctionFeatures)

	// Response with PFCP Association Setup Response
	err = pfcp_message.SendPfcpAssociationSetupResponse(*nodeID, ie.CauseRequestAccepted, upf.Port)
	if err != nil {
		logger.PfcpLog.Errorf("failed to send PFCP Association Setup Response: %+v", err)
	}
}

func HandlePfcpAssociationSetupResponse(msg *udp.Message) {
	rsp, ok := msg.PfcpMessage.(*message.AssociationSetupResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for association setup response")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Association Setup Response")

	// The pending entry is consumed on arrival, not only on the accepted path below: the UDP layer
	// has already completed the request's transaction on this response, so nothing else would ever
	// remove it, and a rejection or a malformed answer would leave one entry behind per attempt.
	seq := rsp.Sequence()
	nodeID := pfcp_message.FetchPfcpTxn(seq)

	nodeIDIE := rsp.NodeID
	logger.PfcpLog.Debugf("handle PFCP Association Setup Response with NodeID[%+v]", nodeIDIE)

	if nodeIDIE == nil {
		logger.PfcpLog.Errorln("pfcp association setup response has no NodeID")
		return
	}

	nodeIDStr, err := rsp.NodeID.NodeID()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse NodeID IE: %+v", err)
		return
	}

	if rsp.Cause == nil {
		logger.PfcpLog.Errorln("PFCP Association Setup Response missing Cause")
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", missingMandatoryIE)
		return
	}
	causeValue, err := rsp.Cause.Cause()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse Cause IE: %+v", err)
		return
	}
	logger.PfcpLog.Debugf("handle PFCP Association Setup Response with Cause[%v]", causeValue)
	if causeValue == ie.CauseRequestAccepted {
		if nodeID == nil {
			logger.PfcpLog.Errorf("no pending pfcp Assoc req for sequence no: %v", seq)
			metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", "invalid_seqno")
			return
		}

		upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID)
		logger.PfcpLog.Debugf("handle PFCP Association Setup Response with UPF[%+v]", upf)
		if upf == nil {
			logger.PfcpLog.Errorf("cannot find UPF[%s]", nodeID.ResolveNodeIdToIp().String())
			return
		}

		upf.UpfLock.Lock()
		defer upf.UpfLock.Unlock()

		// Checked before the node is marked associated: an acceptance without the node's recovery
		// timestamp is not one this SMF can act on.
		if rsp.RecoveryTimeStamp == nil {
			logger.PfcpLog.Errorln("PFCP Association Setup Response missing RecoveryTimeStamp")
			metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, rsp.MessageTypeName(), "In", "Failure", missingMandatoryIE)
			return
		}

		upf.UPFStatus = smf_context.AssociatedSetUpSuccess
		upf.SessionsRetained = rsp.PFCPASRspFlags != nil && rsp.PFCPASRspFlags.HasPSREI()
		logger.PfcpLog.Infof("upf status updated to %v for NodeID[%s]", upf.UPFStatus, nodeIDStr)

		recoveryTimestamp, err := rsp.RecoveryTimeStamp.RecoveryTimeStamp()
		if err != nil {
			logger.PfcpLog.Errorf("failed to parse RecoveryTimeStamp: %+v", err)
			return
		}
		// The other half of re-association: ProbeInactiveUpfs initiated this one for a UPF it
		// had marked NotAssociated, and the response is where a restart becomes visible on
		// that path. Compared before the overwrite, for the reason given in the request
		// handler above.
		if upf.HasRestarted(recoveryTimestamp) {
			logger.PfcpLog.Warnf("PFCP Association Setup Response, upf [%v] recovery timestamp changed, previous [%v], new [%v]",
				upf.NodeID, upf.RecoveryTimeStamp.RecoveryTimeStamp, recoveryTimestamp)
			// Its requests are new whatever their sequence numbers; see udp.ForgetResponsesTo.
			if msg.RemoteAddr != nil {
				udp.ForgetResponsesTo(msg.RemoteAddr.IP)
			}
			if smf_context.OnRestart != nil {
				smf_context.OnRestart(upf.NodeID, recoveryTimestamp)
			}
		}

		upf.RecoveryTimeStamp = smf_context.RecoveryTimeStamp{
			RecoveryTimeStamp: recoveryTimestamp,
		}
		upf.NHeartBeat = 0

		if *factory.SmfConfig.Configuration.KafkaInfo.EnableKafka {
			upfStatus := mi.MetricEvent{
				EventType: mi.CNfStatusEvt,
				NfStatusData: mi.CNfStatus{
					NfType:   mi.NfTypeUPF,
					NfStatus: mi.NfStatusConnected,
					NfName:   string(upf.NodeID.NodeIdValue),
				},
			}
			err := metrics.StatWriter.PublishNfStatusEvent(upfStatus)
			if err != nil {
				logger.PfcpLog.Errorf("failed to publish NfStatusEvent: %+v", err)
			}
		}

		if err := ies.RecordUPFunctionFeatures(upf, rsp.UPFunctionFeatures); err != nil {
			logger.PfcpLog.Warnf("failed to get UPFunctionFeatures: %+v", err)
			return
		}
		logger.PfcpLog.Debugf("handle PFCP Association Setup success Response, UPFunctionFeatures= %+v", upf.UPFunctionFeatures)
	}
}

func HandlePfcpAssociationUpdateRequest(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Association Update Request handling is not implemented")
}

func HandlePfcpAssociationUpdateResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Association Update Response handling is not implemented")
}

func HandlePfcpAssociationReleaseRequest(msg *udp.Message) {
	pfcpMsg, ok := msg.PfcpMessage.(*message.AssociationReleaseRequest)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for association release request")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Association Release Request")

	nodeIDIE := pfcpMsg.NodeID
	if nodeIDIE == nil {
		logger.PfcpLog.Errorln("pfcp association release needs NodeID")
		return
	}

	nodeIDStr, err := pfcpMsg.NodeID.NodeID()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse NodeID IE: %+v", err)
		return
	}

	nodeID := smf_context.NewNodeID(nodeIDStr)

	upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID)
	if upf == nil {
		logger.PfcpLog.Errorf("can not find UPF[%s]", nodeIDStr)
		return
	}
	smf_context.RemoveUPFNodeByNodeID(*nodeID)
	err = pfcp_message.SendPfcpAssociationReleaseResponse(*nodeID, ie.CauseRequestAccepted, upf.PFCPPort())
	if err != nil {
		logger.PfcpLog.Errorf("failed to send PFCP Association Release Response: %+v", err)
	}
}

func HandlePfcpAssociationReleaseResponse(msg *udp.Message) {
	pfcpMsg, ok := msg.PfcpMessage.(*message.AssociationReleaseResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for association release response")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Association Release Response")
	if pfcpMsg.Cause == nil {
		logger.PfcpLog.Errorln("pfcp association release response needs Cause")
		return
	}
	causeValue, err := pfcpMsg.Cause.Cause()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse Cause IE: %+v", err)
		return
	}
	if causeValue == ie.CauseRequestAccepted {
		nodeIDIE := pfcpMsg.NodeID
		if nodeIDIE == nil {
			logger.PfcpLog.Errorln("pfcp association release needs NodeID")
			return
		}
		nodeIDStr, err := pfcpMsg.NodeID.NodeID()
		if err != nil {
			logger.PfcpLog.Errorf("failed to parse NodeID IE: %+v", err)
			return
		}
		nodeID := smf_context.NewNodeID(nodeIDStr)
		smf_context.RemoveUPFNodeByNodeID(*nodeID)
	}
}

func HandlePfcpVersionNotSupportedResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Version Not Support Response handling is not implemented")
}

func HandlePfcpNodeReportRequest(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Node Report Request handling is not implemented")
}

func HandlePfcpNodeReportResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Node Report Response handling is not implemented")
}

func HandlePfcpSessionSetDeletionRequest(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Session Set Deletion Request handling is not implemented")
}

func HandlePfcpSessionSetDeletionResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Session Set Deletion Response handling is not implemented")
}

// failPendingEstablishment folds an unusable establishment response (missing/garbled Cause, missing
// or unparsable NodeID, a broken tunnel, etc.) from the UPF at upfKey into the create's PendingUPF
// batch as that UPF's failed verdict, and emits the aggregate verdict if it drains the batch. Every
// early return in HandlePfcpSessionEstablishmentResponse past the point FetchPfcpTxn consumes the
// transaction must call this: the UPF is already in the batch SendPFCPRules built, so returning
// without it leaves an entry no later response or timeout can clear, and the create FSM's blocking
// receive on SBIPFCPCommunicationChan never completes.
//
// upfKey is the stable PFCPContext key for this response's session (GetPFCPContextKeyByLocalSEID),
// not a re-resolution of the NodeID: PendingUPF records that key, and an FQDN whose address the DNS
// refresh moved while the request was in flight would make a re-resolved key miss the batch. An empty
// key (no PFCPContext entry, e.g. the branch was already torn down) is nothing to drain.
//
// It gates on SmStatePfcpCreatePending because smContext.PendingUPF is shared with the awaited
// modification and the release flows: a stale establishment response arriving outside a create must
// not delete an entry those operations own. Within a create, AggregateEstablishmentResponse's own
// tracked guard makes a response from a UPF outside the batch (a restoration or PSA/ULCL branch
// establishment) a no-op.
func failPendingEstablishment(smContext *smf_context.SMContext, upfKey string) {
	if upfKey == "" || smContext.CurrentState() != smf_context.SmStatePfcpCreatePending {
		return
	}
	tracked, signal, verdict := smContext.AggregateEstablishmentResponse(upfKey, false)
	if tracked && signal {
		select {
		case smContext.SBIPFCPCommunicationChan <- verdict:
		default:
			smContext.SubPfcpLog.Warnf("an establishment verdict is already waiting; not queueing %v", verdict)
		}
	}
}

func HandlePfcpSessionEstablishmentResponse(msg *udp.Message) {
	rsp, ok := msg.PfcpMessage.(*message.SessionEstablishmentResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for session establishment response")
		return
	}
	logger.PfcpLog.Infof("handle PFCP Session Establishment Response")
	SEID := rsp.SEID()
	if SEID == 0 {
		if eventData, ok := msg.EventData.(udp.PfcpEventData); !ok {
			logger.PfcpLog.Warnln("PFCP Session Establish Response found invalid event data, response discarded")
			return
		} else {
			SEID = eventData.LSEID
		}
	}
	smContext := smf_context.GetSMContextBySEID(SEID)
	if smContext == nil {
		logger.PfcpLog.Errorf("failed to find SMContext for SEID[%d]", SEID)
		return
	}
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	upfKey, _ := smContext.GetPFCPContextKeyByLocalSEID(SEID)

	// If Tunnel is nil (e.g. a stale Establishment Response arrives after
	// releaseTunnel nilled it), discard the response. Consume any pending
	// txn entry on this path too so it can't be leaked if reached without
	// having been deleted by the original response processing.
	if smContext.Tunnel == nil {
		pfcp_message.FetchPfcpTxn(rsp.Sequence())
		smContext.SubPfcpLog.Errorln("HandlePfcpSessionEstablishmentResponse: Tunnel is nil, ignoring response")
		return
	}

	// Get NodeId from Seq:NodeId Map
	seq := rsp.Sequence()
	nodeID := pfcp_message.FetchPfcpTxn(seq)
	if nodeID == nil {
		logger.PfcpLog.Errorf("no pending pfcp response for sequence no: %v", seq)
		return
	}

	if rsp.Cause == nil {
		logger.PfcpLog.Errorln("PFCP Session Establishment Response missing Cause")
		failPendingEstablishment(smContext, upfKey)
		return
	}
	causeValue, causeErr := rsp.Cause.Cause()
	if causeErr != nil {
		logger.PfcpLog.Errorf("failed to parse Cause IE: %+v", causeErr)
		failPendingEstablishment(smContext, upfKey)
		return
	}

	var rspUPFseid *ie.FSEIDFields
	if causeValue == ie.CauseRequestAccepted && rsp.UPFSEID != nil {
		var fseidErr error
		if rspUPFseid, fseidErr = rsp.UPFSEID.FSEID(); fseidErr != nil {
			logger.PfcpLog.Errorf("failed to parse FSEID IE: %+v", fseidErr)
			rspUPFseid = nil
		}
	}
	accepted := causeValue == ie.CauseRequestAccepted

	if accepted {
		pfcpSessionCtx := smContext.PFCPContext[upfKey]
		if pfcpSessionCtx == nil {
			logger.PfcpLog.Warnf("PFCP Session Establishment accepted for UPF[%s] but its PFCP context is gone (branch aborted or session released); dropping", nodeID.ResolveNodeIdToIp().String())
			failPendingEstablishment(smContext, upfKey)
			return
		}
		if rspUPFseid != nil {
			pfcpSessionCtx.RemoteSEID = rspUPFseid.SEID
			smContext.SubPfcpLog.Infof("in HandlePfcpSessionEstablishmentResponse rsp.UPFSEID.Seid [%v] ", rspUPFseid.SEID)
		}
		// Which incarnation of the node acknowledged it, so a restoration after a restart can tell a
		// session the restarted node lost from one it already holds. See AcknowledgedAtRecovery.
		if upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID); upf != nil {
			pfcpSessionCtx.AcknowledgedAtRecovery = upf.HeldRecovery()
		}
	}

	// Get N3 interface UPF
	defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
	if defaultPath == nil {
		logger.PfcpLog.Errorln("failed to get default path")
		failPendingEstablishment(smContext, upfKey)
		return
	}
	ANUPF := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode

	if accepted && rsp.CreatedPDR != nil {
		ueIPAddress := FindUEIPAddress(rsp.CreatedPDR)
		if ueIPAddress != nil {
			smContext.SubPfcpLog.Infof("upf provided ue ip address [%v]", ueIPAddress)

			// Before the release, not after. Releasing first puts the old address back in
			// the pool, and another session can take it while this report is in flight --
			// leaving the PCF holding that address as this session's binding key at the
			// moment it becomes another subscriber's, which is the collision this reports
			// to prevent.
			consumer.ReportUeIpChange(smContext, ueIPAddress)

			// Release previous locally allocated UE IP-Addr
			err := smContext.ReleaseUeIpAddr()
			if err != nil {
				logger.PfcpLog.Errorf("failed to release UE IP-Addr: %+v", err)
			}

			// Update with one received from UPF
			smContext.PDUAddress.Ip = ueIPAddress
			smContext.PDUAddress.UpfProvided = true
			smContext.AdoptUEAddress(ueIPAddress)
		}

		// Store F-TEID created by UPF
		fteid, err := FindFTEID(rsp.CreatedPDR)
		if err != nil {
			logger.PfcpLog.Errorf("failed to parse TEID IE: %+v", err)
			failPendingEstablishment(smContext, upfKey)
			return
		}
		logger.PfcpLog.Infof("created PDR FTEID: %+v", fteid)
		if err = ies.CheckOneFTEID(rsp.CreatedPDR); err != nil {
			smContext.SubPfcpLog.Errorf("UPF[%s]: %v; the RAN is told TEID %#x",
				nodeID.ResolveNodeIdToIp().String(), err, fteid.TEID)
		}

		// Applied to the node each F-TEID belongs to, not to ANUPF: a response can come from any UPF
		// on any of the session's data paths. See DataPathPool.FindNode and ies.ApplyCreatedFTEIDs.
		advertised, err := ies.ApplyCreatedFTEIDs(smContext.Tunnel.DataPathPool, *nodeID, ies.CreatedFTEIDs(rsp.CreatedPDR))
		if err != nil {
			logger.PfcpLog.Errorf("%v", err)
			failPendingEstablishment(smContext, upfKey)
			return
		}
		upf := smf_context.RetrieveUPFNodeByNodeID(*nodeID)
		if upf == nil {
			logger.PfcpLog.Errorf("can't find UPF[%s]", nodeID.ResolveNodeIdToIp().String())
			failPendingEstablishment(smContext, upfKey)
			return
		}
		n3Interface := smf_context.UPFInterfaceInfo{}
		n3Interface.IPv4EndPointAddresses = append(n3Interface.IPv4EndPointAddresses, advertised.IPv4Address)
		upf.UpfLock.Lock()
		upf.N3Interfaces = make([]smf_context.UPFInterfaceInfo, 0)
		upf.N3Interfaces = append(upf.N3Interfaces, n3Interface)
		upf.UpfLock.Unlock()
	}

	if rsp.NodeID == nil {
		logger.PfcpLog.Errorln("PFCP Session Establishment Response missing NodeID")
		failPendingEstablishment(smContext, upfKey)
		return
	}
	rspNodeIDStr, err := rsp.NodeID.NodeID()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse NodeID IE: %+v", err)
		failPendingEstablishment(smContext, upfKey)
		return
	}
	rspNodeID := smf_context.NewNodeID(rspNodeIDStr)

	if ANUPF.UPF == nil {
		logger.PfcpLog.Errorln("failed to get UPF from default path")
		failPendingEstablishment(smContext, upfKey)
		return
	}

	// Gated on the state, like the modification and release handlers below. Restoration issues
	// an establishment without waiting on this channel, so an unconditional send here would leave
	// a stale value for whichever unrelated modification or release next waits on it.
	awaited := smContext.CurrentState() == smf_context.SmStatePfcpCreatePending

	if !accepted {
		smContext.SubPfcpLog.Errorf("PFCP Session Establishment rejected with cause [%v]", causeValue)
		if causeValue == ie.CauseNoEstablishedPFCPAssociation {
			SetUpfInactive(*rspNodeID, msg.PfcpMessage.MessageTypeName())
		}
	} else {
		// Lawful Interception IRI-POI: the session now exists on the UPF, so its
		// F-SEID (the X2 correlation identifier) and F-TEID are known — both were
		// set above from this response. Emitting here rather than when the SBI
		// create returns is what makes the record joinable to the session's
		// content. At most once per session; silent no-op unless LI
		// is configured. SMLock is held for the whole handler.
		//
		// Only on the anchor's response, unlike the CC trigger below: every UPF of
		// the session answers through this handler, and the record's correlation
		// identifier is the *default path's* F-SEID, so emitting it on some other
		// UPF's response would produce the one record describing the session with
		// nothing to join it to. Before the verdict is signalled, so the record
		// precedes anything the SBI side does once the session is up.
		if ANUPF.UPF.NodeID.ResolveNodeIdToIp().Equal(nodeID.ResolveNodeIdToIp()) {
			lawfulintercept.ReportEstablishment(smContext)
		}
		smContext.SubPfcpLog.Infoln("PFCP Session Establishment accepted")
	}

	if awaited {
		tracked, signal, verdict := smContext.AggregateEstablishmentResponse(upfKey, accepted)
		if !tracked {
			smContext.SubPfcpLog.Warnf("PFCP Session Establishment Response from UPF[%s] was not pending; not counted toward the establishment verdict", nodeID.ResolveNodeIdToIp().String())
		} else if signal {
			// Not a blocking send, and made outside PendingUPFLock. In adapter mode the response is
			// dispatched inline, on the goroutine that reads the channel afterwards -- so a blocking
			// write here would park the sender behind its own reader. The first verdict stands and a
			// later, stale one (e.g. a response this call was not actually waiting for) is dropped
			// rather than queued behind it.
			select {
			case smContext.SBIPFCPCommunicationChan <- verdict:
			default:
				smContext.SubPfcpLog.Warnf("an establishment verdict is already waiting; not queueing %v", verdict)
			}
		}
	}

	// Lawful Interception CC-TF: task the CC-POI of the UPF that has just created
	// this session. The trigger's packet detection criterion is the F-SEID that
	// response assigns, so this is the earliest point it can be sent. The CC-POI
	// duplicates the session's traffic on that trigger (TS 33.128 clause 6.2.3.3);
	// nothing about interception rides on N4 (TS 29.244 clause 5.7.3).
	//
	// It is not gated on the anchor, as the record above is, because a session can
	// be served by more than one UPF, and each must be triggered to intercept what it
	// forwards: an additional PSA (a ULCL branch, or a second node of a preconfigured
	// path whose response lands after the anchor's). Triggering is idempotent per
	// (warrant, session, UPF), so the repeated calls cost a lookup. The X1 exchange
	// runs off this goroutine.
	if accepted {
		lawfulintercept.TriggerCC(smContext)
	}

	if smf_context.SMF_Self().ULCLSupport && smContext.BPManager != nil {
		if smContext.BPManager.BPStatus == smf_context.AddingPSA {
			smContext.SubPfcpLog.Infoln("keep Adding PSAndULCL")
			producer.AddPDUSessionAnchorAndULCL(smContext, *rspNodeID)
			smContext.BPManager.BPStatus = smf_context.AddingPSA
		}
	}
}

func HandlePfcpSessionModificationResponse(msg *udp.Message) {
	rsp, ok := msg.PfcpMessage.(*message.SessionModificationResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for session establishment response")
		return
	}

	logger.PfcpLog.Infoln("handle PFCP Session Modification Response")

	SEID := rsp.SEID()

	if SEID == 0 {
		if eventData, ok := msg.EventData.(udp.PfcpEventData); !ok {
			logger.PfcpLog.Warnln("PFCP Session Modification Response found invalid event data, response discarded")
			return
		} else {
			SEID = eventData.LSEID
		}
	}
	smContext := smf_context.GetSMContextBySEID(SEID)
	if smContext == nil {
		logger.PfcpLog.Warnf("PFCP Session Modification Response found SM context nil for SEID[%d], response discarded", SEID)
		return
	}

	logger.PfcpLog.Infoln("in HandlePfcpSessionModificationResponse")

	// Only the answer to the request the session waits on is its verdict. Correlated through the
	// request's own event data, which the response carries: the session's state says a modification
	// is awaited, not which one, and restoration's requests to the same user plane can be out beside
	// it. Their refusal, taken for the awaited one's, had its rules taken back while the user plane
	// held them; their acceptance ended the wait before the awaited request was answered.
	eventData, carried := msg.EventData.(udp.PfcpEventData)
	if !carried {
		smContext.SubPfcpLog.Warnf("PFCP Session Modification Response[%d] came without its request's event data; "+
			"it is not taken for the awaited answer", SEID)
	}
	awaited := eventData.Awaited

	if smf_context.SMF_Self().ULCLSupport && smContext.BPManager != nil {
		if smContext.BPManager.BPStatus == smf_context.AddingPSA {
			smContext.SubPfcpLog.Infoln("keep Adding PSAAndULCL")

			upfNodeID := smContext.GetNodeIDByLocalSEID(SEID)
			producer.AddPDUSessionAnchorAndULCL(smContext, upfNodeID)
		}
	}

	if rsp.Cause == nil {
		logger.PfcpLog.Errorln("PFCP Session Modification Response missing Cause")
		return
	}

	causeValue, err := rsp.Cause.Cause()
	if err != nil {
		logger.PfcpLog.Errorf("failed to parse Cause IE: %+v", err)
		return
	}

	// Before the waiter is answered: the usage a removed URR leaves is the rating group's last, and
	// what follows the modification may depend on it having been counted.
	if len(rsp.UsageReport) > 0 {
		smContext.SubPfcpLog.Infof("counted %d of %d usage report(s) in the modification response",
			captureUsage(smContext, SEID, rsp.UsageReport), len(rsp.UsageReport))
	}

	if causeValue == ie.CauseRequestAccepted {
		smContext.SubPduSessLog.Infoln("PFCP Modification Response Accept")
		if awaited && (smContext.CurrentState() == smf_context.SmStatePfcpModify || smContext.RevertOwed.Load()) {
			// The dispatch-time PFCPContext key (recovered from the response's local SEID), not a
			// re-resolution of the NodeID: an FQDN UPF's address can move under the DNS refresh while
			// the modification is in flight, and a re-resolved key would miss PendingUPF and leave the
			// awaited modify blocked on SBIPFCPCommunicationChan. An absent entry is nothing to drain.
			upfKey, known := smContext.GetPFCPContextKeyByLocalSEID(SEID)
			// DeletePendingUPF: see SMContext.PendingUPFLock's declaration.
			pendingEmpty := known && smContext.DeletePendingUPF(upfKey)
			smContext.SubPduSessLog.Debugf("delete pending pfcp response: UPF [%s]", upfKey)

			if pendingEmpty {
				smContext.SBIPFCPCommunicationChan <- smf_context.SessionUpdateSuccess
			}

			if smf_context.SMF_Self().ULCLSupport && smContext.BPManager != nil {
				if smContext.BPManager.BPStatus == smf_context.UnInitialized {
					smContext.SubPfcpLog.Infoln("add PSAAndULCL")
					upfNodeID := smContext.GetNodeIDByLocalSEID(SEID)
					producer.AddPDUSessionAnchorAndULCL(smContext, upfNodeID)
					smContext.BPManager.BPStatus = smf_context.AddingPSA
				}
			}
		}

		smContext.SubPfcpLog.Infof("PFCP Session Modification Success[%d]", SEID)
	} else {
		smContext.SubPfcpLog.Infof("PFCP Session Modification Failed[%d]", SEID)
		if awaited && (smContext.CurrentState() == smf_context.SmStatePfcpModify || smContext.RevertOwed.Load()) {
			smContext.SBIPFCPCommunicationChan <- smf_context.SessionUpdateFailed
		}
	}

	// No debug dump of PFCPContext here: this handler does not hold SMLock, so iterating the map
	// would race -- fatally -- a concurrent AllocateLocalSEIDForDataPath insert (e.g. a PSA/ULCL
	// branch activation). See SMContext.seidToPFCPCtx.
}

func HandlePfcpSessionDeletionResponse(msg *udp.Message) {
	rsp, ok := msg.PfcpMessage.(*message.SessionDeletionResponse)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for session deletion response")
		return
	}
	logger.PfcpLog.Infoln("handle PFCP Session Deletion Response")
	SEID := rsp.SEID()

	if SEID == 0 {
		if eventData, ok := msg.EventData.(udp.PfcpEventData); !ok {
			logger.PfcpLog.Warnln("PFCP Session Deletion Response found invalid event data, response discarded")
			return
		} else {
			SEID = eventData.LSEID
		}
	}
	smContext := smf_context.GetSMContextBySEID(SEID)

	if smContext == nil {
		logger.PfcpLog.Warnln("PFCP Session Deletion Response found SM context nil, response discarded")
		return
		// TODO fix: SEID should be the value sent by UPF but now the SEID value is from sm context
	}

	// A response whose cause is missing or unreadable is a node's answer that cannot be taken for an
	// acceptance, so it is treated as a refusal below rather than dropped: the transport has already
	// completed the request's transaction on receiving it, so no retry timeout is left to wake the
	// release waiting on the session's PFCP channel, and dropping it would leave that wait open.
	causeValue := ie.CauseRequestRejected
	if rsp.Cause == nil {
		logger.PfcpLog.Errorln("PFCP Session Deletion Response missing Cause; treating it as a refusal")
	} else if parsed, err := rsp.Cause.Cause(); err != nil {
		logger.PfcpLog.Errorf("failed to parse Cause IE: %+v; treating the response as a refusal", err)
	} else {
		causeValue = parsed
	}

	// Before the release is answered: these are the session's last usage reports (TERMR), and the
	// release reports them.
	if len(rsp.UsageReport) > 0 {
		smContext.SubPfcpLog.Infof("counted %d of %d usage report(s) in the deletion response",
			captureUsage(smContext, SEID, rsp.UsageReport), len(rsp.UsageReport))
	}

	if causeValue == ie.CauseRequestAccepted {
		if smContext.CurrentState() == smf_context.SmStatePfcpRelease {
			// The dispatch-time PFCPContext key (recovered from the response's local SEID), not a
			// re-resolution of the NodeID: an FQDN UPF's address can move under the DNS refresh while
			// the deletion is in flight, and a re-resolved key would miss PendingUPF and leave the
			// awaited release blocked on SBIPFCPCommunicationChan. An absent entry is nothing to drain.
			upfKey, known := smContext.GetPFCPContextKeyByLocalSEID(SEID)
			// DeletePendingUPF: releaseTunnel rebuilds this same map under SMLock, which this
			// handler cannot take (see SMContext.PendingUPFLock's declaration).
			pendingEmpty := known && smContext.DeletePendingUPF(upfKey)
			smContext.SubPduSessLog.Debugf("delete pending pfcp response: UPF [%s]", upfKey)

			if pendingEmpty && !smContext.LocalPurged.Load() {
				smContext.QueuePFCPVerdict(smf_context.SessionReleaseSuccess)
			}
		}
		smContext.SubPfcpLog.Infof("PFCP Session Deletion Success[%d]", SEID)
	} else {
		if smContext.CurrentState() == smf_context.SmStatePfcpRelease {
			// A refusal is the answer of one node, so it drains that node from the pending batch
			// the way an acceptance does, and resumes the waiter only once the batch is empty.
			// Resuming per refusal queued a second verdict behind the first, and with the verdict
			// slot taken the send blocked: in adapter mode this runs inline in the goroutine that
			// reads the slot, with SMLock held. An answer from a session this element holds no
			// context for (unknown SEID key) has no entry to drain and resumes the waiter outright.
			upfKey, known := smContext.GetPFCPContextKeyByLocalSEID(SEID)
			pendingEmpty := !known || smContext.DeletePendingUPF(upfKey)
			if pendingEmpty && !smContext.LocalPurged.Load() {
				smContext.QueuePFCPVerdict(smf_context.SessionReleaseSuccess)
			}
		}
		smContext.SubPfcpLog.Infof("PFCP Session Deletion Failed[%d]", SEID)
	}
}

func HandlePfcpSessionReportRequest(msg *udp.Message) {
	req, ok := msg.PfcpMessage.(*message.SessionReportRequest)
	if !ok {
		logger.PfcpLog.Errorln("invalid message type for session report request")
		return
	}

	logger.PfcpLog.Infoln("handle PFCP Session Report Request")

	SEID := req.SEID()
	smContext := smf_context.GetSMContextBySEID(SEID)
	seqFromUPF := req.Sequence()

	var cause uint8
	var pfcpSRflag smf_context.PFCPSRRspFlags

	if smContext == nil {
		logger.PfcpLog.Warnln("PFCP Session Report Request Found SM Context NULL, Request Rejected")
		cause = ie.CauseRequestRejected

		// Rejecting buffering at UPF since not able to process Session Report Request
		pfcpSRflag.Drobu = true
		// TODO fix: SEID should be the value sent by UPF but now the SEID value is from sm context
		err := pfcp_message.SendPfcpSessionReportResponse(msg.RemoteAddr, cause, pfcpSRflag, seqFromUPF, SEID)
		if err != nil {
			logger.PfcpLog.Errorf("failed to send PFCP Session Report Response: %+v", err)
		}
		return
	}

	// Report Type is mandatory, and the Downlink Data Report is present if the Report Type indicates
	// one (TS 29.244 clause 7.5.8.1, Table 7.5.8.1-1). The decoder enforces neither, so an absent
	// IE is nil. A report lacking either is malformed: it is answered with the rejection above, and
	// the AMF is not asked to page the UE on its account.
	malformedReport := false
	if req.ReportType == nil {
		smContext.SubPfcpLog.Warnln("PFCP Session Report Request missing Report Type")
		malformedReport = true
	} else if req.ReportType.HasDLDR() && req.DownlinkDataReport == nil {
		smContext.SubPfcpLog.Warnln("PFCP Session Report Request announces a Downlink Data Report but carries none")
		malformedReport = true
	} else if req.ReportType.HasUSAR() && len(req.UsageReport) == 0 {
		smContext.SubPfcpLog.Warnln("PFCP Session Report Request announces a Usage Report but carries none")
		malformedReport = true
	} else if req.ReportType.HasUSAR() && malformedUsageReport(req.UsageReport) {
		// Rejected whole, and none of its usage counted: accepted, the malformed report's usage
		// would be lost with the UPF told it was taken.
		smContext.SubPfcpLog.Warnln("PFCP Session Report Request carries a Usage Report without its URR ID, UR-SEQN or Usage Report Trigger, or with a measurement that does not decode")
		malformedReport = true
	}
	if malformedReport {
		// Counted as a missing mandatory IE, a usage report's measurement that does not decode included.
		metrics.IncrementN4MsgStats(smf_context.SMF_Self().NfInstanceID, req.MessageTypeName(), "In", "Failure", missingMandatoryIE)
	}
	// Usage is counted before SMLock. The session's release holds it while it waits for the PFCP
	// deletion, and a report parked behind it would be counted only after the session's usage was
	// settled; the UPF reset its counts when it made the report (TS 29.244 clause 5.2.2.3.1), so the
	// deletion response does not carry that usage either.
	countedUsage := 0
	usageReport := !malformedReport && req.ReportType.HasUSAR()
	if usageReport {
		countedUsage = captureUsage(smContext, SEID, req.UsageReport)
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	// Answer under the SEID the user plane assigned, not the one it addressed us by.
	// See SMContext.RemoteSEIDByLocalSEID. The no-context branch above cannot do this --
	// with no context there is nothing to look the value up in -- so it still echoes.
	responseSEID := SEID
	if remoteSEID, found := smContext.RemoteSEIDByLocalSEID(SEID); found {
		responseSEID = remoteSEID
	} else {
		smContext.SubPfcpLog.Warnf("no PFCP context for local SEID[%d], answering the report under it", SEID)
	}

	// Default to a rejection carrying DROBU: any path that cannot act on this report
	// still answers it. TS 29.244 expects a response to every request, and silence left
	// the UPF retransmitting into nothing while holding traffic it should have released.
	cause = ie.CauseRequestRejected
	pfcpSRflag.Drobu = true

	// A session whose release awaits the UE's answer is not given radio resources again (TS 24.501
	// subclause 6.3.3.5 item d): its downlink data is dropped, with the rejection above. A release
	// that followed a failed modification can leave the session with its tunnel and its user plane
	// connection marked deactivated.
	releasing := smContext.NwReleasePending
	if releasing {
		smContext.SubPfcpLog.Infoln("PFCP Session Report Request for a session being released; dropping its buffered downlink data")
	}
	if !malformedReport && !releasing && smContext.UpCnxState == models.UPCNXSTATE_DEACTIVATED && req.ReportType.HasDLDR() {
		downlinkServiceInfo, err := req.DownlinkDataReport.DownlinkDataServiceInformation()
		if err != nil {
			logger.PfcpLog.Warnln("DownlinkDataServiceInformation not found in DownlinkDataReport")
		}

		if downlinkServiceInfo != nil {
			smContext.SubPfcpLog.Warnln("PFCP Session Report Request DownlinkDataServiceInformation handling is not implemented")
		}

		n1n2Request := models.NewN1N2MessageTransferRequest()
		defer util.CleanupMultipartTempFiles(n1n2Request)

		// TS 23.502 4.2.3.3 3a. Send Namf_Communication_N1N2MessageTransfer Request, SMF->AMF
		n2SmBuf, err := smf_context.BuildPDUSessionResourceSetupRequestTransfer(smContext)
		if err != nil {
			smContext.SubPduSessLog.Errorln("build PDU Session Resource Setup Request Transfer failed:", err)
		} else {
			tmpFile, fileErr := util.CreatePayloadTempFile(n2SmBuf)
			if fileErr != nil {
				smContext.SubPduSessLog.Errorf("failed to create temp file: %v", fileErr)
			} else {
				n1n2Request.SetBinaryDataN2Information(tmpFile)
			}
		}

		if n1n2Request.GetBinaryDataN2Information() != nil {
			// n1n2FailureTxfNotifURI to be added in n1n2 request transfer.
			// It is used as path by AMF to send failure notification message towards SMF
			n1n2FailureTxfNotifURI := "/nsmf-callback/sm-n1n2failnotify/"
			n1n2FailureTxfNotifURI += smContext.Ref

			n2InfoContent := models.NewN2InfoContent(models.RefToBinaryData{ContentId: "N2SmInformation"})
			n2InfoContent.SetNgapIeType(models.NGAPIETYPE_PDU_RES_SETUP_REQ)
			smInfo := models.NewN2SmInformation(smContext.PDUSessionID)
			smInfo.SetN2InfoContent(*n2InfoContent)
			if smContext.Snssai != nil {
				smInfo.SetSNssai(*smContext.Snssai)
			}
			n2InfoContainer := models.NewN2InfoContainer(models.N2INFORMATIONCLASS_SM)
			n2InfoContainer.SetSmInfo(*smInfo)

			// Temporarily assign SMF itself, TODO: TS 23.502 4.2.3.3 5. Namf_Communication_N1N2TransferFailureNotification
			jsonData := models.NewN1N2MessageTransferReqData()
			jsonData.SetPduSessionId(smContext.PDUSessionID)
			jsonData.SetSkipInd(false)
			jsonData.SetN1n2FailureTxfNotifURI(fmt.Sprintf("%s://%s:%d%s",
				smf_context.SMF_Self().URIScheme,
				smf_context.SMF_Self().RegisterIPv4,
				smf_context.SMF_Self().SBIPort,
				n1n2FailureTxfNotifURI))
			jsonData.SetN2InfoContainer(*n2InfoContainer)
			n1n2Request.SetJsonData(*jsonData)

			rspData, n1n2Err := consumer.SendN1N2TransferWithRediscovery(context.Background(), smContext, n1n2Request)
			if n1n2Err != nil {
				smContext.SubPfcpLog.Warnf("send N1N2Transfer failed: %v", n1n2Err)
			}
			if n1n2Err == nil && rspData != nil && rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_ATTEMPTING_TO_REACH_UE {
				smContext.SubPfcpLog.Infof("receive %v, AMF is able to page the UE", rspData.GetCause())

				pfcpSRflag.Drobu = false
				cause = ie.CauseRequestAccepted
			}
			if n1n2Err == nil && rspData != nil && rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_UE_NOT_RESPONDING {
				smContext.SubPfcpLog.Infof("receive %v, UE is not responding to N1N2 transfer message", rspData.GetCause())
				// TODO: TS 23.502 4.2.3.3 3c. Failure indication
			}
		} else {
			smContext.SubPfcpLog.Warnln("skipping N1N2 transfer because N2 SM information is unavailable")
		}
	} else if malformedReport || req.ReportType.HasDLDR() || !req.ReportType.HasUSAR() {
		smContext.SubPfcpLog.Warnf("session report not actionable: UP connection state %v, report type %v",
			smContext.UpCnxState, req.ReportType)
	}

	// A usage report is accepted once accounted for, including one counted before or one for a URR
	// the session no longer has: the omec UPF gives the usage of a refused report back to its next
	// one, and that would bill a counted report twice. Buffered downlink is kept, unless the report
	// is also about it, or the session is being released and is not given radio resources again.
	if usageReport {
		smContext.SubPfcpLog.Infof("counted %d of %d usage report(s)", countedUsage, len(req.UsageReport))
		cause = ie.CauseRequestAccepted
		if !req.ReportType.HasDLDR() && !releasing {
			pfcpSRflag.Drobu = false
		}
	}

	// TS 23.502 4.2.3.3 2b. Data Notification Ack, SMF->UPF. Sent on every path: the
	// cause says whether the report was taken -- for a usage report, its usage -- and DROBU
	// whether the downlink buffered for the session is dropped.
	smContext.SubPfcpLog.Infof("sending Session Report to UPF with Cause %v", cause)

	if err := pfcp_message.SendPfcpSessionReportResponse(msg.RemoteAddr, cause, pfcpSRflag, seqFromUPF, responseSEID); err != nil {
		logger.PfcpLog.Errorf("failed to send PFCP Session Report Response: %+v", err)
	}
}

func HandlePfcpSessionReportResponse(msg *udp.Message) {
	logger.PfcpLog.Warnln("PFCP Session Report Response handling is not implemented")
}
