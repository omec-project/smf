// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/omec-project/nas/v2/nasType"
	"github.com/omec-project/openapi/v2/models"
	nrfCache "github.com/omec-project/openapi/v2/nrfcache"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/smf/consumer"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/smferrors"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/smf/util"
	"github.com/omec-project/util/httpwrapper"
)

var (
	NRFCacheRemoveNfProfileFromNrfCache = nrfCache.RemoveNfProfileFromNrfCache
	SendRemoveSubscription              = consumer.SendRemoveSubscription

	// Seams for fault injection. Every behaviour this file adds is a failure path, and a test
	// that only exercises the successful modification demonstrates none of them.
	// Every modification path sends through these rather than calling the functions directly, so a
	// test can observe what the network decided to send without opening a PFCP association or an
	// N1N2 transfer. Three call sites on this file's modification paths were calling the underlying
	// functions directly, which left the main network-initiated path — the one an operator policy
	// change takes — as the only one with no test.
	sendPfcpSessionModifyReq = SendPfcpSessionModifyReq
	sendQosN1N2TransferMsg   = BuildAndSendQosN1N2TransferMsg
	// sendWithdrawal is the exchange withdrawPending makes, and afterWithdrawalWait its wait for the next.
	sendWithdrawal      = exchangeModification
	afterWithdrawalWait = func(wait time.Duration, retry func()) { time.AfterFunc(wait, retry) }
	// retransmitModificationCommand is the send a T3591 expiry makes, replaceable for the same
	// reason as the two above.
	retransmitModificationCommand = buildAndSendQosN1N2TransferMsg
	// sendModificationTransfer is the transfer the Command goes out on, replaceable so a test can
	// have it report that it was sent more than once.
	sendModificationTransfer = consumer.SendN1N2TransferCountingSends

	// applyModification is behind a seam for the same reason as the ones above, and for one more:
	// the corrective modification after a partial rejection runs asynchronously, as a task in the
	// session's queue, so without a seam a test cannot tell whether it was issued, and the work
	// outlives the test and reaches the real user plane.
	applyModification = ApplyModification
)

func HandleSMPolicyUpdateNotify(eventData any) error {
	txn := eventData.(*transaction.Transaction)
	request := txn.Req.(models.SmPolicyNotification)
	smContext := txn.Ctxt.(*smfContext.SMContext)

	logger.PduSessLog.Infoln("In HandleSMPolicyUpdateNotify")

	// After any revert still owed, as in ApplyModification: this applies a modification in the same
	// hold of the lock that checks none is pending.
	lockAfterRevert(smContext)

	// A session being released has no tunnel by the time a notification for it can arrive. Refused
	// here, under the lock release takes to clear it, as the cheaper of two refusals: without this,
	// ApplyModification records the update and moves the session into SmStatePfcpModify, the send
	// finds no tunnel, and the failure path undoes both, with the same answer. That second refusal
	// is the one that must hold, because the tunnel can also go while the lock is dropped between
	// here and ApplyModification, so BuildPfcpParam and the send check for it too.
	// So is one whose release, after a failed modification, still has its tunnel.
	if smContext.Tunnel == nil || smContext.NwReleasePending {
		smContext.SMLock.Unlock()

		err := fmt.Errorf("SMContext[%s-%02d] is being released", smContext.Supi, smContext.PDUSessionID)
		logger.PduSessLog.Warnf("policy update notification refused: %v", err)
		txn.Err = err
		txn.Rsp = policyNotifyReleasingRsp(err.Error())

		return err
	}

	// Nor is a session whose user plane could not be put back after an abandoned modification: a
	// modification built on it would program on top of the parameters the failed revert left in
	// place.
	if smContext.RevertFailed {
		smContext.SMLock.Unlock()

		err := fmt.Errorf("SMContext[%s-%02d] could not have its user plane put back", smContext.Supi, smContext.PDUSessionID)
		logger.PduSessLog.Warnf("policy update notification refused: %v", err)
		txn.Err = err
		txn.Rsp = policyNotifyErrRsp(err.Error())

		return err
	}

	if smContext.SMContextState != smfContext.SmStateActive {
		logger.PduSessLog.Warnf("SMContext[%s-%02d] should be SmStateActive, but actual %s",
			smContext.Supi, smContext.PDUSessionID, smContext.SMContextState.String())
	}

	// A decision that arrives while the network's previous modification is still waiting for the UE
	// is held, not applied: starting a second procedure would replace the pending update and stop
	// the first T3591, and the UE's answer to the first Command -- which carries nothing to say
	// which Command it answers -- would then commit an update the UE was never sent. The decision
	// is applied when the procedure ends. The same holds for one T3591 interval after a procedure
	// whose Command was retransmitted, while a late answer to a retransmission can still arrive.
	//
	// The PCF is answered "204 No Content": TS 29.512 subclause 4.2.3.2 NOTE has an SMF with a
	// colliding procedure in progress delay the update, answer 204, and process it when the
	// procedure is finished.
	//
	// And it is held behind decisions already held, even with nothing in progress: the oldest of them
	// is started as a session task, and this notification can be ahead of that task in the session's
	// queue. Applied now, it would be overtaken, and then overwritten, by the older decision.
	if modificationInProgressLocked(smContext) || time.Now().Before(smContext.NwModificationQuietUntil) ||
		len(smContext.DeferredPolicyDecisions) > 0 {
		smContext.DeferredPolicyDecisions = append(smContext.DeferredPolicyDecisions, smfContext.DeferredPolicyDecision{Decision: request.SmPolicyDecision})
		smContext.SubPduSessLog.Infof("a modification is in progress or decisions are already held; holding this policy decision behind them (%d held)",
			len(smContext.DeferredPolicyDecisions))
		// Nothing may be in progress to start the oldest when it ends. Starting it here is harmless if
		// it is already on its way: the later of the two finds a modification pending and stops.
		startDeferredModificationLocked(smContext)
		smContext.SMLock.Unlock()

		txn.Rsp = &httpwrapper.Response{
			Status: http.StatusNoContent,
			Body:   nil,
		}

		return nil
	}

	logger.PduSessLog.Infof("Building SM Policy Update for UE [%s], PDU Session ID [%d]",
		smContext.Supi, smContext.PDUSessionID)

	policyUpdates := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, request.SmPolicyDecision)

	// Started in the same hold of the lock that checked nothing was pending. A held decision is
	// started from outside the session's transaction queue, so releasing the lock here would let
	// it start in the gap, and the two procedures would run at once.
	if err := applyModificationLocked(smContext, policyUpdates); err != nil {
		txn.Err = err
		switch {
		case errors.Is(err, ErrPfcpModifyFailed):
			txn.Rsp = policyNotifyErrRsp(err.Error())
		case errors.Is(err, errSessionNotModifiable):
			txn.Rsp = policyNotifyReleasingRsp(err.Error())
		}
		return err
	}

	txn.Rsp = &httpwrapper.Response{
		Status: http.StatusOK,
		Body:   nil,
	}

	return nil
}

// deletedPccRules names the PCC rules the pending update removes. The tunnels key their PDRs by
// rule id, so this is what says which of them the user plane should stop carrying.
func deletedPccRules(smContext *smfContext.SMContext) map[string]*models.PccRule {
	if len(smContext.SmPolicyUpdates) == 0 {
		return nil
	}

	return rulesDeletedBy(smContext.SmPolicyUpdates[0])
}

// rulesDeletedBy names the rules update deletes.
func rulesDeletedBy(update *qos.PolicyUpdate) map[string]*models.PccRule {
	if update == nil || update.PccRuleUpdate == nil {
		return nil
	}

	return update.PccRuleUpdate.GetDelPccRuleUpdate()
}

// BuildPfcpParam constructs the PFCP parameters (PDRs, FARs, QERs,) for a given SMContext.
// It analyzes the SM Policy updates and the current data paths in the SM context to:
//  1. Create or modify PDRs (Packet Detection Rules), FARs (Forwarding Action Rules), and QERs (QoS Enforcement Rules).
//  2. Identify the PDRs, FARs and QERs of the rules the update deletes, to be removed.
//  3. Activate UL/DL tunnels on the UPFs if needed.
//
// This function returns a pfcpParam structure containing lists of rules to add or remove for PFCP session management.
func BuildPfcpParam(smContext *smfContext.SMContext) *pfcpParam {
	// Initialize PFCP parameter container
	pfcpParam := &pfcpParam{
		pdrList:   []*smfContext.PDR{},
		farList:   []*smfContext.FAR{},
		qerList:   []*smfContext.QER{},
		removePDR: []*smfContext.PDR{},
		removeFAR: []*smfContext.FAR{},
		removeQER: []*smfContext.QER{},
	}

	// Initialize map to track UPFs pending PFCP configuration
	smContext.ResetPendingUPF(nil)

	// There is no "release only" reading of a decision. It took a decision holding no valid PCC
	// rule -- one whose every rule is a deletion, or an empty map -- as an order to release the
	// PDRs named "default", which are a session's whole traffic path when it was established with
	// no PCC rule. Deleting the rules added since, or reverting a modification on such a session,
	// took its traffic and its session AMBR with them. A deletion is withdrawn below by name, and
	// nothing else is.

	// Iterate over all active data paths in the SM context
	if smContext.Tunnel == nil {
		// A session with no tunnel has no rules to program. Reachable on the failure paths, where
		// a modification can be reverted for a session that is being torn down concurrently, and
		// the release handling elsewhere in this producer already treats a nil tunnel as a real
		// state rather than an impossible one.
		smContext.SubPduSessLog.Warnln("no tunnel for this session; nothing to program")
		return pfcpParam
	}

	// The rules the pending update removes, the same for every path.
	deleted := deletedPccRules(smContext)

	for dpIndex, dataPath := range smContext.Tunnel.DataPathPool {
		logger.PduSessLog.Infof("[BuildPfcpParam] Processing DataPath[%d], Activated=%v", dpIndex, dataPath.Activated)
		if !dataPath.Activated {
			logger.PduSessLog.Infof("Skipping inactive DataPath: %+v", dataPath)
			continue
		}

		ANUPF := dataPath.FirstDPNode
		logger.PduSessLog.Infof("Processing DataPath with UPF Node: %s", ANUPF.UPF.NodeID.Key())

		// Read before the tunnels are extended below: a PDR built there for an added rule does not
		// carry the session QER yet, so it would empty the intersection this is.
		sessQERs := sessionQERs(ANUPF)

		// The session QER is found on the PDRs that carry it, so a node whose every rule has been
		// withdrawn has none to find it on, and rules added there -- a revert of that withdrawal
		// among them -- came back without the session AMBR. They get a new one, built as
		// establishment builds it; the old one is left as the withdrawal left it, referred to by
		// nothing, until the session's release removes it.
		if len(sessQERs) == 0 && len(addedPccRules(smContext)) > 0 && !hasPDRs(ANUPF) {
			if sessQER, err := ANUPF.CreateSessRuleQer(smContext); err != nil {
				smContext.SubPduSessLog.Errorf("the rules added to UPF %s carry no session AMBR: %v", ANUPF.UPF.NodeID.Key(), err)
				pfcpParam.unbuilt = append(pfcpParam.unbuilt, fmt.Errorf("session QER on UPF %s: %w", ANUPF.UPF.NodeID.Key(), err))
			} else {
				sessQERs = map[uint32]*smfContext.QER{sessQER.QERID: sessQER}
				pfcpParam.qerList = append(pfcpParam.qerList, sessQER)
				pfcpParam.recordBuilt(ANUPF.UPF, sessQER)
			}
		}

		// Tunnels are activated only for rules the update adds: the tunnel build makes PDRs for
		// those and nothing else, and with no PCC rule in the update -- a decision changing only
		// QoS data or traffic control data -- it allocated a "default" PDR over whatever rule went
		// by that name.
		if len(addedPccRules(smContext)) > 0 {
			if err := dataPath.ActivateUlDlTunnel(smContext); err != nil {
				logger.PduSessLog.Errorf("activate UL/DL tunnel error %v", err.Error())
			}
			pfcpParam.unbuilt = append(pfcpParam.unbuilt, unbuiltAddedRules(smContext, ANUPF)...)
		}

		// A rule the update deletes is withdrawn from the user plane here. The radio is told to
		// release the flow and the UE is told to stop using it; without this the PDR went on
		// forwarding it, so the only party still carrying the deleted rule was the one actually
		// moving the traffic.
		//
		// The PDR, its FAR and the rule's own flow QER go; the session QER does not. It is
		// attached to every PDR on the path, so removing it would take the session AMBR off the
		// rules that remain -- but a rule's flow QER is built for that rule and direction alone,
		// and left behind it stayed installed with nothing referring to it.
		for deletedRule := range deleted {
			for _, tunnel := range []*smfContext.GTPTunnel{ANUPF.DownLinkTunnel, ANUPF.UpLinkTunnel} {
				pdr, ok := tunnel.PDR[deletedRule]
				if !ok {
					continue
				}

				pfcpParam.removePDR = append(pfcpParam.removePDR, pdr)
				if pdr.FAR != nil {
					pfcpParam.removeFAR = append(pfcpParam.removeFAR, pdr.FAR)
				}
				for _, qer := range pdr.QER {
					if qer == nil {
						continue
					}
					if _, session := sessQERs[qer.QERID]; !session {
						pfcpParam.removeQER = append(pfcpParam.removeQER, qer)
					}
				}

				smContext.AddPendingUPF(ANUPF.UPF.NodeID.Key())
			}
		}

		// Each rule is programmed on its own PDRs. This used to take the first valid rule in map
		// order and hang every dedicated QER in the decision on that one rule's PDRs, replacing
		// what they carried. With a single PCC rule that is always the right rule, which is why
		// nothing caught it; with a catch-all beside a dedicated flow it is a coin flip, and on
		// the losing side the catch-all's traffic is metered at the dedicated flow's rates with
		// its own flow QER and the session AMBR gone from it.
		for name := range addedPccRules(smContext) {
			programAddedRule(smContext, pfcpParam, ANUPF, name, sessQERs)
		}
		for name, qosRef := range requalifiedPccRules(smContext) {
			requalifyRule(smContext, pfcpParam, ANUPF, name, qosRef, sessQERs)
		}
	}

	return pfcpParam
}

// sessionQERs returns, by ID, the QERs carried by every PDR on the node, which is the session QER:
// it is built once per node and attached to all of them, while a rule's flow QER is built per
// direction and so is on one PDR only.
//
// Matched by ID, not by pointer. A session restored from the database has its tunnels decoded PDR
// by PDR, so each PDR holds its own copy of the session QER, and a pointer intersection comes out
// empty -- which would have every QER treated as the rule's own, and the session AMBR dropped.
func sessionQERs(node *smfContext.DataPathNode) map[uint32]*smfContext.QER {
	var shared map[uint32]*smfContext.QER

	for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
		if tunnel == nil {
			continue
		}

		for _, pdr := range tunnel.PDR {
			carried := make(map[uint32]*smfContext.QER, len(pdr.QER))
			for _, qer := range pdr.QER {
				if qer == nil {
					continue
				}
				if _, ok := shared[qer.QERID]; shared == nil || ok {
					carried[qer.QERID] = qer
				}
			}

			shared = carried
		}
	}

	return shared
}

// hasPDRs reports whether any rule is left on the node.
func hasPDRs(node *smfContext.DataPathNode) bool {
	for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
		if tunnel != nil && len(tunnel.PDR) > 0 {
			return true
		}
	}
	return false
}

// unbuiltAddedRules reports each rule the update adds that the tunnel build left without a PDR in
// either direction, or with one carrying no flow QER although the rule names QoS data -- a rule
// that names none has no flow QER at establishment either. The build logs and skips such a rule -- an
// unassociated node or an exhausted ID pool among the causes -- and where it returns an error, it
// has stopped before the downlink, so either way nothing else says the rule is missing from what
// is sent.
func unbuiltAddedRules(smContext *smfContext.SMContext, node *smfContext.DataPathNode) []error {
	var unbuilt []error
	for name, rule := range addedPccRules(smContext) {
		for dir, tunnel := range map[string]*smfContext.GTPTunnel{"uplink": node.UpLinkTunnel, "downlink": node.DownLinkTunnel} {
			switch pdr := tunnel.PDR[name]; {
			case pdr == nil:
				unbuilt = append(unbuilt, fmt.Errorf("PCC rule %s has no %s PDR", name, dir))
			case len(pdr.QER) == 0 && len(rule.GetRefQosData()) > 0:
				unbuilt = append(unbuilt, fmt.Errorf("PCC rule %s has no %s flow QER", name, dir))
			}
		}
	}
	return unbuilt
}

// addedPccRules names the rules the pending update adds. Their PDRs are built by
// ActivateUlDlTunnel, under the same names.
func addedPccRules(smContext *smfContext.SMContext) map[string]*models.PccRule {
	if len(smContext.SmPolicyUpdates) == 0 {
		return nil
	}

	return rulesAddedBy(smContext.SmPolicyUpdates[0])
}

// rulesAddedBy names the rules update adds.
func rulesAddedBy(update *qos.PolicyUpdate) map[string]*models.PccRule {
	if update == nil || update.PccRuleUpdate == nil {
		return nil
	}

	return update.PccRuleUpdate.GetAddPccRuleUpdate()
}

// requalifiedPccRules names the established rules whose QoS data or traffic control data the pending
// update changes, or which it changes themselves, with the QoS data each refers to. Traffic control
// is where a rule's gate comes from -- CreatePccRuleQer closes the QER for a disabled flow -- so a
// decision that only disables or re-enables a flow reaches the user plane through here too. The
// second matters when a rule is re-pointed at QoS data that already exists: nothing about the QoS
// data changes, only which of it the rule uses -- and undoing a re-pointing is exactly that case. A
// rule on the default QoS flow is included: establishment builds its flow QER from its QoS data like
// any other rule's, so a change to that data has to reach it too.
//
// The established rules are the committed ones as the decision leaves them: a decision changing a
// rule's QoS data or traffic control data need not repeat the rule, and a rule it leaves out still
// refers to them.
//
// A rule that names no QoS data is included when the update changes the rule itself, with an empty
// reference. It has no flow QER at establishment, but one it was given by an earlier decision stays
// on its PDRs until something takes it off -- and undoing a modification that gave it QoS data is
// exactly that case.
func requalifiedPccRules(smContext *smfContext.SMContext) map[string]string {
	if len(smContext.SmPolicyUpdates) == 0 || smContext.SmPolicyUpdates[0] == nil {
		return nil
	}

	update := smContext.SmPolicyUpdates[0]
	added := addedPccRules(smContext)
	changed := update.QosFlowUpdate.GetModified()
	requalified := make(map[string]string)

	names := make(map[string]bool)
	for name := range update.SmPolicyDecision.GetPccRules() {
		names[name] = true
	}
	for name := range smContext.SmPolicyData.SmCtxtPccRules.PccRules {
		names[name] = true
	}

	for name := range names {
		rule := qos.DecidedPccRule(update.SmPolicyDecision, &smContext.SmPolicyData, name)
		if name == "" || rule == nil || added[name] != nil {
			continue
		}

		_, ok := update.PccRuleUpdate.GetModPccRuleUpdate()[name]
		qosRef := ""
		if len(rule.GetRefQosData()) > 0 {
			qosRef = rule.GetRefQosData()[0]
			if !ok {
				_, ok = changed[qosRef]
			}
			if !ok {
				_, ok = update.QosFlowUpdate.GetAdded()[qosRef]
			}
			if !ok && len(rule.GetRefTcData()) > 0 {
				_, ok = update.TCUpdate.GetModified()[rule.GetRefTcData()[0]]
			}
		}
		if !ok {
			continue
		}

		requalified[name] = qosRef
	}

	return requalified
}

// programAddedRule completes the PDRs ActivateUlDlTunnel built for a rule the update adds, and
// queues them for creation. They carry the rule's own flow QER from that build; the session QER is
// added here, since the tunnel build does not attach it.
func programAddedRule(smContext *smfContext.SMContext, pfcpParam *pfcpParam, node *smfContext.DataPathNode,
	name string, sessQERs map[uint32]*smfContext.QER,
) {
	var session []*smfContext.QER
	for _, qer := range sessQERs {
		session = append(session, qer)
	}

	if dlPDR, ok := node.DownLinkTunnel.PDR[name]; ok {
		pfcpParam.qerList = append(pfcpParam.qerList, dlPDR.QER...)
		dlPDR.QER = append(dlPDR.QER, session...)
		if dlPDR.Precedence == 0 {
			dlPDR.Precedence = 1
		}

		// Set PDI fields for core interface
		dlPDR.PDI.SourceInterface = smfContext.SourceInterface{InterfaceValue: smfContext.SourceInterfaceCore}
		dlPDR.PDI.NetworkInstance = nasType.Dnn(smContext.Dnn)
		dlPDR.PDI.UEIPAddress = sessionUEAddress(smContext, pfcpParam)

		// Configure FAR for downlink traffic. While the access connection is up, the rule forwards
		// to the radio's end of the session's tunnel, as every other downlink rule does: nothing
		// later switches a buffering FAR over for an active connection, since a setup response comes
		// only on activation and a downlink report is acted on only for a deactivated one. Buffered,
		// the rule's downlink was held for good -- an added rule's and a reinstated one's alike. A
		// deactivated connection buffers and reports, so the downlink pages the UE, and the setup
		// response re-points every downlink rule.
		if dlFAR := dlPDR.FAR; dlFAR != nil {
			if smContext.UpCnxState == models.UPCNXSTATE_ACTIVATED &&
				smContext.Tunnel != nil && smContext.Tunnel.ANInformation.IPAddress != nil {
				dlFAR.ApplyAction = smfContext.ApplyAction{Forw: true}
				dlFAR.ForwardingParameters = buildAccessForwardingParameters(smContext, dlFAR.ForwardingParameters)
			} else {
				dlFAR.ApplyAction = smfContext.ApplyAction{
					Buff: true, Drop: false, Dupl: false, Forw: false, Nocp: true,
				}
			}
			pfcpParam.farList = append(pfcpParam.farList, dlFAR)
		} else {
			logger.PduSessLog.Errorf("dlPDR.FAR is nil")
		}

		pfcpParam.pdrList = append(pfcpParam.pdrList, dlPDR)
		smContext.AddPendingUPF(node.UPF.NodeID.Key())
	}

	if ulPDR, ok := node.UpLinkTunnel.PDR[name]; ok {
		pfcpParam.qerList = append(pfcpParam.qerList, ulPDR.QER...)
		ulPDR.QER = append(ulPDR.QER, session...)
		if ulPDR.Precedence == 0 {
			ulPDR.Precedence = 1
		}

		// Set PDI and outer header removal for access interface
		ulPDR.PDI.SourceInterface = smfContext.SourceInterface{InterfaceValue: smfContext.SourceInterfaceAccess}
		// The F-TEID the RAN was given, named outright: a CHOOSE with no CHOOSE ID is not tied to
		// it, so a user plane that follows the spec would allocate this PDR a TEID of its own.
		if ulPDR.PDI.LocalFTeid = installedUplinkFTEID(smContext, node); ulPDR.PDI.LocalFTeid == nil {
			pfcpParam.unbuilt = append(pfcpParam.unbuilt,
				fmt.Errorf("PCC rule %s: the F-TEID of its uplink tunnel is not known", name))
		}
		ulPDR.PDI.NetworkInstance = nasType.Dnn(smContext.Dnn)
		ulPDR.PDI.UEIPAddress = sessionUEAddress(smContext, pfcpParam)
		ulPDR.OuterHeaderRemoval = &smfContext.OuterHeaderRemoval{
			OuterHeaderRemovalDescription: smfContext.OuterHeaderRemovalGtpUUdpIpv4,
		}

		// Configure FAR for UL traffic
		if ulFAR := ulPDR.FAR; ulFAR != nil {
			ulFAR.ApplyAction = smfContext.ApplyAction{Forw: true}
			ulFAR.ForwardingParameters = &smfContext.ForwardingParameters{
				DestinationInterface: smfContext.DestinationInterface{
					InterfaceValue: smfContext.DestinationInterfaceCore,
				},
				NetworkInstance: []byte(smContext.Dnn),
			}
			pfcpParam.farList = append(pfcpParam.farList, ulFAR)
		} else {
			logger.PduSessLog.Errorf("ulFAR is nil")
		}

		pfcpParam.pdrList = append(pfcpParam.pdrList, ulPDR)
		smContext.AddPendingUPF(node.UPF.NodeID.Key())
		logger.CtxLog.Infof("activate UpLink PDR[%v]:[%v]", name, ulPDR)
	}
}

// sessionUEAddress is the UE's address as a rule added to an established session names it, in
// either direction, as establishment names it on every rule. Without it the user plane reads the
// flow description's "assigned" as any address, so the rule matched every subscriber's traffic
// that fitted its filter: downlink delivered to this UE, and uplink -- whose CHOOSE F-TEID the user
// plane leaves unallocated in a modification, so the PDR matches on any TEID -- metered and counted
// as this UE's. Named outright whether the SMF or the user plane chose it at establishment: the
// SMF holds it either way, and the user plane's answer to a modification has no Created PDR to
// report one in.
//
// An address the session does not hold -- none, or the unspecified one its release leaves -- is
// not named, since the user plane reads either as any address too, and the rule is recorded as
// not built.
func sessionUEAddress(smContext *smfContext.SMContext, pfcpParam *pfcpParam) *smfContext.UEIPAddress {
	if smContext.PDUAddress == nil || smContext.PDUAddress.Ip == nil || smContext.PDUAddress.Ip.IsUnspecified() {
		pfcpParam.unbuilt = append(pfcpParam.unbuilt, errors.New("the session holds no UE address to bind its rules to"))
		return nil
	}
	return &smfContext.UEIPAddress{V4: true, Ipv4Address: smContext.PDUAddress.Ip.To4()}
}

// requalifyRule gives an established rule's PDRs a flow QER built from its changed QoS data, the
// way the establishment path builds one, and its decided precedence, and sends them as updates. The
// superseded flow QER is removed; the session QER stays. A rule that names no QoS data gets no flow
// QER, as at establishment, and loses the one it had. An uplink PDR also names the F-TEID the UPF
// allocated for it, in place of the CHOOSE it was established with (see installedUplinkFTEID).
// Nothing else about the PDRs changes: their filters and FARs are already programmed, and a
// downlink FAR rewritten here would stop forwarding an active flow.
//
// The PDRs are changed in place, before the user plane has answered, so what they carried before is
// recorded for undoRequalified.
func requalifyRule(smContext *smfContext.SMContext, pfcpParam *pfcpParam, node *smfContext.DataPathNode,
	name, qosRef string, sessQERs map[uint32]*smfContext.QER,
) {
	tcRef := ""
	var precedence *uint32
	if rule := qos.DecidedPccRule(smContext.SmPolicyUpdates[0].SmPolicyDecision, &smContext.SmPolicyData, name); rule != nil {
		if len(rule.GetRefTcData()) > 0 {
			tcRef = rule.GetRefTcData()[0]
		}
		if decided, ok := rule.GetPrecedenceOk(); ok {
			if *decided < 0 {
				// Out of the range of an unsigned PDR precedence: converted, it would wrap to about
				// 4 billion and put the rule last. Left out, so the PDR keeps the one it has.
				logger.PduSessLog.Warnf("PCC rule %s: ignoring the negative precedence %d", name, *decided)
			} else {
				// Zero is the top of the order. The SMF reads a PDR's zero as unset, so it is
				// programmed as 1, as an added rule's is.
				value := max(uint32(*decided), 1)
				precedence = &value
			}
		}
	}

	for _, tunnel := range []*smfContext.GTPTunnel{node.DownLinkTunnel, node.UpLinkTunnel} {
		pdr, ok := tunnel.PDR[name]
		if !ok {
			continue
		}

		var fteid *smfContext.FTEID
		if local := pdr.PDI.LocalFTeid; local != nil && local.Ch {
			if fteid = installedUplinkFTEID(smContext, node); fteid == nil {
				logger.PduSessLog.Errorf("PCC rule %s PDR %d keeps its previous rates: its tunnel's F-TEID is not known",
					name, pdr.PDRID)
				pfcpParam.unbuilt = append(pfcpParam.unbuilt,
					fmt.Errorf("PCC rule %s: the F-TEID of its uplink tunnel is not known", name))
				continue
			}
		}

		var flowQER *smfContext.QER
		if qosRef != "" {
			var err error
			if flowQER, err = node.CreatePccRuleQer(smContext, qosRef, tcRef); err != nil {
				// Left as it is rather than stripped: the old rates still bound the flow.
				logger.PduSessLog.Errorf("PCC rule %s keeps its previous rates: %v", name, err)
				pfcpParam.unbuilt = append(pfcpParam.unbuilt, fmt.Errorf("PCC rule %s: %w", name, err))
				continue
			}
		}

		pfcpParam.requalified = append(pfcpParam.requalified, requalifiedPDR{
			pdr: pdr, qer: pdr.QER, precedence: pdr.Precedence, state: pdr.State, localFTeid: pdr.PDI.LocalFTeid,
		})
		if fteid != nil {
			pdr.PDI.LocalFTeid = fteid
		}

		var qers []*smfContext.QER
		if flowQER != nil {
			qers = append(qers, flowQER)
		}
		for _, qer := range pdr.QER {
			if qer == nil {
				continue
			}
			if _, session := sessQERs[qer.QERID]; session {
				qers = append(qers, qer)
			} else {
				pfcpParam.removeQER = append(pfcpParam.removeQER, qer)
			}
		}

		pdr.QER = qers
		// A precedence the decision leaves out keeps the one the PDR has, as an added rule's
		// keeps the fallback it was given.
		if precedence != nil {
			pdr.Precedence = *precedence
		}
		pdr.State = smfContext.RULE_UPDATE
		pfcpParam.pdrList = append(pfcpParam.pdrList, pdr)
		smContext.AddPendingUPF(node.UPF.NodeID.Key())
		if flowQER == nil {
			logger.PduSessLog.Infof("[BuildPfcpParam] PCC rule %s PDR %d now carries no flow QER", name, pdr.PDRID)
			continue
		}
		pfcpParam.qerList = append(pfcpParam.qerList, flowQER)
		pfcpParam.recordBuilt(node.UPF, flowQER)
		logger.PduSessLog.Infof("[BuildPfcpParam] PCC rule %s PDR %d now carries QER %d", name, pdr.PDRID, flowQER.QERID)
	}
}

// undoRequalified puts the established PDRs the build changed back as they were, for a
// modification the user plane did not accept. Left changed, they named flow QERs the UPF never
// installed: the next update would remove those instead of the ones it holds, and a restoration
// would install the refused rates. The flow QERs built for them keep their IDs, since it cannot be
// told from here whether a request that failed was applied; discardBuiltRules returns them for one that
// was not. The caller holds SMLock.
func undoRequalified(pfcpParam *pfcpParam) {
	for _, r := range pfcpParam.requalified {
		r.pdr.QER, r.pdr.Precedence, r.pdr.State = r.qer, r.precedence, r.state
		r.pdr.PDI.LocalFTeid = r.localFTeid
	}
}

// installedUplinkFTEID is the F-TEID the UPF allocated for node's uplink tunnel, as an Update PDR
// names it, or nil if it is not known.
//
// Establishment asks the UPF to choose the F-TEID, and the SMF records the one the UPF chose on the
// tunnel, not on the PDRs, so an uplink PDR still carries the CHOOSE flag. An Update PDR's PDI
// replaces the one the UPF holds (TS 29.244 table 7.5.4.2-1), and the reference UPF allocates no
// F-TEID for an update: it parses the PDR afresh and keeps no TEID, so the rule matched any TEID.
// The F-TEID is named as restoration pins it, from the tunnel's TEID and the N3 address the RAN
// was given. An address that is not IPv4 is not known here: the F-TEID is built as IPv4, as the
// SMF builds its sessions, and an IPv6 address would go on the wire as 0.0.0.0.
func installedUplinkFTEID(smContext *smfContext.SMContext, node *smfContext.DataPathNode) *smfContext.FTEID {
	if node.UpLinkTunnel == nil || node.UpLinkTunnel.TEID == 0 || node.UPF == nil {
		return nil
	}
	access := accessAddressOf(node.UPF, smContext.SelectedPDUSessionType).To4()
	if access == nil {
		return nil
	}
	return &smfContext.FTEID{V4: true, Teid: node.UpLinkTunnel.TEID, Ipv4Address: access}
}

// 3GPP Reference: TS 23.502 §4.3.3.4 – "PDU Session Modification" procedure
// errModificationSuperseded reports a retransmission that was not sent because the procedure it
// belonged to had already ended.
var errModificationSuperseded = errors.New("the modification this command belongs to has already ended")

func BuildAndSendQosN1N2TransferMsg(smContext *smfContext.SMContext) error {
	return buildAndSendQosN1N2TransferMsg(smContext, nil)
}

// buildAndSendQosN1N2TransferMsg sends the PDU session modification command. stillCurrent, when
// given, is checked under SMLock each time the lock is taken, and the send is abandoned with
// errModificationSuperseded once it reports false. Checking it in the same hold of the lock that
// starts the transfer is what makes a retransmission exact: the UE's acknowledgement stops T3591
// under SMLock, so it either lands before the check, which then fails, or waits until the command
// is on its way, in which case the retransmission really did precede it.
func buildAndSendQosN1N2TransferMsg(smContext *smfContext.SMContext, stillCurrent func() bool) error {
	// -------------------------------
	// Initialize N1N2 Message Transfer Request
	// -------------------------------
	n1n2Request := models.NewN1N2MessageTransferRequest()
	defer util.CleanupMultipartTempFiles(n1n2Request)

	// -------------------------------
	// Prepare N2 container info (NGAP message)
	// -------------------------------
	// N2 Container Info
	n2InfoContent := models.NewN2InfoContent(models.RefToBinaryData{ContentId: n2SmInformationContentID})
	n2InfoContent.SetNgapIeType(models.NGAPIETYPE_PDU_RES_MOD_REQ)
	smInfo := models.NewN2SmInformation(smContext.PDUSessionID)
	smInfo.SetN2InfoContent(*n2InfoContent)
	if smContext.Snssai != nil {
		smInfo.SetSNssai(*smContext.Snssai)
	}
	n2InfoContainer := models.NewN2InfoContainer(models.N2INFORMATIONCLASS_SM)
	n2InfoContainer.SetSmInfo(*smInfo)

	// -------------------------------
	// Prepare N1 container info (NAS message)
	// -------------------------------

	n1MessageClass, err := models.NewN1MessageClassFromValue("SM")
	if err != nil {
		smContext.SubPduSessLog.Errorf("failed to create N1 message class: %v", err)
		return err
	}
	n1MessageContent := models.NewRefToBinaryData("GSM_NAS")
	n1MsgContainer := models.NewN1MessageContainer(*n1MessageClass, *n1MessageContent)

	// -------------------------------
	// Fill JsonData for N1N2 transfer
	// -------------------------------
	n1n2Request.SetJsonData(*models.NewN1N2MessageTransferReqData())
	jsonData := n1n2Request.GetJsonData()
	jsonData.SetPduSessionId(smContext.PDUSessionID)
	n1n2Request.SetJsonData(jsonData)

	// Both payloads describe one modification, so they are built under one hold of the lock. The
	// callers reach here without it -- ApplyModification releases before the transfer, and the
	// retransmission runs on the timer's goroutine -- so between the two builds a UE completion
	// could commit and pop the pending update, or another policy update replace it. The command
	// would then carry NAS and NGAP describing different policies, or be built from an update
	// that is no longer there. Neither builder takes the lock itself.
	smContext.SMLock.Lock()

	if stillCurrent != nil && !stillCurrent() {
		smContext.SMLock.Unlock()

		return errModificationSuperseded
	}

	smNasBuf, nasErr := smfContext.BuildGSMPDUSessionModificationCommand(smContext)

	var (
		n2Pdu   []byte
		ngapErr error
	)

	if nasErr == nil {
		n2Pdu, ngapErr = smfContext.BuildPDUSessionResourceModifyRequestTransfer(smContext)
	}

	smContext.SMLock.Unlock()

	// -------------------------------
	// Build N1 (NAS) PDU Session Modification Command
	// -------------------------------
	if nasErr != nil {
		logger.PduSessLog.Errorf("build GSM BuildGSMPDUSessionModificationCommand failed: %s", nasErr.Error())
		return nasErr
	} else {
		tmpFile, err2 := util.CreatePayloadTempFile(smNasBuf)
		if err2 != nil {
			smContext.SubPduSessLog.Errorf("failed to create temp file: %s", err2.Error())
			return err2
		} else {
			n1n2Request.SetBinaryDataN1Message(tmpFile)
			jsonData := n1n2Request.GetJsonData()
			jsonData.SetN1MessageContainer(*n1MsgContainer)
			n1n2Request.SetJsonData(jsonData)
		}
	}

	// -------------------------------
	// Build N2 (NGAP) PDUSessionResourceModifyRequestTransfer
	// -------------------------------
	if ngapErr != nil {
		smContext.SubPduSessLog.Errorf("build PDUSessionResourceModifyRequestTransfer failed: %s", ngapErr.Error())
		return ngapErr
	}
	// Attached in the hold that sends, below, if the radio is to have it, and removed either way.
	n2File, err := util.CreatePayloadTempFile(n2Pdu)
	if err != nil {
		smContext.SubPduSessLog.Errorf("error creating temp file (%s)", err.Error())
		return err
	}
	defer util.CleanupMultipartTempFiles(n2File)

	smContext.SubPduSessLog.Infoln("QoS N1N2 transfer initiated")
	// Hold SMLock across the transfer so AMF re-discovery's mutation of
	// AMFProfile/ServingNfId/CommunicationClient doesn't race with other SMContext users.
	smContext.SMLock.Lock()
	if stillCurrent != nil && !stillCurrent() {
		smContext.SMLock.Unlock()

		return errModificationSuperseded
	}
	// T3591 retransmits the Command to the UE (TS 24.501 subclause 6.3.2.5), and the radio's part
	// goes with it only while the radio has not answered. Its answer is taken once, so the answer to
	// a second request would be ignored, and that request could establish a flow the first answer
	// refused: the correction would then withdraw the flow from the UE and the record and leave it on
	// the radio. Decided in the hold that sends, since the answer is taken under this lock. An answer
	// still on its way here when a retransmission goes out is not seen.
	if smContext.RanAnswerPending {
		n1n2Request.SetBinaryDataN2Information(n2File)
		jsonData := n1n2Request.GetJsonData()
		jsonData.SetN2InfoContainer(*n2InfoContainer)
		n1n2Request.SetJsonData(jsonData)
	} else {
		smContext.SubPduSessLog.Infoln("the radio has answered this modification; sending the UE its Command without the radio's part")
	}
	rspData, sends, err := sendModificationTransfer(context.Background(), smContext, n1n2Request)
	// Handed to the AMF, if anything was sent at all; from here the UE can answer it. Cleared in
	// the hold that sent it, so the UE's answer, which needs this lock, cannot be judged before.
	if sends > 0 {
		smContext.NwModificationUnsent = false
	}
	// More than one send means the Command may have been delivered twice, and the UE answers every
	// copy: the procedure's end then waits out a T3591 interval, as after a retransmission. So does a
	// failed send that was attempted: a transfer whose answer was lost may still have reached the
	// UE, and its answer can then arrive after the next modification has started. A failure that
	// proves nothing was delivered is not told apart; waiting needlessly only delays the next one.
	if sends > 1 || (err != nil && sends > 0) {
		recordDuplicateCommandLocked(smContext)
	}
	smContext.SMLock.Unlock()
	if err != nil {
		smContext.SubPfcpLog.Warnf("send N1N2Transfer failed: %v", err.Error())
		return err
	}
	// -------------------------------
	// Check response cause
	// -------------------------------
	if rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_N1_MSG_NOT_TRANSFERRED {
		smContext.SubPfcpLog.Errorf("N1N2MessageTransfer failure: %v", rspData.GetCause())
		return fmt.Errorf("N1N2MessageTransfer failure: %v", rspData.GetCause())
	}

	smContext.SubPduSessLog.Infoln("QoS N1N2 Transfer completed")
	return nil
}

func HandleNfSubscriptionStatusNotify(request *httpwrapper.Request) *httpwrapper.Response {
	logger.PduSessLog.Debugln("[SMF] Handle NF Status Notify")

	notificationData := request.Body.(models.NotificationData)

	problemDetails := NfSubscriptionStatusNotifyProcedure(notificationData)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

// NfSubscriptionStatusNotifyProcedure is handler method of notification procedure.
// According to event type retrieved in the notification data, it performs some actions.
// For example, if event type is deregistered, it deletes cached NF profile and performs an NF discovery.
func NfSubscriptionStatusNotifyProcedure(notificationData models.NotificationData) *models.ProblemDetails {
	logger.ProducerLog.Debugf("NfSubscriptionStatusNotify: %+v", notificationData)

	if notificationData.GetEvent() == "" || notificationData.GetNfInstanceUri() == "" {
		problemDetails := utils.ProblemDetailsMandatoryIeMissing("Missing IE [Event]/[NfInstanceUri] in NotificationData")
		return problemDetails
	}
	nfInstanceUri := notificationData.GetNfInstanceUri()
	nfInstanceId := nfInstanceUri[strings.LastIndex(nfInstanceUri, "/")+1:]

	logger.ProducerLog.Infof("Received Subscription Status Notification from NRF: %v", notificationData.GetEvent())
	// If nrf caching is enabled, go ahead and delete the entry from the cache.
	// This will force the PCF to do nf discovery and get the updated nf profile from the NRF.
	if notificationData.GetEvent() == models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED {
		if smfContext.SMF_Self().EnableNrfCaching {
			ok := NRFCacheRemoveNfProfileFromNrfCache(nfInstanceId)
			logger.ProducerLog.Debugf("nfinstance %v deleted from cache: %v", nfInstanceId, ok)
		}
		if subscriptionId, ok := smfContext.SMF_Self().NfStatusSubscriptions.Load(nfInstanceId); ok {
			logger.ConsumerLog.Debugf("SubscriptionId of nfInstance %v is %v", nfInstanceId, subscriptionId.(string))
			problemDetails, err := SendRemoveSubscription(subscriptionId.(string))
			if problemDetails != nil {
				logger.ConsumerLog.Errorf("Remove NF Subscription Failed Problem[%+v]", problemDetails)
			} else if err != nil {
				logger.ConsumerLog.Errorf("Remove NF Subscription Error[%+v]", err)
			} else {
				logger.ConsumerLog.Infoln("Remove NF Subscription successful")
				smfContext.SMF_Self().NfStatusSubscriptions.Delete(nfInstanceId)
			}
		} else {
			logger.ProducerLog.Infof("nfinstance %v not found in map", nfInstanceId)
		}
	}

	return nil
}

// ErrPfcpModifyFailed distinguishes a modification that could not be programmed into the user
// plane from one that could not be delivered to the UE. The caller answers the two differently.
var ErrPfcpModifyFailed = errors.New("pfcp session modify failed")

// ApplyModification carries out a network-requested PDU session modification: program the user
// plane, tell the UE, then arm the timer that governs the acknowledgement.
//
// It takes a prepared policy update rather than deriving one, so anything that can describe a
// change to a session can drive a modification through the same path — including the corrective
// modification that follows a partial rejection, which is a deletion of the refused flows and
// nothing more exotic than that. Having one implementation is the point: the realignment used to
// do its own user-plane rebuild and its own N1N2 send, and got both wrong in ways this path had
// already got right.
//
// The caller must not hold SMLock. This blocks on the user plane's answer, and doing that under
// the session lock is what wedges a session.
//
// A session on its way out is not modified. The check is made under the hold that starts the
// modification, as runDeferredModification checks held work: the corrective modification is
// queued, a release can reach the session first, and starting on a session with no tunnel would
// set PfcpModify, program nothing, and have the failure path set the session back to Active. The
// procedure the caller reserved is released with it, since nothing will run it now. Nor is a session
// whose user plane a failed revert left divergent, whatever its state now says.
func ApplyModification(smContext *smfContext.SMContext, update *qos.PolicyUpdate) error {
	lockAfterRevert(smContext)
	// A session whose release awaits the UE's answer keeps its tunnel and SmStateActive when the
	// release followed a failed modification, so it is refused by its release, not its state.
	if state := smContext.SMContextState; smContext.Tunnel == nil || smContext.RevertFailed || smContext.NwReleasePending ||
		(state != smfContext.SmStateActive && state != smfContext.SmStatePfcpModify) {
		smContext.NwModificationPending = false
		smContext.NwModificationUnsent = false
		failed, releasing := smContext.RevertFailed, smContext.NwReleasePending
		smContext.SMLock.Unlock()

		if failed {
			return fmt.Errorf("%w: its user plane could not be put back", errSessionNotModifiable)
		}
		if releasing {
			return fmt.Errorf("%w: its release is in progress", errSessionNotModifiable)
		}
		return fmt.Errorf("%w: the session is %s", errSessionNotModifiable, state.String())
	}

	return applyModificationLocked(smContext, update)
}

// policyNotifyErrRsp is the refusal of the PCF's notification. JSON only: the callback sends nothing
// else, and a Release Command staged for it -- as makePduCtxtModifyErrRsp stages one for the AMF --
// reached no UE and left its payload files behind.
//
// For a user plane that did not take the rules; a session being released has policyNotifyReleasingRsp.
func policyNotifyErrRsp(errStr string) *httpwrapper.Response {
	problemDetail := smferrors.NewExtProblemDetailsWithCause(errStr, http.StatusServiceUnavailable, errStr, "UPF_NOT_RESPONDING")
	responseBody := models.NewUpdateSmContext400Response()
	responseBody.SetJsonData(*models.NewSmContextUpdateError(problemDetail))
	return &httpwrapper.Response{Status: http.StatusServiceUnavailable, Body: responseBody}
}

// policyNotifyReleasingRsp refuses the PCF's notification for a session being released: no network
// initiated procedure can enforce its rules any more, which TS 29.512 clause 5.7.3 answers with
// "400 Bad Request" and PCC_QOS_FLOW_EVENT. Nothing failed in the user plane, so not
// UPF_NOT_RESPONDING; and no rule failed validation, so no rule reports (TS 29.512 clause 4.2.3.2).
// The SMF terminates the policy association as the release ends.
func policyNotifyReleasingRsp(errStr string) *httpwrapper.Response {
	problemDetail := smferrors.NewExtProblemDetailsWithCause(errStr, http.StatusBadRequest, errStr, "PCC_QOS_FLOW_EVENT")
	responseBody := models.NewUpdateSmContext400Response()
	responseBody.SetJsonData(*models.NewSmContextUpdateError(problemDetail))
	return &httpwrapper.Response{Status: http.StatusBadRequest, Body: responseBody}
}

// errSessionNotModifiable is ApplyModification refusing a session that is being released.
var errSessionNotModifiable = errors.New("session not modifiable")

// applyModificationLocked is ApplyModification for a caller that holds SMLock and has just checked
// that no modification is pending. It releases the lock: what follows blocks on the user plane.
func applyModificationLocked(smContext *smfContext.SMContext, update *qos.PolicyUpdate) error {
	// A decision that repeats what the session already has is recorded, not sent. Run as a
	// procedure, it programmed the user plane with nothing new and sent the UE a Command whose
	// QoS IEs were empty -- an Authorized QoS flow descriptions IE of length zero, which TS 24.501
	// subclause 9.11.4.12 does not allow. A UE discards such a Command without answering, so
	// T3591 ran out its retransmissions, every decision behind it was held for as long, and the
	// IMS call whose re-authorization it was failed.
	if update.ChangesNothing() {
		smContext.SubPduSessLog.Infof("the policy decision changes nothing the session carries; recording it without a modification procedure")
		// A procedure the caller reserved is released, as ApplyModification's refusal releases it:
		// nothing will run it now.
		smContext.NwModificationPending = false
		smContext.NwModificationUnsent = false
		smContext.SmPolicyUpdates = append(smContext.SmPolicyUpdates[:0], update)
		if err := smContext.CommitSmPolicyDecisionLocked(true); err != nil {
			smContext.SubPduSessLog.Errorf("recording the unchanged policy decision failed: %v", err)
		}
		// The resources of the rules it asks about are the ones the session already has.
		reportAnsweredLocked(smContext, update, radioAnswer{})
		startDeferredModificationLocked(smContext)
		smContext.SMLock.Unlock()

		return nil
	}

	smContext.NwModificationGen++
	gen := smContext.NwModificationGen
	smContext.NwModificationQuietFor = 0
	smContext.NwModificationUnsent = true
	smContext.SmPolicyUpdates = append(smContext.SmPolicyUpdates[:0], update)
	// Any update a previous completion retained for a radio answer belongs to a procedure this one
	// replaces. Its flows are either established or long refused, and correcting them from here
	// would withdraw them on the strength of an answer to a different modification.
	smContext.CommittedBeforeRanAnswer = nil
	// From here the network owns this session's modification, and a UE request for the same session
	// is a collision to be disregarded rather than refused.
	smContext.NwModificationPending = true
	pfcpParam := BuildPfcpParam(smContext)

	// Not sent when any of it could not be built. The update is committed and the UE told once the
	// user plane has accepted it, so a rule left without its PDR or flow QER, or a PDR left on its
	// old rates, would be enforced differently from what the UE and the policy record say -- a rate
	// decrease not enforced at all. The revert refuses a partial build for the same reason.
	// Nor when the UE cannot be given one of its rules for want of a usable identifier.
	if err := errors.Join(append(pfcpParam.unbuilt, qos.CheckRuleIDs(update))...); err != nil {
		smContext.SubPduSessLog.Errorf("the modification could not be built, and is not sent: %v", err)
		undoRequalified(pfcpParam)
		discardBuiltRules(smContext, addedPccRules(smContext), pfcpParam)
		smContext.NwModificationPending = false
		smContext.NwModificationUnsent = false
		if discardErr := smContext.CommitSmPolicyDecisionLocked(false); discardErr != nil {
			smContext.SubPduSessLog.Errorf("discarding the unbuilt modification failed: %v", discardErr)
		}
		reportAbandonedLocked(smContext, update, models.FAILURECODE_NF_MAL)
		smContext.ResetPendingUPF(nil)
		startDeferredModificationLocked(smContext)
		smContext.SMLock.Unlock()

		metrics.IncrementModificationAbandonedStats("build_failure", "not_built")

		return fmt.Errorf("%w: %v", ErrPfcpModifyFailed, err)
	}

	smContext.ChangeState(smfContext.SmStatePfcpModify)
	smContext.RuleExchangeOut = true
	smContext.SMLock.Unlock()

	err := sendPfcpSessionModifyReq(smContext, pfcpParam)

	// A restoration can release the session while the request is out (markReleasedAndBuild), whatever the
	// answer. Its tunnel, policy association and context went with it: nothing is to be put back or
	// reported, and a Command sent now would reach the UE beside the Release Command.
	smContext.SMLock.Lock()
	if smContext.SMContextState == smfContext.SmStateRelease {
		smContext.RuleExchangeOut = false
		smContext.NwModificationPending = false
		smContext.NwModificationUnsent = false
		smContext.SMLock.Unlock()
		return fmt.Errorf("%w: it was released while the user plane was being modified", errSessionNotModifiable)
	}

	if err != nil {
		smContext.SubCtxLog.Errorf("PFCP session modify error: %v", err)
		smContext.RuleExchangeOut = false
		undoRequalified(pfcpParam)
		takeBackUnapplied(smContext, pfcpParam, err)
		// The procedure never got started, so it must not leave the session looking as though one
		// were running: every later UE request would be disregarded, silently and forever.
		smContext.NwModificationPending = false
		// Nor may it leave the session mid-modification. The user plane was not programmed, so the
		// pending update describes a change that never happened — discarding it puts the policy
		// state back to what is actually in force, and the state back to what it was on entry.
		// The path upstream reached this way left both behind; it was only ever driven by an
		// operator policy change, and this function is now reached by the corrective modification
		// after a partial rejection as well.
		if discardErr := smContext.CommitSmPolicyDecisionLocked(false); discardErr != nil {
			smContext.SubPduSessLog.Errorf("discarding the unprogrammed modification failed: %v", discardErr)
		}
		reportAbandonedLocked(smContext, update, models.FAILURECODE_NF_MAL)
		// Back to active, and the pending user-plane entry cleared with it: an entry left behind
		// is waited on by the next modification, which would then wait for an answer to this one.
		abandonPendingModify(smContext, smfContext.SmStateActive)
		startDeferredModificationLocked(smContext)
		smContext.SMLock.Unlock()
		return fmt.Errorf("%w: %v", ErrPfcpModifyFailed, err)
	}

	logger.PduSessLog.Infof("PFCP modify successful for UE [%s], PDU Session ID [%d]",
		smContext.Supi, smContext.PDUSessionID)

	smContext.RuleExchangeOut = false
	// A session read back from the datastore can be withdrawing a rule an earlier start of the SMF
	// allocated, whose identifiers this one may have given to a live session since; they are left
	// allocated, as releasing the session leaves them (DeactivateUpLinkTunnel). One this start added
	// to it since is left allocated too: a few identifiers lost, against taking a live session's.
	forgetRemovedRules(smContext, pfcpParam, !smContext.RestoredFromStore())
	smContext.SMLock.Unlock()

	// Expected from before the transfer rather than after it. The radio's answer travels its own
	// path back and can arrive while this HTTP call is still in flight, and a handler finding no
	// expectation set discards it as belonging to no modification -- losing a partial rejection
	// that had a realignment waiting on it. Cleared on every path that gives the modification up.
	// The transfer reads it too, and asks the radio only while its answer is expected.
	smContext.SMLock.Lock()
	smContext.RanAnswerPending = true
	smContext.SMLock.Unlock()

	if err := sendQosN1N2TransferMsg(smContext); err != nil {
		logger.PduSessLog.Errorf("Failed to build/send N1/N2 QoS transfer message: %v", err)
		// The user plane was programmed before this. Leaving it there would have the session
		// enforcing parameters the UE was never told about, which is the divergence this whole
		// path exists to avoid.
		revertModification(smContext, gen)
		return err
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	// The UE can acknowledge this procedure before the transfer call returns, and once it has, a
	// held decision may already have started the next one. That procedure owns the session's state
	// and its timer now, so this one leaves both alone.
	if smContext.NwModificationGen != gen {
		smContext.SubPduSessLog.Infoln("the UE acknowledged the modification before the transfer returned, and the next one has started; leaving the session to it")
		return nil
	}

	// Its answer may also have been that the UE has no such session, which released it.
	if smContext.SMContextState == smfContext.SmStateRelease {
		smContext.SubPduSessLog.Infoln("the session was released before the transfer returned; leaving it so")
		return nil
	}

	smContext.ChangeState(smfContext.SmStateActive)
	smContext.SubCtxLog.Info("PFCP Modify success and N1N2 Msg sent, new state:",
		smContext.SMContextState.String())

	// Armed under the same hold as the state change. Releasing the lock first left a window in
	// which the UE's acknowledgement could stop the timer and commit the update, after which this
	// armed a fresh timer -- and set NwModificationPending back to true -- for a procedure that
	// had already finished. A UE on a short link answers well inside that window.
	// The acknowledgement can arrive before this point: the transfer call above blocks until the
	// AMF answers, and the UE's completion travels its own path. Its handler clears the flag, so
	// finding it clear here means the procedure is already over -- and arming a timer for it would
	// have T3591 retransmit and then abandon a modification the UE has accepted and this SMF has
	// committed.
	if !smContext.NwModificationPending {
		smContext.SubPduSessLog.Infoln("the UE acknowledged the modification before the transfer returned; not arming T3591 for a procedure that is over")
		return nil
	}

	if enabled, maxRetries := effectiveT3591Retries(smContext); enabled {
		startT3591Locked(smContext, maxRetries)

		smContext.SubPduSessLog.Infof("T3591 started at %s with %d retransmissions before abandonment",
			smContext.T3591Value, maxRetries)
	}

	return nil
}

// startT3591Locked arms the retransmission timer for a caller that already holds SMLock. The N1
// and N2 update handlers all run under it, so they must use this rather than startT3591: SMLock
// is not reentrant, and taking it twice wedges the session for good.
func startT3591Locked(smContext *smfContext.SMContext, maxRetries int) {
	// A previous attempt on this session must not keep running alongside this one.
	smContext.StopT3591()

	// The abandonment closure checks that it is still the session's timer before acting.
	//
	// Stopping a timer cannot recall an expiry already in flight. The abandonment is queued as a
	// session task and runs when it reaches the front of the session's queue -- behind, most likely,
	// the acknowledgement that just arrived and superseded this procedure. Without this check it
	// resumes afterwards and discards whatever modification is pending by then, which after a partial
	// rejection is the corrective one that was started in the meantime.
	//
	// The window is narrow and it is exactly the satellite case: a UE that acknowledges at the
	// fifth expiry, after a fade almost long enough to abandon the procedure.
	// A context restored from a record written before T3591Value existed carries zero, because
	// only SetCreateData resolves it and the restore decodes what the record holds. NewTimer
	// would pass that to time.NewTicker, which panics -- ending the process on the first
	// network-initiated modification after a restart. Resolve it here instead, and keep the
	// answer so the next persist carries it. ResolveT3591 always answers with a positive
	// duration, so there is nothing further to guard against here.
	if smContext.T3591Value <= 0 {
		smContext.T3591Value, smContext.T3591Source = smfContext.ResolveT3591(
			factory.SmfConfig.Configuration.T3591, smContext.ExtendedNasSmTimer)

		smContext.SubPduSessLog.Infof("this session carried no T3591 value; resolved %s from %s",
			smContext.T3591Value, smContext.T3591Source)
		// Counted here as well as at creation, or a deployment whose sessions resolve their timer
		// on restore would show no value for that source at all.
		metrics.IncrementNasTimerStats("T3591", string(smContext.T3591Source), smContext.T3591Value.String())
	}

	var timer *smfContext.Timer
	interval := smContext.T3591Value
	timer = smfContext.NewTimer(interval, maxRetries,
		func(expireTimes int32) {
			smContext.SubPduSessLog.Warnf("T3591 expired (%d of %d), retransmitting PDU session modification command",
				expireTimes, maxRetries)
			// Recorded before the retransmission rather than after: the UE may answer this copy, and
			// an answer to it can arrive after the procedure has ended.
			smContext.SMLock.Lock()
			if smContext.T3591 == timer {
				smContext.NwModificationQuietFor = interval
			}
			smContext.SMLock.Unlock()
			// Only while this timer is still the session's T3591. Stop does not wait for a tick
			// that is already due, so an expiry can arrive after the UE has acknowledged the
			// command; retransmitting it then would send the UE a command for a procedure that
			// has ended.
			err := retransmitModificationCommand(smContext, func() bool { return smContext.T3591 == timer })
			switch {
			case errors.Is(err, errModificationSuperseded):
				smContext.SubPduSessLog.Infof("a T3591 expiry arrived for a modification that has already finished; not retransmitting")
			case err != nil:
				smContext.SubPduSessLog.Errorf("retransmitting the modification command failed: %v", err)
			}
		},
		func() {
			// Queued rather than run on the timer's goroutine. The abandonment puts the session back to
			// Active, and a transaction in the session's slot can be waiting for the user plane's answer
			// in SmStatePfcpModify -- a paging failure's own modification, say. That answer is delivered
			// only in SmStatePfcpModify, so the transaction, and everything queued behind it, would wait
			// for good. And the revert that follows waits on the session's one PFCP response channel,
			// which carries no correlation, so it must not be in flight beside any other exchange for the
			// session -- and a transaction that has already passed its wait for an owed revert, but not
			// yet sent, is one the timer could otherwise overtake.
			queueSessionTask(smContext, func() { abandonIfCurrent(smContext, timer) })
		})
	smContext.T3591 = timer
	// StopT3591 above cleared it; the procedure is still running.
	smContext.NwModificationPending = true
}

// effectiveT3591Retries reports whether the timer is enabled and how many retransmissions it
// allows, so a caller holding SMLock can arm it without re-reading configuration.
//
// Disabling the timer suppresses retransmission and expiry, and nothing else. It used to clear
// NwModificationPending as well, which is a different statement: that flag is what tells the rest
// of the SMF a modification is running. Without it a UE request for the same session stopped
// being a collision to disregard and became one to refuse, and -- worse -- a delivery-failure
// indication was read as belonging to the establishment path, which releases the session instead
// of reverting the modification. Turning off a timer would then have taken down a working data
// path.
//
// So the procedure stays pending until something settles it: the UE's completion or rejection,
// the radio's refusal, or a failure that reverts it. With the timer off and a UE that never
// answers, it stays pending -- which is what disabling the timer asks for.
func effectiveT3591Retries(smContext *smfContext.SMContext) (bool, int) {
	enabled, maxRetries := smfContext.EffectiveT3591(factory.SmfConfig.Configuration.T3591)
	if !enabled {
		smContext.SubPduSessLog.Warnf("T3591 is disabled by configuration; an unacknowledged modification will be neither retransmitted nor abandoned")
	}

	return enabled, maxRetries
}

// abandonModificationLocked gives up on a modification and leaves the session on the parameters it
// already had, by discarding the pending policy update rather than committing it. The caller holds
// SMLock, as the N1 and N2 update handlers all are, and reports the abandonment (reportAbandonment).
//
// Nothing re-drives the change afterwards. On a link where a fade can outlast the whole
// retransmission sequence, abandonment is an ordinary outcome rather than a rare one, so the site
// stays on its old policy until someone re-issues it -- which is why it is reported rather than only
// logged at debug.
func abandonModificationLocked(smContext *smfContext.SMContext) {
	if err := smContext.CommitSmPolicyDecisionLocked(false); err != nil {
		smContext.SubPduSessLog.Errorf("discarding the abandoned modification failed: %v", err)
	}

	// Stop the timer, not only drop its handle, and leave the session settled so a later
	// modification of the same session can be attempted. A timer whose handle is dropped while it is
	// still armed goes on retransmitting into the currency check and then abandons nothing, for the
	// whole retransmission sequence; stopping it here keeps that from resting on every caller.
	smContext.StopT3591()

	// The realignment marker belongs to the procedure being abandoned. Left behind, the next
	// modification's completion would read it, prune flows this abandonment has already given up
	// on, and start a corrective procedure for them.
	smContext.Realign = nil

	// The radio's answer is no longer expected either. It is cleared here and not in StopT3591,
	// which the UE's own completion also calls: the radio can answer after the UE does, and that
	// answer is the one the realignment reads. Only giving up on the modification stops it being
	// an answer to anything.
	smContext.RanAnswerPending = false

	// And with no answer expected, nothing will build a correction from the update a completion
	// retained. Held on to, it would be the update a *later* procedure's answer corrected.
	smContext.CommittedBeforeRanAnswer = nil

	smContext.ChangeState(smfContext.SmStateActive)
}

// abandonIfCurrent abandons the modification only if the expiring timer is still the session's.
//
// Stopping a timer cannot recall an expiry already in flight. The abort is queued as a session task
// and runs when it reaches the front of the session's transaction queue -- behind, most likely, the
// acknowledgement that just arrived and superseded this procedure. Resuming then, it would discard
// whatever modification is pending by then, which after a partial rejection is the corrective one
// started in the meantime.
func abandonIfCurrent(smContext *smfContext.SMContext, timer *smfContext.Timer) {
	// T3591 is the only timer whose expiry abandons a modification, and it expires for one reason.
	const path, cause = "t3591_expiry", "ue_did_not_acknowledge"

	// This starts holding no lock, so it takes SMLock -- and keeps it across the check and the
	// abandonment. Releasing in between put the two on either side of a lock acquisition, so
	// an acknowledgement arriving in the gap could commit and start the next procedure, and this
	// would then discard that newer one on the strength of a check that no longer held.
	smContext.SMLock.Lock()

	if smContext.T3591 != timer {
		smContext.SMLock.Unlock()
		smContext.SubPduSessLog.Infof("a T3591 expiry arrived for a modification that has already finished; ignoring it rather than abandoning the one now in progress")

		return
	}

	abandoned := abandonForRevertLocked(smContext)
	smContext.SMLock.Unlock()

	// Reported outside the lock: it logs and counts, and touches no session state.
	reportAbandonment(smContext, path, cause)

	// The user plane was programmed before the command was first sent, and a UE that never
	// answered never took the new parameters up. This holds no lock here, and runs in the session's
	// transaction slot, so no other transaction for the session runs beside the revert.
	restoreUserPlane(smContext, abandoned)
}

// reportAbandonment logs and counts an abandonment without touching session state, so the two
// halves can be used separately by callers that differ only in whether they hold SMLock.
func reportAbandonment(smContext *smfContext.SMContext, path, cause string) {
	smContext.SubPduSessLog.Errorf("abandoning PDU session modification: supi %s, pdu session %d, path %s, cause %s; the session keeps its previous parameters and the change is not retried",
		smContext.Supi, smContext.PDUSessionID, path, cause)
	metrics.IncrementModificationAbandonedStats(path, cause)
}

// abandonModificationUnderLock is abandonModification for a caller that already holds SMLock, for a
// modification whose user plane had been programmed: the UE refusing the command, and the radio
// refusing all of it. The revert runs on its own goroutine, because it waits on the user plane and
// the caller holds the session lock across its whole handler.
func abandonModificationUnderLock(smContext *smfContext.SMContext, path, cause string) {
	reportAbandonment(smContext, path, cause)
	restoreUserPlaneAsync(smContext, abandonForRevertLocked(smContext))
}

// restoreUserPlaneAsync is behind a seam for the reason applyModification is: the restore runs on
// its own goroutine and reaches the user plane, so a test needs to see that it was issued without
// it outliving the test.
var restoreUserPlaneAsync = func(smContext *smfContext.SMContext, abandoned *qos.PolicyUpdate) {
	go restoreUserPlane(smContext, abandoned)
}

// storeSmContext is behind a seam so a test can see the store without a database.
var storeSmContext = smfContext.AsyncStoreSmContextInDB

// empty reports whether the parameters change nothing on the user plane.
func (p *pfcpParam) empty() bool {
	return len(p.pdrList) == 0 && len(p.farList) == 0 && len(p.barList) == 0 && len(p.qerList) == 0 &&
		len(p.removePDR) == 0 && len(p.removeFAR) == 0 && len(p.removeQER) == 0
}

// lockAfterRevert takes SMLock once no revert is owed on the session, and returns holding it.
//
// A revert is part of the procedure it undoes: it is computed from the committed rules and the
// update that was abandoned, and programs the committed rules back. A modification built before it
// had finished would be programmed first and then undone -- the revert restores the committed
// rules over whatever the new one had just set -- and the two would wait on the session's one
// response channel at once. Every transaction waits for an owed revert before processing; this is
// the same wait for ApplyModification, which the realignment reaches as a queued task and the
// delivery-failure paths reach from inside a transaction that is already past that point.
func lockAfterRevert(smContext *smfContext.SMContext) {
	for {
		smContext.SMLock.Lock()
		owed := smContext.RevertInFlight
		if owed == nil {
			return
		}
		smContext.SMLock.Unlock()
		<-owed
	}
}

// abandonForRevertLocked abandons the modification in flight and returns what it discarded, so the
// caller can put the user plane back from exactly that update; the caller holds SMLock. When there
// is something to put back, the revert is recorded as owed in the same hold, so nothing can start
// in between: the caller must hand the update to restoreUserPlane, which settles it.
func abandonForRevertLocked(smContext *smfContext.SMContext) *qos.PolicyUpdate {
	abandoned := pendingUpdateLocked(smContext)
	abandonModificationLocked(smContext)
	reportAbandonedLocked(smContext, abandoned, models.FAILURECODE_RES_ALLO_FAIL)
	if abandoned != nil && smContext.RevertInFlight == nil {
		smContext.RevertInFlight = make(chan struct{})
		smContext.RevertOwed.Store(true)
	}

	return abandoned
}

// pendingUpdateLocked is the modification in flight, or nil. The caller holds SMLock, and takes it
// in the same hold as the abandonment that discards it, so what is reverted is what was discarded.
func pendingUpdateLocked(smContext *smfContext.SMContext) *qos.PolicyUpdate {
	if len(smContext.SmPolicyUpdates) == 0 {
		return nil
	}

	return smContext.SmPolicyUpdates[0]
}

// revertModification gives up on a modification that could not be delivered and puts the user
// plane back to the parameters the UE still believes are in force.
//
// The path is always "delivery_failure": that is what reverting means, as distinct from a
// modification abandoned because the UE did not answer or the radio refused it. The one delivery
// failure that reaches here is a transfer that failed outright, "n1n2_transfer_failed".
// revertModification reports whether the user plane went back. A false answer means the session is
// running parameters the UE was never told about and the caller must not describe it as recovered.
//
// gen is the modification the caller is reverting, read under SMLock when it saw that modification
// pending. The check that it still is, and the abandonment, happen in one hold of the lock: the
// caller reads gen in one hold and reverts in a later one, having released the lock for the PFCP
// exchange and the transfer, and a revert must not discard a modification started since as though it
// were the one whose delivery failed.
func revertModification(smContext *smfContext.SMContext, gen uint64) bool {
	const path, cause = "delivery_failure", "n1n2_transfer_failed"

	smContext.SMLock.Lock()
	if !smContext.NwModificationPending || smContext.NwModificationGen != gen {
		smContext.SMLock.Unlock()
		smContext.SubPduSessLog.Infof("the modification whose delivery failed has already ended; nothing to revert")

		return true
	}
	abandoned := abandonForRevertLocked(smContext)
	smContext.SMLock.Unlock()
	reportAbandonment(smContext, path, cause)

	return restoreUserPlane(smContext, abandoned)
}

// restoreUserPlane puts the user plane back to the committed policy after abandoned has been
// discarded, and reports whether it went back. The caller must not hold SMLock: this waits on the
// user plane's answer.
//
// The revert is built from the abandoned update rather than by rebuilding from the committed
// policy. The PFCP builder programs what an update changes, so with the abandoned update discarded
// and nothing pending it programs nothing -- which is what this did before, while logging that the
// user plane had been put back. The update abandoned installed is still installed; RevertOf is the
// one that takes it out again.
func restoreUserPlane(smContext *smfContext.SMContext, abandoned *qos.PolicyUpdate) bool {
	// A policy decision held behind the abandoned modification starts once this has finished, on
	// every exit, and not when the abandonment settled the session: the revert is a PFCP exchange on
	// the session's one response channel, and a modification started before it had its answer
	// would program the user plane alongside it. Every abandonment ends here. What other UPFs hold of the
	// abandoned modification is withdrawn first, and withdrawPending then starts the held decision.
	defer func() {
		queueWithdrawals(smContext)
		smContext.SMLock.Lock()
		startDeferredModificationLocked(smContext)
		smContext.SMLock.Unlock()
	}()

	if abandoned == nil {
		smContext.SubPduSessLog.Infof("no modification was pending; the user plane has nothing to put back")
		return true
	}

	// Settled however this ends, so a modification waiting in lockAfterRevert is never stranded.
	//
	// Stored first, while the revert is still owed, so no transaction runs between the two and the
	// store holds what the revert left. A revert the UE's reject or the radio's whole refusal starts
	// runs beside its transaction, whose own store can be taken before the revert is built or
	// answered, with the rules it is undoing; nothing else stored the session until its next
	// transaction. A revert run inside a transaction is stored again by it if it succeeds.
	defer func() {
		if factory.SmfConfig.Configuration.EnableDbStore {
			storeSmContext(smContext)
		}
		smContext.SMLock.Lock()
		if owed := smContext.RevertInFlight; owed != nil {
			close(owed)
			smContext.RevertInFlight = nil
			smContext.RevertOwed.Store(false)
		}
		smContext.SMLock.Unlock()
	}()

	smContext.SMLock.Lock()
	revert := qos.RevertOf(&smContext.SmPolicyData, abandoned)
	takeOffOtherNodesLocked(smContext, rulesDeletedBy(revert))
	pfcpParam := buildRevertLocked(smContext, revert)

	// Not sent when any of it could not be built: a partial revert matches neither policy, and an
	// empty one is not the no-op below. Its parameters were never put back either way.
	if err := errors.Join(pfcpParam.unbuilt...); err != nil {
		undoRequalified(pfcpParam)
		// A rule the revert brings back is built afresh.
		discardBuiltRevert(smContext, revert, pfcpParam)
		smContext.SMLock.Unlock()
		revertFailed(smContext, revert, fmt.Errorf("building the revert: %w", err), "not_built")

		return false
	}

	if pfcpParam.empty() {
		smContext.SMLock.Unlock()
		smContext.SubPduSessLog.Infof("the abandoned modification changed nothing the user plane carries; nothing to put back")
		return true
	}

	// Sent in the state the abandonment left, Active: the response handlers deliver the answer
	// while a revert is owed, whatever the state. The session is not moved to SmStatePfcpModify
	// for the exchange. A NAS or NGAP handler that starts the revert returns the state it reads
	// once it has released the lock, and its state machine writes that back after the handler
	// returns: read while the revert was out and written once it had settled, SmStatePfcpModify
	// stayed for good, and no policy notification or release is handled in that state.
	smContext.RuleExchangeOut = true
	smContext.SMLock.Unlock()

	if err := sendPfcpSessionModifyReq(smContext, pfcpParam); err != nil {
		smContext.SMLock.Lock()
		smContext.RuleExchangeOut = false
		if smContext.SMContextState == smfContext.SmStateRelease {
			smContext.SMLock.Unlock()
			smContext.SubPduSessLog.Infof("the session was released while its revert was out; nothing is left to put back")
			return true
		}
		undoRequalified(pfcpParam)
		// The rules the revert brings back are not at the user plane if it refused the revert or was
		// never sent it; one that went unanswered may have created them.
		if notApplied(err) {
			discardBuiltRevert(smContext, revert, pfcpParam)
		}
		smContext.SMLock.Unlock()
		revertFailed(smContext, revert, err, "upf_unreachable")

		return false
	}

	smContext.SMLock.Lock()
	smContext.RuleExchangeOut = false
	// The revert withdraws only what the abandoned modification added, which this start allocated.
	forgetRemovedRules(smContext, pfcpParam, true)
	smContext.SMLock.Unlock()

	smContext.SubPduSessLog.Infof("user plane returned to its pre-modification parameters")

	return true
}

// buildRevertLocked builds revert in the session's tunnels. It is programmed through the builder as the
// pending update, and not left pending: it is not a modification of the session, and nothing may commit
// it or tell the UE about it. Whatever was pending by now -- a modification started since the
// abandonment -- is put back as it was. The caller holds SMLock.
//
// The build makes the PDRs of a rule the revert brings back on every node of the path, but the rule was
// withdrawn from the first alone, the one a modification is sent to. The others still hold it, so they
// keep the PDRs they have: a second one there would have the same match fields, which TS 29.244 clause
// 5.2.1 does not allow, and would leave no record to withdraw the first by.
func buildRevertLocked(smContext *smfContext.SMContext, revert *qos.PolicyUpdate) *pfcpParam {
	pending := smContext.SmPolicyUpdates
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{revert}
	defer func() { smContext.SmPolicyUpdates = pending }()

	kept := map[*smfContext.GTPTunnel]map[string]*smfContext.PDR{}
	for _, tunnel := range otherNodesTunnels(smContext) {
		kept[tunnel] = maps.Clone(tunnel.PDR)
	}

	param := BuildPfcpParam(smContext)

	for node, tunnel := range otherNodesTunnels(smContext) {
		for name := range rulesAddedBy(revert) {
			held, built := kept[tunnel][name], tunnel.PDR[name]
			if held == nil || built == held {
				continue
			}
			tunnel.PDR[name] = held
			smContext.RemovePDRfromPFCPSession(node.UPF.NodeID, built)
			node.UPF.RemovePDR(built)
			if built.FAR != nil {
				node.UPF.RemoveFAR(built.FAR)
			}
			// Its own flow QERs, just built: the tunnel build attaches no session QER.
			for _, qer := range built.QER {
				node.UPF.RemoveQER(qer)
			}
		}
	}

	return param
}

// otherNodesTunnels yields the tunnels of the nodes a modification of the session is not sent to, those
// after the first of each activated path, with their node. The first is on the UPF it is sent to, whatever
// the path: a second path is added by inserting an UL classifier, and only one UPF of the session connects to
// the radio (TS 23.501 clause 5.6.4.2). The caller holds SMLock.
func otherNodesTunnels(smContext *smfContext.SMContext) iter.Seq2[*smfContext.DataPathNode, *smfContext.GTPTunnel] {
	return func(yield func(*smfContext.DataPathNode, *smfContext.GTPTunnel) bool) {
		if smContext.Tunnel == nil {
			return
		}
		for _, dataPath := range smContext.Tunnel.DataPathPool {
			if !dataPath.Activated || dataPath.FirstDPNode == nil {
				continue
			}
			for node := dataPath.FirstDPNode.Next(); node != nil; node = node.Next() {
				if node.UPF == nil {
					continue
				}
				for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
					if tunnel != nil && !yield(node, tunnel) {
						return
					}
				}
			}
		}
	}
}

// takeOffOtherNodesLocked takes the named rules, which an abandoned modification added, out of the
// tunnels of the nodes its revert is not sent to. The build made them there too, and a restoration, which
// sends every node its rules, would install them. The identifiers of one the node was never sent are
// returned.
//
// One it was sent, by a restoration while the modification was in force, has to be withdrawn from there:
// it is recorded in PendingWithdrawals, for withdrawPending. The caller holds SMLock.
func takeOffOtherNodesLocked(smContext *smfContext.SMContext, rules map[string]*models.PccRule) {
	unsent, withdrawals := &pfcpParam{}, map[*smfContext.UPF]*pfcpParam{}
	unsentQERs := map[*smfContext.UPF]map[*smfContext.QER]bool{}
	for node, tunnel := range otherNodesTunnels(smContext) {
		for name := range rules {
			pdr := tunnel.PDR[name]
			if pdr == nil {
				continue
			}

			param := unsent
			if pdr.State != smfContext.RULE_INITIAL {
				if withdrawals[node.UPF] == nil {
					withdrawals[node.UPF] = &pfcpParam{}
				}
				param = withdrawals[node.UPF]
			} else if unsentQERs[node.UPF] == nil {
				unsentQERs[node.UPF] = map[*smfContext.QER]bool{}
			}

			param.removePDR = append(param.removePDR, pdr)
			if pdr.FAR != nil {
				param.removeFAR = append(param.removeFAR, pdr.FAR)
			}
			for _, qer := range pdr.QER {
				switch {
				case qer == nil:
				case param == unsent:
					unsentQERs[node.UPF][qer] = true
				default:
					param.removeQER = append(param.removeQER, qer)
				}
			}
		}
	}

	forgetRemovedRules(smContext, unsent, true)
	if len(unsentQERs) > 0 {
		freeUncarriedQERs(smContext, unsentQERs)
	}
	for _, param := range withdrawals {
		forgetRemovedRules(smContext, param, false)
	}
	// The session QER stays, on the rules that remain. By identifier, as in sessionQERs.
	for node, tunnel := range otherNodesTunnels(smContext) {
		param := withdrawals[node.UPF]
		if param == nil {
			continue
		}
		for _, pdr := range tunnel.PDR {
			param.removeQER = slices.DeleteFunc(param.removeQER, func(removed *smfContext.QER) bool {
				return pdr != nil && slices.ContainsFunc(pdr.QER, func(qer *smfContext.QER) bool {
					return qer != nil && qer.QERID == removed.QERID
				})
			})
		}
	}

	for upf, param := range withdrawals {
		smContext.PendingWithdrawals = append(smContext.PendingWithdrawals, &smfContext.PendingWithdrawal{
			UPF: upf, NodeID: upf.NodeID, PDRs: param.removePDR, FARs: param.removeFAR, QERs: param.removeQER, Unasked: true,
		})
		smContext.WithdrawalOwner = releaseOwnerID()
	}
}

// withdrawalRetryInterval is the wait before a withdrawal is first tried again, and maxWithdrawalAttempts how
// many requests are sent for it: with the wait doubling, over some seven minutes.
const (
	withdrawalRetryInterval = 30 * time.Second
	maxWithdrawalAttempts   = 5
)

// queueWithdrawals queues, as a session task, the pending withdrawals that wait for no retry. In the queue
// because each is an exchange on the session's one PFCP response channel, as a revert is, and may be owed
// only from inside it.
func queueWithdrawals(smContext *smfContext.SMContext) {
	smContext.SMLock.Lock()
	due := slices.DeleteFunc(slices.Clone(smContext.PendingWithdrawals),
		func(withdrawal *smfContext.PendingWithdrawal) bool { return withdrawal.RetryWaiting })
	smContext.SMLock.Unlock()
	if len(due) > 0 {
		queueSessionTask(smContext, func() { withdrawPending(smContext, due) })
	}
}

// retryWithdrawal queues another attempt at a withdrawal whose wait has ended.
func retryWithdrawal(smContext *smfContext.SMContext, withdrawal *smfContext.PendingWithdrawal) {
	smContext.SMLock.Lock()
	withdrawal.RetryWaiting = false
	smContext.SMLock.Unlock()
	queueSessionTask(smContext, func() { withdrawPending(smContext, []*smfContext.PendingWithdrawal{withdrawal}) })
}

// withdrawPending asks the UPF of each withdrawal in due to remove the rules, and forgets the withdrawal
// once it has accepted. One that is left is tried again after a wait that doubles with each of its
// attempts, up to maxWithdrawalAttempts, whatever becomes of the others. Then it starts the policy decision
// held meanwhile, if there is one.
//
// Bounded, because a refusal can be for good: a UPF refuses to remove a rule it does not hold (TS 29.244
// clause 6.3.3.3), which is how it answers a repeat of a removal it performed but whose answer was lost.
// The record outlives the last attempt, for the identifiers, and for the next abandonment, or start of the
// SMF, to try again.
//
// A UPF that is not associated, has restarted since it acknowledged the session, or has yet to acknowledge
// it, is sent nothing and costs no attempt: it cannot be reached under the SEID held for it, which after a
// restart may be another session's. Its restoration forgets what it lost.
//
// What it changes is stored as the task ends: a session task is a transaction, and one that ends stores its
// session.
func withdrawPending(smContext *smfContext.SMContext, due []*smfContext.PendingWithdrawal) {
	lockAfterRevert(smContext)
	// A session that has ended is deleted from its UPFs, and no answer finds it to end a wait.
	ended := func() bool {
		return smContext.Tunnel == nil || smContext.CurrentState() == smfContext.SmStateRelease || smContext.LocalPurged.Load()
	}
	if ended() {
		smContext.SMLock.Unlock()
		return
	}
	// Accepted, or given a retry of its own, since it was queued.
	due = slices.DeleteFunc(due, func(withdrawal *smfContext.PendingWithdrawal) bool {
		return withdrawal.RetryWaiting || !slices.Contains(smContext.PendingWithdrawals, withdrawal)
	})
	// Owed as a revert is, so that the response handlers deliver the answers, and transactions,
	// modifications and restorations wait for them.
	owed := make(chan struct{})
	smContext.RevertInFlight = owed
	smContext.RevertOwed.Store(true)

	for _, withdrawal := range due {
		upf := withdrawal.HeldBy()
		if upf == nil {
			continue
		}
		pfcpContext, held := smContext.PFCPSessionOn(upf.NodeID)
		if held && lostBeforeRestore(smContext, pfcpContext, upf) {
			forgetWithdrawalLocked(smContext, withdrawal)
			continue
		}
		if !held || pfcpContext.RemoteSEID == 0 || !acknowledgedByHeldIncarnation(smContext, pfcpContext, upf) {
			continue
		}

		withdrawal.Attempts++
		smContext.ResetPendingUPF(smfContext.PendingUPF{upf.NodeID.Key(): true})
		smContext.RuleExchangeOut = true
		smContext.SMLock.Unlock()

		err := sendWithdrawal(smContext, upf, &pfcpParam{
			removePDR: withdrawal.PDRs, removeFAR: withdrawal.FARs, removeQER: withdrawal.QERs,
		})

		smContext.SMLock.Lock()
		smContext.RuleExchangeOut = false
		// Released while the request was out: PendingUPF is the release's by now.
		if ended() {
			break
		}
		smContext.ResetPendingUPF(nil)
		if err != nil {
			smContext.SubPfcpLog.Warnf("UPF[%s] has not confirmed removing the rules of an abandoned modification, which it may still enforce: %v", upf.NodeID.Key(), err)
			continue
		}
		forgetWithdrawalLocked(smContext, withdrawal)
	}

	close(owed)
	smContext.RevertInFlight = nil
	smContext.RevertOwed.Store(false)
	if ended() {
		smContext.SMLock.Unlock()
		return
	}

	waits := map[*smfContext.PendingWithdrawal]time.Duration{}
	for _, withdrawal := range due {
		withdrawal.Unasked = false
		switch {
		case !slices.Contains(smContext.PendingWithdrawals, withdrawal):
		case withdrawal.Attempts >= maxWithdrawalAttempts:
			smContext.SubPfcpLog.Errorf("UPF[%s] did not confirm removing the rules of an abandoned modification in %d attempts, and may enforce them until the session ends",
				withdrawal.NodeID.Key(), withdrawal.Attempts)
		default:
			withdrawal.RetryWaiting = true
			waits[withdrawal] = withdrawalRetryInterval << max(withdrawal.Attempts-1, 0)
		}
	}
	startDeferredModificationLocked(smContext)
	smContext.SMLock.Unlock()

	for withdrawal, wait := range waits {
		afterWithdrawalWait(wait, func() { retryWithdrawal(smContext, withdrawal) })
	}
}

// lostBeforeRestore reports whether upf, associated by now, no longer holds a session read back from the
// datastore: it has restarted, or deleted the session when this start of the SMF associated with it, as it
// does unless it says it retained its sessions (TS 29.244 clause 6.2.6.2.2). No restoration follows to
// forget the withdrawal, as one does for a session of this process.
func lostBeforeRestore(smContext *smfContext.SMContext, pfcpContext *smfContext.PFCPSessionContext, upf *smfContext.UPF) bool {
	recovery, associated, retained := upf.AssociatedIncarnation()
	return smContext.RestoredFromStore() && associated &&
		(!retained || pfcpContext.AcknowledgedAtRecovery.Unix() != recovery.Unix())
}

// forgetWithdrawalLocked is forgetWithdrawalsLocked for one withdrawal.
func forgetWithdrawalLocked(smContext *smfContext.SMContext, withdrawal *smfContext.PendingWithdrawal) {
	forgetWithdrawalsLocked(smContext, func(pending *smfContext.PendingWithdrawal) bool { return pending == withdrawal })
}

func init() {
	smfContext.WithdrawRestored = queueWithdrawals
}

// ResumeStoredWithdrawals resumes, at start, the withdrawals this instance stored pending. No timer
// survives a restart, and a session that no request names is not even read back. Reading one back resumes
// its withdrawals; one that a release request has read already is resumed here.
func ResumeStoredWithdrawals() {
	refs := listStoredToResume("rules to withdraw from a UPF", smfContext.StoredRefsWithWithdrawalsPending)
	for _, ref := range refs {
		if smContext := smfContext.GetSMContext(ref); smContext != nil {
			queueWithdrawals(smContext)
		}
	}
	if len(refs) > 0 {
		logger.PduSessLog.Infof("resumed the withdrawal of rules of abandoned modifications for %d stored session(s)", len(refs))
	}
}

// forgetWithdrawalsLocked drops the pending withdrawals done selects, whose rules their UPF no longer
// holds, and returns their identifiers. The caller holds SMLock.
func forgetWithdrawalsLocked(smContext *smfContext.SMContext, done func(*smfContext.PendingWithdrawal) bool) {
	smContext.PendingWithdrawals = slices.DeleteFunc(smContext.PendingWithdrawals, func(withdrawal *smfContext.PendingWithdrawal) bool {
		if !done(withdrawal) {
			return false
		}
		withdrawal.ReturnIdentifiers()
		return true
	})
	if len(smContext.PendingWithdrawals) == 0 {
		smContext.WithdrawalOwner = ""
	}
}

// settleFailedRevertLocked applies a revert that failed to the session's tunnels alone, once the user
// plane it was addressed to has restarted. That user plane holds none of the session's rules, so there
// is nothing left to revert there, and the establishment that follows installs what the tunnels then
// hold: the committed policy, which is the one the UE was told. Left as the failure left them, they had
// it install the abandoned modification again. The session can be modified again afterwards. The other
// nodes' tunnels hold the committed policy already, and what those nodes hold beyond it is withdrawn apart
// from the revert (withdrawPending).
//
// If the revert cannot be built it returns an error and the session stays as the failure left it: the
// caller must not install what the tunnels hold. The caller holds SMLock, and has checked that no PFCP
// exchange of the session is awaited, since the build resets PendingUPF.
func settleFailedRevertLocked(smContext *smfContext.SMContext) error {
	revert := smContext.FailedRevert
	// A revert that went unanswered left the rules it brings back in the tunnels. They are built afresh.
	discardBuiltRevert(smContext, revert, &pfcpParam{})
	param := buildRevertLocked(smContext, revert)
	// Nothing is sent for it, so nothing is to be waited for.
	smContext.ResetPendingUPF(nil)

	if err := errors.Join(param.unbuilt...); err != nil {
		undoRequalified(param)
		discardBuiltRevert(smContext, revert, param)
		return fmt.Errorf("building the revert: %w", err)
	}

	forgetRemovedRules(smContext, param, true)
	smContext.FailedRevert = nil
	smContext.RevertFailed = false
	// The mark revertFailed left, unless the transaction that started the revert has set Active over it.
	if smContext.CurrentState() == smfContext.SmStatePfcpRelease {
		smContext.ChangeState(smfContext.SmStateActive)
	}
	smContext.SubPduSessLog.Infof("the user plane a revert failed on has restarted; restoring the session with its committed parameters")

	return nil
}

// revertFailed marks a session whose user plane could not be put back by revert, which is kept for a
// restoration to apply (settleFailedRevertLocked). The caller must not hold SMLock.
//
// The session is now genuinely divergent: the user plane still enforces the modification the UE
// was never told about, and putting it back has failed too. Releasing the session is the right
// answer and this is deliberately not the place that does it.
//
// A release is releaseTunnel plus a read of SBIPFCPCommunicationChan plus RemoveSMContext plus
// notifying the AMF. That channel is a single-slot rendezvous with five existing readers, and this
// runs on a background goroutine — adding a sixth reader here would risk consuming another
// transaction's response to clean up after a rare double failure, which is a worse outcome than the
// divergence it repairs.
//
// So this marks and reports, and does not release. The state keeps modifications off the session,
// but it has no state-machine handler, so a release the UE or the AMF asks for is dropped while it
// holds; and the transaction that started this can set it back to Active. RevertFailed is the mark
// that holds. The metric is what makes the session findable.
func revertFailed(smContext *smfContext.SMContext, revert *qos.PolicyUpdate, err error, cause string) {
	smContext.SubPduSessLog.Errorf("reverting the user plane failed: %v; this session now enforces parameters the UE was never told about, and is not released here", err)
	metrics.IncrementModificationAbandonedStats("revert_failure", cause)
	smContext.SMLock.Lock()
	smContext.ChangeState(smfContext.SmStatePfcpRelease)
	// The mark that holds: the state above can be set back to Active by the transaction that
	// started this, once its handler returns.
	smContext.RevertFailed = true
	smContext.FailedRevert = revert
	smContext.SMLock.Unlock()
}

// startDeferredModificationLocked starts the oldest held policy decision once the modification
// before it has ended. The caller holds SMLock, and has just settled that modification.
//
// The decision runs as a task in the session's queue. Not on the caller's goroutine, because a
// modification blocks on the user plane and every caller holds the session lock: the N1 and N2
// handlers across their whole body. And not on a goroutine of its own either, because the caller is
// usually a transaction whose state machine has not finished: HandleEvent applies the handler's
// returned state after the handler has released the lock, and a modification started in between
// moved the session to SmStatePfcpModify only for that to put it back to Active -- after which the
// user plane's answer, delivered only in SmStatePfcpModify, never reached it. And in the queue for a
// second reason: a modification whose delivery fails reverts it, and a revert is owed only from
// inside the queue.
func startDeferredModificationLocked(smContext *smfContext.SMContext) {
	if modificationInProgressLocked(smContext) {
		return
	}

	// The modification that has just ended was retransmitted, so the UE may still answer one of its
	// copies. That answer cannot be told from an answer to the next Command, so nothing starts for one
	// T3591 interval: an answer arriving meanwhile finds nothing pending and changes nothing. Then
	// the next held decision starts, if there is one by then.
	if quiet := smContext.NwModificationQuietFor; quiet > 0 {
		smContext.NwModificationQuietFor = 0
		smContext.NwModificationQuietUntil = time.Now().Add(quiet)
		smContext.SubPduSessLog.Infof("the modification that ended was retransmitted; starting no other for %s, while the UE may still answer a copy of it", quiet)
		time.AfterFunc(quiet, func() {
			smContext.SMLock.Lock()
			defer smContext.SMLock.Unlock()
			startDeferredModificationLocked(smContext)
		})

		return
	}

	if time.Now().Before(smContext.NwModificationQuietUntil) || len(smContext.DeferredPolicyDecisions) == 0 {
		return
	}

	queueSessionTask(smContext, func() { runDeferredModification(smContext) })
}

// queueSessionTask runs work in the session's transaction queue. The fsm package owns the queue and
// installs the real one at start; this package cannot import it, and until then the work runs on a
// goroutine of its own.
var queueSessionTask = func(_ *smfContext.SMContext, task func()) { go task() }

// SetSessionTaskQueue installs the function that queues work for a session. Called once, by the fsm
// package at start.
func SetSessionTaskQueue(queue func(*smfContext.SMContext, func())) {
	queueSessionTask = queue
}

// runDeferredModification applies the oldest held policy decision as a modification of its own. The
// update is computed now, against what the session has committed by now, because a decision is a
// change to the policy in force and not a description of all of it (TS 29.512 subclause 4.2.6.1).
func runDeferredModification(smContext *smfContext.SMContext) {
	// After any revert still owed: built before it, this modification would be undone by it.
	lockAfterRevert(smContext)

	// Something else started first, and its end starts this one instead.
	if modificationInProgressLocked(smContext) || len(smContext.DeferredPolicyDecisions) == 0 ||
		time.Now().Before(smContext.NwModificationQuietUntil) {
		smContext.SMLock.Unlock()
		return
	}

	// A session on its way out takes its held decisions with it, as a notification arriving now
	// would be refused -- one whose release awaits the UE's answer included, whatever its state
	// says; so does one a failed revert left divergent. PfcpModify is a session whose UE answered
	// before the transfer returned, and it is settling back to Active.
	if smContext.Tunnel == nil || smContext.RevertFailed || smContext.NwReleasePending ||
		(smContext.SMContextState != smfContext.SmStateActive && smContext.SMContextState != smfContext.SmStatePfcpModify) {
		smContext.SubPduSessLog.Warnf("dropping %d held policy decisions: the session is %s and will not be modified",
			len(smContext.DeferredPolicyDecisions), smContext.SMContextState.String())
		// The PCF was answered when they were held, so it learns only from a report that a session
		// that goes on does so without them. One being released takes its rules with it.
		if smContext.RevertFailed && smContext.Tunnel != nil && !smContext.NwReleasePending &&
			(smContext.SMContextState == smfContext.SmStateActive || smContext.SMContextState == smfContext.SmStatePfcpModify) {
			for _, held := range smContext.DeferredPolicyDecisions {
				reportAbandonedLocked(smContext, deferredUpdateLocked(smContext, held), models.FAILURECODE_NF_MAL)
			}
		}
		smContext.DeferredPolicyDecisions = nil
		smContext.SMLock.Unlock()

		return
	}

	held := smContext.DeferredPolicyDecisions[0]
	smContext.DeferredPolicyDecisions = smContext.DeferredPolicyDecisions[1:]
	smContext.SubPduSessLog.Infof("applying a policy decision held while the previous modification was pending (%d still held)",
		len(smContext.DeferredPolicyDecisions))

	if err := applyModificationLocked(smContext, deferredUpdateLocked(smContext, held)); err != nil {
		smContext.SubPduSessLog.Errorf("the held policy decision could not be applied: %v", err)
	}
}

// deferredUpdateLocked is the update a held decision makes to the session as it is now. The caller holds
// SMLock.
func deferredUpdateLocked(smContext *smfContext.SMContext, held smfContext.DeferredPolicyDecision) *qos.PolicyUpdate {
	decision := held.Decision
	if held.Reported != nil {
		decision = qos.WithoutAbsentRemovals(&smContext.SmPolicyData, decision)
		decision = qos.WithOmittedData(&smContext.SmPolicyData, decision, held.Reported)
	}
	update := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)
	update.AnswersReport = held.Reported != nil
	update.AnsweredRules = held.Answered

	return update
}

// recordDuplicateCommandLocked records that the pending modification's Command may have reached the
// UE more than once, so that its end waits out one T3591 interval before the next modification
// starts. The caller holds SMLock.
func recordDuplicateCommandLocked(smContext *smfContext.SMContext) {
	interval := smContext.T3591Value
	if interval <= 0 {
		interval, _ = smfContext.ResolveT3591(factory.SmfConfig.Configuration.T3591, smContext.ExtendedNasSmTimer)
	}
	if interval > smContext.NwModificationQuietFor {
		smContext.NwModificationQuietFor = interval
	}
}

// modificationInProgressLocked reports whether a network-requested modification has not yet ended:
// the UE has not answered, or the radio has not. The radio's answer is part of the procedure, since
// it can still call for a correction once the UE has completed (TS 23.502 clause 4.3.3.2), and a
// modification started before it would discard what the completion kept for that answer. So is asking the
// other UPFs, once, to remove what they hold of an abandoned one: a modification started before it would run
// with the abandoned rules still enforced there. The caller holds SMLock.
func modificationInProgressLocked(smContext *smfContext.SMContext) bool {
	return smContext.NwModificationPending || smContext.RanAnswerPending ||
		slices.ContainsFunc(smContext.PendingWithdrawals, func(withdrawal *smfContext.PendingWithdrawal) bool { return withdrawal.Unasked })
}

// armRanAnswerGuardLocked bounds the wait for the radio's answer once the UE has completed. Without
// a bound, one lost answer would hold every later policy decision for the session. When the guard
// lapses with the radio still silent, the SMF stops waiting -- the answer's correction, if it was
// owed one, is given up, as it was before decisions waited for it -- and starts what is held. The
// caller holds SMLock.
//
// It runs whether or not T3591 is enabled. Disabling T3591 leaves a modification the UE never
// answers pending for good, which is what disabling the timer asks for; but the radio's answer is
// not the UE's, and nothing in that setting asks for a lost one to hold the session's policy.
func armRanAnswerGuardLocked(smContext *smfContext.SMContext) {
	gen := smContext.NwModificationGen
	interval := smContext.T3591Value
	if interval <= 0 {
		interval, _ = smfContext.ResolveT3591(factory.SmfConfig.Configuration.T3591, smContext.ExtendedNasSmTimer)
	}

	time.AfterFunc(interval, func() {
		smContext.SMLock.Lock()

		// Answered meanwhile, or a later modification owns the session now.
		if !smContext.RanAnswerPending || smContext.NwModificationGen != gen {
			smContext.SMLock.Unlock()
			return
		}

		smContext.SubPduSessLog.Warnf("the radio did not answer the modification within %s of the UE's completion; no longer waiting for it", interval)
		smContext.RanAnswerPending = false
		reportUnansweredLocked(smContext, smContext.CommittedBeforeRanAnswer)
		smContext.CommittedBeforeRanAnswer = nil
		startDeferredModificationLocked(smContext)
		dbStore := factory.SmfConfig.Configuration.EnableDbStore
		smContext.SMLock.Unlock()

		// This is no transaction, which would store the session when it ends, and the one that brought
		// the UE's completion has stored it already. The QoS data marked unconfirmed since would be lost
		// with a restart, and a decision repeating it taken for one in force.
		if dbStore {
			storeSmContext(smContext)
		}
	})
}

// forgetRemovedRules drops the PDRs the user plane has just accepted removing from the session's
// tunnels and PFCP context, and, if freeIDs, returns their PDR and FAR identifiers to the pool. The
// caller holds SMLock, and calls this only once the removal has been accepted: until then the rules
// are still installed, and a failed removal has to find them where they were.
//
// Left in the tunnels, a withdrawn rule was still the session's as far as everything reading them
// was concerned. Restoration re-installs a restarted UPF from exactly those maps, so a rule the
// policy had deleted came back with it; and a rule later added under the same name overwrote the
// entry without freeing it, losing a PDR identifier from a pool of 65535 shared by every session on
// the UPF.
//
// QER identifiers are not returned. They come from a pool of 2^32 per UPF, are scoped to the PFCP
// session on the wire, and one per rate change is what a superseded flow QER costs; freeing them
// safely would take the walk freeUncarriedQERs makes, for a pool that does not run out.
func forgetRemovedRules(smContext *smfContext.SMContext, pfcpParam *pfcpParam, freeIDs bool) {
	if len(pfcpParam.removePDR) == 0 || smContext.Tunnel == nil {
		return
	}

	removed := make(map[*smfContext.PDR]bool, len(pfcpParam.removePDR))
	for _, pdr := range pfcpParam.removePDR {
		removed[pdr] = true
	}
	removedFAR := make(map[*smfContext.FAR]bool, len(pfcpParam.removeFAR))
	for _, far := range pfcpParam.removeFAR {
		removedFAR[far] = true
	}

	for _, dataPath := range smContext.Tunnel.DataPathPool {
		// Every node of the path holds PDRs of the session, each from its own UPF's pools.
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			if node.UPF == nil {
				continue
			}

			for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}

				for name, pdr := range tunnel.PDR {
					if !removed[pdr] {
						continue
					}

					delete(tunnel.PDR, name)
					smContext.RemovePDRfromPFCPSession(node.UPF.NodeID, pdr)
					if !freeIDs {
						continue
					}
					node.UPF.RemovePDR(pdr)
					if pdr.FAR != nil && removedFAR[pdr.FAR] {
						node.UPF.RemoveFAR(pdr.FAR)
					}
				}
			}
		}
	}
}

// takeBackUnapplied takes back what a modification the user plane refused, or was never sent, added,
// as for one that could not be built: the user plane holds none of it (TS 29.244 clause 6.3.3.3).
// The added rules' PDRs and FARs leave the tunnels, so the next request builds them afresh. Left
// behind, the PDRs would be restored by a UPF restart and named in later requests, which the user
// plane refuses for naming rules it does not hold. A modification that went unanswered is not taken
// back: the user plane may hold it. No restoration can have sent the rules meanwhile
// (RuleExchangeOut). The caller holds SMLock, and calls this before the pending update is discarded,
// since the added rules are read from it.
func takeBackUnapplied(smContext *smfContext.SMContext, pfcpParam *pfcpParam, err error) {
	if !notApplied(err) {
		return
	}
	discardBuiltRules(smContext, addedPccRules(smContext), pfcpParam)
}

// discardBuiltRules takes out of the tunnels the PDRs, and returns the PDR, FAR and QER identifiers, of
// added, the rules an update adds, for a modification or revert the user plane does not hold.
// BuildPfcpParam makes them in the tunnels before anything is sent, and a rule the user plane never
// received would otherwise stay in the maps restoration re-installs from. built is what BuildPfcpParam
// returned for the update: it names the QERs built for it that are on no PDR, a session QER whose rules
// got none or the flow QERs undoRequalified took off. The caller holds SMLock, and has called
// undoRequalified.
func discardBuiltRules(smContext *smfContext.SMContext, added map[string]*models.PccRule, built *pfcpParam) {
	discardRules(smContext, added, built, false)
}

// discardBuiltRevert is discardBuiltRules for the rules revert brings back. They leave the first node of
// each path alone, the one the revert is addressed to: the others hold them still (buildRevertLocked).
func discardBuiltRevert(smContext *smfContext.SMContext, revert *qos.PolicyUpdate, built *pfcpParam) {
	discardRules(smContext, rulesAddedBy(revert), built, true)
}

// discardRules is discardBuiltRules for every node of each path, or for the first alone. The caller holds
// SMLock.
func discardRules(smContext *smfContext.SMContext, added map[string]*models.PccRule, built *pfcpParam, firstNodeOnly bool) {
	if smContext.Tunnel == nil {
		return
	}

	discarded := &pfcpParam{}
	// Not by identifier: a QER built for the update can share one with a restored rule's.
	discardedQERs := map[*smfContext.UPF]map[*smfContext.QER]bool{}
	for upf, qers := range built.builtQERs {
		discardedQERs[upf] = maps.Clone(qers)
	}
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		// The build makes the added rule's PDRs on every node of the path, not only the first.
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			if firstNodeOnly && node != dataPath.FirstDPNode {
				break
			}
			if node.UPF == nil {
				continue
			}
			if discardedQERs[node.UPF] == nil {
				discardedQERs[node.UPF] = map[*smfContext.QER]bool{}
			}

			for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}

				for name := range added {
					pdr, ok := tunnel.PDR[name]
					if !ok {
						continue
					}

					discarded.removePDR = append(discarded.removePDR, pdr)
					if pdr.FAR != nil {
						discarded.removeFAR = append(discarded.removeFAR, pdr.FAR)
					}
					for _, qer := range pdr.QER {
						if qer != nil {
							discardedQERs[node.UPF][qer] = true
						}
					}
				}
			}
		}
	}

	// Built for this modification, so this start allocated them, whatever the session's origin.
	forgetRemovedRules(smContext, discarded, true)
	freeUncarriedQERs(smContext, discardedQERs)
}

// freeUncarriedQERs returns to each UPF's pool the identifiers of those of its qers that no PDR left in
// the session's tunnels carries. Unlike a withdrawn rule's, whose flow QERs forgetRemovedRules leaves
// allocated, a discarded rule's are on no user plane, and with its PDRs gone the session's release no
// longer finds them. The session QER stays, on the PDRs of the rules that remain, unless it was built
// for the discarded ones alone.
//
// Matched by pointer, as the pools hold them, and not by identifier as in sessionQERs. The rules of a
// session read back from the datastore carry identifiers an earlier start of the SMF allocated, and this
// one's pool can give the same to a QER it builds: a restored rule's QER then kept that one allocated.
// The restored QERs are not the pool's, so RemoveQER returns nothing for them. The caller holds SMLock.
func freeUncarriedQERs(smContext *smfContext.SMContext, qers map[*smfContext.UPF]map[*smfContext.QER]bool) {
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			for _, tunnel := range []*smfContext.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}

				for _, pdr := range tunnel.PDR {
					if pdr == nil {
						continue
					}
					for _, qer := range pdr.QER {
						delete(qers[node.UPF], qer)
					}
				}
			}
		}
	}

	for upf, uncarried := range qers {
		for qer := range uncarried {
			upf.RemoveQER(qer)
		}
	}
}
