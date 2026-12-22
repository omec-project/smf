// SPDX-FileCopyrightText: 2022-present Intel Corporation
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/pfcp/ies"
	"github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/util/flowdesc"
)

// The uplink classifier procedure: adding a PDU Session Anchor and an UL CL to an established
// session (TS 23.502 clause 4.3.5.4), along a pre-configured path of the UE routing configuration.
// Its steps there map to the states of the session's BPManager:
//
//	ActivatingDataPath        select the new path and its branching point, activate the path
//	EstablishingNewPSA        step 2, establish the new anchor and the UPFs after the UL CL
//	EstablishingULCL          step 3, give the UL CL the uplink filter towards the new anchor
//	UpdatingPSA2DownLink      step 5, give the new anchor the UL CL's tunnel for its downlink
//	UpdatingRANAndIUPFUpLink  step 6 for a UPF between the RAN and the UL CL; there is none, see below
//
// Step 4 is not needed: the UL CL is on the session's existing path, the case of NOTE 2.
//
// Each state is left once every UPF sent a request in it has answered. A step is taken from the
// PFCP response handlers, native or adapter, through ULCLOnEstablishmentResponse and
// ULCLOnModificationResponse, which run it on a goroutine of its own under the session's SMLock and
// send its requests once the lock is released.

// ulclSends is the PFCP requests one step of the procedure leaves to be sent once SMLock is
// released. In UPF adapter mode the response to a request is handled inside its send, and the
// establishment response handler takes SMLock: sent under it, the step would wait on itself.
type ulclSends []func() error

func (s *ulclSends) establishment(smContext *context.SMContext, node *context.DataPathNode,
	pdrs []*context.PDR, fars []*context.FAR, qers []*context.QER,
) {
	nodeID, key, port := node.UPF.NodeID, node.GetNodeIP(), node.UPF.PFCPPort()
	*s = append(*s, func() error {
		return message.SendPfcpSessionEstablishmentRequest(nodeID, smContext, key, pdrs, fars, nil, qers, port)
	})
}

func (s *ulclSends) modification(smContext *context.SMContext, node *context.DataPathNode,
	pdrs []*context.PDR, fars []*context.FAR, qers []*context.QER,
) {
	nodeID, port := node.UPF.NodeID, node.UPF.PFCPPort()
	*s = append(*s, func() error {
		return message.SendPfcpSessionModificationRequest(nodeID, smContext, pdrs, fars, nil, qers, nil, nil, nil, port)
	})
}

// ulclResponse is a PFCP response to a request of the procedure, or one that may start it.
type ulclResponse struct {
	nodeID   context.NodeID
	accepted bool
	// modification is whether it answers a modification rather than an establishment.
	modification bool
	// startable is whether it may start the procedure: an accepted modification the session
	// waited on, which is the update completing the establishment of its user plane.
	startable bool
	// created is the F-TEIDs a modification response assigned to the PDRs it created. Those of
	// an establishment response are applied by the establishment response handlers.
	created []ies.CreatedFTEID
}

// ULCLOnEstablishmentResponse takes the step of the procedure, if any, that an establishment
// response from nodeID completes. The response handler holds SMLock: the step runs once it has
// released it.
func ULCLOnEstablishmentResponse(smContext *context.SMContext, nodeID context.NodeID, accepted bool) {
	if !context.SMF_Self().ULCLSupport || smContext.BPManager == nil {
		return
	}
	go runULCLStep(smContext, ulclResponse{nodeID: nodeID, accepted: accepted})
}

// ULCLOnModificationResponse takes the step of the procedure, if any, that a modification response
// from nodeID completes, or starts the procedure on the response startable says may start it.
// created is the F-TEIDs the response carries. The modification response handlers do not hold
// SMLock, and a producer waiting on the response may: the step runs on a goroutine of its own, and
// takes the lock there.
func ULCLOnModificationResponse(smContext *context.SMContext, nodeID context.NodeID, accepted, startable bool,
	created []ies.CreatedFTEID,
) {
	if !context.SMF_Self().ULCLSupport || smContext.BPManager == nil {
		return
	}
	go runULCLStep(smContext, ulclResponse{
		nodeID: nodeID, accepted: accepted, modification: true, startable: startable, created: created,
	})
}

// runULCLStep takes the step rsp completes under SMLock and then sends what it left to send. A
// request that cannot be sent has no answer coming, so the procedure ends there.
func runULCLStep(smContext *context.SMContext, rsp ulclResponse) {
	smContext.SMLock.Lock()
	sends := advanceULCLLocked(smContext, rsp)
	smContext.SMLock.Unlock()

	for _, send := range sends {
		if err := send(); err != nil {
			smContext.SMLock.Lock()
			if bpMGR := smContext.BPManager; bpMGR != nil && bpMGR.BPStatus == context.AddingPSA {
				abandonAddingPSA(smContext, "a request of the procedure could not be sent: "+err.Error())
			}
			smContext.SMLock.Unlock()
			return
		}
	}
}

// advanceULCLLocked takes the step of the procedure rsp completes, and returns the requests it
// leaves to send. The caller holds SMLock.
func advanceULCLLocked(smContext *context.SMContext, rsp ulclResponse) ulclSends {
	bpMGR := smContext.BPManager
	if bpMGR == nil || smContext.Tunnel == nil {
		return nil
	}
	var sends ulclSends
	switch bpMGR.BPStatus {
	case context.UnInitialized:
		if !rsp.modification || !rsp.accepted || !rsp.startable {
			return nil
		}
		smContext.SubPduSessLog.Infoln("adding a PDU Session Anchor with an uplink classifier")
		bpMGR.BPStatus = context.AddingPSA
	case context.AddingPSA:
		// A response the current step sent no request for, such as one to a policy update, is not
		// the procedure's.
		if _, pending := bpMGR.PendingUPF[rsp.nodeID.ResolveNodeIdToIp().String()]; !pending {
			return nil
		}
		if !rsp.accepted {
			abandonAddingPSA(smContext, fmt.Sprintf("UPF[%s] rejected a request of the procedure",
				rsp.nodeID.ResolveNodeIdToIp()))
			return nil
		}
		if rsp.modification {
			ies.ApplyModifiedFTEIDs(smContext.Tunnel.DataPathPool, rsp.nodeID, rsp.created)
		}
	default:
		return nil
	}
	addPDUSessionAnchorAndULCL(smContext, rsp.nodeID, &sends)
	return sends
}

// addPDUSessionAnchorAndULCL takes the step of the procedure a response from nodeID completes, and
// appends to out the requests it leaves to send. The caller holds SMLock.
func addPDUSessionAnchorAndULCL(smContext *context.SMContext, nodeID context.NodeID, out *ulclSends) {
	bpMGR := smContext.BPManager

	if bpMGR.AddingPSAState == context.ActivatingDataPath {
		startAddingPSA(smContext, out)
		return
	}

	// Every later state waits for each UPF it sent a request to.
	responder := nodeID.ResolveNodeIdToIp().String()
	if _, pending := bpMGR.PendingUPF[responder]; !pending {
		logger.CtxLog.Warnf("UPF[%s] is not one the uplink classifier procedure waits for in state %v",
			responder, bpMGR.AddingPSAState)
		return
	}
	delete(bpMGR.PendingUPF, responder)
	if !bpMGR.PendingUPF.IsEmpty() {
		return
	}

	switch bpMGR.AddingPSAState {
	case context.EstablishingNewPSA:
		if err := establishRANTunnelInfo(smContext); err != nil {
			abandonAddingPSA(smContext, err.Error())
			return
		}
		establishULCL(smContext, out)
	case context.EstablishingULCL:
		updatePSA2DownLink(smContext, out)
	case context.UpdatingPSA2DownLink:
		updateRANAndIUPFUpLink(smContext, out)
	case context.UpdatingRANAndIUPFUpLink:
		finishAddingPSA(smContext)
	}
}

// startAddingPSA selects the path to add and its branching point, activates the path, and
// establishes the new anchor.
func startAddingPSA(smContext *context.SMContext, out *ulclSends) {
	bpMGR := smContext.BPManager

	// select PSA2
	bpMGR.SelectPSA2(smContext)
	if bpMGR.ActivatingPath == nil {
		abandonAddingPSA(smContext, "every pre-configured path of the session is already active")
		return
	}
	defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
	// Checked before anything is allocated for the new path. See ulclRulesMissing.
	if err := ulclRulesMissing(defaultPath); err != nil {
		abandonAddingPSA(smContext, "the session's default path "+err.Error())
		return
	}
	if len(smContext.SmPolicyUpdates) > 0 && smContext.SmPolicyUpdates[0].PccRuleUpdate != nil {
		abandonAddingPSA(smContext, "the pending policy update would install the new path's rules per PCC rule")
		return
	}
	// select an upf as ULCL
	if err := bpMGR.FindULCL(smContext); err != nil {
		abandonAddingPSA(smContext, err.Error())
		return
	}
	if bpMGR.ULCL == nil {
		abandonAddingPSA(smContext, "the new path shares no UPF with the active paths to branch at")
		return
	}
	// The UL CL takes the RAN's uplink on the tunnel the RAN already sends to, and nothing
	// between the RAN and the UL CL needs updating (step 6). A UL CL further along the path would
	// need each UPF before it to take the new path's traffic on the tunnels of the existing one,
	// in both directions, which the procedure does not do.
	if !bpMGR.ULCL.NodeID.Equal(defaultPath.FirstDPNode.UPF.NodeID) {
		abandonAddingPSA(smContext, fmt.Sprintf("the new path branches at UPF[%s], not at the UPF facing the RAN",
			bpMGR.ULCL.NodeID.ResolveNodeIdToIp()))
		return
	}
	if bpMGR.ActivatingPath.FirstDPNode.Next() == nil {
		abandonAddingPSA(smContext, "the new path has no anchor after its branching point")
		return
	}
	smContext.AllocateLocalSEIDForDataPath(bpMGR.ActivatingPath)

	// Allocate Path PDR and TEID. A failed activation has given back what it allocated, and the
	// steps below read the rules it would have made.
	if err := bpMGR.ActivatingPath.ActivateTunnelAndPDR(smContext, 255); err != nil {
		abandonAddingPSA(smContext, "the new path could not be activated: "+err.Error())
		return
	}
	if err := ulclRulesMissing(bpMGR.ActivatingPath); err != nil {
		bpMGR.ActivatingPath.DeactivateTunnelAndPDR(smContext)
		abandonAddingPSA(smContext, "the new path "+err.Error())
		return
	}

	establishPSA2(smContext, out)
}

func finishAddingPSA(smContext *context.SMContext) {
	smContext.BPManager.AddingPSAState = context.Finished
	smContext.BPManager.BPStatus = context.AddPSASuccess
	smContext.SubPduSessLog.Infoln("added a PDU Session Anchor with an uplink classifier")
}

// newBPManagerIfBranching returns the branching point manager of a session given the
// pre-configured paths paths, or nil when there is nothing to branch to: the default path is
// activated when the session is established, and adding a PDU Session Anchor needs another path.
func newBPManagerIfBranching(paths *context.UEPreConfigPaths, supi string) *context.BPManager {
	if paths == nil || len(paths.DataPathPool) < 2 {
		return nil
	}
	return context.NewBPManager(supi)
}

// ulclRulesMissing says why the uplink classifier cannot be inserted on path, or returns nil.
// The steps of the procedure below rewrite the one rule each tunnel of a path has without PCC
// rules, the PDR named "default", and its FAR. A path activated under PCC rules has a PDR per
// rule instead, and no "default" one, so the procedure cannot run on it: the classifier would
// have to be combined with each rule's own packet filters, which it does not do.
func ulclRulesMissing(path *context.DataPath) error {
	if path == nil {
		return fmt.Errorf("does not exist")
	}
	for node := path.FirstDPNode; node != nil; node = node.Next() {
		for _, tunnel := range []*context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
			if tunnel == nil {
				return fmt.Errorf("has a node without its tunnels")
			}
			if pdr := tunnel.PDR["default"]; pdr == nil || pdr.FAR == nil {
				return fmt.Errorf("has per-PCC-rule PDRs, not the default PDR the uplink classifier needs")
			}
		}
	}
	return nil
}

// abandonAddingPSA ends the procedure for good: the session keeps the paths it has, and later
// PFCP responses leave it alone.
func abandonAddingPSA(smContext *context.SMContext, reason string) {
	smContext.SubPduSessLog.Errorf("not adding a PDU Session Anchor with an uplink classifier: %s; "+
		"the session keeps its current user plane path", reason)
	smContext.BPManager.AddingPSAState = context.Finished
	smContext.BPManager.BPStatus = context.InitializedFail
}

// qersOf returns the QERs the PDRs refer to, each once, in the order first referred to. A PDR
// sent to a UPF that does not yet have its QERs must be sent with them.
func qersOf(pdrs ...*context.PDR) []*context.QER {
	var qers []*context.QER
	seen := make(map[*context.QER]bool)
	for _, pdr := range pdrs {
		for _, qer := range pdr.QER {
			if qer != nil && !seen[qer] {
				seen[qer] = true
				qers = append(qers, qer)
			}
		}
	}
	return qers
}

// updateN9FARs points the new path's FARs between its UPFs at the F-TEIDs those UPFs have assigned
// so far, and appends to out an update of those already installed, to each UPF not in skip, the
// UPFs the step sends a request of its own. Each UPF sent an update is one the step waits for.
func updateN9FARs(smContext *context.SMContext, skip map[*context.DataPathNode]bool, out *ulclSends) {
	bpMGR := smContext.BPManager
	changed := bpMGR.ActivatingPath.RefreshN9FARs()
	nodes := slices.SortedFunc(maps.Keys(changed), func(a, b *context.DataPathNode) int {
		return cmp.Compare(a.GetNodeIP(), b.GetNodeIP())
	})
	for _, node := range nodes {
		if skip[node] {
			continue
		}
		bpMGR.PendingUPF[node.GetNodeIP()] = true
		out.modification(smContext, node, nil, changed[node], nil)
	}
}

// establishPSA2 is step 2: it establishes the new path's UPFs after the UL CL. Their downlink to the
// UL CL waits for step 5, when the UL CL's tunnel for it is known.
func establishPSA2(smContext *context.SMContext, out *ulclSends) {
	bpMGR := smContext.BPManager
	bpMGR.PendingUPF = make(context.PendingUPF)
	ulcl := bpMGR.ULCL

	nodeAfterULCL := false
	for node := bpMGR.ActivatingPath.FirstDPNode; node != nil; node = node.Next() {
		if !nodeAfterULCL {
			nodeAfterULCL = node.UPF.NodeID.Equal(ulcl.NodeID)
			continue
		}
		upLinkPDR := node.UpLinkTunnel.PDR["default"]
		pdrs := []*context.PDR{upLinkPDR}
		fars := []*context.FAR{upLinkPDR.FAR}
		if prev := node.Prev(); prev != nil && !prev.UPF.NodeID.Equal(ulcl.NodeID) {
			downLinkPDR := node.DownLinkTunnel.PDR["default"]
			pdrs = append(pdrs, downLinkPDR)
			fars = append(fars, downLinkPDR.FAR)
		}
		bpMGR.PendingUPF[node.GetNodeIP()] = true
		out.establishment(smContext, node, pdrs, fars, qersOf(pdrs...))
	}

	bpMGR.AddingPSAState = context.EstablishingNewPSA
}

// establishRANTunnelInfo has the new path's first UPF, the UL CL, take the RAN's uplink on the
// tunnel the RAN already sends to, and forward its downlink to the RAN as the default path does.
//
// The new path's uplink PDR there was activated asking the UPF to choose an F-TEID, as every uplink
// PDR is. One it chose would be a tunnel the RAN was never told of, so the PDR names the default
// path's F-TEID on that UPF instead.
func establishRANTunnelInfo(smContext *context.SMContext) error {
	defaultANUPF := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode
	activatingANUPF := smContext.BPManager.ActivatingPath.FirstDPNode

	n3 := defaultANUPF.UpLinkTunnel
	if n3.TEID == 0 || n3.IPv4Address.To4() == nil {
		return fmt.Errorf("the default path's F-TEID on UPF[%s] is not known", defaultANUPF.GetNodeIP())
	}
	activatingANUPF.UpLinkTunnel.TEID = n3.TEID
	activatingANUPF.UpLinkTunnel.IPv4Address = n3.IPv4Address
	activatingANUPF.UpLinkTunnel.PDR["default"].PDI.LocalFTeid = &context.FTEID{
		V4:          true,
		Teid:        n3.TEID,
		Ipv4Address: n3.IPv4Address.To4(),
	}

	defaultANUPFDLFAR := defaultANUPF.DownLinkTunnel.PDR["default"].FAR
	if defaultANUPFDLFAR.ForwardingParameters == nil || defaultANUPFDLFAR.ForwardingParameters.OuterHeaderCreation == nil {
		return fmt.Errorf("the default path's downlink to the RAN is not known")
	}
	activatingANUPFDLFAR := activatingANUPF.DownLinkTunnel.PDR["default"].FAR
	activatingANUPFDLFAR.ApplyAction = context.ApplyAction{Forw: true}
	activatingANUPFDLFAR.ForwardingParameters = &context.ForwardingParameters{
		DestinationInterface: context.DestinationInterface{
			InterfaceValue: context.DestinationInterfaceAccess,
		},
		NetworkInstance: []byte(smContext.Dnn),
		OuterHeaderCreation: &context.OuterHeaderCreation{
			OuterHeaderCreationDescription: context.OuterHeaderCreationGtpUUdpIpv4,
			Teid:                           defaultANUPFDLFAR.ForwardingParameters.OuterHeaderCreation.Teid,
			Ipv4Address:                    defaultANUPFDLFAR.ForwardingParameters.OuterHeaderCreation.Ipv4Address,
		},
	}
	activatingANUPFDLFAR.State = context.RULE_INITIAL
	return nil
}

// ulclFlowDescription is the uplink filter the UL CL sends towards the new anchor with: traffic from
// the UE to the new path's destination.
func ulclFlowDescription(smContext *context.SMContext, dest context.Destination) string {
	flowDescription := flowdesc.NewIPFilterRule()
	if err := flowDescription.SetAction(flowdesc.Permit); err != nil {
		logger.PduSessLog.Errorf("error occurs when setting flow despcription: %s", err)
	}
	if err := flowDescription.SetDirection(flowdesc.Out); err != nil {
		logger.PduSessLog.Errorf("error occurs when setting flow despcription: %s", err)
	}
	if err := flowDescription.SetDestinationIP(dest.DestinationIP); err != nil {
		logger.PduSessLog.Errorf("error occurs when setting flow despcription: %s", err)
	}
	if err := flowDescription.SetDestinationPorts(dest.DestinationPort); err != nil {
		logger.PduSessLog.Errorf("error occurs when setting flow despcription: %s", err)
	}
	if err := flowDescription.SetSourceIP(smContext.PDUAddress.Ip.To4().String()); err != nil {
		logger.PduSessLog.Errorf("error occurs when setting flow despcription: %s", err)
	}
	encoded, err := flowdesc.Encode(flowDescription)
	if err != nil {
		logger.PduSessLog.Errorf("error occurs when encoding flow despcription: %s", err)
	}
	return encoded
}

// ulclSDFFilter is the PDI SDF filter of an uplink PDR matching flowDescription.
func ulclSDFFilter(flowDescription string) *context.SDFFilter {
	return &context.SDFFilter{
		Fd:                      true,
		LengthOfFlowDescription: uint16(len(flowDescription)),
		FlowDescription:         []byte(flowDescription),
	}
}

// establishULCL is step 3: it gives the UL CL the new path's rules, the uplink towards the new
// anchor filtered to the path's destination and the downlink from it, and updates the UPFs after
// the UL CL whose FARs between them step 2's responses have told the F-TEIDs of.
func establishULCL(smContext *context.SMContext, out *ulclSends) {
	bpMGR := smContext.BPManager
	bpMGR.PendingUPF = make(context.PendingUPF)
	activatingPath := bpMGR.ActivatingPath
	ulcl := bpMGR.ULCL

	// Before the rules are taken: the UL CL's uplink FAR forwards to the new anchor's F-TEID.
	ulclNode := activatingPath.FindNode(ulcl.NodeID)
	updateN9FARs(smContext, map[*context.DataPathNode]bool{ulclNode: true}, out)

	upLinkPDR := ulclNode.UpLinkTunnel.PDR["default"]
	downLinkPDR := ulclNode.DownLinkTunnel.PDR["default"]
	upLinkPDR.State = context.RULE_INITIAL
	upLinkPDR.PDI.SDFFilter = ulclSDFFilter(ulclFlowDescription(smContext, activatingPath.Destination))
	upLinkPDR.Precedence = 30

	pdrs := []*context.PDR{upLinkPDR, downLinkPDR}
	bpMGR.PendingUPF[ulclNode.GetNodeIP()] = true
	out.modification(smContext, ulclNode, pdrs, []*context.FAR{upLinkPDR.FAR, downLinkPDR.FAR}, qersOf(pdrs...))

	bpMGR.AddingPSAState = context.EstablishingULCL
}

// updatePSA2DownLink is step 5: it gives the UPF after the UL CL on the new path its downlink to the
// UL CL, on the tunnel step 3's response told the F-TEID of.
func updatePSA2DownLink(smContext *context.SMContext, out *ulclSends) {
	bpMGR := smContext.BPManager
	bpMGR.PendingUPF = make(context.PendingUPF)
	ulcl := bpMGR.ULCL

	for node := bpMGR.ActivatingPath.FirstDPNode; node != nil; node = node.Next() {
		prev := node.Prev()
		if prev == nil || !prev.UPF.NodeID.Equal(ulcl.NodeID) {
			continue
		}
		downLinkPDR := node.DownLinkTunnel.PDR["default"]
		downLinkPDR.State = context.RULE_INITIAL
		downLinkPDR.FAR.State = context.RULE_INITIAL
		// Not installed, so changed in place: it goes out with its creation below.
		updateN9FARs(smContext, map[*context.DataPathNode]bool{node: true}, out)

		bpMGR.PendingUPF[node.GetNodeIP()] = true
		out.modification(smContext, node, []*context.PDR{downLinkPDR}, []*context.FAR{downLinkPDR.FAR},
			qersOf(downLinkPDR))
		break
	}

	bpMGR.AddingPSAState = context.UpdatingPSA2DownLink
}

// updateRANAndIUPFUpLink is step 6 for a UPF between the RAN and the UL CL. The procedure inserts
// the UL CL only at the UPF facing the RAN (see startAddingPSA), so there is none, and the RAN keeps
// the tunnel it has: the procedure is finished.
func updateRANAndIUPFUpLink(smContext *context.SMContext, out *ulclSends) {
	bpMGR := smContext.BPManager
	bpMGR.PendingUPF = make(context.PendingUPF)
	ulcl := bpMGR.ULCL

	for node := bpMGR.ActivatingPath.FirstDPNode; node != nil && !node.UPF.NodeID.Equal(ulcl.NodeID); node = node.Next() {
		upLinkPDR := node.UpLinkTunnel.PDR["default"]
		downLinkPDR := node.DownLinkTunnel.PDR["default"]
		upLinkPDR.State = context.RULE_INITIAL
		downLinkPDR.State = context.RULE_INITIAL
		if _, exist := bpMGR.UpdatedBranchingPoint[node.UPF]; exist {
			upLinkPDR.PDI.SDFFilter = ulclSDFFilter(ulclFlowDescription(smContext, bpMGR.ActivatingPath.Destination))
		}
		pdrs := []*context.PDR{upLinkPDR, downLinkPDR}
		bpMGR.PendingUPF[node.GetNodeIP()] = true
		out.modification(smContext, node, pdrs, []*context.FAR{upLinkPDR.FAR, downLinkPDR.FAR}, qersOf(pdrs...))
	}

	if bpMGR.PendingUPF.IsEmpty() {
		finishAddingPSA(smContext)
	} else {
		bpMGR.AddingPSAState = context.UpdatingRANAndIUPFUpLink
	}
}
