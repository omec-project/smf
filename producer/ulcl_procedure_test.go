// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/ies"
	"github.com/omec-project/smf/qos"
	"github.com/wmnsk/go-pfcp/ie"
)

const ulclTestSupi = "imsi-208930000000001"

// ulclTestPath is a path through upfs whose tunnels each hold one PDR named pdrName, activated or
// not as activated says, as session creation or the procedure would leave it.
func ulclTestPath(pdrName string, activated, isDefault bool, upfs ...*context.UPF) *context.DataPath {
	path := context.NewDataPath()
	path.Activated = activated
	path.IsDefaultPath = isDefault
	var parent *context.DataPathNode
	for _, upf := range upfs {
		node := context.NewDataPathNode()
		node.UPF = upf
		if pdrName != "" {
			node.UpLinkTunnel.PDR[pdrName] = &context.PDR{FAR: &context.FAR{}}
			node.DownLinkTunnel.PDR[pdrName] = &context.PDR{FAR: &context.FAR{}}
		}
		if parent == nil {
			path.FirstDPNode = node
		} else {
			node.AddPrev(parent)
			parent.AddNext(node)
		}
		parent = node
	}
	return path
}

// ulclTestDnn is the DNN the UPFs of these tests serve.
const ulclTestDnn = "internet"

// ulclTestAmbr is the session AMBR of the sessions these tests activate, both ways.
const ulclTestAmbr = "100 Mbps"

func ulclTestUPF(addr string) *context.UPF {
	var ifaces []factory.InterfaceUpfInfoItem
	for _, iface := range []models.UPInterfaceType{models.UPINTERFACETYPE_N3, models.UPINTERFACETYPE_N9} {
		ifaces = append(ifaces, factory.InterfaceUpfInfoItem{
			InterfaceType: iface, NetworkInstance: ulclTestDnn, Endpoints: []string{addr},
		})
	}
	upf := context.NewUPF(context.NewNodeID(addr), ifaces)
	upf.UPFStatus = context.AssociatedSetUpSuccess
	return upf
}

// ulclTestSession is a session at the point the procedure starts: its default path active and
// a branching point manager that has done nothing yet.
func ulclTestSession(pool context.DataPathPool) *context.SMContext {
	smContext := context.NewSMContext(ulclTestSupi, 5)
	smContext.Tunnel = context.NewUPTunnel()
	smContext.Tunnel.DataPathPool = pool
	smContext.BPManager = context.NewBPManager(ulclTestSupi)
	return smContext
}

// startULCL is the response that starts the procedure: the last answer to the update completing
// the session's user plane.
func startULCL(smContext *context.SMContext) ulclSends {
	return advanceULCLLocked(smContext, ulclResponse{accepted: true, modification: true, startable: true})
}

func TestNewBPManagerIfBranching(t *testing.T) {
	branch, anchor := ulclTestUPF("192.0.2.31"), ulclTestUPF("192.0.2.32")
	onePath := &context.UEPreConfigPaths{DataPathPool: context.DataPathPool{
		1: ulclTestPath("", false, true, branch, anchor),
	}}
	twoPaths := &context.UEPreConfigPaths{DataPathPool: context.DataPathPool{
		1: ulclTestPath("", false, true, branch, anchor),
		2: ulclTestPath("", false, false, branch, ulclTestUPF("192.0.2.33")),
	}}

	if newBPManagerIfBranching(nil, ulclTestSupi) != nil {
		t.Error("expected no branching point manager without paths")
	}
	if newBPManagerIfBranching(onePath, ulclTestSupi) != nil {
		t.Error("expected no branching point manager with only the default path to activate")
	}
	if newBPManagerIfBranching(twoPaths, ulclTestSupi) == nil {
		t.Error("expected a branching point manager with a second path to add")
	}
}

// expectAbandoned checks the procedure ended for good and allocated nothing for the new path.
func expectAbandoned(t *testing.T, smContext *context.SMContext) {
	t.Helper()
	bpMGR := smContext.BPManager
	if bpMGR.AddingPSAState != context.Finished || bpMGR.BPStatus != context.InitializedFail {
		t.Errorf("expected the procedure abandoned (Finished, InitializedFail), got state %v status %v",
			bpMGR.AddingPSAState, bpMGR.BPStatus)
	}
	if n := len(smContext.PFCPContext); n != 0 {
		t.Errorf("expected no PFCP session context allocated for the new path, got %d", n)
	}
	for id, path := range smContext.Tunnel.DataPathPool {
		if !path.IsDefaultPath && path.Activated {
			t.Errorf("expected path %d to be left inactive", id)
		}
	}

	// A later PFCP response finds nothing to do.
	if sends := startULCL(smContext); len(sends) != 0 {
		t.Errorf("expected nothing sent after the procedure ended, got %d request(s)", len(sends))
	}
	if bpMGR.AddingPSAState != context.Finished {
		t.Errorf("expected the abandoned procedure to stay finished, got state %v", bpMGR.AddingPSAState)
	}
}

// A session whose only path is the active default one has no anchor to add.
func TestAddingPSAWithNoPathToAddEndsCleanly(t *testing.T) {
	smContext := ulclTestSession(context.DataPathPool{
		1: ulclTestPath("default", true, true, ulclTestUPF("192.0.2.31"), ulclTestUPF("192.0.2.32")),
	})

	if sends := startULCL(smContext); len(sends) != 0 {
		t.Errorf("expected nothing sent, got %d request(s)", len(sends))
	}

	expectAbandoned(t, smContext)
}

// Under PCC rules a tunnel holds a PDR per rule and none named "default", which every later step
// of the procedure rewrites.
func TestAddingPSAWithPerRulePDRsEndsCleanly(t *testing.T) {
	branch := ulclTestUPF("192.0.2.31")
	newPath := func() *context.DataPath { return ulclTestPath("", false, false, branch, ulclTestUPF("192.0.2.33")) }

	t.Run("on the default path", func(t *testing.T) {
		smContext := ulclTestSession(context.DataPathPool{
			1: ulclTestPath("pcc-rule-1", true, true, branch, ulclTestUPF("192.0.2.32")),
			2: newPath(),
		})

		if sends := startULCL(smContext); len(sends) != 0 {
			t.Errorf("expected nothing sent, got %d request(s)", len(sends))
		}

		expectAbandoned(t, smContext)
	})

	t.Run("pending for the new path", func(t *testing.T) {
		smContext := ulclTestSession(context.DataPathPool{
			1: ulclTestPath("default", true, true, branch, ulclTestUPF("192.0.2.32")),
			2: newPath(),
		})
		smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{PccRuleUpdate: &qos.PccRulesUpdate{}}}

		if sends := startULCL(smContext); len(sends) != 0 {
			t.Errorf("expected nothing sent, got %d request(s)", len(sends))
		}

		expectAbandoned(t, smContext)
	})
}

// A new path that shares no UPF with the active one has no branching point to insert at.
func TestAddingPSAWithoutABranchingPointEndsCleanly(t *testing.T) {
	smContext := ulclTestSession(context.DataPathPool{
		1: ulclTestPath("default", true, true, ulclTestUPF("192.0.2.31"), ulclTestUPF("192.0.2.32")),
		2: ulclTestPath("", false, false, ulclTestUPF("192.0.2.34"), ulclTestUPF("192.0.2.33")),
	})

	if sends := startULCL(smContext); len(sends) != 0 {
		t.Errorf("expected nothing sent, got %d request(s)", len(sends))
	}

	expectAbandoned(t, smContext)
}

// A new path extending the active one shares every UPF of it: the walk over the active path ends
// first. FindULCL took the SMF down on it (nil dereference).
func TestAddingPSAOnAPathExtendingTheActiveOneEndsCleanly(t *testing.T) {
	branch, anchor1 := ulclTestUPF("192.0.2.31"), ulclTestUPF("192.0.2.32")
	smContext := ulclTestSession(context.DataPathPool{
		1: ulclTestPath("default", true, true, branch, anchor1),
		2: ulclTestPath("", false, false, branch, anchor1, ulclTestUPF("192.0.2.33")),
	})

	if sends := startULCL(smContext); len(sends) != 0 {
		t.Errorf("expected nothing sent, got %d request(s)", len(sends))
	}

	// The deepest shared UPF is the old anchor, not the UPF facing the RAN.
	expectAbandoned(t, smContext)
}

// ulclActivatableSession is a session whose default path [branch, anchor1] is established, with
// the F-TEIDs its UPFs returned, and that has a second path [branch, anchor2] to add.
func ulclActivatableSession(t *testing.T) (smContext *context.SMContext, branch, anchor2 *context.UPF) {
	t.Helper()
	branch, anchor1, anchor2 := ulclTestUPF("192.0.2.31"), ulclTestUPF("192.0.2.32"), ulclTestUPF("192.0.2.33")
	defaultPath := ulclTestPath("", false, true, branch, anchor1)
	newPath := ulclTestPath("", false, false, branch, anchor2)
	newPath.Destination = context.Destination{DestinationIP: "60.60.0.103", DestinationPort: "8080"}

	smContext = ulclTestSession(context.DataPathPool{1: defaultPath, 2: newPath})
	smContext.Dnn = ulclTestDnn
	smContext.SelectedPDUSessionType = nasMessage.PDUSessionTypeIPv4
	smContext.PDUAddress = &context.UeIpAddr{Ip: net.ParseIP("10.60.0.1")}
	smContext.SmPolicyData.Initialize()
	smContext.SmPolicyData.SmCtxtSessionRules.ActiveRule = &models.SessionRule{
		SessRuleId:   "rule-1",
		AuthSessAmbr: &models.Ambr{Uplink: ulclTestAmbr, Downlink: ulclTestAmbr},
		AuthDefQos:   &models.AuthorizedDefaultQos{Var5qi: openapi.PtrInt32(9)},
	}
	defaultFlow := &models.QosData{QosId: "1", Var5qi: openapi.PtrInt32(9)}
	defaultFlow.SetDefQosFlowIndication(true)
	smContext.SmPolicyData.SmCtxtQosData.QosData["1"] = defaultFlow

	if err := defaultPath.ActivateTunnelAndPDR(smContext, 255); err != nil {
		t.Fatalf("activating the default path: %v", err)
	}
	// What the establishment responses and the RAN's answer left on the default path.
	n3 := defaultPath.FirstDPNode
	n3.UpLinkTunnel.TEID, n3.UpLinkTunnel.IPv4Address = 0x1111, net.ParseIP("198.51.100.31")
	dlFAR := n3.DownLinkTunnel.PDR["default"].FAR
	dlFAR.ApplyAction = context.ApplyAction{Forw: true}
	dlFAR.ForwardingParameters = &context.ForwardingParameters{
		OuterHeaderCreation: &context.OuterHeaderCreation{Teid: 0x2222, Ipv4Address: net.ParseIP("198.51.100.1").To4()},
	}
	for node := defaultPath.FirstDPNode; node != nil; node = node.Next() {
		for _, pdr := range node.UpLinkTunnel.PDR {
			pdr.State, pdr.FAR.State = context.RULE_CREATE, context.RULE_CREATE
		}
		for _, pdr := range node.DownLinkTunnel.PDR {
			pdr.State, pdr.FAR.State = context.RULE_CREATE, context.RULE_CREATE
		}
	}
	return smContext, branch, anchor2
}

// The procedure, step by step, as the PFCP responses drive it: each step waits for the UPFs it sent
// a request to, and the FARs between the UPFs forward to the F-TEIDs the UPFs returned.
func TestAddingPSAWalksTheProcedure(t *testing.T) {
	disableUpfAdapter(t)
	smContext, branch, anchor2 := ulclActivatableSession(t)
	bpMGR := smContext.BPManager

	// Start: the new path is activated, and step 2 establishes the new anchor.
	if sends := startULCL(smContext); len(sends) != 1 {
		t.Fatalf("expected one establishment request, got %d", len(sends))
	}
	if bpMGR.BPStatus != context.AddingPSA || bpMGR.AddingPSAState != context.EstablishingNewPSA {
		t.Fatalf("expected EstablishingNewPSA, got status %v state %v", bpMGR.BPStatus, bpMGR.AddingPSAState)
	}
	if bpMGR.ULCL != branch {
		t.Fatalf("expected the UL CL at the UPF facing the RAN")
	}
	path := bpMGR.ActivatingPath
	ulclNode, psa2 := path.FirstDPNode, path.FirstDPNode.Next()

	// A response from a UPF the step is not waiting on is not the procedure's.
	if sends := advanceULCLLocked(smContext, ulclResponse{nodeID: branch.NodeID, accepted: true}); len(sends) != 0 ||
		bpMGR.AddingPSAState != context.EstablishingNewPSA {
		t.Fatalf("expected a response from a UPF not pending to be ignored")
	}

	// The new anchor's establishment response: the handler applied the F-TEID it returned.
	psa2.UpLinkTunnel.TEID, psa2.UpLinkTunnel.IPv4Address = 0x3333, net.ParseIP("198.51.100.33")
	if sends := advanceULCLLocked(smContext, ulclResponse{nodeID: anchor2.NodeID, accepted: true}); len(sends) != 1 {
		t.Fatalf("expected one request to the UL CL, got %d", len(sends))
	}
	if bpMGR.AddingPSAState != context.EstablishingULCL {
		t.Fatalf("expected EstablishingULCL, got %v", bpMGR.AddingPSAState)
	}
	ulPDR := ulclNode.UpLinkTunnel.PDR["default"]
	if f := ulPDR.PDI.LocalFTeid; f == nil || f.Ch || f.Teid != 0x1111 || !f.Ipv4Address.Equal(net.ParseIP("198.51.100.31")) {
		t.Errorf("expected the UL CL's uplink PDR on the RAN's F-TEID, got %+v", f)
	}
	if ulPDR.PDI.SDFFilter == nil || ulPDR.Precedence != 30 {
		t.Errorf("expected the UL CL's uplink PDR filtered to the new path's destination")
	}
	if ohc := ulPDR.FAR.ForwardingParameters.OuterHeaderCreation; ohc.Teid != 0x3333 ||
		!ohc.Ipv4Address.Equal(net.ParseIP("198.51.100.33")) {
		t.Errorf("expected the UL CL's uplink FAR to forward to the new anchor's F-TEID, got %#x %v", ohc.Teid, ohc.Ipv4Address)
	}

	// The UL CL's modification response returns the F-TEID it chose for the new path's downlink.
	dlPDR := ulclNode.DownLinkTunnel.PDR["default"]
	if f := dlPDR.PDI.LocalFTeid; f == nil || !f.Ch {
		t.Fatalf("expected the UL CL to be asked to choose the downlink F-TEID, got %+v", f)
	}
	created := []ies.CreatedFTEID{{PDRID: dlPDR.PDRID, HavePDRID: true, FTEID: &ie.FTEIDFields{
		TEID: 0x4444, IPv4Address: net.ParseIP("198.51.100.31"),
	}}}
	if sends := advanceULCLLocked(smContext, ulclResponse{
		nodeID: branch.NodeID, accepted: true, modification: true, created: created,
	}); len(sends) != 1 {
		t.Fatalf("expected one request to the new anchor, got %d", len(sends))
	}
	if bpMGR.AddingPSAState != context.UpdatingPSA2DownLink {
		t.Fatalf("expected UpdatingPSA2DownLink, got %v", bpMGR.AddingPSAState)
	}
	psa2DL := psa2.DownLinkTunnel.PDR["default"].FAR
	if ohc := psa2DL.ForwardingParameters.OuterHeaderCreation; ohc.Teid != 0x4444 || !psa2DL.ApplyAction.Forw {
		t.Errorf("expected the new anchor's downlink to forward to the UL CL's F-TEID, got %#x %+v", ohc.Teid, psa2DL.ApplyAction)
	}

	// The new anchor's answer ends the procedure: there is no UPF between the RAN and the UL CL.
	if sends := advanceULCLLocked(smContext, ulclResponse{nodeID: anchor2.NodeID, accepted: true, modification: true}); len(sends) != 0 {
		t.Fatalf("expected nothing more to send, got %d", len(sends))
	}
	if bpMGR.AddingPSAState != context.Finished || bpMGR.BPStatus != context.AddPSASuccess {
		t.Errorf("expected the procedure to succeed, got status %v state %v", bpMGR.BPStatus, bpMGR.AddingPSAState)
	}
}

// A UPF rejecting a request of the procedure ends it: nothing waits for an answer that never comes.
func TestAddingPSAEndsOnARejection(t *testing.T) {
	disableUpfAdapter(t)
	smContext, _, anchor2 := ulclActivatableSession(t)
	startULCL(smContext)

	if sends := advanceULCLLocked(smContext, ulclResponse{nodeID: anchor2.NodeID}); len(sends) != 0 {
		t.Errorf("expected nothing sent, got %d", len(sends))
	}
	if bpMGR := smContext.BPManager; bpMGR.AddingPSAState != context.Finished || bpMGR.BPStatus != context.InitializedFail {
		t.Errorf("expected the procedure abandoned, got status %v state %v", bpMGR.BPStatus, bpMGR.AddingPSAState)
	}
}
