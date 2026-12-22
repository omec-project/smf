// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/smf/factory"
)

const (
	testULCLSupi   = "imsi-208930000000001"
	testBranchUPF  = "192.0.2.21"
	testAnchorUPF1 = "192.0.2.22"
	testAnchorUPF2 = "192.0.2.23"
)

func ulclSessionConfig(sliceSd, dnn, subnet, upf string) nfConfigApi.SessionManagement {
	return makeSessionConfig("slice-"+sliceSd, "208", "93", "1", sliceSd, dnn, subnet, upf, 8805)
}

// allULCLUPFs is a configuration with the branching UPF and both anchors.
func allULCLUPFs() []nfConfigApi.SessionManagement {
	return []nfConfigApi.SessionManagement{
		ulclSessionConfig("000001", "internet", "10.60.0.0/24", testBranchUPF),
		ulclSessionConfig("000002", "internet2", "10.61.0.0/24", testAnchorUPF1),
		ulclSessionConfig("000003", "internet3", "10.62.0.0/24", testAnchorUPF2),
	}
}

func twoPathRouting(upfs ...[]string) *factory.RoutingConfig {
	info := &factory.UERoutingInfo{SUPI: testULCLSupi}
	for _, path := range upfs {
		info.PathList = append(info.PathList, factory.Path{DestinationIP: "60.60.0.101", UPF: path})
	}
	return &factory.RoutingConfig{
		Info:          &factory.Info{Version: "1.0.0"},
		UERoutingInfo: []*factory.UERoutingInfo{info},
	}
}

// initULCLOnSelf enables ULCL on the SMF context, as an operator's `ulcl` key does, starting from
// the state service.Start leaves it in when InitSMFUERouting runs: no user plane yet.
func initULCLOnSelf(t *testing.T, ulcl bool, routing *factory.RoutingConfig) {
	t.Helper()
	restoreSelfAfter(t)
	prevULCL, prevMgr, prevCfg := smfContext.ULCLSupport, smfContext.UeRoutingManager, smfContext.ueRoutingConfig
	t.Cleanup(func() {
		smfContext.ULCLSupport, smfContext.UeRoutingManager, smfContext.ueRoutingConfig = prevULCL, prevMgr, prevCfg
	})
	smfContext.ULCLSupport = ulcl
	smfContext.UeRoutingManager = nil
	smfContext.ueRoutingConfig = nil
	smfContext.UserPlaneInformation = nil
	InitSMFUERouting(routing)
}

// The regression of issue #645: the routing configuration is read before the configuration
// service has supplied any UPF, and the paths must still be there once it has.
func TestUERoutingIsBuiltOnceTheUserPlaneArrives(t *testing.T) {
	initULCLOnSelf(t, true, twoPathRouting(
		[]string{testBranchUPF, testAnchorUPF1},
		[]string{testBranchUPF, testAnchorUPF2},
	))

	if smfContext.UeRoutingManager == nil {
		t.Fatal("expected a routing manager once ULCL is enabled")
	}
	if smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Fatal("expected no path before any UPF is configured")
	}

	applyToSelfWithin(t, allULCLUPFs())

	paths := smfContext.UeRoutingManager.GetPath(testULCLSupi)
	if paths == nil {
		t.Fatal("expected the subscriber's pre-configured paths once the user plane is configured")
	}
	if n := len(paths.DataPathPool); n != 2 {
		t.Fatalf("expected 2 pre-configured paths, got %d", n)
	}
	def := paths.DataPathPool.GetDefaultPath()
	if def == nil {
		t.Fatal("expected the first path to be the default")
	}
	if want := smfContext.UserPlaneInformation.UPFs[testBranchUPF].UPF; def.FirstDPNode.UPF != want {
		t.Error("expected the path to start at the configured branching UPF's record")
	}
	next := def.FirstDPNode.Next()
	if next == nil || next.UPF != smfContext.UserPlaneInformation.UPFs[testAnchorUPF1].UPF {
		t.Error("expected the default path to continue to the first anchor UPF's record")
	}
}

func TestUERoutingFollowsTheUserPlane(t *testing.T) {
	initULCLOnSelf(t, true, twoPathRouting([]string{testBranchUPF, testAnchorUPF1}))
	all := allULCLUPFs()

	applyToSelfWithin(t, all)
	if !smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Fatal("expected a path with every UPF configured")
	}

	applyToSelfWithin(t, []nfConfigApi.SessionManagement{all[0], all[2]})
	if smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Error("expected the path to be dropped once a UPF it names is removed")
	}

	applyToSelfWithin(t, all)
	if !smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Error("expected the path to come back with the UPF")
	}

	applyToSelfWithin(t, nil)
	if smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Error("expected no path after the user plane configuration is cleared")
	}
}

func TestUERoutingIsNotBuiltWithoutULCL(t *testing.T) {
	initULCLOnSelf(t, false, twoPathRouting([]string{testBranchUPF, testAnchorUPF1}))
	applyToSelfWithin(t, allULCLUPFs())

	if smfContext.UeRoutingManager != nil {
		t.Error("expected no routing manager with ULCL disabled")
	}
}

// A gNB is a user plane node, but has no UPF record for a data path node to carry.
func TestUERoutingRejectsAPathThroughAGNB(t *testing.T) {
	initULCLOnSelf(t, true, twoPathRouting([]string{testGnb1, testAnchorUPF1}))
	applyToSelfWithin(t, allULCLUPFs())

	if _, ok := smfContext.UserPlaneInformation.UPNodes[testGnb1]; !ok {
		t.Fatal("test setup: expected the gNB to be a user plane node")
	}
	if smfContext.UeRoutingManager.HasPath(testULCLSupi) {
		t.Error("expected no path for a path that names a gNB as a UPF")
	}
}

// ulclTestUPI is a user plane of associated UPFs, one per address, for activating
// pre-configured paths outside a configured SMF.
func ulclTestUPI(addrs ...string) *UserPlaneInformation {
	upi := &UserPlaneInformation{UPNodes: make(map[string]*UPNode)}
	for _, addr := range addrs {
		upf := NewUPF(NewNodeID(addr), nil)
		upf.UPFStatus = AssociatedSetUpSuccess
		upi.UPNodes[addr] = &UPNode{Type: UPNODE_UPF, NodeID: upf.NodeID, UPF: upf}
	}
	return upi
}

// ulclTestSMContext is a session holding a PFCP context on each UPF of upi, as a session reaching
// activation has; supplied here so the fixture needs no SEID allocator.
func ulclTestSMContext(upi *UserPlaneInformation) *SMContext {
	smContext := NewSMContext(testULCLSupi, 5)
	for _, node := range upi.UPNodes {
		smContext.PFCPContext[node.UPF.NodeID.ResolveNodeIdToIp().String()] = &PFCPSessionContext{
			PDRs:      make(map[uint16]*PDR),
			NodeID:    node.UPF.NodeID,
			LocalSEID: 1,
		}
	}
	return smContext
}

// Activating a tunnel writes its PDRs into the tunnel's map: a pre-configured path node built
// without one took the SMF down at the first ULCL session.
func TestAPreConfiguredPathCanBeActivated(t *testing.T) {
	upi := ulclTestUPI(testBranchUPF, testAnchorUPF1)
	paths, err := NewUEPreConfigPaths(upi, testULCLSupi, []factory.Path{{UPF: []string{testBranchUPF, testAnchorUPF1}}})
	if err != nil {
		t.Fatalf("NewUEPreConfigPaths: %v", err)
	}
	dataPath := paths.DataPathPool.GetDefaultPath()

	if err := dataPath.ActivateUlDlTunnel(ulclTestSMContext(upi)); err != nil {
		t.Fatalf("ActivateUlDlTunnel: %v", err)
	}
	for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
		if len(node.UpLinkTunnel.PDR) == 0 || len(node.DownLinkTunnel.PDR) == 0 {
			t.Errorf("expected PDRs on both tunnels of the node on %s", node.UPF.NodeID.ResolveNodeIdToIp())
		}
	}
}

// Two sessions of one SUPI each get paths of their own: what activating and releasing one writes
// into its nodes and tunnels must not reach the other's, nor the paths later sessions are given.
func TestUERoutingGivesEachSessionItsOwnPaths(t *testing.T) {
	upi := ulclTestUPI(testBranchUPF, testAnchorUPF1, testAnchorUPF2)
	template, err := NewUEPreConfigPaths(upi, testULCLSupi, []factory.Path{
		{DestinationIP: "60.60.0.101", UPF: []string{testBranchUPF, testAnchorUPF1}},
		{DestinationIP: "60.60.0.103", UPF: []string{testBranchUPF, testAnchorUPF2}},
	})
	if err != nil {
		t.Fatalf("NewUEPreConfigPaths: %v", err)
	}
	mgr := NewUERoutingManager()
	mgr.AddPath(testULCLSupi, template)

	first, second := mgr.GetPath(testULCLSupi), mgr.GetPath(testULCLSupi)
	if first == nil || second == nil {
		t.Fatal("expected paths for the SUPI")
	}
	if first.PathIDGenerator == second.PathIDGenerator {
		t.Error("expected each session to have its own path ID generator")
	}
	for id, path := range template.DataPathPool {
		a, b := first.DataPathPool[id], second.DataPathPool[id]
		if a == nil || b == nil {
			t.Fatalf("expected path %d in both sessions' copies", id)
		}
		if a.Destination != path.Destination || a.IsDefaultPath != path.IsDefaultPath {
			t.Errorf("expected path %d's copy to keep its destination and default flag", id)
		}
		for an, bn, tn := a.FirstDPNode, b.FirstDPNode, path.FirstDPNode; tn != nil; an, bn, tn = an.Next(), bn.Next(), tn.Next() {
			if an == nil || bn == nil {
				t.Fatalf("expected path %d's copies to have the template's length", id)
			}
			if an == bn || an == tn || an.UpLinkTunnel == bn.UpLinkTunnel || an.DownLinkTunnel == bn.DownLinkTunnel {
				t.Errorf("expected path %d's copies to have nodes and tunnels of their own", id)
			}
			if an.UPF != tn.UPF || bn.UPF != tn.UPF {
				t.Errorf("expected path %d's copies to share the template's UPF records", id)
			}
		}
	}
	// The copy's generator knows the copied IDs as taken: a branch the session adds gets a new one.
	if next, err := first.PathIDGenerator.Allocate(); err != nil || first.DataPathPool[next] != nil {
		t.Errorf("expected a path ID not in the session's pool, got %d (err %v)", next, err)
	}

	firstDefault := first.DataPathPool.GetDefaultPath()
	smContext := ulclTestSMContext(upi)
	if err := firstDefault.ActivateUlDlTunnel(smContext); err != nil {
		t.Fatalf("ActivateUlDlTunnel: %v", err)
	}
	firstDefault.DeactivateTunnelAndPDR(smContext)

	for name, paths := range map[string]*UEPreConfigPaths{"second": second, "later": mgr.GetPath(testULCLSupi)} {
		def := paths.DataPathPool.GetDefaultPath()
		if def.FirstDPNode.Next() == nil {
			t.Errorf("expected the %s session's default path to keep its second node", name)
		}
		for node := def.FirstDPNode; node != nil; node = node.Next() {
			if node.UpLinkTunnel.PDR == nil || len(node.UpLinkTunnel.PDR) != 0 ||
				node.DownLinkTunnel.PDR == nil || len(node.DownLinkTunnel.PDR) != 0 {
				t.Errorf("expected the %s session's tunnels to be empty and ready to activate", name)
			}
		}
	}
}
