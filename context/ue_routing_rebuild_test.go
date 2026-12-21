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
