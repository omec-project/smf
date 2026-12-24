// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/util/idgenerator"
)

func TestGetInterfaceReturnsActualSliceElement(t *testing.T) {
	upf := &UPF{
		N3Interfaces: []UPFInterfaceInfo{{NetworkInstance: "internet"}},
		N9Interfaces: []UPFInterfaceInfo{{NetworkInstance: "core"}},
	}

	iface := upf.GetInterface(models.UPINTERFACETYPE_N3, "internet")
	if iface == nil {
		t.Fatal("expected interface match")
		return
	}
	iface.NetworkInstance = "changed"
	if upf.N3Interfaces[0].NetworkInstance != "changed" {
		t.Fatal("expected returned pointer to reference underlying slice element")
	}

	n9 := upf.GetInterface(models.UPINTERFACETYPE_N9, "core")
	if n9 == nil {
		t.Fatal("expected N9 interface match")
	}
}

// A negative precedence is out of a PDR's unsigned range. Converted, it wrapped to about 4 billion
// and put the rule last; left zero it is read as unset, and the tunnel build gives the PDR its default.
func TestAPccRuleWithANegativePrecedenceBuildsAPDRWithNone(t *testing.T) {
	upf := NewUPF(NewNodeID("10.0.0.2"), nil)
	upf.UPFStatus = AssociatedSetUpSuccess
	flow := models.FlowInformation{
		FlowDescription: new("permit out ip from any to assigned"), PackFiltId: new("1"),
	}

	for _, tc := range []struct {
		decided int32
		want    uint32
	}{{-5, 0}, {0, 0}, {7, 7}} {
		rule := &models.PccRule{
			PccRuleId: "app", FlowInfos: []models.FlowInformation{flow}, Precedence: new(tc.decided),
		}
		pdr, err := upf.BuildCreatePdrFromPccRule(rule)
		if err != nil {
			t.Fatalf("precedence %d: %v", tc.decided, err)
		}
		if pdr.Precedence != tc.want {
			t.Errorf("precedence %d built a PDR with %d, want %d", tc.decided, pdr.Precedence, tc.want)
		}
	}
}

// A rule's identifiers go back to the UPF's pools whether or not the UPF is associated: a session can be
// released, or a rule taken back, after the UPF's restart is noticed and before it re-associates, and
// nothing returns them later.
func TestAnUnassociatedUPFTakesItsIdentifiersBack(t *testing.T) {
	upf := NewUPF(NewNodeID("10.40.0.1"), nil)
	t.Cleanup(func() { RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = AssociatedSetUpSuccess
	pdr, err := upf.AddPDR()
	if err != nil {
		t.Fatalf("AddPDR: %v", err)
	}
	bar, err := upf.AddBAR()
	if err != nil {
		t.Fatalf("AddBAR: %v", err)
	}
	qer, err := upf.AddQER()
	if err != nil {
		t.Fatalf("AddQER: %v", err)
	}

	upf.UPFStatus = NotAssociated
	upf.RemovePDR(pdr)
	upf.RemoveFAR(pdr.FAR)
	upf.RemoveBAR(bar)
	upf.RemoveQER(qer)

	if upf.HoldsPDR(pdr.PDRID) {
		t.Errorf("PDR %d is still allocated", pdr.PDRID)
	}
	if upf.HoldsFAR(pdr.FAR.FARID) {
		t.Errorf("FAR %d is still allocated", pdr.FAR.FARID)
	}
	if upf.HoldsBAR(bar.BARID) {
		t.Errorf("BAR %d is still allocated", bar.BARID)
	}
	if upf.HoldsQER(qer.QERID) {
		t.Errorf("QER %d is still allocated", qer.QERID)
	}
}

// A rule removed a second time leaves its identifier to the rule that has it now. The release of a session
// removes its session QER once for each PDR carrying it, and another session can be given the identifier in
// between.
func TestARuleRemovedTwiceLeavesItsIdentifierToTheNextHolder(t *testing.T) {
	upf := NewUPF(NewNodeID("10.40.0.2"), nil)
	t.Cleanup(func() { RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = AssociatedSetUpSuccess
	// One identifier of each kind, so that the next holder is given the one just returned.
	upf.pdrIDGenerator = idgenerator.NewGenerator(1, 1)
	upf.farIDGenerator = idgenerator.NewGenerator(1, 1)
	upf.barIDGenerator = idgenerator.NewGenerator(1, 1)
	upf.qerIDGenerator = idgenerator.NewGenerator(1, 1)

	allocate := func() (*PDR, *BAR, *QER) {
		t.Helper()
		pdr, pdrErr := upf.AddPDR()
		bar, barErr := upf.AddBAR()
		qer, qerErr := upf.AddQER()
		if err := errors.Join(pdrErr, barErr, qerErr); err != nil {
			t.Fatalf("allocating the rules: %v", err)
		}
		return pdr, bar, qer
	}
	oldPDR, oldBAR, oldQER := allocate()
	remove := func() {
		upf.RemovePDR(oldPDR)
		upf.RemoveFAR(oldPDR.FAR)
		upf.RemoveBAR(oldBAR)
		upf.RemoveQER(oldQER)
	}
	remove()
	pdr, bar, qer := allocate()
	if pdr.PDRID != oldPDR.PDRID || pdr.FAR.FARID != oldPDR.FAR.FARID || bar.BARID != oldBAR.BARID || qer.QERID != oldQER.QERID {
		t.Fatal("precondition: the next holder was not given the identifiers returned")
	}

	remove()
	_, holdsBAR := upf.barPool.Load(bar.BARID)
	if !upf.HoldsPDR(pdr.PDRID) || !upf.HoldsFAR(pdr.FAR.FARID) || !holdsBAR || !upf.HoldsQER(qer.QERID) {
		t.Error("removing the old rules again took the next holder's out of the pools")
	}
	for kind, ids := range map[string]*idgenerator.IDGenerator{
		"PDR": upf.pdrIDGenerator, "FAR": upf.farIDGenerator, "BAR": upf.barIDGenerator, "QER": upf.qerIDGenerator,
	} {
		if id, err := ids.Allocate(); err == nil {
			t.Errorf("%s identifier %d can be given out again while the next holder has it", kind, id)
		}
	}
}

// Deactivating a path returns the identifiers of every node on it, past one that lacks a tunnel, as a node
// read back from the datastore can. It leaves the path linked, for releaseTunnel to delete each node's
// session.
func TestDeactivatingAPathReachesEveryNode(t *testing.T) {
	var nodes []*DataPathNode
	for _, ip := range []string{"10.40.0.11", "10.40.0.12", "10.40.0.13"} {
		upf := NewUPF(NewNodeID(ip), nil)
		t.Cleanup(func() { RemoveUPFNodeByNodeID(upf.NodeID) })
		upf.UPFStatus = AssociatedSetUpSuccess
		node := NewDataPathNode()
		node.UPF = upf
		pdr, err := upf.AddPDR()
		if err != nil {
			t.Fatalf("AddPDR: %v", err)
		}
		node.DownLinkTunnel.PDR["default"] = pdr
		if len(nodes) > 0 {
			nodes[len(nodes)-1].AddNext(node)
			node.AddPrev(nodes[len(nodes)-1])
		}
		nodes = append(nodes, node)
	}
	nodes[1].UpLinkTunnel = nil
	last := nodes[2]
	last.UpLinkTunnel.PDR["default"] = last.DownLinkTunnel.PDR["default"]
	last.DownLinkTunnel = nil

	(&DataPath{FirstDPNode: nodes[0]}).DeactivateTunnelAndPDR(&SMContext{})
	for i, node := range nodes {
		if pdrs, fars := countAllocated(node.UPF); pdrs != 0 || fars != 0 {
			t.Errorf("node %d still holds %d PDRs and %d FARs", i, pdrs, fars)
		}
	}
	if nodes[0].Next() != nodes[1] || nodes[1].Next() != last || last.Prev() != nodes[1] {
		t.Error("the path is no longer linked")
	}
}
