// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package ies_test

import (
	"net"
	"strings"
	"testing"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/ies"
	"github.com/wmnsk/go-pfcp/ie"
)

const n3 = "10.0.0.1"

// defaultPDR is the name the PDR of a tunnel without PCC rules has.
const defaultPDR = "default"

func createdPDR(pdrID uint16, teid uint32, addr string) *ie.IE {
	return ie.NewCreatedPDR(
		ie.NewPDRID(pdrID),
		ie.NewFTEID(0x01, teid, net.ParseIP(addr), nil, 0),
	)
}

func TestOneFTEIDAcrossTheCreatedPDRsIsAccepted(t *testing.T) {
	if err := ies.CheckOneFTEID([]*ie.IE{
		createdPDR(1, 0x31d, n3),
		createdPDR(2, 0x31d, n3),
		createdPDR(3, 0x31d, n3),
	}); err != nil {
		t.Errorf("three PDRs on one F-TEID reported as differing: %v", err)
	}
}

// What the measured fault looked like: two uplink PDRs, each given its own TEID by a UPF that
// ignores CHOOSE ID. The error names every PDR and TEID, so the log says which rule the RAN cannot
// reach rather than only that one exists.
func TestADifferentTEIDIsReportedWithEveryPDR(t *testing.T) {
	err := ies.CheckOneFTEID([]*ie.IE{
		createdPDR(5, 0x31d, n3),
		createdPDR(6, 0x31e, n3),
	})
	if err == nil {
		t.Fatal("two PDRs on TEIDs 0x31d and 0x31e were not reported")
	}
	for _, want := range []string{"PDR 5: TEID 0x31d", "PDR 6: TEID 0x31e", "CHOOSE ID"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

// An F-TEID is a TEID and an address, so the same TEID at another address is another tunnel.
func TestTheSameTEIDAtAnotherAddressIsReported(t *testing.T) {
	if err := ies.CheckOneFTEID([]*ie.IE{
		createdPDR(1, 0x31d, n3),
		createdPDR(2, 0x31d, "10.0.0.2"),
	}); err == nil {
		t.Error("one TEID at two addresses was not reported")
	}
}

// Downlink PDRs, and uplink PDRs the UPF was not asked to allocate for, come back without an
// F-TEID. They are not a second tunnel.
func TestACreatedPDRWithoutAnFTEIDIsNotCounted(t *testing.T) {
	if err := ies.CheckOneFTEID([]*ie.IE{
		createdPDR(1, 0x31d, n3),
		ie.NewCreatedPDR(ie.NewPDRID(2)),
		ie.NewCreatedPDR(ie.NewPDRID(3), ie.NewUEIPAddress(0x02, "10.250.0.7", "", 0, 0)),
		createdPDR(4, 0x31d, n3),
	}); err != nil {
		t.Errorf("Created PDRs without an F-TEID reported as differing: %v", err)
	}
	if err := ies.CheckOneFTEID(nil); err != nil {
		t.Errorf("a response with no Created PDR reported as differing: %v", err)
	}
}

// Every uplink PDR sent to a UPF shares one CHOOSE ID, so the UPF may return the group's F-TEID on
// the branch PDR alone. The default tunnel must take it, not keep a TEID the UPF never allocated.
func TestApplyCreatedFTEIDsOnlyBranchPDRCarriesGroupFTEID(t *testing.T) {
	nodeID := context.NewNodeID("1.1.1.60")
	defaultNode := &context.DataPathNode{
		UPF:          &context.UPF{NodeID: *nodeID},
		UpLinkTunnel: &context.GTPTunnel{PDR: map[string]*context.PDR{defaultPDR: {PDRID: 1}}},
	}
	branchNode := &context.DataPathNode{
		UPF:          &context.UPF{NodeID: *nodeID},
		UpLinkTunnel: &context.GTPTunnel{PDR: map[string]*context.PDR{"branch": {PDRID: 2}}},
	}
	pool := context.DataPathPool{
		10: &context.DataPath{IsDefaultPath: true, FirstDPNode: defaultNode},
		11: &context.DataPath{FirstDPNode: branchNode},
	}
	created := ies.CreatedFTEIDs([]*ie.IE{
		ie.NewCreatedPDR(ie.NewPDRID(2), ie.NewFTEID(0x01, 0x222, net.ParseIP("10.0.0.2"), nil, 0)),
	})

	advertised, err := ies.ApplyCreatedFTEIDs(pool, *nodeID, created)
	if err != nil {
		t.Fatal(err)
	}
	if defaultNode.UpLinkTunnel.TEID != 0x222 || branchNode.UpLinkTunnel.TEID != 0x222 {
		t.Errorf("TEIDs = %#x, %#x, want both 0x222", defaultNode.UpLinkTunnel.TEID, branchNode.UpLinkTunnel.TEID)
	}
	if !advertised.IPv4Address.Equal(net.ParseIP("10.0.0.2")) {
		t.Errorf("advertised address = %v, want 10.0.0.2", advertised.IPv4Address)
	}
}

// twoTunnelNode is a node of a UPF with one uplink and one downlink PDR, as a node that is not its
// path's anchor has: it receives the downlink over N9 and chooses that tunnel's F-TEID too.
func twoTunnelNode(nodeID *context.NodeID, ulPDRID, dlPDRID uint16) *context.DataPathNode {
	return &context.DataPathNode{
		UPF:            &context.UPF{NodeID: *nodeID},
		UpLinkTunnel:   &context.GTPTunnel{PDR: map[string]*context.PDR{defaultPDR: {PDRID: ulPDRID}}},
		DownLinkTunnel: &context.GTPTunnel{PDR: map[string]*context.PDR{defaultPDR: {PDRID: dlPDRID}}},
	}
}

// The F-TEID of a downlink PDR is the downlink tunnel's, not the uplink one's: an establishment
// response of a UPF that receives the downlink over N9 carries one of each.
func TestApplyCreatedFTEIDsRoutesADownlinkFTEIDToTheDownlinkTunnel(t *testing.T) {
	nodeID := context.NewNodeID("1.1.1.61")
	node := twoTunnelNode(nodeID, 1, 2)
	pool := context.DataPathPool{1: &context.DataPath{IsDefaultPath: true, FirstDPNode: node}}
	createdPDRs := []*ie.IE{createdPDR(1, 0x111, n3), createdPDR(2, 0x222, n3)}

	if _, err := ies.ApplyCreatedFTEIDs(pool, *nodeID, ies.CreatedFTEIDs(createdPDRs)); err != nil {
		t.Fatal(err)
	}
	if node.UpLinkTunnel.TEID != 0x111 || node.DownLinkTunnel.TEID != 0x222 {
		t.Errorf("TEIDs = uplink %#x, downlink %#x; want 0x111, 0x222", node.UpLinkTunnel.TEID, node.DownLinkTunnel.TEID)
	}
	if !node.DownLinkTunnel.IPv4Address.Equal(net.ParseIP(n3)) {
		t.Errorf("downlink address = %v, want %s", node.DownLinkTunnel.IPv4Address, n3)
	}

	// The check that the RAN is told the one uplink F-TEID does not count the downlink one.
	if err := ies.CheckOneFTEID(ies.UplinkCreatedPDRs(pool, *nodeID, createdPDRs)); err != nil {
		t.Errorf("expected the uplink F-TEIDs alone to be checked, got %v", err)
	}
}

// A modification response places only the F-TEIDs of PDRs a tunnel owns: one it cannot place
// would otherwise overwrite a tunnel whose F-TEID is in use.
func TestApplyModifiedFTEIDsPlacesOnlyOwnedPDRs(t *testing.T) {
	nodeID := context.NewNodeID("1.1.1.62")
	node := twoTunnelNode(nodeID, 1, 2)
	node.UpLinkTunnel.TEID = 0x100
	pool := context.DataPathPool{1: &context.DataPath{IsDefaultPath: true, FirstDPNode: node}}

	created := ies.CreatedFTEIDs([]*ie.IE{
		createdPDR(2, 0x222, n3),
		createdPDR(9, 0x999, n3),
		ie.NewCreatedPDR(ie.NewFTEID(0x01, 0x777, net.ParseIP(n3), nil, 0)),
	})

	if stored := ies.ApplyModifiedFTEIDs(pool, *nodeID, created); stored != 1 {
		t.Errorf("stored %d F-TEIDs, want 1", stored)
	}
	if node.DownLinkTunnel.TEID != 0x222 {
		t.Errorf("downlink TEID = %#x, want 0x222", node.DownLinkTunnel.TEID)
	}
	if node.UpLinkTunnel.TEID != 0x100 {
		t.Errorf("uplink TEID = %#x, want it left at 0x100", node.UpLinkTunnel.TEID)
	}
}
