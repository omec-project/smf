// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/factory"
)

// An FQDN UPF's PFCPContext entry is keyed by the address it resolved to when the session was
// allocated. After the DNS refresh moves the address, a key built from a fresh resolution names no
// entry: indexing the map with it yields nil, and the PDR removal that releaseTunnel's deactivation
// performs dereferenced it.
func TestPFCPContextKeyForNodeSurvivesDnsAddressChange(t *testing.T) {
	const fqdn = "upf.key-for-node.test"
	InsertDnsHostIp(fqdn, net.ParseIP("10.81.0.1"))
	nodeID := NewNodeID(fqdn)

	// Built directly, as AllocateLocalSEIDForDataPath would key it: by the address the name resolved to
	// then, with the NodeID recorded.
	const allocatedKey = "10.81.0.1"
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{
		allocatedKey: {PDRs: make(map[uint16]*PDR), NodeID: *nodeID, LocalSEID: 5},
	}}
	pdr := &PDR{PDRID: 7}
	smContext.PFCPContext[allocatedKey].PDRs[pdr.PDRID] = pdr

	InsertDnsHostIp(fqdn, net.ParseIP("10.81.0.2"))

	if key, ok := smContext.PFCPContextKeyForNode(*nodeID); !ok || key != allocatedKey {
		t.Fatalf("PFCPContextKeyForNode = (%q, %t), want (%q, true)", key, ok, allocatedKey)
	}

	smContext.RemovePDRfromPFCPSession(*nodeID, pdr)
	if _, held := smContext.PFCPContext[allocatedKey].PDRs[pdr.PDRID]; held {
		t.Errorf("the PDR is still recorded in the session after its removal")
	}
}

// A node holding no session is what a teardown finds when the session never reached it. Removing a
// PDR from it must not panic.
func TestRemovePDRfromPFCPSessionWithNoSessionOnTheNode(t *testing.T) {
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{}}

	if key, ok := smContext.PFCPContextKeyForNode(*NewNodeID("10.81.0.9")); ok {
		t.Errorf("PFCPContextKeyForNode found %q on a context with no sessions", key)
	}
	smContext.RemovePDRfromPFCPSession(*NewNodeID("10.81.0.9"), &PDR{PDRID: 1})
}

// The verdict slot holds one. A second verdict must be dropped, not wait for room: the deletion
// response handlers call this where nothing is reading the slot.
func TestQueuePFCPVerdictNeverBlocks(t *testing.T) {
	smContext := &SMContext{SBIPFCPCommunicationChan: make(chan PFCPSessionResponseStatus, 1)}

	if !smContext.QueuePFCPVerdict(SessionReleaseSuccess) {
		t.Fatal("a verdict was not queued into an empty slot")
	}
	if smContext.QueuePFCPVerdict(SessionReleaseFailed) {
		t.Error("a second verdict was reported queued with the slot taken")
	}
	if got := <-smContext.SBIPFCPCommunicationChan; got != SessionReleaseSuccess {
		t.Errorf("the slot holds %v, want the first verdict", got)
	}
}

// A session moved to its node's new address is found there by every lookup, the SEID-keyed ones the
// response handlers use included. It does not displace the session of another node held under that address.
func TestMovePFCPContextRekeysEveryLookup(t *testing.T) {
	const fqdn, allocatedKey, movedKey, takenKey = "upf.move.test", "10.81.0.21", "10.81.0.22", "10.81.0.23"
	InsertDnsHostIp(fqdn, net.ParseIP(allocatedKey))
	nodeID, other := *NewNodeID(fqdn), *NewNodeID(takenKey)
	held := &PFCPSessionContext{NodeID: nodeID, LocalSEID: 77}
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{
		allocatedKey: held, takenKey: {NodeID: other, LocalSEID: 78},
	}}
	smContext.recordPFCPCtxRef(77, allocatedKey, nodeID)

	if smContext.MovePFCPContext(nodeID, takenKey) {
		t.Error("the session was moved over another node's")
	}
	if !smContext.MovePFCPContext(nodeID, movedKey) {
		t.Fatal("the session was not moved to a free address")
	}
	if smContext.PFCPContext[movedKey] != held || len(smContext.PFCPContext) != 2 {
		t.Errorf("the session's contexts are keyed by %v, want its own under %s", smContext.PFCPContext, movedKey)
	}
	if key, ok := smContext.GetPFCPContextKeyByLocalSEID(77); !ok || key != movedKey {
		t.Errorf("an answer to the session is matched to %q (%v), want %s", key, ok, movedKey)
	}
	if smContext.MovePFCPContext(*NewNodeID("10.81.0.24"), "10.81.0.24") {
		t.Error("a node the session is not held on is reported to hold it")
	}
}

// Activating a further path through a node whose address has moved uses the session held on it. A second
// entry, under the new address, left which of the two a lookup found to map order.
func TestActivatingAPathReusesTheSessionOfANodeThatMoved(t *testing.T) {
	const fqdn, allocatedKey, movedTo = "upf.reactivated.test", "10.81.0.51", "10.81.0.52"
	nodeID := *NewNodeID(fqdn)
	held := &PFCPSessionContext{NodeID: nodeID, LocalSEID: 91, RemoteSEID: 92, PDRs: map[uint16]*PDR{}}
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{allocatedKey: held}}
	InsertDnsHostIp(fqdn, net.ParseIP(movedTo))
	node := NewDataPathNode()
	node.UPF = &UPF{NodeID: nodeID}

	smContext.AllocateLocalSEIDForDataPath(&DataPath{FirstDPNode: node})
	if len(smContext.PFCPContext) != 1 || smContext.PFCPContext[allocatedKey] != held {
		t.Errorf("the session's contexts are %v, want only the one it had", smContext.PFCPContext)
	}
	if err := smContext.PutPDRtoPFCPSession(nodeID, map[string]*PDR{"default": {PDRID: 9}}); err != nil {
		t.Errorf("recording the new path's PDR: %v", err)
	}
	if held.PDRs[9] == nil {
		t.Error("the new path's PDR is not recorded in the session held on the node")
	}
}

// Only a session no UPF has acknowledged follows its UPF's address: the others are held where they are.
func TestOnlyAnUnacknowledgedSessionFollowsItsUPF(t *testing.T) {
	const fresh, established = "upf.fresh.test", "upf.established.test"
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{
		"10.81.0.61": {NodeID: *NewNodeID(fresh), LocalSEID: 93},
		"10.81.0.62": {NodeID: *NewNodeID(established), LocalSEID: 94, RemoteSEID: 95},
	}}
	InsertDnsHostIp(fresh, net.ParseIP("10.81.0.63"))
	InsertDnsHostIp(established, net.ParseIP("10.81.0.64"))

	if err := smContext.FollowMovedUPFs(); err != nil {
		t.Fatalf("following the UPFs: %v", err)
	}
	for nodeID, want := range map[string]string{fresh: "10.81.0.63", established: "10.81.0.62"} {
		if key, held := smContext.PFCPContextKeyForNode(*NewNodeID(nodeID)); !held || key != want {
			t.Errorf("the session on %s is held under %q (%t), want %s", nodeID, key, held, want)
		}
	}
}

// UPFs that took over each other's addresses are both followed. Two at one address are not: the create would
// send one's establishment to the other.
func TestFollowingUPFsThatShareAddresses(t *testing.T) {
	const first, second, firstIP, secondIP = "upf.first.test", "upf.second.test", "10.81.0.71", "10.81.0.72"
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{
		firstIP:  {NodeID: *NewNodeID(first), LocalSEID: 96},
		secondIP: {NodeID: *NewNodeID(second), LocalSEID: 97},
	}}
	InsertDnsHostIp(first, net.ParseIP(secondIP))
	InsertDnsHostIp(second, net.ParseIP(firstIP))
	if err := smContext.FollowMovedUPFs(); err != nil {
		t.Fatalf("following UPFs that swapped addresses: %v", err)
	}
	for seid, want := range map[uint64]string{96: secondIP, 97: firstIP} {
		key, _ := smContext.GetPFCPContextKeyByLocalSEID(seid)
		if key != want || smContext.PFCPContext[want].LocalSEID != seid {
			t.Errorf("session %d is indexed under %q, want it held and indexed under %s", seid, key, want)
		}
	}

	InsertDnsHostIp(first, net.ParseIP(firstIP))
	if err := smContext.FollowMovedUPFs(); err == nil {
		t.Error("two user planes at one address were followed to it")
	}
	if len(smContext.PFCPContext) != 2 {
		t.Errorf("the session's contexts are %v, want both kept for the rollback", smContext.PFCPContext)
	}
}

// An address one UPF gives up can be given to another. A session held on the first under that address is not
// held on the second, whose restart is then nothing to it: its create is not failed for a leg it did not
// lose, and it is not listed to be restored or released.
func TestASessionIsNotHeldOnTheUPFThatTookOverItsAddress(t *testing.T) {
	const fqdn, recycled = "upf.newcomer.test", "10.81.0.31"
	InsertDnsHostIp(fqdn, net.ParseIP(recycled))
	restarted := *NewNodeID(fqdn)

	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled},
	}}

	smContext := NewSMContext("imsi-208930000000194", 1)
	t.Cleanup(func() { RemoveSMContext(smContext.Ref) })
	smContext.PFCPContext[recycled] = &PFCPSessionContext{NodeID: *NewNodeID("upf.previous.test"), LocalSEID: 79, RemoteSEID: 80}

	if key, held := smContext.PFCPContextKeyForNode(restarted); held {
		t.Errorf("the session is found held on the newcomer, under %s", key)
	}
	if anchored, _, _ := SessionsAnchoredOn(restarted, time.Now()); len(anchored) != 0 {
		t.Errorf("the sweep lists %d session(s) on the newcomer, want none", len(anchored))
	}

	smContext.BeginCreate()
	if _, _, establishing := SessionsAnchoredOn(restarted, time.Now()); establishing != 0 {
		t.Errorf("the sweep counts %d create(s) in flight on the newcomer, want none", establishing)
	}
	if got := smContext.FinishCreate(SessionEstablishSuccess); got != SessionEstablishSuccess {
		t.Errorf("the create finished as %v after the newcomer's restart, want the success it was", got)
	}
}
