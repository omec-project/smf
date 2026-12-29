// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/factory"
)

func useMinimalConfig(t *testing.T) {
	t.Helper()
	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled},
	}}
}

// A UPF's sessions are recorded under the identity it is configured by. The address an FQDN resolves to can
// change under the DNS refresh, or go to another UPF, and named another entry then, or none.
func TestASessionIsFoundOnAUPFWhoseAddressMoved(t *testing.T) {
	const first, second, firstIP, secondIP = "upf.first.test", "upf.second.test", "10.81.0.1", "10.81.0.2"
	InsertDnsHostIp(first, net.ParseIP(firstIP))
	InsertDnsHostIp(second, net.ParseIP(secondIP))
	node, next := NewDataPathNode(), NewDataPathNode()
	node.UPF, next.UPF = &UPF{NodeID: *NewNodeID(first)}, &UPF{NodeID: *NewNodeID(second)}
	useMinimalConfig(t)
	node.AddNext(next)
	next.AddPrev(node)
	path := &DataPath{FirstDPNode: node}
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{}}
	smContext.AllocateLocalSEIDForDataPath(path)
	onFirst, _ := smContext.PFCPSessionOn(node.UPF.NodeID)
	onSecond, _ := smContext.PFCPSessionOn(next.UPF.NodeID)
	if onFirst == nil || onSecond == nil || onFirst == onSecond {
		t.Fatalf("the path's two UPFs have sessions %v and %v, want one each", onFirst, onSecond)
	}

	// The second takes over the first's address, which leaves both names at one.
	InsertDnsHostIp(second, net.ParseIP(firstIP))
	smContext.AllocateLocalSEIDForDataPath(path)

	if got, _ := smContext.PFCPSessionOn(node.UPF.NodeID); got != onFirst {
		t.Error("the first UPF's session is not found once its address is shared")
	}
	if got, _ := smContext.PFCPSessionOn(next.UPF.NodeID); got != onSecond || len(smContext.PFCPContext) != 2 {
		t.Errorf("the session is held on %v, want each UPF's as it was allocated", smContext.PFCPContext)
	}
	if key, ok := smContext.GetPFCPContextKeyByLocalSEID(onSecond.LocalSEID); !ok || key != next.UPF.NodeID.Key() {
		t.Errorf("an answer to the second UPF's session is counted off %q (%t)", key, ok)
	}

	pdr := &PDR{PDRID: 7}
	if err := smContext.PutPDRtoPFCPSession(next.UPF.NodeID, map[string]*PDR{"default": pdr}); err != nil || onSecond.PDRs[7] != pdr {
		t.Errorf("the PDR is not recorded in the second UPF's session: %v", err)
	}
	smContext.RemovePDRfromPFCPSession(next.UPF.NodeID, pdr)
	if len(onSecond.PDRs) != 0 {
		t.Error("the PDR is still recorded in the session after its removal")
	}
}

// A session stored by an earlier SMF, which keyed it by the UPF's address, is found on the UPF.
func TestAStoredSessionIsKeyedByItsUPF(t *testing.T) {
	const doc = `{"pfcpContext":{"10.81.0.3":{"nodeID":{"NodeIdValue":"dXBmLnN0b3JlZC50ZXN0","NodeIdType":2},"localSEID":"5","remoteSEID":"6"}}}`
	smContext := &SMContext{}
	if err := smContext.UnmarshalJSON([]byte(doc)); err != nil {
		t.Fatalf("reading the stored session: %v", err)
	}
	held, ok := smContext.PFCPSessionOn(*NewNodeID("upf.stored.test"))
	if !ok || held.LocalSEID != 5 || held.RemoteSEID != 6 {
		t.Errorf("the session found on its UPF is %+v (%t), want the stored one", held, ok)
	}
}

// An earlier SMF allocated a second session on a UPF whose address moved, and stored both. One is held on
// the UPF after a restore, the same one each time, and an answer to the other is not taken for an answer to it.
func TestOneOfTheSessionsStoredForAUPFIsHeld(t *testing.T) {
	const fqdn, oldIP, newIP = "upf.twice.test", "10.81.0.41", "10.81.0.42"
	earlier := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	later := earlier.Add(time.Hour)
	entry := func(local, remote string, acknowledgedAt time.Time) PFCPSessionContextInDB {
		return PFCPSessionContextInDB{NodeID: *NewNodeID(fqdn), LocalSEID: local, RemoteSEID: remote, AcknowledgedAtRecovery: acknowledgedAt}
	}

	// The session to hold has local SEID 5 and the other 6 in each.
	for name, stored := range map[string]PFCPContextInDB{
		"one never acknowledged":            {oldIP: entry("5", "50", earlier), newIP: entry("6", "0", time.Time{})},
		"one by an earlier incarnation":     {oldIP: entry("6", "60", earlier), newIP: entry("5", "50", later)},
		"one before incarnations were kept": {oldIP: entry("6", "60", time.Time{}), newIP: entry("5", "50", later)},
		"one chosen by an earlier restore":  {fqdn: entry("5", "0", time.Time{}), newIP: entry("6", "60", later)},
	} {
		t.Run(name, func(t *testing.T) {
			// Repeated, as the order a map is ranged in is not.
			for range 20 {
				// Reading a document rejects these when empty.
				profile := models.NFProfileDiscovery{NfType: models.NFTYPE_AMF, NfStatus: models.NFSTATUS_REGISTERED}
				smContext := &SMContext{
					AnType:             models.ACCESSTYPE__3_GPP_ACCESS,
					AMFProfile:         profile,
					SelectedPCFProfile: profile,
					DnnConfiguration:   models.DnnConfiguration{SscModes: models.SscModes{DefaultSscMode: models.SSCMODE_SSC_MODE_1}},
				}
				smContext.restorePFCPSessions(stored)
				requireHeld(t, smContext, *NewNodeID(fqdn), 5, 6)

				again := &SMContext{}
				if err := again.UnmarshalJSON(mapToByte(ToBsonM(smContext))); err != nil {
					t.Fatalf("reading the session stored again: %v", err)
				}
				requireHeld(t, again, *NewNodeID(fqdn), 5, 6)
			}
		})
	}
}

// requireHeld fails the test unless the session on nodeID is the one with local SEID held, and superseded
// is kept for the removal to find but is not indexed.
func requireHeld(t *testing.T, smContext *SMContext, nodeID NodeID, held, superseded uint64) {
	t.Helper()
	if got, ok := smContext.PFCPSessionOn(nodeID); !ok || got.LocalSEID != held {
		t.Fatalf("the session held on the UPF is %+v (%t), want local SEID %d", got, ok, held)
	}
	if key, ok := smContext.GetPFCPContextKeyByLocalSEID(held); !ok || key != nodeID.Key() {
		t.Fatalf("an answer to the session held is counted off %q (%t)", key, ok)
	}
	if key, ok := smContext.GetPFCPContextKeyByLocalSEID(superseded); ok {
		t.Fatalf("an answer to the superseded session is counted off %q", key)
	}
	if _, ok := smContext.RemoteSEIDByLocalSEID(superseded); !ok || len(smContext.PFCPContext) != 2 {
		t.Fatalf("the context holds %v, want both sessions, so that removing it finds each SEID", smContext.PFCPContext)
	}
}

// A node holding no session is what a teardown finds when the session never reached it. Removing a
// PDR from it must not panic.
func TestRemovePDRfromPFCPSessionWithNoSessionOnTheNode(t *testing.T) {
	smContext := &SMContext{PFCPContext: map[string]*PFCPSessionContext{}}

	if held, ok := smContext.PFCPSessionOn(*NewNodeID("10.81.0.9")); ok {
		t.Errorf("PFCPSessionOn found %v on a context with no sessions", held)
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

// An address one UPF gives up can be given to another. A session held on the first is not held on
// the second, whose restart is then nothing to it: its create is not failed for a leg it did not
// lose, and it is not listed to be restored or released.
func TestASessionIsNotHeldOnTheUPFThatTookOverItsAddress(t *testing.T) {
	const fqdn, recycled = "upf.newcomer.test", "10.81.0.31"
	InsertDnsHostIp(fqdn, net.ParseIP(recycled))
	restarted := *NewNodeID(fqdn)

	useMinimalConfig(t)

	smContext := NewSMContext("imsi-208930000000194", 1)
	t.Cleanup(func() { RemoveSMContext(smContext.Ref) })
	InsertDnsHostIp("upf.previous.test", net.ParseIP(recycled))
	smContext.addPFCPSession(&PFCPSessionContext{NodeID: *NewNodeID("upf.previous.test"), LocalSEID: 79, RemoteSEID: 80})

	if _, held := smContext.PFCPSessionOn(restarted); held {
		t.Error("the session is found held on the newcomer")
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
