// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
)

// Once each UPF of a path has returned its F-TEIDs, the FARs between them that went out naming a
// TEID of 0 are updated on their UPFs: the uplink on the UPF before the anchor, the downlink on the
// anchor, which buffered until then.
func TestCollectN9UpdatesPointsTheFARsBetweenUPFsAtTheirFTEIDs(t *testing.T) {
	disableUpfAdapter(t)
	smContext, _, _ := ulclActivatableSession(t)
	defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
	branch, anchor := defaultPath.FirstDPNode, defaultPath.FirstDPNode.Next()

	// The establishment responses: the anchor's uplink F-TEID, the branch's downlink one.
	anchor.UpLinkTunnel.TEID, anchor.UpLinkTunnel.IPv4Address = 0x5555, net.ParseIP("198.51.100.32")
	branch.DownLinkTunnel.TEID, branch.DownLinkTunnel.IPv4Address = 0x6666, net.ParseIP("198.51.100.31")

	updates := collectN9Updates(smContext, activatedPaths(smContext.Tunnel.DataPathPool))

	if len(updates) != 2 {
		t.Fatalf("expected an update for each UPF, got %d", len(updates))
	}
	ulFAR := branch.UpLinkTunnel.PDR["default"].FAR
	if ohc := ulFAR.ForwardingParameters.OuterHeaderCreation; ohc.Teid != 0x5555 || ulFAR.State != context.RULE_UPDATE {
		t.Errorf("expected the branch's uplink FAR updated to the anchor's TEID, got %#x state %v", ohc.Teid, ulFAR.State)
	}
	dlFAR := anchor.DownLinkTunnel.PDR["default"].FAR
	if ohc := dlFAR.ForwardingParameters.OuterHeaderCreation; ohc.Teid != 0x6666 || !dlFAR.ApplyAction.Forw ||
		dlFAR.ApplyAction.Buff {
		t.Errorf("expected the anchor's downlink FAR to forward to the branch's TEID, got %#x %+v", ohc.Teid, dlFAR.ApplyAction)
	}
	if update := updates[branch.GetNodeIP()]; update == nil || len(update.fars) != 1 || update.fars[0] != ulFAR {
		t.Errorf("expected the branch's update to carry its uplink FAR")
	}

	// Nothing changed since: nothing to send again.
	for _, fars := range []*context.FAR{ulFAR, dlFAR} {
		fars.State = context.RULE_CREATE
	}
	if again := collectN9Updates(smContext, activatedPaths(smContext.Tunnel.DataPathPool)); len(again) != 0 {
		t.Errorf("expected no update once the FARs are current, got %d", len(again))
	}
}

// A session whose paths have a single UPF has no FAR between UPFs, and its create sends nothing.
func TestUpdateN9FARsSendsNothingForASingleUPF(t *testing.T) {
	smContext := ulclTestSession(context.DataPathPool{
		1: ulclTestPath("default", true, true, ulclTestUPF("192.0.2.41")),
	})

	if err := UpdateN9FARs(smContext); err != nil {
		t.Fatal(err)
	}
	if smContext.N9UpdateOwed.Load() {
		t.Error("expected no update owed")
	}
}

// The procedure takes the session's SMLock: a step does not run while a handler or producer holds
// it, and runs once it is released.
func TestTheULCLStepWaitsForTheSessionLock(t *testing.T) {
	self := context.SMF_Self()
	saved := self.ULCLSupport
	self.ULCLSupport = true
	t.Cleanup(func() { self.ULCLSupport = saved })

	smContext := ulclTestSession(context.DataPathPool{
		1: ulclTestPath("default", true, true, ulclTestUPF("192.0.2.51"), ulclTestUPF("192.0.2.52")),
	})
	bpMGR := smContext.BPManager

	smContext.SMLock.Lock()
	ULCLOnModificationResponse(smContext, context.NodeID{}, true, true, nil)
	time.Sleep(50 * time.Millisecond)
	status := bpMGR.BPStatus
	smContext.SMLock.Unlock()
	if status != context.UnInitialized {
		t.Fatalf("expected the step to wait for SMLock, got status %v", status)
	}

	// The session has nothing to add, so the step ends the procedure.
	deadline := time.Now().Add(2 * time.Second)
	for {
		smContext.SMLock.Lock()
		status = bpMGR.BPStatus
		smContext.SMLock.Unlock()
		if status == context.InitializedFail || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if status != context.InitializedFail {
		t.Errorf("expected the step to run once SMLock was released, got status %v", status)
	}
}
