// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"net"
	"strings"
	"testing"

	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/transaction"
)

// createOnMovedUPF runs the create of a session allocated on an FQDN UPF at allocatedIP, which is at movedIP
// by then. No PFCP server runs, so a create that is sent fails there and is answered.
func createOnMovedUPF(t *testing.T, fqdn, allocatedIP, movedIP string, setup func(*smf_context.SMContext)) (*smf_context.SMContext, error) {
	t.Helper()
	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{
		Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled}},
	}

	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(allocatedIP))
	node := smf_context.NewDataPathNode()
	node.UPF = &smf_context.UPF{NodeID: *smf_context.NewNodeID(fqdn)}
	path := smf_context.NewDataPath()
	path.FirstDPNode, path.Activated, path.IsDefaultPath = node, true, true

	sm := smf_context.NewSMContext("imsi-208930000000196", 1)
	t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
	sm.Tunnel = smf_context.NewUPTunnel()
	sm.Tunnel.AddDataPath(path)
	sm.AllocateLocalSEIDForDataPath(path)
	sm.SMContextState = smf_context.SmStatePfcpCreatePending
	setup(sm)
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))

	txn := transaction.NewTransaction(nil, nil, svcmsgtypes.PfcpSessCreate)
	txn.Ctxt = sm
	_, err := HandleStatePfcpCreatePendingEventPfcpSessCreate(SmEventPfcpSessCreate, &SmEventData{Txn: txn})
	return sm, err
}

// An FQDN UPF's address can move between the session's allocation and its create. The create goes to the
// address the UPF has now: the old one can be another UPF's.
func TestACreateFollowsAUPFThatMoved(t *testing.T) {
	const fqdn, movedIP = "upf.create-moved.test", "10.0.3.62"
	sm, err := createOnMovedUPF(t, fqdn, "10.0.3.61", movedIP, func(*smf_context.SMContext) {})
	if err == nil {
		t.Fatal("the create succeeded with no PFCP server running")
	}
	// The establishment is sent to the key the session is held under.
	if key, held := sm.PFCPContextKeyForNode(*smf_context.NewNodeID(fqdn)); !held || key != movedIP {
		t.Errorf("the create was sent to %q (%t), want the UPF's new address %s", key, held, movedIP)
	}
}

// Moved to the address of another of the session's user planes, the UPF cannot be told from it. The create
// fails with nothing sent, rather than go to the old address.
func TestACreateFailsWhenItsUPFMovedOntoAnother(t *testing.T) {
	const movedIP = "10.0.3.72"
	sm, err := createOnMovedUPF(t, "upf.create-collided.test", "10.0.3.71", movedIP, func(sm *smf_context.SMContext) {
		sm.PFCPContext[movedIP] = &smf_context.PFCPSessionContext{NodeID: *smf_context.NewNodeID(movedIP), LocalSEID: 98}
	})
	if err == nil {
		t.Fatal("the create succeeded with two of its user planes at one address")
	}
	// Every request that is sent, or fails to be, is answered on this channel.
	if len(sm.SBIPFCPCommunicationChan) != 0 || !sm.PendingUPFIsEmpty() || !strings.Contains(err.Error(), movedIP) {
		t.Errorf("the create failed with %q, want it to fail on the shared address with nothing sent", err)
	}
}
