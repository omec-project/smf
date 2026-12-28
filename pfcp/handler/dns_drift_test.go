// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// An FQDN UPF's address can change under the periodic DNS refresh (see ResolveNodeIdToIp) while the
// establishment request is in flight. If PendingUPF went by the address, the valid response would miss
// it, the batch would never drain, and the create FSM's blocking receive on SBIPFCPCommunicationChan
// would hang forever. It goes by the NodeID, which the response's local SEID leads to.
func TestEstablishmentResponseDrainsBatchAfterDnsAddressChanged(t *testing.T) {
	if factory.SmfConfig.Configuration == nil {
		factory.SmfConfig = factory.Config{
			Configuration: &factory.Configuration{
				KafkaInfo:        factory.KafkaInfo{EnableKafka: new(false)},
				EnableUpfAdapter: false,
			},
		}
	}

	const fqdn = "upf.dns-drift.test"
	const dispatchIP = "10.80.0.1"
	const refreshedIP = "10.80.0.2"

	context.InsertDnsHostIp(fqdn, net.ParseIP(dispatchIP))

	nodeID := context.NewNodeID(fqdn)
	smContext := context.NewSMContext("imsi-100000000000051", 10)
	smContext.SMContextState = context.SmStatePfcpCreatePending
	smContext.Tunnel = &context.UPTunnel{
		DataPathPool: context.DataPathPool{
			10: &context.DataPath{
				IsDefaultPath: true,
				FirstDPNode:   &context.DataPathNode{UPF: &context.UPF{NodeID: *nodeID}},
			},
		},
	}

	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{
		FirstDPNode: &context.DataPathNode{UPF: &context.UPF{NodeID: *nodeID}},
	})
	pfcpCtx, ok := smContext.PFCPSessionOn(*nodeID)
	if !ok {
		t.Fatal("no PFCP session was allocated on the UPF")
	}
	smContext.AddPendingUPF(nodeID.Key())
	localSEID := pfcpCtx.LocalSEID

	context.InsertDnsHostIp(fqdn, net.ParseIP(refreshedIP))
	if got := nodeID.ResolveNodeIdToIp().String(); got != refreshedIP {
		t.Fatalf("precondition: NodeID now resolves to %q, want the refreshed %q", got, refreshedIP)
	}

	seq := uint32(localSEID)
	pfcp_message.InsertPfcpTxn(seq, nodeID)
	rsp := message.NewSessionEstablishmentResponse(0, 0, localSEID, seq, 0,
		ie.NewCause(ie.CauseRequestAccepted),
		ie.NewNodeID(dispatchIP, "", ""),
		ie.NewRecoveryTimeStamp(time.Now()),
		ie.NewFSEID(0xBEEF, net.ParseIP(dispatchIP), nil),
	)

	HandlePfcpSessionEstablishmentResponse(&udp.Message{
		RemoteAddr:  &net.UDPAddr{IP: net.ParseIP(dispatchIP), Port: 8805},
		PfcpMessage: rsp,
	})

	select {
	case v := <-smContext.SBIPFCPCommunicationChan:
		if v != context.SessionEstablishSuccess {
			t.Fatalf("verdict = %v, want SessionEstablishSuccess", v)
		}
	default:
		t.Fatal("no verdict queued: the response missed PendingUPF after the DNS address changed, so the create would block forever")
	}
	if !smContext.PendingUPFIsEmpty() {
		t.Error("PendingUPF still holds the UPF after its accepted response; the entry was not drained by the stable key")
	}
}
