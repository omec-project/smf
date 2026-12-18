// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// answeredBefore keeps a response to request 42 from the UPF at nodeIP, as the server keeps one to
// answer the request's retransmissions, and reports whether it is still kept.
func answeredBefore(t *testing.T, nodeIP string) func() bool {
	t.Helper()
	saved := udp.GetServer()
	server := &udp.PfcpServer{Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805}}
	udp.SetServer(server)
	t.Cleanup(func() { udp.SetServer(saved) })

	tx := &udp.Transaction{
		SequenceNumber: 42, TxType: udp.SendingResponse, ConsumerAddr: at(nodeIP).String(),
		EventChannel: make(chan udp.EventType, 1),
	}
	if err := udp.PutTransaction(tx); err != nil {
		t.Fatalf("PutTransaction: %v", err)
	}
	return func() bool {
		txTable, ok := server.ConsumerTable.Load(at(nodeIP).String())
		if !ok {
			return false
		}
		_, kept := txTable.Load(42)
		return kept
	}
}

// A UPF found to have restarted numbers its requests from the start again: the responses kept for
// its earlier incarnation's requests are dropped, on both association paths, so that a new request
// reusing a sequence number is handled rather than answered with an old response. A UPF that has not
// restarted keeps them.
func TestARestartedUPFsKeptResponsesAreForgotten(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nodeIP    string
		restarted bool
		associate func(nodeIP string, recovery time.Time)
	}{
		{"setup request", "10.43.0.1", true, func(nodeIP string, recovery time.Time) {
			HandlePfcpAssociationSetupRequest(&udp.Message{
				RemoteAddr: at(nodeIP),
				PfcpMessage: message.NewAssociationSetupRequest(1,
					ie.NewNodeID(nodeIP, "", ""), ie.NewRecoveryTimeStamp(recovery)),
			})
		}},
		{"setup response", "10.43.0.2", true, func(nodeIP string, recovery time.Time) {
			pfcp_message.InsertPfcpTxn(78, context.NewNodeID(nodeIP))
			HandlePfcpAssociationSetupResponse(&udp.Message{
				RemoteAddr: at(nodeIP),
				PfcpMessage: message.NewAssociationSetupResponse(78,
					ie.NewCause(ie.CauseRequestAccepted), ie.NewNodeID(nodeIP, "", ""),
					ie.NewRecoveryTimeStamp(recovery)),
			})
		}},
		{"not restarted", "10.43.0.3", false, func(nodeIP string, recovery time.Time) {
			HandlePfcpAssociationSetupRequest(&udp.Message{
				RemoteAddr: at(nodeIP),
				PfcpMessage: message.NewAssociationSetupRequest(1,
					ie.NewNodeID(nodeIP, "", ""), ie.NewRecoveryTimeStamp(recovery)),
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured()
			restartsObserved(t)
			held := time.Now().Add(-time.Hour).Truncate(time.Second)
			upfHolding(t, tc.nodeIP, held)
			kept := answeredBefore(t, tc.nodeIP)

			recovery := held
			if tc.restarted {
				recovery = time.Now()
			}
			tc.associate(tc.nodeIP, recovery)

			if kept() == tc.restarted {
				t.Errorf("the response kept for the UPF's earlier request is still kept: %v, want %v", kept(), !tc.restarted)
			}
		})
	}
}
