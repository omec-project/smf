// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package udp

import (
	"net"
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// A restarted UPF numbers its requests from the start again. A new request carrying a sequence number
// its earlier incarnation used, inside the 15 s a response is kept, was taken for a retransmission
// and answered with the earlier response: a usage report that was never counted. Once the UPF
// re-associates, its requests are new.
func TestARestartedPeersRequestIsNotTakenForARetransmission(t *testing.T) {
	saved := GetServer()
	server := &PfcpServer{Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805}}
	SetServer(server)
	t.Cleanup(func() { SetServer(saved) })

	peer := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 9), Port: 8805}
	other := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 10), Port: 8805}
	request := message.NewSessionReportRequest(0, 0, 1, 42, 0, ie.NewReportType(0, 0, 1, 0))
	answered := func(addr *net.UDPAddr) *Transaction {
		tx := &Transaction{SequenceNumber: 42, TxType: SendingResponse, ConsumerAddr: addr.String(), EventChannel: make(chan EventType, 1)}
		if err := PutTransaction(tx); err != nil {
			t.Fatalf("PutTransaction: %v", err)
		}
		return tx
	}
	stale := answered(peer)
	kept := answered(other)

	if tx, err := findTransaction(server, request, peer); err != nil || tx != stale {
		t.Fatalf("precondition: the request is not taken for a retransmission (%v, %v)", tx, err)
	}

	ForgetResponsesTo(peer.IP)

	if tx, err := findTransaction(server, request, peer); err != nil || tx != nil {
		t.Errorf("after the peer restarted, its request is still matched to transaction %v (%v)", tx, err)
	}
	if tx, err := findTransaction(server, request, other); err != nil || tx != kept {
		t.Error("another peer's kept response was dropped with the restarted one's")
	}

	// The forgotten transaction ends later; it must not remove one that took its sequence number.
	fresh := answered(peer)
	if err := removeTransaction(stale); err == nil {
		t.Error("the forgotten transaction removed the one that replaced it")
	}
	if tx, err := findTransaction(server, request, peer); err != nil || tx != fresh {
		t.Error("the new request's response is no longer kept for its retransmissions")
	}
}
