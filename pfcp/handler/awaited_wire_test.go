// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler_test

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/handler"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// startSmfSocket runs the SMF's PFCP socket on a free loopback port, dispatching modification
// responses to the handler, and puts back what it replaced when the test ends.
func startSmfSocket(t *testing.T) {
	t.Helper()
	self := context.SMF_Self()
	cpNodeID, pfcpPort := self.CPNodeID, self.PFCPPort
	prevServer, prevStartTime := udp.GetServer(), udp.GetServerStartTime()
	var started *udp.PfcpServer
	t.Cleanup(func() {
		udp.WaitForAllTransactions()
		if started != nil {
			started.Conn.Close()
			<-started.Done
		}
		udp.SetServer(prevServer)
		udp.SetServerStartTime(prevStartTime)
		self.CPNodeID, self.PFCPPort = cpNodeID, pfcpPort
	})
	dispatch := func(msg *udp.Message) {
		if msg.PfcpMessage.MessageType() == message.MsgTypeSessionModificationResponse {
			handler.HandlePfcpSessionModificationResponse(msg)
		}
	}
	// Not port 0: the server matches responses against the address it was configured with.
	for range 5 {
		free, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("reserving a port for the SMF: %v", err)
		}
		port := free.LocalAddr().(*net.UDPAddr).Port
		free.Close()
		self.CPNodeID = *context.NewNodeID("127.0.0.1")
		self.PFCPPort = port
		udp.Run(dispatch)
		if server := udp.GetServer(); server != prevServer && server != nil && server.Conn != nil {
			started = server
			return
		}
	}
	t.Fatal("the SMF's PFCP socket did not start")
}

// refuseNextModification reads one Session Modification Request at upf and refuses it, under the
// sequence number and to the SEID it came with.
func refuseNextModification(t *testing.T, upf *net.UDPConn, smfSEID uint64) {
	t.Helper()
	if err := upf.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("setting a read deadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, from, err := upf.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the user plane received no request: %v", err)
	}
	req, err := message.Parse(buf[:n])
	if err != nil || req.MessageType() != message.MsgTypeSessionModificationRequest {
		t.Fatalf("the user plane received %v (%v), want a Session Modification Request", req, err)
	}
	rsp, err := message.NewSessionModificationResponse(0, 0, smfSEID, req.Sequence(), 0,
		ie.NewCause(ie.CauseRequestRejected)).Marshal()
	if err != nil {
		t.Fatalf("building the refusal: %v", err)
	}
	if _, err := upf.WriteToUDP(rsp, from); err != nil {
		t.Fatalf("sending the refusal: %v", err)
	}
}

// Through the wire: the refusal of a modification sent without waiting -- as restoration sends a
// session's other user planes -- is not the verdict of the one the session waits on, and the refusal
// of the awaited one is. The request's own event data, which the UDP layer hands its response, is
// what tells them apart.
func TestOnlyTheAwaitedRequestsRefusalReachesTheWaiter(t *testing.T) {
	if factory.SmfConfig.Configuration == nil {
		off := false
		factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &off}}}
	}
	startSmfSocket(t)
	upf, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listening as the user plane: %v", err)
	}
	t.Cleanup(func() { _ = upf.Close() })
	upfPort := uint16(upf.LocalAddr().(*net.UDPAddr).Port)

	nodeID := context.NewNodeID("127.0.0.1")
	smContext := context.NewSMContext("imsi-100000000000124", 13)
	t.Cleanup(func() {
		udp.WaitForAllTransactions()
		context.RemoveSMContext(smContext.Ref)
	})
	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{FirstDPNode: &context.DataPathNode{UPF: &context.UPF{NodeID: *nodeID}}})
	pfcpContext := smContext.PFCPContext["127.0.0.1"]
	pfcpContext.RemoteSEID = 0xbeef
	smContext.SMContextState = context.SmStatePfcpModify
	smContext.ResetPendingUPF(context.PendingUPF{"127.0.0.1": true})

	verdict := func() (context.PFCPSessionResponseStatus, bool) {
		select {
		case v := <-smContext.SBIPFCPCommunicationChan:
			return v, true
		case <-time.After(300 * time.Millisecond):
			return 0, false
		}
	}

	if err := pfcp_message.SendPfcpSessionModificationRequest(*nodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, nil, nil, upfPort); err != nil {
		t.Fatalf("sending the unawaited request: %v", err)
	}
	refuseNextModification(t, upf, pfcpContext.LocalSEID)
	if v, queued := verdict(); queued {
		t.Errorf("the refusal of a request nobody waits on was queued as the verdict %v", v)
	}

	if err := pfcp_message.SendAwaitedPfcpSessionModificationRequest(*nodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, nil, nil, upfPort); err != nil {
		t.Fatalf("sending the awaited request: %v", err)
	}
	refuseNextModification(t, upf, pfcpContext.LocalSEID)
	if v, queued := verdict(); !queued || v != context.SessionUpdateFailed {
		t.Errorf("the awaited request's refusal gave the verdict %v (queued: %v), want SessionUpdateFailed", v, queued)
	}
}
