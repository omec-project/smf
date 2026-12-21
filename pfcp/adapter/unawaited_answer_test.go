// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/adapter"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// Only the answer to the request a session waits on is its verdict. Restoration sends a session's
// user planes modifications nobody waits on, and one can be out while a policy update waits on its
// own in SmStatePfcpModify. Its refusal, taken for the policy update's, had the rules the update
// built taken back although the user plane might hold them; its acceptance ended the wait before
// the update was answered. Neither is queued, and the awaited request's answer still is.
func TestOnlyTheAwaitedModificationsAnswerIsItsVerdict(t *testing.T) {
	if factory.SmfConfig.Configuration == nil {
		off := false
		factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &off}}}
	}

	const ip = "1.1.1.23"
	nodeID := context.NewNodeID(ip)
	smContext := context.NewSMContext("imsi-100000000000123", 12)
	t.Cleanup(func() { context.RemoveSMContext(smContext.Ref) })
	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{FirstDPNode: &context.DataPathNode{UPF: &context.UPF{NodeID: *nodeID}}})
	localSEID := smContext.PFCPContext[ip].LocalSEID
	smContext.SMContextState = context.SmStatePfcpModify
	smContext.ResetPendingUPF(context.PendingUPF{ip: true})

	answer := func(cause uint8, seq uint32, awaited bool) {
		t.Helper()
		if err := adapter.HandlePfcpSessionModificationResponse(&udp.Message{
			RemoteAddr:  &net.UDPAddr{IP: net.ParseIP(ip), Port: 8805},
			PfcpMessage: message.NewSessionModificationResponse(0, 0, localSEID, seq, 0, ie.NewCause(cause)),
			EventData:   udp.PfcpEventData{LSEID: localSEID, Awaited: awaited},
		}); err != nil {
			t.Fatalf("the response was refused: %v", err)
		}
	}
	verdict := func() (context.PFCPSessionResponseStatus, bool) {
		select {
		case v := <-smContext.SBIPFCPCommunicationChan:
			return v, true
		case <-time.After(100 * time.Millisecond):
			return 0, false
		}
	}

	answer(ie.CauseRequestRejected, 1, false)
	if v, queued := verdict(); queued {
		t.Errorf("the refusal of a request nobody waits on was queued as the verdict %v", v)
	}
	answer(ie.CauseRequestAccepted, 2, false)
	if v, queued := verdict(); queued {
		t.Errorf("the acceptance of a request nobody waits on was queued as the verdict %v", v)
	}
	answer(ie.CauseRequestRejected, 3, true)
	if v, queued := verdict(); !queued || v != context.SessionUpdateFailed {
		t.Errorf("the awaited request's refusal gave the verdict %v (queued: %v), want SessionUpdateFailed", v, queued)
	}
	answer(ie.CauseRequestAccepted, 4, true)
	if v, queued := verdict(); !queued || v != context.SessionUpdateSuccess {
		t.Errorf("the awaited request's acceptance gave the verdict %v (queued: %v), want SessionUpdateSuccess", v, queued)
	}
}
