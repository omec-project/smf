// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"fmt"
	"net"
	"sync"
	"testing"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/adapter"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// The modification and deletion response handlers cannot take SMLock, so everything of the session
// they touch has to be safe against a party that holds it. Run under -race: the party here changes
// the session's state and adds PFCP contexts, as a transaction does, while late responses arrive.
func TestSessionResponsesAreRaceFreeAgainstALockHolder(t *testing.T) {
	if factory.SmfConfig.Configuration == nil {
		off := false
		factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &off}}}
	}

	dataPathTo := func(ip string) *context.DataPath {
		return &context.DataPath{FirstDPNode: &context.DataPathNode{UPF: &context.UPF{NodeID: *context.NewNodeID(ip)}}}
	}

	const ip = "10.83.0.1"
	smContext := context.NewSMContext("imsi-100000000000083", 12)
	t.Cleanup(func() { context.RemoveSMContext(smContext.Ref) })
	smContext.AllocateLocalSEIDForDataPath(dataPathTo(ip))
	localSEID := smContext.PFCPContext[ip].LocalSEID
	// Never answered, so the batch never empties and no verdict is queued with nobody reading it.
	smContext.ResetPendingUPF(context.PendingUPF{"10.83.255.255": true})

	const iterations = 100
	var wg sync.WaitGroup

	wg.Go(func() {
		for i := range iterations {
			smContext.SMLock.Lock()
			smContext.ChangeState(context.SmStatePfcpModify)
			// A fresh address each time: an address already held inserts nothing.
			smContext.AllocateLocalSEIDForDataPath(dataPathTo(fmt.Sprintf("10.83.1.%d", i+1)))
			smContext.ChangeState(context.SmStatePfcpRelease)
			smContext.SMLock.Unlock()
		}
	})

	wg.Go(func() {
		addr := &net.UDPAddr{IP: net.ParseIP(ip), Port: 8805}
		accepted := ie.NewCause(ie.CauseRequestAccepted)
		msg := &udp.Message{RemoteAddr: addr, PfcpMessage: message.NewSessionModificationResponse(0, 0, localSEID, 1, 0, accepted)}
		del := &udp.Message{RemoteAddr: addr, PfcpMessage: message.NewSessionDeletionResponse(0, 0, localSEID, 2, 0, accepted)}
		for range iterations {
			if err := adapter.HandlePfcpSessionModificationResponse(msg); err != nil {
				t.Errorf("modification response: %v", err)
			}
			if err := adapter.HandlePfcpSessionDeletionResponse(del); err != nil {
				t.Errorf("deletion response: %v", err)
			}
		}
	})

	wg.Wait()
}
