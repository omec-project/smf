// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept_test

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/lawfulintercept"
	"github.com/omec-project/smf/pfcp/handler"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const (
	nativeAnchorIP = "10.0.9.1"
	nativeBranchIP = "10.0.9.2"
)

// nativeSession is a CC target's session being established at the anchor and, on a second data
// path, at a branch UPF.
func nativeSession(t *testing.T) *context.SMContext {
	t.Helper()
	if factory.SmfConfig.Configuration == nil {
		off := false
		factory.SmfConfig.Configuration = &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &off}}
		t.Cleanup(func() { factory.SmfConfig.Configuration = nil })
	}

	sc := context.NewSMContext("imsi-262019876543210", 10)
	t.Cleanup(func() { context.RemoveSMContext(sc.Ref) })
	sc.Supi = "imsi-262019876543210"
	sc.SMContextState = context.SmStatePfcpCreatePending
	anchor := &context.DataPath{
		IsDefaultPath: true,
		Activated:     true,
		FirstDPNode:   &context.DataPathNode{UPF: &context.UPF{NodeID: *context.NewNodeID(nativeAnchorIP)}},
	}
	branch := &context.DataPath{
		Activated:   true,
		FirstDPNode: &context.DataPathNode{UPF: &context.UPF{NodeID: *context.NewNodeID(nativeBranchIP)}},
	}
	sc.Tunnel = &context.UPTunnel{DataPathPool: context.DataPathPool{1: anchor, 2: branch}}
	sc.AllocateLocalSEIDForDataPath(anchor)
	sc.AllocateLocalSEIDForDataPath(branch)

	return sc
}

// accept hands the native handler ip's acceptance of sc's establishment, assigning remoteSEID.
func accept(sc *context.SMContext, ip string, remoteSEID uint64) {
	nodeID := context.NewNodeID(ip)
	localSEID := sc.PFCPContext[ip].LocalSEID
	seq := uint32(localSEID)
	pfcp_message.InsertPfcpTxn(seq, nodeID)
	handler.HandlePfcpSessionEstablishmentResponse(&udp.Message{
		RemoteAddr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 8805},
		PfcpMessage: message.NewSessionEstablishmentResponse(0, 0, localSEID, seq, 0,
			ie.NewCause(ie.CauseRequestAccepted),
			ie.NewNodeID(ip, "", ""),
			ie.NewFSEID(remoteSEID, net.ParseIP(ip), nil)),
	})
}

func awaitActivation(t *testing.T, activations func(string) int, node string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for activations(node) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no trigger was installed at %s", node)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The native handler is where a CC target's session is triggered at a UPF once that UPF has
// accepted it: the trigger detects on the SEID the answer assigns, and the CC-POI duplicates the
// session's traffic only on it. A branch UPF whose answer follows the anchor's is triggered too,
// since it forwards the subject's traffic as well; triggering only at the anchor would leave what
// the branch forwards uncollected.
func TestTheNativeEstablishmentAnswerTriggersEachUPF(t *testing.T) {
	activations := lawfulintercept.TriggeringForTest(t, nativeAnchorIP, nativeBranchIP)
	sc := nativeSession(t)

	accept(sc, nativeAnchorIP, 0x71)
	awaitActivation(t, activations, nativeAnchorIP)

	accept(sc, nativeBranchIP, 0x72)
	awaitActivation(t, activations, nativeBranchIP)
}
