// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"
	"time"

	smf_context "github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/message"
)

// movedUpfSession is a session established on an FQDN UPF at allocatedIP, which is now at movedIP.
func movedUpfSession(t *testing.T, fqdn, allocatedIP, movedIP string) (*smf_context.SMContext, smf_context.NodeID) {
	t.Helper()
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(allocatedIP))
	nodeID := *smf_context.NewNodeID(fqdn)
	upf := smf_context.NewUPF(&nodeID, nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(nodeID) })
	upf.UPFStatus = smf_context.AssociatedSetUpSuccess

	node := smf_context.NewDataPathNode()
	node.UPF = upf
	path := smf_context.NewDataPath()
	path.FirstDPNode, path.Activated, path.IsDefaultPath = node, true, true

	smContext := smf_context.NewSMContext("imsi-208930000000191", 1)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	smContext.Tunnel = smf_context.NewUPTunnel()
	smContext.Tunnel.AddDataPath(path)
	smContext.AllocateLocalSEIDForDataPath(path)
	smContext.PFCPContext[allocatedIP].RemoteSEID = 7
	smContext.SMContextState = smf_context.SmStateActive

	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))
	return smContext, nodeID
}

// An FQDN UPF can come back from a restart at another address. Its sessions are found by the node they are
// held on, and re-established at the address it has now: looked up by that address alone, they were not
// found, or were counted as re-issued with nothing sent.
func TestASessionIsRestoredOnAUPFThatRestartedAtAnotherAddress(t *testing.T) {
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	const fqdn, allocatedIP, movedIP = "upf.moved.test", "127.0.0.2", "127.0.0.1" // listenLoopback's
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(allocatedIP))
	upf := smf_context.NewUPF(smf_context.NewNodeID(fqdn), nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = smf_context.AssociatedSetUpSuccess
	upf.Port = upfPort
	smContext, _, _ := sessionWithDataPath(t, "imsi-208930000000192", 1, upf)
	smContext.PFCPContext[allocatedIP].RemoteSEID = 0xBEEF
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))

	anchored, _, _ := smf_context.SessionsAnchoredOn(upf.NodeID, time.Now())
	if len(anchored) != 1 || anchored[0] != smContext {
		t.Fatalf("the sweep found %d sessions on the restarted node, want the one held on it", len(anchored))
	}
	if got := reissue(smContext, upf.NodeID, movedIP); got != reissueSent {
		t.Fatalf("restoring the session gave outcome %d, want it sent", got)
	}

	if got := readPfcp(t, upfConn).MessageType(); got != message.MsgTypeSessionEstablishmentRequest {
		t.Errorf("the node received message type %d at its new address, want a session establishment", got)
	}
	if smContext.PFCPContext[movedIP] == nil || smContext.PFCPContext[allocatedIP] != nil {
		t.Error("the session is not held under the node's new address alone")
	}
}

// The session is not moved while an answer is awaited, since that is counted off PendingUPF by the key it
// was sent under, nor onto another of its user planes. It is not re-established then either.
func TestASessionThatCannotBeMovedIsNotReissued(t *testing.T) {
	const allocatedIP, movedIP = "10.0.3.11", "10.0.3.12"
	for _, tc := range []struct {
		name  string
		setup func(*smf_context.SMContext)
		want  reissueOutcome
	}{
		{"modification awaited", func(sm *smf_context.SMContext) { sm.SMContextState = smf_context.SmStatePfcpModify }, reissueDeferred},
		{"policy exchange out", func(sm *smf_context.SMContext) { sm.RuleExchangeOut = true }, reissueDeferred},
		{"revert owed", func(sm *smf_context.SMContext) { sm.RevertOwed.Store(true) }, reissueDeferred},
		{"address taken", func(sm *smf_context.SMContext) {
			sm.PFCPContext[movedIP] = &smf_context.PFCPSessionContext{NodeID: *smf_context.NewNodeID(movedIP), RemoteSEID: 8}
		}, reissueUnsettled},
		{"being released", func(sm *smf_context.SMContext) { sm.NwReleasePending = true }, reissueSkipped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disableUpfAdapter(t)
			smContext, nodeID := movedUpfSession(t, "upf.unmoved.test", allocatedIP, movedIP)
			tc.setup(smContext)

			if got := reissue(smContext, nodeID, movedIP); got != tc.want {
				t.Errorf("restoring the session gave outcome %d, want %d", got, tc.want)
			}
			if held := smContext.PFCPContext[allocatedIP]; held == nil || held.RemoteSEID != 7 {
				t.Error("the session is no longer held as it was")
			}
		})
	}
}

// A session no longer held on the node is left alone, though another of its user planes is held under the
// address the node has now: that one's session is live, and is neither re-established nor taken for the
// node's answer.
func TestASessionNoLongerOnTheNodeLeavesTheOneAtItsAddressAlone(t *testing.T) {
	const allocatedIP, movedIP = "10.0.3.21", "10.0.3.22"
	for name, other := range map[string]string{"another FQDN": "upf.other.test", "an address": movedIP} {
		t.Run(name, func(t *testing.T) {
			disableUpfAdapter(t)
			smContext, nodeID := movedUpfSession(t, "upf.left.test", allocatedIP, movedIP)
			live := &smf_context.PFCPSessionContext{NodeID: *smf_context.NewNodeID(other), RemoteSEID: 8}
			delete(smContext.PFCPContext, allocatedIP)
			smContext.PFCPContext[movedIP] = live

			if got := reissue(smContext, nodeID, movedIP); got != reissueSkipped {
				t.Errorf("restoring the session gave outcome %d, want it skipped", got)
			}
			if live.RemoteSEID != 8 || live.ClearedByRestoration {
				t.Error("the other user plane's live session was cleared to be re-established")
			}
			if got := outcomeOf(smContext, nodeID); got != waveGone {
				t.Errorf("the session's outcome on the node is %d, want it gone", got)
			}
		})
	}
}

// A session that cannot be moved, since another of its user planes is held under the node's new address, is
// released by the run without a PFCP deletion: its old SEID could name a live session at that address.
func TestASessionThatCannotBeMovedIsReleasedWithoutADeletion(t *testing.T) {
	restoreQuickly(t)
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	const fqdn, allocatedIP, movedIP = "upf.collided.test", "127.0.0.2", "127.0.0.1" // listenLoopback's
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(allocatedIP))
	upf := smf_context.NewUPF(smf_context.NewNodeID(fqdn), nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = smf_context.AssociatedSetUpSuccess
	upf.Port = upfPort
	smContext, _, _ := sessionWithDataPath(t, "imsi-208930000000193", 1, upf)
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.IPv4(10, 60, 0, 9), UpfProvided: true}
	smContext.Tunnel.DataPathPool[1].FirstDPNode.DownLinkTunnel = &smf_context.GTPTunnel{PDR: map[string]*smf_context.PDR{}}
	smContext.PFCPContext[allocatedIP].RemoteSEID = 0xBEEF
	smContext.PFCPContext[movedIP] = &smf_context.PFCPSessionContext{
		NodeID: *smf_context.NewNodeID("upf.other-collided.test"), LocalSEID: 4322, RemoteSEID: 0xCAFE,
	}
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))

	restoreSessions(upf.NodeID, movedIP, &restorationRun{})

	if smf_context.GetSMContextInPool(smContext.Ref) != nil {
		t.Error("the run left a session in the pool with no user plane")
	}
	if err := upfConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("setting a read deadline: %v", err)
	}
	buf := make([]byte, 4096)
	if n, _, err := upfConn.ReadFromUDP(buf); err == nil {
		msg, parseErr := message.Parse(buf[:n])
		if parseErr != nil {
			t.Fatalf("parsing what was sent to the node's new address: %v", parseErr)
		}
		t.Errorf("a %s for SEID %#x was sent to the node's new address, want nothing", msg.MessageTypeName(), msg.SEID())
	}
}

// The log says which of the two a deferred session waits for.
func TestADeferredSessionsLogNamesWhatItWaitsFor(t *testing.T) {
	smContext := &smf_context.SMContext{}
	exchange := deferredFor(smContext)
	smContext.RevertOwed.Store(true)
	if revert := deferredFor(smContext); revert == exchange {
		t.Errorf("a revert that is owed is logged as %q, like any other exchange", revert)
	}
}

// sessionOnUPFs is a session established on associated UPFs at ips, on one path in that order.
func sessionOnUPFs(t *testing.T, ips ...string) (*smf_context.SMContext, []*smf_context.UPF) {
	t.Helper()
	path := smf_context.NewDataPath()
	path.Activated, path.IsDefaultPath = true, true
	upfs := make([]*smf_context.UPF, 0, len(ips))
	var last *smf_context.DataPathNode
	for _, ip := range ips {
		node := smf_context.NewDataPathNode()
		node.UPF = smf_context.NewUPF(smf_context.NewNodeID(ip), nil)
		t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(node.UPF.NodeID) })
		node.UPF.UPFStatus = smf_context.AssociatedSetUpSuccess
		upfs = append(upfs, node.UPF)
		if last == nil {
			path.FirstDPNode = node
		} else {
			last.AddNext(node)
			node.AddPrev(last)
		}
		last = node
	}
	smContext := smf_context.NewSMContext("imsi-208930000000195", 1)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	smContext.Tunnel = smf_context.NewUPTunnel()
	smContext.Tunnel.AddDataPath(path)
	smContext.AllocateLocalSEIDForDataPath(path)
	for _, ip := range ips {
		smContext.PFCPContext[ip].RemoteSEID = 7
	}
	return smContext, upfs
}

// The release of a session deletes it from every UPF of its path, not only the first.
func TestAReleaseDeletesTheSessionFromEveryUPFOfThePath(t *testing.T) {
	disableUpfAdapter(t)
	ips := []string{"10.0.3.51", "10.0.3.52"}
	smContext, _ := sessionOnUPFs(t, ips...)

	releaseTunnel(smContext)
	for _, ip := range ips {
		if !smContext.HasPendingUPF(ip) {
			t.Errorf("no deletion is awaited from UPF[%s]", ip)
		}
	}
}

// A session a restarted UPF would not take back is deleted from the UPFs that still hold it, and not from
// the restarted one: the SEID it had there can be another session's.
func TestAnUnrestorableSessionIsDeletedFromTheUPFsThatHoldIt(t *testing.T) {
	disableUpfAdapter(t)
	const restartedIP, holderIP = "10.0.3.53", "10.0.3.54"
	smContext, upfs := sessionOnUPFs(t, restartedIP, holderIP)
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.IPv4(10, 60, 0, 11), UpfProvided: true}
	started := time.Now().Add(-time.Hour)
	for i, upf := range upfs {
		upf.RecoveryTimeStamp.RecoveryTimeStamp = started
		smContext.PFCPContext[[]string{restartedIP, holderIP}[i]].AcknowledgedAtRecovery = started
	}
	upfs[0].RecoveryTimeStamp.RecoveryTimeStamp = time.Now()

	if _, err := markReleasedAndBuild(smContext, nil); err != nil {
		t.Logf("building the Release Command: %v", err)
	}
	if !smContext.HasPendingUPF(holderIP) {
		t.Error("the UPF that still holds the session was sent no deletion")
	}
	if smContext.HasPendingUPF(restartedIP) {
		t.Error("the restarted UPF was sent a deletion for the SEID it had before")
	}
}

// A modification of a session whose UPF has moved goes out for the session held on it, and is awaited under
// the key its answer is counted off by. Looked up by the new address, it was never sent.
func TestAModificationFollowsAUPFThatMoved(t *testing.T) {
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	const allocatedIP, movedIP = "127.0.0.2", "127.0.0.1" // listenLoopback's
	smContext, nodeID := movedUpfSession(t, "upf.modified.test", allocatedIP, movedIP)
	t.Cleanup(udp.WaitForAllTransactions)
	smContext.PFCPContext[allocatedIP].RemoteSEID = 0xBEEF

	node := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode
	node.DownLinkTunnel.PDR["default"] = &smf_context.PDR{FAR: &smf_context.FAR{State: smf_context.RULE_UPDATE}}
	if pending := collectHoFARsForPFCPModify(smContext, &pfcpParam{}); len(pending) != 1 || !pending[allocatedIP] {
		t.Errorf("the modification is awaited under %v, want %s", pending, allocatedIP)
	}

	if err := pfcp_message.SendPfcpSessionModificationRequest(nodeID, smContext, nil, nil, nil, nil, nil, nil, nil, upfPort); err != nil {
		t.Fatalf("the modification was not sent: %v", err)
	}
	if got := readPfcp(t, upfConn); got.MessageType() != message.MsgTypeSessionModificationRequest || got.SEID() != 0xBEEF {
		t.Errorf("the UPF received a %s for SEID %#x, want a modification of the session it holds", got.MessageTypeName(), got.SEID())
	}
}
