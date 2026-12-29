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
	smContext.PFCPContext[fqdn].RemoteSEID = 7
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
	smContext.PFCPContext[fqdn].RemoteSEID = 0xBEEF
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))

	anchored, _, _ := smf_context.SessionsAnchoredOn(upf.NodeID, time.Now())
	if len(anchored) != 1 || anchored[0] != smContext {
		t.Fatalf("the sweep found %d sessions on the restarted node, want the one held on it", len(anchored))
	}
	if got := reissue(smContext, upf.NodeID); got != reissueSent {
		t.Fatalf("restoring the session gave outcome %d, want it sent", got)
	}

	if got := readPfcp(t, upfConn).MessageType(); got != message.MsgTypeSessionEstablishmentRequest {
		t.Errorf("the node received message type %d at its new address, want a session establishment", got)
	}
}

// A modification of a session whose UPF has moved goes out for the session held on it, and is awaited under
// the key its answer is counted off by. Looked up by the new address, it was never sent.
func TestAModificationFollowsAUPFThatMoved(t *testing.T) {
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	const fqdn = "upf.modified.test"
	smContext, nodeID := movedUpfSession(t, fqdn, "127.0.0.2", "127.0.0.1") // listenLoopback's
	t.Cleanup(udp.WaitForAllTransactions)
	smContext.PFCPContext[fqdn].RemoteSEID = 0xBEEF

	node := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode
	node.DownLinkTunnel.PDR["default"] = &smf_context.PDR{FAR: &smf_context.FAR{State: smf_context.RULE_UPDATE}}
	if pending := collectHoFARsForPFCPModify(smContext.Tunnel, &pfcpParam{}); len(pending) != 1 || !pending[fqdn] {
		t.Errorf("the modification is awaited under %v, want %s", pending, fqdn)
	}

	if err := pfcp_message.SendPfcpSessionModificationRequest(nodeID, smContext, nil, nil, nil, nil, nil, nil, nil, upfPort); err != nil {
		t.Fatalf("the modification was not sent: %v", err)
	}
	if got := readPfcp(t, upfConn); got.MessageType() != message.MsgTypeSessionModificationRequest || got.SEID() != 0xBEEF {
		t.Errorf("the UPF received a %s for SEID %#x, want a modification of the session it holds", got.MessageTypeName(), got.SEID())
	}
}

// sessionOnUPFs is a session established on associated UPFs at ips, on one path in that order.
func sessionOnUPFs(t *testing.T, ips ...string) *smf_context.SMContext {
	t.Helper()
	path := smf_context.NewDataPath()
	path.Activated, path.IsDefaultPath = true, true
	var last *smf_context.DataPathNode
	for _, ip := range ips {
		node := smf_context.NewDataPathNode()
		node.UPF = smf_context.NewUPF(smf_context.NewNodeID(ip), nil)
		t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(node.UPF.NodeID) })
		node.UPF.UPFStatus = smf_context.AssociatedSetUpSuccess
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
	return smContext
}

// The release of a session deletes it from every UPF of its path, not only the first.
func TestAReleaseDeletesTheSessionFromEveryUPFOfThePath(t *testing.T) {
	disableUpfAdapter(t)
	ips := []string{"10.0.3.51", "10.0.3.52"}
	smContext := sessionOnUPFs(t, ips...)

	releaseTunnel(smContext)
	for _, ip := range ips {
		if !smContext.HasPendingUPF(ip) {
			t.Errorf("no deletion is awaited from UPF[%s]", ip)
		}
	}
}
