// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/wmnsk/go-pfcp/message"
)

// A restarted UPF holds none of the session's rules, its URRs included. The re-establishment
// creates the URR the PDR names; a URR still marked created would be left out, and the UPF would
// refuse a PDR naming a URR it does not hold.
func TestARestoredSessionRecreatesItsURR(t *testing.T) {
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	upf := context.NewUPF(context.NewNodeID("127.0.0.1"), nil)
	t.Cleanup(func() { context.RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = context.AssociatedSetUpSuccess
	upf.Port = upfPort
	upf.RecoveryTimeStamp = context.RecoveryTimeStamp{RecoveryTimeStamp: time.Now()}
	upf.N3Interfaces = []context.UPFInterfaceInfo{{
		NetworkInstance:       "internet",
		IPv4EndPointAddresses: []net.IP{net.ParseIP("192.168.252.3")},
	}}

	smContext, pdrID, _ := sessionWithDataPath(t, "imsi-208930000000902", 1, upf)
	urr, err := upf.AddURR(10)
	if err != nil {
		t.Fatalf("AddURR: %v", err)
	}
	urr.VolumeThreshold = 1_000_000
	urr.State = context.RULE_CREATE // on the incarnation that is gone
	pdr := smContext.Tunnel.DataPathPool[1].FirstDPNode.UpLinkTunnel.PDR["default"]
	if pdr.PDRID != pdrID {
		t.Fatalf("fixture: the default PDR is %d, want %d", pdr.PDRID, pdrID)
	}
	pdr.URR = urr
	smContext.PFCPContext["127.0.0.1"].RemoteSEID = 0xBEEF

	if reissue(smContext, "127.0.0.1") != reissueSent {
		t.Fatal("the session was not re-issued")
	}

	establishment, ok := readPfcp(t, upfConn).(*message.SessionEstablishmentRequest)
	if !ok {
		t.Fatal("the restarted UPF was not sent an establishment")
	}
	if len(establishment.CreateURR) != 1 {
		t.Fatalf("the re-establishment carries %d Create URR, want the session's one", len(establishment.CreateURR))
	}
	if id, err := establishment.CreateURR[0].URRID(); err != nil || id != urr.URRID {
		t.Errorf("the re-establishment creates URR %d, want %d", id, urr.URRID)
	}
}
