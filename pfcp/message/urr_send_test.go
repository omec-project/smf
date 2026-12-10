// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package message_test

import (
	"net"
	"testing"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"go.uber.org/zap"
)

// The URRs a request creates are the ones the UPF will report against. Each send records them for
// the session, with the rating group to bill; a report for a URR the session has no record of is
// not counted.
func TestASentURRsReportsAreCounted(t *testing.T) {
	const upNodeIDStr, seid = "127.0.0.1", 4242
	initTestSmfConfig()
	upNodeID := context.NodeID{NodeIdType: context.NodeIdTypeIpv4Address, NodeIdValue: net.ParseIP(upNodeIDStr).To4()}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(upNodeIDStr), Port: 0})
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	setTestServer(t, &udp.PfcpServer{Conn: conn})
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)

	for name, send := range map[string]func(*context.SMContext, []*context.PDR) error{
		"establishment": func(sm *context.SMContext, pdrs []*context.PDR) error {
			return message.SendPfcpSessionEstablishmentRequest(upNodeID, sm, upNodeIDStr, pdrs, nil, nil, nil, port)
		},
		"modification": func(sm *context.SMContext, pdrs []*context.PDR) error {
			return message.SendPfcpSessionModificationRequest(upNodeID, sm, pdrs, nil, nil, nil, nil, nil, nil, nil, nil, port)
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := zap.NewNop().Sugar()
			smContext := &context.SMContext{
				PFCPContext:   map[string]*context.PFCPSessionContext{upNodeIDStr: {NodeID: upNodeID, LocalSEID: seid, RemoteSEID: 1}},
				SubPduSessLog: log, SubPfcpLog: log,
			}
			urr := &context.URR{URRID: 3, RatingGroup: 10, VolumeThreshold: 1}
			pdr := &context.PDR{PDRID: 1, URR: urr}

			if err := send(smContext, []*context.PDR{pdr}); err != nil {
				t.Fatalf("send: %v", err)
			}

			got := smContext.AcceptUsage(seid, []context.UsageReport{{URRID: 3, URSEQN: 0}})
			if len(got) != 1 || got[0].RatingGroup != 10 {
				t.Errorf("the sent URR's report was counted as %+v, want rating group 10", got)
			}
		})
	}
}
