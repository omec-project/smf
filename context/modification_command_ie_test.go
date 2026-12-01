// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"bytes"
	"testing"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
	"go.uber.org/zap"
)

// A Modification Command carries the Authorized QoS flow descriptions IE only when there is a flow
// to describe. Built for an update that named no flow, it went out as 79 00 00 -- the IE with no
// content, which TS 24.501 subclause 9.11.4.12 does not allow -- and a UE discarded the Command
// without answering. Seen with an IMS call's repeated policy decision: 2e0600cb790000.
func TestAModificationCommandCarriesNoEmptyQosFlowDescriptions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update *qos.PolicyUpdate
	}{
		{name: "nothing changed", update: &qos.PolicyUpdate{}},
		{name: "only the session AMBR changed", update: &qos.PolicyUpdate{SessRuleUpdate: &qos.SessRulesUpdate{
			ActiveSessRule: &models.SessionRule{SessRuleId: "ims-1", AuthSessAmbr: models.NewAmbr("2 Mbps", "4 Mbps")},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm := &SMContext{PDUSessionID: 6, SubGsmLog: zap.NewNop().Sugar()}
			sm.SmPolicyUpdates = []*qos.PolicyUpdate{tc.update}

			encoded, err := BuildGSMPDUSessionModificationCommand(sm)
			if err != nil {
				t.Fatalf("BuildGSMPDUSessionModificationCommand: %v", err)
			}
			if bytes.Contains(encoded, []byte{0x79, 0x00, 0x00}) {
				t.Errorf("the Command carries an empty Authorized QoS flow descriptions IE: %x", encoded)
			}

			m := nas.NewMessage()
			if err := m.PlainNasDecode(&encoded); err != nil {
				t.Fatalf("the Command does not decode: %v (%x)", err, encoded)
			}
			cmd := m.PDUSessionModificationCommand
			if cmd == nil {
				t.Fatalf("decoded no Modification Command from %x", encoded)
			}
			if cmd.AuthorizedQosFlowDescriptions != nil {
				t.Errorf("the Command carries Authorized QoS flow descriptions of length %d, with no flow to describe",
					cmd.AuthorizedQosFlowDescriptions.GetLen())
			}
			if cmd.AuthorizedQosRules != nil {
				t.Errorf("the Command carries Authorized QoS rules of length %d, with no rule to describe",
					cmd.AuthorizedQosRules.GetLen())
			}
			if wantAmbr := tc.update.SessRuleUpdate != nil; (cmd.SessionAMBR != nil) != wantAmbr {
				t.Errorf("the Command carries a Session-AMBR: %v, want %v (%x)", cmd.SessionAMBR != nil, wantAmbr, encoded)
			}
		})
	}
}

// The Session-AMBR is optional in a Modification Command, so it is sent with its IEI (TS 24.501
// table 8.3.9.1.1). It was built as the establishment accept's mandatory IE, which has none, and the
// Command went out with its first optional IE unidentified.
func TestAModificationCommandIdentifiesItsSessionAmbr(t *testing.T) {
	sm := &SMContext{PDUSessionID: 6, SubGsmLog: zap.NewNop().Sugar()}
	sm.SmPolicyUpdates = []*qos.PolicyUpdate{{SessRuleUpdate: &qos.SessRulesUpdate{
		ActiveSessRule: &models.SessionRule{SessRuleId: "ims-1", AuthSessAmbr: models.NewAmbr("2 Mbps", "4 Mbps")},
	}}}

	encoded, err := BuildGSMPDUSessionModificationCommand(sm)
	if err != nil {
		t.Fatalf("BuildGSMPDUSessionModificationCommand: %v", err)
	}
	// The 5GSM header is four octets; the Session-AMBR is the only IE.
	if len(encoded) < 5 || encoded[4] != 0x2A {
		t.Fatalf("the Session-AMBR does not start with its IEI 0x2A: %x", encoded)
	}
}
