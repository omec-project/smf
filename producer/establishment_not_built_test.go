// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
	"go.uber.org/zap"
)

// establishingRuleID names the session rule of the establishing session.
const establishingRuleID = "establishing-rule"

// establishingSession is a session whose user plane has accepted it and whose N1N2 transfer is
// about to be built, with a pending decision that adds the given QoS flow.
func establishingSession(t *testing.T, flow *models.QosData) *smf_context.SMContext {
	t.Helper()

	node := smf_context.NewDataPathNode()
	node.UPF = &smf_context.UPF{N3Interfaces: []smf_context.UPFInterfaceInfo{
		{IPv4EndPointAddresses: []net.IP{net.ParseIP("192.0.2.10")}},
	}}
	node.UpLinkTunnel = &smf_context.GTPTunnel{TEID: 1}

	sm := &smf_context.SMContext{
		Supi:                         "imsi-208930000000002",
		PDUSessionID:                 1,
		SelectedPDUSessionType:       nasMessage.PDUSessionTypeIPv4,
		PDUAddress:                   &smf_context.UeIpAddr{Ip: net.ParseIP("198.51.100.12")},
		Snssai:                       models.NewSnssai(1),
		ProtocolConfigurationOptions: &smf_context.ProtocolConfigurationOptions{},
		Tunnel: &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{
			1: &smf_context.DataPath{IsDefaultPath: true, FirstDPNode: node},
		}},
		SubPduSessLog: zap.NewNop().Sugar(),
		SubGsmLog:     zap.NewNop().Sugar(),
		SubPfcpLog:    zap.NewNop().Sugar(),
		SubCtxLog:     zap.NewNop().Sugar(),
	}
	sm.SmPolicyData.Initialize()
	sessionRule := models.NewSessionRule(establishingRuleID)
	sessionRule.SetAuthSessAmbr(*models.NewAmbr("50 Mbps", "50 Mbps"))
	defQos := models.NewAuthorizedDefaultQos()
	defQos.SetVar5qi(9)
	sessionRule.SetAuthDefQos(*defQos)

	decision := models.NewSmPolicyDecision()
	decision.SetSessRules(map[string]*models.SessionRule{establishingRuleID: sessionRule})
	decision.SetQosDecs(map[string]*models.QosData{flow.GetQosId(): flow})
	sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&sm.SmPolicyData, decision)}
	return sm
}

func gbrFlow(maxbrDl, gbrDl string) *models.QosData {
	flow := models.NewQosData("2")
	flow.SetVar5qi(1)
	flow.SetMaxbrDl(maxbrDl)
	flow.SetGbrDl(gbrDl)
	return flow
}

// stubEstablishmentTransfer records what SendPduSessN1N2Transfer sends instead of sending it.
func stubEstablishmentTransfer(t *testing.T) *[]*models.N1N2MessageTransferRequest {
	t.Helper()
	original := sendEstablishmentTransfer
	t.Cleanup(func() { sendEstablishmentTransfer = original })

	var sent []*models.N1N2MessageTransferRequest
	sendEstablishmentTransfer = func(_ context.Context, _ *smf_context.SMContext,
		request *models.N1N2MessageTransferRequest,
	) (*models.N1N2MessageTransferRspData, error) {
		sent = append(sent, request)
		return models.NewN1N2MessageTransferRspData(models.N1N2MESSAGETRANSFERCAUSE_N1_N2_TRANSFER_INITIATED), nil
	}
	return &sent
}

// An Establishment Accept is not sent without the setup that asks the radio for the session. The
// setup's GBR validation refusing a flow used to be logged while the Accept went alone, and the
// pending decision was then committed as though the session had been established.
func TestAnEstablishmentWhoseSetupCannotBeBuiltSendsNothing(t *testing.T) {
	sent := stubEstablishmentTransfer(t)
	sm := establishingSession(t, gbrFlow("1 Mbps", "2 Mbps"))

	err := SendPduSessN1N2Transfer(sm, true)
	if !errors.Is(err, ErrEstablishmentNotBuilt) {
		t.Fatalf("SendPduSessN1N2Transfer returned %v, want %v", err, ErrEstablishmentNotBuilt)
	}
	if len(*sent) != 0 {
		t.Errorf("%d transfer(s) sent, want none: the Accept would reach the UE with no radio setup", len(*sent))
	}
	if len(sm.SmPolicyUpdates) != 1 {
		t.Errorf("%d update(s) pending, want the decision left for the rejection to discard", len(sm.SmPolicyUpdates))
	}
	if _, ok := sm.SmPolicyData.SmCtxtQosData.QosData["2"]; ok {
		t.Error("the decision was committed although nothing was sent")
	}
}

// The control: the same session with valid rates sends both halves in one transfer and commits.
func TestAnEstablishmentThatBuildsSendsAcceptAndSetupTogether(t *testing.T) {
	sent := stubEstablishmentTransfer(t)
	sm := establishingSession(t, gbrFlow("2 Mbps", "1 Mbps"))

	if err := SendPduSessN1N2Transfer(sm, true); err != nil {
		t.Fatalf("SendPduSessN1N2Transfer: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("%d transfer(s) sent, want 1", len(*sent))
	}
	request := (*sent)[0]
	if request.BinaryDataN1Message == nil || request.BinaryDataN2Information == nil {
		t.Errorf("transfer carries N1 %t and N2 %t, want both",
			request.BinaryDataN1Message != nil, request.BinaryDataN2Information != nil)
	}
	if _, ok := sm.SmPolicyData.SmCtxtQosData.QosData["2"]; !ok {
		t.Error("the delivered establishment's decision was not committed")
	}
}

// A delivered Reject does not establish the session, so its decision is discarded rather than
// committed.
func TestADeliveredRejectDoesNotCommitTheDecision(t *testing.T) {
	sent := stubEstablishmentTransfer(t)
	sm := establishingSession(t, gbrFlow("1 Mbps", "2 Mbps"))

	if err := SendPduSessN1N2Transfer(sm, false); err != nil {
		t.Fatalf("SendPduSessN1N2Transfer: %v", err)
	}
	if len(*sent) != 1 || (*sent)[0].BinaryDataN2Information != nil {
		t.Fatalf("sent %d transfer(s), want one Reject with no N2 setup", len(*sent))
	}
	if len(sm.SmPolicyUpdates) != 0 {
		t.Errorf("%d update(s) pending, want the decision discarded", len(sm.SmPolicyUpdates))
	}
	if _, ok := sm.SmPolicyData.SmCtxtQosData.QosData["2"]; ok {
		t.Error("the rejected establishment's decision was committed")
	}
}
