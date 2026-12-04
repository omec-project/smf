// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"net"
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/transaction"
)

// Every PFCP establishment failure reaches the create-failure handler -- a UPF that refused, a
// request that timed out, an adapter error, a verdict collected across several UPFs -- so that is
// where Lawful Interception hears of it. A PFCP send-error handler is not such a point: the native
// establishment path does not use one, so a record raised there would leave a tasked subject's
// failed establishment unreported, and one that failed after the anchor accepted with its
// establishment record and its trigger standing.
//
// The hook must run while the context exists: the record and the withdrawal both read the session,
// and the handler removes it.
func TestTheCreateFailureHandlerReportsTheFailedEstablishment(t *testing.T) {
	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{
		Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled}},
	}

	sm := smf_context.NewSMContext("imsi-262019876543210", 6)
	t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
	sm.SMContextState = smf_context.SmStatePfcpCreatePending

	var (
		calls         int
		presentAtCall bool
	)
	hook := liEstablishmentFailed
	liEstablishmentFailed = func(sc *smf_context.SMContext) {
		calls++
		presentAtCall = sc == sm && smf_context.GetSMContext(sm.Ref) != nil
	}
	t.Cleanup(func() { liEstablishmentFailed = hook })

	txn := transaction.NewTransaction(nil, nil, svcmsgtypes.PfcpSessCreateFailure)
	txn.Ctxt = sm
	// The failure notice to the AMF has nowhere to go here, so the handler reports an error; what
	// is asserted is the interception outcome, which is decided before that notice is sent.
	if err := HandleEvent(sm, SmEventPfcpSessCreateFailure, SmEventData{Txn: txn}); err != nil {
		t.Logf("the create-failure handler: %v", err)
	}

	if calls != 1 {
		t.Fatalf("the create-failure handler raised the LI hook %d times, want 1", calls)
	}
	if !presentAtCall {
		t.Error("the LI hook ran without the failed session's context in place; the record and the " +
			"withdrawal read it")
	}
	if smf_context.GetSMContext(sm.Ref) != nil {
		t.Error("the failed session's context was not removed: the test did not run the handler through")
	}
}

// An establishment the user plane accepted but whose Establishment Accept cannot be built is
// rejected and rolled back through the same path, so it raises the same hook: the anchor's accept
// may already have emitted its establishment record, and the CC trigger installed at the UPFs that
// accepted is withdrawn nowhere else.
func TestAnEstablishmentWhoseAcceptCannotBeBuiltReportsTheFailure(t *testing.T) {
	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{
		Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled}},
	}

	sm := smf_context.NewSMContext("imsi-262019876543211", 7)
	t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
	sm.SMContextState = smf_context.SmStateN1N2TransferPending

	// A user plane that accepted the session, and a pending decision whose GBR flow guarantees more
	// than its maximum, which the N2 setup refuses to build.
	node := smf_context.NewDataPathNode()
	node.UPF = &smf_context.UPF{N3Interfaces: []smf_context.UPFInterfaceInfo{
		{IPv4EndPointAddresses: []net.IP{net.ParseIP("192.0.2.10")}},
	}}
	node.UpLinkTunnel = &smf_context.GTPTunnel{TEID: 1}
	sm.SelectedPDUSessionType = nasMessage.PDUSessionTypeIPv4
	// An address the UPF allocated, so the context's removal has no SMF pool to return it to.
	sm.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP("198.51.100.12"), UpfProvided: true}
	sm.Snssai = models.NewSnssai(1)
	sm.ProtocolConfigurationOptions = &smf_context.ProtocolConfigurationOptions{}
	sm.Tunnel = &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{
		1: &smf_context.DataPath{IsDefaultPath: true, FirstDPNode: node},
	}}
	sm.SmPolicyData.Initialize()
	sessionRule := models.NewSessionRule("establishing-rule")
	sessionRule.SetAuthSessAmbr(*models.NewAmbr("50 Mbps", "50 Mbps"))
	defQos := models.NewAuthorizedDefaultQos()
	defQos.SetVar5qi(9)
	sessionRule.SetAuthDefQos(*defQos)
	flow := models.NewQosData("2")
	flow.SetVar5qi(1)
	flow.SetMaxbrDl("1 Mbps")
	flow.SetGbrDl("2 Mbps")
	decision := models.NewSmPolicyDecision()
	decision.SetSessRules(map[string]*models.SessionRule{"establishing-rule": sessionRule})
	decision.SetQosDecs(map[string]*models.QosData{"2": flow})
	sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&sm.SmPolicyData, decision)}

	var (
		calls         int
		presentAtCall bool
	)
	hook := liEstablishmentFailed
	liEstablishmentFailed = func(sc *smf_context.SMContext) {
		calls++
		presentAtCall = sc == sm && smf_context.GetSMContext(sm.Ref) != nil
	}
	t.Cleanup(func() { liEstablishmentFailed = hook })

	txn := transaction.NewTransaction(nil, nil, svcmsgtypes.N1N2MessageTransfer)
	txn.Ctxt = sm
	// As above, the Reject to the AMF has nowhere to go; the interception outcome is decided first.
	if err := HandleEvent(sm, SmEventPduSessN1N2Transfer, SmEventData{Txn: txn}); err != nil {
		t.Logf("the N1N2 transfer handler: %v", err)
	}

	if calls != 1 {
		t.Fatalf("the N1N2 transfer handler raised the LI hook %d times, want 1", calls)
	}
	if !presentAtCall {
		t.Error("the LI hook ran without the failed session's context in place; the record and the " +
			"withdrawal read it")
	}
	if smf_context.GetSMContext(sm.Ref) != nil {
		t.Error("the failed session's context was not removed: the handler did not reject the establishment")
	}
}
