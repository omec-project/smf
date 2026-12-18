// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
	"go.uber.org/zap"
)

// testSupi identifies the session these fixtures are about.
const testSupi = "imsi-208930000000001"

// SelectedSessionRule may legitimately return nil, and callers have to cope.
//
// A modification that adds a PCC rule without touching session rules leaves SessRuleUpdate nil,
// and the fallback to the committed active rule is itself nil on a session that never had one.
// Dereferencing that took the SMF down on a live cluster the first time an application function
// added two flows mid-session — which is the ordinary case, not an exotic one.
func TestSelectedSessionRuleIsNilWhenNothingSuppliesOne(t *testing.T) {
	smContext := &SMContext{
		SubCtxLog: zap.NewNop().Sugar(),
	}

	// A pending update that changes PCC rules but no session rule — exactly what an application
	// function adding a flow produces.
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{}}

	if got := smContext.SelectedSessionRule(); got != nil {
		t.Fatalf("SelectedSessionRule() = %+v, want nil: nothing in this context supplies one", got)
	}
}

// And when one is supplied, it is returned.
func TestSelectedSessionRuleReturnsTheCommittedRule(t *testing.T) {
	ambr := models.NewAmbr("50 Mbps", "50 Mbps")
	rule := models.NewSessionRule("rule-1")
	rule.SetAuthSessAmbr(*ambr)
	smContext := &SMContext{SubCtxLog: zap.NewNop().Sugar()}
	smContext.SmPolicyData.SmCtxtSessionRules.ActiveRule = rule

	got := smContext.SelectedSessionRule()
	if got == nil || got.GetSessRuleId() != "rule-1" {
		t.Fatalf("SelectedSessionRule() = %+v, want the committed rule", got)
	}
}

// The session QER is the one every PDR on the path carries, and the caller appends what this
// returns without looking. Handing back a nil QER with no error therefore does not avoid the
// failure, it moves it: the PFCP builders dereference each QER in the list, so the session dies
// later and somewhere that cannot say why.
func TestTheSessionQerIsRefusedRatherThanReturnedEmpty(t *testing.T) {
	node := &DataPathNode{UPF: &UPF{NodeID: *NewNodeID("10.0.0.1")}}

	// A session with a pending update but no session rule -- an update that changes PCC rules and
	// nothing else, which is what an application function adding a flow produces.
	smContext := &SMContext{
		Supi:      testSupi,
		SubCtxLog: zap.NewNop().Sugar(),
	}
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{}}

	qer, err := node.CreateSessRuleQer(smContext)
	if err == nil {
		t.Error("building the session QER with no session rule reported success")
	}

	if qer != nil {
		t.Errorf("CreateSessRuleQer() = %+v alongside its refusal; the caller appends what it gets", qer)
	}
}

// And with nothing pending at all, which is the state the user plane is rebuilt in when an
// undelivered modification is reverted.
func TestTheSessionQerIsRefusedWhenNothingIsPendingAndNothingIsCommitted(t *testing.T) {
	node := &DataPathNode{UPF: &UPF{NodeID: *NewNodeID("10.0.0.1")}}
	smContext := &SMContext{
		Supi:      testSupi,
		SubCtxLog: zap.NewNop().Sugar(),
	}

	qer, err := node.CreateSessRuleQer(smContext)
	if err == nil || qer != nil {
		t.Errorf("CreateSessRuleQer() = %+v, %v; want a refusal and no QER", qer, err)
	}
}

// The establishment accept carries the session AMBR, read from the active session rule. A session
// that reached this builder without one is a session whose user plane could not be built and whose
// failure was logged and carried on -- so refusing here is the last place that can say so, rather
// than dereferencing and dying in a builder that cannot.
func TestTheEstablishmentAcceptIsRefusedWithoutASessionRule(t *testing.T) {
	smContext := &SMContext{
		Supi:      testSupi,
		SubCtxLog: zap.NewNop().Sugar(),
	}
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{}}

	if _, err := BuildGSMPDUSessionEstablishmentAccept(smContext); err == nil {
		t.Error("the accept was built for a session with no active rule, so it carries no Session-AMBR and the builder read one that is not there")
	}
}

// The session QER marks with the default flow's QFI. An identifier that only narrows into one would
// mark the session's packets as another flow's.
func TestSessionQerRefusesADefaultFlowThatIsNotAQfi(t *testing.T) {
	for _, id := range []string{"257", "64", "0", "default"} {
		ctx := modifyingContext(t, nil)
		ctx.SmPolicyUpdates = nil
		ctx.SmPolicyData.SmCtxtQosData.QosData["1"].SetQosId(id)

		if qer, err := (&DataPathNode{UPF: qerCapableUPF()}).CreateSessRuleQer(ctx); err == nil {
			t.Errorf("default QoS data %q was given a session QER with QFI %d, want an error", id, qer.QFI.QFI)
		}
	}
}

// A PCC rule with no usable identifier would be left out of the Accept while the user plane and the radio
// are given its flow, so the session is not accepted, whether or not its other rules can be built.
func TestEstablishmentAcceptIsNotBuiltWithAnUnusableRuleIdentifier(t *testing.T) {
	for _, tc := range []struct {
		ruleIDs []string
		wantErr bool
	}{{[]string{"1"}, false}, {[]string{"default-rule"}, true}, {[]string{"1", "voice"}, true}} {
		ctx := modifyingContext(t, nil)
		ctx.Snssai = models.NewSnssai(1)
		ctx.PDUAddress = &UeIpAddr{}
		ctx.ProtocolConfigurationOptions = &ProtocolConfigurationOptions{}
		flowInfo := models.NewFlowInformation()
		flowInfo.SetPackFiltId("1")
		flowInfo.SetFlowDescription("permit out ip from any to assigned")
		pccRules := make(map[string]*models.PccRule)
		for _, ruleID := range tc.ruleIDs {
			pccRule := models.NewPccRule(ruleID)
			pccRule.SetRefQosData([]string{"1"})
			pccRule.SetFlowInfos([]models.FlowInformation{*flowInfo})
			pccRules[ruleID] = pccRule
		}

		decision := models.NewSmPolicyDecision()
		decision.SetPccRules(pccRules)
		decision.SetQosDecs(ctx.SmPolicyData.SmCtxtQosData.QosData)
		ctx.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&ctx.SmPolicyData, decision)}

		if _, err := BuildGSMPDUSessionEstablishmentAccept(ctx); (err != nil) != tc.wantErr {
			t.Errorf("PCC rules %v: error = %v, want one: %v", tc.ruleIDs, err, tc.wantErr)
		}
	}
}
