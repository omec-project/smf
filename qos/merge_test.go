// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"encoding/json"
	"testing"

	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
)

// Names and rates the tests below share.
const (
	mergeQosID  = "1"
	mergeRuleID = "rule-1"
	mergeSessID = "sess-1"
	rate10      = "10 Mbps"
	rate20      = "20 Mbps"
)

// committedForMerge is a session with one dynamic PCC rule, its QoS data and an active session rule,
// all fully provisioned, as a PCF installs them.
func committedForMerge(t *testing.T) *SmCtxtPolicyData {
	t.Helper()

	qosData := models.NewQosData(mergeQosID)
	qosData.SetVar5qi(1)
	qosData.SetArp(*models.NewArp(*openapi.NewNullableInt32(openapi.PtrInt32(5)),
		models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE))
	qosData.SetMaxbrUl(rate10)
	qosData.SetMaxbrDl(rate10)
	qosData.SetGbrUl(rate10)
	qosData.SetGbrDl(rate10)

	rule := models.NewPccRule(mergeRuleID)
	rule.SetPrecedence(100)
	rule.SetRefQosData([]string{mergeQosID})
	flow := models.NewFlowInformation()
	flow.SetFlowDescription("permit out ip from 10.0.0.1 to assigned")
	rule.SetFlowInfos([]models.FlowInformation{*flow})

	defQos := models.NewAuthorizedDefaultQos()
	defQos.SetVar5qi(9)
	defQos.SetArp(*models.NewArp(*openapi.NewNullableInt32(openapi.PtrInt32(8)),
		models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE))
	sessRule := models.NewSessionRule(mergeSessID)
	sessRule.SetAuthSessAmbr(*models.NewAmbr(rate10, rate10))
	sessRule.SetAuthDefQos(*defQos)

	var committed SmCtxtPolicyData
	committed.Initialize()
	committed.SmCtxtQosData.QosData[mergeQosID] = roundTripJSON(t, qosData)
	committed.SmCtxtPccRules.PccRules[mergeRuleID] = roundTripJSON(t, rule)
	committed.SmCtxtSessionRules.SessionRules[mergeSessID] = roundTripJSON(t, sessRule)
	committed.SmCtxtSessionRules.ActiveRule = committed.SmCtxtSessionRules.SessionRules[mergeSessID]
	committed.SmCtxtSessionRules.ActiveRuleName = mergeSessID

	return &committed
}

// roundTripJSON is v as the SMF holds it once received from the wire.
func roundTripJSON[T any](t *testing.T, v *T) *T {
	t.Helper()

	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out := new(T)
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

// decisionFromWire decodes a decision as the PCF sends it, so that what it leaves out is left out.
func decisionFromWire(t *testing.T, raw string) *models.SmPolicyDecision {
	t.Helper()

	decision := &models.SmPolicyDecision{}
	if err := json.Unmarshal([]byte(raw), decision); err != nil {
		t.Fatal(err)
	}
	return decision
}

// A QoS data decision that carries only the rate it changes modifies that rate, and the rest of the
// flow stays as provisioned (TS 29.512 clause 4.2.6.2.1, NOTE 3). Read as the whole entry, the
// modification lost the flow's 5QI, ARP and other rates, in the command and on the record.
func TestAPartialQosDataModificationKeepsWhatItLeavesOut(t *testing.T) {
	committed := committedForMerge(t)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`","maxbrDl":"`+rate20+`"}}}`))

	modified := update.QosFlowUpdate.GetModified()[mergeQosID]
	if modified == nil {
		t.Fatal("a changed rate does not read as a modification")
	}
	for _, flow := range []*models.QosData{modified, nil} {
		if flow == nil {
			if err := CommitSmPolicyDecision(committed, update); err != nil {
				t.Fatal(err)
			}
			flow = committed.SmCtxtQosData.QosData[mergeQosID]
		}
		if flow.GetMaxbrDl() != rate20 {
			t.Errorf("maxbrDl = %q, want the modified %q", flow.GetMaxbrDl(), rate20)
		}
		if flow.GetVar5qi() != 1 || flow.Arp.GetPriorityLevel() != 5 || flow.GetMaxbrUl() != rate10 || flow.GetGbrDl() != rate10 {
			t.Errorf("the attributes the decision leaves out are lost: %s", QosDataString(flow))
		}
	}
}

// Repeating an entry with only its identifier changes nothing.
func TestAnEntryThatSuppliesNothingChangesNothing(t *testing.T) {
	committed := committedForMerge(t)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`"}},`+
			`"pccRules":{"`+mergeRuleID+`":{"pccRuleId":"`+mergeRuleID+`"}},`+
			`"sessRules":{"`+mergeSessID+`":{"sessRuleId":"`+mergeSessID+`"}}}`))

	if !update.ChangesNothing() {
		t.Error("entries that supply no attribute read as changes")
	}
}

// A removable attribute set to null is removed (TS 29.501 clause 5.3.8.2), which is a change; left
// out, it stays.
func TestNullRemovesAnAttribute(t *testing.T) {
	committed := committedForMerge(t)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`","gbrDl":null}}}`))

	modified := update.QosFlowUpdate.GetModified()[mergeQosID]
	if modified == nil {
		t.Fatal("removing the downlink GBR does not read as a modification")
	}
	if modified.GetGbrDl() != "" || modified.GetGbrUl() != rate10 {
		t.Errorf("gbrDl %q, gbrUl %q: want the downlink GBR removed and the uplink one kept",
			modified.GetGbrDl(), modified.GetGbrUl())
	}
}

// A PCC rule modification that carries only a new precedence keeps the rule's flows and QoS data
// (TS 29.512 clause 4.2.6.2.1).
func TestAPartialPccRuleModificationKeepsWhatItLeavesOut(t *testing.T) {
	committed := committedForMerge(t)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"pccRules":{"`+mergeRuleID+`":{"pccRuleId":"`+mergeRuleID+`","precedence":50}}}`))

	rule := update.PccRuleUpdate.GetModPccRuleUpdate()[mergeRuleID]
	if rule == nil {
		t.Fatal("a new precedence does not read as a modification")
	}
	if rule.GetPrecedence() != 50 || len(rule.GetFlowInfos()) != 1 || len(rule.GetRefQosData()) != 1 {
		t.Errorf("modified rule %s: want precedence 50 with its flow and QoS data kept", PccRuleString(rule))
	}
}

// A session rule modification that carries only the Session-AMBR keeps the authorized default QoS
// (TS 29.512 clause 4.2.6.3.1), and one that carries part of the authorized default QoS keeps the
// rest of it (TS 29.512 clause 4.2.6.3.3). The UE is told the rule in force from the update, and the
// default QoS flow is built from it.
func TestAPartialSessionRuleModificationKeepsWhatItLeavesOut(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		ambr       string
		var5qi     int32
	}{
		{"the Session-AMBR alone", `"authSessAmbr":{"uplink":"` + rate20 + `","downlink":"` + rate20 + `"}`, rate20, 9},
		{"the 5QI of the default QoS alone", `"authDefQos":{"5qi":8}`, rate10, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			committed := committedForMerge(t)
			update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
				`{"sessRules":{"`+mergeSessID+`":{"sessRuleId":"`+mergeSessID+`",`+tc.rule+`}}}`))

			active := update.SessRuleUpdate.ActiveSessRule
			if active == nil {
				t.Fatal("the change to the rule in force does not name it")
			}
			if err := CommitSmPolicyDecision(committed, update); err != nil {
				t.Fatal(err)
			}
			for _, rule := range []*models.SessionRule{active, committed.SmCtxtSessionRules.ActiveRule} {
				if !rule.HasAuthSessAmbr() || !rule.HasAuthDefQos() || !rule.AuthDefQos.HasArp() {
					t.Fatalf("the attributes the decision leaves out are lost: %s", SessRuleString(rule))
				}
				if rule.AuthSessAmbr.GetUplink() != tc.ambr || rule.AuthDefQos.GetVar5qi() != tc.var5qi ||
					rule.AuthDefQos.Arp.GetPriorityLevel() != 8 {
					t.Errorf("rule %s: want AMBR %s, 5QI %d and ARP priority 8", SessRuleString(rule), tc.ambr, tc.var5qi)
				}
			}
		})
	}
}

// A redirection left out of a RedirectInformation keeps its previous value (TS 29.512 clause
// 5.6.2.13): a decision that changes only the server address keeps it enabled.
func TestAPartialRedirectionKeepsWhatItLeavesOut(t *testing.T) {
	redirect := models.NewRedirectInformation()
	redirect.SetRedirectEnabled(true)
	redirect.SetRedirectAddressType(models.REDIRECTADDRESSTYPE_URL)
	redirect.SetRedirectServerAddress("http://portal.example")
	tc := models.NewTrafficControlData("tc")
	tc.SetRedirectInfo(*redirect)

	committed := committedForMerge(t)
	committed.SmCtxtTCData.TrafficControlData["tc"] = roundTripJSON(t, tc)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"traffContDecs":{"tc":{"tcId":"tc","redirectInfo":{"redirectServerAddress":"http://other.example"}}}}`))

	modified := update.TCUpdate.GetModified()["tc"]
	if modified == nil {
		t.Fatal("a new redirect server does not read as a modification")
	}
	if got := modified.GetRedirectInfo(); !got.GetRedirectEnabled() ||
		got.GetRedirectAddressType() != models.REDIRECTADDRESSTYPE_URL ||
		got.GetRedirectServerAddress() != "http://other.example" {
		t.Errorf("redirect = %+v, want it enabled, of type URL, to the new server", got)
	}
}

// An attribute that defaults to false (TS 29.512 clause 5.6.2.8) and is set to false has not
// changed from never having been supplied.
func TestADefaultSuppliedChangesNothing(t *testing.T) {
	committed := committedForMerge(t)
	update := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`","reflectiveQos":false,"qnc":false}}}`))

	if !update.ChangesNothing() {
		t.Error("supplying the default of an attribute never supplied reads as a change")
	}
}

// The revert of a modification puts back the entries the session had whole: an attribute the
// modification added goes, rather than being kept as an attribute the revert leaves out.
func TestTheRevertOfAModificationRemovesWhatItAdded(t *testing.T) {
	committed := committedForMerge(t)
	abandoned := BuildSmPolicyUpdate(committed, decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`","sharingKeyDl":"key"}}}`))

	revert := RevertOf(committed, abandoned)
	flow := revert.QosFlowUpdate.GetModified()[mergeQosID]
	if flow == nil {
		t.Fatal("the revert does not change the QoS data back")
	}
	if flow.HasSharingKeyDl() {
		t.Errorf("the revert keeps the sharing key the abandoned modification added: %+v", flow)
	}
	if flow.GetVar5qi() != 1 || flow.GetMaxbrDl() != rate10 {
		t.Errorf("the revert lost the committed attributes: %s", QosDataString(flow))
	}
}

// Completing an entry neither writes through the committed entry nor modifies the decision.
func TestCompletingADecisionModifiesNeitherSide(t *testing.T) {
	committed := committedForMerge(t)
	before := *committed.SmCtxtQosData.QosData[mergeQosID]
	arpBefore := *before.Arp
	decision := decisionFromWire(t,
		`{"qosDecs":{"`+mergeQosID+`":{"qosId":"`+mergeQosID+`","arp":{"priorityLevel":2,"preemptCap":"MAY_PREEMPT","preemptVuln":"NOT_PREEMPTABLE"}}}}`)
	sent := decision.GetQosDecs()[mergeQosID]

	update := BuildSmPolicyUpdate(committed, decision)
	if update.QosFlowUpdate.GetModified()[mergeQosID].Arp.GetPriorityLevel() != 2 {
		t.Fatal("the new ARP is not in the update")
	}

	after := committed.SmCtxtQosData.QosData[mergeQosID]
	if after.Arp != before.Arp || *after.Arp != arpBefore {
		t.Error("completing the decision wrote through the committed QoS data")
	}
	if decision.GetQosDecs()[mergeQosID] != sent || sent.HasVar5qi() {
		t.Error("completing the decision modified the decision it was given")
	}
}

// A notification can be decoded without a decision: TS 29.512 clause 5.6.2.5 makes it mandatory, but
// the OpenAPI definition does not. The update it makes is empty, as the builder made it before
// decisions were completed, and does not panic with the session lock held.
func TestNoDecisionChangesNothing(t *testing.T) {
	update := BuildSmPolicyUpdate(committedForMerge(t), nil)
	if update.SmPolicyDecision != nil || !update.ChangesNothing() {
		t.Errorf("update = %+v, want one that changes nothing", update)
	}
}
