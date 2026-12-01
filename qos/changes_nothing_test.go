// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

const (
	imsSessRuleID = "ims-1"
	voiceGbr      = "128 Kbps"
)

// voiceDecision is an IMS voice call's decision: a PCC rule, its QoS data and the session rule.
// Each call returns fresh values, as each notification decodes its own.
func voiceDecision(gbr string) *models.SmPolicyDecision {
	qosData := models.NewQosData("2")
	qosData.SetVar5qi(1)
	qosData.SetGbrUl(gbr)
	qosData.SetGbrDl(gbr)

	flowInformation := models.NewFlowInformation()
	flowInformation.SetFlowDescription("permit out 17 from 10.0.0.5 50000 to 192.168.200.1 49152")
	flowInformation.SetFlowDirection(models.FLOWDIRECTIONRM_BIDIRECTIONAL)

	pccRule := models.NewPccRule("2")
	pccRule.SetPrecedence(100)
	pccRule.SetRefQosData([]string{"2"})
	pccRule.SetFlowInfos([]models.FlowInformation{*flowInformation})

	sessRules := map[string]*models.SessionRule{imsSessRuleID: {
		SessRuleId:   imsSessRuleID,
		AuthSessAmbr: models.NewAmbr("2530 Kbps", "3850 Kbps"),
	}}

	return &models.SmPolicyDecision{
		PccRules:  map[string]*models.PccRule{"2": pccRule},
		QosDecs:   &map[string]*models.QosData{"2": qosData},
		SessRules: &sessRules,
	}
}

func committedVoiceSession(t *testing.T) *SmCtxtPolicyData {
	t.Helper()

	var data SmCtxtPolicyData
	data.Initialize()
	if err := CommitSmPolicyDecision(&data, BuildSmPolicyUpdate(&data, voiceDecision(voiceGbr))); err != nil {
		t.Fatalf("committing the voice decision: %v", err)
	}

	return &data
}

// A decision that repeats what is committed changes nothing; any difference in what the UE, the
// radio or the user plane carries does.
func TestChangesNothing(t *testing.T) {
	deleted := voiceDecision(voiceGbr)
	deleted.PccRules["2"] = nil
	(*deleted.QosDecs)["2"] = nil

	newRule := voiceDecision(voiceGbr)
	newRule.PccRules["3"] = &models.PccRule{PccRuleId: "3", RefQosData: []string{"2"}}

	ambr := voiceDecision(voiceGbr)
	(*ambr.SessRules)[imsSessRuleID].AuthSessAmbr = models.NewAmbr("5 Mbps", "10 Mbps")

	for _, tc := range []struct {
		name     string
		decision *models.SmPolicyDecision
		want     bool
	}{
		{name: "the same decision again", decision: voiceDecision(voiceGbr), want: true},
		{name: "an empty decision", decision: &models.SmPolicyDecision{}, want: true},
		{name: "a changed guaranteed rate", decision: voiceDecision("256 Kbps"), want: false},
		{name: "the voice rule deleted", decision: deleted, want: false},
		{name: "a rule added", decision: newRule, want: false},
		{name: "a changed session AMBR", decision: ambr, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := committedVoiceSession(t)
			data.SmCtxtSessionRules.ActiveRuleName = imsSessRuleID

			if got := BuildSmPolicyUpdate(data, tc.decision).ChangesNothing(); got != tc.want {
				t.Errorf("ChangesNothing() = %v, want %v", got, tc.want)
			}
		})
	}

	var none *PolicyUpdate
	if !none.ChangesNothing() {
		t.Error("a nil update reported a change")
	}
}
