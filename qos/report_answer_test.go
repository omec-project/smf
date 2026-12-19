// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// A PCF answers a report with all the policy it holds. The reported decision put rule 2 on QoS data and
// traffic control data the session had already, and did not repeat them. An answer that has them
// unchanged is no other attempt at the rule; one that changes either is. It asks anew about the allocation
// of established rule 5, which the report was not about: that request stays, for the session to report it.
func TestAnAnswerIsComparedWithTheWholePolicy(t *testing.T) {
	entry := func(rate string, status models.FlowStatus) (*models.PccRule, *models.QosData, *models.TrafficControlData) {
		rule, qosData, tcData := models.NewPccRule("2"), models.NewQosData("2"), models.NewTrafficControlData("2")
		rule.SetRefQosData([]string{"2"})
		rule.SetRefTcData([]string{"2"})
		qosData.SetMaxbrDl(rate)
		tcData.SetFlowStatus(status)
		return rule, qosData, tcData
	}

	for _, tc := range []struct {
		name      string
		rate      string
		status    models.FlowStatus
		wantRules []string
	}{
		{"unchanged", "1 Mbps", models.FLOWSTATUS_ENABLED, nil},
		{"another rate", "2 Mbps", models.FLOWSTATUS_ENABLED, []string{"2"}},
		{"another gate", "1 Mbps", models.FLOWSTATUS_DISABLED, []string{"2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data SmCtxtPolicyData
			data.Initialize()
			established := voiceDecision(voiceGbr)
			data.SmCtxtPccRules.PccRules["5"] = models.NewPccRule("5")
			data.SmCtxtSessionRules.SessionRules = established.GetSessRules()
			rule, qosData, tcData := entry("1 Mbps", models.FLOWSTATUS_ENABLED)
			data.SmCtxtQosData.QosData["2"], data.SmCtxtTCData.TrafficControlData["2"] = qosData, tcData
			reported := BuildSmPolicyUpdate(&data, &models.SmPolicyDecision{PccRules: map[string]*models.PccRule{"2": rule}})

			rule, qosData, tcData = entry(tc.rate, tc.status)
			answer := &models.SmPolicyDecision{PccRules: map[string]*models.PccRule{"2": rule, "5": models.NewPccRule("5")}}
			answer.SetQosDecs(map[string]*models.QosData{"2": qosData})
			answer.SetTraffContDecs(map[string]*models.TrafficControlData{"2": tcData})
			answer.SetSessRules(voiceDecision(voiceGbr).GetSessRules())
			answer.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
				[]string{"2", "5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})

			left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("2")))
			if left == nil {
				t.Fatal("nothing left to carry out, want the request about rule 5")
			}
			if got := slices.Sorted(maps.Keys(left.GetPccRules())); !slices.Equal(got, tc.wantRules) {
				t.Errorf("rules left = %v, want %v", got, tc.wantRules)
			}
			if len(left.GetSessRules()) != 0 {
				t.Error("the session rule the answer repeats is left to carry out")
			}
			wantRequested := append(slices.Clone(tc.wantRules), "5")
			if requested := left.GetLastReqRuleData(); len(requested) != 1 || !slices.Equal(requested[0].GetRefPccRuleIds(), wantRequested) {
				t.Errorf("allocation reports requested = %+v, want one of %v", requested, wantRequested)
			}
			if got := answer.GetLastReqRuleData()[0].GetRefPccRuleIds(); len(got) != 2 || len(answer.GetPccRules()) != 2 {
				t.Error("the answer was modified")
			}
		})
	}
}

// A request about the allocation of a rule the report was about is answered by it, and does not stay: repeated, it
// would be answered with the request again. One about a rule it was not about stays, alone, and changes nothing the
// session carries, so that the session reports the allocation as it is.
func TestOnlyRequestsTheReportDidNotAnswerStay(t *testing.T) {
	var data SmCtxtPolicyData
	data.Initialize()
	data.SmCtxtPccRules.PccRules["5"] = ruleOnQos("5", "5")
	data.SmCtxtPccRules.PccRules["6"] = ruleOnQos("6", "6")
	data.SmCtxtQosData.QosData["5"], data.SmCtxtQosData.QosData["6"] = models.NewQosData("5"), models.NewQosData("6")
	reportedDecision := models.NewSmPolicyDecision()
	reportedDecision.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	reported := BuildSmPolicyUpdate(&data, reportedDecision)

	answer := models.NewSmPolicyDecision()
	answer.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"5", "6"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})

	left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("5")))
	if left == nil {
		t.Fatal("nothing left, want the request about rule 6")
	}
	if requested := left.GetLastReqRuleData(); len(requested) != 1 || !slices.Equal(requested[0].GetRefPccRuleIds(), []string{"6"}) {
		t.Errorf("allocation reports requested = %+v, want one of [6]", requested)
	}
	if update := BuildSmPolicyUpdate(&data, left); !update.ChangesNothing() {
		t.Error("the request alone changes what the session carries")
	}

	reportedDecision.SetLastReqRuleData(answer.GetLastReqRuleData())
	reported = BuildSmPolicyUpdate(&data, reportedDecision)
	if left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("5", "6"))); left != nil {
		t.Errorf("left to carry out: %+v, want nothing: the report answered every request", left)
	}
}

// A decision can repeat a rule it does not change, which no report is then about. A request about the
// allocation of that rule in the answer is the first, and stays.
func TestARepeatedRuleNoReportWasAboutIsAskedAbout(t *testing.T) {
	var data SmCtxtPolicyData
	data.Initialize()
	data.SmCtxtPccRules.PccRules["5"] = ruleOnQos("5", "5")
	data.SmCtxtQosData.QosData["5"] = models.NewQosData("5")
	reportedDecision := models.NewSmPolicyDecision()
	reportedDecision.SetPccRules(map[string]*models.PccRule{"5": ruleOnQos("5", "5"), "2": ruleOnQos("2", "2")})
	reportedDecision.SetQosDecs(map[string]*models.QosData{"2": models.NewQosData("2")})
	reportedDecision.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"2"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	reported := BuildSmPolicyUpdate(&data, reportedDecision)

	answer := models.NewSmPolicyDecision()
	answer.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})

	left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("2")))
	if requested := left.GetLastReqRuleData(); len(requested) != 1 || !slices.Equal(requested[0].GetRefPccRuleIds(), []string{"5"}) {
		t.Errorf("allocation reports requested = %+v, want one of [5]", requested)
	}
}

// An answer can try an established rule again by changing only the QoS data or the traffic control data it
// refers to, which modifies the rule as well (TS 29.512 clause 4.2.6.2.1). The request about its allocation
// stays although the report was about it, for the new attempt is to be reported. An answer that repeats the
// data unchanged, or removes the rule, makes no new attempt, and the request goes.
func TestARequestStaysForARuleTheAnswerChangesThroughItsData(t *testing.T) {
	for _, tc := range []struct {
		name        string
		answerData  func(*models.SmPolicyDecision)
		wantRequest bool
	}{
		{"QoS data changed", func(answer *models.SmPolicyDecision) {
			qosData := models.NewQosData("5")
			qosData.SetMaxbrDl("2 Mbps")
			answer.SetQosDecs(map[string]*models.QosData{"5": qosData})
		}, true},
		{"traffic control data changed", func(answer *models.SmPolicyDecision) {
			tcData := models.NewTrafficControlData("5")
			tcData.SetFlowStatus(models.FLOWSTATUS_DISABLED)
			answer.SetTraffContDecs(map[string]*models.TrafficControlData{"5": tcData})
		}, true},
		{"data repeated", func(answer *models.SmPolicyDecision) {
			qosData := models.NewQosData("5")
			qosData.SetMaxbrDl("1 Mbps")
			answer.SetQosDecs(map[string]*models.QosData{"5": qosData})
		}, false},
		{"rule removed", func(answer *models.SmPolicyDecision) {
			qosData := models.NewQosData("5")
			qosData.SetMaxbrDl("2 Mbps")
			answer.SetQosDecs(map[string]*models.QosData{"5": qosData})
			answer.SetPccRules(map[string]*models.PccRule{"5": nil})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data SmCtxtPolicyData
			data.Initialize()
			rule := ruleOnQos("5", "5")
			rule.SetRefTcData([]string{"5"})
			data.SmCtxtPccRules.PccRules["5"] = rule
			qosData := models.NewQosData("5")
			qosData.SetMaxbrDl("1 Mbps")
			data.SmCtxtQosData.QosData["5"] = qosData
			data.SmCtxtTCData.TrafficControlData["5"] = models.NewTrafficControlData("5")
			allocation := []models.RequestedRuleData{*models.NewRequestedRuleData(
				[]string{"5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})}
			reportedDecision := models.NewSmPolicyDecision()
			reportedDecision.SetLastReqRuleData(allocation)
			reported := BuildSmPolicyUpdate(&data, reportedDecision)

			answer := models.NewSmPolicyDecision()
			tc.answerData(answer)
			answer.SetLastReqRuleData(allocation)

			left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("5")))
			requested := left.GetLastReqRuleData()
			if got := len(requested) == 1 && slices.Equal(requested[0].GetRefPccRuleIds(), []string{"5"}); got != tc.wantRequest {
				t.Errorf("allocation reports requested = %+v, want the request about rule 5: %v", requested, tc.wantRequest)
			}
		})
	}
}

// A PCF that asks about the allocation of rules 2 and 5 in every answer is answered once for each. The
// report of the first update is about 2, and the answer's request about 5 stays; the report of that answer
// is about 5, and the next answer's request about 2 does not come back, for the chain has reported it.
func TestRepeatedRequestsEndWithTheChain(t *testing.T) {
	var data SmCtxtPolicyData
	data.Initialize()
	data.SmCtxtPccRules.PccRules["2"], data.SmCtxtPccRules.PccRules["5"] = ruleOnQos("2", "2"), ruleOnQos("5", "5")
	data.SmCtxtQosData.QosData["2"], data.SmCtxtQosData.QosData["5"] = models.NewQosData("2"), models.NewQosData("5")
	both := models.NewSmPolicyDecision()
	both.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"2", "5"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	first := models.NewSmPolicyDecision()
	first.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"2"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
	reported := BuildSmPolicyUpdate(&data, first)

	answered := ReportedRules(reported, reportOn("2"))
	left := ReportAnswer(&data, both, reported, answered)
	if requested := left.GetLastReqRuleData(); len(requested) != 1 || !slices.Equal(requested[0].GetRefPccRuleIds(), []string{"5"}) {
		t.Fatalf("allocation reports requested = %+v, want one of [5]", requested)
	}

	next := BuildSmPolicyUpdate(&data, left)
	next.AnswersReport, next.AnsweredRules = true, answered
	if left := ReportAnswer(&data, both, next, ReportedRules(next, reportOn("5"))); left != nil {
		t.Errorf("left to carry out: %+v, want nothing: the chain reported both", left.GetLastReqRuleData())
	}
}

// An answer's entry need carry only what it changes, and modifies the entry the session has: a modification
// that failed left it as it was (TS 29.512 clause 4.2.4.15). The reported update tried 5QI 8 at 10 Mbps on
// QoS data the session has at 5QI 9 and 5 Mbps. An answer that tries 10 Mbps alone again tries it on 5QI 9,
// which is another attempt; one that repeats the whole failed modification is not. Where the modification
// is in force, an answer that repeats its rate alone changes nothing.
func TestAnAnswerModifiesWhatTheSessionHas(t *testing.T) {
	qosData := func(fiveQI int32, rate string) *models.QosData {
		data := models.NewQosData("2")
		if fiveQI != 0 {
			data.SetVar5qi(fiveQI)
		}
		data.SetMaxbrDl(rate)
		return data
	}

	for _, tc := range []struct {
		name      string
		inForce   *models.QosData
		answer    *models.QosData
		wantStays bool
	}{
		{"the failed modification whole", qosData(9, "5 Mbps"), qosData(8, "10 Mbps"), false},
		{"the failed rate alone", qosData(9, "5 Mbps"), qosData(0, "10 Mbps"), true},
		{"the rate in force alone", qosData(8, "10 Mbps"), qosData(0, "10 Mbps"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data SmCtxtPolicyData
			data.Initialize()
			data.SmCtxtPccRules.PccRules["2"] = ruleOnQos("2", "2")
			data.SmCtxtQosData.QosData["2"] = tc.inForce
			reportedDecision := models.NewSmPolicyDecision()
			reportedDecision.SetQosDecs(map[string]*models.QosData{"2": qosData(8, "10 Mbps")})
			reported := BuildSmPolicyUpdate(&data, reportedDecision)

			answer := models.NewSmPolicyDecision()
			answer.SetQosDecs(map[string]*models.QosData{"2": tc.answer})
			left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("2")))
			if stays := left.GetQosDecs()["2"] != nil; stays != tc.wantStays {
				t.Errorf("the QoS data is left to carry out: %v, want %v", stays, tc.wantStays)
			}
			if got := answer.GetQosDecs()["2"]; got.HasVar5qi() != tc.answer.HasVar5qi() {
				t.Error("the answer was modified")
			}
		})
	}
}

// A rule and QoS data that the reported update added, and that the session dropped when it failed, are
// what the PCF modifies when its answer carries only what it changes of them: it provided them, and can
// refer to them without repeating them (TS 29.512 clause 4.2.6.1). The answer is read so by ReportAnswer,
// and carried out so with WithOmittedData.
func TestAnAnswerModifiesWhatAFailedUpdateProvided(t *testing.T) {
	var data SmCtxtPolicyData
	data.Initialize()
	providedRule, providedQos := ruleOnQos("3", "3"), models.NewQosData("3")
	providedRule.SetPrecedence(100)
	providedQos.SetVar5qi(8)
	providedQos.SetMaxbrDl("10 Mbps")
	reportedDecision := models.NewSmPolicyDecision()
	reportedDecision.SetPccRules(map[string]*models.PccRule{"3": providedRule})
	reportedDecision.SetQosDecs(map[string]*models.QosData{"3": providedQos})
	reported := BuildSmPolicyUpdate(&data, reportedDecision)

	t.Run("the rule and its QoS data", func(t *testing.T) {
		rule, qosData := models.NewPccRule("3"), models.NewQosData("3")
		rule.SetPrecedence(50)
		qosData.SetMaxbrDl("20 Mbps")
		answer := models.NewSmPolicyDecision()
		answer.SetPccRules(map[string]*models.PccRule{"3": rule})
		answer.SetQosDecs(map[string]*models.QosData{"3": qosData})

		left := ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("3")))
		if left.GetPccRules()["3"] == nil || left.GetQosDecs()["3"] == nil {
			t.Fatalf("left to carry out: %+v, want the rule and its QoS data", left)
		}
		carried := WithOmittedData(&data, left, reported)
		if got := carried.GetPccRules()["3"]; got.GetPrecedence() != 50 || !slices.Equal(got.GetRefQosData(), []string{"3"}) {
			t.Errorf("rule = precedence %d on %v, want precedence 50 on [3]", got.GetPrecedence(), got.GetRefQosData())
		}
		if got := carried.GetQosDecs()["3"]; got.GetVar5qi() != 8 || got.GetMaxbrDl() != "20 Mbps" {
			t.Errorf("QoS data = 5QI %d at %q, want 5QI 8 at 20 Mbps", got.GetVar5qi(), got.GetMaxbrDl())
		}
		if rule.HasRefQosData() || qosData.HasVar5qi() {
			t.Error("the answer was modified")
		}
	})

	t.Run("the rule alone", func(t *testing.T) {
		rule := models.NewPccRule("3")
		rule.SetPrecedence(50)
		answer := models.NewSmPolicyDecision()
		answer.SetPccRules(map[string]*models.PccRule{"3": rule})

		carried := WithOmittedData(&data, ReportAnswer(&data, answer, reported, ReportedRules(reported, reportOn("3"))), reported)
		if got := carried.GetQosDecs()["3"]; got != providedQos {
			t.Errorf("QoS data = %+v, want the one the reported update provided", got)
		}
	})
}

// reportOn is a report of the successful allocation of the PCC rules.
func reportOn(ruleIDs ...string) []models.RuleReport {
	return []models.RuleReport{*models.NewRuleReport(ruleIDs, models.RULESTATUS_ACTIVE)}
}

func ruleOnQos(ruleID, qosID string) *models.PccRule {
	rule := models.NewPccRule(ruleID)
	rule.SetRefQosData([]string{qosID})
	return rule
}
