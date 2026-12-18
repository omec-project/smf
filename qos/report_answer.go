// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"
	"reflect"
	"slices"

	"github.com/omec-project/openapi/v2/models"
)

// ReportAnswer is the part of answer, the decision the PCF answered a report of PCC rule outcomes with,
// that is left to carry out, or nil when nothing is. reported is the update the report was about.
//
// A PCF can answer with all the policy it holds and not only with what it changes. What repeats the
// policy the session had with the reported update applied is left out: it is in force, or it is what has
// just failed, and carrying it out again would fail and be reported again without end. The whole policy
// counts and not only what the reported decision carried, which need not repeat the QoS data, traffic
// control data and charging data its rules refer to (TS 29.512 clause 4.2.6.2.1). A failed rule whose QoS
// data, traffic control data or charging data the PCF has changed is another attempt, and stays, with all
// it refers to. When reported
// was itself such an answer, only the removals are left, which cannot fail (TS 29.512 clause 4.2.4.15).
//
// A request to be told of a resource allocation stays for a rule that does, itself or through the QoS data,
// the traffic control data or the charging data it refers to, whose change modifies it as well (TS 29.512 clause 4.2.6.2.1):
// the answer need not repeat the rule to try it again. It stays too for a rule no report of the chain was
// about (answered, see ReportedRules), whether or not the answer changes it: an established rule whose
// allocation is asked about anew is reported as it is (see ChangesNothing). The others have been reported,
// and repeating the report would be answered with the request again.
//
// An entry of the answer need carry only what it changes, and is read as what it makes of the entry it
// modifies (answerBase), the one the session has: committed, the policy in force as the answer is received.
// It repeats what has just failed when that is the decided entry.
//
// The answer is not modified.
func ReportAnswer(committed *SmCtxtPolicyData, answer *models.SmPolicyDecision, reported *PolicyUpdate,
	answered map[string]bool,
) *models.SmPolicyDecision {
	if answer == nil || reported == nil {
		return nil
	}

	decided := reported.decided
	completedRules := completeAnswerEntries(answer.GetPccRules(), committed.SmCtxtPccRules.PccRules, decided.pccRules,
		(*models.PccRule).GetPccRuleId)
	left := *answer
	rules, qosDecs, tcDecs := maps.Clone(answer.GetPccRules()), maps.Clone(answer.GetQosDecs()), maps.Clone(answer.GetTraffContDecs())
	chgDecs := maps.Clone(answer.GetChgDecs())
	// Called once the maps hold only what is left to carry out.
	requested := func() []models.RequestedRuleData {
		return requestedOf(answer.GetLastReqRuleData(), func(ruleID string) bool {
			return rules[ruleID] != nil || !answered[ruleID] || changedThroughData(completedRules, reported, ruleID, qosDecs, tcDecs, chgDecs)
		})
	}

	if reported.AnswersReport {
		maps.DeleteFunc(rules, func(_ string, rule *models.PccRule) bool { return rule.GetPccRuleId() != "" })
		maps.DeleteFunc(qosDecs, func(_ string, data *models.QosData) bool { return data.GetQosId() != "" })
		maps.DeleteFunc(tcDecs, func(_ string, data *models.TrafficControlData) bool { return data.GetTcId() != "" })
		maps.DeleteFunc(chgDecs, func(_ string, data *models.ChargingData) bool { return data.GetChgId() != "" })
		lastReq := requested()
		if len(rules)+len(qosDecs)+len(tcDecs)+len(chgDecs)+len(lastReq) == 0 {
			return nil
		}
		left = models.SmPolicyDecision{}
		setEntries(&left, rules, qosDecs, tcDecs)
		left.SetChgDecs(chgDecs)
		left.SetLastReqRuleData(lastReq)
		return &left
	}

	completedQos := completeAnswerEntries(answer.GetQosDecs(), committed.SmCtxtQosData.QosData, decided.qosData,
		(*models.QosData).GetQosId)
	completedTc := completeAnswerEntries(answer.GetTraffContDecs(), committed.SmCtxtTCData.TrafficControlData,
		decided.tcData, (*models.TrafficControlData).GetTcId)
	repeatedQos := func(name string) bool {
		data, ok := completedQos[name]
		return !ok || (data != nil && !GetQosDataChanges(data, decided.qosData[name]))
	}
	repeatedTc := func(name string) bool {
		data, ok := completedTc[name]
		return !ok || (data != nil && !GetTCDataChanges(data, decided.tcData[name]))
	}
	completedChg := completeAnswerEntries(answer.GetChgDecs(), committed.SmCtxtChargingData.ChargingData,
		decided.chgData, (*models.ChargingData).GetChgId)
	repeatedChg := func(name string) bool {
		data, ok := completedChg[name]
		return !ok || (data != nil && !chargingDataChanged(data, decided.chgData[name]))
	}
	everyRef := func(refs []string, repeated func(string) bool) bool {
		return !slices.ContainsFunc(refs, func(name string) bool { return !repeated(name) })
	}
	maps.DeleteFunc(rules, func(name string, _ *models.PccRule) bool {
		rule := completedRules[name]
		return rule != nil && !GetPccRuleChanges(rule, decided.pccRules[name]) &&
			everyRef(rule.GetRefQosData(), repeatedQos) && everyRef(rule.GetRefTcData(), repeatedTc) &&
			everyRef(rule.GetRefChgData(), repeatedChg)
	})

	usedQos, usedTc, usedChg := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	for name := range rules {
		rule := completedRules[name]
		for _, name := range rule.GetRefQosData() {
			usedQos[name] = true
		}
		for _, name := range rule.GetRefTcData() {
			usedTc[name] = true
		}
		for _, name := range rule.GetRefChgData() {
			usedChg[name] = true
		}
	}
	// Decided before anything is deleted: repeatedQos, repeatedTc and repeatedChg read the maps.
	dropQos, dropTc, dropChg := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	for name := range qosDecs {
		dropQos[name] = !usedQos[name] && repeatedQos(name)
	}
	for name := range tcDecs {
		dropTc[name] = !usedTc[name] && repeatedTc(name)
	}
	for name := range chgDecs {
		dropChg[name] = !usedChg[name] && repeatedChg(name)
	}
	maps.DeleteFunc(qosDecs, func(name string, _ *models.QosData) bool { return dropQos[name] })
	maps.DeleteFunc(tcDecs, func(name string, _ *models.TrafficControlData) bool { return dropTc[name] })
	maps.DeleteFunc(chgDecs, func(name string, _ *models.ChargingData) bool { return dropChg[name] })

	completedSessRules := completeAnswerEntries(answer.GetSessRules(), committed.SmCtxtSessionRules.SessionRules,
		decided.sessRules, (*models.SessionRule).GetSessRuleId)
	sessRules := maps.Clone(answer.GetSessRules())
	maps.DeleteFunc(sessRules, func(name string, _ *models.SessionRule) bool {
		rule := completedSessRules[name]
		return rule != nil && !sessionRuleChanged(rule, decided.sessRules[name])
	})
	lastReq := requested()
	if len(rules)+len(qosDecs)+len(tcDecs)+len(chgDecs)+len(sessRules)+len(lastReq) == 0 {
		return nil
	}

	setEntries(&left, rules, qosDecs, tcDecs)
	left.SetChgDecs(chgDecs)
	left.SetSessRules(sessRules)
	left.SetLastReqRuleData(lastReq)

	return &left
}

// changedThroughData reports whether the PCC rule, as the answer's rules (completed: completeAnswerEntries)
// have it or else as reported left it, refers to QoS data, traffic control data or charging data that qosDecs,
// tcDecs or chgDecs, what is left of the answer to carry out, change. A rule the answer removes is not changed.
func changedThroughData(rules map[string]*models.PccRule, reported *PolicyUpdate, ruleID string,
	qosDecs map[string]*models.QosData, tcDecs map[string]*models.TrafficControlData, chgDecs map[string]*models.ChargingData,
) bool {
	rule, named := rules[ruleID]
	if named && rule == nil {
		return false
	}
	if rule == nil {
		rule = reported.decided.pccRules[ruleID]
	}
	return slices.ContainsFunc(rule.GetRefQosData(), func(name string) bool { return qosDecs[name].GetQosId() != "" }) ||
		slices.ContainsFunc(rule.GetRefTcData(), func(name string) bool { return tcDecs[name].GetTcId() != "" }) ||
		slices.ContainsFunc(rule.GetRefChgData(), func(name string) bool { return chgDecs[name].GetChgId() != "" })
}

// chargingDataChanged reports whether data differs from decided, the charging data of the same name the
// session had with the reported update applied, as GetChargingDataUpdate compares them.
func chargingDataChanged(data, decided *models.ChargingData) bool {
	return decided == nil || !reflect.DeepEqual(*data, *decided)
}

// ReportedRules are the PCC rules reported on in the chain the report of reported's outcome, reports,
// belongs to. A notification's update starts a chain, and the PCF's answer to the report of its outcome is
// carried out as an update of the chain, which can be reported on in turn. Each such update carries the rules
// reported before it (AnsweredRules): judged against its own report alone, requests the PCF repeats in every
// answer about two rules would each be answered in turn, without end.
//
// They are the rules in the reports that were sent, and not those the decision merely has: it can repeat a
// rule it does not change and that no report is about.
func ReportedRules(reported *PolicyUpdate, reports []models.RuleReport) map[string]bool {
	ruleIDs := maps.Clone(reported.AnsweredRules)
	if ruleIDs == nil {
		ruleIDs = make(map[string]bool)
	}
	for _, report := range reports {
		for _, ruleID := range report.GetPccRuleIds() {
			ruleIDs[ruleID] = true
		}
	}

	return ruleIDs
}

// requestedOf is what requested asks about the rules keep keeps.
func requestedOf(requested []models.RequestedRuleData, keep func(ruleID string) bool) []models.RequestedRuleData {
	var left []models.RequestedRuleData
	for _, request := range requested {
		var ruleIDs []string
		for _, ruleID := range request.GetRefPccRuleIds() {
			if keep(ruleID) {
				ruleIDs = append(ruleIDs, ruleID)
			}
		}
		if len(ruleIDs) > 0 {
			request.SetRefPccRuleIds(ruleIDs)
			left = append(left, request)
		}
	}

	return left
}

// WithoutAbsentRemovals is decision without the removals of PCC rules, QoS data, traffic control data and
// charging data the session does not have: the PCF can remove a rule whose failure it has just been told of, and the UE
// is not to be told to delete what it does not have. The decision is not modified.
func WithoutAbsentRemovals(committed *SmCtxtPolicyData, decision *models.SmPolicyDecision) *models.SmPolicyDecision {
	left := *decision
	rules, qosDecs, tcDecs := maps.Clone(decision.GetPccRules()), maps.Clone(decision.GetQosDecs()), maps.Clone(decision.GetTraffContDecs())
	maps.DeleteFunc(rules, func(name string, rule *models.PccRule) bool {
		return rule.GetPccRuleId() == "" && committed.SmCtxtPccRules.PccRules[name] == nil
	})
	maps.DeleteFunc(qosDecs, func(name string, data *models.QosData) bool {
		return data.GetQosId() == "" && committed.SmCtxtQosData.QosData[name] == nil
	})
	maps.DeleteFunc(tcDecs, func(name string, data *models.TrafficControlData) bool {
		return data.GetTcId() == "" && committed.SmCtxtTCData.TrafficControlData[name] == nil
	})
	chgDecs := maps.Clone(decision.GetChgDecs())
	maps.DeleteFunc(chgDecs, func(name string, data *models.ChargingData) bool {
		return data.GetChgId() == "" && committed.SmCtxtChargingData.ChargingData[name] == nil
	})
	setEntries(&left, rules, qosDecs, tcDecs)
	left.SetChgDecs(chgDecs)

	return &left
}

// WithOmittedData is decision, the PCF's answer to a report of reported's outcome, with the QoS data, the
// traffic control data and the charging data its rules refer to, that it leaves out, and that the session
// does not have. The PCF provided them with the reported update and can refer to them again without
// repeating them (TS 29.512 clause 4.2.6.1), but the session dropped them when the update failed. What the
// session does have is left to it: it can be newer.
//
// For the same reason each entry of the decision that modifies one the session does not have is completed
// by the one the reported update provided (answerBase), as ReportAnswer read it; the others are completed
// by the session's own when the update is built (BuildSmPolicyUpdate). The decision is not modified.
func WithOmittedData(committed *SmCtxtPolicyData, decision *models.SmPolicyDecision, reported *PolicyUpdate) *models.SmPolicyDecision {
	left := *decision
	provided := reported.decided
	rules := completeAnswerEntries(decision.GetPccRules(), committed.SmCtxtPccRules.PccRules, provided.pccRules,
		(*models.PccRule).GetPccRuleId)
	qosDecs := cloneOrNew(completeAnswerEntries(decision.GetQosDecs(), committed.SmCtxtQosData.QosData,
		provided.qosData, (*models.QosData).GetQosId))
	tcDecs := cloneOrNew(completeAnswerEntries(decision.GetTraffContDecs(), committed.SmCtxtTCData.TrafficControlData,
		provided.tcData, (*models.TrafficControlData).GetTcId))
	chgDecs := cloneOrNew(completeAnswerEntries(decision.GetChgDecs(), committed.SmCtxtChargingData.ChargingData,
		provided.chgData, (*models.ChargingData).GetChgId))
	for _, rule := range rules {
		addOmitted(qosDecs, rule.GetRefQosData(), committed.SmCtxtQosData.QosData, provided.qosData)
		addOmitted(tcDecs, rule.GetRefTcData(), committed.SmCtxtTCData.TrafficControlData, provided.tcData)
		addOmitted(chgDecs, rule.GetRefChgData(), committed.SmCtxtChargingData.ChargingData, provided.chgData)
	}
	setEntries(&left, rules, qosDecs, tcDecs)
	left.SetChgDecs(chgDecs)
	if decision.HasSessRules() {
		left.SetSessRules(completeAnswerEntries(decision.GetSessRules(), committed.SmCtxtSessionRules.SessionRules,
			provided.sessRules, (*models.SessionRule).GetSessRuleId))
	}

	return &left
}

// answerBase is the entry that the entry called name of an answer to a report modifies. It is the
// session's: a modification that failed leaves the entry as it was, and "If the modification of a
// currently active PCC rule fails, the SMF shall retain the existing PCC rule as active without any
// modification" (TS 29.512 clause 4.2.4.15). For an entry the session does not have, it is the one
// provided, by the reported update, which the session dropped when the update failed.
func answerBase[T any](committed, provided map[string]*T, name string) *T {
	if entry := committed[name]; entry != nil {
		return entry
	}

	return provided[name]
}

// completeAnswerEntries is entries, those of an answer to a report, each completed by its answerBase
// (completeEntry), or nil when entries is.
func completeAnswerEntries[T any](entries, committed, provided map[string]*T, id func(*T) string) map[string]*T {
	if entries == nil {
		return nil
	}
	completed := make(map[string]*T, len(entries))
	for name, entry := range entries {
		completed[name] = completeEntry(entry, answerBase(committed, provided, name), id)
	}

	return completed
}

// addOmitted adds to decided the entries called names that neither it nor committed has, from provided.
func addOmitted[T any](decided map[string]*T, names []string, committed, provided map[string]*T) {
	for _, name := range names {
		if _, ok := decided[name]; !ok && committed[name] == nil && provided[name] != nil {
			decided[name] = provided[name]
		}
	}
}

func setEntries(decision *models.SmPolicyDecision, rules map[string]*models.PccRule,
	qosDecs map[string]*models.QosData, tcDecs map[string]*models.TrafficControlData,
) {
	decision.SetPccRules(rules)
	decision.SetQosDecs(qosDecs)
	decision.SetTraffContDecs(tcDecs)
}
