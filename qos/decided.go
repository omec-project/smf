// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package qos

import "github.com/omec-project/openapi/v2/models"

// A decision is a change to the policy in force, not all of it (TS 29.512 subclause 4.2.6.1): an
// entry it carries modifies the committed one with the attributes it supplies, an empty entry
// deletes it, and an entry it leaves out stays as committed. The decision of an update holds its
// entries completed (completeDecision), so the entry it carries is the whole entry the session
// will have. The functions below read one entry as the session will have it once the
// decision is applied, which is what programming the user plane for a rule needs: a rule the
// decision does not repeat still refers to QoS data the decision changes, and a rule it does repeat
// can refer to traffic control data it leaves out. Nil means there is no such entry.

// DecidedPccRule is the PCC rule called name once decision is applied to committed.
func DecidedPccRule(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData, name string) *models.PccRule {
	if rule, ok := decision.GetPccRules()[name]; ok {
		if rule.GetPccRuleId() == "" {
			return nil
		}
		return rule
	}

	return committed.SmCtxtPccRules.PccRules[name]
}

// DecidedQosData is the QoS data called name once decision is applied to committed.
func DecidedQosData(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData, name string) *models.QosData {
	if qosData, ok := decision.GetQosDecs()[name]; ok {
		if qosData.GetQosId() == "" {
			return nil
		}
		return qosData
	}

	return committed.SmCtxtQosData.QosData[name]
}

// DecidedTcData is the traffic control data called name once decision is applied to committed.
func DecidedTcData(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData, name string) *models.TrafficControlData {
	if tcData, ok := decision.GetTraffContDecs()[name]; ok {
		if tcData.GetTcId() == "" {
			return nil
		}
		return tcData
	}

	return committed.SmCtxtTCData.TrafficControlData[name]
}

// decidedPolicy is the policy of a session with a decision applied to it, by name. Only what the answer
// to a report of PCC rule outcomes is compared with (ReportAnswer).
type decidedPolicy struct {
	pccRules  map[string]*models.PccRule
	qosData   map[string]*models.QosData
	tcData    map[string]*models.TrafficControlData
	chgData   map[string]*models.ChargingData
	sessRules map[string]*models.SessionRule
}

// policyDecidedBy is the policy once decision is applied to committed. Neither is modified by it, nor
// sees what happens to the maps of the other later.
func policyDecidedBy(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData) decidedPolicy {
	return decidedPolicy{
		pccRules:  withDecided(committed.SmCtxtPccRules.PccRules, decision.GetPccRules(), (*models.PccRule).GetPccRuleId),
		qosData:   withDecided(committed.SmCtxtQosData.QosData, decision.GetQosDecs(), (*models.QosData).GetQosId),
		tcData:    withDecided(committed.SmCtxtTCData.TrafficControlData, decision.GetTraffContDecs(), (*models.TrafficControlData).GetTcId),
		chgData:   withDecided(committed.SmCtxtChargingData.ChargingData, decision.GetChgDecs(), (*models.ChargingData).GetChgId),
		sessRules: withDecided(committed.SmCtxtSessionRules.SessionRules, decision.GetSessRules(), (*models.SessionRule).GetSessRuleId),
	}
}

// withDecided is a copy of committed with the entries of decided in it. One with no identifier is a
// deletion.
func withDecided[T any](committed, decided map[string]*T, id func(*T) string) map[string]*T {
	entries := cloneOrNew(committed)
	for name, entry := range decided {
		if id(entry) == "" {
			delete(entries, name)
		} else {
			entries[name] = entry
		}
	}

	return entries
}

// DecidedChargingData is the charging data called name once decision is applied to committed.
func DecidedChargingData(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData, name string) *models.ChargingData {
	if chgData, ok := decision.GetChgDecs()[name]; ok {
		if chgData.GetChgId() == "" {
			return nil
		}
		return chgData
	}

	return committed.SmCtxtChargingData.ChargingData[name]
}
