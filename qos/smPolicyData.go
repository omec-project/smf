// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/util"
)

// Define SMF Session-Rule/PccRule/Rule-Qos-Data
type PolicyUpdate struct {
	SessRuleUpdate *SessRulesUpdate
	PccRuleUpdate  *PccRulesUpdate
	QosFlowUpdate  *QosFlowsUpdate
	TCUpdate       *TrafficControlUpdate
	CondDataUpdate *CondDataUpdate

	// OrphanedFlows are the QoS flows left without a PCC rule by a decision that deletes rules and says
	// nothing of QoS data. The UE and the radio are told to drop them. The QoS data itself stays on the
	// record, as the PCF has not deleted it.
	OrphanedFlows map[string]*models.QosData

	// relevant SM Policy Decision from PCF
	SmPolicyDecision *models.SmPolicyDecision

	// Corrective marks an update produced by RemoveFlows rather than by the PCF: the realignment
	// that follows a partial rejection, withdrawing the flows the radio refused. The flows it
	// deletes were never established at the radio, so unlike an ordinary deletion it has nothing
	// to ask the radio to release.
	Corrective bool
}

type SmCtxtPolicyData struct {
	// maintain all session rule-info and current active sess rule
	SmCtxtPccRules     SmCtxtPccRulesInfo
	SmCtxtQosData      SmCtxtQosData
	SmCtxtTCData       SmCtxtTrafficControlData
	SmCtxtChargingData SmCtxtChargingData
	SmCtxtCondData     SmCtxtCondData
	SmCtxtSessionRules SmCtxtSessionRulesInfo
}

// maintain all session rule-info and current active sess rule
type SmCtxtSessionRulesInfo struct {
	ActiveRule     *models.SessionRule
	SessionRules   map[string]*models.SessionRule
	ActiveRuleName string
}

type SmCtxtPccRulesInfo struct {
	PccRules map[string]*models.PccRule
	// TODO:Rulename to RuleId Map
}

type SmCtxtQosData struct {
	QosData map[string]*models.QosData

	// Unconfirmed names the QoS data whose last change the radio refused or never answered. What is
	// on the record for it is not known to be what the radio enforces, so a decision that repeats it
	// is a change to make and not one already in force.
	Unconfirmed map[string]bool
}

// MarkUnconfirmed records that the radio is not known to enforce the named QoS data.
func (obj *SmCtxtQosData) MarkUnconfirmed(names ...string) {
	if obj.Unconfirmed == nil {
		obj.Unconfirmed = make(map[string]bool)
	}
	for _, name := range names {
		obj.Unconfirmed[name] = true
	}
}

type SmCtxtTrafficControlData struct {
	TrafficControlData map[string]*models.TrafficControlData
}

type SmCtxtChargingData struct {
	ChargingData map[string]*models.ChargingData
}

type SmCtxtCondData struct {
	CondData map[string]*models.ConditionData
}

func (obj *SmCtxtPolicyData) Initialize() {
	obj.SmCtxtSessionRules.SessionRules = make(map[string]*models.SessionRule)
	obj.SmCtxtPccRules.PccRules = make(map[string]*models.PccRule)
	obj.SmCtxtQosData.QosData = make(map[string]*models.QosData)
	obj.SmCtxtCondData.CondData = make(map[string]*models.ConditionData)
	obj.SmCtxtChargingData.ChargingData = make(map[string]*models.ChargingData)
	obj.SmCtxtTCData.TrafficControlData = make(map[string]*models.TrafficControlData)
}

// ChangesNothing reports whether the update, computed against the committed policy, leaves
// everything the UE, the radio and the user plane carry as it is: no PCC rule, QoS flow, traffic
// control or condition data added, modified or deleted, no session rule added or deleted, and no
// change to the session rule in force.
//
// A PCF can repeat what the session already has. The IMS AF does it on every re-authorization of a
// call, re-sending the voice PCC rule and its QoS data unchanged. Before an acknowledged
// modification was committed, every repeat compared against the establishment's policy and came out
// as an addition; once committed, it comes out as nothing, and a Modification Command built from it
// carries nothing the UE can apply.
//
// Session rules repeated unchanged land in mod (GetSessionRulesUpdate does not compare them), so
// for those only a change to the active rule counts, as it is the only one the UE is told about.
func (u *PolicyUpdate) ChangesNothing() bool {
	if u == nil {
		return true
	}

	if p := u.PccRuleUpdate; p != nil && len(p.add)+len(p.mod)+len(p.del) > 0 {
		return false
	}

	if q := u.QosFlowUpdate; q != nil && len(q.add)+len(q.mod)+len(q.del) > 0 {
		return false
	}

	if s := u.SessRuleUpdate; s != nil && (len(s.add)+len(s.del) > 0 || s.ActiveSessRule != nil) {
		return false
	}

	if t := u.TCUpdate; t != nil && len(t.add)+len(t.mod)+len(t.del) > 0 {
		return false
	}

	if c := u.CondDataUpdate; c != nil && len(c.add)+len(c.mod)+len(c.del) > 0 {
		return false
	}

	return true
}

func BuildSmPolicyUpdate(smCtxtPolData *SmCtxtPolicyData, smPolicyDecision *models.SmPolicyDecision) *PolicyUpdate {
	update := &PolicyUpdate{}

	// Keep copy of SmPolicyDecision received from PCF
	update.SmPolicyDecision = smPolicyDecision

	normalizeSessionAmbrRates(smPolicyDecision)

	// Qos Flows update
	update.QosFlowUpdate = GetQosFlowDescUpdate(smPolicyDecision.GetQosDecs(), smCtxtPolData.SmCtxtQosData.QosData)
	update.QosFlowUpdate.redriveUnconfirmed(smPolicyDecision.GetQosDecs(), smCtxtPolData.SmCtxtQosData.Unconfirmed)

	// Pcc Rules update
	update.PccRuleUpdate = GetPccRulesUpdate(smPolicyDecision.GetPccRules(), smCtxtPolData.SmCtxtPccRules.PccRules)
	if update.QosFlowUpdate == nil {
		update.OrphanedFlows = orphanedFlows(smCtxtPolData, update.PccRuleUpdate)
	}

	// Session Rules update
	update.SessRuleUpdate = GetSessionRulesUpdate(smPolicyDecision.GetSessRules(),
		smCtxtPolData.SmCtxtSessionRules.SessionRules, smCtxtPolData.SmCtxtSessionRules.ActiveRuleName)

	// Traffic Control Data update
	update.TCUpdate = GetTrafficControlUpdate(smPolicyDecision.GetTraffContDecs(), smCtxtPolData.SmCtxtTCData.TrafficControlData)

	// Condition Data update
	update.CondDataUpdate = GetConditionDataUpdate(smPolicyDecision.GetConds(), smCtxtPolData.SmCtxtCondData.CondData)

	return update
}

// normalizeSessionAmbrRates canonicalizes the session AMBR on every decided session rule, in
// place, before anything downstream reads it.
//
// The session AMBR reaches three converters as one raw string: the gNB's (sessionAmbrToBps), the
// user plane's (util.BitRateTokbps) and the UE's (sessionAmbrForNas). They agree on most
// spellings, but not on a double space or a lowercase unit -- one reads a rate the others read as
// zero, which is a live mismatch between what the radio enforces and what the user plane does.
// Normalizing separately in each converter would only move the mismatch around; done once here,
// every reader of this decision sees the same canonical string.
func normalizeSessionAmbrRates(smPolicyDecision *models.SmPolicyDecision) {
	for _, rule := range smPolicyDecision.GetSessRules() {
		// A null entry is a deletion, which has no rate to normalize.
		if rule == nil || !rule.HasAuthSessAmbr() {
			continue
		}
		rule.AuthSessAmbr.Uplink = util.NormalizeBitRate(rule.AuthSessAmbr.Uplink)
		rule.AuthSessAmbr.Downlink = util.NormalizeBitRate(rule.AuthSessAmbr.Downlink)
	}
}

func CommitSmPolicyDecision(smCtxtPolData *SmCtxtPolicyData, smPolicyUpdate *PolicyUpdate) error {
	// Update Qos Flows
	if smPolicyUpdate.QosFlowUpdate != nil {
		CommitQosFlowDescUpdate(smCtxtPolData, smPolicyUpdate.QosFlowUpdate)
	}

	// Update PCC Rules
	if smPolicyUpdate.PccRuleUpdate != nil {
		CommitPccRulesUpdate(smCtxtPolData, smPolicyUpdate.PccRuleUpdate)
	}

	// Update Session Rules
	if smPolicyUpdate.SessRuleUpdate != nil {
		CommitSessionRulesUpdate(smCtxtPolData, smPolicyUpdate.SessRuleUpdate)
	}

	// Update Traffic Control data
	if smPolicyUpdate.TCUpdate != nil {
		CommitTrafficControlUpdate(smCtxtPolData, smPolicyUpdate.TCUpdate)
	}

	// Update Condition Data
	if smPolicyUpdate.CondDataUpdate != nil {
		CommitConditionDataUpdate(smCtxtPolData, smPolicyUpdate.CondDataUpdate)
	}

	return nil
}
