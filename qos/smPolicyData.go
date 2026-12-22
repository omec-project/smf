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
	ChgDataUpdate  *ChargingDataUpdate
	CondDataUpdate *CondDataUpdate

	// OrphanedFlows are the QoS flows left without a PCC rule by a decision that deletes their rules or
	// moves them to other flows, and does not delete their QoS data. The UE and the radio are told to drop
	// them. The QoS data itself stays on the record, as the PCF has not deleted it.
	OrphanedFlows map[string]*models.QosData

	// recreatedFlows names the released flows the update creates again, in QosFlowUpdate. The PCF
	// provided their QoS data before, so it outlives a refusal of the flow (RemoveFlows).
	recreatedFlows map[string]bool

	// recordedQosData is the QoS data that changes on the record alone, because the UE and the radio do
	// not have its flow, or are told to drop it: what it is now, or nil when the PCF deleted it.
	recordedQosData map[string]*models.QosData

	// decided is the policy of the session with the update applied. A report of the update's outcome is
	// answered with respect to it (ReportAnswer).
	decided decidedPolicy

	// ruleQosData is the QoS data the rules the update adds or changes refer to, by name, as the session
	// will have it. A decision need not repeat QoS data it has provided before (TS 29.512 clause
	// 4.2.6.2.1), so it is not always in the decision.
	ruleQosData map[string]*models.QosData

	// relevant SM Policy Decision from PCF
	SmPolicyDecision *models.SmPolicyDecision

	// Corrective marks an update produced by RemoveFlows rather than by the PCF: the realignment
	// that follows a partial rejection, withdrawing the flows the radio refused. The flows it
	// deletes were never established at the radio, so unlike an ordinary deletion it has nothing
	// to ask the radio to release for them. Only the established flows its withdrawn rules leave
	// without a rule are released (ReleaseOrphanedFlows).
	Corrective bool

	// AnswersReport marks an update the PCF decided in its answer to a report of PCC rule outcomes, and
	// not in a notification. What its own report is answered with is applied only where it removes
	// something, so that the two cannot go on prompting each other.
	AnswersReport bool

	// AnsweredRules are the PCC rules reported on in the chain of reports and answers an update that
	// AnswersReport belongs to, before its own report (ReportedRules).
	AnsweredRules map[string]bool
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

	// Released names the QoS data whose flow was released with its last PCC rule, and not created since:
	// a rule using it again can have been refused by the radio. The PCF has not
	// deleted the data, and can refer to it again without repeating it (TS 29.512 clause 4.2.6.1);
	// the flow then has to be created anew.
	Released map[string]bool
}

// markReleased records that the flow of the named QoS data is gone from the UE and the radio.
func (obj *SmCtxtQosData) markReleased(name string) {
	if obj.Released == nil {
		obj.Released = make(map[string]bool)
	}
	obj.Released[name] = true
	delete(obj.Unconfirmed, name)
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
// control, charging or condition data added, modified or deleted, no session rule added or deleted,
// and no change to the session rule in force.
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

	if u.ChgDataUpdate.changes() {
		return false
	}

	return true
}

// ChangesOnlyCharging reports whether the update changes the charging data in force, or the
// charging data established rules refer to, and nothing else. Neither the UE, the radio nor the user
// plane carries charging data, so such an update is recorded without a modification.
func (u *PolicyUpdate) ChangesOnlyCharging() bool {
	if u == nil {
		return false
	}
	rules, references := u.PccRuleUpdate.withoutChargingOnly()
	if !u.ChgDataUpdate.changes() && !references {
		return false
	}
	withoutCharging := *u
	withoutCharging.ChgDataUpdate = nil
	withoutCharging.PccRuleUpdate = rules
	return withoutCharging.ChangesNothing()
}

// BuildSmPolicyUpdate is the update a decision of the PCF makes to the committed policy. An entry
// of the decision that modifies one the session has carries only what it changes, and is read as
// the entry it makes (completeDecision): the update, and its SmPolicyDecision, hold whole entries.
func BuildSmPolicyUpdate(smCtxtPolData *SmCtxtPolicyData, smPolicyDecision *models.SmPolicyDecision) *PolicyUpdate {
	normalizeSessionAmbrRates(smPolicyDecision)

	return buildSmPolicyUpdate(smCtxtPolData, completeDecision(smPolicyDecision, smCtxtPolData))
}

// buildSmPolicyUpdate is BuildSmPolicyUpdate for a decision whose entries are whole already, and
// replace those of the committed policy as they are.
func buildSmPolicyUpdate(smCtxtPolData *SmCtxtPolicyData, smPolicyDecision *models.SmPolicyDecision) *PolicyUpdate {
	update := &PolicyUpdate{}

	// Keep copy of SmPolicyDecision received from PCF
	update.SmPolicyDecision = smPolicyDecision

	// Qos Flows update
	update.QosFlowUpdate = GetQosFlowDescUpdate(smPolicyDecision.GetQosDecs(), smCtxtPolData.SmCtxtQosData.QosData)
	update.QosFlowUpdate.redriveUnconfirmed(smPolicyDecision.GetQosDecs(), smCtxtPolData.SmCtxtQosData.Unconfirmed)

	// Pcc Rules update
	update.PccRuleUpdate = GetPccRulesUpdate(smPolicyDecision.GetPccRules(), smCtxtPolData.SmCtxtPccRules.PccRules)
	update.OrphanedFlows = orphanedFlows(smCtxtPolData, update.PccRuleUpdate, update.QosFlowUpdate)
	update.resolveRuleQosData(smCtxtPolData)
	update.settleReleasedFlows(smCtxtPolData.SmCtxtQosData.Released)
	update.decided = policyDecidedBy(smPolicyDecision, smCtxtPolData)

	// Session Rules update
	update.SessRuleUpdate = GetSessionRulesUpdate(smPolicyDecision.GetSessRules(),
		smCtxtPolData.SmCtxtSessionRules.SessionRules, smCtxtPolData.SmCtxtSessionRules.ActiveRuleName)

	// Traffic Control Data update
	update.TCUpdate = GetTrafficControlUpdate(smPolicyDecision.GetTraffContDecs(), smCtxtPolData.SmCtxtTCData.TrafficControlData)

	// Charging Data update
	update.ChgDataUpdate = GetChargingDataUpdate(smPolicyDecision.GetChgDecs(), smCtxtPolData.SmCtxtChargingData.ChargingData)

	// Condition Data update
	update.CondDataUpdate = GetConditionDataUpdate(smPolicyDecision.GetConds(), smCtxtPolData.SmCtxtCondData.CondData)

	return update
}

// normalizeSessionAmbrRates canonicalizes the session AMBR on every decided session rule, in
// place, before anything downstream reads it.
//
// The session AMBR reaches three converters as one raw string: the gNB's (sessionAmbrToBps), the
// user plane's (util.BitRateTokbps) and the UE's (sessionAmbrForNas). All three match the unit
// case-insensitively, but they disagree on spacing: the gNB's and the user plane's read the raw
// string with util.ParseBitRate, which splits on a single space, while the UE's normalizes first.
// So a spelling such as "100Mbps", "10  Mbps" or " 10 Mbps" reaches the UE as a rate and the
// radio and user plane as zero, a live mismatch between what the UE is told and what is enforced.
// Normalizing separately in each converter would only move the mismatch around; done once here,
// every reader of this decision sees the same canonical string.
func normalizeSessionAmbrRates(smPolicyDecision *models.SmPolicyDecision) {
	for _, rule := range smPolicyDecision.GetSessRules() {
		// A null entry is a deletion, which has no rate to normalize.
		if rule == nil || !rule.HasAuthSessAmbr() {
			continue
		}
		rule.AuthSessAmbr.Uplink = util.NormalizeBitRate(rule.AuthSessAmbr.GetUplink())
		rule.AuthSessAmbr.Downlink = util.NormalizeBitRate(rule.AuthSessAmbr.GetDownlink())
	}
}

func CommitSmPolicyDecision(smCtxtPolData *SmCtxtPolicyData, smPolicyUpdate *PolicyUpdate) error {
	// Update Qos Flows
	if smPolicyUpdate.QosFlowUpdate != nil {
		CommitQosFlowDescUpdate(smCtxtPolData, smPolicyUpdate.QosFlowUpdate)
	}
	for name := range smPolicyUpdate.OrphanedFlows {
		smCtxtPolData.SmCtxtQosData.markReleased(name)
	}
	for name, qosData := range smPolicyUpdate.recordedQosData {
		if qosData == nil {
			delete(smCtxtPolData.SmCtxtQosData.QosData, name)
			delete(smCtxtPolData.SmCtxtQosData.Released, name)
			continue
		}
		smCtxtPolData.SmCtxtQosData.QosData[name] = qosData
		smCtxtPolData.SmCtxtQosData.markReleased(name)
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

	// Update Charging Data
	if smPolicyUpdate.ChgDataUpdate != nil {
		CommitChargingDataUpdate(smCtxtPolData, smPolicyUpdate.ChgDataUpdate)
	}

	// Update Condition Data
	if smPolicyUpdate.CondDataUpdate != nil {
		CommitConditionDataUpdate(smCtxtPolData, smPolicyUpdate.CondDataUpdate)
	}

	return nil
}
