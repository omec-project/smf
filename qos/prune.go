// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
)

// RemoveFlows drops the given QoS flow identifiers from an update that has not been committed,
// together with any PCC rule that referenced them.
//
// The radio access network can establish part of a modification and refuse the rest. What it
// established is what the session has, so the update the SMF is about to record must describe
// that rather than what was attempted — otherwise the next modification computes its delta
// against flows that do not exist.
//
// Rules are dropped alongside their flows deliberately. A PCC rule whose referenced QoS data was
// never established would be recorded as active while nothing enforces it, which is the same
// class of divergence in a different place.
//
// A refused change to an established flow is not a refused flow. The radio keeps the flow on the
// parameters it had, so the change is dropped from the update and the flow is left in place:
// withdrawing it would take away a flow whose bearer still exists, and with it every unchanged rule
// that refers to it. The UE and the user plane keep the parameters they were given until a later
// modification replaces them. Putting the previous ones back would need the record from before
// the update, which the update does not carry.
//
// Nor is the QoS data of a refused addition always new. A rule can have used again a flow released
// earlier, whose data the PCF provided then and has not deleted (TS 29.512 clause 4.2.6.1). That data
// stays on the record as it was decided, with its flow released, for a later rule to refer to.
//
// It returns a delete-only update describing the refused additions it removed, or nil if there
// were none. That is what the corrective modification is built from: the UE was told these flows
// were authorized and has to be told they are not, and their identities are only available here.
func (u *PolicyUpdate) RemoveFlows(refused map[uint8]bool) *PolicyUpdate {
	if u == nil || len(refused) == 0 {
		return nil
	}

	removedQosIDs := make(map[string]bool)
	removedFlows := make(map[string]*models.QosData)
	removedRules := make(map[string]*models.PccRule)
	corrective := &PolicyUpdate{}

	if u.QosFlowUpdate != nil {
		for _, flows := range []struct {
			entries map[string]*models.QosData
			added   bool
		}{{u.QosFlowUpdate.add, true}, {u.QosFlowUpdate.mod, false}} {
			for qosID, flow := range flows.entries {
				// Read from the same field the modify request was built from, and parse it the
				// same way. QosDecs is specified to be keyed by the qosId of its entry -- the
				// openapi model says so and the PCF this core ships writes it that way -- so for
				// a conformant decision the key and the field agree, and this is not a fix to a
				// divergence. What it does is keep both sides of the exchange reading the same
				// source, and refuse at full width: GetQosFlowIdFromQosId narrows to uint8, so a
				// QoS id of 257 matched a refusal of QFI 1. A flow whose QosId cannot be an
				// identifier was never in the request, so no refusal can be about it.
				flowID, err := ParseQosFlowId(flow.GetQosId())
				if err != nil {
					continue
				}

				if !refused[flowID] {
					continue
				}

				delete(flows.entries, qosID)
				if !flows.added {
					logger.QosLog.Warnf("the radio access network refused the change to established QoS flow %d; it keeps the flow on its previous parameters, while the UE and the user plane keep the changed ones until a later modification",
						flowID)
					continue
				}
				removedQosIDs[qosID] = true
				removedFlows[qosID] = flow
				if u.recreatedFlows[qosID] {
					// On both: the update is committed first when the radio answers first, and the
					// correction, which deletes the flow, always last.
					u.recordQosData(qosID, flow)
					corrective.recordQosData(qosID, flow)
				}
			}
		}
	}

	if len(removedQosIDs) == 0 {
		return nil
	}

	if u.PccRuleUpdate != nil {
		for _, rules := range []map[string]*models.PccRule{u.PccRuleUpdate.add, u.PccRuleUpdate.mod} {
			for ruleID, rule := range rules {
				if rule == nil {
					continue
				}
				for _, qosID := range rule.GetRefQosData() {
					if removedQosIDs[qosID] {
						removedRules[ruleID] = rule
						delete(rules, ruleID)
						break
					}
				}
			}
		}
	}

	corrective.QosFlowUpdate = &QosFlowsUpdate{
		add: map[string]*models.QosData{},
		mod: map[string]*models.QosData{},
		del: removedFlows,
	}
	corrective.PccRuleUpdate = &PccRulesUpdate{
		add: map[string]*models.PccRule{},
		mod: map[string]*models.PccRule{},
		del: removedRules,
	}
	corrective.SmPolicyDecision = u.SmPolicyDecision
	corrective.Corrective = true

	return corrective
}

// WithdrawRefused is RemoveFlows for a modification the radio refused as a whole: the PCC rules it
// added go too when they are on flows the session already had, since the radio took nothing of it.
func (u *PolicyUpdate) WithdrawRefused(flows map[uint8]bool) *PolicyUpdate {
	corrective := u.RemoveFlows(flows)
	if u == nil || len(u.PccRuleUpdate.GetAddPccRuleUpdate()) == 0 {
		return corrective
	}

	if corrective == nil {
		corrective = &PolicyUpdate{
			QosFlowUpdate: &QosFlowsUpdate{
				add: map[string]*models.QosData{},
				mod: map[string]*models.QosData{},
				del: map[string]*models.QosData{},
			},
			PccRuleUpdate: &PccRulesUpdate{
				add: map[string]*models.PccRule{},
				mod: map[string]*models.PccRule{},
				del: map[string]*models.PccRule{},
			},
			SmPolicyDecision: u.SmPolicyDecision,
			Corrective:       true,
		}
	}
	maps.Copy(corrective.PccRuleUpdate.del, u.PccRuleUpdate.add)
	clear(u.PccRuleUpdate.add)

	return corrective
}

// ReleaseOrphanedFlows makes a correction of a committed update release the flows that the PCC rules
// it withdraws leave without a rule. Those flows were established before the update, so the radio and
// the UE have them: a whole refusal that withdraws the rules the update added on a flow whose other
// rules the update deleted leaves the flow with none, and it is released as in an ordinary decision
// (OrphanedFlows). The flows the correction deletes are the refused new ones, never established, and
// are not counted. committed is the record with the update committed.
func (u *PolicyUpdate) ReleaseOrphanedFlows(committed *SmCtxtPolicyData) {
	if u == nil {
		return
	}
	u.OrphanedFlows = orphanedFlows(committed, u.PccRuleUpdate, u.QosFlowUpdate)
}

// RefusedFlowSet turns the radio access network's refused QoS flow identifiers into the form
// RemoveFlows expects.
//
// Values outside the valid QoS flow identifier range are dropped rather than narrowed. TS 23.501
// table 5.7.1.1 gives the range as 1 to 63; 0 is not assignable. That matters here because
// GetQosFlowIdFromQosId returns 0 for a QoS identifier it cannot parse, so admitting 0 would let
// an unparseable identifier and a malformed report from the gNB combine to delete a flow the
// radio access network never refused.
func RefusedFlowSet(qfis []int64) map[uint8]bool {
	set := make(map[uint8]bool, len(qfis))
	for _, qfi := range qfis {
		if qfi < 1 || qfi > 63 {
			logger.CtxLog.Warnf("ignoring out-of-range QoS flow identifier %d reported as refused", qfi)
			continue
		}
		set[uint8(qfi)] = true
	}
	return set
}
