// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"maps"
	"slices"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// The PCF is told what became of the PCC rules it installs or modifies in an established session: that
// their resources were allocated, when it asked to be told (TS 29.512 clause 4.2.4.14), and that they
// failed, always (clause 4.2.4.15). The rules a session is established with are not reported yet: the
// flows the radio refuses in its answer to the setup are not read. An IMS application function learns from these whether a call has its media
// flows; without them the PCF keeps a refused rule, and the guaranteed rate it took, as installed.
//
// An outcome is final when both the UE and the radio have answered, in either order, so each is
// reported where the later of the two answers is handled, or where the modification is given up.

// sendRuleReports is behind a seam so a test can see the reports without a PCF. It returns at once:
// its callers hold SMLock, and the PCF's answer is not waited for under it.
var sendRuleReports = func(smContext *smfContext.SMContext, reports []models.RuleReport) {
	go func() {
		if statusCode, err := consumer.SendSMPolicyAssociationUpdateRuleReports(smContext, reports); err != nil {
			smContext.SubPduSessLog.Errorf("reporting %d PCC rule outcome(s) to the PCF failed, http status %d: %v",
				len(reports), statusCode, err)
		}
	}()
}

// radioAnswer is what the radio made of a modification.
type radioAnswer struct {
	// refusedQFIs are the flows it refused.
	refusedQFIs []int64
	// wholly says it refused the modification itself, with the rules that add or change no flow.
	wholly bool
	// committed says the update was already on the session's record when the radio answered, so that
	// withdrawing a refused flow takes its rules with it rather than leaving them as they were.
	committed bool
}

// reportAnsweredLocked reports the outcome of a modification the UE has accepted and the radio has
// answered. It is called with the update as the PCF decided it, before the refused flows are pruned
// from it. The QoS data of a rule that stays although its change was refused is marked unconfirmed, so
// that the PCF deciding the same again is a change to make. The caller holds SMLock.
func reportAnsweredLocked(smContext *smfContext.SMContext, update *qos.PolicyUpdate, answer radioAnswer) {
	if update == nil || update.Corrective {
		return
	}

	// The flows refused, by the name the rules refer to them by, and whether the update added them.
	refusedSet := qos.RefusedFlowSet(answer.refusedQFIs)
	refused := make(map[string]bool)
	for _, flows := range []struct {
		entries map[string]*models.QosData
		added   bool
	}{{update.QosFlowUpdate.GetAdded(), true}, {update.QosFlowUpdate.GetModified(), false}} {
		for qosID, flow := range flows.entries {
			if qfi, err := qos.ParseQosFlowId(flow.GetQosId()); err == nil && refusedSet[qfi] {
				refused[qosID] = flows.added
			}
		}
	}

	added := update.PccRuleUpdate.GetAddPccRuleUpdate()
	outcome := ruleOutcome{}
	rules := rulesAfter(smContext, update)
	for ruleID, rule := range rules {
		for _, qosID := range rule.GetRefQosData() {
			flowAdded, isRefused := refused[qosID]
			if !isRefused {
				continue
			}
			// A rule on a flow that was never built is gone, unless it had an earlier version to keep.
			// One on an established flow whose change was refused stays.
			if _, isNew := added[ruleID]; flowAdded && (isNew || answer.committed) {
				outcome.fail(ruleID, models.RULESTATUS_INACTIVE)
			} else {
				outcome.fail(ruleID, models.RULESTATUS_ACTIVE)
			}
			break
		}
	}
	if answer.wholly {
		outcome.failUpdate(smContext, update, models.RULESTATUS_INACTIVE)
	}

	for _, ruleID := range allocationReportsRequested(update.SmPolicyDecision) {
		rule, installed := rules[ruleID]
		if installed && !outcome.failed(ruleID) && !awaitsConfirmation(smContext, update, rule) {
			outcome.allocated = append(outcome.allocated, ruleID)
		}
	}
	// After the allocations are read: the marks are of this answer.
	outcome.markUnconfirmed(smContext, rules)

	if reports := outcome.reports(models.FAILURECODE_RES_ALLO_FAIL); len(reports) > 0 {
		sendRuleReports(smContext, reports)
	}
}

// awaitsConfirmation reports whether rule is on a flow whose last change the radio did not confirm, and
// which update did not ask it about again.
func awaitsConfirmation(smContext *smfContext.SMContext, update *qos.PolicyUpdate, rule *models.PccRule) bool {
	return slices.ContainsFunc(rule.GetRefQosData(), func(qosID string) bool {
		return smContext.SmPolicyData.SmCtxtQosData.Unconfirmed[qosID] &&
			update.QosFlowUpdate.GetModified()[qosID] == nil && update.QosFlowUpdate.GetAdded()[qosID] == nil
	})
}

// reportUnansweredLocked reports a modification the UE completed and the radio never answered. Its
// resources may well be there -- the radio passes the Command on only with part of the modification
// accepted (TS 38.413 clause 8.2.3.2) -- so nothing is withdrawn, and the rules it added are reported as
// what they are in the SMF, active, with the failure to confirm their resources. What to do about them
// is the PCF's decision. The caller holds SMLock.
func reportUnansweredLocked(smContext *smfContext.SMContext, update *qos.PolicyUpdate) {
	if update == nil || update.Corrective {
		return
	}

	outcome := ruleOutcome{}
	outcome.failUpdate(smContext, update, models.RULESTATUS_ACTIVE)
	outcome.markUnconfirmed(smContext, smContext.SmPolicyData.SmCtxtPccRules.PccRules)

	if reports := outcome.reports(models.FAILURECODE_RES_ALLO_FAIL); len(reports) > 0 {
		sendRuleReports(smContext, reports)
	}
}

// reportAbandonedLocked reports that none of a modification was applied: the rules it added are not
// installed, and the ones it changed are as they were. The caller holds SMLock.
func reportAbandonedLocked(smContext *smfContext.SMContext, update *qos.PolicyUpdate, failureCode models.FailureCode) {
	if update == nil || update.Corrective {
		return
	}

	outcome := ruleOutcome{}
	outcome.failUpdate(smContext, update, models.RULESTATUS_INACTIVE)

	if reports := outcome.reports(failureCode); len(reports) > 0 {
		sendRuleReports(smContext, reports)
	}
}

// rulesAfter are the PCC rules of the session with update applied, whether or not it is on the
// record yet.
func rulesAfter(smContext *smfContext.SMContext, update *qos.PolicyUpdate) map[string]*models.PccRule {
	rules := make(map[string]*models.PccRule)
	maps.Copy(rules, smContext.SmPolicyData.SmCtxtPccRules.PccRules)
	for ruleID := range update.PccRuleUpdate.GetDelPccRuleUpdate() {
		delete(rules, ruleID)
	}
	maps.Copy(rules, update.PccRuleUpdate.GetModPccRuleUpdate())
	maps.Copy(rules, update.PccRuleUpdate.GetAddPccRuleUpdate())

	return rules
}

// allocationReportsRequested are the PCC rules whose successful resource allocation the PCF asked
// to be told of in decision (TS 29.512 clause 4.2.6.5.5).
func allocationReportsRequested(decision *models.SmPolicyDecision) []string {
	var ruleIDs []string
	for _, requested := range decision.GetLastReqRuleData() {
		if slices.Contains(requested.GetReqData(), models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO) {
			ruleIDs = append(ruleIDs, requested.GetRefPccRuleIds()...)
		}
	}
	slices.Sort(ruleIDs)

	return slices.Compact(ruleIDs)
}

// ruleOutcome is what became of the PCC rules of one modification.
type ruleOutcome struct {
	allocated []string
	failures  map[string]models.RuleStatus
}

func (o *ruleOutcome) fail(ruleID string, status models.RuleStatus) {
	if o.failures == nil {
		o.failures = make(map[string]models.RuleStatus)
	}
	if _, exists := o.failures[ruleID]; !exists {
		o.failures[ruleID] = status
	}
}

// failUpdate fails every rule update adds, with addedStatus, and every one it changes: itself, or
// through the QoS data or the traffic control data it refers to, which modifies the rule as well
// (TS 29.512 clause 4.2.6.2.1).
func (o *ruleOutcome) failUpdate(smContext *smfContext.SMContext, update *qos.PolicyUpdate, addedStatus models.RuleStatus) {
	for ruleID := range update.PccRuleUpdate.GetAddPccRuleUpdate() {
		o.fail(ruleID, addedStatus)
	}
	for ruleID := range update.PccRuleUpdate.GetModPccRuleUpdate() {
		o.fail(ruleID, models.RULESTATUS_ACTIVE)
	}

	modifiedQos, modifiedTc := update.QosFlowUpdate.GetModified(), update.TCUpdate.GetModified()
	deleted := update.PccRuleUpdate.GetDelPccRuleUpdate()
	for ruleID, rule := range smContext.SmPolicyData.SmCtxtPccRules.PccRules {
		if _, gone := deleted[ruleID]; gone {
			continue
		}
		if slices.ContainsFunc(rule.GetRefQosData(), func(qosID string) bool { return modifiedQos[qosID] != nil }) ||
			slices.ContainsFunc(rule.GetRefTcData(), func(tcID string) bool { return modifiedTc[tcID] != nil }) {
			o.fail(ruleID, models.RULESTATUS_ACTIVE)
		}
	}
}

// markUnconfirmed marks the QoS data of the rules that stay although the radio did not confirm them.
func (o *ruleOutcome) markUnconfirmed(smContext *smfContext.SMContext, rules map[string]*models.PccRule) {
	for ruleID, status := range o.failures {
		if status == models.RULESTATUS_ACTIVE {
			smContext.SmPolicyData.SmCtxtQosData.MarkUnconfirmed(rules[ruleID].GetRefQosData()...)
		}
	}
}

func (o *ruleOutcome) failed(ruleID string) bool {
	_, failed := o.failures[ruleID]
	return failed
}

// reports are the rule reports of the outcome: one for the rules whose resources were allocated,
// and one for the failed rules of each status. A rule that is still active as it was before the
// change that failed is told from one that was allocated by its failure code.
func (o *ruleOutcome) reports(failureCode models.FailureCode) []models.RuleReport {
	var reports []models.RuleReport
	if len(o.allocated) > 0 {
		reports = append(reports, *models.NewRuleReport(o.allocated, models.RULESTATUS_ACTIVE))
	}
	for _, status := range []models.RuleStatus{models.RULESTATUS_INACTIVE, models.RULESTATUS_ACTIVE} {
		var ruleIDs []string
		for _, ruleID := range slices.Sorted(maps.Keys(o.failures)) {
			if o.failures[ruleID] == status {
				ruleIDs = append(ruleIDs, ruleID)
			}
		}
		if len(ruleIDs) == 0 {
			continue
		}
		report := models.NewRuleReport(ruleIDs, status)
		report.SetFailureCode(failureCode)
		reports = append(reports, *report)
	}

	return reports
}
