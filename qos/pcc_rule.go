// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"

	"github.com/omec-project/openapi/v2/models"
)

type PccRulesUpdate struct {
	add, mod, del map[string]*models.PccRule
}

func GetPccRulesUpdate(pcfPccRules map[string]*models.PccRule, ctxtPccRules map[string]*models.PccRule) *PccRulesUpdate {
	if len(pcfPccRules) == 0 {
		return nil
	}

	change := PccRulesUpdate{
		add: make(map[string]*models.PccRule),
		mod: make(map[string]*models.PccRule),
		del: make(map[string]*models.PccRule),
	}

	// Compare against Ctxt rules to get added or modified rules
	for name, pcfRule := range pcfPccRules {
		rule := models.NewPccRuleWithDefaults()
		if pcfRule != nil {
			*rule = *pcfRule
		}
		// an entry with no identifier is a deletion
		if rule.GetPccRuleId() == "" {
			change.del[name] = rule
			continue
		}

		// match against SM ctxt Rules for add/mod
		if ctxtrule := ctxtPccRules[name]; ctxtrule == nil {
			change.add[name] = rule
		} else if GetPccRuleChanges(rule, ctxtrule) {
			change.mod[name] = rule
		}
	}

	return &change
}

func CommitPccRulesUpdate(smCtxtPolData *SmCtxtPolicyData, update *PccRulesUpdate) {
	// Iterate through Add/Mod/Del rules

	// Add new Rules
	if len(update.add) > 0 {
		maps.Copy(smCtxtPolData.SmCtxtPccRules.PccRules, update.add)
	}

	// Modified rules replace what was committed, for the reason CommitQosFlowDescUpdate gives: a
	// rule re-pointed at other QoS data would otherwise be recorded as still pointing at the old.
	maps.Copy(smCtxtPolData.SmCtxtPccRules.PccRules, update.mod)

	// Del Rules
	if len(update.del) > 0 {
		for name := range update.del {
			delete(smCtxtPolData.SmCtxtPccRules.PccRules, name)
		}
	}
}

// Get the difference between 2 pcc rules
func GetPccRuleChanges(s, d *models.PccRule) bool {
	if s == nil || d == nil {
		return true
	}

	// By value, for the reason GetQosDataChanges gives: compared by pointer, every rule of a decoded
	// decision read as modified.
	if s.GetPccRuleId() != d.GetPccRuleId() ||
		!sameValue(s.AppId, d.AppId) ||
		!sameValue(s.ContVer, d.ContVer) ||
		!sameValue(s.Precedence, d.Precedence) ||
		!sameNullable(s.AfSigProtocol, d.AfSigProtocol) ||
		// appReloc defaults to false (TS 29.512 clause 5.6.2.6).
		s.GetAppReloc() != d.GetAppReloc() ||
		!sameNullable(s.RefCondData, d.RefCondData) {
		return true
	}

	if !stringSlicesEqual(s.GetRefQosData(), d.GetRefQosData()) ||
		!stringSlicesEqual(s.GetRefTcData(), d.GetRefTcData()) ||
		!stringSlicesEqual(s.GetRefChgData(), d.GetRefChgData()) ||
		!stringSlicesEqual(s.GetRefUmData(), d.GetRefUmData()) {
		return true
	}

	if len(s.GetFlowInfos()) != len(d.GetFlowInfos()) {
		return true
	}
	for i := range s.GetFlowInfos() {
		sf, df := s.GetFlowInfos()[i], d.GetFlowInfos()[i]
		if sf.GetFlowDescription() != df.GetFlowDescription() ||
			sf.GetPackFiltId() != df.GetPackFiltId() ||
			sf.GetFlowDirection() != df.GetFlowDirection() ||
			sf.HasPacketFilterUsage() != df.HasPacketFilterUsage() ||
			(sf.HasPacketFilterUsage() && sf.GetPacketFilterUsage() != df.GetPacketFilterUsage()) {
			return true
		}
	}

	return false
}

// Helper to compare two string slices (order matters)
func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// GetModPccRuleUpdate returns the established rules the decision changes.
func (upd *PccRulesUpdate) GetModPccRuleUpdate() map[string]*models.PccRule {
	if upd == nil {
		return nil
	}

	return upd.mod
}

func (upd *PccRulesUpdate) GetAddPccRuleUpdate() map[string]*models.PccRule {
	if upd == nil {
		return nil
	}

	return upd.add
}

// GetDelPccRuleUpdate returns the rules the decision withdraws. The NAS flow descriptions fall
// back to these when a decision carries no QoS-flow update, and the NGAP release list has to see
// the same set or the UE and the radio are told different things.
func (upd *PccRulesUpdate) GetDelPccRuleUpdate() map[string]*models.PccRule {
	if upd == nil {
		return nil
	}

	return upd.del
}
