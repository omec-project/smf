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
	// chargingOnly names the rules in mod whose only change is the charging data they refer to.
	chargingOnly map[string]bool
}

func GetPccRulesUpdate(pcfPccRules map[string]*models.PccRule, ctxtPccRules map[string]*models.PccRule) *PccRulesUpdate {
	if len(pcfPccRules) == 0 {
		return nil
	}

	change := PccRulesUpdate{
		add:          make(map[string]*models.PccRule),
		mod:          make(map[string]*models.PccRule),
		del:          make(map[string]*models.PccRule),
		chargingOnly: make(map[string]bool),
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
			if changesOnlyChargingReference(rule, ctxtrule) {
				change.chargingOnly[name] = true
			}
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

// changesOnlyChargingReference reports whether s differs from d in the charging data it refers to
// and in nothing else.
func changesOnlyChargingReference(s, d *models.PccRule) bool {
	sameReference := *s
	sameReference.SetRefChgData(d.GetRefChgData())
	return !GetPccRuleChanges(&sameReference, d)
}

// ChangesOnlyChargingOf reports whether the decision's only change to established rule name is the
// charging data it refers to, which neither the UE nor the radio carries.
func (upd *PccRulesUpdate) ChangesOnlyChargingOf(name string) bool {
	if upd == nil {
		return false
	}
	_, modified := upd.mod[name]
	return modified && upd.chargingOnly[name]
}

// withoutChargingOnly is upd without the rules whose only change is the charging data they refer
// to, and whether it left any out.
func (upd *PccRulesUpdate) withoutChargingOnly() (*PccRulesUpdate, bool) {
	if upd == nil {
		return nil, false
	}
	rest := *upd
	rest.mod = make(map[string]*models.PccRule, len(upd.mod))
	for name, rule := range upd.mod {
		if !upd.chargingOnly[name] {
			rest.mod[name] = rule
		}
	}
	return &rest, len(rest.mod) < len(upd.mod)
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
