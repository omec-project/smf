// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

func chargingData(id string, ratingGroup int32) *models.ChargingData {
	chg := models.NewChargingData(id)
	chg.SetRatingGroup(ratingGroup)
	return chg
}

func committedWithCharging() *SmCtxtPolicyData {
	var committed SmCtxtPolicyData
	committed.Initialize()
	rule := models.NewPccRule("r")
	rule.SetRefChgData([]string{"c"})
	committed.SmCtxtPccRules.PccRules["r"] = rule
	committed.SmCtxtChargingData.ChargingData["c"] = chargingData("c", 10)
	return &committed
}

// Charging data is part of the policy in force: a decision's entry replaces the committed one, an
// empty entry deletes it, and an entry the decision leaves out stays (TS 29.512 clause 4.2.6.1).
// Before, the SMF kept none of it, so a rule's rating group could not be read once the decision
// that carried it was committed.
func TestChargingDataIsCommittedWithTheDecision(t *testing.T) {
	committed := committedWithCharging()
	committed.SmCtxtChargingData.ChargingData["gone"] = chargingData("gone", 30)

	decision := &models.SmPolicyDecision{}
	decision.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11), "gone": {}, "new": chargingData("new", 40)})
	if err := CommitSmPolicyDecision(committed, BuildSmPolicyUpdate(committed, decision)); err != nil {
		t.Fatalf("CommitSmPolicyDecision: %v", err)
	}

	got := committed.SmCtxtChargingData.ChargingData
	if got["c"].GetRatingGroup() != 11 || got["new"].GetRatingGroup() != 40 {
		t.Errorf("committed charging data %v, want c on 11 and new on 40", got)
	}
	if _, ok := got["gone"]; ok {
		t.Error("charging data the decision deleted is still committed")
	}
	if rg := DecidedChargingData(&models.SmPolicyDecision{}, committed, "c").GetRatingGroup(); rg != 11 {
		t.Errorf("a later decision that leaves the entry out reads rating group %d, want the committed 11", rg)
	}
}

// An update that changes only charging data is one for the user plane alone; one that also changes
// something the UE carries is not, and repeating the charging data unchanged changes nothing.
func TestAChargingOnlyUpdateIsToldApart(t *testing.T) {
	committed := committedWithCharging()

	edit := &models.SmPolicyDecision{}
	edit.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11)})
	if u := BuildSmPolicyUpdate(committed, edit); !u.ChangesOnlyCharging() || u.ChangesNothing() {
		t.Errorf("an edit of the rating group alone: only charging %v, nothing %v; want true, false",
			u.ChangesOnlyCharging(), u.ChangesNothing())
	}

	repeat := &models.SmPolicyDecision{}
	repeat.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 10)})
	if u := BuildSmPolicyUpdate(committed, repeat); u.ChangesOnlyCharging() || !u.ChangesNothing() {
		t.Error("charging data repeated unchanged reads as a change")
	}

	withRule := models.NewSmPolicyDecision()
	withRule.SetPccRules(map[string]*models.PccRule{"other": models.NewPccRule("other")})
	withRule.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11)})
	if BuildSmPolicyUpdate(committed, withRule).ChangesOnlyCharging() {
		t.Error("an update that also adds a PCC rule reads as charging-only")
	}
}

// The revert of an abandoned charging change puts the committed charging data back.
func TestTheRevertPutsChargingDataBack(t *testing.T) {
	committed := committedWithCharging()

	abandoned := &models.SmPolicyDecision{}
	abandoned.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11), "new": chargingData("new", 40)})
	revert := RevertOf(committed, BuildSmPolicyUpdate(committed, abandoned))

	chgDecs := revert.SmPolicyDecision.GetChgDecs()
	if chgDecs["c"].GetRatingGroup() != 10 {
		t.Errorf("the revert sets rating group %d on c, want the committed 10", chgDecs["c"].GetRatingGroup())
	}
	if chgDecs["new"] == nil || chgDecs["new"].GetChgId() != "" {
		t.Errorf("the revert does not delete the charging data the abandoned update added: %v", chgDecs["new"])
	}
	if committed.SmCtxtChargingData.ChargingData["c"].GetRatingGroup() != 10 {
		t.Error("computing the revert changed the committed charging data")
	}
}
