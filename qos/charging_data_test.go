// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"
	"slices"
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

	decision := models.NewSmPolicyDecision()
	decision.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11), "gone": models.NewChargingData(""), "new": chargingData("new", 40)})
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
	if rg := DecidedChargingData(models.NewSmPolicyDecision(), committed, "c").GetRatingGroup(); rg != 11 {
		t.Errorf("a later decision that leaves the entry out reads rating group %d, want the committed 11", rg)
	}
}

// An update that changes only charging data, or only the charging data a rule refers to, is one for
// the user plane alone; one that also changes something the UE carries is not, and repeating the
// charging data unchanged changes nothing.
func TestAChargingOnlyUpdateIsToldApart(t *testing.T) {
	committed := committedWithCharging()

	edit := models.NewSmPolicyDecision()
	edit.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11)})
	if u := BuildSmPolicyUpdate(committed, edit); !u.ChangesOnlyCharging() || u.ChangesNothing() {
		t.Errorf("an edit of the rating group alone: only charging %v, nothing %v; want true, false",
			u.ChangesOnlyCharging(), u.ChangesNothing())
	}

	repeat := models.NewSmPolicyDecision()
	repeat.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 10)})
	if u := BuildSmPolicyUpdate(committed, repeat); u.ChangesOnlyCharging() || !u.ChangesNothing() {
		t.Error("charging data repeated unchanged reads as a change")
	}

	// A rule re-pointed at other charging data the session holds: only the reference changes.
	committed.SmCtxtChargingData.ChargingData["c2"] = chargingData("c2", 20)
	repointed := models.NewPccRule("r")
	repointed.SetRefChgData([]string{"c2"})
	repoint := models.NewSmPolicyDecision()
	repoint.SetPccRules(map[string]*models.PccRule{"r": repointed})
	if u := BuildSmPolicyUpdate(committed, repoint); !u.ChangesOnlyCharging() || !u.PccRuleUpdate.ChangesOnlyChargingOf("r") {
		t.Errorf("a rule re-pointed at other charging data: only charging %v, rule only charging %v; want both true",
			u.ChangesOnlyCharging(), u.PccRuleUpdate.ChangesOnlyChargingOf("r"))
	}

	repointedAndMoved := models.NewPccRule("r")
	repointedAndMoved.SetRefChgData([]string{"c2"})
	repointedAndMoved.SetPrecedence(5)
	alsoMoved := models.NewSmPolicyDecision()
	alsoMoved.SetPccRules(map[string]*models.PccRule{"r": repointedAndMoved})
	if u := BuildSmPolicyUpdate(committed, alsoMoved); u.ChangesOnlyCharging() || u.PccRuleUpdate.ChangesOnlyChargingOf("r") {
		t.Error("a rule re-pointed at other charging data and given a new precedence reads as charging-only")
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

	abandoned := models.NewSmPolicyDecision()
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

// A PCF answering a report of PCC rule outcomes can change a rule's charging data alone. That change
// modifies the rule (TS 29.512 clause 4.2.6.2.1): it is left to carry out, and a request about the rule's
// allocation stays with it. Charging data the answer repeats is in force, and leaves nothing to do.
func TestAReportAnswerCarriesAChargingDataChange(t *testing.T) {
	allocation := []models.RequestedRuleData{*models.NewRequestedRuleData(
		[]string{"r"}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})}
	for _, tc := range []struct {
		name        string
		ratingGroup int32
		asked       bool
		wantLeft    bool
	}{
		{"rating group changed", 11, true, true},
		{"rating group changed, nothing asked", 11, false, true},
		{"charging data repeated", 10, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			committed := committedWithCharging()
			reportedDecision := models.NewSmPolicyDecision()
			reportedDecision.SetLastReqRuleData(allocation)
			reported := BuildSmPolicyUpdate(committed, reportedDecision)

			answer := models.NewSmPolicyDecision()
			answer.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", tc.ratingGroup)})
			if tc.asked {
				answer.SetLastReqRuleData(allocation)
			}
			left := ReportAnswer(committed, answer, reported, map[string]bool{"r": true})
			if (left != nil) != tc.wantLeft {
				t.Fatalf("left to carry out: %+v, want something: %v", left, tc.wantLeft)
			}
			if !tc.wantLeft {
				return
			}
			if got := left.GetChgDecs()["c"]; got.GetRatingGroup() != tc.ratingGroup {
				t.Errorf("charging data left = %+v, want rating group %d", got, tc.ratingGroup)
			}
			if requested := left.GetLastReqRuleData(); tc.asked &&
				(len(requested) != 1 || !slices.Equal(requested[0].GetRefPccRuleIds(), []string{"r"})) {
				t.Errorf("allocation reports requested = %+v, want the request about rule r", requested)
			}
		})
	}
}

// An answer to the report of an answer leaves only removals, charging data's among them.
func TestAnAnswerToAnAnswerLeavesItsChargingDataRemovals(t *testing.T) {
	committed := committedWithCharging()
	reported := BuildSmPolicyUpdate(committed, models.NewSmPolicyDecision())
	reported.AnswersReport = true

	answer := models.NewSmPolicyDecision()
	answer.SetChgDecs(map[string]*models.ChargingData{"c": models.NewChargingData(""), "d": chargingData("d", 12)})
	left := ReportAnswer(committed, answer, reported, nil)
	if got := slices.Sorted(maps.Keys(left.GetChgDecs())); !slices.Equal(got, []string{"c"}) {
		t.Errorf("charging data left = %v, want only the removal of c", got)
	}
}

// The PCF can retry a rule whose addition failed without repeating the charging data it gave with it (TS
// 29.512 clause 4.2.6.1). The session dropped that data with the failed update, and takes it back from the
// reported decision, as it does QoS data and traffic control data: without it the rule would be charged on
// the default rating group.
func TestARetriedRuleTakesBackTheChargingDataItOmits(t *testing.T) {
	var session SmCtxtPolicyData
	session.Initialize()
	rule := models.NewPccRule("n")
	rule.SetRefChgData([]string{"c"})
	reportedDecision := models.NewSmPolicyDecision()
	reportedDecision.SetPccRules(map[string]*models.PccRule{"n": rule})
	reportedDecision.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 30)})
	reported := BuildSmPolicyUpdate(&session, reportedDecision)

	retry := models.NewSmPolicyDecision()
	retry.SetPccRules(map[string]*models.PccRule{"n": rule})
	got := WithOmittedData(&session, retry, reported)
	if chg := got.GetChgDecs()["c"]; chg.GetRatingGroup() != 30 {
		t.Errorf("charging data c of the retried rule = %+v, want rating group 30", chg)
	}
	if len(retry.GetChgDecs()) != 0 {
		t.Error("the decision was modified")
	}
}

// A rule whose addition failed is another attempt when the PCF's answer changes the charging data it
// refers to, its rating group or its method alone, and stays with that data; so does charging data the
// answer repeats, when the rule stays for another change. An answer that repeats both is in force.
func TestARetriedRuleStaysWithItsChargingData(t *testing.T) {
	rule := func(precedence int32) *models.PccRule {
		r := models.NewPccRule("n")
		r.SetRefChgData([]string{"c"})
		r.SetPrecedence(precedence)
		return r
	}
	online := chargingData("c", 30)
	online.SetOnline(true)
	for _, tc := range []struct {
		name     string
		rule     *models.PccRule
		chgData  *models.ChargingData
		wantLeft bool
	}{
		{"rating group changed", rule(100), chargingData("c", 31), true},
		{"method changed", rule(100), online, true},
		{"rule changed, charging data repeated", rule(90), chargingData("c", 30), true},
		{"both repeated", rule(100), chargingData("c", 30), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var session SmCtxtPolicyData
			session.Initialize()
			reportedDecision := models.NewSmPolicyDecision()
			reportedDecision.SetPccRules(map[string]*models.PccRule{"n": rule(100)})
			reportedDecision.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 30)})
			reported := BuildSmPolicyUpdate(&session, reportedDecision)

			answer := models.NewSmPolicyDecision()
			answer.SetPccRules(map[string]*models.PccRule{"n": tc.rule})
			answer.SetChgDecs(map[string]*models.ChargingData{"c": tc.chgData})
			left := ReportAnswer(&session, answer, reported, map[string]bool{"n": true})
			if (left != nil) != tc.wantLeft {
				t.Fatalf("left to carry out: %+v, want something: %v", left, tc.wantLeft)
			}
			if !tc.wantLeft {
				return
			}
			if _, ok := left.GetPccRules()["n"]; !ok {
				t.Error("the retried rule is not left to carry out")
			}
			if _, ok := left.GetChgDecs()["c"]; !ok {
				t.Error("the charging data the retried rule refers to is not left with it")
			}
		})
	}
}

// The removal of charging data the session does not have is left out, as the removal of absent QoS
// data or traffic control data is; the removal of charging data it has stays.
func TestTheRemovalOfAbsentChargingDataIsLeftOut(t *testing.T) {
	committed := committedWithCharging()
	decision := models.NewSmPolicyDecision()
	decision.SetChgDecs(map[string]*models.ChargingData{"c": models.NewChargingData(""), "x": models.NewChargingData("")})
	got := WithoutAbsentRemovals(committed, decision)
	if names := slices.Sorted(maps.Keys(got.GetChgDecs())); !slices.Equal(names, []string{"c"}) {
		t.Errorf("charging data removals left = %v, want only c", names)
	}
	if len(decision.GetChgDecs()) != 2 {
		t.Error("the decision was modified")
	}
}

// A modification of charging data need carry only what it changes; what it leaves out remains valid
// (TS 29.512 clause 4.2.6.2.1, NOTE 3). A new rating group alone keeps the online charging the entry
// had, and the update reads as a change of the rating group only.
func TestAPartialChargingDataModificationKeepsWhatItLeavesOut(t *testing.T) {
	committed := committedWithCharging()
	committed.SmCtxtChargingData.ChargingData["c"].SetOnline(true)

	decision := models.NewSmPolicyDecision()
	decision.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 11)})
	update := BuildSmPolicyUpdate(committed, decision)

	got := update.SmPolicyDecision.GetChgDecs()["c"]
	if got.GetRatingGroup() != 11 || !got.GetOnline() {
		t.Errorf("charging data c = %+v, want rating group 11 and online charging kept", got)
	}
	if !committed.SmCtxtChargingData.ChargingData["c"].GetOnline() || committed.SmCtxtChargingData.ChargingData["c"].GetRatingGroup() != 10 {
		t.Error("completing the modification wrote through to the committed entry")
	}
	if update.ChangesNothing() || !update.ChangesOnlyCharging() {
		t.Errorf("the update changes nothing: %v, only charging: %v; want a change of charging data only",
			update.ChangesNothing(), update.ChangesOnlyCharging())
	}
}

// A PCF answering a report can repeat an entry partially, as it can modify one. Completed by the
// session's entry, the repeat is the entry in force, and leaves nothing to carry out.
func TestAPartialRepeatOfChargingDataInAReportAnswerLeavesNothing(t *testing.T) {
	committed := committedWithCharging()
	committed.SmCtxtChargingData.ChargingData["c"].SetOnline(true)
	reported := BuildSmPolicyUpdate(committed, models.NewSmPolicyDecision())

	answer := models.NewSmPolicyDecision()
	answer.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 10)})
	if left := ReportAnswer(committed, answer, reported, map[string]bool{"r": true}); left != nil {
		t.Errorf("the partial repeat left %+v to carry out, want nothing", left.GetChgDecs())
	}
}

// A retried rule's charging data, modified partially, is completed by what the reported update
// provided: the online charging it left out stays.
func TestARetriedRulesPartialChargingDataKeepsWhatItLeavesOut(t *testing.T) {
	var session SmCtxtPolicyData
	session.Initialize()
	rule := models.NewPccRule("n")
	rule.SetRefChgData([]string{"c"})
	provided := chargingData("c", 30)
	provided.SetOnline(true)
	reportedDecision := models.NewSmPolicyDecision()
	reportedDecision.SetPccRules(map[string]*models.PccRule{"n": rule})
	reportedDecision.SetChgDecs(map[string]*models.ChargingData{"c": provided})
	reported := BuildSmPolicyUpdate(&session, reportedDecision)

	retry := models.NewSmPolicyDecision()
	retry.SetPccRules(map[string]*models.PccRule{"n": rule})
	retry.SetChgDecs(map[string]*models.ChargingData{"c": chargingData("c", 31)})
	got := WithOmittedData(&session, retry, reported).GetChgDecs()["c"]
	if got.GetRatingGroup() != 31 || !got.GetOnline() {
		t.Errorf("the retried rule's charging data = %+v, want rating group 31 with online charging kept", got)
	}
}
