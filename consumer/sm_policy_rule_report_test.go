// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// The trigger goes with a successful allocation only (TS 29.512 clause 4.2.4.14); an error report has
// no trigger of its own (clause 4.2.4.15), nor has a failed change to a rule that is still active.
func TestRuleReportsCarryTheAllocationTriggerOnlyForAnAllocation(t *testing.T) {
	allocated := *models.NewRuleReport([]string{"2"}, models.RULESTATUS_ACTIVE)
	failed := *models.NewRuleReport([]string{"3"}, models.RULESTATUS_INACTIVE)
	failed.SetFailureCode(models.FAILURECODE_RES_ALLO_FAIL)
	unchanged := *models.NewRuleReport([]string{"4"}, models.RULESTATUS_ACTIVE)
	unchanged.SetFailureCode(models.FAILURECODE_RES_ALLO_FAIL)

	for _, tc := range []struct {
		name        string
		reports     []models.RuleReport
		wantTrigger bool
	}{
		{"allocated", []models.RuleReport{allocated}, true},
		{"failed", []models.RuleReport{failed, unchanged}, false},
		{"both", []models.RuleReport{allocated, failed}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, paths, bodies := pcfStub(t, http.StatusOK)

			if _, _, err := SendSMPolicyAssociationUpdateRuleReports(smContextWithPCF(t, server), tc.reports); err != nil {
				t.Fatalf("report failed: %v", err)
			}

			if got, want := <-paths, "/npcf-smpolicycontrol/v1/sm-policies/imsi-001010123456789-10/update"; got != want {
				t.Errorf("path = %q, want %q", got, want)
			}
			body := <-bodies
			if len(body.GetRuleReports()) != len(tc.reports) {
				t.Errorf("rule reports = %d, want %d", len(body.GetRuleReports()), len(tc.reports))
			}
			if got := slices.Contains(body.GetRepPolicyCtrlReqTriggers(), models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO); got != tc.wantTrigger {
				t.Errorf("SUCC_RES_ALLO reported = %v, want %v", got, tc.wantTrigger)
			}
		})
	}
}

// What the PCF changes in its answer is handed to the caller, a removal as the entry with nothing in it
// that the rest of the SMF reads as one.
func TestTheAnswerToRuleReportsIsReturned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"pccRules":{"5":null}}`)); err != nil {
			t.Errorf("write the answer: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	decision, _, err := SendSMPolicyAssociationUpdateRuleReports(smContextWithPCF(t, server),
		[]models.RuleReport{*models.NewRuleReport([]string{"2"}, models.RULESTATUS_ACTIVE)})
	if err != nil {
		t.Fatalf("report failed: %v", err)
	}
	if rule, ok := decision.GetPccRules()["5"]; !ok || rule.GetPccRuleId() != "" {
		t.Errorf("PCC rules in the answer = %v, want the removal of rule 5", decision.GetPccRules())
	}
}

func TestRuleReportsWithoutAPCFAreAnError(t *testing.T) {
	server, _, _ := pcfStub(t, http.StatusOK)
	smContext := smContextWithPCF(t, server)
	smContext.SMPolicyClient = nil

	if _, _, err := SendSMPolicyAssociationUpdateRuleReports(smContext, nil); err == nil {
		t.Error("no error for a session with no PCF")
	}
}
