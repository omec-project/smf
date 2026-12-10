// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/charging"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// chfRequests stands up a CHF for the SMF's own CHF client and collects what it is sent, by kind.
func chfRequests(t *testing.T) func() map[string][]models.ChargingDataRequest {
	t.Helper()
	var mu sync.Mutex
	seen := map[string][]models.ChargingDataRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := "create"
		if i := strings.LastIndex(r.URL.Path, "/"); strings.HasSuffix(r.URL.Path, "/update") || strings.HasSuffix(r.URL.Path, "/release") {
			kind = r.URL.Path[i+1:]
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading the request: %v", err)
		}
		var request models.ChargingDataRequest
		if err := json.Unmarshal(body, &request); err != nil {
			t.Errorf("the %s does not decode: %v", kind, err)
		}
		mu.Lock()
		seen[kind] = append(seen[kind], request)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch kind {
		case "create":
			w.Header().Set("Location", "/nchf-convergedcharging/v3/chargingdata/ref-p")
			w.WriteHeader(http.StatusCreated)
		case "release":
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			w.WriteHeader(http.StatusOK)
		}
		if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	self := smf_context.SMF_Self()
	saved := self.CHF
	self.CHF = charging.NewCHF(func(context.Context) (*models.SearchResult, error) {
		profile := models.NewNFProfileDiscovery("chf-p", models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
		service := models.NewNFService("chf-p-cc", models.SERVICENAME_NCHF_CONVERGEDCHARGING, nil,
			models.URISCHEME_HTTP, models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix(server.URL)
		profile.SetNfServices([]models.NFService{*service})
		return models.NewSearchResult(0, []models.NFProfileDiscovery{*profile}), nil
	})
	t.Cleanup(func() { self.CHF = saved })

	return func() map[string][]models.ChargingDataRequest {
		mu.Lock()
		defer mu.Unlock()
		out := make(map[string][]models.ChargingDataRequest, len(seen))
		for k, v := range seen {
			out[k] = append([]models.ChargingDataRequest(nil), v...)
		}
		return out
	}
}

func awaitCHF(t *testing.T, seen func() map[string][]models.ChargingDataRequest, kind string, n int) []models.ChargingDataRequest {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := seen()[kind]; len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the CHF received %d %s requests, want %d", len(seen()[kind]), kind, n)
	return nil
}

// The charging data resource is created when the PDU session is established, before its user plane,
// for the subscriber and PDU session it charges.
func TestTheEstablishmentCreatesTheChargingDataResource(t *testing.T) {
	seen := chfRequests(t)
	s := newChargedTwoRuleSession(t)
	s.sm.Dnn = testDnn
	s.sm.Snssai = models.NewSnssai(1)
	s.pend(s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, cirRatingGroup),
	}))

	startCharging(s.sm)

	if s.sm.ChargingSession.Load() == nil {
		t.Fatal("the session has no charging session")
	}
	create := awaitCHF(t, seen, "create", 1)[0]
	if create.GetSubscriberIdentifier() != s.sm.Supi || create.GetInvocationSequenceNumber() != 1 {
		t.Errorf("the create charges %q, numbered %d; want %q, 1", create.GetSubscriberIdentifier(),
			create.GetInvocationSequenceNumber(), s.sm.Supi)
	}
	info := create.GetPDUSessionChargingInformation()
	pdu := info.GetPduSessionInformation()
	if pdu.GetPduSessionID() != s.sm.PDUSessionID || pdu.GetDnnId() != testDnn {
		t.Errorf("the create describes PDU session %d on %q, want %d on internet", pdu.GetPduSessionID(), pdu.GetDnnId(), s.sm.PDUSessionID)
	}
}

// The end of a rating group's last service data flow is an immediate trigger (TS 32.255 Table
// 5.2.1.4.1): once the modification removing its last rule is through, its last usage, which came in
// the modification response, goes to the CHF at once.
func TestARatingGroupsLastRuleRemovedIsReportedAtOnce(t *testing.T) {
	seen := chfRequests(t)
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	t.Cleanup(func() {
		s.sm.SMLock.Lock()
		s.sm.StopT3591()
		s.sm.SMLock.Unlock()
	})
	session := charging.NewSession(smf_context.SMF_Self().CHF, charging.Identity{}, charging.SessionInfo{Supi: s.sm.Supi},
		charging.Limits{}, map[uint32]bool{allowRatingGroup: false, cirRatingGroup: false})
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.sm.ChargingSession.Store(session)

	// The modification response carries the removed URR's last usage, TERMR.
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		ReportUsage(sm, []smf_context.UsageReport{{
			RatingGroup: cirRatingGroup, URRID: s.cirURR.URRID, TotalVolume: 2_000_000,
			Triggers: smf_context.UsageReportTriggers{Termination: true},
		}})
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	update := awaitCHF(t, seen, "update", 1)[0]
	units := update.GetMultipleUnitUsage()
	if len(units) != 1 || units[0].GetRatingGroup() != cirRatingGroup {
		t.Fatalf("the update reports %+v, want rating group %d alone", units, cirRatingGroup)
	}
	containers := units[0].GetUsedUnitContainer()
	if len(containers) != 1 || containers[0].GetTotalVolume() != 2_000_000 {
		t.Fatalf("the update carries %+v, want the removed rating group's 2 MB", containers)
	}
	if triggers := containers[0].GetTriggers(); len(triggers) != 1 || triggers[0].GetTriggerType() != models.TRIGGERTYPE_FINAL {
		t.Errorf("the container has triggers %+v, want FINAL", triggers)
	}
}
