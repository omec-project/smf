// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	}, nil)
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

// The establishment does not wait for the create: it holds the session's lock, and a CHF or an NRF
// that does not answer would hold it, and every establishment, for the create's whole time budget.
// The create goes on beside it, here held up in the CHF's discovery.
func TestTheEstablishmentDoesNotWaitForTheCreate(t *testing.T) {
	s := newChargedTwoRuleSession(t)
	self := smf_context.SMF_Self()
	saved := self.CHF
	t.Cleanup(func() { self.CHF = saved })
	discovering, letGo := make(chan struct{}), make(chan struct{})
	var started sync.Once
	self.CHF = charging.NewCHF(func(ctx context.Context) (*models.SearchResult, error) {
		started.Do(func() { close(discovering) })
		select {
		case <-letGo:
		case <-ctx.Done():
		}
		return nil, errors.New("no CHF")
	}, nil)
	defer close(letGo)

	returned := make(chan struct{})
	go func() {
		startCharging(s.sm)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the establishment waited for the create")
	}
	select {
	case <-discovering:
	case <-time.After(3 * time.Second):
		t.Fatal("the create was never started")
	}
}

// The create names the UE's address, unless a UPF chooses it: the SMF's is then provisional,
// returned to the pool once the UPF's replaces it, and could be another subscriber's by then. A UPF
// that would choose it on a path the session has not activated, as a preconfigured ULCL session
// leaves all but its default path, is not asked to: the SMF's address is the one in use.
func TestTheCreateLeavesOutAnAddressTheUPFChooses(t *testing.T) {
	ueip := &smf_context.UPFunctionFeatures{SupportedFeatures1: smf_context.UpFunctionFeatures1Ueip}
	for _, tc := range []struct {
		name       string
		upfChooses bool
		setUp      func(s *chargedTwoRuleSession)
	}{
		{"the SMF's address", false, func(*chargedTwoRuleSession) {}},
		{"the UPF chooses", true, func(s *chargedTwoRuleSession) { s.node().UPF.UPFunctionFeatures = ueip }},
		{"a UPF on a path not activated would choose", false, func(s *chargedTwoRuleSession) {
			upf := smf_context.NewUPF(smf_context.NewNodeID("10.0.0.8"), nil)
			t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(upf.NodeID) })
			upf.UPFunctionFeatures = ueip
			s.sm.Tunnel.DataPathPool[2] = &smf_context.DataPath{FirstDPNode: &smf_context.DataPathNode{UPF: upf}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := chfRequests(t)
			s := newChargedTwoRuleSession(t)
			s.sm.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP("10.250.0.7")}
			tc.setUp(s)

			startCharging(s.sm)

			create := awaitCHF(t, seen, "create", 1)[0]
			info := create.GetPDUSessionChargingInformation()
			pdu := info.GetPduSessionInformation()
			named := pdu.HasPduAddress()
			if named == tc.upfChooses {
				t.Errorf("the create names a UE address: %v (%+v); want %v", named, pdu.GetPduAddress(), !tc.upfChooses)
			}
		})
	}
}

// A modification the UE never completes is discarded, and the rule it removed is back: its rating
// group, asked no units since the modification removed its last rule, is asked units again.
func TestADiscardedRemovalAsksUnitsForItsRatingGroupAgain(t *testing.T) {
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
	for _, chg := range s.sm.SmPolicyData.SmCtxtChargingData.ChargingData {
		chg.SetOnline(true)
	}
	session := charging.NewSession(smf_context.SMF_Self().CHF, charging.Identity{}, charging.SessionInfo{Supi: s.sm.Supi},
		charging.Limits{}, s.sm.ChargingMethods())
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.sm.ChargingSession.Store(session)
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
	units := awaitCHF(t, seen, "update", 1)[0].GetMultipleUnitUsage()
	for _, u := range units {
		if u.GetRatingGroup() == cirRatingGroup && u.HasRequestedUnit() {
			t.Errorf("the update reporting the removed rating group's last usage asks units for it")
		}
	}

	s.sm.SMLock.Lock()
	if err := s.sm.CommitSmPolicyDecisionLocked(false); err != nil {
		t.Errorf("discarding the removal: %v", err)
	}
	s.sm.SMLock.Unlock()
	ReportUsage(s.sm, []smf_context.UsageReport{{
		RatingGroup: allowRatingGroup, URRID: s.allowURR.URRID, URSEQN: 1, TotalVolume: 1_000,
		Triggers: smf_context.UsageReportTriggers{VolumeQuota: true},
	}})
	asked := false
	for _, u := range awaitCHF(t, seen, "update", 2)[1].GetMultipleUnitUsage() {
		asked = asked || (u.GetRatingGroup() == cirRatingGroup && u.HasRequestedUnit())
	}
	if !asked {
		t.Error("after the removal was discarded its rating group was asked no units")
	}
}

// The removed rating group's last usage, counted from the modification response before the
// modification's sender is woken, can start an update of its own -- here it reaches the session's
// volume limit. That update asks no units for the rating group the modification ends, but still asks
// for the one it keeps.
func TestAnUpdateTheRemovalsResponseStartsAsksNoUnitsForItsRatingGroup(t *testing.T) {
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
		charging.Limits{SessionVolume: 1_000_000}, map[uint32]bool{allowRatingGroup: true, cirRatingGroup: true})
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.sm.ChargingSession.Store(session)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		ReportUsage(sm, []smf_context.UsageReport{{
			RatingGroup: cirRatingGroup, URRID: s.cirURR.URRID, TotalVolume: 2_000_000,
			Triggers: smf_context.UsageReportTriggers{Termination: true},
		}})
		// The update the limit starts reaches the CHF before the sender is answered.
		awaitCHF(t, seen, "update", 1)
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}
	units := map[int32]models.MultipleUnitUsage{}
	for _, u := range awaitCHF(t, seen, "update", 1)[0].GetMultipleUnitUsage() {
		units[u.GetRatingGroup()] = u
	}
	if removed := units[cirRatingGroup]; removed.HasRequestedUnit() || len(removed.GetUsedUnitContainer()) != 1 {
		t.Errorf("the update carries %+v for the removed rating group, want its last usage and no request for units", removed)
	}
	if kept := units[allowRatingGroup]; !kept.HasRequestedUnit() {
		t.Errorf("the update asks no units for the rating group still charged: %+v", kept)
	}
}

// A modification removing a rating group's last rule that the user plane refuses takes the removal
// back: the rating group is asked units again, and a final report of its URR, from the session's own
// deletion, waits for the release as any other's does.
func TestARefusedRemovalAsksUnitsForItsRatingGroupAgain(t *testing.T) {
	seen := chfRequests(t)
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	session := charging.NewSession(smf_context.SMF_Self().CHF, charging.Identity{}, charging.SessionInfo{Supi: s.sm.Supi},
		charging.Limits{}, map[uint32]bool{allowRatingGroup: true, cirRatingGroup: true})
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.sm.ChargingSession.Store(session)
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		return fmt.Errorf("pfcp modification failure: %w", errModificationRefused)
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the refused modification was reported as applied")
	}
	ReportUsage(s.sm, []smf_context.UsageReport{{
		RatingGroup: cirRatingGroup, URRID: s.cirURR.URRID, URSEQN: 1, TotalVolume: 1_000,
		Triggers: smf_context.UsageReportTriggers{Termination: true},
	}})
	time.Sleep(100 * time.Millisecond)
	if n := len(seen()["update"]); n != 0 {
		t.Fatalf("the CHF received %d updates; the final report of a rating group whose removal was refused waits for the release", n)
	}
	ReportUsage(s.sm, []smf_context.UsageReport{{
		RatingGroup: allowRatingGroup, URRID: s.allowURR.URRID, URSEQN: 1, TotalVolume: 1_000,
		Triggers: smf_context.UsageReportTriggers{VolumeQuota: true},
	}})
	asked := false
	for _, u := range awaitCHF(t, seen, "update", 1)[0].GetMultipleUnitUsage() {
		asked = asked || (u.GetRatingGroup() == cirRatingGroup && u.HasRequestedUnit())
	}
	if !asked {
		t.Error("after the user plane refused the removal its rating group was asked no units")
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
