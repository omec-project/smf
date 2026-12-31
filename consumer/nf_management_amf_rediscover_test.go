// SPDX-FileCopyrightText: 2026 Forsway Solutions AB
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/logger"
)

// ② re-discovery must fire only on transport-level failures, not on an HTTP error
// from a reachable AMF, and not when the caller context is already done.
func TestShouldRediscoverAMF(t *testing.T) {
	t.Run("transport error -> retry", func(t *testing.T) {
		if !shouldRediscoverAMF(context.Background(), errors.New("dial tcp 10.0.0.1:29518: i/o timeout")) {
			t.Error("expected re-discovery on a transport error")
		}
	})
	t.Run("cancelled context -> no retry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if shouldRediscoverAMF(ctx, errors.New("any error")) {
			t.Error("expected no re-discovery when caller context is cancelled")
		}
	})
	t.Run("HTTP error from AMF (pointer, as the client returns it) -> no retry", func(t *testing.T) {
		var apiErr error = &openapi.GenericOpenAPIError{}
		if shouldRediscoverAMF(context.Background(), apiErr) {
			t.Error("expected no re-discovery when the AMF returned an HTTP error")
		}
	})
	t.Run("wrapped pointer HTTP error from AMF -> no retry", func(t *testing.T) {
		var apiErr error = &openapi.GenericOpenAPIError{}
		wrapped := fmt.Errorf("n1n2 transfer: %w", apiErr)
		if shouldRediscoverAMF(context.Background(), wrapped) {
			t.Error("expected no re-discovery for a wrapped *GenericOpenAPIError")
		}
	})
	t.Run("HTTP error from AMF (value) -> no retry", func(t *testing.T) {
		var apiErr error = openapi.GenericOpenAPIError{}
		if shouldRediscoverAMF(context.Background(), apiErr) {
			t.Error("expected no re-discovery for a value GenericOpenAPIError")
		}
	})
}

func amfDiscoveryProfile(nfInstanceId, apiPrefix string) models.NFProfileDiscovery {
	var svc models.NFService
	svc.SetServiceInstanceId("namf-comm")
	svc.SetServiceName(models.SERVICENAME_NAMF_COMM)
	svc.SetNfServiceStatus(models.NFSERVICESTATUS_REGISTERED)
	svc.SetScheme(models.URISCHEME_HTTP)
	svc.SetApiPrefix(apiPrefix)
	var prof models.NFProfileDiscovery
	prof.SetNfInstanceId(nfInstanceId)
	prof.SetNfType(models.NFTYPE_AMF)
	prof.SetNfStatus(models.NFSTATUS_REGISTERED)
	prof.SetNfServiceList(map[string]models.NFService{
		svc.GetServiceInstanceId(): svc,
	})
	return prof
}

func ids(profiles []models.NFProfileDiscovery) []string {
	out := make([]string, 0, len(profiles))
	for i := range profiles {
		out = append(out, profiles[i].GetNfInstanceId())
	}
	return out
}

func equalStrings(a, b []string) bool {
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

// Different NfInstanceIds come first; the one matching the failed id is moved last
// (NOT dropped) — its NRF profile may carry a refreshed ApiPrefix.
func TestOrderAmfCandidates_FailedIdMovedLast(t *testing.T) {
	a := amfDiscoveryProfile("amf-a", "http://10.42.0.10:29518")
	b := amfDiscoveryProfile("amf-b", "http://10.42.0.20:29518")
	c := amfDiscoveryProfile("amf-c", "http://10.42.0.30:29518")

	got := orderAmfCandidates([]models.NFProfileDiscovery{a, b, c}, "amf-b")
	want := []string{"amf-a", "amf-c", "amf-b"}
	if !equalStrings(ids(got), want) {
		t.Errorf("expected order %v, got %v", want, ids(got))
	}
}

// Pattern B: AMF re-registered in place — same NfInstanceId, new ApiPrefix.
// The same-id candidate MUST still be returned (so it gets retried with the
// refreshed endpoint), not filtered out.
func TestOrderAmfCandidates_SameIdRetainedForInPlaceReRegistration(t *testing.T) {
	refreshed := amfDiscoveryProfile("amf-stable", "http://10.42.0.99:29518") // new endpoint, same id

	got := orderAmfCandidates([]models.NFProfileDiscovery{refreshed}, "amf-stable")
	if len(got) != 1 {
		t.Fatalf("expected the same-id candidate to be retained for in-place re-registration, got %d", len(got))
	}
	if got[0].GetNfInstanceId() != "amf-stable" {
		t.Errorf("expected amf-stable, got %s", got[0].GetNfInstanceId())
	}
	svc := got[0].GetNfServiceList()
	if len(svc) == 0 {
		t.Fatalf("expected at least one NF service, got %+v", svc)
	}
	for _, s := range svc {
		if s.GetApiPrefix() != "http://10.42.0.99:29518" {
			t.Errorf("expected refreshed ApiPrefix to be preserved, got %+v", svc)
		}
	}
}

func TestOrderAmfCandidates_PreservesOrderWhenNoMatch(t *testing.T) {
	a := amfDiscoveryProfile("amf-a", "http://10.42.0.10:29518")
	b := amfDiscoveryProfile("amf-b", "http://10.42.0.20:29518")
	c := amfDiscoveryProfile("amf-c", "http://10.42.0.30:29518")

	got := orderAmfCandidates([]models.NFProfileDiscovery{a, b, c}, "does-not-match-any")
	want := []string{"amf-a", "amf-b", "amf-c"}
	if !equalStrings(ids(got), want) {
		t.Errorf("expected unchanged order %v, got %v", want, ids(got))
	}
}

func TestOrderAmfCandidates_EmptyInput(t *testing.T) {
	if got := orderAmfCandidates(nil, "anything"); len(got) != 0 {
		t.Errorf("expected empty result for nil input, got %d", len(got))
	}
}

// amfCalls records the order in which the stub AMFs were sent a transfer.
type amfCalls struct {
	mu  sync.Mutex
	ids []string
}

func (c *amfCalls) add(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, id)
}

func (c *amfCalls) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.ids)
}

// stubAMF is an AMF that accepts every N1N2MessageTransfer or, when dead, drops the connection
// without an HTTP answer, as a transport failure does.
func stubAMF(t *testing.T, calls *amfCalls, nfInstanceId string, dead bool) models.NFProfileDiscovery {
	t.Helper()
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.add(nfInstanceId)
		if dead {
			panic(http.ErrAbortHandler)
		}
		var rsp models.N1N2MessageTransferRspData
		rsp.SetCause(models.N1N2MESSAGETRANSFERCAUSE_ATTEMPTING_TO_REACH_UE)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(&rsp); err != nil {
			t.Errorf("encode N1N2MessageTransferRspData: %v", err)
		}
	}))
	t.Cleanup(svr.Close)
	return amfDiscoveryProfile(nfInstanceId, svr.URL)
}

// stubNRF points the SMF at an NRF that answers discovery with the given AMFs.
func stubNRF(t *testing.T, amfs ...models.NFProfileDiscovery) {
	t.Helper()
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var result models.SearchResult
		result.SetValidityPeriod(100)
		result.SetNfInstances(amfs)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(&result); err != nil {
			t.Errorf("encode SearchResult: %v", err)
		}
	}))
	t.Cleanup(svr.Close)
	self := smfContext.SMF_Self()
	originalNrfURI := self.NrfUri
	self.NrfUri = svr.URL
	t.Cleanup(func() { self.NrfUri = originalNrfURI })
}

func smContextServedBy(t *testing.T, amf models.NFProfileDiscovery) *smfContext.SMContext {
	t.Helper()
	smContext := &smfContext.SMContext{
		Supi:          "imsi-001010000000001",
		AMFProfile:    amf,
		ServingNfId:   amf.GetNfInstanceId(),
		SubPduSessLog: logger.PduSessLog,
	}
	smContext.RebuildCommunicationClient()
	if smContext.CommunicationClient == nil {
		t.Fatal("setup: no CommunicationClient for the serving AMF")
	}
	return smContext
}

func n1n2TransferRequest() *models.N1N2MessageTransferRequest {
	request := models.NewN1N2MessageTransferRequest()
	request.SetJsonData(*models.NewN1N2MessageTransferReqData())
	return request
}

// The transfer moves on from each AMF that gives no answer until one accepts it, and the session
// then stays with that AMF.
func TestSendN1N2TransferCountingSends_RetriesUntilAnAmfAnswers(t *testing.T) {
	calls := &amfCalls{}
	stale := stubAMF(t, calls, "amf-stale", true)
	dead := stubAMF(t, calls, "amf-dead", true)
	live := stubAMF(t, calls, "amf-live", false)
	stubNRF(t, stale, dead, live)
	smContext := smContextServedBy(t, stale)

	rspData, sends, err := SendN1N2TransferCountingSends(t.Context(), smContext, n1n2TransferRequest())
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}
	if got := rspData.GetCause(); got != models.N1N2MESSAGETRANSFERCAUSE_ATTEMPTING_TO_REACH_UE {
		t.Errorf("cause = %q, want %q", got, models.N1N2MESSAGETRANSFERCAUSE_ATTEMPTING_TO_REACH_UE)
	}
	if want := ids([]models.NFProfileDiscovery{stale, dead, live}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 3 {
		t.Errorf("sends = %d, want 3", sends)
	}
	if want := live.GetNfInstanceId(); smContext.ServingNfId != want || smContext.AMFProfile.GetNfInstanceId() != want {
		t.Errorf("session is with ServingNfId %q, AMFProfile %q; want %q for both",
			smContext.ServingNfId, smContext.AMFProfile.GetNfInstanceId(), want)
	}
}

// When no AMF answers, the session is left with the AMF it started with, not the last one tried.
func TestSendN1N2TransferCountingSends_RestoresTheServingAmfWhenAllFail(t *testing.T) {
	calls := &amfCalls{}
	serving := stubAMF(t, calls, "amf-serving", true)
	dead := stubAMF(t, calls, "amf-dead", true)
	// The serving AMF is no longer registered, so the last one tried is a different AMF.
	stubNRF(t, dead)
	smContext := smContextServedBy(t, serving)
	originalClient := smContext.CommunicationClient

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContext, n1n2TransferRequest())
	if err == nil {
		t.Fatal("transfer succeeded with no AMF answering")
	}
	if want := ids([]models.NFProfileDiscovery{serving, dead}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 2 {
		t.Errorf("sends = %d, want 2", sends)
	}
	if want := serving.GetNfInstanceId(); smContext.ServingNfId != want || smContext.AMFProfile.GetNfInstanceId() != want {
		t.Errorf("session is with ServingNfId %q, AMFProfile %q; want %q for both",
			smContext.ServingNfId, smContext.AMFProfile.GetNfInstanceId(), want)
	}
	if smContext.CommunicationClient != originalClient {
		t.Error("CommunicationClient was not restored")
	}
}
