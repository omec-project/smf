// SPDX-FileCopyrightText: 2026 Forsway Solutions AB
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/util"
)

// ② re-discovery must fire only on transport-level failures and on an AMF without the
// UE's context, not on another HTTP error from a reachable AMF, and not when the caller context is already done.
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
	t.Run("AMF without the UE's context -> retry", func(t *testing.T) {
		err := &openapi.GenericOpenAPIError{RawModel: *utils.ProblemDetailsContextNotFound("UE context not found")}
		if !shouldRediscoverAMF(context.Background(), err) {
			t.Error("expected re-discovery when the AMF does not have the UE's context")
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

// stubAMF is an AMF that records each N1N2MessageTransfer and hands it to answer.
func stubAMF(t *testing.T, calls *amfCalls, nfInstanceId string, answer http.HandlerFunc) models.NFProfileDiscovery {
	t.Helper()
	svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.add(nfInstanceId)
		answer(w, r)
	}))
	t.Cleanup(svr.Close)
	return amfDiscoveryProfile(nfInstanceId, svr.URL)
}

// dropsConnection gives no HTTP answer, as a transport failure does.
func dropsConnection(http.ResponseWriter, *http.Request) {
	panic(http.ErrAbortHandler)
}

// accepts answers that the AMF is paging the UE.
func accepts(w http.ResponseWriter, _ *http.Request) {
	var rsp models.N1N2MessageTransferRspData
	rsp.SetCause(models.N1N2MESSAGETRANSFERCAUSE_ATTEMPTING_TO_REACH_UE)
	writeJSON(w, http.StatusAccepted, "application/json", &rsp)
}

// doesNotKnowTheUE answers as an AMF without the UE's context (TS 29.518 clause 6.1.7.3).
func doesNotKnowTheUE(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, "application/problem+json", utils.ProblemDetailsContextNotFound("UE context not found"))
}

// refuses answers as the AMF that serves the UE but rejects the transfer.
func refuses(w http.ResponseWriter, _ *http.Request) {
	var problem models.ProblemDetails
	problem.SetStatus(http.StatusConflict)
	problem.SetCause("TEMPORARY_REJECT_REGISTRATION_ONGOING")
	var rsp models.N1N2MessageTransferError
	rsp.SetError(problem)
	writeJSON(w, http.StatusConflict, "application/json", &rsp)
}

func writeJSON(w http.ResponseWriter, status int, contentType string, body any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		panic(err) // drops the connection, so the test sees a failed transfer
	}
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
	stale := stubAMF(t, calls, "amf-stale", dropsConnection)
	dead := stubAMF(t, calls, "amf-dead", dropsConnection)
	live := stubAMF(t, calls, "amf-live", accepts)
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
	serving := stubAMF(t, calls, "amf-serving", dropsConnection)
	dead := stubAMF(t, calls, "amf-dead", dropsConnection)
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

// An AMF that answers with an HTTP error has the transfer and has decided on it: no other AMF is
// asked, and the session stays with the AMF it started with.
func TestSendN1N2TransferCountingSends_StopsWhenACandidateRefuses(t *testing.T) {
	calls := &amfCalls{}
	stale := stubAMF(t, calls, "amf-stale", dropsConnection)
	refusing := stubAMF(t, calls, "amf-refusing", refuses)
	untried := stubAMF(t, calls, "amf-untried", accepts)
	stubNRF(t, stale, refusing, untried)
	smContext := smContextServedBy(t, stale)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContext, n1n2TransferRequest())
	if _, ok := errors.AsType[*openapi.GenericOpenAPIError](err); !ok {
		t.Errorf("error = %v (%T), want the refusing AMF's HTTP error", err, err)
	}
	if want := ids([]models.NFProfileDiscovery{stale, refusing}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 2 {
		t.Errorf("sends = %d, want 2", sends)
	}
	if want := stale.GetNfInstanceId(); smContext.ServingNfId != want {
		t.Errorf("ServingNfId = %q, want %q", smContext.ServingNfId, want)
	}
}

// A candidate that does not have the UE's context delivered nothing, and the AMF that does have it
// may come later: the serving AMF, re-registered under its own id, is the last one tried.
func TestSendN1N2TransferCountingSends_PassesOverAnAmfWithoutTheUE(t *testing.T) {
	calls := &amfCalls{}
	const servingID = "amf-reregistered"
	oldEndpoint := stubAMF(t, calls, servingID, dropsConnection)
	newEndpoint := stubAMF(t, calls, servingID, accepts)
	unrelated := stubAMF(t, calls, "amf-unrelated", doesNotKnowTheUE)
	stubNRF(t, newEndpoint, unrelated)
	smContext := smContextServedBy(t, oldEndpoint)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContext, n1n2TransferRequest())
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}
	if want := ids([]models.NFProfileDiscovery{oldEndpoint, unrelated, newEndpoint}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 3 {
		t.Errorf("sends = %d, want 3", sends)
	}
}

// Every AMF tried is sent the N1 and N2 payloads, not only the first: the client reads each payload
// file to its end and closes it.
func TestSendN1N2TransferCountingSends_RetriesCarryThePayloads(t *testing.T) {
	const n1Payload, n2Payload = "the-n1-payload", "the-n2-payload"
	calls := &amfCalls{}
	carriesPayloads := func(then http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read transfer: %v", err)
			}
			for _, payload := range []string{n1Payload, n2Payload} {
				if !strings.Contains(string(body), payload) {
					t.Errorf("transfer %d does not carry %q", len(calls.got()), payload)
				}
			}
			then(w, r)
		}
	}
	stale := stubAMF(t, calls, "amf-stale", carriesPayloads(dropsConnection))
	dead := stubAMF(t, calls, "amf-dead", carriesPayloads(dropsConnection))
	live := stubAMF(t, calls, "amf-live", carriesPayloads(accepts))
	stubNRF(t, stale, dead, live)

	request := n1n2TransferRequest()
	t.Cleanup(func() { util.CleanupMultipartTempFiles(request) })
	n1File, err := util.CreatePayloadTempFile([]byte(n1Payload))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBinaryDataN1Message(n1File)
	n2File, err := util.CreatePayloadTempFile([]byte(n2Payload))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBinaryDataN2Information(n2File)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContextServedBy(t, stale), request)
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}
	if sends != 3 {
		t.Errorf("sends = %d, want 3", sends)
	}
}

// The serving AMF can be reachable and no longer have the UE. It delivered nothing, so the AMF that
// has the UE is looked for as after a transport failure.
func TestSendN1N2TransferCountingSends_LooksFurtherWhenTheServingAmfLostTheUE(t *testing.T) {
	calls := &amfCalls{}
	serving := stubAMF(t, calls, "amf-serving", doesNotKnowTheUE)
	owner := stubAMF(t, calls, "amf-owner", accepts)
	stubNRF(t, serving, owner)
	smContext := smContextServedBy(t, serving)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContext, n1n2TransferRequest())
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}
	if want := ids([]models.NFProfileDiscovery{serving, owner}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 2 {
		t.Errorf("sends = %d, want 2", sends)
	}
	if want := owner.GetNfInstanceId(); smContext.ServingNfId != want {
		t.Errorf("ServingNfId = %q, want %q", smContext.ServingNfId, want)
	}
}

// Without another AMF to ask, the one that does not have the UE is not asked a second time.
func TestSendN1N2TransferCountingSends_DoesNotAskTheSameAmfForTheUETwice(t *testing.T) {
	calls := &amfCalls{}
	only := stubAMF(t, calls, "amf-only", doesNotKnowTheUE)
	stubNRF(t, only)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContextServedBy(t, only), n1n2TransferRequest())
	if _, ok := errors.AsType[*openapi.GenericOpenAPIError](err); !ok {
		t.Errorf("error = %v (%T), want one wrapping the AMF's HTTP error", err, err)
	}
	if want := ids([]models.NFProfileDiscovery{only}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 1 {
		t.Errorf("sends = %d, want 1", sends)
	}
}

// Any other HTTP error from the serving AMF is its decision, and no other AMF is asked.
func TestSendN1N2TransferCountingSends_StopsWhenTheServingAmfRefuses(t *testing.T) {
	calls := &amfCalls{}
	serving := stubAMF(t, calls, "amf-serving", refuses)
	untried := stubAMF(t, calls, "amf-untried", accepts)
	stubNRF(t, serving, untried)

	_, sends, err := SendN1N2TransferCountingSends(t.Context(), smContextServedBy(t, serving), n1n2TransferRequest())
	if _, ok := errors.AsType[*openapi.GenericOpenAPIError](err); !ok {
		t.Errorf("error = %v (%T), want the serving AMF's HTTP error", err, err)
	}
	if want := ids([]models.NFProfileDiscovery{serving}); !slices.Equal(calls.got(), want) {
		t.Errorf("AMFs tried = %v, want %v", calls.got(), want)
	}
	if sends != 1 {
		t.Errorf("sends = %d, want 1", sends)
	}
}
