// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	Nnrf_NFDiscovery "github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/models"
	smfContext "github.com/omec-project/smf/context"
)

// nrfWithOneUDM is an NRF whose discovery finds one UDM instance, nfInstanceID, and that answers a
// status subscription with subscribe.
func nrfWithOneUDM(t *testing.T, nfInstanceID string, subscribe http.HandlerFunc) *httptest.Server {
	t.Helper()
	t.Cleanup(func() { smfContext.SMF_Self().NfStatusSubscriptions.Delete(nfInstanceID) })
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/subscriptions") {
			subscribe(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"validityPeriod":0,"nfInstances":[{"nfInstanceId":"` + nfInstanceID +
			`","nfType":"UDM","nfStatus":"REGISTERED"}]}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(nrf.Close)
	return nrf
}

// The status subscription a discovery makes for each instance it finds is made within the
// discovery's context: an NRF that answers the discovery and then stalls on the subscription does
// not hold a caller that sets a deadline past it. The subscription that did not complete is not
// recorded as made.
func TestADiscoverysSubscriptionEndsWithItsContext(t *testing.T) {
	const udm = "udm-deadline-test"
	stalled := make(chan struct{})
	nrf := nrfWithOneUDM(t, udm, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stalled:
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	// Before the server's close, which waits for the stalled handler: cleanups run last first.
	t.Cleanup(func() { close(stalled) })

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	begun := time.Now()
	result, err := SendNrfForNfInstance(ctx, nrf.URL, models.NFTYPE_UDM, models.NFTYPE_SMF, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{})
	if waited := time.Since(begun); waited > 2*time.Second {
		t.Errorf("the discovery returned after %v; want by its deadline", waited)
	}
	if err != nil {
		t.Errorf("the discovery failed: %v", err)
	}
	if len(result.GetNfInstances()) != 1 {
		t.Errorf("the discovery found %d instances, want the one the NRF returned", len(result.GetNfInstances()))
	}
	if id, recorded := smfContext.SMF_Self().NfStatusSubscriptions.Load(udm); recorded {
		t.Errorf("the instance is recorded as subscribed (%q) although its subscription failed", id)
	}
}

// A subscription the NRF refuses is not recorded, so the next discovery that finds the instance
// subscribes to it again. Recorded, it was never tried again, and the SMF was not told when the
// instance deregistered.
func TestARefusedSubscriptionIsTriedAgainByTheNextDiscovery(t *testing.T) {
	const udm = "udm-refused-test"
	var attempts atomic.Int32
	nrf := nrfWithOneUDM(t, udm, func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusInternalServerError)
			if _, err := w.Write([]byte(`{"status":500,"cause":"SYSTEM_FAILURE"}`)); err != nil {
				t.Errorf("writing the answer: %v", err)
			}
			return
		}
		w.Header().Set("Location", "/nnrf-nfm/v1/subscriptions/sub-2")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"nfStatusNotificationUri":"http://smf/notify","subscriptionId":"sub-2"}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	})

	discover := func() {
		t.Helper()
		if _, err := SendNrfForNfInstance(context.Background(), nrf.URL, models.NFTYPE_UDM, models.NFTYPE_SMF,
			Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{}); err != nil {
			t.Fatalf("the discovery failed: %v", err)
		}
	}
	discover()
	if _, recorded := smfContext.SMF_Self().NfStatusSubscriptions.Load(udm); recorded {
		t.Fatal("the refused subscription is recorded as made")
	}
	discover()
	if id, recorded := smfContext.SMF_Self().NfStatusSubscriptions.Load(udm); !recorded || id != "sub-2" {
		t.Errorf("after the second discovery the subscription recorded is %v (%v), want sub-2", id, recorded)
	}
	if n := attempts.Load(); n != 2 {
		t.Errorf("the NRF was asked to subscribe %d times, want 2", n)
	}
}

// An answer that names no subscription is not recorded as one: no notification would name it, and
// the instance would not be subscribed to again.
func TestASubscriptionWithoutAnIdentifierIsNotRecorded(t *testing.T) {
	const udm = "udm-no-id-test"
	nrf := nrfWithOneUDM(t, udm, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"nfStatusNotificationUri":"http://smf/notify"}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	})

	if _, err := SendNrfForNfInstance(context.Background(), nrf.URL, models.NFTYPE_UDM, models.NFTYPE_SMF,
		Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{}); err != nil {
		t.Fatalf("the discovery failed: %v", err)
	}
	if id, recorded := smfContext.SMF_Self().NfStatusSubscriptions.Load(udm); recorded {
		t.Errorf("a subscription without an identifier is recorded (%q)", id)
	}
}
