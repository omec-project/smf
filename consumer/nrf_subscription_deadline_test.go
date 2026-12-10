// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	Nnrf_NFDiscovery "github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/models"
	smfContext "github.com/omec-project/smf/context"
)

// The status subscription a discovery makes for each instance it finds is made within the
// discovery's context: an NRF that answers the discovery and then stalls on the subscription does
// not hold the caller past its deadline. The subscription that did not complete is not recorded as
// made.
func TestADiscoverysSubscriptionEndsWithItsContext(t *testing.T) {
	stalled := make(chan struct{})
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/subscriptions") {
			select {
			case <-stalled:
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"validityPeriod":0,"nfInstances":[{"nfInstanceId":"chf-deadline-test","nfType":"CHF","nfStatus":"REGISTERED"}]}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(nrf.Close)
	t.Cleanup(func() { close(stalled) })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	begun := time.Now()
	result, err := SendNrfForNfInstance(ctx, nrf.URL, models.NFTYPE_CHF, models.NFTYPE_SMF, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{})
	if waited := time.Since(begun); waited > 2*time.Second {
		t.Errorf("the discovery returned after %v; want by its deadline", waited)
	}
	if err != nil {
		t.Errorf("the discovery failed: %v", err)
	}
	if len(result.GetNfInstances()) != 1 {
		t.Errorf("the discovery found %d instances, want the one the NRF returned", len(result.GetNfInstances()))
	}
	// Not subscribed, so not recorded as subscribed: the next discovery subscribes again.
	if id, recorded := smfContext.SMF_Self().NfStatusSubscriptions.Load("chf-deadline-test"); recorded {
		t.Errorf("the instance is recorded as subscribed (%q) although its subscription failed", id)
	}
}
