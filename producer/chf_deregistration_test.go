// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/charging"
	smfContext "github.com/omec-project/smf/context"
)

// The NRF's notice that the CHF in use deregistered makes the next charging request discover
// a CHF again, instead of sending to the instance that left.
func TestACHFThatDeregistersIsDiscoveredAgain(t *testing.T) {
	const chfInstanceID = "chf-1"

	var discoveries atomic.Int32

	discover := func(context.Context) (*models.SearchResult, error) {
		discoveries.Add(1)

		profile := models.NewNFProfileDiscovery(chfInstanceID, models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
		service := models.NewNFService("cc", models.SERVICENAME_NCHF_CONVERGEDCHARGING, nil,
			models.URISCHEME_HTTP, models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix("http://chf-1:8000")
		profile.SetNfServices([]models.NFService{*service})

		return models.NewSearchResult(0, []models.NFProfileDiscovery{*profile}), nil
	}

	smfSelf := smfContext.SMF_Self()
	prevCHF, prevCaching := smfSelf.CHF, smfSelf.EnableNrfCaching
	smfSelf.CHF = charging.NewCHF(discover, nil)
	smfSelf.EnableNrfCaching = false

	t.Cleanup(func() {
		smfSelf.CHF = prevCHF
		smfSelf.EnableNrfCaching = prevCaching
	})

	if _, err := smfSelf.CHF.Client(context.Background()); err != nil {
		t.Fatalf("Client: %v", err)
	}

	notification := models.NewNotificationData(models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED,
		"http://nrf/nnrf-nfm/v1/nf-instances/"+chfInstanceID)
	if problem := NfSubscriptionStatusNotifyProcedure(*notification); problem != nil {
		t.Fatalf("the notification was refused: %+v", problem)
	}

	if _, err := smfSelf.CHF.Client(context.Background()); err != nil {
		t.Fatalf("Client after the CHF deregistered: %v", err)
	}

	if got := discoveries.Load(); got != 2 {
		t.Errorf("the NRF was asked %d times, expected again after the CHF deregistered", got)
	}
}
