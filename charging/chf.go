// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

// Package charging is the SMF's side of the Nchf_ConvergedCharging service (TS 32.291).
package charging

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"

	Nchf "github.com/omec-project/openapi/v2/Nchf_ConvergedCharging"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/util"
)

// ErrNoCHF is returned when NRF discovery found no CHF offering nchf-convergedcharging.
var ErrNoCHF = errors.New("no CHF offering nchf-convergedcharging was discovered")

// DiscoverFunc asks the NRF for CHF instances offering nchf-convergedcharging.
type DiscoverFunc func(ctx context.Context) (*models.SearchResult, error)

// WatchedFunc reports whether the NRF will tell the SMF when the CHF instance nfInstanceID
// deregisters: whether the SMF holds a status subscription for it.
type WatchedFunc func(nfInstanceID string) bool

// CHF is the CHF the SMF sends its charging requests to. It is found through NRF discovery
// when a client is first needed, and again after Forget; there is no configured endpoint.
type CHF struct {
	discover DiscoverFunc
	watched  WatchedFunc

	mu           sync.Mutex
	client       *Nchf.APIClient
	nfInstanceID string
	// discovering is closed when the discovery in progress ends; nil when none is.
	discovering chan struct{}
	// forgotten are the CHFs Forget was called for during the discovery in progress. One of them,
	// found by it, is not kept: the NRF has said it left, and will not say so again.
	forgotten map[string]bool
}

// NewCHF returns a CHF that discovery has not found yet. A CHF discovery finds is kept only if
// watched reports it, nil keeping every one: Forget, on the NRF's word that it left, is the only
// thing that drops a kept CHF, and a CHF the NRF would not tell of would be used after it left.
func NewCHF(discover DiscoverFunc, watched WatchedFunc) *CHF {
	return &CHF{discover: discover, watched: watched}
}

// Client returns the client for the CHF the last discovery found. With none, it runs discovery,
// or waits for the one in progress, for no longer than ctx allows: a caller is not held past its
// own deadline by another's discovery. A discovery that fails leaves none, so the next call tries
// again.
func (c *CHF) Client(ctx context.Context) (*Nchf.APIClient, error) {
	for {
		c.mu.Lock()
		if c.client != nil {
			client := c.client
			c.mu.Unlock()
			return client, nil
		}
		if wait := c.discovering; wait != nil {
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		c.discovering, c.forgotten = done, nil
		c.mu.Unlock()

		return c.discoverUntil(ctx, done)
	}
}

// discoverUntil runs one discovery, keeps the CHF it finds unless Forget was called for it
// meanwhile or it is not watched, and closes done for the callers waiting on it, however the
// discovery ends. A CHF not kept still serves this caller; the next discovers again, and with it
// the SMF subscribes to the CHF's status again.
func (c *CHF) discoverUntil(ctx context.Context, done chan struct{}) (client *Nchf.APIClient, err error) {
	var nfInstanceID string
	defer func() {
		c.mu.Lock()
		if client != nil && !c.forgotten[nfInstanceID] && (c.watched == nil || c.watched(nfInstanceID)) {
			c.client, c.nfInstanceID = client, nfInstanceID
		}
		c.discovering, c.forgotten = nil, nil
		c.mu.Unlock()
		close(done)
	}()

	client, nfInstanceID, err = c.find(ctx)
	return client, err
}

// find asks the NRF for a CHF offering nchf-convergedcharging and returns a client for the first.
func (c *CHF) find(ctx context.Context) (*Nchf.APIClient, string, error) {
	result, err := c.discover(ctx)
	if err != nil {
		return nil, "", err
	}

	instances := result.GetNfInstances()
	for i := range instances {
		profile := &instances[i]

		service, ok := usableService(profile)
		if !ok {
			continue
		}

		logger.ChargingLog.Infof("CHF %s found at %s", profile.GetNfInstanceId(), service.GetApiPrefix())
		return newClient(service.GetApiPrefix()), profile.GetNfInstanceId(), nil
	}

	return nil, "", ErrNoCHF
}

// usableService is the nchf-convergedcharging service of profile that takes requests: registered,
// with an API root. A CHF may list the service more than once, an entry suspended or without a
// root among them; the first usable entry, in the order of their keys, is taken.
func usableService(profile *models.NFProfileDiscovery) (models.NFService, bool) {
	services := util.NFProfileDiscoveryServices(profile)
	for _, key := range slices.Sorted(maps.Keys(services)) {
		service := services[key]
		if service.GetServiceName() == models.SERVICENAME_NCHF_CONVERGEDCHARGING &&
			service.GetNfServiceStatus() == models.NFSERVICESTATUS_REGISTERED && service.GetApiPrefix() != "" {
			return service, true
		}
	}

	return models.NFService{}, false
}

// newClient is a client for the CHF at apiRoot.
func newClient(apiRoot string) *Nchf.APIClient {
	cfg := Nchf.NewConfiguration()
	server := &cfg.Servers[0]
	root := server.Variables["apiRoot"]
	root.DefaultValue = apiRoot
	server.Variables["apiRoot"] = root
	cfg.HTTPClient = &http.Client{CheckRedirect: keepMethod}
	return Nchf.NewAPIClient(cfg)
}

// keepMethod follows a redirect only if the request keeps its method, as a 307 or 308 has it (TS
// 29.500 clause 6.10.9). A 301, 302 or 303 turns a POST into a GET, which carries none of the
// request; its answer would be taken for the CHF's. Not followed, the redirect is the answer.
func keepMethod(req *http.Request, via []*http.Request) error {
	if req.Method != via[0].Method {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// Forget drops the CHF if it is the instance nfInstanceID, so that the next Client call
// discovers a CHF again. During a discovery, it also keeps that discovery from keeping
// nfInstanceID should it find it.
func (c *CHF) Forget(nfInstanceID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.discovering != nil {
		if c.forgotten == nil {
			c.forgotten = make(map[string]bool)
		}
		c.forgotten[nfInstanceID] = true
	}

	if c.client == nil || nfInstanceID != c.nfInstanceID {
		return
	}

	logger.ChargingLog.Infof("CHF %s forgotten; the next request discovers a CHF again", c.nfInstanceID)
	c.client = nil
	c.nfInstanceID = ""
}
