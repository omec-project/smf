// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package charging

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
)

// chfProfile is a CHF the NRF returns, offering nchf-convergedcharging at apiPrefix, or not
// offering it at all when apiPrefix is empty.
func chfProfile(nfInstanceID, apiPrefix string) models.NFProfileDiscovery {
	profile := models.NewNFProfileDiscovery(nfInstanceID, models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
	if apiPrefix != "" {
		service := models.NewNFService(nfInstanceID+"-cc", models.SERVICENAME_NCHF_CONVERGEDCHARGING,
			nil, models.URISCHEME_HTTP, models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix(apiPrefix)
		profile.SetNfServices([]models.NFService{*service})
	}

	return *profile
}

// countingDiscovery answers each discovery with the next result, counting the queries.
type countingDiscovery struct {
	calls   atomic.Int32
	results []*models.SearchResult
	errs    []error
}

func (d *countingDiscovery) discover(context.Context) (*models.SearchResult, error) {
	i := int(d.calls.Add(1)) - 1
	if i >= len(d.results) {
		i = len(d.results) - 1
	}

	return d.results[i], d.errs[i]
}

func found(profiles ...models.NFProfileDiscovery) *models.SearchResult {
	return models.NewSearchResult(0, profiles)
}

func newChargingDataRequest() models.ChargingDataRequest {
	return *models.NewChargingDataRequest(*models.NewNFIdentification(models.NODEFUNCTIONALITY_SMF), time.Now(), 1)
}

// The SMF sends its charging requests to the API root the NRF returned, and reads the CHF's
// answer whole: a field it does not know, a volume above 2^31 and a final unit indication
// without an action do not fail the decode.
func TestRequestsGoToTheDiscoveredCHFAndItsAnswerDecodes(t *testing.T) {
	var path atomic.Value

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "http://chf/nchf-convergedcharging/v3/chargingdata/1")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{
			"invocationTimeStamp": "2026-11-23T10:00:00Z",
			"invocationSequenceNumber": 1,
			"aFieldThisSMFDoesNotKnow": {"x": 1},
			"multipleUnitInformation": [
				{"resultCode": "SUCCESS", "ratingGroup": 10,
				 "grantedUnit": {"totalVolume": 3221225472}, "finalUnitIndication": {}},
				{"resultCode": "SUCCESS", "ratingGroup": 20,
				 "grantedUnit": {"totalVolume": 1000},
				 "finalUnitIndication": {"finalUnitAction": "TERMINATE"}}
			]
		}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	defer server.Close()

	d := &countingDiscovery{
		results: []*models.SearchResult{found(chfProfile("chf-1", server.URL))},
		errs:    []error{nil},
	}
	chf := NewCHF(d.discover, nil)

	client, err := chf.Client(context.Background())
	if err != nil {
		t.Fatalf("Client: %v", err)
	}

	rsp, httpRsp, err := client.DefaultAPI.ChargingdataPost(context.Background()).
		ChargingDataRequest(newChargingDataRequest()).Execute()
	if httpRsp != nil {
		defer httpRsp.Body.Close()
	}

	if err != nil {
		t.Fatalf("the CHF's answer did not decode: %v", err)
	}

	if got := path.Load(); got != "/nchf-convergedcharging/v3/chargingdata" {
		t.Errorf("the request went to %v, expected the discovered API root's chargingdata", got)
	}

	units := rsp.GetMultipleUnitInformation()
	if len(units) != 2 {
		t.Fatalf("decoded %d units, expected 2", len(units))
	}

	granted := units[0].GetGrantedUnit()
	if got := granted.GetTotalVolume(); got != 3221225472 {
		t.Errorf("rating group 10 was granted %d, expected 3221225472", got)
	}

	// The client keeps an indication without an action; the SMF is what treats it as absent.
	if fui := units[0].GetFinalUnitIndication(); !units[0].HasFinalUnitIndication() || fui.GetFinalUnitAction() != "" {
		t.Errorf("rating group 10's empty final unit indication decoded as %+v", fui)
	}

	if fui := units[1].GetFinalUnitIndication(); fui.GetFinalUnitAction() != models.FINALUNITACTION_TERMINATE {
		t.Errorf("rating group 20's final unit action decoded as %q, expected TERMINATE", fui.GetFinalUnitAction())
	}
}

// With no CHF registered, the SMF has no client and asks the NRF again on the next request,
// never reaching an endpoint the NRF did not return.
func TestNoCHFDiscoveredIsAskedForAgain(t *testing.T) {
	nrfDown := errors.New("NRF unreachable")
	d := &countingDiscovery{
		results: []*models.SearchResult{nil, found(), found(chfProfile("chf-1", "http://chf-1:8000"))},
		errs:    []error{nrfDown, nil, nil},
	}
	chf := NewCHF(d.discover, nil)

	if _, err := chf.Client(context.Background()); !errors.Is(err, nrfDown) {
		t.Fatalf("with the NRF down Client returned %v, expected the discovery error", err)
	}

	if _, err := chf.Client(context.Background()); !errors.Is(err, ErrNoCHF) {
		t.Fatalf("with no CHF registered Client returned %v, expected ErrNoCHF", err)
	}

	if _, err := chf.Client(context.Background()); err != nil {
		t.Fatalf("once a CHF registered Client returned %v", err)
	}

	if got := d.calls.Load(); got != 3 {
		t.Errorf("the NRF was asked %d times, expected once per request until a CHF was found", got)
	}
}

// A CHF that does not offer nchf-convergedcharging, or offers it without an API root, is
// passed over for the next one.
func TestACHFWithoutTheServiceIsPassedOver(t *testing.T) {
	var reached atomic.Bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"invocationTimeStamp": "2026-11-23T10:00:00Z", "invocationSequenceNumber": 1}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	defer server.Close()

	d := &countingDiscovery{
		results: []*models.SearchResult{found(chfProfile("chf-0", ""), chfProfile("chf-1", server.URL))},
		errs:    []error{nil},
	}

	client, err := NewCHF(d.discover, nil).Client(context.Background())
	if err != nil {
		t.Fatalf("Client: %v", err)
	}

	_, httpRsp, err := client.DefaultAPI.ChargingdataPost(context.Background()).
		ChargingDataRequest(newChargingDataRequest()).Execute()
	if httpRsp != nil {
		defer httpRsp.Body.Close()
	}

	if err != nil || !reached.Load() {
		t.Fatalf("the request did not reach the CHF offering the service: %v", err)
	}
}

// Of the nchf-convergedcharging entries one CHF lists, the requests go to one that takes them: an
// entry suspended, or without an API root, is passed over, though its key comes first.
func TestOnlyARegisteredServiceWithAnAPIRootIsUsed(t *testing.T) {
	var suspendedReached, registeredReached atomic.Bool
	answer := func(reached *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached.Store(true)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			if _, err := w.Write([]byte(`{"invocationTimeStamp": "2026-12-16T10:00:00Z", "invocationSequenceNumber": 1}`)); err != nil {
				t.Errorf("writing the answer: %v", err)
			}
		}))
	}
	suspendedServer, registeredServer := answer(&suspendedReached), answer(&registeredReached)
	defer suspendedServer.Close()
	defer registeredServer.Close()

	service := func(id string, status models.NFServiceStatus, apiPrefix string) models.NFService {
		s := models.NewNFService(id, models.SERVICENAME_NCHF_CONVERGEDCHARGING, nil, models.URISCHEME_HTTP, status)
		if apiPrefix != "" {
			s.SetApiPrefix(apiPrefix)
		}
		return *s
	}
	profile := models.NewNFProfileDiscovery("chf-0", models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
	profile.SetNfServices([]models.NFService{
		service("a-suspended", models.NFSERVICESTATUS_SUSPENDED, suspendedServer.URL),
		service("b-no-root", models.NFSERVICESTATUS_REGISTERED, ""),
		service("c-registered", models.NFSERVICESTATUS_REGISTERED, registeredServer.URL),
	})
	d := &countingDiscovery{results: []*models.SearchResult{found(*profile)}, errs: []error{nil}}

	client, err := NewCHF(d.discover, nil).Client(context.Background())
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	_, httpRsp, err := client.DefaultAPI.ChargingdataPost(context.Background()).
		ChargingDataRequest(newChargingDataRequest()).Execute()
	if httpRsp != nil {
		defer httpRsp.Body.Close()
	}

	if err != nil || !registeredReached.Load() || suspendedReached.Load() {
		t.Fatalf("the request reached the registered entry: %v, the suspended one: %v (%v); want the registered one alone",
			registeredReached.Load(), suspendedReached.Load(), err)
	}
}

// Forgetting the CHF in use makes the next request discover a CHF again; forgetting another
// instance, or none, leaves it in use.
func TestAForgottenCHFIsDiscoveredAgain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		forget     string
		rediscover bool
	}{
		{"another instance", "chf-2", false},
		{"no instance", "", false},
		{"the instance in use", "chf-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &countingDiscovery{
				results: []*models.SearchResult{found(chfProfile("chf-1", "http://chf-1:8000"))},
				errs:    []error{nil},
			}
			chf := NewCHF(d.discover, nil)

			if _, err := chf.Client(context.Background()); err != nil {
				t.Fatalf("Client: %v", err)
			}

			chf.Forget(tc.forget)

			if _, err := chf.Client(context.Background()); err != nil {
				t.Fatalf("Client after Forget: %v", err)
			}

			want := int32(1)
			if tc.rediscover {
				want = 2
			}

			if got := d.calls.Load(); got != want {
				t.Errorf("the NRF was asked %d times, expected %d", got, want)
			}
		})
	}
}

// A caller waiting for another's discovery waits no longer than its own context allows: an
// establishment's create is not held past its time budget by a discovery with a budget of its own.
func TestAWaitForAnotherDiscoveryEndsWithTheWaitersContext(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	chf := NewCHF(func(context.Context) (*models.SearchResult, error) {
		close(started)
		<-release
		return found(chfProfile("chf-1", "http://chf-1:8000")), nil
	}, nil)
	first := make(chan error, 1)
	go func() {
		_, err := chf.Client(context.Background())
		first <- err
	}()
	<-started
	timer := time.AfterFunc(2*time.Second, func() { close(release) })
	defer timer.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begun := time.Now()
	_, err := chf.Client(ctx)
	if waited := time.Since(begun); waited > time.Second {
		t.Errorf("the waiter returned after %v, when the other discovery ended; want at its own deadline", waited)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the waiter's error is %v, want its context's deadline", err)
	}

	if timer.Stop() {
		close(release)
	}
	if err := <-first; err != nil {
		t.Errorf("the discovery the waiter gave up on failed: %v", err)
	}
	if client, err := chf.Client(context.Background()); err != nil || client == nil {
		t.Errorf("after the discovery, Client returns %v, %v; want the CHF it found", client, err)
	}
}

// A CHF forgotten while a discovery is in progress is not kept if that discovery finds it: the NRF
// says once that a CHF left. Kept, it would be used for good. A Forget for another CHF does not
// stop the discovery keeping the one it found.
func TestACHFForgottenDuringItsDiscoveryIsNotKept(t *testing.T) {
	for _, tc := range []struct {
		forget     string
		rediscover bool
	}{
		{"chf-1", true},
		{"chf-2", false},
	} {
		t.Run(tc.forget, func(t *testing.T) {
			var calls atomic.Int32
			release, started := make(chan struct{}), make(chan struct{}, 2)
			chf := NewCHF(func(context.Context) (*models.SearchResult, error) {
				if calls.Add(1) == 1 {
					started <- struct{}{}
					<-release
				}
				return found(chfProfile("chf-1", "http://chf-1:8000")), nil
			}, nil)
			first := make(chan error, 1)
			go func() {
				_, err := chf.Client(context.Background())
				first <- err
			}()
			<-started
			chf.Forget(tc.forget)
			close(release)
			if err := <-first; err != nil {
				t.Fatalf("the discovery failed: %v", err)
			}

			if _, err := chf.Client(context.Background()); err != nil {
				t.Fatalf("Client: %v", err)
			}
			if rediscovered := calls.Load() == 2; rediscovered != tc.rediscover {
				t.Errorf("after Forget(%q) during the discovery of chf-1, the NRF was asked %d times; want rediscovery %v",
					tc.forget, calls.Load(), tc.rediscover)
			}
		})
	}
}

// A discovery that panics still ends: callers waiting for it are not left waiting on a discovery
// that will never finish, and the next call discovers again.
func TestADiscoveryThatPanicsDoesNotStrandItsWaiters(t *testing.T) {
	var calls atomic.Int32
	chf := NewCHF(func(context.Context) (*models.SearchResult, error) {
		if calls.Add(1) == 1 {
			panic("discovery failed")
		}
		return found(chfProfile("chf-1", "http://chf-1:8000")), nil
	}, nil)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the first discovery did not panic")
			}
		}()
		client, err := chf.Client(context.Background())
		t.Errorf("the first discovery returned %v, %v instead of panicking", client, err)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if client, err := chf.Client(ctx); err != nil || client == nil {
		t.Errorf("after a discovery that panicked, Client returns %v, %v; want a new discovery's CHF", client, err)
	}
}

// A CHF the SMF has no status subscription for is used but not kept: the NRF would not tell of
// its leaving, so each request discovers again -- which subscribes again -- until one is made.
func TestACHFNotWatchedIsDiscoveredAgain(t *testing.T) {
	const watchedID = "chf-watched"
	d := &countingDiscovery{
		results: []*models.SearchResult{found(chfProfile(watchedID, "http://chf-watched:8000"))},
		errs:    []error{nil},
	}
	var subscribed atomic.Bool
	chf := NewCHF(d.discover, func(nfInstanceID string) bool {
		return nfInstanceID == watchedID && subscribed.Load()
	})

	for range 2 {
		if client, err := chf.Client(context.Background()); err != nil || client == nil {
			t.Fatalf("Client returned %v, %v; a CHF not watched still serves the request", client, err)
		}
	}
	if n := d.calls.Load(); n != 2 {
		t.Fatalf("%d discoveries for two requests, expected one each while the CHF is not watched", n)
	}

	subscribed.Store(true)
	for range 2 {
		if _, err := chf.Client(context.Background()); err != nil {
			t.Fatalf("Client: %v", err)
		}
	}
	if n := d.calls.Load(); n != 3 {
		t.Errorf("%d discoveries, expected 3: once watched, the CHF is kept", n)
	}
}
