// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package charging

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
)

// exchangeRecord is one request the stub CHF received.
type exchangeRecord struct {
	kind    string // create, update, release
	request models.ChargingDataRequest
}

// stubCHF records what the SMF sends and answers as scripted: answer, if set, picks the status for
// each request; release, if set, is waited on before an update is answered.
type stubCHF struct {
	server  *httptest.Server
	mu      sync.Mutex
	records []exchangeRecord
	answer  func(kind string, n int) int
	hold    chan struct{}
	// holdCreate, if set, is waited on before a create is answered.
	holdCreate chan struct{}
	arrived    chan string
}

func newStubCHF(t *testing.T) *stubCHF {
	t.Helper()
	stub := &stubCHF{arrived: make(chan string, 64)}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := kindCreate
		switch {
		case strings.HasSuffix(r.URL.Path, "/update"):
			kind = kindUpdate
		case strings.HasSuffix(r.URL.Path, "/release"):
			kind = kindRelease
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading the request: %v", err)
		}
		var request models.ChargingDataRequest
		if err := json.Unmarshal(body, &request); err != nil {
			t.Errorf("the %s does not decode: %v", kind, err)
		}

		stub.mu.Lock()
		stub.records = append(stub.records, exchangeRecord{kind: kind, request: request})
		n := 0
		for _, r := range stub.records {
			if r.kind == kind {
				n++
			}
		}
		answer, hold, holdCreate := stub.answer, stub.hold, stub.holdCreate
		stub.mu.Unlock()
		stub.arrived <- kind

		if hold != nil && kind == kindUpdate {
			<-hold
		}
		if holdCreate != nil && kind == kindCreate {
			<-holdCreate
		}
		status := map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
		if answer != nil {
			status = answer(kind, n)
		}
		w.Header().Set("Content-Type", "application/json")
		if kind == kindCreate {
			w.Header().Set("Location", stub.server.URL+"/nchf-convergedcharging/v3/chargingdata/ref-1")
		}
		w.WriteHeader(status)
		if status < http.StatusMultipleChoices && kind != kindRelease {
			if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
				t.Errorf("writing the answer: %v", err)
			}
		}
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (stub *stubCHF) seen() []exchangeRecord {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return append([]exchangeRecord(nil), stub.records...)
}

func (stub *stubCHF) awaitRequests(t *testing.T, n int) []exchangeRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := stub.seen(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := stub.seen()
	t.Fatalf("the CHF received %d requests, want %d: %v", len(got), n, kinds(got))
	return nil
}

func kinds(records []exchangeRecord) []string {
	out := make([]string, len(records))
	for i, r := range records {
		out[i] = r.kind
	}
	return out
}

func (stub *stubCHF) session(t *testing.T, limits Limits, online map[uint32]bool) *Session {
	t.Helper()
	discovery := &countingDiscovery{results: []*models.SearchResult{found(chfProfile("chf-1", stub.server.URL))}, errs: []error{nil}}
	return sessionAt(NewCHF(discovery.discover, nil), limits, online)
}

// sessionAt is a test PDU session's charging session at chf; an unset request timeout is a second.
func sessionAt(chf *CHF, limits Limits, online map[uint32]bool) *Session {
	if limits.RequestTimeout == 0 {
		limits.RequestTimeout = time.Second
	}
	snssai := models.NewSnssai(1)
	return NewSession(chf, Identity{NfInstanceID: "smf-instance", IPv4: "10.0.0.5"},
		SessionInfo{Supi: "imsi-001010000000001", PDUSessionID: 5, Dnn: "internet", Snssai: snssai, UEIPv4: "172.250.0.1"},
		limits, online)
}

const offlineRG, onlineRG = 20, 10

const (
	kindCreate  = "create"
	kindUpdate  = "update"
	kindRelease = "release"
)

func volumeReport(ratingGroup uint32, seq uint32, triggers UsageReportTriggers, total uint64) UsageReport {
	return UsageReport{
		RatingGroup: ratingGroup, URRID: ratingGroup, URSEQN: seq, Triggers: triggers,
		TotalVolume: total, UplinkVolume: total / 4, DownlinkVolume: total - total/4,
		StartTime: time.Unix(1_800_000_000, 0), EndTime: time.Unix(1_800_000_010, 0),
	}
}

func unitsOf(request models.ChargingDataRequest) map[int32]*models.MultipleUnitUsage {
	units := make(map[int32]*models.MultipleUnitUsage)
	for _, u := range request.GetMultipleUnitUsage() {
		units[u.GetRatingGroup()] = &u
	}
	return units
}

// requested is the volume a rating group's usage asks for, 0 if it asks for none.
func requested(u *models.MultipleUnitUsage) uint64 {
	unit, ok := u.GetRequestedUnitOk()
	if !ok {
		return 0
	}
	return unit.GetTotalVolume()
}

func triggerTypes(triggers []models.Trigger) []models.TriggerType {
	out := make([]models.TriggerType, len(triggers))
	for i, trigger := range triggers {
		out[i] = trigger.GetTriggerType()
	}
	return out
}

// One create numbered 1, updates numbered on from it, one release. The create asks for units for the online rating group and reports no usage. An offline
// rating group's threshold report waits (its data volume limit is a deferred trigger, TS 32.255
// Table 5.2.1.4.1); the online one's quota threshold is reported at once, with the offline container
// that waited. The release carries the rest with FINAL, each container on its rating group's
// quota-management indicator and none asking for units ("Online session release").
func TestASessionIsOneCreateItsUpdatesAndOneRelease(t *testing.T) {
	stub := newStubCHF(t)
	s := stub.session(t, Limits{InitialVolume: 1000, UpdateVolume: 2000}, map[uint32]bool{onlineRG: true, offlineRG: false})

	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Report([]UsageReport{volumeReport(offlineRG, 0, UsageReportTriggers{VolumeThreshold: true}, 4_000)})
	time.Sleep(50 * time.Millisecond)
	if got := stub.seen(); len(got) != 1 {
		t.Fatalf("an offline threshold report sent %v; its container waits", kinds(got))
	}

	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeThreshold: true}, 9_000)})
	stub.awaitRequests(t, 2)
	s.Report([]UsageReport{volumeReport(onlineRG, 1, UsageReportTriggers{Termination: true}, 3_000)})
	s.Release(context.Background())
	s.Release(context.Background())

	records := stub.awaitRequests(t, 3)
	time.Sleep(50 * time.Millisecond)
	if got := kinds(stub.seen()); len(got) != 3 || got[0] != kindCreate || got[1] != kindUpdate || got[2] != kindRelease {
		t.Fatalf("the CHF received %v, want create, update, release", got)
	}
	for i, record := range records {
		if seq := record.request.GetInvocationSequenceNumber(); seq != int32(i+1) {
			t.Errorf("the %s carries invocation sequence number %d, want %d", record.kind, seq, i+1)
		}
	}

	create := unitsOf(records[0].request)
	if u, ok := create[onlineRG]; !ok || len(u.GetUsedUnitContainer()) != 0 {
		t.Errorf("the create's online rating group is %+v, want units requested and no container", u)
	} else if volume := requested(u); volume != 1000 {
		t.Errorf("the create's online rating group is %+v, want 1000 octets requested and no container", u)
	}
	if _, ok := create[offlineRG]; ok {
		t.Error("the create asks for units for the offline rating group")
	}
	if nf := records[0].request.GetNfConsumerIdentification(); nf.GetNFName() != "smf-instance" || nf.GetNodeFunctionality() != models.NODEFUNCTIONALITY_SMF {
		t.Errorf("the SMF identifies itself as %+v, want nFName its NF instance ID", nf)
	}

	update := unitsOf(records[1].request)
	offline, online := update[offlineRG].GetUsedUnitContainer(), update[onlineRG].GetUsedUnitContainer()
	if len(offline) != 1 || len(online) != 1 {
		t.Fatalf("the update carries %d offline and %d online containers, want one each", len(offline), len(online))
	}
	if offline[0].GetLocalSequenceNumber() != 1 || online[0].GetLocalSequenceNumber() != 2 {
		t.Errorf("containers numbered %d and %d, want 1 and 2 in the order they closed",
			offline[0].GetLocalSequenceNumber(), online[0].GetLocalSequenceNumber())
	}
	if got := triggerTypes(offline[0].GetTriggers()); len(got) != 1 || got[0] != models.TRIGGERTYPE_VOLUME_LIMIT ||
		offline[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_OFFLINE_CHARGING {
		t.Errorf("the offline container has triggers %v and indicator %s, want VOLUME_LIMIT, OFFLINE_CHARGING",
			got, offline[0].GetQuotaManagementIndicator())
	}
	if got := triggerTypes(online[0].GetTriggers()); len(got) != 1 || got[0] != models.TRIGGERTYPE_QUOTA_THRESHOLD ||
		online[0].GetTotalVolume() != 9_000 {
		t.Errorf("the online container has triggers %v and %d octets, want QUOTA_THRESHOLD and 9000", got, online[0].GetTotalVolume())
	}
	if volume := requested(update[onlineRG]); volume != 2000 || update[offlineRG].HasRequestedUnit() {
		t.Error("the update does not ask for 2000 octets for the online rating group alone")
	}

	release := records[2].request
	if got := triggerTypes(release.GetTriggers()); len(got) != 1 || got[0] != models.TRIGGERTYPE_FINAL {
		t.Errorf("the release has request triggers %v, want FINAL", got)
	}
	final := unitsOf(release)[onlineRG]
	if final.HasRequestedUnit() {
		t.Error("the release asks for units")
	}
	if c := final.GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 3_000 ||
		c[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING ||
		c[0].GetLocalSequenceNumber() != 3 {
		t.Errorf("the release's online container is %+v, want 3000 octets, ONLINE_CHARGING, number 3", c)
	}
}

// A request whose outcome is unknown -- here a 5xx -- is sent again identical, with the
// retransmission indicator, under its own sequence number, and the next new request takes the next
// one.
func TestARetransmissionKeepsItsSequenceNumber(t *testing.T) {
	stub := newStubCHF(t)
	stub.answer = func(kind string, n int) int {
		if n == 1 {
			return http.StatusServiceUnavailable
		}
		return map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
	}
	s := stub.session(t, Limits{Retransmissions: 2}, map[uint32]bool{onlineRG: true})

	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 1)})
	stub.awaitRequests(t, 4)
	s.Release(context.Background())

	records := stub.awaitRequests(t, 6)
	want := []struct {
		kind string
		seq  int32
		re   bool
	}{{kindCreate, 1, false}, {kindCreate, 1, true}, {kindUpdate, 2, false}, {kindUpdate, 2, true}, {kindRelease, 3, false}, {kindRelease, 3, true}}
	for i, w := range want {
		r := records[i].request
		if records[i].kind != w.kind || r.GetInvocationSequenceNumber() != w.seq || r.GetRetransmissionIndicator() != w.re {
			t.Errorf("request %d is a %s numbered %d, retransmission %v; want a %s numbered %d, retransmission %v",
				i+1, records[i].kind, r.GetInvocationSequenceNumber(), r.GetRetransmissionIndicator(), w.kind, w.seq, w.re)
		}
	}
}

// A 2xx whose body does not decode is a definitive answer: the CHF processed the request, and a
// retransmission would have it count the usage twice. A refusal is not retransmitted either, and
// its usage is dropped.
func TestADefinitiveAnswerIsNotRetransmitted(t *testing.T) {
	for name, answer := range map[string]func(*testing.T, http.ResponseWriter){
		"undecodable 200": func(t *testing.T, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"invocationSequenceNumber": "not a number"`)); err != nil {
				t.Errorf("writing the answer: %v", err)
			}
		},
		"400": func(_ *testing.T, w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) },
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStubCHF(t)
			updates := 0
			var mu sync.Mutex
			inner := stub.server.Config.Handler
			stub.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/update") {
					mu.Lock()
					updates++
					mu.Unlock()
					answer(t, w)
					return
				}
				inner.ServeHTTP(w, r)
			})
			s := stub.session(t, Limits{Retransmissions: 2}, map[uint32]bool{onlineRG: true})
			if err := s.Create(context.Background()); err != nil {
				t.Fatalf("Create: %v", err)
			}
			s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 1)})
			time.Sleep(200 * time.Millisecond)

			mu.Lock()
			if updates != 1 {
				t.Errorf("the update was sent %d times, want once", updates)
			}
			mu.Unlock()

			// Processed, so its usage is not carried into the release. A refused update's usage
			// would be refused again: it is dropped, not carried into every later request.
			s.Release(context.Background())
			records := stub.awaitRequests(t, 2)
			if carried := len(unitsOf(records[1].request)[onlineRG].GetUsedUnitContainer()); carried != 0 {
				t.Errorf("the release carries %d of the update's containers, want none", carried)
			}
		})
	}
}

// An update whose outcome stays unknown after its retransmissions does not lose its usage: it goes in
// the next update.
func TestUnconfirmedUsageGoesInTheNextUpdate(t *testing.T) {
	stub := newStubCHF(t)
	stub.answer = func(kind string, n int) int {
		if kind == kindUpdate && n <= 2 {
			return http.StatusBadGateway
		}
		return map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
	}
	s := stub.session(t, Limits{Retransmissions: 1}, map[uint32]bool{onlineRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeThreshold: true}, 5_000)})
	stub.awaitRequests(t, 3)
	time.Sleep(50 * time.Millisecond)
	s.Report([]UsageReport{volumeReport(onlineRG, 1, UsageReportTriggers{VolumeThreshold: true}, 7_000)})
	records := stub.awaitRequests(t, 4)

	containers := unitsOf(records[3].request)[onlineRG].GetUsedUnitContainer()
	if len(containers) != 2 || containers[0].GetTotalVolume() != 5_000 || containers[1].GetTotalVolume() != 7_000 {
		t.Errorf("the next update carries %+v, want the unconfirmed 5000 octets and the new 7000", containers)
	}
	if seq := records[3].request.GetInvocationSequenceNumber(); seq != 3 {
		t.Errorf("the next update is numbered %d, want 3", seq)
	}
}

// While a request is outstanding no other is sent; usage that arrives meanwhile goes in the next
// request. The release waits for it too.
func TestOneRequestIsOutstandingAtATime(t *testing.T) {
	stub := newStubCHF(t)
	stub.hold = make(chan struct{})
	var unhold sync.Once
	release := func() { unhold.Do(func() { close(stub.hold) }) }
	t.Cleanup(release) // before the server's Close, which waits for the held handler
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	<-stub.arrived // the create

	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeThreshold: true}, 1_000)})
	if kind := <-stub.arrived; kind != kindUpdate {
		t.Fatalf("the CHF received a %s, want the update", kind)
	}
	s.Report([]UsageReport{volumeReport(onlineRG, 1, UsageReportTriggers{VolumeQuota: true}, 2_000)})
	released := make(chan struct{})
	go func() {
		s.Release(context.Background())
		close(released)
	}()
	select {
	case kind := <-stub.arrived:
		t.Fatalf("a %s was sent while the update was outstanding", kind)
	case <-time.After(100 * time.Millisecond):
	}

	release()
	<-released
	records := stub.seen()
	if got := kinds(records); len(got) != 3 || got[2] != kindRelease {
		t.Fatalf("the CHF received %v, want create, update, release", got)
	}
	if c := unitsOf(records[2].request)[onlineRG].GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 2_000 {
		t.Errorf("the release carries %+v, want the 2000 octets reported while the update was outstanding", c)
	}
}

// The data volume limit per PDU session and the limit of charging condition changes are immediate
// triggers (TS 32.255 Table 5.2.1.4.1): reaching one reports the waiting containers.
func TestSessionLimitsReportAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		limits  Limits
		reports int
		trigger models.TriggerType
	}{
		"volume limit": {Limits{SessionVolume: 10_000}, 3, models.TRIGGERTYPE_VOLUME_LIMIT},
		"changes":      {Limits{MaxContainers: 2}, 2, models.TRIGGERTYPE_MAX_NUMBER_OF_CHANGES_IN_CHARGING_CONDITIONS},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStubCHF(t)
			s := stub.session(t, tc.limits, map[uint32]bool{offlineRG: false})
			if err := s.Create(context.Background()); err != nil {
				t.Fatalf("Create: %v", err)
			}
			for i := range tc.reports {
				s.Report([]UsageReport{volumeReport(offlineRG, uint32(i), UsageReportTriggers{VolumeThreshold: true}, 4_000)})
				if i < tc.reports-1 {
					time.Sleep(30 * time.Millisecond)
					if n := len(stub.seen()); n != 1 {
						t.Fatalf("report %d sent an update before the limit was reached", i+1)
					}
				}
			}
			records := stub.awaitRequests(t, 2)
			if got := triggerTypes(records[1].request.GetTriggers()); len(got) != 1 || got[0] != tc.trigger {
				t.Errorf("the update has request triggers %v, want %s", got, tc.trigger)
			}
			if c := unitsOf(records[1].request)[offlineRG].GetUsedUnitContainer(); len(c) != tc.reports {
				t.Errorf("the update carries %d containers, want the %d that waited", len(c), tc.reports)
			}
		})
	}
}

// The time limit per PDU session reports the waiting containers when it runs out.
func TestTheSessionTimeLimitReportsAtOnce(t *testing.T) {
	stub := newStubCHF(t)
	s := stub.session(t, Limits{SessionTime: 150 * time.Millisecond}, map[uint32]bool{offlineRG: false})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Report([]UsageReport{volumeReport(offlineRG, 0, UsageReportTriggers{TimeThreshold: true}, 4_000)})

	records := stub.awaitRequests(t, 2)
	if got := triggerTypes(records[1].request.GetTriggers()); len(got) != 1 || got[0] != models.TRIGGERTYPE_TIME_LIMIT {
		t.Errorf("the update has request triggers %v, want TIME_LIMIT", got)
	}
	s.Release(context.Background())
}

// A create that failed is tried again when the next report is due, and the usage that waited is
// reported in the update after it.
// A create that failed is tried again by the next report, whatever its category: no usage can be
// reported without the charging data resource, and an offline rating group's threshold report
// would otherwise wait for an immediate one that may never come.
func TestAFailedCreateIsTriedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		ratingGroup uint32
		online      bool
		triggers    UsageReportTriggers
	}{
		"online quota":      {ratingGroup: onlineRG, online: true, triggers: UsageReportTriggers{VolumeQuota: true}},
		"offline threshold": {ratingGroup: offlineRG, triggers: UsageReportTriggers{VolumeThreshold: true}},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStubCHF(t)
			stub.answer = func(kind string, n int) int {
				if kind == kindCreate && n == 1 {
					return http.StatusForbidden
				}
				return map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
			}
			s := stub.session(t, Limits{}, map[uint32]bool{tc.ratingGroup: tc.online})
			if err := s.Create(context.Background()); err == nil {
				t.Fatal("a refused create was reported as created")
			}

			s.Report([]UsageReport{volumeReport(tc.ratingGroup, 0, tc.triggers, 6_000)})
			records := stub.awaitRequests(t, 3)
			if got := kinds(records); got[1] != kindCreate || got[2] != kindUpdate {
				t.Fatalf("the CHF received %v, want the create tried again and then the update", got)
			}
			if seq := records[1].request.GetInvocationSequenceNumber(); seq != 1 {
				t.Errorf("the create tried again is numbered %d, want 1", seq)
			}
			units := unitsOf(records[2].request)[int32(tc.ratingGroup)]
			if c := units.GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 6_000 {
				t.Errorf("the update after the create carries %+v, want the 6000 octets that waited", c)
			}
		})
	}
}

// A release with usage waiting and no charging data resource tries the create once more, so that
// the usage is reported with the release.
func TestAReleaseCreatesTheResourceItsUsageNeeds(t *testing.T) {
	stub := newStubCHF(t)
	stub.answer = func(kind string, n int) int {
		if kind == kindCreate && n <= 2 {
			return http.StatusForbidden
		}
		return map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
	}
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, offlineRG: false})
	if err := s.Create(context.Background()); err == nil {
		t.Fatal("a refused create was reported as created")
	}
	s.Report([]UsageReport{volumeReport(offlineRG, 0, UsageReportTriggers{VolumeThreshold: true}, 6_000)})
	stub.awaitRequests(t, 2) // the second create, refused too

	s.Release(context.Background())
	records := stub.awaitRequests(t, 4)
	if got := kinds(records); got[2] != kindCreate || got[3] != kindRelease {
		t.Fatalf("the CHF received %v, want a third create and then the release", got)
	}
	if c := unitsOf(records[3].request)[offlineRG].GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 6_000 {
		t.Errorf("the release carries %+v, want the 6000 octets that waited", c)
	}
	// The create made for the release asks for no units: the session is ending.
	if requested(unitsOf(records[2].request)[onlineRG]) != 0 || unitsOf(records[2].request)[onlineRG].HasRequestedUnit() {
		t.Error("the create made for the release asks for units")
	}
}

// A release that comes while the create is still waiting for its answer waits for it, and releases
// the resource the create made: released at once, it would find no resource, and the CHF would
// keep the one the create then made.
func TestAReleaseDuringTheCreateReleasesWhatItCreates(t *testing.T) {
	stub := newStubCHF(t)
	stub.holdCreate = make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(stub.holdCreate) }) }
	t.Cleanup(letGo)
	s := stub.session(t, Limits{SessionTime: time.Hour}, map[uint32]bool{onlineRG: true})

	created := make(chan error, 1)
	go func() { created <- s.Create(context.Background()) }()
	stub.awaitRequests(t, 1)
	released := make(chan struct{})
	go func() { s.Release(context.Background()); close(released) }()
	time.Sleep(50 * time.Millisecond)
	letGo()

	if err := <-created; err != nil {
		t.Fatalf("Create: %v", err)
	}
	<-released
	if got := kinds(stub.awaitRequests(t, 2)); got[1] != kindRelease {
		t.Errorf("the CHF received %v, want the create and then its release", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		t.Error("the create answered after the release started the session time limit")
	}
}

// A report due at once that arrives while the create waits for its answer goes out once the
// resource exists, not with whatever report comes next.
func TestAReportDuringTheCreateIsSentOnceCreated(t *testing.T) {
	stub := newStubCHF(t)
	stub.holdCreate = make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(stub.holdCreate) }) }
	t.Cleanup(letGo)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true})

	created := make(chan error, 1)
	go func() { created <- s.Create(context.Background()) }()
	stub.awaitRequests(t, 1)
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 6_000)})
	letGo()

	if err := <-created; err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := kinds(stub.awaitRequests(t, 2)); got[1] != kindUpdate {
		t.Errorf("the CHF received %v, want the create and then the update for the report", got)
	}
}

// The last usage of a rating group whose last rule was removed is reported at once, though the UPF
// sends it after the modification, in a Session Report Request. A URR's last report from the
// session's own deletion waits for the release.
func TestARemovedRatingGroupsLateReportIsSentAtOnce(t *testing.T) {
	stub := newStubCHF(t)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, offlineRG: false})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.ReportRemoved(removedURRs(offlineRG))
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{Termination: true}, 1_000)})
	time.Sleep(100 * time.Millisecond)
	if got := kinds(stub.seen()); len(got) != 1 {
		t.Fatalf("the CHF received %v; a last report of a rating group still charged waits for the release", got)
	}

	s.Report([]UsageReport{volumeReport(offlineRG, 0, UsageReportTriggers{Termination: true}, 6_000)})
	records := stub.awaitRequests(t, 2)
	if records[1].kind != kindUpdate {
		t.Fatalf("the CHF received %v, want an update for the removed rating group", kinds(records))
	}
	if c := unitsOf(records[1].request)[offlineRG].GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 6_000 {
		t.Errorf("the update carries %+v for the removed rating group, want its 6000 octets", c)
	}
}

// A removed online rating group's last report keeps the online quota-management indicator, though
// the policy commit that removed its rule has taken it out of the session's charging methods.
func TestARemovedOnlineRatingGroupsLateReportStaysOnline(t *testing.T) {
	stub := newStubCHF(t)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.ReportRemoved(removedURRs(onlineRG))
	s.SetMethods(map[uint32]bool{})
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{Termination: true}, 6_000)})
	records := stub.awaitRequests(t, 2)
	c := unitsOf(records[1].request)[onlineRG].GetUsedUnitContainer()
	if len(c) != 1 || c[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING {
		t.Errorf("the removed online rating group's last container is %+v, want it marked online", c)
	}
}

// A rating group whose last rule was removed is asked no units from then on, though the policy commit
// that takes it out of the charging methods waits for the UE: no traffic uses it. Its last usage
// keeps its online method. Once the modification is discarded and its rule back (ClearEnded), or a
// commit has set the methods with the rating group in them (SetMethods), it is asked units again.
func TestARemovedRatingGroupIsAskedNoUnits(t *testing.T) {
	const removedRG = 30
	stub := newStubCHF(t)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, removedRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.ReportRemoved(removedURRs(removedRG))
	s.Report([]UsageReport{volumeReport(removedRG, 0, UsageReportTriggers{Termination: true}, 6_000)})
	units := unitsOf(stub.awaitRequests(t, 2)[1].request)
	removed, kept := units[removedRG], units[onlineRG]
	if removed == nil || removed.HasRequestedUnit() {
		t.Errorf("the update carries %+v for the removed rating group, want its last usage and no request for units", removed)
	} else if c := removed.GetUsedUnitContainer(); len(c) != 1 ||
		c[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING {
		t.Errorf("the removed rating group's last usage is %+v, want one container marked online", c)
	}
	if kept == nil || !kept.HasRequestedUnit() {
		t.Errorf("the update asks no units for the rating group still charged: %+v", kept)
	}

	s.ClearEnded()
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 1_000)})
	if back := unitsOf(stub.awaitRequests(t, 3)[2].request)[removedRG]; back == nil || !back.HasRequestedUnit() {
		t.Errorf("once the removal was discarded the rating group was asked no units: %+v", back)
	}

	// Removed again, and a later decision puts a rule on it once more.
	s.ReportRemoved(removedURRs(removedRG))
	s.SetMethods(map[uint32]bool{onlineRG: true, removedRG: true})
	s.Report([]UsageReport{volumeReport(onlineRG, 1, UsageReportTriggers{VolumeQuota: true}, 1_000)})
	if back := unitsOf(stub.awaitRequests(t, 4)[3].request)[removedRG]; back == nil || !back.HasRequestedUnit() {
		t.Errorf("once a commit set the methods with the rating group in them it was asked no units: %+v", back)
	}
}

// A removal whose modification failed is taken back (TakeBackRemoved): the rating group is asked units
// again, and a final report of its URR, from the session's own deletion, waits for the release as any
// other's does. Another rating group's removal stands.
func TestATakenBackRemovalLeavesTheRatingGroupCharged(t *testing.T) {
	const removedRG, otherRG = 30, 31
	stub := newStubCHF(t)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, removedRG: true, otherRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.ReportRemoved(removedURRs(otherRG))
	s.ReportRemoved(removedURRs(removedRG))
	s.TakeBackRemoved(removedURRs(removedRG))
	s.Report([]UsageReport{volumeReport(removedRG, 0, UsageReportTriggers{Termination: true}, 1_000)})
	time.Sleep(100 * time.Millisecond)
	if got := kinds(stub.seen()); len(got) != 1 {
		t.Fatalf("the CHF received %v; the final report of a rating group whose removal was taken back waits for the release", got)
	}

	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 1_000)})
	units := unitsOf(stub.awaitRequests(t, 2)[1].request)
	if back := units[removedRG]; back == nil || !back.HasRequestedUnit() {
		t.Errorf("the rating group whose removal was taken back is asked no units: %+v", back)
	}
	if other := units[otherRG]; other != nil && other.HasRequestedUnit() {
		t.Errorf("the rating group still removed is asked units: %+v", other)
	}
}

// A 408 or a 429 says the CHF did not take the request: it is retransmitted like a 5xx, and its usage
// is not dropped.
func TestATransientRefusalIsRetransmitted(t *testing.T) {
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			stub := newStubCHF(t)
			stub.answer = func(kind string, n int) int {
				if kind == kindUpdate && n == 1 {
					return status
				}
				return map[string]int{kindCreate: http.StatusCreated, kindUpdate: http.StatusOK, kindRelease: http.StatusNoContent}[kind]
			}
			s := stub.session(t, Limits{Retransmissions: 1}, map[uint32]bool{onlineRG: true})
			if err := s.Create(context.Background()); err != nil {
				t.Fatalf("Create: %v", err)
			}
			s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 6_000)})
			records := stub.awaitRequests(t, 3)
			if records[2].kind != kindUpdate || !records[2].request.GetRetransmissionIndicator() {
				t.Fatalf("the CHF received %v, want the update retransmitted", kinds(records))
			}
			if c := unitsOf(records[2].request)[onlineRG].GetUsedUnitContainer(); len(c) != 1 || c[0].GetTotalVolume() != 6_000 {
				t.Errorf("the retransmission carries %+v, want the 6000 octets", c)
			}
		})
	}
}

// The create's attempts share one RequestTimeout: the PDU session's establishment waits for the
// create, and a CHF that does not answer must not hold it for every attempt in turn.
func TestTheCreateHasOneTimeBudget(t *testing.T) {
	stub := newStubCHF(t)
	stub.holdCreate = make(chan struct{})
	t.Cleanup(func() { close(stub.holdCreate) })
	const budget = 200 * time.Millisecond
	s := stub.session(t, Limits{RequestTimeout: budget, Retransmissions: 2}, map[uint32]bool{onlineRG: true})

	start := time.Now()
	if err := s.Create(context.Background()); err == nil {
		t.Fatal("a create the CHF never answered was reported as created")
	}
	if took := time.Since(start); took > 2*budget {
		t.Errorf("the create took %v, want about one RequestTimeout (%v), not one per attempt", took, budget)
	}
}

func TestTheChargingDataRefIsTheLocationsLastSegment(t *testing.T) {
	for location, want := range map[string]string{
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/abc":  "abc",
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/abc/": "abc",
		// Escaped in the URI, unescaped here: the client escapes it again when it builds a request.
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/ref%2F1":   "ref/1",
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/a%20b":     "a b",
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/def?x=1":   "def",
		"/nchf-convergedcharging/v3/chargingdata/ghi":                      "ghi",
		"http://chf:8000/nchf-convergedcharging/v3/chargingdata/bad%zzref": "bad%zzref",
		"": "",
	} {
		if got := chargingDataRef(location); got != want {
			t.Errorf("Location %q gives reference %q, want %q", location, got, want)
		}
	}
}

// Updates and the release go to the CHF the resource was created at. Discovery finding another CHF
// since -- the first deregistered -- does not move them: that CHF holds no resource under the
// reference.
func TestUpdatesGoToTheCHFTheResourceWasCreatedAt(t *testing.T) {
	first, second := newStubCHF(t), newStubCHF(t)
	discovery := &countingDiscovery{
		results: []*models.SearchResult{
			found(chfProfile("chf-1", first.server.URL)),
			found(chfProfile("chf-2", second.server.URL)),
		},
		errs: []error{nil, nil},
	}
	chf := NewCHF(discovery.discover, nil)
	s := sessionAt(chf, Limits{}, map[uint32]bool{onlineRG: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	chf.Forget("chf-1")
	if _, err := chf.Client(context.Background()); err != nil {
		t.Fatalf("rediscovery: %v", err)
	}
	s.Report([]UsageReport{volumeReport(onlineRG, 0, UsageReportTriggers{VolumeQuota: true}, 1)})
	first.awaitRequests(t, 2)
	s.Release(context.Background())

	if got := kinds(first.awaitRequests(t, 3)); !slices.Equal(got, []string{kindCreate, kindUpdate, kindRelease}) {
		t.Errorf("the CHF the resource was created at received %v, want create, update, release", got)
	}
	if got := second.seen(); len(got) != 0 {
		t.Errorf("the CHF discovered since received %v, want nothing", kinds(got))
	}
}

// A redirect that keeps the request's method is followed, with the request (307 and 308, the two
// redirect codes TS 29.500 clause 6.10.9 defines), and the resource is then the target's: the
// release goes to the CHF the create's Location names. One that would turn the POST into a GET is
// not followed: the GET carries none of the request, and its answer would be taken for the CHF's.
func TestOnlyARedirectThatKeepsTheMethodIsFollowed(t *testing.T) {
	for _, tc := range []struct {
		status  int
		created bool
	}{
		{http.StatusSeeOther, false},
		{http.StatusFound, false},
		{http.StatusTemporaryRedirect, true},
		{http.StatusPermanentRedirect, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var (
				server   *httptest.Server
				mu       sync.Mutex
				released []string
			)
			const createPath = "/nchf-convergedcharging/v3/chargingdata"
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == createPath:
					http.Redirect(w, r, "/moved"+r.URL.Path, tc.status)
				case strings.HasSuffix(r.URL.Path, "/release"):
					mu.Lock()
					released = append(released, r.URL.Path)
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				case r.Method != http.MethodPost:
					// What a GET to the target would get back, were it followed: taken for a create.
					w.Header().Set("Location", server.URL+"/moved"+createPath+"/ref-get")
					w.WriteHeader(http.StatusCreated)
				default:
					var request models.ChargingDataRequest
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.GetInvocationSequenceNumber() != 1 {
						t.Errorf("the redirected create reached the target as %+v (%v), want the create", request, err)
					}
					w.Header().Set("Location", server.URL+"/moved"+createPath+"/ref-1")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
						t.Errorf("writing the answer: %v", err)
					}
				}
			}))
			t.Cleanup(server.Close)
			discovery := &countingDiscovery{results: []*models.SearchResult{found(chfProfile("chf-1", server.URL))}, errs: []error{nil}}
			s := sessionAt(NewCHF(discovery.discover, nil), Limits{}, nil)

			err := s.Create(context.Background())
			if created := err == nil; created != tc.created {
				t.Fatalf("Create after a %d: %v; want created %v", tc.status, err, tc.created)
			}
			if !tc.created {
				return
			}
			if s.ref != "ref-1" {
				t.Errorf("the resource is %q, want the one the POST created", s.ref)
			}
			s.Release(context.Background())
			mu.Lock()
			defer mu.Unlock()
			if want := []string{"/moved" + createPath + "/ref-1/release"}; !slices.Equal(released, want) {
				t.Errorf("the release went to %v, want %v, at the CHF the Location names", released, want)
			}
		})
	}
}

// A reference escaped in the Location reaches the CHF escaped once, as the CHF wrote it. Passed on
// as the URI carries it, the client escaped it again, and the release went to "ref%252F1", a
// resource the CHF does not hold.
func TestAnEscapedReferenceIsSentAsTheCHFWroteIt(t *testing.T) {
	const createPath = "/nchf-convergedcharging/v3/chargingdata"
	var (
		mu       sync.Mutex
		received []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received = append(received, r.URL.EscapedPath())
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/release") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Location", createPath+"/ref%2F1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	discovery := &countingDiscovery{results: []*models.SearchResult{found(chfProfile("chf-1", server.URL))}, errs: []error{nil}}
	s := sessionAt(NewCHF(discovery.discover, nil), Limits{}, nil)

	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Release(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if want := []string{createPath, createPath + "/ref%2F1/release"}; !slices.Equal(received, want) {
		t.Errorf("the CHF received %v, want %v", received, want)
	}
}

// A create redirected to another CHF that answers with a relative Location has its resource at that
// CHF: the Location is relative to the request it answers, and the release goes there.
func TestARelativeLocationAfterARedirectIsTheTargets(t *testing.T) {
	const createPath = "/nchf-convergedcharging/v3/chargingdata"
	var (
		mu       sync.Mutex
		atTarget []string
		atFirst  []string
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		atTarget = append(atTarget, r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/release") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Location", createPath+"/ref-t")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(target.Close)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		atFirst = append(atFirst, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == createPath {
			http.Redirect(w, r, target.URL+createPath, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(first.Close)
	discovery := &countingDiscovery{results: []*models.SearchResult{found(chfProfile("chf-1", first.URL))}, errs: []error{nil}}
	s := sessionAt(NewCHF(discovery.discover, nil), Limits{}, nil)

	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Release(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if want := []string{createPath, createPath + "/ref-t/release"}; !slices.Equal(atTarget, want) {
		t.Errorf("the CHF the create was redirected to received %v, want %v", atTarget, want)
	}
	if want := []string{createPath}; !slices.Equal(atFirst, want) {
		t.Errorf("the CHF discovery found received %v, want only the create it redirected", atFirst)
	}
}

// removedURRs names, for each rating group, the URR volumeReport reports it under.
func removedURRs(ratingGroups ...uint32) []RemovedURR {
	urrs := make([]RemovedURR, 0, len(ratingGroups))
	for _, ratingGroup := range ratingGroups {
		urrs = append(urrs, RemovedURR{RatingGroup: ratingGroup, URRID: ratingGroup})
	}
	return urrs
}

// A removed URR's last report keeps the charging method its rating group had when the URR was
// removed, though a later policy update has put the rating group back with the other method, on a new
// URR, before the report arrives (TS 29.244 clause 5.2.2.3.1 lets it follow the modification). So it
// does when the new URR is removed in turn and its own last report comes first. The new URR's reports
// carry the method the rating group has now.
func TestARemovedURRsLateReportKeepsItsMethodWhenTheRatingGroupIsBack(t *testing.T) {
	const ratingGroup, oldURR, newURR = 30, 5, 9
	report := func(urrID, seq uint32, triggers UsageReportTriggers, total uint64) UsageReport {
		r := volumeReport(ratingGroup, seq, triggers, total)
		r.URRID = urrID
		return r
	}
	indicator := map[bool]models.QuotaManagementIndicator{
		true:  models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING,
		false: models.QUOTAMANAGEMENTINDICATOR_OFFLINE_CHARGING,
	}
	for _, removedAgain := range []bool{false, true} {
		for _, wasOnline := range []bool{true, false} {
			t.Run(fmt.Sprintf("removed again %v, online before %v", removedAgain, wasOnline), func(t *testing.T) {
				stub := newStubCHF(t)
				s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, ratingGroup: wasOnline})
				if err := s.Create(context.Background()); err != nil {
					t.Fatalf("Create: %v", err)
				}

				s.ReportRemoved([]RemovedURR{{RatingGroup: ratingGroup, URRID: oldURR}})
				s.SetMethods(map[uint32]bool{onlineRG: true})
				s.SetMethods(map[uint32]bool{onlineRG: true, ratingGroup: !wasOnline})
				s.Report([]UsageReport{report(newURR, 0, UsageReportTriggers{Periodic: true}, 9_000)})
				if removedAgain {
					s.ReportRemoved([]RemovedURR{{RatingGroup: ratingGroup, URRID: newURR}})
					s.SetMethods(map[uint32]bool{onlineRG: true})
					s.Report([]UsageReport{report(newURR, 1, UsageReportTriggers{Termination: true}, 9_100)})
				}
				s.Report([]UsageReport{report(oldURR, 0, UsageReportTriggers{Termination: true}, 5_000)})

				want := map[uint64]bool{9_000: !wasOnline, 5_000: wasOnline}
				if removedAgain {
					want[9_100] = !wasOnline
				}
				got := make(map[uint64]models.QuotaManagementIndicator)
				deadline := time.Now().Add(3 * time.Second)
				for len(got) < len(want) && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
					clear(got)
					for _, record := range stub.seen() {
						if u := unitsOf(record.request)[ratingGroup]; u != nil {
							for _, c := range u.GetUsedUnitContainer() {
								got[c.GetTotalVolume()] = c.GetQuotaManagementIndicator()
							}
						}
					}
				}
				for volume, online := range want {
					if got[volume] != indicator[online] {
						t.Errorf("the container of %d octets is marked %q, want %q", volume, got[volume], indicator[online])
					}
				}
			})
		}
	}
}

// A failed removal of a rating group's new URR is taken back for that URR only: the old URR of the
// rating group, removed before and put back since, still has its last report sent at once with the
// method it had.
func TestATakenBackRemovalOfANewURRLeavesTheOldOnesRemoval(t *testing.T) {
	const ratingGroup, oldURR, newURR = 30, 5, 9
	stub := newStubCHF(t)
	s := stub.session(t, Limits{}, map[uint32]bool{onlineRG: true, ratingGroup: true})
	if err := s.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.ReportRemoved([]RemovedURR{{RatingGroup: ratingGroup, URRID: oldURR}})
	s.SetMethods(map[uint32]bool{onlineRG: true})
	s.SetMethods(map[uint32]bool{onlineRG: true, ratingGroup: false})
	s.ReportRemoved([]RemovedURR{{RatingGroup: ratingGroup, URRID: newURR}})
	s.TakeBackRemoved([]RemovedURR{{RatingGroup: ratingGroup, URRID: newURR}})
	last := volumeReport(ratingGroup, 0, UsageReportTriggers{Termination: true}, 5_000)
	last.URRID = oldURR
	s.Report([]UsageReport{last})

	records := stub.awaitRequests(t, 2)
	c := unitsOf(records[1].request)[ratingGroup].GetUsedUnitContainer()
	if len(c) != 1 || c[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING {
		t.Errorf("the old URR's last usage is %+v, want one container marked online", c)
	}
}
