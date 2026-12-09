// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package charging

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	Nchf "github.com/omec-project/openapi/v2/Nchf_ConvergedCharging"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
)

// Limits are the locally configured limits of a charging session.
type Limits struct {
	// SessionVolume, in octets, and SessionTime are the data volume and time limits per PDU
	// session (TS 32.255 Table 5.2.1.4.1, immediate): reaching one reports the waiting containers.
	// Zero sets none.
	SessionVolume uint64
	SessionTime   time.Duration
	// MaxContainers is the limit of charging condition changes: that many waiting containers are
	// reported (immediate). Zero sets none.
	MaxContainers int
	// RequestTimeout bounds one attempt of a request, and the attempts of the create at
	// establishment all together: usage reported meanwhile waits for that one.
	// Retransmissions is how many times an ambiguous failure is retried (TS 32.290 clause 5.5.2).
	RequestTimeout  time.Duration
	Retransmissions int
	// InitialVolume and UpdateVolume size, in octets, the units requested for an online rating
	// group in the create and in later requests; zero leaves the size to the CHF.
	InitialVolume uint64
	UpdateVolume  uint64
}

// Session is the charging session of one PDU session: one charging data resource at the CHF,
// created when the PDU session is established, updated while it lives and released once with it
// (TS 32.290 clause 5.3). It holds no SM context; the SMF feeds it the usage the UPF reports.
//
// At most one request is outstanding for the session. TS 32.290 clause 5.3.2.3 (step 15) asks this
// per rating group: the next request for units waits for the previous response. Usage that arrives
// meanwhile waits for the next request.
type Session struct {
	idle   *sync.Cond
	chf    *CHF
	timer  *time.Timer
	online map[uint32]bool
	ref    string
	// client is the CHF the resource was created at. Its updates and release go there, whichever
	// CHF discovery finds since: another CHF holds no resource under its reference.
	client   *Nchf.APIClient
	identity Identity
	info     SessionInfo
	closed   []container
	// pendingTriggers are the request-level triggers of the immediate report that is due.
	pendingTriggers []models.Trigger
	// removed are the URRs of the rating groups whose last rule a modification removed, while the
	// URR's last report, which the UPF may send after the modification (TS 29.244 clause 5.2.2.3.1),
	// has not arrived; each with its rating group's charging method (true for online) when the
	// modification was sent, which a later policy commit drops from online. They are kept by URR, not
	// by rating group: a later policy update can put the rating group back, with the other method, or
	// remove it again, before that report arrives.
	removed map[RemovedURR]bool
	// ended are the rating groups whose last rule a modification removed, until the commit re-derives
	// the charging methods without them (SetMethods), or the modification fails (TakeBackRemoved) or
	// is discarded (ClearEnded) and the rules are back. No units are asked for them meanwhile, as no
	// traffic uses them.
	ended  map[uint32]bool
	limits Limits
	// sinceReport is the volume reported by the UPF since the CHF was last sent usage.
	sinceReport uint64
	mu          sync.Mutex
	// seq is the invocation sequence number of the last new request (TS 32.290 clause 5.5.1.2).
	seq int32
	// localSeq numbers containers, from 1 for the session.
	localSeq int32
	sending  bool
	due      bool
	created  bool
	released bool
}

// SetUEIPv4 is the UE's address for the requests that follow: the one the UPF chose, where the SMF's
// was provisional and left out of the create.
func (s *Session) SetUEIPv4(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.info.UEIPv4 = ip
}

// NewSession returns the charging session of a PDU session, with the charging method of each of its
// rating groups (true for online). Nothing is sent until Create.
func NewSession(chf *CHF, identity Identity, info SessionInfo, limits Limits, online map[uint32]bool) *Session {
	s := &Session{chf: chf, identity: identity, info: info, limits: limits, online: online}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// SetMethods replaces the charging method of each rating group, as a policy update re-derives them,
// and ends what ReportRemoved held back.
func (s *Session) SetMethods(online map[uint32]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.online = online
	s.ended = nil
}

// ClearEnded asks units again for the rating groups ReportRemoved held back: the modification that
// removed their last rule was discarded, and the rules are back.
func (s *Session) ClearEnded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = nil
}

// Create creates the charging data resource at establishment, with invocation sequence number 1
// (TS 32.290 clause 5.5.1.2) and a request for units for each online rating group. Its attempts,
// retransmissions included, share one RequestTimeout, as the reports that arrive meanwhile wait for
// it: an attempt that times out uses it up, so only an answer that comes back at once (a 5xx, a 408
// or a 429) leaves time to retransmit. On failure the session stays: the SMF applies its failure
// handling, and the next report tries the create again, each attempt bounded as an update's is. A
// Release meanwhile waits for it, and a create after the release, or once a report has started one,
// sends nothing.
func (s *Session) Create(ctx context.Context) error {
	s.mu.Lock()
	if s.created || s.released || s.sending {
		s.mu.Unlock()
		return nil
	}
	s.sending = true
	request := s.createRequestLocked(true)
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()
	location, client, outcome, err := s.exchangeCreate(ctx, request)

	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.createdLocked(location, client, outcome, err)
	s.sending = false
	s.idle.Broadcast()
	s.kickLocked()
	return err
}

// createRequestLocked is the create, asking for units for each online rating group if askUnits.
func (s *Session) createRequestLocked(askUnits bool) *models.ChargingDataRequest {
	s.seq = 1
	var requested []uint32
	if askUnits {
		requested = s.onlineRatingGroupsLocked()
	}
	return buildRequest(s.identity, s.info, s.seq, time.Now(), requested, s.limits.InitialVolume, nil, nil)
}

func (s *Session) createdLocked(location string, client *Nchf.APIClient, outcome result, err error) error {
	if outcome != delivered {
		return fmt.Errorf("charging data resource not created: %w", err)
	}
	ref := chargingDataRef(location)
	if ref == "" {
		return fmt.Errorf("charging data resource created with no reference in its Location header")
	}
	s.ref, s.client, s.created = ref, atLocation(client, location), true
	s.armTimerLocked()
	logger.ChargingLog.Infof("UE [%s] PDU session %d: charging data resource %s created",
		s.info.Supi, s.info.PDUSessionID, ref)
	return nil
}

// Report closes the reports into used-unit containers. Those that quota management reports at once,
// or that reach a session limit, send an update; the rest wait for the next request, as the default
// categories of TS 32.255 Table 5.2.1.4.1 have it. Before the charging data resource exists, any
// report tries the create again: no usage can be reported without it.
func (s *Session) Report(reports []UsageReport) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.released {
		logger.ChargingLog.Warnf("UE [%s] PDU session %d: %d usage report(s) arrived after the charging "+
			"session was released; not reported: %s", s.info.Supi, s.info.PDUSessionID, len(reports),
			describeReports(reports))
		return
	}

	for _, report := range reports {
		online := s.online[report.RatingGroup]
		urr := RemovedURR{RatingGroup: report.RatingGroup, URRID: report.URRID}
		method, removed := s.removed[urr]
		if removed {
			online = method
		}
		s.localSeq++
		c := newContainer(report, s.localSeq, online)
		s.closed = append(s.closed, c)
		s.sinceReport += report.TotalVolume
		if !s.created {
			s.due = true
		}
		if removed && report.Triggers.Termination {
			delete(s.removed, urr)
			s.due = true
		}
		for _, trigger := range c.unit.GetTriggers() {
			if trigger.GetTriggerCategory() == models.TRIGGERCATEGORY_IMMEDIATE_REPORT &&
				trigger.GetTriggerType() != models.TRIGGERTYPE_FINAL {
				s.due = true
			}
		}
	}

	if s.limits.SessionVolume > 0 && s.sinceReport >= s.limits.SessionVolume {
		s.dueLocked(models.TRIGGERTYPE_VOLUME_LIMIT)
	}
	if s.limits.MaxContainers > 0 && len(s.closed) >= s.limits.MaxContainers {
		s.dueLocked(models.TRIGGERTYPE_MAX_NUMBER_OF_CHANGES_IN_CHARGING_CONDITIONS)
	}
	s.kickLocked()
}

// RemovedURR names a URR a modification removes: the rating group it meters and its URR ID.
type RemovedURR struct {
	RatingGroup uint32
	URRID       uint32
}

// ReportRemoved is called before a modification removing urrs, the URRs of rating groups whose last
// rule it removes, is sent. The last usage of each is reported at once: the end of a rating group's
// last service data flow is an immediate trigger (TS 32.255 Table 5.2.1.4.1). The usage comes in the
// modification response, or later in a Session Report Request (TS 29.244 clause 5.2.2.3.1), and is
// sent when it is here, with the charging method its rating group has now, whatever method a later
// policy update gives the rating group. No units are asked for the rating groups until the policy
// commit re-derives the methods (SetMethods), or the modification fails (TakeBackRemoved) or is
// discarded (ClearEnded).
func (s *Session) ReportRemoved(urrs []RemovedURR) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, urr := range urrs {
		if s.ended == nil {
			s.ended = make(map[uint32]bool)
		}
		s.ended[urr.RatingGroup] = true
		if s.removed == nil {
			s.removed = make(map[RemovedURR]bool)
		}
		s.removed[urr] = s.online[urr.RatingGroup]
	}
}

// TakeBackRemoved undoes ReportRemoved for urrs: the modification that was to remove them failed, and
// they and their rules are still there. Their rating groups are asked units again, and their next
// report is not taken for their last. The removal of other URRs is left as it is.
func (s *Session) TakeBackRemoved(urrs []RemovedURR) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, urr := range urrs {
		delete(s.ended, urr.RatingGroup)
		delete(s.removed, urr)
	}
}

func (s *Session) dueLocked(typ models.TriggerType) {
	for _, trigger := range s.pendingTriggers {
		if trigger.GetTriggerType() == typ {
			s.due = true
			return
		}
	}
	s.pendingTriggers = append(s.pendingTriggers, immediateTrigger(typ))
	s.due = true
}

// armTimerLocked (re)starts the time limit per PDU session from now, until the release.
func (s *Session) armTimerLocked() {
	if s.limits.SessionTime <= 0 || s.released {
		return
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.limits.SessionTime, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.released {
			return
		}
		s.dueLocked(models.TRIGGERTYPE_TIME_LIMIT)
		s.kickLocked()
		s.armTimerLocked()
	})
}

// kickLocked starts the sender if a report is due and none is outstanding.
func (s *Session) kickLocked() {
	if !s.due || s.sending || s.released {
		return
	}
	s.sending = true
	go s.send()
}

// send sends the reports that are due, one request at a time, until none is.
func (s *Session) send() {
	for {
		s.mu.Lock()
		if !s.due || s.released {
			s.sending = false
			s.idle.Broadcast()
			s.mu.Unlock()
			return
		}
		s.due = false

		if !s.created {
			// Created first; the containers wait for the update after it.
			request := s.createRequestLocked(true)
			s.mu.Unlock()
			location, client, outcome, exchangeErr := s.exchangeCreate(context.Background(), request)
			s.mu.Lock()
			if err := s.createdLocked(location, client, outcome, exchangeErr); err != nil {
				logger.ChargingLog.Warnf("UE [%s] PDU session %d: %v; usage waits for the next report",
					s.info.Supi, s.info.PDUSessionID, err)
				s.mu.Unlock()
				continue
			}
			s.due = len(s.closed) > 0 || len(s.pendingTriggers) > 0
			s.mu.Unlock()
			continue
		}

		containers, triggers := s.closed, s.pendingTriggers
		s.closed, s.pendingTriggers, s.sinceReport = nil, nil, 0
		s.seq++
		request := buildRequest(s.identity, s.info, s.seq, time.Now(), s.onlineRatingGroupsLocked(), s.limits.UpdateVolume,
			containers, triggers)
		ref, client := s.ref, s.client
		s.mu.Unlock()

		_, _, outcome, err := s.exchangeUpdate(client, ref, request)

		s.mu.Lock()
		switch outcome {
		case delivered:
			s.armTimerLocked()
		case refused:
			// The CHF refused it, and would refuse the same usage again.
			logger.ChargingLog.Errorf("UE [%s] PDU session %d: update %d refused (%v); its usage is not "+
				"reported: %s", s.info.Supi, s.info.PDUSessionID, request.GetInvocationSequenceNumber(), err,
				describeUsage(containers))
		default:
			// Not confirmed: the usage goes in a later update rather than being lost. Should the CHF
			// have processed this one, it is counted twice.
			logger.ChargingLog.Warnf("UE [%s] PDU session %d: update %d not confirmed (%v); its usage "+
				"goes in the next update", s.info.Supi, s.info.PDUSessionID, request.GetInvocationSequenceNumber(), err)
			s.closed = append(containers, s.closed...)
			s.pendingTriggers = append(triggers, s.pendingTriggers...)
		}
		s.mu.Unlock()
	}
}

// Release releases the charging data resource once, whichever of the paths ending the PDU session
// calls it first, with the usage not yet reported and the request-level FINAL trigger (TS 32.290
// clause 5.3.2.3). Containers keep their rating group's quota-management indicator, and none asks
// for units (TS 32.290 clause 5.4.8.1). It waits for an outstanding request first, and tries the
// create once more if the resource does not exist and usage waits to be reported.
func (s *Session) Release(ctx context.Context) {
	s.mu.Lock()
	if s.released {
		s.mu.Unlock()
		return
	}
	s.released = true
	if s.timer != nil {
		s.timer.Stop()
	}
	for s.sending {
		s.idle.Wait()
	}
	if !s.created && len(s.closed) > 0 {
		// Only to report the usage with the release: no units are asked for.
		request := s.createRequestLocked(false)
		s.mu.Unlock()
		location, client, outcome, exchangeErr := s.exchangeCreate(ctx, request)
		s.mu.Lock()
		if err := s.createdLocked(location, client, outcome, exchangeErr); err != nil {
			logger.ChargingLog.Warnf("UE [%s] PDU session %d: %v", s.info.Supi, s.info.PDUSessionID, err)
		}
	}
	if !s.created {
		closed := s.closed
		s.closed = nil
		s.mu.Unlock()
		if len(closed) == 0 {
			logger.ChargingLog.Infof("UE [%s] PDU session %d: released with no charging data resource "+
				"and no usage to report", s.info.Supi, s.info.PDUSessionID)
			return
		}
		logger.ChargingLog.Errorf("UE [%s] PDU session %d: released with no charging data resource; its "+
			"usage is not reported: %s", s.info.Supi, s.info.PDUSessionID, describeUsage(closed))
		return
	}
	containers := s.closed
	s.closed = nil
	s.seq++
	request := buildRequest(s.identity, s.info, s.seq, time.Now(), nil, 0, containers,
		[]models.Trigger{immediateTrigger(models.TRIGGERTYPE_FINAL)})
	ref, client := s.ref, s.client
	s.mu.Unlock()

	if _, _, outcome, err := s.exchangeRelease(ctx, client, ref, request); outcome != delivered {
		logger.ChargingLog.Errorf("UE [%s] PDU session %d: release of charging data resource %s not "+
			"confirmed (%v); its usage may not be reported: %s", s.info.Supi, s.info.PDUSessionID, ref, err,
			describeUsage(containers))
		return
	}
	logger.ChargingLog.Infof("UE [%s] PDU session %d: charging data resource %s released",
		s.info.Supi, s.info.PDUSessionID, ref)
}

func (s *Session) onlineRatingGroupsLocked() []uint32 {
	var online []uint32
	for ratingGroup, isOnline := range s.online {
		if isOnline && !s.ended[ratingGroup] {
			online = append(online, ratingGroup)
		}
	}
	return online
}

// result is what an exchange with the CHF came to.
type result int

const (
	// delivered: the CHF answered 2xx, and processed the request, whether or not its body decodes.
	delivered result = iota
	// refused: the CHF answered a 3xx, or a 4xx other than 408 or 429; the same request would be
	// refused again.
	refused
	// unconfirmed: no answer, a 5xx, a 408 or a 429, after every retransmission; the CHF may or may
	// not have processed it.
	unconfirmed
)

func (s *Session) exchangeUpdate(client *Nchf.APIClient, ref string, request *models.ChargingDataRequest) (*models.ChargingDataResponse, string, result, error) {
	return s.exchangeWith(context.Background(), "update", request, boundTo(client), func(ctx context.Context, client *Nchf.APIClient) (*models.ChargingDataResponse, *http.Response, error) {
		return client.DefaultAPI.ChargingdataChargingDataRefUpdatePost(ctx, ref).ChargingDataRequest(*request).Execute()
	})
}

func (s *Session) exchangeRelease(ctx context.Context, client *Nchf.APIClient, ref string, request *models.ChargingDataRequest) (*models.ChargingDataResponse, string, result, error) {
	return s.exchangeWith(ctx, "release", request, boundTo(client), func(ctx context.Context, client *Nchf.APIClient) (*models.ChargingDataResponse, *http.Response, error) {
		httpRsp, err := client.DefaultAPI.ChargingdataChargingDataRefReleasePost(ctx, ref).ChargingDataRequest(*request).Execute()
		return nil, httpRsp, err
	})
}

// exchangeCreate sends a create to the CHF discovery finds, and returns the client of the CHF that
// answered: the resource is created there.
func (s *Session) exchangeCreate(ctx context.Context, request *models.ChargingDataRequest) (string, *Nchf.APIClient, result, error) {
	var used *Nchf.APIClient
	_, location, outcome, err := s.exchangeWith(ctx, "create", request, s.chf.Client, func(ctx context.Context, client *Nchf.APIClient) (*models.ChargingDataResponse, *http.Response, error) {
		used = client
		return client.DefaultAPI.ChargingdataPost(ctx).ChargingDataRequest(*request).Execute()
	})
	return location, used, outcome, err
}

// boundTo is a client source that always gives client.
func boundTo(client *Nchf.APIClient) func(context.Context) (*Nchf.APIClient, error) {
	return func(context.Context) (*Nchf.APIClient, error) { return client, nil }
}

// exchangeWith sends request, and the identical request again with the retransmission indicator set
// while the failure is ambiguous -- no answer, a 5xx, a 408 or a 429 -- within the retransmission
// budget (TS 32.290 clause 5.5.2). A retransmission keeps the request's invocation sequence number.
func (s *Session) exchangeWith(ctx context.Context, kind string, request *models.ChargingDataRequest,
	clientOf func(context.Context) (*Nchf.APIClient, error),
	call func(context.Context, *Nchf.APIClient) (*models.ChargingDataResponse, *http.Response, error),
) (*models.ChargingDataResponse, string, result, error) {
	var lastErr error
	for attempt := 0; attempt <= s.limits.Retransmissions; attempt++ {
		if attempt > 0 {
			request.SetRetransmissionIndicator(true)
		}
		rsp, httpRsp, err := s.attempt(ctx, clientOf, call)
		if httpRsp != nil && httpRsp.Body != nil {
			_ = httpRsp.Body.Close()
		}
		switch {
		case httpRsp != nil && httpRsp.StatusCode < http.StatusMultipleChoices:
			if err != nil {
				// Processed: the answer is definitive, whatever its body. Retransmitting it would
				// have the CHF count the usage again.
				logger.ChargingLog.Errorf("UE [%s]: the CHF accepted the %s (%d) with a body that does not decode: %v",
					s.info.Supi, kind, request.GetInvocationSequenceNumber(), err)
			}
			return rsp, locationOf(httpRsp), delivered, nil
		case httpRsp != nil && httpRsp.StatusCode < http.StatusInternalServerError && !transient(httpRsp.StatusCode):
			return rsp, "", refused, fmt.Errorf("the CHF refused the %s: %s", kind, httpRsp.Status)
		}
		lastErr = err
		if httpRsp != nil {
			lastErr = fmt.Errorf("the CHF answered the %s %s", kind, httpRsp.Status)
		}
		logger.ChargingLog.Warnf("UE [%s]: %s %d attempt %d failed: %v", s.info.Supi, kind,
			request.GetInvocationSequenceNumber(), attempt+1, lastErr)
	}
	return nil, "", unconfirmed, lastErr
}

// transient reports whether a 4xx status says the request may succeed if sent again: a timeout
// (408) or a rate limit (429). The CHF has not processed it either way.
func transient(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}

func (s *Session) attempt(ctx context.Context, clientOf func(context.Context) (*Nchf.APIClient, error),
	call func(context.Context, *Nchf.APIClient) (*models.ChargingDataResponse, *http.Response, error),
) (*models.ChargingDataResponse, *http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()

	client, err := clientOf(ctx)
	if err != nil {
		return nil, nil, err
	}
	return call(ctx, client)
}

// defaultRequestTimeout bounds one attempt, discovery included, when none is configured.
const defaultRequestTimeout = 5 * time.Second

func (s *Session) requestTimeout() time.Duration {
	if s.limits.RequestTimeout <= 0 {
		return defaultRequestTimeout
	}
	return s.limits.RequestTimeout
}

// describeReports names the usage in reports, by rating group, for a log line about usage that is
// not reported.
func describeReports(reports []UsageReport) string {
	containers := make([]container, 0, len(reports))
	for _, report := range reports {
		containers = append(containers, newContainer(report, 0, false))
	}
	return describeUsage(containers)
}

// describeUsage names the usage in containers, by rating group, for a log line about usage that is
// not reported.
func describeUsage(containers []container) string {
	volume := make(map[uint32]uint64)
	var groups []uint32
	for _, c := range containers {
		if _, seen := volume[c.ratingGroup]; !seen {
			groups = append(groups, c.ratingGroup)
		}
		volume[c.ratingGroup] += c.unit.GetTotalVolume()
	}
	if len(groups) == 0 {
		return "no usage"
	}
	parts := make([]string, 0, len(groups))
	for _, rg := range groups {
		parts = append(parts, fmt.Sprintf("rating group %d: %d octets", rg, volume[rg]))
	}
	return strings.Join(parts, ", ")
}

// locationOf is the answer's Location, resolved against the request it answers: a relative Location
// after a redirect names a resource at the CHF the request was redirected to.
func locationOf(httpRsp *http.Response) string {
	location, err := httpRsp.Location()
	if err != nil {
		return httpRsp.Header.Get("Location")
	}
	return location.String()
}

// atLocation is the client for the CHF holding the resource a create's answer locates: client, the
// one the create was sent through, unless location names another API root. A create redirected to
// another CHF creates the resource there, and its updates and release go there too.
func atLocation(client *Nchf.APIClient, location string) *Nchf.APIClient {
	i := strings.Index(location, "/"+apiName+"/")
	if i <= 0 || client == nil {
		return client
	}
	apiRoot := location[:i]
	if u, err := url.Parse(apiRoot); err != nil || u.Scheme == "" || u.Host == "" {
		return client
	}
	if apiRoot == client.GetConfig().Servers[0].Variables["apiRoot"].DefaultValue {
		return client
	}
	return newClient(apiRoot)
}

// apiName is the name of the Nchf_ConvergedCharging API in its URIs (TS 32.291 clause 6.1.1).
const apiName = "nchf-convergedcharging"

// chargingDataRef is the charging data reference the CHF created the resource under: the last
// segment of the Location header of its 201 (TS 32.291 clause 6.1.3.2.3.1), unescaped. The client
// escapes the reference it is given, so one passed on as the URI carries it, "ref%2F1" for "ref/1",
// would reach the CHF as "ref%252F1", a resource it does not hold. The segment is taken from the
// escaped path, where an escaped "/" does not split it; one that does not unescape is passed on as
// it is.
func chargingDataRef(location string) string {
	path := location
	if u, err := url.Parse(location); err == nil {
		path = u.EscapedPath()
	}
	path = strings.TrimRight(path, "/")
	segment := path[strings.LastIndex(path, "/")+1:]
	if ref, err := url.PathUnescape(segment); err == nil {
		return ref
	}
	return segment
}
