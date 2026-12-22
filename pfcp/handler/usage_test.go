// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"sync"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// chargedSession is a session with a PFCP session on one UPF holding two URRs, rating groups 10
// (URR 1) and 20 (URR 2), as the establishment that created them left them.
func chargedSession(t *testing.T, supi string) (*context.SMContext, uint64) {
	t.Helper()
	smContext := context.NewSMContext(supi, 5)
	t.Cleanup(func() { context.RemoveSMContext(smContext.Ref) })
	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{FirstDPNode: &context.DataPathNode{UPF: &context.UPF{}}})
	var seid uint64
	for _, c := range smContext.PFCPContext {
		seid = c.LocalSEID
	}
	urrs := []*context.URR{{URRID: 1, RatingGroup: 10}, {URRID: 2, RatingGroup: 20}}
	smContext.TrackURRs(seid, urrs)
	for _, urr := range urrs {
		urr.State = context.RULE_CREATE
	}
	return smContext, seid
}

// usageSink collects what the SMF accepts.
type usageSink struct {
	mu   sync.Mutex
	sunk []context.UsageReport
}

func (u *usageSink) reports() []context.UsageReport {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]context.UsageReport(nil), u.sunk...)
}

func sinkUsage(t *testing.T) *usageSink {
	t.Helper()
	sink := &usageSink{}
	saved := context.UsageSink
	context.UsageSink = func(_ *context.SMContext, reports []context.UsageReport) {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		sink.sunk = append(sink.sunk, reports...)
	}
	t.Cleanup(func() { context.UsageSink = saved })
	return sink
}

// A usage report is counted on its URR's rating group, with what the UPF measured, and accepted.
// Upstream answered every report that was not about downlink data with a rejection carrying DROBU:
// the UPF gives a refused report's usage back to its next one, and DROBU drops the downlink it
// buffers for an idle UE.
func TestAUsageReportIsCountedAndAccepted(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	sunk := sinkUsage(t)
	_, seid := chargedSession(t, "imsi-208930000099101")

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8001, usageReportIE(2, 0x02)))

	rsp := reportResponse(t, upf)
	if !accepted(t, rsp) || dropsBuffered(rsp) {
		t.Errorf("the usage report was answered accepted=%v, DROBU=%v; want accepted, without DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
	if len(sunk.reports()) != 1 {
		t.Fatalf("%d usage reports were counted, want 1", len(sunk.reports()))
	}
	got := sunk.reports()[0]
	want := context.UsageReport{
		StartTime: time.Unix(1_800_000_000, 0), EndTime: time.Unix(1_800_000_060, 0),
		Triggers:    context.UsageReportTriggers{VolumeThreshold: true},
		TotalVolume: 3_000, UplinkVolume: 1_000, DownlinkVolume: 2_000, Duration: 42,
		RatingGroup: 20, URRID: 2, URSEQN: 0,
	}
	if !got.StartTime.Equal(want.StartTime) || !got.EndTime.Equal(want.EndTime) {
		t.Errorf("counted the interval %v to %v, want %v to %v", got.StartTime, got.EndTime, want.StartTime, want.EndTime)
	}
	got.StartTime, got.EndTime, want.StartTime, want.EndTime = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	if got != want {
		t.Errorf("counted %+v, want %+v", got, want)
	}
}

// A report the UPF sends again -- in a new request, after the response to the first was lost --
// is accepted and not counted again; so is a report for a URR the session does not have, which no
// rating group can be billed for. Refusing either would have the UPF give its usage back to a
// later report.
func TestARepeatedOrUnknownReportIsAcceptedNotCounted(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	sunk := sinkUsage(t)
	_, seid := chargedSession(t, "imsi-208930000099102")

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8011, usageReportIE(1, 0x02)))
	reportResponse(t, upf)
	for name, req := range map[string]*udp.Message{
		"the same report again": usageReportRequest(t, upf, seid, 8012, usageReportIE(1, 0x02)),
		"an unknown URR":        usageReportRequest(t, upf, seid, 8013, usageReportIE(9, 0x02)),
	} {
		HandlePfcpSessionReportRequest(req)
		if rsp := reportResponse(t, upf); !accepted(t, rsp) {
			t.Errorf("%s was refused", name)
		}
	}

	if len(sunk.reports()) != 1 {
		t.Errorf("%d usage reports were counted, want only the first", len(sunk.reports()))
	}
}

// A Usage Report lacking an IE it must carry -- URR ID, UR-SEQN, Usage Report Trigger (TS 29.244
// Table 7.5.8.3-1) -- or carrying a measurement cut short makes the request malformed: it is
// refused, and none of its reports counted, the complete ones beside it included. Accepted, the
// malformed report's usage would be lost with the UPF told it was taken.
func TestAMalformedUsageReportIsRefusedAndNothingCounted(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	sunk := sinkUsage(t)
	_, seid := chargedSession(t, "imsi-208930000099104")
	volume := ie.NewVolumeMeasurement(0x07, 3_000, 1_000, 2_000, 0, 0, 0)

	for i, tc := range []struct {
		name       string
		incomplete *ie.IE
	}{
		{"no URR ID", ie.NewUsageReportWithinSessionReportRequest(ie.NewURSEQN(0), ie.NewUsageReportTrigger(0x02), volume)},
		{"no UR-SEQN", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewUsageReportTrigger(0x02), volume)},
		{"no trigger", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0), volume)},
		{"a Volume Measurement cut short", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0x02), ie.New(ie.VolumeMeasurement, []byte{0x07, 0, 0, 0, 0, 0, 0, 0x0b, 0xb8}))},
		// One octet: go-pfcp wants the flags and at least one more, so it is refused as cut short.
		{"a Volume Measurement of no flags", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0x02), ie.New(ie.VolumeMeasurement, []byte{0}))},
		{"a Duration Measurement cut short", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0x02), volume, ie.New(ie.DurationMeasurement, []byte{0, 42}))},
	} {
		HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, uint32(8031+i), usageReportIE(2, 0x02), tc.incomplete))
		if rsp := reportResponse(t, upf); accepted(t, rsp) {
			t.Errorf("%s: the request was accepted", tc.name)
		}
	}
	if n := len(sunk.reports()); n != 0 {
		t.Errorf("%d usage reports were counted from refused requests, want none", n)
	}
}

// A UPF reports all three counters (TS 29.244 clause 5.2.2.3.1), but the Volume Measurement's
// encoding lets each be left out (clause 8.2.44), and the measurement may be absent. A report of
// both directions without a total is taken to report their sum, which is what is charged and what
// the session's volume limit counts; one of a single direction has no total, the other unknown.
func TestATotalNotReportedIsTheSumOfBothDirections(t *testing.T) {
	smContext, _ := chargedSession(t, "imsi-208930000099120")
	for _, tc := range []struct {
		name                string
		measurement         []*ie.IE
		total, uplink, down uint64
	}{
		{"all three", []*ie.IE{ie.NewVolumeMeasurement(0x07, 3_500, 1_000, 2_000, 0, 0, 0)}, 3_500, 1_000, 2_000},
		{"both directions", []*ie.IE{ie.NewVolumeMeasurement(0x06, 0, 1_000, 2_000, 0, 0, 0)}, 3_000, 1_000, 2_000},
		{"the uplink alone", []*ie.IE{ie.NewVolumeMeasurement(0x02, 0, 1_000, 0, 0, 0, 0)}, 0, 1_000, 0},
		{"no measurement", nil, 0, 0, 0},
	} {
		children := append([]*ie.IE{ie.NewURRID(1), ie.NewURSEQN(0), ie.NewUsageReportTrigger(0x02)}, tc.measurement...)
		reports := parseUsageReports(smContext, []*ie.IE{ie.NewUsageReportWithinSessionReportRequest(children...)})
		if len(reports) != 1 {
			t.Errorf("%s: %d reports read, want 1", tc.name, len(reports))
			continue
		}
		if got := reports[0]; got.TotalVolume != tc.total || got.UplinkVolume != tc.uplink || got.DownlinkVolume != tc.down {
			t.Errorf("%s: read total %d, uplink %d, downlink %d; want %d, %d, %d", tc.name,
				got.TotalVolume, got.UplinkVolume, got.DownlinkVolume, tc.total, tc.uplink, tc.down)
		}
	}
}

// A report in a modification or deletion response whose measurement is cut short cannot be refused,
// and is left out: counted, it would bill a volume the UPF did not report. The reports beside it
// are counted.
func TestAReportWhoseMeasurementDoesNotDecodeIsLeftOut(t *testing.T) {
	smContext, _ := chargedSession(t, "imsi-208930000099121")
	cutShort := ie.NewUsageReportWithinSessionModificationResponse(ie.NewURRID(1), ie.NewURSEQN(0),
		ie.NewUsageReportTrigger(0, 0x08), ie.New(ie.VolumeMeasurement, []byte{0x01, 0, 0}))
	whole := ie.NewUsageReportWithinSessionModificationResponse(ie.NewURRID(2), ie.NewURSEQN(0),
		ie.NewUsageReportTrigger(0, 0x08), ie.NewVolumeMeasurement(0x01, 5_000, 0, 0, 0, 0, 0))

	reports := parseUsageReports(smContext, []*ie.IE{cutShort, whole})

	if len(reports) != 1 || reports[0].URRID != 2 || reports[0].TotalVolume != 5_000 {
		t.Errorf("read %+v, want URR 2's 5000 bytes alone", reports)
	}
}

// The usage a removed URR leaves comes in the modification response (TS 29.244 clause 5.2.2.3.1,
// NOTE 12), and is counted before the modification is answered.
func TestTheModificationResponsesUsageIsCountedBeforeItIsAnswered(t *testing.T) {
	initMissingIEConfig(t)
	sunk := sinkUsage(t)
	smContext, seid := chargedSession(t, "imsi-208930000099104")
	smContext.SMLock.Lock()
	smContext.ChangeState(context.SmStatePfcpModify)
	for key := range smContext.PFCPContext {
		smContext.AddPendingUPF(key)
	}
	smContext.SMLock.Unlock()

	countedWhenAnswered := -1
	done := make(chan struct{})
	go func() {
		<-smContext.SBIPFCPCommunicationChan
		countedWhenAnswered = len(sunk.reports())
		close(done)
	}()

	rsp := message.NewSessionModificationResponse(0, 0, seid, 9001, 0, ie.NewCause(ie.CauseRequestAccepted),
		ie.NewUsageReportWithinSessionModificationResponse(ie.NewURRID(2), ie.NewURSEQN(3),
			ie.NewUsageReportTrigger(0, 0x08), ie.NewVolumeMeasurement(0x07, 10, 4, 6, 0, 0, 0)))
	// The answer to the awaited request, which the UDP layer hands over with the request's event data.
	answer := fromUPF(decoded(t, rsp))
	answer.EventData = udp.PfcpEventData{LSEID: seid, Awaited: true}
	HandlePfcpSessionModificationResponse(answer)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the modification was not answered")
	}
	if countedWhenAnswered != 1 {
		t.Fatalf("%d usage reports were counted when the modification was answered, want the removed URR's", countedWhenAnswered)
	}
	if got := sunk.reports()[0]; got.RatingGroup != 20 || !got.Triggers.Termination || got.TotalVolume != 10 {
		t.Errorf("counted %+v, want rating group 20's final 10 octets", got)
	}
}

// The deletion response carries every URR's last usage, TERMR, and it is counted before the release
// is answered.
func TestTheDeletionResponsesUsageIsCountedBeforeTheReleaseIsAnswered(t *testing.T) {
	initMissingIEConfig(t)
	sunk := sinkUsage(t)
	smContext, seid := chargedSession(t, "imsi-208930000099105")
	smContext.SMLock.Lock()
	smContext.ChangeState(context.SmStatePfcpRelease)
	for key := range smContext.PFCPContext {
		smContext.AddPendingUPF(key)
	}
	smContext.SMLock.Unlock()

	termination := func(urrID uint32, volume uint64) *ie.IE {
		return ie.NewUsageReportWithinSessionDeletionResponse(ie.NewURRID(urrID), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0, 0x08), ie.NewVolumeMeasurement(0x07, volume, 0, volume, 0, 0, 0))
	}
	rsp := message.NewSessionDeletionResponse(0, 0, seid, 9002, 0, ie.NewCause(ie.CauseRequestAccepted),
		termination(1, 2_000_000), termination(2, 0))
	HandlePfcpSessionDeletionResponse(fromUPF(decoded(t, rsp)))

	select {
	case verdict := <-smContext.SBIPFCPCommunicationChan:
		if verdict != context.SessionReleaseSuccess {
			t.Fatalf("the release was answered %v", verdict)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the release was not answered")
	}
	if len(sunk.reports()) != 2 {
		t.Fatalf("%d final usage reports were counted, want both URRs', the idle one included", len(sunk.reports()))
	}
	for _, report := range sunk.reports() {
		if !report.Triggers.Termination {
			t.Errorf("URR %d's final report is not marked TERMR", report.URRID)
		}
	}
}

// A report that arrives while the session's release holds SMLock, waiting for the PFCP deletion, is
// counted at once, not once the release is done: the UPF reset its counts when it made the report,
// so the deletion response does not carry that usage (TS 29.244 clause 5.2.2.3.1).
func TestAReportIsCountedWhileTheSessionIsLocked(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	sunk := sinkUsage(t)
	smContext, seid := chargedSession(t, "imsi-208930000099106")

	smContext.SMLock.Lock()
	done := make(chan struct{})
	go func() {
		HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8031, usageReportIE(1, 0x02)))
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(sunk.reports()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	counted := len(sunk.reports())
	smContext.SMLock.Unlock()
	<-done
	reportResponse(t, upf)

	if counted != 1 {
		t.Errorf("%d usage reports were counted while the session was locked, want 1", counted)
	}
}
