// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"net"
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

// smfSocket gives the SMF a PFCP socket to answer from, and returns a socket standing in for the
// UPF, at which the answers arrive.
func smfSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	free, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("reserving a port for the SMF: %v", err)
	}
	port := free.LocalAddr().(*net.UDPAddr).Port
	free.Close()
	// A response is kept for retransmissions for 15 s, and the cleanup waits for it.
	retries, requestTimeout, responseTimeout := udp.GetRetryTimingForTest()
	udp.SetRetryTimingForTest(1, 10*time.Millisecond, 10*time.Millisecond)
	t.Cleanup(func() { udp.SetRetryTimingForTest(retries, requestTimeout, responseTimeout) })
	self := context.SMF_Self()
	self.CPNodeID = *context.NewNodeID("127.0.0.1")
	self.PFCPPort = port
	udp.Run(func(*udp.Message) {})
	if err = udp.WaitForServer(); err != nil {
		t.Fatalf("the SMF's PFCP server did not start: %v", err)
	}
	t.Cleanup(func() {
		udp.WaitForAllTransactions()
		if server := udp.GetServer(); server != nil {
			if server.Conn != nil {
				server.Conn.Close()
				<-server.Done
			}
			udp.SetServer(nil)
		}
	})

	upf, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("standing in for the UPF: %v", err)
	}
	t.Cleanup(func() { upf.Close() })
	return upf
}

func reportResponse(t *testing.T, upf *net.UDPConn) *message.SessionReportResponse {
	t.Helper()
	if err := upf.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := upf.Read(buf)
	if err != nil {
		t.Fatalf("no Session Report Response: %v", err)
	}
	parsed, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("parsing the response: %v", err)
	}
	rsp, ok := parsed.(*message.SessionReportResponse)
	if !ok {
		t.Fatalf("the UPF was sent a %T, want a Session Report Response", parsed)
	}
	return rsp
}

// usageReportIE is a URR's first usage report, UR-SEQN 0.
func usageReportIE(urrID uint32, trigger ...uint8) *ie.IE {
	return ie.NewUsageReportWithinSessionReportRequest(
		ie.NewURRID(urrID), ie.NewURSEQN(0), ie.NewUsageReportTrigger(trigger...),
		ie.NewVolumeMeasurement(0x07, 3_000, 1_000, 2_000, 0, 0, 0),
		ie.NewStartTime(time.Unix(1_800_000_000, 0)), ie.NewEndTime(time.Unix(1_800_000_060, 0)),
		ie.NewDurationMeasurement(42*time.Second),
	)
}

func usageReportRequest(t *testing.T, upf *net.UDPConn, seid uint64, pfcpSeq uint32, reports ...*ie.IE) *udp.Message {
	t.Helper()
	ies := append([]*ie.IE{ie.NewReportType(0, 0, 1, 0)}, reports...)
	return &udp.Message{
		RemoteAddr:  upf.LocalAddr().(*net.UDPAddr),
		PfcpMessage: decoded(t, message.NewSessionReportRequest(0, 0, seid, pfcpSeq, 0, ies...)),
	}
}

func accepted(t *testing.T, rsp *message.SessionReportResponse) bool {
	t.Helper()
	cause, err := rsp.Cause.Cause()
	if err != nil {
		t.Fatalf("the response has no cause: %v", err)
	}
	return cause == ie.CauseRequestAccepted
}

func dropsBuffered(rsp *message.SessionReportResponse) bool {
	return rsp.PFCPSRRspFlags != nil && rsp.PFCPSRRspFlags.HasDROBU()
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

// A Report Type announcing usage reports carries at least one (TS 29.244 Table 7.5.8.1-1); a request
// that carries none is refused as malformed.
func TestAUsageReportAnnouncedButNotCarriedIsRefused(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid := chargedSession(t, "imsi-208930000099103")

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8021))

	if rsp := reportResponse(t, upf); accepted(t, rsp) {
		t.Error("a request announcing usage reports and carrying none was accepted")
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
	HandlePfcpSessionModificationResponse(fromUPF(decoded(t, rsp)))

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
