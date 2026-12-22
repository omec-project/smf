// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// reportingSession is a session with a PFCP session on one UPF, whose local SEID it returns.
func reportingSession(t *testing.T, supi string) (*context.SMContext, uint64) {
	t.Helper()
	smContext := context.NewSMContext(supi, 5)
	t.Cleanup(func() { context.RemoveSMContext(smContext.Ref) })
	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{FirstDPNode: &context.DataPathNode{UPF: &context.UPF{}}})
	var seid uint64
	for _, c := range smContext.PFCPContext {
		seid = c.LocalSEID
	}
	return smContext, seid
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

// A well-formed usage report is accepted, without DROBU. Upstream answered every report that was not
// about downlink data with a rejection carrying DROBU: the UPF kept a refused report's usage for its
// next one, and DROBU dropped the downlink it buffers for an idle UE.
func TestAUsageReportIsAccepted(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid := reportingSession(t, "imsi-208930000099201")

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8101, usageReportIE(2, 0x02, 0)))

	if rsp := reportResponse(t, upf); !accepted(t, rsp) || dropsBuffered(rsp) {
		t.Errorf("the usage report was answered accepted=%v, DROBU=%v; want accepted, without DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
}

// A report about downlink data and usage together, whose downlink data is not acted on -- here the
// user plane connection is active, so there is no UE to page -- is accepted for its usage, and the
// buffered downlink is dropped, as for a downlink data report that is not acted on.
func TestADownlinkAndUsageReportNotActedOnDropsTheBufferedDownlink(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	smContext, seid := reportingSession(t, "imsi-208930000099202")
	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED

	ies := []*ie.IE{
		ie.NewReportType(0, 0, 1, 1),
		ie.NewDownlinkDataReport(ie.NewPDRID(1)),
		usageReportIE(2, 0x02, 0),
	}
	HandlePfcpSessionReportRequest(&udp.Message{
		RemoteAddr:  upf.LocalAddr().(*net.UDPAddr),
		PfcpMessage: decoded(t, message.NewSessionReportRequest(0, 0, seid, 8111, 0, ies...)),
	})

	if rsp := reportResponse(t, upf); !accepted(t, rsp) || !dropsBuffered(rsp) {
		t.Errorf("the report was answered accepted=%v, DROBU=%v; want accepted, with DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
}

// A Report Type announcing usage reports carries at least one (TS 29.244 Table 7.5.8.1-1); a request
// that carries none is refused as malformed.
func TestAUsageReportAnnouncedButNotCarriedIsRefused(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid := reportingSession(t, "imsi-208930000099203")

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8121))

	if rsp := reportResponse(t, upf); accepted(t, rsp) {
		t.Error("a request announcing usage reports and carrying none was accepted")
	}
}

// A Usage Report lacking an IE it must carry -- URR ID, UR-SEQN, Usage Report Trigger (TS 29.244
// Table 7.5.8.3-1) -- or carrying a measurement cut short makes the request malformed: it is
// refused whole, the complete report beside it included, so that the UPF keeps their usage.
func TestAMalformedUsageReportIsRefused(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid := reportingSession(t, "imsi-208930000099204")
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
		// go-pfcp's accessors on the grouped IE read only the first of each.
		{"a Volume Measurement cut short after a complete one", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0x02), volume, ie.New(ie.VolumeMeasurement, []byte{0x07, 0, 0, 0, 0, 0, 0, 0x0b, 0xb8}))},
		{"a Duration Measurement cut short after a complete one", ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(1), ie.NewURSEQN(0),
			ie.NewUsageReportTrigger(0x02), volume, ie.NewDurationMeasurement(42*time.Second), ie.New(ie.DurationMeasurement, []byte{0, 42}))},
	} {
		HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, uint32(8131+i), usageReportIE(3, 0x02, 0), tc.incomplete))
		if rsp := reportResponse(t, upf); accepted(t, rsp) {
			t.Errorf("%s: the request was accepted", tc.name)
		}
	}
}

// A Usage Report Trigger is read as sent, whatever its length: the three octets TS 29.244 Figure
// 8.2.41-1 has, the two the omec UPF sends, or one. One of no octets is malformed.
func TestAUsageReportTriggerIsReadAsSent(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid := reportingSession(t, "imsi-208930000099205")
	for i, tc := range []struct {
		octets   []byte
		accepted bool
	}{
		{[]byte{0x02, 0, 0}, true},
		{[]byte{0x02, 0}, true},
		{[]byte{0x02}, true},
		{[]byte{}, false},
	} {
		report := ie.NewUsageReportWithinSessionReportRequest(ie.NewURRID(2), ie.NewURSEQN(0),
			ie.New(ie.UsageReportTrigger, tc.octets), ie.NewVolumeMeasurement(0x07, 3_000, 1_000, 2_000, 0, 0, 0))

		HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, uint32(8141+i), report))

		if rsp := reportResponse(t, upf); accepted(t, rsp) != tc.accepted {
			t.Errorf("a usage report with a %d-octet trigger was accepted: %v, want %v", len(tc.octets), !tc.accepted, tc.accepted)
		}
	}
}

// A report about downlink data and usage together, whose downlink data is acted on -- the AMF pages
// the UE -- is accepted, and the buffered downlink kept for the UE.
func TestADownlinkAndUsageReportActedOnKeepsTheBufferedDownlink(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid, pagings := pageableSession(t, "imsi-208930000099206")

	ies := []*ie.IE{
		ie.NewReportType(0, 0, 1, 1),
		ie.NewDownlinkDataReport(ie.NewPDRID(1)),
		usageReportIE(2, 0x02, 0),
	}
	HandlePfcpSessionReportRequest(&udp.Message{
		RemoteAddr:  upf.LocalAddr().(*net.UDPAddr),
		PfcpMessage: decoded(t, message.NewSessionReportRequest(0, 0, seid, 8151, 0, ies...)),
	})

	if rsp := reportResponse(t, upf); !accepted(t, rsp) || dropsBuffered(rsp) {
		t.Errorf("the report was answered accepted=%v, DROBU=%v; want accepted, without DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
	if got := pagings(); got != 1 {
		t.Errorf("the AMF was asked to page the UE %d time(s), want 1", got)
	}
}

// A malformed usage report beside a well-formed downlink data report refuses the request whole: the
// UE is not paged, and the buffered downlink is dropped.
func TestADownlinkReportBesideAMalformedUsageReportIsRefused(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	_, seid, pagings := pageableSession(t, "imsi-208930000099207")

	ies := []*ie.IE{
		ie.NewReportType(0, 0, 1, 1),
		ie.NewDownlinkDataReport(ie.NewPDRID(1)),
		ie.NewUsageReportWithinSessionReportRequest(ie.NewURSEQN(0), ie.NewUsageReportTrigger(0x02)),
	}
	HandlePfcpSessionReportRequest(&udp.Message{
		RemoteAddr:  upf.LocalAddr().(*net.UDPAddr),
		PfcpMessage: decoded(t, message.NewSessionReportRequest(0, 0, seid, 8161, 0, ies...)),
	})

	if rsp := reportResponse(t, upf); accepted(t, rsp) || !dropsBuffered(rsp) {
		t.Errorf("the report was answered accepted=%v, DROBU=%v; want refused, with DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
	if got := pagings(); got != 0 {
		t.Errorf("the AMF was asked to page the UE %d time(s), want none", got)
	}
}

// A session being released is not given radio resources again (TS 24.501 subclause 6.3.3.5 item d),
// so a usage report for it is accepted, for its usage, and the downlink the UPF buffers for it is
// still dropped.
func TestAUsageReportDuringAReleaseStillDropsTheBufferedDownlink(t *testing.T) {
	initMissingIEConfig(t)
	upf := smfSocket(t)
	smContext, seid := reportingSession(t, "imsi-208930000099208")
	smContext.SMLock.Lock()
	smContext.NwReleasePending = true
	smContext.SMLock.Unlock()

	HandlePfcpSessionReportRequest(usageReportRequest(t, upf, seid, 8171, usageReportIE(2, 0x02, 0)))

	if rsp := reportResponse(t, upf); !accepted(t, rsp) || !dropsBuffered(rsp) {
		t.Errorf("the report was answered accepted=%v, DROBU=%v; want accepted, with DROBU", accepted(t, rsp), dropsBuffered(rsp))
	}
}
