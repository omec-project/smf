// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/transaction"
)

const t3592TestPti = 5

// withT3592Config sets the T3592 block for one test.
func withT3592Config(t *testing.T, cfg *factory.TimerValue) {
	t.Helper()
	original := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = original })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled},
		T3592:     cfg,
	}}
}

// releasingSession is a registered session the UE is about to ask to release. SmStateModify rather
// than Active: the handler only logs when the state is not Active, and ChangeState out of Active
// reports subscriber metrics this context has nothing for.
func releasingSession(t *testing.T) *smf_context.SMContext {
	t.Helper()
	original := notifyReleased
	t.Cleanup(func() { notifyReleased = original })
	notifyReleased = func(*smf_context.SMContext) {}

	smContext := smf_context.NewSMContext("imsi-208930100007795", 10)
	t.Cleanup(func() {
		smContext.SMLock.Lock()
		smContext.StopT3592()
		smContext.SMLock.Unlock()
		smf_context.RemoveSMContext(smContext.Ref)
	})
	smContext.SMContextState = smf_context.SmStateModify
	smContext.Tunnel = &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{}}
	return smContext
}

// sendN1 drives one N1 SM message through the update handler, under SMLock as
// HandlePDUSessionSMContextUpdate holds it.
func sendN1(t *testing.T, smContext *smf_context.SMContext, payload []byte) *models.UpdateSmContext200Response {
	t.Helper()
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, payload))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext

	response := models.NewUpdateSmContext200Response()
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	if err := HandleUpdateN1Msg(txn, response, &pfcpAction{}); err != nil {
		t.Fatalf("HandleUpdateN1Msg returned %v", err)
	}
	return response
}

// The Release Command that answers the UE's request starts T3592 (TS 24.501 subclauses 6.4.3.3 and
// 6.3.3.2), and the timer remembers the PTI the Command carried.
func TestAReleaseCommandStartsT3592(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)

	response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	msgType, pti := decodeGsmPti(t, response.GetBinaryDataN1SmMessage())
	if msgType != nas.MsgTypePDUSessionReleaseCommand {
		t.Fatalf("the UE was sent message type %#02x, want a PDU SESSION RELEASE COMMAND", msgType)
	}
	if pti != t3592TestPti {
		t.Errorf("the Command carries PTI %d, want the request's %d", pti, t3592TestPti)
	}
	if smContext.T3592 == nil {
		t.Fatal("T3592 was not started for the Release Command")
	}
	if smContext.ReleasePti != t3592TestPti {
		t.Errorf("ReleasePti = %d, want %d", smContext.ReleasePti, t3592TestPti)
	}
}

// With T3592 disabled nothing is started, and nothing else about the answer changes.
func TestADisabledT3592IsNotStarted(t *testing.T) {
	disabled := false
	withT3592Config(t, &factory.TimerValue{Enable: &disabled})
	smContext := releasingSession(t)

	response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	if !response.HasBinaryDataN1SmMessage() {
		t.Fatal("the UE was sent no Release Command")
	}
	if smContext.T3592 != nil {
		t.Error("T3592 was started although it is disabled")
	}
}

// A new release request, with another PTI, for the session being released is ignored while T3592
// runs, and the PTI the repeats are sent with is not replaced by the request's (TS 24.501
// subclause 6.3.3.5 item c).
func TestAReleaseRequestIsIgnoredWhileT3592Runs(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	timer := smContext.T3592

	response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti+1))

	if response.HasBinaryDataN1SmMessage() || response.HasBinaryDataN2SmInformation() {
		t.Error("the SMF answered a release request it is to ignore")
	}
	if smContext.T3592 != timer {
		t.Error("T3592 was replaced; the release in progress must go on as it was")
	}
	if smContext.Pti != t3592TestPti || smContext.ReleasePti != t3592TestPti {
		t.Errorf("Pti %d, ReleasePti %d; both must stay the Command's %d", smContext.Pti, smContext.ReleasePti, t3592TestPti)
	}
}

// The UE repeating the request the Command answers, with the same PTI, gets the Command again at
// once, and T3592 runs on as it was.
func TestARepeatedReleaseRequestGetsTheCommandAgainWhileT3592Runs(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	timer := smContext.T3592

	response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	msgType, pti := decodeGsmPti(t, response.GetBinaryDataN1SmMessage())
	if msgType != nas.MsgTypePDUSessionReleaseCommand || pti != t3592TestPti {
		t.Fatalf("the UE was sent message type %#02x with PTI %d, want the Release Command with PTI %d", msgType, pti, t3592TestPti)
	}
	if smContext.T3592 != timer {
		t.Error("T3592 was restarted; a UE that keeps repeating its request would hold the release open")
	}
}

// A release request naming another session is still refused while T3592 runs.
func TestAReleaseRequestForAnotherSessionIsStillRefusedWhileT3592Runs(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	response := sendN1(t, smContext, encodeReleaseRequest(t, 11, t3592TestPti+1))

	msgType, _ := decodeGsmPti(t, response.GetBinaryDataN1SmMessage())
	if msgType != nas.MsgTypePDUSessionReleaseReject {
		t.Fatalf("message type %#02x, want a PDU SESSION RELEASE REJECT", msgType)
	}
	if smContext.ReleasePti != t3592TestPti {
		t.Errorf("ReleasePti = %d; the refusal must not change the PTI the Command is repeated with", smContext.ReleasePti)
	}
}

// A modification request for the session being released is ignored, not refused (TS 24.501
// subclause 6.3.3.5 item b).
func TestAModificationRequestIsIgnoredWhileT3592Runs(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	response := sendN1(t, smContext, craftModificationRequest(t, 10, t3592TestPti+1))

	if response.HasBinaryDataN1SmMessage() {
		t.Error("the SMF answered a modification request it is to ignore during the release")
	}
}

// The UE's Release Complete stops T3592 (TS 24.501 subclause 6.3.3.3).
func TestAReleaseCompleteStopsT3592(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	sendN1(t, smContext, encodeReleaseComplete(t, 10, t3592TestPti))

	if smContext.T3592 != nil {
		t.Error("T3592 still runs after the Release Complete")
	}
	if smf_context.GetSMContext(smContext.Ref) != nil {
		t.Error("the session was not released")
	}
}

// T3592 repeats the Command on each of its first expiries and, on the last, aborts the release:
// the session is released locally and the AMF is told (TS 24.501 subclause 6.3.3.5 item a).
func TestT3592RetransmitsAndThenAbortsTheRelease(t *testing.T) {
	const retries = 2
	withT3592Config(t, &factory.TimerValue{ExpireTime: 5 * time.Millisecond, MaxRetryTimes: retries})
	smContext := releasingSession(t)

	var mu sync.Mutex
	sent := 0
	originalSend, originalQueue := retransmitReleaseCommand, queueSessionTask
	t.Cleanup(func() { retransmitReleaseCommand, queueSessionTask = originalSend, originalQueue })
	retransmitReleaseCommand = func(s *smf_context.SMContext, stillCurrent func() bool) error {
		s.SMLock.Lock()
		defer s.SMLock.Unlock()
		if stillCurrent() {
			mu.Lock()
			sent++
			mu.Unlock()
		}
		return nil
	}
	aborted := make(chan struct{})
	queueSessionTask = func(_ *smf_context.SMContext, task func()) {
		go func() {
			task()
			close(aborted)
		}()
	}
	notified := make(chan struct{}, 1)
	notifyReleased = func(*smf_context.SMContext) { notified <- struct{}{} }

	smContext.SMLock.Lock()
	smContext.Pti = t3592TestPti
	startT3592Locked(smContext)
	smContext.SMLock.Unlock()

	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("T3592 never aborted the release")
	}

	mu.Lock()
	defer mu.Unlock()
	if sent != retries {
		t.Errorf("the Command was repeated %d times, want %d", sent, retries)
	}
	if smf_context.GetSMContext(smContext.Ref) != nil {
		t.Error("the aborted release left the session in place")
	}
	select {
	case <-notified:
	default:
		t.Error("the AMF was not told that the session is gone")
	}
}

// An abort whose timer has been superseded, by the Release Complete queued ahead of it most
// likely, changes nothing.
func TestAT3592AbortForAnEndedReleaseIsIgnored(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	startT3592Locked(smContext)
	stale := smContext.T3592
	startT3592Locked(smContext)
	smContext.SMLock.Unlock()

	abortReleaseIfCurrent(smContext, stale)

	if smf_context.GetSMContext(smContext.Ref) == nil {
		t.Error("a superseded T3592 released the session")
	}
}

// A repeat for a release that has ended is not sent. The check comes before anything is built, so
// this needs no AMF.
func TestARetransmissionForAnEndedReleaseIsNotSent(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)

	err := sendReleaseCommandRetransmission(smContext, func() bool { return false })
	if !errors.Is(err, errReleaseSuperseded) {
		t.Fatalf("err = %v, want errReleaseSuperseded", err)
	}
}

// The repeat is built with the PTI of the Command it repeats, whatever the session's PTI is now.
func TestTheRepeatedCommandCarriesTheFirstCommandsPti(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.Pti = t3592TestPti + 3

	buf, err := smf_context.BuildGSMPDUSessionReleaseCommandWithPTI(smContext, t3592TestPti)
	if err != nil {
		t.Fatalf("building the Command failed: %v", err)
	}
	if len(buf) < 3 || buf[2] != t3592TestPti {
		t.Fatalf("the Command carries PTI %v, want %d", buf, t3592TestPti)
	}
}

// A modification the UE's update asked for that fails is answered with a Release Command, which
// goes to the AMF and starts T3592. The same answer given to the PCF for a failed policy update
// reaches no UE, and starts nothing.
func TestAModificationFailureAnswerStartsT3592OnlyTowardsTheUE(t *testing.T) {
	outcome := modificationOutcomes[0]
	t.Run("towards the AMF", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		smContext := sessionWhoseModificationEnds(t, outcome)
		request := models.UpdateSmContextRequest{}
		data := models.NewSmContextUpdateData()
		data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
		request.SetJsonData(*data)

		if err := HandlePDUSessionSMContextUpdate(&transaction.Transaction{Req: request, Ctxt: smContext}); err != nil {
			t.Fatalf("the update was not answered: %v", err)
		}
		if smContext.T3592 == nil {
			t.Error("the Release Command in the failure answer did not start T3592")
		}
	})
	t.Run("towards the PCF", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		smContext := sessionWhoseModificationEnds(t, outcome)

		txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: changingDecision()}, Ctxt: smContext}
		if err := HandleSMPolicyUpdateNotify(txn); err == nil {
			t.Fatal("a policy update that was not applied was reported as applied")
		}
		if smContext.T3592 != nil {
			t.Error("T3592 was started for a Command that went to the PCF")
		}
	})
}

// The 5GSM STATUS causes that end a procedure end a release awaiting the UE's answer (TS 24.501
// clause 6.5.3): #47 and #81 when they name the Command's PTI, #43, #96 and #97 whatever it is.
func TestWhichStatusesEndARelease(t *testing.T) {
	for name, tc := range map[string]struct {
		cause, pti uint8
		want       bool
	}{
		"#43":                     {nasMessage.Cause5GSMInvalidPDUSessionIdentity, 0, true},
		"#47 on the Command":      {nasMessage.Cause5GSMPTIMismatch, t3592TestPti, true},
		"#47 on another PTI":      {nasMessage.Cause5GSMPTIMismatch, t3592TestPti + 1, false},
		"#81 on the Command":      {nasMessage.Cause5GSMInvalidPTIValue, t3592TestPti, true},
		"#81 on another PTI":      {nasMessage.Cause5GSMInvalidPTIValue, t3592TestPti + 1, false},
		"#96":                     {nasMessage.Cause5GSMInvalidMandatoryInformation, 0, true},
		"#97":                     {nasMessage.Cause5GSMMessageTypeNonExistentOrNotImplemented, 0, true},
		"left to the implementer": {nasMessage.Cause5GSMSemanticallyIncorrectMessage, t3592TestPti, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := statusEndsRelease(tc.cause, tc.pti, t3592TestPti); got != tc.want {
				t.Errorf("statusEndsRelease = %v, want %v", got, tc.want)
			}
		})
	}
}

// A 5GSM STATUS ending the release releases the session locally, and stops T3592.
func TestAStatusEndingTheReleaseReleasesTheSession(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	notified := 0
	notifyReleased = func(*smf_context.SMContext) { notified++ }

	response := sendN1(t, smContext, encodeStatus(t, 10, t3592TestPti, nasMessage.Cause5GSMPTIMismatch))

	if smf_context.GetSMContext(smContext.Ref) != nil || smContext.T3592 != nil {
		t.Error("the release was not ended")
	}
	if notified != 1 {
		t.Errorf("the AMF was notified %d times, want once", notified)
	}
	if response.HasBinaryDataN1SmMessage() {
		t.Error("the UE was sent a message, which a local release does not")
	}
}

func encodeStatus(t *testing.T, pduSessionID, pti, cause uint8) []byte {
	t.Helper()
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypeStatus5GSM)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.Status5GSM = nasMessage.NewStatus5GSM(0x0)
	m.Status5GSM.SetMessageType(nas.MsgTypeStatus5GSM)
	m.Status5GSM.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.Status5GSM.SetPDUSessionID(pduSessionID)
	m.Status5GSM.SetPTI(pti)
	m.Status5GSM.SetCauseValue(cause)
	buf, err := m.PlainNasEncode()
	if err != nil {
		t.Fatalf("could not encode a 5GSM STATUS: %v", err)
	}
	return buf
}
