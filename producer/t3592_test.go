// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/smf/util"
	"github.com/omec-project/util/httpwrapper"
	"github.com/omec-project/util/mongoapi"
	"go.mongodb.org/mongo-driver/v2/bson"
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
	// What ChangeState reports into SmStateActive, which a refused request's update reaches. Provided
	// by the UPF, so that releasing it needs no allocator.
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP("10.1.0.95"), UpfProvided: true}
	smContext.Snssai = models.NewSnssai(1)
	return smContext
}

// sendN1 drives one N1 SM message through the whole update the AMF sends for it, lock and PFCP
// work included, since T3592 is started only once that work is done.
func sendN1(t *testing.T, smContext *smf_context.SMContext, payload []byte) *models.UpdateSmContext200Response {
	t.Helper()
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, payload))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext

	if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
		t.Fatalf("HandlePDUSessionSMContextUpdate returned %v", err)
	}
	answer, ok := txn.Rsp.(*httpwrapper.Response)
	if !ok {
		t.Fatalf("the AMF was answered with a %T", txn.Rsp)
	}
	response, ok := answer.Body.(models.UpdateSmContext200Response)
	if !ok {
		t.Fatalf("the AMF was answered with a %T", answer.Body)
	}
	return &response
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
	retransmitReleaseCommand = func(s *smf_context.SMContext, stillCurrent func() bool, budget time.Duration) error {
		if budget != 5*time.Millisecond {
			t.Errorf("the retransmission was given %s, want the timer's interval", budget)
		}
		s.SMLock.Lock()
		defer s.SMLock.Unlock()
		if stillCurrent() {
			mu.Lock()
			sent++
			mu.Unlock()
		}
		return nil
	}
	// The abort is handed back to the test and run here, so nothing of it runs after the test.
	abort := make(chan func(), 1)
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { abort <- task }
	notified := make(chan struct{}, 1)
	notifyReleased = func(*smf_context.SMContext) { notified <- struct{}{} }

	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	startT3592Locked(smContext)
	timer := smContext.T3592
	smContext.SMLock.Unlock()
	// Registered after the hooks' restoration, so it runs first: Stop, outside SMLock, waits for a
	// callback in flight, and none can reach the hooks once they are put back.
	t.Cleanup(timer.Stop)

	select {
	case task := <-abort:
		task()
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

	err := sendReleaseCommandRetransmission(smContext, func() bool { return false }, time.Second)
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

		txn := &transaction.Transaction{Req: request, Ctxt: smContext}
		if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
			t.Fatalf("the update was not answered: %v", err)
		}
		if smContext.T3592 == nil || !smContext.NwReleasePending {
			t.Error("the Release Command in the failure answer did not start the release and T3592")
		}
		// The release is the network's own, so its Command carries no PTI (TS 24.501 subclause
		// 6.3.3.2), and T3592's copies carry the same.
		rsp, ok := txn.Rsp.(*httpwrapper.Response)
		if !ok {
			t.Fatalf("the AMF was answered with a %T", txn.Rsp)
		}
		answer, ok := rsp.Body.(*models.UpdateSmContext400Response)
		if !ok {
			t.Fatalf("the AMF was answered with a %T", rsp.Body)
		}
		if msgType, pti := decodeGsmPti(t, answer.GetBinaryDataN1SmMessage()); msgType != nas.MsgTypePDUSessionReleaseCommand || pti != smf_context.PTI {
			t.Errorf("the UE was sent message type %#02x with PTI %d, want a Release Command with PTI %d", msgType, pti, smf_context.PTI)
		}
		if smContext.ReleasePti != smf_context.PTI {
			t.Errorf("ReleasePti = %d, want %d", smContext.ReleasePti, smf_context.PTI)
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

// T3592 is started once the update has finished its PFCP work, not when the Command is built: the
// N1 handler only records that the release is pending and asks for the timer.
func TestT3592StartsOnlyOnceTheUpdatesPfcpWorkIsDone(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, encodeReleaseRequest(t, 10, t3592TestPti)))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	action := &pfcpAction{}

	smContext.SMLock.Lock()
	err := HandleUpdateN1Msg(txn, models.NewUpdateSmContext200Response(), action)
	smContext.SMLock.Unlock()
	if err != nil {
		t.Fatalf("HandleUpdateN1Msg returned %v", err)
	}

	if !smContext.NwReleasePending || !action.armT3592 || !action.sendPfcpDelete {
		t.Fatalf("pending %v, armT3592 %v, sendPfcpDelete %v; want all three", smContext.NwReleasePending, action.armT3592, action.sendPfcpDelete)
	}
	if smContext.T3592 != nil {
		t.Error("T3592 was started before the PFCP deletion ran")
	}
}

// With T3592 disabled the release is still pending, so the collision rules still hold.
func TestADisabledT3592StillLeavesTheReleasePending(t *testing.T) {
	disabled := false
	withT3592Config(t, &factory.TimerValue{Enable: &disabled})
	smContext := releasingSession(t)

	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	response := sendN1(t, smContext, craftModificationRequest(t, 10, t3592TestPti+1))

	if !smContext.NwReleasePending || smContext.ReleasePti != t3592TestPti {
		t.Fatalf("pending %v, ReleasePti %d; want the release pending with PTI %d", smContext.NwReleasePending, smContext.ReleasePti, t3592TestPti)
	}
	if response.HasBinaryDataN1SmMessage() {
		t.Error("a modification request was answered during a release whose timer is disabled")
	}
}

// A Release Complete that does not answer the pending Command, by its PTI or its PDU session ID, does
// not end the release (TS 24.501 subclauses 7.3.1 a and 7.3.2 d).
func TestAReleaseCompleteForAnotherCommandIsIgnored(t *testing.T) {
	for name, tc := range map[string]struct{ pduSessionID, pti uint8 }{
		"another PTI":     {10, t3592TestPti + 1},
		"another session": {11, t3592TestPti},
	} {
		t.Run(name, func(t *testing.T) {
			withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
			smContext := releasingSession(t)
			sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
			timer := smContext.T3592

			sendN1(t, smContext, encodeReleaseComplete(t, tc.pduSessionID, tc.pti))

			if smf_context.GetSMContext(smContext.Ref) == nil {
				t.Fatal("the session was released by an answer to another Command")
			}
			if smContext.T3592 != timer {
				t.Error("T3592 was stopped by an answer to another Command")
			}
		})
	}
}

// A resend for the UE's repeated request carries the pending Command's PTI, even after a refused
// request for another session has overwritten the session's PTI in between.
func TestAResendCarriesTheReleasesPtiAfterAnotherRequestWasRefused(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	sendN1(t, smContext, encodeReleaseRequest(t, 11, t3592TestPti+4))
	if smContext.Pti != t3592TestPti+4 {
		t.Fatalf("precondition: the refusal should have recorded its request's PTI, Pti = %d", smContext.Pti)
	}

	response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	if msgType, pti := decodeGsmPti(t, response.GetBinaryDataN1SmMessage()); msgType != nas.MsgTypePDUSessionReleaseCommand || pti != t3592TestPti {
		t.Errorf("the UE was sent message type %#02x with PTI %d, want the Release Command with PTI %d", msgType, pti, t3592TestPti)
	}
}

// A #47 STATUS about the PTI a refused request left in Pti is not about the pending release, and
// does not end it.
func TestAPtiMismatchAboutAnotherTransactionDoesNotEndTheRelease(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	sendN1(t, smContext, encodeReleaseRequest(t, 11, t3592TestPti+4))
	timer := smContext.T3592

	sendN1(t, smContext, encodeStatus(t, 10, t3592TestPti+4, nasMessage.Cause5GSMPTIMismatch))

	if smf_context.GetSMContext(smContext.Ref) == nil || smContext.T3592 != timer {
		t.Error("a #47 about another transaction ended the release")
	}
}

// The release after a failed modification leaves the session in SmStateActive with its tunnel.
// While it is pending, the user plane is not set up or reprogrammed, and a repeated failure cannot
// restart T3592 with a fresh retry budget.
func TestNothingReprogramsASessionWhoseReleaseIsPending(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := sessionWhoseModificationEnds(t, modificationOutcomes[0])
	smContext.PDUAddress.UpfProvided = true
	deactivate := func() {
		t.Helper()
		request := models.UpdateSmContextRequest{}
		data := models.NewSmContextUpdateData()
		data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
		request.SetJsonData(*data)
		if err := HandlePDUSessionSMContextUpdate(&transaction.Transaction{Req: request, Ctxt: smContext}); err != nil {
			t.Fatalf("the update was not answered: %v", err)
		}
	}
	deactivate()
	timer := smContext.T3592
	if timer == nil || smContext.Tunnel == nil {
		t.Fatal("precondition: the failed modification should have started a release that keeps the tunnel")
	}

	sends := 0
	original := sendModificationRequest
	t.Cleanup(func() { sendModificationRequest = original })
	sendModificationRequest = func(smf_context.NodeID, *smf_context.SMContext, []*smf_context.PDR, []*smf_context.FAR,
		[]*smf_context.BAR, []*smf_context.QER, []*smf_context.URR, []*smf_context.PDR, []*smf_context.FAR, []*smf_context.QER,
		[]*smf_context.URR, uint16,
	) error {
		sends++
		return errors.New("upf unreachable")
	}

	deactivate()
	if sends != 0 || smContext.T3592 != timer {
		t.Errorf("a second deactivation sent %d modifications and replaced T3592: %v", sends, smContext.T3592 != timer)
	}
	if err := ApplyModification(smContext, &qos.PolicyUpdate{}); !errors.Is(err, errSessionNotModifiable) {
		t.Errorf("ApplyModification = %v, want errSessionNotModifiable", err)
	}
	txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: changingDecision()}, Ctxt: smContext}
	if err := HandleSMPolicyUpdateNotify(txn); err == nil {
		t.Error("a policy update was accepted for a session being released")
	}
	if !isSessionGoing(smContext) {
		t.Error("isSessionGoing does not see the pending release")
	}
}

// The UE's Release Complete for a release the SMF started after a failed modification takes the UPF
// session and the policy association down with the context: no PFCP deletion ran for it before.
func TestAReleaseCompleteAfterAFailedModificationReleasesTheUserPlane(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := sessionWhoseModificationEnds(t, modificationOutcomes[0])
	smContext.PDUAddress.UpfProvided = true
	request := models.UpdateSmContextRequest{}
	data := models.NewSmContextUpdateData()
	data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
	request.SetJsonData(*data)
	if err := HandlePDUSessionSMContextUpdate(&transaction.Transaction{Req: request, Ctxt: smContext}); err != nil {
		t.Fatalf("the update was not answered: %v", err)
	}
	if smContext.Tunnel == nil {
		t.Fatal("precondition: the failed modification should have left the tunnel")
	}

	sendN1(t, smContext, encodeReleaseComplete(t, uint8(smContext.PDUSessionID), smf_context.PTI))

	if smContext.Tunnel != nil {
		t.Error("the user plane was left in place")
	}
	if smf_context.GetSMContext(smContext.Ref) != nil {
		t.Error("the session was not released")
	}
}

// A release that starts while the network is modifying the session ends that modification: T3591
// must not retransmit during the teardown, nor its last expiry revert the user plane afterwards.
// Held decisions go with it.
func TestStartingAReleaseEndsTheModificationInProgress(t *testing.T) {
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	smContext.T3591 = smf_context.NewTimer(time.Hour, 4, func(int32) {}, func() {})
	smContext.NwModificationPending = true
	smContext.DeferredPolicyDecisions = []smf_context.DeferredPolicyDecision{{}}

	if !beginReleaseLocked(smContext, t3592TestPti) {
		t.Fatal("the release did not start")
	}

	if smContext.T3591 != nil || smContext.NwModificationPending || smContext.DeferredPolicyDecisions != nil {
		t.Error("the modification in progress, or the decisions held behind it, survived the start of the release")
	}
	if beginReleaseLocked(smContext, t3592TestPti+1) || smContext.ReleasePti != t3592TestPti {
		t.Error("a second Command restarted the release or replaced its PTI")
	}
}

// An unsolicited or late Release Complete for a session in use, with no release pending, does not
// tear it down.
func TestAReleaseCompleteWithNoReleasePendingIsIgnored(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	terminated := 0
	original := terminatePolicyAssociation
	t.Cleanup(func() { terminatePolicyAssociation = original })
	terminatePolicyAssociation = func(*smf_context.SMContext, *models.ReleaseSmContextRequest) { terminated++ }

	sendN1(t, smContext, encodeReleaseComplete(t, 10, t3592TestPti))

	if smf_context.GetSMContext(smContext.Ref) == nil || smContext.Tunnel == nil || terminated != 0 {
		t.Error("a Release Complete answering no Command tore the session down")
	}
}

// The Release Complete of a UE-requested release ends the policy association too (TS 23.502 clause
// 4.3.4.2 step 12), although the PFCP session went before the Command did.
func TestAReleaseCompleteEndsThePolicyAssociation(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	terminated := 0
	original := terminatePolicyAssociation
	t.Cleanup(func() { terminatePolicyAssociation = original })
	terminatePolicyAssociation = func(*smf_context.SMContext, *models.ReleaseSmContextRequest) { terminated++ }
	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	if smContext.Tunnel != nil {
		t.Fatal("precondition: the release request should have deleted the PFCP session")
	}

	sendN1(t, smContext, encodeReleaseComplete(t, 10, t3592TestPti))

	if terminated != 1 {
		t.Errorf("the policy association was terminated %d times, want once", terminated)
	}
}

// A release ends the modification in progress entirely, so that a late answer to it finds nothing
// to act on: no staged update to commit, no radio answer awaited, no correction pending.
func TestStartingAReleaseLeavesNothingOfTheModificationToAnswer(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{SmPolicyDecision: models.NewSmPolicyDecision()}}
	smContext.RanAnswerPending = true
	smContext.NwModificationUnsent = true
	smContext.Realign = &smf_context.PendingRealignment{RefusedQFIs: []int64{3}}
	smContext.CommittedBeforeRanAnswer = &qos.PolicyUpdate{}
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()

	if smContext.SmPolicyUpdates != nil || smContext.RanAnswerPending || smContext.NwModificationUnsent ||
		smContext.Realign != nil || smContext.CommittedBeforeRanAnswer != nil {
		t.Error("the release left part of the modification in place for a late answer to act on")
	}

	// And a late Modification Complete is ignored, not committed.
	sendN1(t, smContext, encodeModificationAnswer(t, nas.MsgTypePDUSessionModificationComplete, 10, smf_context.PTI))
	if smf_context.GetSMContext(smContext.Ref) == nil || !smContext.NwReleasePending {
		t.Error("a late Modification Complete disturbed the release")
	}
}

// A paging failure for a session whose release is pending answers the AMF without reprogramming the
// user plane.
func TestAPagingFailureDoesNotReprogramASessionBeingReleased(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := sessionWhoseModificationEnds(t, modificationOutcomes[0])
	smContext.NwReleasePending = true
	sends := 0
	original := sendModificationRequest
	t.Cleanup(func() { sendModificationRequest = original })
	sendModificationRequest = func(smf_context.NodeID, *smf_context.SMContext, []*smf_context.PDR, []*smf_context.FAR,
		[]*smf_context.BAR, []*smf_context.QER, []*smf_context.URR, []*smf_context.PDR, []*smf_context.FAR, []*smf_context.QER,
		[]*smf_context.URR, uint16,
	) error {
		sends++
		return nil
	}
	txn := transaction.NewTransaction(nil, nil, svcmsgtypes.N1N2MessageTransferFailureNotification)
	txn.Ctxt = smContext

	// A handler that reprograms the session waits for the user plane's answer, which never comes.
	done := make(chan error, 1)
	go func() { done <- HandlePduSessN1N2TransFailInd(txn) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HandlePduSessN1N2TransFailInd returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the paging failure waited on the user plane for a session being released")
	}

	if sends != 0 {
		t.Errorf("%d PFCP modifications were sent for a session being released", sends)
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusNoContent {
		t.Errorf("answer = %+v, want 204", txn.Rsp)
	}
}

// A session restored with its release pending has T3592 started again, so that its release still
// ends in bounded time; the producer registers the resumption with the context package.
func TestARestoredReleaseResumesT3592(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	// Started by this instance, whatever the environment calls it.
	smContext, sends := restoredReleasingSession(t, smf_context.ReleaseOwnerID())

	if smf_context.ReleaseRestored == nil {
		t.Fatal("the producer did not register the resumption of restored releases")
	}
	smf_context.ReleaseRestored(smContext)

	// The Command goes again first, and T3592 starts after it.
	if *sends != 1 || smContext.T3592 == nil {
		t.Errorf("after resuming: %d Command(s) sent, T3592 running %v; want one Command and T3592 started", *sends, smContext.T3592 != nil)
	}
}

// A Release Complete for a session this process holds in SmStateInActivePending with no Command on
// record is ignored: the radio's release response puts a session in that state without a Command,
// and only a session restored from a record written before the release was persisted takes such
// an answer.
func TestAReleaseCompleteInInActivePendingNeedsACommandOnRecord(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMContextState = smf_context.SmStateInActivePending

	sendN1(t, smContext, encodeReleaseComplete(t, 10, t3592TestPti))

	if smf_context.GetSMContext(smContext.Ref) == nil {
		t.Error("a Release Complete answering no Command on record tore the session down")
	}
}

// Neither the PCF's answer to a report nor a decision already held reprograms a session whose
// release awaits the UE's answer, although a release after a failed modification leaves it active
// with its tunnel.
func TestNoPolicyDecisionIsAppliedDuringARelease(t *testing.T) {
	// A session in the middle of a modification, whose release then starts, as after a failed one.
	smContext := withTunnel(callSession(t))
	smContext.SMContextState = smf_context.SmStateActive
	beginReleaseLocked(smContext, smf_context.PTI)
	removal := models.NewSmPolicyDecision()
	removal.SetPccRules(map[string]*models.PccRule{"3": nil})

	applyReportAnswer(smContext, qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, models.NewSmPolicyDecision()), nil, removal)
	if n := len(smContext.DeferredPolicyDecisions); n != 0 {
		t.Errorf("the answer to a report was held for a session being released (%d held)", n)
	}

	// One that changes the session: rule 5 is on it.
	sends := 0
	originalSend := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalSend })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		sends++
		return nil
	}
	held := models.NewSmPolicyDecision()
	held.SetPccRules(map[string]*models.PccRule{"5": nil})
	smContext.DeferredPolicyDecisions = []smf_context.DeferredPolicyDecision{{Decision: held}}
	runDeferredModification(smContext)
	if sends != 0 || smContext.SmPolicyData.SmCtxtPccRules.PccRules["5"] == nil ||
		smContext.NwModificationPending || smContext.T3591 != nil || len(smContext.DeferredPolicyDecisions) != 0 {
		t.Errorf("a held decision was applied to a session being released: %d user plane send(s), modification pending %v, %d still held",
			sends, smContext.NwModificationPending, len(smContext.DeferredPolicyDecisions))
	}
}

// The restart sweep does not reinstall the rules of a session whose release awaits the UE's answer.
func TestTheRestartSweepSkipsASessionBeingReleased(t *testing.T) {
	smContext := withTunnel(callSession(t))
	smContext.SMContextState = smf_context.SmStateActive
	smContext.NwReleasePending = true
	smContext.PFCPContext = map[string]*smf_context.PFCPSessionContext{"10.0.0.1": {}}

	if reissue(smContext, "10.0.0.1") == reissueSent {
		t.Error("the sweep restored a session being released")
	}
}

// t3592TestOwner is the instance identity the ownership tests give this SMF.
const t3592TestOwner = "smf-0"

// amfRecordingTransfers points the session at an AMF that accepts every N1N2 transfer and records,
// for each, whether it carried an N2 SM information container.
func amfRecordingTransfers(t *testing.T, smContext *smf_context.SMContext) (withN2 func() []bool) {
	t.Helper()
	var mu sync.Mutex
	var seen []bool
	amf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/n1-n2-messages") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			seen = append(seen, bytes.Contains(body, []byte("n2InfoContainer")))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"cause":"N1_N2_TRANSFER_INITIATED"}`)); err != nil {
				t.Error(err)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(amf.Close)
	var s models.NFService
	s.SetServiceInstanceId(string(models.SERVICENAME_NAMF_COMM))
	s.SetServiceName(models.SERVICENAME_NAMF_COMM)
	s.SetApiPrefix(amf.URL)
	s.SetNfServiceStatus(models.NFSERVICESTATUS_REGISTERED)
	s.SetScheme(models.URISCHEME_HTTP)
	smContext.AMFProfile.SetNfServiceList(map[string]models.NFService{s.GetServiceInstanceId(): s})
	return func() []bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// A repeated Command carries the N2 release request while the radio has not answered the first one
// -- the user plane connection is still activated -- and goes N1 only once it has (TS 23.502 clause
// 4.3.4.2 step 3b).
func TestARepeatedCommandCarriesN2UntilTheRadioAnswers(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	withN2 := amfRecordingTransfers(t, smContext)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()
	current := func() bool { return true }

	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED
	if err := sendReleaseCommandRetransmission(smContext, current, 5*time.Second); err != nil {
		t.Fatalf("first copy: %v", err)
	}
	smContext.UpCnxState = models.UPCNXSTATE_DEACTIVATED
	if err := sendReleaseCommandRetransmission(smContext, current, 5*time.Second); err != nil {
		t.Fatalf("second copy: %v", err)
	}

	if got := withN2(); !slices.Equal(got, []bool{true, false}) {
		t.Errorf("copies carried N2 = %v, want [true false]: with N2 while activated, N1 only after", got)
	}
}

// The radio's answer to the release request deactivates the user plane connection.
func TestTheRadioReleaseResponseDeactivatesTheConnection(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED
	smContext.SMContextState = smf_context.SmStateInActivePending

	data := models.SmContextUpdateData{}
	data.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_REL_RSP)
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(data)
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	response := models.NewUpdateSmContext200Response()
	if err := HandleUpdateN2Msg(txn, response, &pfcpAction{}, &pfcpParam{}); err != nil {
		t.Fatalf("HandleUpdateN2Msg returned %v", err)
	}

	if smContext.UpCnxState != models.UPCNXSTATE_DEACTIVATED {
		t.Errorf("UpCnxState = %v after the radio released the session, want DEACTIVATED", smContext.UpCnxState)
	}
}

// A release request whose Command cannot be staged leaves the session as it was, for the UE's
// retransmission to try again: no address freed, no user plane deleted, no release recorded.
func TestAReleaseRequestWhoseCommandCannotBeStagedChangesNothing(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	state, address := smContext.SMContextState, smContext.PDUAddress.Ip.String()

	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, encodeReleaseRequest(t, 10, t3592TestPti)))
	// The request's own payload is staged; the Command's cannot be.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	pfcpAction := &pfcpAction{}

	smContext.SMLock.Lock()
	err := HandleUpdateN1Msg(txn, models.NewUpdateSmContext200Response(), pfcpAction)
	smContext.SMLock.Unlock()

	if err == nil {
		t.Error("the request was answered as handled although its Command could not be staged")
	}
	if smContext.NwReleasePending || pfcpAction.sendPfcpDelete || smContext.SMContextState != state ||
		smContext.PDUAddress == nil || smContext.PDUAddress.Ip.String() != address {
		t.Error("the session was torn down although its Command could not be staged")
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusInternalServerError {
		t.Errorf("answer = %+v, want 500", txn.Rsp)
	}
}

// The user plane's deletion after a UE's release request is waited on for a bounded time: a
// deletion whose verdict never comes does not hold the Command, T3592 and the session for good.
func TestTheReleaseRequestsDeletionIsBounded(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SBIPFCPCommunicationChan = make(chan smf_context.PFCPSessionResponseStatus, 1)
	original := newRollbackVerdictTimer
	t.Cleanup(func() { newRollbackVerdictTimer = original })
	bounded := false
	newRollbackVerdictTimer = func(time.Duration) (<-chan time.Time, func() bool) {
		bounded = true
		// The fixture has nothing to delete, so releaseTunnel has queued a success of its own. Taken
		// away here, so that the wait meets no verdict and only the bound can end it.
		select {
		case <-smContext.SBIPFCPCommunicationChan:
		default:
			t.Error("the fixture's own verdict was not queued: the test no longer sets up what it means to")
		}
		fired := make(chan time.Time, 1)
		fired <- time.Now()
		return fired, func() bool { return false }
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the release request waited for good on a deletion that was never answered")
	}
	if !bounded {
		t.Error("the deletion was waited on without a bound")
	}
}

// The restart sweep leaves a restored session whose release is pending to that release, counting it
// as released meanwhile, rather than replacing its Command with a one-off one.
func TestTheSweepLeavesAPendingReleaseToItself(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.NwReleasePending = true

	if _, err := markReleasedAndBuild(smContext, nil); !errors.Is(err, errSessionGone) || !errors.Is(err, errSessionReleasing) {
		t.Errorf("markReleasedAndBuild = %v, want the session left to its own release", err)
	}
	if smf_context.GetSMContext(smContext.Ref) == nil {
		t.Error("the sweep removed a session whose release is pending")
	}
}

// A release records the instance that started it, and the resumption at start needs an identity.
func TestAReleaseRecordsItsOwner(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	t.Setenv("HOSTNAME", t3592TestOwner)
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()
	if smContext.ReleaseOwner != t3592TestOwner {
		t.Errorf("ReleaseOwner = %q, want this instance's host name", smContext.ReleaseOwner)
	}

	// Without one, nothing is listed: another instance's releases must not be taken for this one's.
	// Given through the seam: with HOSTNAME unset, the system's host name stands in.
	original := releaseOwnerID
	t.Cleanup(func() { releaseOwnerID = original })
	releaseOwnerID = func() string { return "" }
	prev := mongoapi.CommonDBClient
	t.Cleanup(func() { mongoapi.CommonDBClient = prev })
	mongoapi.CommonDBClient = nil // a listing would dereference it
	ResumeStoredReleases()
}

// The first Command of a release started by transfer is sent from the session's queue, after the
// transaction that started it, not on a goroutine that could take the session's lock first.
func TestTheFirstTransferIsQueued(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	var queued func()
	originalQueue, originalSend := queueSessionTask, retransmitReleaseCommand
	t.Cleanup(func() { queueSessionTask, retransmitReleaseCommand = originalQueue, originalSend })
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { queued = task }
	sent := 0
	retransmitReleaseCommand = func(*smf_context.SMContext, func() bool, time.Duration) error {
		sent++
		return nil
	}

	startReleaseByTransfer(smContext)
	if sent != 0 || queued == nil {
		t.Fatalf("sent %d before the queue ran it (queued %v), want the send queued", sent, queued != nil)
	}
	queued()
	if sent != 1 || smContext.T3592 == nil {
		t.Errorf("after the queued task: sent %d, T3592 running %v; want one send and T3592 started", sent, smContext.T3592 != nil)
	}
}

// The PCF's notification refused for a session being released is answered in JSON alone: the
// callback sends nothing else, and a Release Command staged for it left its files behind.
func TestAPolicyNotificationRefusedDuringAReleaseStagesNoPayload(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.NwReleasePending = true
	txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: models.NewSmPolicyDecision()}, Ctxt: smContext}

	if err := HandleSMPolicyUpdateNotify(txn); err == nil {
		t.Fatal("a policy update for a session being released was accepted")
	}

	rsp, ok := txn.Rsp.(*httpwrapper.Response)
	if !ok {
		t.Fatalf("answer = %+v, want an HTTP response", txn.Rsp)
	}
	body, ok := rsp.Body.(*models.UpdateSmContext400Response)
	if !ok {
		t.Fatalf("answer body = %T, want the update error", rsp.Body)
	}
	if body.HasBinaryDataN1SmMessage() || body.HasBinaryDataN2SmInformation() {
		t.Error("the refusal staged NAS or NGAP payloads that the callback never sends or removes")
	}
	// Nothing failed in the user plane: the rules cannot be enforced by a network initiated
	// procedure any more (TS 29.512 clause 5.7.3).
	jsonData := body.GetJsonData()
	problem := jsonData.GetError()
	if rsp.Status != http.StatusBadRequest || problem.GetCause() != "PCC_QOS_FLOW_EVENT" {
		t.Errorf("answer = %d %q, want 400 PCC_QOS_FLOW_EVENT", rsp.Status, problem.GetCause())
	}
}

// A restored release started by another SMF instance is not resumed here: that instance may still be
// supervising it. One this instance started is.
func TestOnlyTheOwnerResumesARestoredRelease(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	t.Setenv("HOSTNAME", "smf-1")
	smContext, sends := restoredReleasingSession(t, t3592TestOwner)

	if resumeRestoredRelease(smContext) || smContext.T3592 != nil || *sends != 0 {
		t.Error("the release another instance started was resumed here")
	}

	smContext.ReleaseOwner = "smf-1"
	if !resumeRestoredRelease(smContext) || smContext.T3592 == nil || *sends != 1 {
		t.Error("the release this instance started was not resumed")
	}
	// Already supervised: reported as such, and not started or sent again.
	timer := smContext.T3592
	if !resumeRestoredRelease(smContext) || smContext.T3592 != timer || *sends != 1 {
		t.Error("a supervised release was not reported as such, or was resumed again")
	}
}

// A release this process started is not resumed: its first Command may still be queued, and
// T3592 started ahead of it would have that Command skipped.
func TestALiveReleaseIsNotResumed(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.NwReleasePending, smContext.ReleasePti, smContext.ReleaseOwner = true, t3592TestPti, smf_context.ReleaseOwnerID()

	if resumeRestoredRelease(smContext) || smContext.T3592 != nil {
		t.Error("a release this process started was resumed as if restored")
	}
}

// A Command is not sent for a session a later one for the same PDU session has replaced: the AMF
// would release the replacement.
func TestNoCommandIsSentForAReplacedSession(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	const supi, pduSessionID = "imsi-208930000000592", 10
	original := smf_context.NewSMContext(supi, pduSessionID)
	smContext := readBack(t, original)
	smf_context.RemoveSMContext(original.Ref)
	smf_context.StoreSmContextPool(smContext)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	withN2 := amfRecordingTransfers(t, smContext)
	smContext.NwReleasePending, smContext.ReleasePti = true, t3592TestPti
	// The subscriber has established the PDU session again.
	replacement := smf_context.NewSMContext(supi, pduSessionID)
	t.Cleanup(func() { smf_context.RemoveSMContext(replacement.Ref) })
	if !smContext.SupersededByAnother() {
		t.Fatal("precondition: the restored session should be superseded by the new one")
	}

	err := sendReleaseCommandRetransmission(smContext, func() bool { return true }, 5*time.Second)
	if !errors.Is(err, errReleaseSuperseded) || len(withN2()) != 0 {
		t.Errorf("sent %d Command(s) for a replaced session (err %v), want none", len(withN2()), err)
	}
}

// A repeated Release Request during the release has its Command sent again, with the N2 release
// request only while the radio has not answered it.
func TestARepeatedReleaseRequestResendsN2OnlyWhileActivated(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	for _, tc := range []struct {
		state  models.UpCnxState
		wantN2 bool
	}{{models.UPCNXSTATE_ACTIVATED, true}, {models.UPCNXSTATE_DEACTIVATED, false}} {
		t.Run(string(tc.state), func(t *testing.T) {
			smContext := releasingSession(t)
			smContext.SMLock.Lock()
			beginReleaseLocked(smContext, t3592TestPti)
			smContext.SMLock.Unlock()
			smContext.UpCnxState = tc.state

			response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

			if !response.HasBinaryDataN1SmMessage() {
				t.Fatal("the Command was not sent again")
			}
			if got := response.HasBinaryDataN2SmInformation(); got != tc.wantN2 {
				t.Errorf("N2 release request sent = %v, want %v", got, tc.wantN2)
			}
		})
	}
}

// The AMF's deactivation of the user plane connection during a release is recorded, without
// modifying the user plane, so that T3592's copies stop carrying the N2 release request.
func TestADeactivationDuringAReleaseIsRecorded(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()
	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED

	data := models.SmContextUpdateData{}
	data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(data)
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	action := &pfcpAction{}
	if err := HandleUpCnxState(txn, models.NewUpdateSmContext200Response(), action, &pfcpParam{}); err != nil {
		t.Fatalf("HandleUpCnxState returned %v", err)
	}

	if smContext.UpCnxState != models.UPCNXSTATE_DEACTIVATED {
		t.Errorf("UpCnxState = %v, want the deactivation recorded", smContext.UpCnxState)
	}
	if action.sendPfcpModify || action.sendPfcpDelete {
		t.Error("the user plane of a session being released was modified")
	}
}

// The restart sweep leaves a release to T3592 only when T3592 supervises it; with the timer
// disabled nothing else would end it, and the sweep releases it as any other.
func TestTheSweepReleasesAPendingReleaseT3592DoesNotSupervise(t *testing.T) {
	disabled := false
	withT3592Config(t, &factory.TimerValue{Enable: &disabled})
	smContext := releasingSession(t)
	smContext.NwReleasePending = true

	if _, err := markReleasedAndBuild(smContext, nil); errors.Is(err, errSessionReleasing) {
		t.Error("the sweep left a release with no timer to end it")
	}
}

// pendingReleasesDB answers the start-time listing of pending releases with the given refs.
type pendingReleasesDB struct {
	mongoapi.DBInterface
	refs []string
}

func (p *pendingReleasesDB) RestfulAPIGetMany(string, bson.M) ([]map[string]any, error) {
	docs := make([]map[string]any, 0, len(p.refs))
	for _, ref := range p.refs {
		docs = append(docs, map[string]any{"ref": ref})
	}
	return docs, nil
}

// The resumption at start also resumes a pending release already in memory -- loaded by a request
// that does not resume releases -- and counts only what T3592 then supervises.
func TestResumingAtStartCoversASessionAlreadyInMemory(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	t.Setenv("HOSTNAME", t3592TestOwner)
	smContext, _ := restoredReleasingSession(t, t3592TestOwner)
	prev := mongoapi.CommonDBClient
	t.Cleanup(func() { mongoapi.CommonDBClient = prev })
	mongoapi.CommonDBClient = &pendingReleasesDB{refs: []string{smContext.Ref}}

	ResumeStoredReleases()

	if smContext.T3592 == nil {
		t.Error("the pending release already in memory was not resumed")
	}
}

// restoredReleasingSession is a session read back from the datastore with its release pending,
// started by owner, and in the pool. A resumption's first Command runs at once, and is counted
// instead of sent.
func restoredReleasingSession(t *testing.T, owner string) (*smf_context.SMContext, *int) {
	t.Helper()
	original := smf_context.NewSMContext("imsi-208930000000593", 10)
	smContext := readBack(t, original)
	smf_context.RemoveSMContext(original.Ref)
	smContext.NwReleasePending, smContext.ReleasePti, smContext.ReleaseOwner = true, t3592TestPti, owner
	smf_context.StoreSmContextPool(smContext)

	sends := 0
	originalQueue, originalSend := queueSessionTask, retransmitReleaseCommand
	t.Cleanup(func() { queueSessionTask, retransmitReleaseCommand = originalQueue, originalSend })
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { task() }
	retransmitReleaseCommand = func(s *smf_context.SMContext, stillCurrent func() bool, _ time.Duration) error {
		s.SMLock.Lock()
		defer s.SMLock.Unlock()
		if !stillCurrent() {
			return errReleaseSuperseded
		}
		sends++
		return nil
	}
	// Registered after the hooks' restoration, so it runs first.
	t.Cleanup(func() {
		smContext.SMLock.Lock()
		timer := smContext.T3592
		smContext.T3592 = nil
		smContext.SMLock.Unlock()
		if timer != nil {
			timer.Stop()
		}
		smf_context.RemoveSMContext(smContext.Ref)
	})
	return smContext, &sends
}

// The release a paging failure starts is recorded before the user plane is deleted, so that a restart
// in between resumes it instead of leaving a session whose user plane is gone with no Command sent.
func TestAPagingFailureReleaseIsRecordedBeforeTheDeletion(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SBIPFCPCommunicationChan = make(chan smf_context.PFCPSessionResponseStatus, 1)
	originalQueue, originalTimer := queueSessionTask, newRollbackVerdictTimer
	t.Cleanup(func() { queueSessionTask, newRollbackVerdictTimer = originalQueue, originalTimer })
	queueSessionTask = func(*smf_context.SMContext, func()) {}
	recordedAtDeletion := false
	newRollbackVerdictTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		// Armed once the deletions have gone out.
		recordedAtDeletion = smContext.NwReleasePending
		return originalTimer(d)
	}

	HandlePFCPResponse(smContext, smf_context.SessionUpdateTimeout)

	if !recordedAtDeletion {
		t.Error("the user plane was deleted before the release was recorded")
	}
}

// A UE-requested release is stored while the session still holds its UE address: the user plane's
// rules for it go only with the PFCP deletion, and a restart in between must find it reserved.
func TestAReleaseIsStoredWhileTheAddressIsStillHeld(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	// An address the SMF allocated, which the release frees; one the UPF provided is not freed.
	allocator, err := smf_context.NewIPAllocator("10.250.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	ip, err := allocator.Allocate(smContext.Supi)
	if err != nil {
		t.Fatal(err)
	}
	smContext.DNNInfo = &smf_context.SnssaiSmfDnnInfo{UeIPAllocator: allocator}
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: ip}
	original := storeReleaseLocked
	t.Cleanup(func() { storeReleaseLocked = original })
	stored, heldWhenStored := 0, false
	storeReleaseLocked = func(s *smf_context.SMContext) error {
		stored++
		// A freed address reads as 0.0.0.0 (ReleaseUeIpAddr).
		heldWhenStored = s.PDUAddress != nil && s.PDUAddress.Ip.Equal(ip)
		return nil
	}

	sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))

	if stored != 1 || !heldWhenStored {
		t.Errorf("stored %d time(s), address held when stored %v; want one store while the address is held", stored, heldWhenStored)
	}
}

// The default check: a session still stored is not completed elsewhere, one no longer stored is,
// and without the datastore none is.
func TestCompletedElsewhereReadsTheSharedStore(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := &smf_context.SMContext{Ref: "urn:uuid:shared", ReleaseStored: true}
	prev := mongoapi.CommonDBClient
	t.Cleanup(func() { mongoapi.CommonDBClient = prev })

	if completedElsewhere(smContext) {
		t.Error("without the datastore, a release was taken as completed elsewhere")
	}
	factory.SmfConfig.Configuration.EnableDbStore = true
	for _, tc := range []struct {
		name          string
		releaseStored bool
		doc           map[string]any
		want          bool
	}{
		{"stored, still there", true, map[string]any{"ref": smContext.Ref}, false},
		{"stored, gone", true, nil, true},
		// The release's store failed and the session was never stored: missing proves nothing.
		{"never stored", false, nil, false},
	} {
		smContext.ReleaseStored = tc.releaseStored
		mongoapi.CommonDBClient = &storedDocuments{docs: map[string]map[string]any{smf_context.SmContextDataColl: tc.doc}}
		if got := completedElsewhere(smContext); got != tc.want {
			t.Errorf("%s: completedElsewhere = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The release's confirmed store is recorded; a failed one is not.
func TestAReleaseRecordsWhetherItsStoreWasConfirmed(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	original := storeReleaseLocked
	t.Cleanup(func() { storeReleaseLocked = original })
	for _, tc := range []struct {
		storeErr error
		want     bool
	}{{nil, true}, {errors.New("write queue full"), false}} {
		storeReleaseLocked = func(*smf_context.SMContext) error { return tc.storeErr }
		smContext := releasingSession(t)
		// Only for the release: the fixture's removal would write to a datastore the test has not.
		factory.SmfConfig.Configuration.EnableDbStore = true
		smContext.SMLock.Lock()
		beginReleaseLocked(smContext, t3592TestPti)
		smContext.SMLock.Unlock()
		factory.SmfConfig.Configuration.EnableDbStore = false
		if smContext.ReleaseStored != tc.want {
			t.Errorf("store error %v: ReleaseStored = %v, want %v", tc.storeErr, smContext.ReleaseStored, tc.want)
		}
	}
}

// A release another SMF instance has completed -- the session is no longer stored -- has no more
// Commands sent, and its last expiry only drops it: the teardown was done where the Release
// Complete arrived.
func TestAReleaseCompletedElsewhereIsOnlyDropped(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	withN2 := amfRecordingTransfers(t, smContext)
	terminated, notified := 0, 0
	originalTerminate, originalNotify := terminatePolicyAssociation, notifyReleased
	t.Cleanup(func() { terminatePolicyAssociation, notifyReleased = originalTerminate, originalNotify })
	terminatePolicyAssociation = func(*smf_context.SMContext, *models.ReleaseSmContextRequest) { terminated++ }
	notifyReleased = func(*smf_context.SMContext) { notified++ }
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	startT3592Locked(smContext)
	timer := smContext.T3592
	smContext.SMLock.Unlock()
	original := completedElsewhere
	t.Cleanup(func() { completedElsewhere = original })
	completedElsewhere = func(*smf_context.SMContext) bool { return true }

	err := sendReleaseCommandRetransmission(smContext, func() bool { return true }, 5*time.Second)
	if !errors.Is(err, errReleaseSuperseded) || len(withN2()) != 0 {
		t.Errorf("sent %d Command(s) for a release completed elsewhere (err %v), want none", len(withN2()), err)
	}

	abortReleaseIfCurrent(smContext, timer)
	if terminated != 0 || notified != 0 {
		t.Errorf("the abort terminated the policy association %d time(s) and notified the AMF %d time(s); want neither", terminated, notified)
	}
	if smf_context.GetSMContext(smContext.Ref) != nil {
		t.Error("the release completed elsewhere was not dropped")
	}
}

// A replaced session's last expiry drops it without terminating the policy association, which is
// keyed by subscriber and PDU session ID and would be the replacement's, or notifying the AMF.
func TestTheAbortOfAReplacedSessionLeavesTheReplacementAlone(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	const supi, pduSessionID = "imsi-208930000000594", 10
	original := smf_context.NewSMContext(supi, pduSessionID)
	smContext := readBack(t, original)
	smf_context.RemoveSMContext(original.Ref)
	smf_context.StoreSmContextPool(smContext)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	replacement := smf_context.NewSMContext(supi, pduSessionID)
	t.Cleanup(func() { smf_context.RemoveSMContext(replacement.Ref) })
	terminated, notified := 0, 0
	originalTerminate, originalNotify := terminatePolicyAssociation, notifyReleased
	t.Cleanup(func() { terminatePolicyAssociation, notifyReleased = originalTerminate, originalNotify })
	terminatePolicyAssociation = func(*smf_context.SMContext, *models.ReleaseSmContextRequest) { terminated++ }
	notifyReleased = func(*smf_context.SMContext) { notified++ }
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	startT3592Locked(smContext)
	timer := smContext.T3592
	smContext.SMLock.Unlock()

	abortReleaseIfCurrent(smContext, timer)

	if terminated != 0 || notified != 0 {
		t.Errorf("the abort terminated the policy association %d time(s) and notified the AMF %d time(s); want neither", terminated, notified)
	}
	if smf_context.GetSMContext(replacement.Ref) == nil {
		t.Error("the replacement was removed")
	}
}

// The UE's Release Complete ends with the AMF told that the SM context is released (TS 23.502
// clause 4.3.4.2 step 11).
func TestAReleaseCompleteNotifiesTheAMF(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	notified := 0
	original := notifyReleased
	t.Cleanup(func() { notifyReleased = original })
	notifyReleased = func(*smf_context.SMContext) { notified++ }
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()

	sendN1(t, smContext, encodeReleaseComplete(t, 10, t3592TestPti))

	if notified != 1 {
		t.Errorf("the AMF was notified %d time(s), want once", notified)
	}
}

// The AMF's deactivation is recorded during a UE-requested release too, which waits for the UE's
// answer in SmStateInActivePending.
func TestADeactivationIsRecordedWhileWaitingForTheUE(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()
	smContext.SMContextState = smf_context.SmStateInActivePending
	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED

	data := models.SmContextUpdateData{}
	data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
	request := models.UpdateSmContextRequest{}
	request.SetJsonData(data)
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	if err := HandleUpCnxState(txn, models.NewUpdateSmContext200Response(), &pfcpAction{}, &pfcpParam{}); err != nil {
		t.Fatalf("HandleUpCnxState returned %v", err)
	}

	if smContext.UpCnxState != models.UPCNXSTATE_DEACTIVATED {
		t.Errorf("UpCnxState = %v, want the deactivation recorded", smContext.UpCnxState)
	}
}

// A session stored with its release pending in a step of the release that no exchange survives
// is restored in SmStateInActivePending, which answers both the UE's Release Complete and the AMF's
// release request.
func TestAPendingReleaseIsRestoredWhereItCanBeAnswered(t *testing.T) {
	for _, stored := range []smf_context.SMContextState{smf_context.SmStatePfcpModify, smf_context.SmStatePfcpRelease, smf_context.SmStateModify} {
		t.Run(stored.String(), func(t *testing.T) {
			sm := smf_context.NewSMContext("imsi-208930000000595", 10)
			t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
			sm.SMContextState = stored
			sm.NwReleasePending, sm.ReleasePti = true, t3592TestPti

			if got := readBack(t, sm).SMContextState; got != smf_context.SmStateInActivePending {
				t.Errorf("restored in %s, want SmStateInActivePending", got)
			}
		})
	}
	// A session with no release pending is restored as it was stored.
	sm := smf_context.NewSMContext("imsi-208930000000596", 10)
	t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
	sm.SMContextState = smf_context.SmStatePfcpModify
	if got := readBack(t, sm).SMContextState; got != smf_context.SmStatePfcpModify {
		t.Errorf("a session with no release pending was restored in %s, want its stored state", got)
	}
}

// A UPF restart sweep releases a session whose release awaits the UE's answer when T3592, disabled,
// does not supervise it: not restored and left in the pool, nothing would end it. While T3592 is
// enabled, the sweep leaves it to T3592.
func TestTheRestartSweepReleasesAnUnsupervisedPendingRelease(t *testing.T) {
	disabled := false
	for _, tc := range []struct {
		name         string
		cfg          *factory.TimerValue
		wantReleased bool
	}{
		{"T3592 disabled", &factory.TimerValue{Enable: &disabled}, true},
		{"T3592 enabled", &factory.TimerValue{ExpireTime: time.Hour}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withT3592Config(t, tc.cfg)
			restoreQuickly(t)
			nodeIP := "10.30.0.92"
			if !tc.wantReleased {
				nodeIP = "10.30.0.93"
			}
			nodeID := *smf_context.NewNodeID(nodeIP)
			associatedUpfAt(t, nodeIP)
			smContext := sessionOn(t, "imsi-208930000000597", 10, nodeIP)
			smContext.SMLock.Lock()
			smContext.NwReleasePending, smContext.ReleasePti = true, t3592TestPti
			smContext.SMLock.Unlock()

			restoreSessions(nodeID, nodeIP, &restorationRun{})

			if released := smf_context.GetSMContext(smContext.Ref) == nil; released != tc.wantReleased {
				t.Errorf("released by the sweep: %v, want %v", released, tc.wantReleased)
			}
		})
	}
}

// An instance with no identity resumes no release, not even one stored with no owner: every such
// instance would take it for its own.
func TestAnInstanceWithNoIdentityResumesNoRelease(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	original := releaseOwnerID
	t.Cleanup(func() { releaseOwnerID = original })
	releaseOwnerID = func() string { return "" }
	smContext, sends := restoredReleasingSession(t, "")

	if resumeRestoredRelease(smContext) || smContext.T3592 != nil || *sends != 0 {
		t.Error("an instance with no identity resumed a release stored with no owner")
	}
}

// A restored session in SmStateInActivePending whose resent Command cannot be staged is answered as
// a new request is: with an error, nothing staged left behind, and no release recorded without a
// Command.
func TestARestoredReleaseWhoseCommandCannotBeStagedIsRefused(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMContextState = smf_context.SmStateInActivePending

	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, encodeReleaseRequest(t, 10, t3592TestPti)))
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	pfcpAction := &pfcpAction{}

	smContext.SMLock.Lock()
	err := HandleUpdateN1Msg(txn, models.NewUpdateSmContext200Response(), pfcpAction)
	smContext.SMLock.Unlock()

	if err == nil || smContext.NwReleasePending || pfcpAction.armT3592 {
		t.Errorf("err %v, release recorded %v, T3592 armed %v; want the request refused and nothing recorded",
			err, smContext.NwReleasePending, pfcpAction.armT3592)
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusInternalServerError {
		t.Errorf("answer = %+v, want 500", txn.Rsp)
	}
}

// The first Release Command goes with the N2 request to release radio resources unless the user
// plane connection is known to be deactivated (TS 23.502 clause 4.3.4.2 step 3b): while it is being
// activated, or was never recorded, the radio may still hold them.
func TestTheFirstReleaseCommandCarriesN2UnlessDeactivated(t *testing.T) {
	for _, tc := range []struct {
		state  models.UpCnxState
		wantN2 bool
	}{
		{models.UPCNXSTATE_ACTIVATED, true},
		{models.UPCNXSTATE_ACTIVATING, true},
		{"", true},
		{models.UPCNXSTATE_DEACTIVATED, false},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
			smContext := releasingSession(t)
			smContext.UpCnxState = tc.state

			response := sendN1(t, smContext, encodeReleaseRequest(t, 10, t3592TestPti))
			t.Cleanup(func() { util.CleanupMultipartTempFiles(response) })

			if !response.HasBinaryDataN1SmMessage() {
				t.Fatal("no Release Command was sent")
			}
			if got := response.HasBinaryDataN2SmInformation(); got != tc.wantN2 {
				t.Errorf("N2 release request included %v, want %v", got, tc.wantN2)
			}
		})
	}
}

// A Release Request naming another PDU session, while this one's release is pending, is rejected
// without changing this session: it is not marked active, and its release goes on.
func TestAReleaseRequestForAnotherSessionLeavesAPendingReleaseAlone(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()
	smContext.SMContextState = smf_context.SmStateInActivePending

	response := sendN1(t, smContext, encodeReleaseRequest(t, 11, t3592TestPti+1))
	t.Cleanup(func() { util.CleanupMultipartTempFiles(response) })

	if !response.HasBinaryDataN1SmMessage() {
		t.Error("the request for another PDU session was not rejected")
	}
	if smContext.SMContextState != smf_context.SmStateInActivePending || !smContext.NwReleasePending ||
		smContext.ReleasePti != t3592TestPti {
		t.Errorf("state %s, release pending %v, release PTI %d; want the pending release unchanged",
			smContext.SMContextState, smContext.NwReleasePending, smContext.ReleasePti)
	}
}

// A UE's first Release Request whose N2 release request cannot be staged is refused before anything
// is torn down: the radio would keep the session's resources, and a Release Complete before T3592's
// next copy would end the release with them held.
func TestAReleaseRequestWhoseN2CannotBeStagedChangesNothing(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.UpCnxState = models.UPCNXSTATE_ACTIVATED
	state := smContext.SMContextState
	original := stageN2Payload
	t.Cleanup(func() { stageN2Payload = original })
	stageN2Payload = func([]byte) (*os.File, error) { return nil, errors.New("disk full") }

	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, encodeReleaseRequest(t, 10, t3592TestPti)))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext
	pfcpAction := &pfcpAction{}
	response := models.NewUpdateSmContext200Response()

	smContext.SMLock.Lock()
	err := HandleUpdateN1Msg(txn, response, pfcpAction)
	smContext.SMLock.Unlock()

	if err == nil || smContext.NwReleasePending || pfcpAction.sendPfcpDelete || smContext.SMContextState != state {
		t.Errorf("err %v, release recorded %v, user plane deleted %v, state %s; want the request refused and nothing torn down",
			err, smContext.NwReleasePending, pfcpAction.sendPfcpDelete, smContext.SMContextState)
	}
	// The refusal answers with its own body; the Command staged for this one is removed.
	if file := response.GetBinaryDataN1SmMessage(); file != nil {
		if _, statErr := os.Stat(file.Name()); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("the staged Command's file %s was left behind (%v)", file.Name(), statErr)
		}
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusInternalServerError {
		t.Errorf("answer = %+v, want 500", txn.Rsp)
	}
}

// A repeated Release Request during the release whose Command cannot be staged is refused, as the
// first is; the release and T3592 go on.
func TestARepeatedReleaseRequestWhoseCommandCannotBeStagedIsRefused(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	smContext := releasingSession(t)
	smContext.SMLock.Lock()
	beginReleaseLocked(smContext, t3592TestPti)
	smContext.SMLock.Unlock()

	request := models.UpdateSmContextRequest{}
	request.SetJsonData(models.SmContextUpdateData{})
	request.SetBinaryDataN1SmMessage(n1SmMessageFile(t, encodeReleaseRequest(t, 10, t3592TestPti)))
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	txn := transaction.NewTransaction(request, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = smContext

	smContext.SMLock.Lock()
	err := HandleUpdateN1Msg(txn, models.NewUpdateSmContext200Response(), &pfcpAction{})
	smContext.SMLock.Unlock()

	if err == nil {
		t.Error("the resend was answered as handled although its Command could not be staged")
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusInternalServerError {
		t.Errorf("answer = %+v, want 500", txn.Rsp)
	}
	if !smContext.NwReleasePending {
		t.Error("the release was dropped")
	}
}

// failingThenListingDB fails the listing of pending releases a number of times, then lists refs.
type failingThenListingDB struct {
	mongoapi.DBInterface
	failures int
	calls    int
	refs     []string
}

func (f *failingThenListingDB) RestfulAPIGetMany(string, bson.M) ([]map[string]any, error) {
	f.calls++
	if f.calls <= f.failures {
		return nil, errors.New("datastore not ready")
	}
	return (&pendingReleasesDB{refs: f.refs}).RestfulAPIGetMany("", nil)
}

// The start-time listing is tried again after a failure, and the releases are resumed once it
// succeeds; it gives up when the delays run out.
func TestResumingAtStartRetriesAFailedListing(t *testing.T) {
	withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
	t.Setenv("HOSTNAME", t3592TestOwner)
	originalDelays, prev := resumeListingRetryDelays, mongoapi.CommonDBClient
	t.Cleanup(func() { resumeListingRetryDelays, mongoapi.CommonDBClient = originalDelays, prev })
	resumeListingRetryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}

	smContext, _ := restoredReleasingSession(t, t3592TestOwner)
	db := &failingThenListingDB{failures: 2, refs: []string{smContext.Ref}}
	mongoapi.CommonDBClient = db
	ResumeStoredReleases()
	if db.calls != 3 || smContext.T3592 == nil {
		t.Errorf("listed %d time(s), T3592 running %v; want the third listing to resume the release", db.calls, smContext.T3592 != nil)
	}

	never := &failingThenListingDB{failures: 100}
	mongoapi.CommonDBClient = never
	ResumeStoredReleases()
	if never.calls != len(resumeListingRetryDelays)+1 {
		t.Errorf("listed %d time(s) against a datastore that never answers, want %d", never.calls, len(resumeListingRetryDelays)+1)
	}
}
