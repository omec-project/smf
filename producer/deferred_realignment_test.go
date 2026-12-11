// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// The radio refusing the whole modification ends it, and the decision held behind it starts. The
// radio has not passed the Command to the UE (TS 38.413 subclause 8.2.3.2), so no answer to it is
// coming.
func TestARadioRefusingTheModificationStartsTheHeldDecision(t *testing.T) {
	s := newDeferralSession(t)
	s.startAndHold(t)
	s.sm.SMLock.Lock()
	s.sm.RanAnswerPending = true // the radio has not answered yet
	s.sm.SMLock.Unlock()

	deliverModifyFailure(t, s.sm)
	s.waitForSend(t, "the held decision, once the radio refused the first modification")
	s.waitUntilArmed(t, 2)
}

// A response refusing every listed flow is not that refusal. The session is in the response, so the
// radio has passed the Command to the UE, and the modification waits for the UE's answer with the
// held decision behind it. Started at once, the held decision's Command would have been answered by
// the UE's late Complete to the first one, which carries the same PDU session ID and PTI.
func TestAResponseRefusingEveryFlowWaitsForTheUE(t *testing.T) {
	s := newDeferralSession(t)
	s.startAndHold(t)
	s.sm.SMLock.Lock()
	s.sm.RanAnswerPending = true // the radio has not answered yet
	s.sm.SMLock.Unlock()

	deliverModifyResponse(t, s.sm, craftModifyResponseTransfer(t, nil, []int64{1}))
	s.expectNoSend(t, "the held decision, while the UE has yet to answer the Command the radio passed on")

	s.sm.SMLock.Lock()
	pending, realign := s.sm.NwModificationPending, s.sm.Realign
	s.sm.SMLock.Unlock()
	if !pending || realign == nil {
		t.Fatalf("the first modification was not left waiting for the UE: pending %t, realignment %v", pending, realign)
	}

	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	s.waitForSend(t, "the held decision, once the UE answered the first modification")
	s.waitUntilArmed(t, 2)
}

// The failure message abandons at once, and after a retransmission the held decision still waits
// out the Command's copies. The radio sent one answer for the two requests it was sent and may have
// passed the other copy on, and the UE answers every copy it receives, with the same PDU session
// ID and PTI the held decision's Command would carry.
func TestAFailureAfterARetransmissionWaitsOutTheCopies(t *testing.T) {
	const interval = 150 * time.Millisecond

	s := newDeferralSession(t)
	s.retransmitOnce(t, interval)
	s.notify(t)
	s.expectNoSend(t, "a decision arriving while the first modification waits for the UE")
	s.sm.SMLock.Lock()
	s.sm.RanAnswerPending = true // the radio has not answered yet
	s.sm.SMLock.Unlock()

	deliverModifyFailure(t, s.sm)
	select {
	case <-s.pfcp:
		t.Fatal("the held decision started while the UE could still answer a copy of the refused Command")
	case <-time.After(interval / 2):
	}

	s.waitForSend(t, "the held decision, once the refused Command's copies have had their interval")
	s.waitUntilArmed(t, 2)
}

// A correction after a partial rejection goes ahead of a held decision, and holds new ones behind
// it from the moment it is committed to, before its goroutine has started anything.
func TestACorrectionGoesAheadOfHeldDecisions(t *testing.T) {
	s := newDeferralSession(t)
	s.startAndHold(t)

	original := applyModification
	t.Cleanup(func() { applyModification = original })
	corrected := make(chan struct{}, 1)
	applyModification = func(*smf_context.SMContext, *qos.PolicyUpdate) error {
		corrected <- struct{}{}
		return nil
	}

	// The UE completes; the radio had refused part of the update.
	s.sm.SMLock.Lock()
	s.sm.StopT3591()
	realignSession(s.sm, &smf_context.PendingRealignment{RefusedQFIs: []int64{2}}, changingUpdate())
	s.sm.SMLock.Unlock()

	s.notify(t)
	s.expectNoSend(t, "a decision arriving while the correction is committed to")

	<-corrected

	s.sm.SMLock.Lock()
	defer s.sm.SMLock.Unlock()
	if got := len(s.sm.DeferredPolicyDecisions); got != 2 {
		t.Errorf("held decisions = %d, want 2: neither may start ahead of the correction", got)
	}
}

// With nothing to correct, the completion ends the modification, and the held decision starts.
func TestNothingToCorrectStartsTheHeldDecision(t *testing.T) {
	s := newDeferralSession(t)
	s.startAndHold(t)

	s.sm.SMLock.Lock()
	s.sm.StopT3591()
	realignSession(s.sm, &smf_context.PendingRealignment{RefusedQFIs: []int64{2}}, nil)
	s.sm.SMLock.Unlock()

	s.waitForSend(t, "the held decision, with nothing to correct")
	s.waitUntilArmed(t, 2)
}

// The correction is queued in the session's transaction slot rather than started on a goroutine of
// its own, so that the completion's state machine has finished before it moves the session.
func TestACorrectionIsQueuedBehindTheCompletion(t *testing.T) {
	s := newDeferralSession(t)
	s.startAndHold(t)

	originalQueue, originalApply := queueSessionTask, applyModification
	t.Cleanup(func() { queueSessionTask, applyModification = originalQueue, originalApply })
	queued := make(chan func(), 2)
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { queued <- task }
	applied := make(chan struct{}, 1)
	applyModification = func(*smf_context.SMContext, *qos.PolicyUpdate) error {
		applied <- struct{}{}
		return nil
	}

	s.sm.SMLock.Lock()
	s.sm.StopT3591()
	realignSession(s.sm, &smf_context.PendingRealignment{RefusedQFIs: []int64{2}}, changingUpdate())
	s.sm.SMLock.Unlock()

	select {
	case <-applied:
		t.Fatal("the correction started before the session's queue reached it")
	case <-time.After(20 * time.Millisecond):
	}

	(<-queued)()
	select {
	case <-applied:
	case <-time.After(queuedWorkTimeout):
		t.Fatal("the queued correction never ran")
	}
}

// flowsUpdate is a pending update that carries two flows, so a correction for it has something to
// withdraw.
func flowsUpdate() *qos.PolicyUpdate {
	return &qos.PolicyUpdate{QosFlowUpdate: qos.GetQosFlowDescUpdate(
		map[string]*models.QosData{
			"1": {QosId: "1", Var5qi: openapi.PtrInt32(9)},
			"2": {QosId: "2", Var5qi: openapi.PtrInt32(1)},
		},
		map[string]*models.QosData{},
	)}
}

// The radio's answer is part of the modification. A decision arriving after the UE has completed
// but before the radio has answered is held, and starts once the radio answers.
func TestADecisionWaitsForTheRadiosAnswerToo(t *testing.T) {
	s := newDeferralSession(t)
	s.notify(t)
	s.waitForSend(t, "the first decision")

	s.sm.SMLock.Lock()
	s.sm.RanAnswerPending = true // the radio has not answered yet
	s.sm.SMLock.Unlock()
	s.answer(t, nas.MsgTypePDUSessionModificationComplete)

	s.notify(t)
	s.expectNoSend(t, "a decision arriving while the radio's answer is outstanding")
	if s.lastStatus != http.StatusNoContent {
		t.Errorf("the PCF was answered %d for a held decision, want 204", s.lastStatus)
	}

	deliverModifyResponse(t, s.sm, craftModifyResponseTransfer(t, []int64{1}, nil))
	s.waitForSend(t, "the held decision, once the radio answered")
	s.waitUntilArmed(t, 2)
}

// The wait for the radio's answer is bounded by one T3591 interval. A radio that never answers
// would otherwise hold every later decision for the session.
func TestARadioThatNeverAnswersStopsHoldingDecisions(t *testing.T) {
	const guard = 300 * time.Millisecond

	s := newDeferralSession(t)
	s.sm.T3591Value = guard
	original := retransmitModificationCommand
	t.Cleanup(func() { retransmitModificationCommand = original })
	retransmitModificationCommand = func(*smf_context.SMContext, func() bool) error { return nil }

	s.notify(t)
	s.waitForSend(t, "the first decision")
	s.sm.SMLock.Lock()
	s.sm.RanAnswerPending = true
	s.sm.SMLock.Unlock()
	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	s.sm.SMLock.Lock()
	s.sm.T3591Value = 16 * time.Second // for the held decision's own timer
	s.sm.SMLock.Unlock()

	s.notify(t)
	s.expectNoSend(t, "a decision arriving while the radio's answer is outstanding")

	s.waitForSend(t, "the held decision, once the wait for the radio lapsed")
	s.waitUntilArmed(t, 2)
}

// A correction after a Command that was retransmitted waits out the interval in which the UE may
// still answer another copy of it, and an answer arriving meanwhile -- a late one to that Command
// -- changes nothing. Taken as the correction's answer, it would commit the correction unanswered.
func TestACorrectionWaitsOutTheCorrectedCommandsCopies(t *testing.T) {
	const interval = 150 * time.Millisecond

	s := newDeferralSession(t)
	s.retransmitOnce(t, interval)

	originalApply := applyModification
	t.Cleanup(func() { applyModification = originalApply })
	corrected := make(chan struct{}, 1)
	applyModification = func(*smf_context.SMContext, *qos.PolicyUpdate) error {
		corrected <- struct{}{}
		return nil
	}

	// The radio refused flow 2, so the UE's completion starts a correction.
	s.sm.SMLock.Lock()
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{flowsUpdate()}
	s.sm.Realign = &smf_context.PendingRealignment{EstablishedQFIs: []int64{1}, RefusedQFIs: []int64{2}}
	s.sm.SMLock.Unlock()
	s.answer(t, nas.MsgTypePDUSessionModificationComplete)

	// Another copy's answer.
	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	s.sm.SMLock.Lock()
	reserved := s.sm.NwModificationPending
	s.sm.SMLock.Unlock()
	if !reserved {
		t.Error("a late answer to the corrected Command ended the correction before it started")
	}

	select {
	case <-corrected:
		t.Fatal("the correction started while the UE could still answer a copy of the Command it corrects")
	case <-time.After(interval / 2):
	}
	select {
	case <-corrected:
	case <-time.After(queuedWorkTimeout):
		t.Fatal("the correction never started")
	}
}

// The correction is queued, and a release can reach the session first. A correction that then
// finds the session released is dropped, and gives back the procedure it reserved: starting it
// would set PfcpModify on a session with no tunnel, and its failure path would set it to Active.
func TestACorrectionForAReleasedSessionIsDropped(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	programmed := make(chan struct{}, 1)
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		programmed <- struct{}{}
		return errors.New("no user plane for a released session")
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("not reached") }

	sm := activeSmContext(10)
	sm.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP("192.168.100.19")}
	sm.SMContextState = smf_context.SmStateInit
	sm.Tunnel = nil
	// Reserved by the UE's completion, before the release ran.
	sm.NwModificationPending = true
	sm.NwModificationUnsent = true

	done := make(chan struct{})
	go func() {
		correct(sm, changingUpdate(), []int64{2})()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(queuedWorkTimeout):
		t.Fatal("the correction did not return")
	}

	select {
	case <-programmed:
		t.Error("the correction was sent to the user plane for a released session")
	default:
	}
	sm.SMLock.Lock()
	defer sm.SMLock.Unlock()
	if sm.SMContextState != smf_context.SmStateInit {
		t.Errorf("state = %s, want Init: a released session must not be moved", sm.SMContextState.String())
	}
	if sm.NwModificationPending || sm.NwModificationUnsent {
		t.Error("the reservation was left standing for a correction that will never run")
	}
}

// When the wait for the radio's answer lapses, the decision held behind the modification starts.
// The radio's answer, arriving after that, must not correct the first modification over the
// second: the lapse dropped what the completion kept for that answer, and with the session no
// longer waiting for the first modification's answer, the late one finds nothing of it to withdraw.
// A correction built from it would replace the second's pending update and stop its T3591.
func TestALateRadioAnswerDoesNotCorrectTheModificationAfterIt(t *testing.T) {
	const guard = 300 * time.Millisecond

	s := newDeferralSession(t)
	s.sm.T3591Value = guard
	originalRetransmit := retransmitModificationCommand
	t.Cleanup(func() { retransmitModificationCommand = originalRetransmit })
	retransmitModificationCommand = func(*smf_context.SMContext, func() bool) error { return nil }
	s.startAndHold(t)

	// The first modification carries flows, so a correction for it would have something to
	// withdraw, and the radio has not answered it yet.
	s.sm.SMLock.Lock()
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{flowsUpdate()}
	s.sm.RanAnswerPending = true
	s.sm.SMLock.Unlock()

	originalApply := applyModification
	t.Cleanup(func() { applyModification = originalApply })
	var corrections atomic.Int32
	applyModification = func(*smf_context.SMContext, *qos.PolicyUpdate) error {
		corrections.Add(1)
		return nil
	}

	s.answer(t, nas.MsgTypePDUSessionModificationComplete)
	s.sm.SMLock.Lock()
	s.sm.T3591Value = 16 * time.Second // for the held decision's own timer
	s.sm.SMLock.Unlock()
	s.waitForSend(t, "the held decision, once the wait for the radio lapsed")
	s.waitUntilArmed(t, 2)

	// The second modification's radio has not answered yet either, so an answer arriving now is
	// taken as one this session is waiting for.
	s.sm.SMLock.Lock()
	second, pending, gen := s.sm.T3591, s.sm.SmPolicyUpdates[0], s.sm.NwModificationGen
	s.sm.RanAnswerPending = true
	s.sm.SMLock.Unlock()

	// Everything the late answer queues for the session is waited for, so that a correction it
	// started -- realignment and correction both run as session tasks -- has run before the count
	// is read. A task queued by a task is counted before the one queuing it is done.
	var tasks sync.WaitGroup
	originalQueue := queueSessionTask
	t.Cleanup(func() { queueSessionTask = originalQueue })
	queueSessionTask = func(sm *smf_context.SMContext, task func()) {
		tasks.Add(1)
		originalQueue(sm, func() {
			defer tasks.Done()
			task()
		})
	}

	// The first modification's answer, refusing one of its flows, arrives late.
	deliverModifyResponse(t, s.sm, craftModifyResponseTransfer(t, []int64{1}, []int64{2}))
	tasks.Wait()

	if got := corrections.Load(); got != 0 {
		t.Errorf("%d corrections were started for the first modification after the second had begun", got)
	}

	s.sm.SMLock.Lock()
	defer s.sm.SMLock.Unlock()
	// Set when a correction is committed to, before it is queued -- or held for a quiet interval,
	// which tasks.Wait would not see.
	if s.sm.NwModificationGen != gen {
		t.Errorf("modifications started = %d after the late answer, want %d: a correction was committed to", s.sm.NwModificationGen, gen)
	}
	if s.sm.T3591 != second {
		t.Error("the second modification's T3591 was replaced")
	}
	if len(s.sm.SmPolicyUpdates) != 1 || s.sm.SmPolicyUpdates[0] != pending {
		t.Error("the second modification's pending update was replaced")
	}
}
