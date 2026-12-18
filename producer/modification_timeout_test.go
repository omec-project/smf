// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
	"go.uber.org/zap"
)

// A modification the user plane never answered releases the session, and it has to do so in the
// release state. The deletion answers that release waits on -- a response, or the timeout of a
// deletion the user plane does not answer either -- are delivered only to a session in
// SmStatePfcpRelease. The branch moved the session to SmStatePfcpModify instead, so every one was
// withheld and the release waited for good. That was unreachable only while a modification
// timeout could not find its session.
//
// The tunnel is absent so the release sends nothing, and its answer is already waiting: what this
// pins is the state the release is carried out in, which the deletion tests in pfcp/message show is
// the one state a failed deletion answers.
func TestAModificationTimeoutReleasesTheSessionInTheReleaseState(t *testing.T) {
	smContext := &smf_context.SMContext{
		Supi:                     "imsi-208930000000047",
		PDUSessionID:             8,
		SMContextState:           smf_context.SmStatePfcpModify,
		SubCtxLog:                zap.NewNop().Sugar(),
		SubPduSessLog:            zap.NewNop().Sugar(),
		SubPfcpLog:               zap.NewNop().Sugar(),
		PDUAddress:               &smf_context.UeIpAddr{Ip: net.ParseIP("10.1.0.11")},
		SBIPFCPCommunicationChan: make(chan smf_context.PFCPSessionResponseStatus, 1),
	}
	// The release's Command then goes through the N1N2 transfer, under T3592; neither reaches an AMF.
	original := retransmitReleaseCommand
	t.Cleanup(func() { retransmitReleaseCommand = original })
	sent := make(chan bool, 1)
	armedDuringSend := false
	retransmitReleaseCommand = func(s *smf_context.SMContext, stillCurrent func() bool, _ time.Duration) error {
		s.SMLock.Lock()
		defer s.SMLock.Unlock()
		armedDuringSend = s.T3592 != nil
		sent <- stillCurrent()
		return nil
	}
	t.Cleanup(func() {
		smContext.SMLock.Lock()
		timer := smContext.T3592
		smContext.T3592 = nil
		smContext.SMLock.Unlock()
		if timer != nil {
			timer.Stop()
		}
	})

	// The deletion's answer is delivered only while the session is in SmStatePfcpRelease, as the PFCP
	// response handlers deliver it. A release carried out in any other state never gets it.
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for smContext.CurrentState() != smf_context.SmStatePfcpRelease {
			if time.Now().After(deadline) {
				return
			}
			time.Sleep(time.Millisecond)
		}
		smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseSuccess
	}()

	done := make(chan struct{})

	go func() {
		defer close(done)

		HandlePFCPResponse(smContext, smf_context.SessionUpdateTimeout)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the release after a modification timeout did not finish: it was not carried out in SmStatePfcpRelease, the one state a deletion answers")
	}

	// Once the deletion is done, the session waits for the UE's answer to the Command, where its
	// Release Complete is handled.
	if got := smContext.CurrentState(); got != smf_context.SmStateInActivePending {
		t.Errorf("after the release, state = %s, want SmStateInActivePending", got)
	}
	if !smContext.NwReleasePending || smContext.ReleasePti != smf_context.PTI {
		t.Errorf("release pending %v with PTI %d; want the network's own release pending with PTI %d",
			smContext.NwReleasePending, smContext.ReleasePti, smf_context.PTI)
	}
	// The answer to the AMF's failure notification reaches no UE, so the Command goes by transfer.
	select {
	case current := <-sent:
		if !current {
			t.Error("the Command was dropped as belonging to an ended release")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Release Command was not sent through the N1N2 transfer")
	}
	// T3592 starts once the first send has returned, so that the AMF's delay is not taken from the
	// UE's interval.
	deadline := time.Now().Add(5 * time.Second)
	for {
		smContext.SMLock.Lock()
		armed, during := smContext.T3592 != nil, armedDuringSend
		smContext.SMLock.Unlock()
		if during {
			t.Fatal("T3592 was running while the first Command was still being sent")
		}
		if armed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("T3592 was not started after the first Command was sent")
		}
		time.Sleep(time.Millisecond)
	}
}

// A modification the UE asked for whose request was never written is answered as an unanswered one
// was before the two were told apart: the session is released.
func TestAModificationNeverWrittenIsAnsweredAsAnUnansweredOne(t *testing.T) {
	smContext := &smf_context.SMContext{
		Supi:                     "imsi-208930000000048",
		PDUSessionID:             8,
		SMContextState:           smf_context.SmStatePfcpModify,
		SubCtxLog:                zap.NewNop().Sugar(),
		SubPduSessLog:            zap.NewNop().Sugar(),
		SubPfcpLog:               zap.NewNop().Sugar(),
		PDUAddress:               &smf_context.UeIpAddr{Ip: net.ParseIP("10.1.0.12")},
		SBIPFCPCommunicationChan: make(chan smf_context.PFCPSessionResponseStatus, 1),
	}
	// The release's Command goes through the N1N2 transfer, under T3592, as in the test above. The
	// timer starts once the Command's send returns, after the handler; it is stopped here, so that
	// its expiries do not run into later tests.
	original := retransmitReleaseCommand
	t.Cleanup(func() { retransmitReleaseCommand = original })
	retransmitReleaseCommand = func(*smf_context.SMContext, func() bool, time.Duration) error { return nil }
	t.Cleanup(func() {
		deadline := time.Now().Add(2 * time.Second)
		for {
			smContext.SMLock.Lock()
			timer := smContext.T3592
			smContext.T3592 = nil
			smContext.SMLock.Unlock()
			if timer != nil {
				timer.Stop()
				return
			}
			if time.Now().After(deadline) {
				t.Error("T3592 was not started for the release")
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseSuccess

	done := make(chan int)
	go func() { done <- HandlePFCPResponse(smContext, smf_context.SessionUpdateNotSent).Status }()

	select {
	case status := <-done:
		if status != http.StatusGatewayTimeout {
			t.Errorf("answered %d, want %d as for an unanswered modification", status, http.StatusGatewayTimeout)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the release after a modification never written did not finish")
	}
}

// sessionTheUserPlaneAnswers is an active session whose modification goes out and is answered
// with the given verdict. The send is replaced for the test and reports success, and the verdict is
// already on the session's channel, where the response handler or the send-error handler puts it:
// that the timeout gets there is what the tests in pfcp/message pin. So the handler under test
// reads a real answer, rather than failing before it sends.
func sessionTheUserPlaneAnswers(t *testing.T, verdict smf_context.PFCPSessionResponseStatus) *smf_context.SMContext {
	t.Helper()

	send := sendModificationRequest
	sendModificationRequest = func(smf_context.NodeID, *smf_context.SMContext, []*smf_context.PDR, []*smf_context.FAR,
		[]*smf_context.BAR, []*smf_context.QER, []*smf_context.URR, []*smf_context.PDR, []*smf_context.FAR, []*smf_context.QER,
		[]*smf_context.URR, uint16,
	) error {
		return nil
	}
	t.Cleanup(func() { sendModificationRequest = send })

	node := smf_context.NewDataPathNode()
	node.UPF = &smf_context.UPF{NodeID: *smf_context.NewNodeID("127.0.0.1")}
	// A downlink rule, so the UE-initiated modification below has a user plane to wait on.
	node.DownLinkTunnel.PDR["default"] = &smf_context.PDR{FAR: &smf_context.FAR{}}

	path := smf_context.NewDataPath()
	path.IsDefaultPath = true
	// Activated, as an active session's default path is: the deactivation updates only the
	// downlink FARs of activated paths.
	path.Activated = true
	path.FirstDPNode = node

	smContext := smf_context.NewSMContext(fmt.Sprintf("imsi-20893000008%04d", time.Now().UnixNano()%10000), 5)
	smContext.Tunnel = smf_context.NewUPTunnel()
	smContext.Tunnel.DataPathPool[1] = path
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP("10.1.0.12")}
	smContext.SMContextState = smf_context.SmStateActive
	smContext.SBIPFCPCommunicationChan <- verdict
	// The UE-initiated path answers a failure with a Release Command, which starts T3592.
	t.Cleanup(func() {
		smContext.SMLock.Lock()
		smContext.StopT3592()
		smContext.SMLock.Unlock()
	})

	return smContext
}

// awaitHandler runs one of the handlers under test and fails if it does not return.
func awaitHandler(t *testing.T, handle func()) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)
		handle()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler did not return after the user plane's answer")
	}
}

// The two answers that end a modification without applying it: the user plane refusing it, and
// the timeout of one it never answered.
var failedModificationVerdicts = []smf_context.PFCPSessionResponseStatus{
	smf_context.SessionUpdateFailed,
	smf_context.SessionUpdateTimeout,
}

// A policy update the user plane refused or never answered leaves the session usable. The handler
// moves it into SmStatePfcpModify before sending and returns an error on either answer, and the
// FSM applies no state on an error -- so it stayed in the one state with no FSM handlers, and
// every later event on it was refused as unhandled.
func TestAPolicyUpdateTheUserPlaneDidNotApplyLeavesTheSessionActive(t *testing.T) {
	for _, verdict := range failedModificationVerdicts {
		t.Run(verdict.String(), func(t *testing.T) {
			smContext := sessionTheUserPlaneAnswers(t, verdict)

			// The send records the user plane it waits on, as the real one does for an active path
			// (BuildPfcpParam resets the map first). An entry left behind is waited on by the next
			// modification, which would then wait for an answer to this one.
			sendModificationRequest = func(smf_context.NodeID, *smf_context.SMContext, []*smf_context.PDR, []*smf_context.FAR,
				[]*smf_context.BAR, []*smf_context.QER, []*smf_context.URR, []*smf_context.PDR, []*smf_context.FAR, []*smf_context.QER,
				[]*smf_context.URR, uint16,
			) error {
				smContext.PendingUPF["127.0.0.1"] = true
				return nil
			}

			txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: changingDecision()}, Ctxt: smContext}

			awaitHandler(t, func() {
				if err := HandleSMPolicyUpdateNotify(txn); err == nil {
					t.Error("a policy update the user plane did not apply was reported as applied")
				}
			})

			if len(smContext.SBIPFCPCommunicationChan) != 0 {
				t.Fatal("the answer was never read: the test did not reach the path it is about")
			}

			if got := smContext.SMContextState; got != smf_context.SmStateActive {
				t.Errorf("state = %s, want SmStateActive: no FSM handler accepts an event in any other state this can leave", got)
			}

			if len(smContext.PendingUPF) != 0 {
				t.Errorf("pending user planes = %v after the modification ended; the next one would wait for an answer to this", smContext.PendingUPF)
			}
		})
	}
}

// And the same for a modification the UE's own update asked for, here the user plane connection
// going inactive. There it matters twice over: the error answer carries a PDU Session Release
// Command, and the UE's Release Complete arrives as an update, which only SmStateActive handles --
// so a session left in SmStatePfcpModify could not even complete the release the SMF asked for.
func TestAUeUpdateTheUserPlaneDidNotApplyLeavesTheSessionActive(t *testing.T) {
	for _, verdict := range failedModificationVerdicts {
		t.Run(verdict.String(), func(t *testing.T) {
			smContext := sessionTheUserPlaneAnswers(t, verdict)

			request := models.UpdateSmContextRequest{}
			data := models.NewSmContextUpdateData()
			data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
			request.SetJsonData(*data)

			txn := &transaction.Transaction{Req: request, Ctxt: smContext}

			awaitHandler(t, func() {
				if err := HandlePDUSessionSMContextUpdate(txn); err != nil {
					t.Errorf("the update was not answered: %v", err)
				}
			})

			if len(smContext.SBIPFCPCommunicationChan) != 0 {
				t.Fatal("the answer was never read: the test did not reach the path it is about")
			}

			if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusServiceUnavailable {
				t.Fatalf("answer = %+v, want the modification-failure answer", txn.Rsp)
			}

			if got := smContext.SMContextState; got != smf_context.SmStateActive {
				t.Errorf("state = %s, want SmStateActive: the release this answers with cannot complete in any other state", got)
			}

			if len(smContext.PendingUPF) != 0 {
				t.Errorf("pending user planes = %v after the modification ended; the next one would wait for an answer to this", smContext.PendingUPF)
			}
		})
	}
}

// The modification this package sends and then waits for is sent as awaited. The tests above
// replace the send, so this is what pins the real one: sent as unawaited, its native timeout
// answers nothing, and the wait these fixes end would be back.
func TestTheWaitedForModificationIsSentAsAwaited(t *testing.T) {
	got := reflect.ValueOf(sendModificationRequest).Pointer()
	want := reflect.ValueOf(pfcp_message.SendAwaitedPfcpSessionModificationRequest).Pointer()

	if got != want {
		t.Error("SendPfcpSessionModifyReq sends through something other than SendAwaitedPfcpSessionModificationRequest")
	}
}
