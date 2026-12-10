// Copyright 2024 Canonical Ltd.
//
// SPDX-License-Identifier: Apache-2.0

package message_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/lisequence"
	"github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	pfcp_message "github.com/wmnsk/go-pfcp/message"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

var initTestSmfConfigOnce sync.Once

func initTestSmfConfig() {
	initTestSmfConfigOnce.Do(func() {
		factory.SmfConfig = factory.Config{
			Configuration: &factory.Configuration{
				KafkaInfo: factory.KafkaInfo{
					EnableKafka: new(false),
				},
				EnableUpfAdapter: false,
			},
		}
	})
}

func setTestServer(t *testing.T, server *udp.PfcpServer) {
	t.Helper()
	originalServer := udp.GetServer()
	udp.SetServer(server)
	t.Cleanup(func() {
		udp.SetServer(originalServer)
	})
}

func TestSendPfcpAssociationSetupRequest(t *testing.T) {
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP("127.0.0.1").To4(),
	}
	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8801,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendPfcpAssociationSetupRequest(upNodeID, 8801)
	if err != nil {
		t.Errorf("error sending PFCP Association Setup Request: %v", err)
	}
}

func TestSendPfcpAssociationSetupResponse(t *testing.T) {
	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8802,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP("127.0.0.1").To4(),
	}

	err = message.SendPfcpAssociationSetupResponse(upNodeID, ie.CauseRequestAccepted, 8802)
	if err != nil {
		t.Errorf("error sending PFCP Association Setup Response: %v", err)
	}
}

// When the User Plane Node exists in the stored context, then the PFCP Session Establishment Request is sent
func TestSendPfcpSessionEstablishmentRequestUpNodeExists(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}
	config := zap.NewProductionConfig()
	log, err := config.Build()
	if err != nil {
		panic(err)
	}
	mockLog := log.Sugar()
	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			upNodeIDStr: {
				NodeID: upNodeID,
			},
		},
		SubPduSessLog: mockLog,
		SubPfcpLog:    mockLog,
	}

	pdrList := []*context.PDR{}
	farList := []*context.FAR{}
	barList := []*context.BAR{}
	qerList := []*context.QER{}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8803,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upNodeIDStr, pdrList, farList, barList, qerList, 8803)
	if err != nil {
		t.Errorf("error sending PFCP Session Establishment Request: %v", err)
	}
}

// Given the User Plane Node does not exist in the stored context, then the PFCP Session Establishment Request is not sent
func TestSendPfcpSessionEstablishmentRequestUpNodeDoesNotExist(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}
	smContext := &context.SMContext{}

	pdrList := []*context.PDR{}
	farList := []*context.FAR{}
	barList := []*context.BAR{}
	qerList := []*context.QER{}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8804,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upNodeIDStr, pdrList, farList, barList, qerList, 8804)
	if err == nil {
		t.Errorf("expected error sending PFCP Session Establishment Request")
	}
}

func TestSendPfcpSessionModificationRequest(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}
	config := zap.NewProductionConfig()
	log, err := config.Build()
	if err != nil {
		panic(err)
	}
	mockLog := log.Sugar()
	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			upNodeIDStr: {
				NodeID: upNodeID,
			},
		},
		SubPduSessLog: mockLog,
		SubPfcpLog:    mockLog,
	}

	pdrList := []*context.PDR{}
	farList := []*context.FAR{}
	barList := []*context.BAR{}
	qerList := []*context.QER{}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8806,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendPfcpSessionModificationRequest(upNodeID, smContext, pdrList, farList, barList, qerList, nil, nil, nil, 8806)
	if err != nil {
		t.Errorf("error sending PFCP Session Modification Request: %v", err)
	}
}

func TestSendPfcpSessionDeletionRequest(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}
	config := zap.NewProductionConfig()
	log, err := config.Build()
	if err != nil {
		panic(err)
	}
	mockLog := log.Sugar()
	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			upNodeIDStr: {
				NodeID: upNodeID,
			},
		},
		SubPduSessLog: mockLog,
		SubPfcpLog:    mockLog,
	}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8807,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendPfcpSessionDeletionRequest(upNodeID, smContext, 8807)
	if err != nil {
		t.Errorf("error sending PFCP Session Deletion Request: %v", err)
	}
}

func TestSendPfcpSessionReportResponse(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	remoteAddr := &net.UDPAddr{
		IP:   net.ParseIP(upNodeIDStr),
		Port: 8808,
	}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8808,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	flags := context.PFCPSRRspFlags{}
	err = message.SendPfcpSessionReportResponse(remoteAddr, ie.CauseRequestAccepted, flags, 1, 1)
	if err != nil {
		t.Errorf("error sending PFCP Session Report Response: %v", err)
	}
}

func TestSendHeartbeatRequest(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	initTestSmfConfig()
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8809,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendHeartbeatRequest(upNodeID, 8809)
	if err != nil {
		t.Errorf("error sending Heartbeat Request: %v", err)
	}
}

func TestSendHeartbeatResponse(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"
	remoteAddr := &net.UDPAddr{
		IP:   net.ParseIP(upNodeIDStr),
		Port: 7001,
	}

	localAddress := &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 8810,
	}

	conn, err := net.ListenUDP("udp", localAddress)
	if err != nil {
		t.Fatalf("error listening on UDP: %v", err)
	}

	defer func() {
		if err = conn.Close(); err != nil {
			t.Logf("error closing connection: %v", err)
		}
	}()

	setTestServer(t, &udp.PfcpServer{
		Conn: conn,
	})

	err = message.SendHeartbeatResponse(remoteAddr, 1)
	if err != nil {
		t.Errorf("error sending Heartbeat Response: %v", err)
	}
}

func JsonBodyToPfcpHeartbeatReq(body []byte) pfcp_message.HeartbeatRequest {
	heartbeatRequest, err := pfcp_message.ParseHeartbeatRequest(body)
	if err != nil {
		panic(fmt.Sprintf("error parsing JSON: %v", err))
	}
	return *heartbeatRequest
}

func TestSendPfcpMsgToAdapter(t *testing.T) {
	timestamp := time.Now()
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected method %s, got %s", http.MethodPost, r.Method)
			return
		}

		// Validate request body
		reqBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("could not read request body: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}

		var udpPodMsg message.UdpPodPfcpMsg
		err = json.Unmarshal(reqBody, &udpPodMsg)
		if err != nil {
			t.Fatalf("error unmarshalling JSON: %v", err)
			return
		}

		heartbeatRequest := JsonBodyToPfcpHeartbeatReq(udpPodMsg.Msg.Body)
		if heartbeatRequest.RecoveryTimeStamp == nil {
			t.Fatalf("expected RecoveryTimeStamp, got nil")
			return
		}

		receivedTimestamp, err := heartbeatRequest.RecoveryTimeStamp.RecoveryTimeStamp()
		if err != nil {
			t.Fatalf("error getting RecoveryTimeStamp: %v", err)
			return
		}
		if timestamp.Truncate(1*time.Second) != receivedTimestamp.Truncate(1*time.Second) {
			t.Fatalf("expected timestamp %v, got %v", timestamp, receivedTimestamp)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer testServer.Close()

	upNodeID := context.NewNodeID("testNodeID")
	msg := pfcp_message.NewHeartbeatRequest(
		1,
		ie.NewRecoveryTimeStamp(timestamp),
		nil,
	)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	rsp, err := message.SendPfcpMsgToAdapter(*upNodeID, msg, addr, nil, testServer.URL)
	if err != nil {
		t.Fatalf("error sending PFCP message to adapter: %v", err)
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != http.StatusOK {
		t.Errorf("HTTP status code mismatch. got = %d, want = %d", rsp.StatusCode, http.StatusOK)
	}
}

// unansweredUserPlane stands up the SMF's PFCP socket and a session on a user plane that never
// answers: requests are sent to the socket itself, which nothing reads, so every one times out.
// The retry timing is shortened so the timeout arrives in milliseconds rather than nine seconds.
func unansweredUserPlane(t *testing.T, state context.SMContextState) (context.NodeID, *context.SMContext, uint16) {
	t.Helper()

	initTestSmfConfig()

	udp.SetRetryTimingForTest(1, 50*time.Millisecond, 50*time.Millisecond)
	t.Cleanup(func() {
		udp.SetRetryTimingForTest(udp.NumOfResend,
			udp.ResendRequestTimeOutPeriod*time.Second, udp.ResendResponseTimeOutPeriod*time.Second)
	})

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	setTestServer(t, &udp.PfcpServer{Conn: conn})

	upNodeID := context.NewNodeID("127.0.0.1")
	upf := &context.UPF{NodeID: *upNodeID}

	smContext := context.NewSMContext(fmt.Sprintf("imsi-20893000009%04d", time.Now().UnixNano()%10000), 5)
	smContext.AllocateLocalSEIDForDataPath(&context.DataPath{FirstDPNode: &context.DataPathNode{UPF: upf}})

	pfcpContext := smContext.PFCPContext["127.0.0.1"]
	if pfcpContext == nil || pfcpContext.LocalSEID == 0 {
		t.Fatal("no local SEID was allocated for the fixture session")
	}

	// The user plane's SEID, which these requests carry in their header. Chosen to name no session,
	// so a lookup by the header finds nothing -- which is what it did in production.
	pfcpContext.RemoteSEID = 0xdead0000 + pfcpContext.LocalSEID

	smContext.SMContextState = state

	return *upNodeID, smContext, uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// awaitVerdict reports what arrives on the session's channel within the timeout.
func awaitVerdict(smContext *context.SMContext) (context.PFCPSessionResponseStatus, bool) {
	select {
	case verdict := <-smContext.SBIPFCPCommunicationChan:
		return verdict, true
	case <-time.After(2 * time.Second):
		return 0, false
	}
}

// A modification the user plane never answers has to answer the exchange waiting for it. The UDP
// layer reports the timeout with only the message, the message carries the user plane's SEID, and
// the session was looked up by it -- so the handler found nothing and the modification waited on
// its channel for good, holding the session's lock in the caller that does.
func TestAModificationTheUserPlaneNeverAnswersAnswersItsWaiter(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStatePfcpModify)

	if err := message.SendAwaitedPfcpSessionModificationRequest(upNodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	verdict, arrived := awaitVerdict(smContext)
	if !arrived {
		t.Fatal("the modification timed out and nothing answered the exchange waiting for it")
	}

	if verdict != context.SessionUpdateTimeout {
		t.Errorf("verdict = %v, want SessionUpdateTimeout", verdict)
	}
}

// And a deletion likewise: a release the user plane never confirms still ends, as a refused one
// does, or the session is never released.
func TestADeletionTheUserPlaneNeverAnswersAnswersItsWaiter(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStatePfcpRelease)

	if err := message.SendPfcpSessionDeletionRequest(upNodeID, smContext, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	verdict, arrived := awaitVerdict(smContext)
	if !arrived {
		t.Fatal("the deletion timed out and nothing answered the release waiting for it")
	}

	if verdict != context.SessionReleaseSuccess {
		t.Errorf("verdict = %v, want SessionReleaseSuccess", verdict)
	}
}

// Only an exchange that is waiting is answered. Modifications are sent that nobody waits for, and a
// verdict written for one of those is read by the next unrelated exchange on the session as its
// own -- which the handler could not do before only because it could not find the session.
func TestATimeoutNobodyIsWaitingForLeavesNothingBehind(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStateActive)

	if err := message.SendAwaitedPfcpSessionModificationRequest(upNodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	if verdict, arrived := awaitVerdict(smContext); arrived {
		t.Errorf("%v was left on the channel of a session nothing was waiting on", verdict)
	}
}

// A revert is waited on whatever the session's state, so its timeout is answered whatever the state
// too. The revert is sent in the state the session is in and leaves it alone; a transaction's
// trailing state write can change it before the user plane has answered, and the response handlers
// deliver a revert's answer by RevertOwed for that reason. A timeout read only the state: it was
// dropped, the revert waited on its channel for good, and nothing queued for the session ran again.
func TestARevertTheUserPlaneNeverAnswersAnswersItsWaiterInAnyState(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStateActive)
	smContext.RevertOwed.Store(true)

	if err := message.SendAwaitedPfcpSessionModificationRequest(upNodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	verdict, arrived := awaitVerdict(smContext)
	if !arrived {
		t.Fatal("the revert timed out and nothing answered it, because the session had left SmStatePfcpModify")
	}

	if verdict != context.SessionUpdateTimeout {
		t.Errorf("verdict = %v, want SessionUpdateTimeout", verdict)
	}
}

// Nor is a modification its sender does not wait on answered, even while the session waits on
// another one. Restoration reissues rules to every user plane of a session without waiting, and a
// policy update can be holding the session in SmStatePfcpModify at the time: taking that state to
// mean "this request is awaited" handed the policy update the timeout of restoration's request.
func TestAnUnawaitedModificationDoesNotAnswerAnotherExchange(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStatePfcpModify)

	if err := message.SendPfcpSessionModificationRequest(upNodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	if verdict, arrived := awaitVerdict(smContext); arrived {
		t.Errorf("%v from a request nobody awaited was handed to the exchange waiting on the session", verdict)
	}
}

// A send that fails before it creates a transaction has nothing left to answer the caller: the
// timeout that ends SendPfcpSessionModifyReq's wait on SBIPFCPCommunicationChan is raised by that
// transaction. Reporting the failure is what lets the caller stop waiting; logging it and
// returning nil left the caller waiting for a response that could not arrive.
func TestSendPfcpSessionModificationRequestReportsASendThatDidNotHappen(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"

	initTestSmfConfig()

	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}

	log, err := zap.NewProductionConfig().Build()
	if err != nil {
		t.Fatalf("building a logger: %v", err)
	}

	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			upNodeIDStr: {NodeID: upNodeID},
		},
		SubPduSessLog: log.Sugar(),
		SubPfcpLog:    log.Sugar(),
	}

	// No server, so udp.SendPfcp refuses before any transaction exists.
	setTestServer(t, nil)

	if err := message.SendPfcpSessionModificationRequest(upNodeID, smContext,
		nil, nil, nil, nil, nil, nil, nil, 8806); err == nil {
		t.Error("a modification the UDP layer refused was reported as sent; the caller waits for an answer to it")
	}
}

// A modification that never left the SMF has to leave its rules as it found them. The builder
// marks every rule it is handed as applied while it builds, so a send that then failed left the
// session believing the user plane held rules it had never received -- a removal recorded as done,
// an update recorded as applied -- and the next modification, which sends only rules not yet
// applied, skipped them for good.
//
// Removal and update states are used because they build without a full rule behind them, and
// because they are the cases where the damage is quietest: nothing is missing from the SMF's view.
func TestAModificationThatNeverWentOutLeavesItsRulesAsTheyWere(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"

	initTestSmfConfig()

	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}

	log, err := zap.NewProductionConfig().Build()
	if err != nil {
		t.Fatalf("building a logger: %v", err)
	}

	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			upNodeIDStr: {NodeID: upNodeID, LocalSEID: 11, RemoteSEID: 12},
		},
		SubPduSessLog: log.Sugar(),
		SubPfcpLog:    log.Sugar(),
	}

	// No server, so udp.SendPfcp refuses after the request has been built.
	setTestServer(t, nil)

	pdr := &context.PDR{PDRID: 1, State: context.RULE_REMOVE}
	far := &context.FAR{FARID: 1, State: context.RULE_REMOVE}
	qer := &context.QER{QERID: 1, State: context.RULE_UPDATE}

	err = message.SendPfcpSessionModificationRequest(upNodeID, smContext,
		[]*context.PDR{pdr}, []*context.FAR{far}, nil, []*context.QER{qer}, nil, nil, nil, 8806)
	if err == nil {
		t.Fatal("a modification the socket refused was reported as sent")
	}

	if pdr.State != context.RULE_REMOVE || far.State != context.RULE_REMOVE || qer.State != context.RULE_UPDATE {
		t.Errorf("rule states after a request that never went out: PDR %v, FAR %v, QER %v; want them as they were",
			pdr.State, far.State, qer.State)
	}
}

// An LI modification that never reaches the user plane is handed to LI as unanswered, in native and
// in adapter mode alike, so it takes the retry and the warrant-scoped report an unanswered one
// takes. Before, it was taken back and the caller sent one element-level report naming no warrant:
// no retry, and nothing a LIPF could attribute, while the element held the duplication as applied.
//
// Its record goes with it, so the sweep does not hand it over a second time, and its FAR is left as
// the build left it: LI's re-send re-marks the FARs the build cleared, and one put back to
// RULE_UPDATE would be skipped by that re-send, which would then send nothing.
func TestAnLIModificationThatNeverWentOutIsHandedToLIAsUnanswered(t *testing.T) {
	const upNodeIDStr = "127.0.0.1"

	initTestSmfConfig()

	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}

	log, err := zap.NewProductionConfig().Build()
	if err != nil {
		t.Fatalf("building a logger: %v", err)
	}

	for _, mode := range []struct {
		name    string
		adapter bool
		rt      http.RoundTripper
	}{
		{name: "native, the socket refuses"},
		{name: "adapter, the POST fails", adapter: true, rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("adapter unreachable")
		})},
		{name: "adapter, the adapter refuses", adapter: true, rt: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusInternalServerError, Status: "500 Internal Server Error",
				Body: io.NopCloser(strings.NewReader("")), Request: r,
			}, nil
		})},
	} {
		t.Run(mode.name, func(t *testing.T) {
			smContext := &context.SMContext{
				PFCPContext: map[string]*context.PFCPSessionContext{
					upNodeIDStr: {NodeID: upNodeID, LocalSEID: 21, RemoteSEID: 22},
				},
				SubPduSessLog: log.Sugar(),
				SubPfcpLog:    log.Sugar(),
			}
			// No server, so udp.SendPfcp refuses after the request has been built.
			setTestServer(t, nil)
			if mode.adapter {
				factory.SmfConfig.Configuration.EnableUpfAdapter = true
				prevRT := http.DefaultTransport
				http.DefaultTransport = mode.rt
				t.Cleanup(func() {
					factory.SmfConfig.Configuration.EnableUpfAdapter = false
					http.DefaultTransport = prevRT
				})
			}

			var handed []lisequence.Request
			prev := message.LIModificationAnswered
			message.LIModificationAnswered = func(req lisequence.Request, cause uint8, answered bool) {
				if answered || cause != 0 {
					t.Errorf("handed over as answered (cause %d, answered %v)", cause, answered)
				}
				handed = append(handed, req)
			}
			t.Cleanup(func() { message.LIModificationAnswered = prev })

			// The count is global, and the send's Mark prunes records left by earlier tests once
			// they are old enough, which under -count would mask the record this test looks for. A
			// sweep prunes now, and Mark does not prune again within a second of it.
			lisequence.Expired()
			before := lisequence.Outstanding()
			far := &context.FAR{FARID: 1, State: context.RULE_UPDATE, ApplyAction: context.ApplyAction{Forw: true, Dupl: true}}

			if err := message.SendPfcpSessionModificationRequestForLI(upNodeID, smContext, []*context.FAR{far}, 8806); err != nil {
				t.Errorf("a modification handed to LI was also returned as failed: %v", err)
			}
			if len(handed) != 1 || handed[0].SEID != 21 || handed[0].NodeID != upNodeIDStr || !handed[0].Duplicating {
				t.Errorf("LI was handed %+v, want the one request for SEID 21 at %s, duplicating", handed, upNodeIDStr)
			}
			if after := lisequence.Outstanding(); after != before {
				t.Errorf("LI modifications awaiting an answer went from %d to %d; the sweep would hand it "+
					"over again", before, after)
			}
			if far.State == context.RULE_UPDATE {
				t.Error("the FAR was put back to RULE_UPDATE, so LI's re-send would carry nothing")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// pendingRequestsFor counts the bookkeeping entries naming this user plane.
func pendingRequestsFor(nodeID context.NodeID) int {
	message.PfcpTxnLock.Lock()
	defer message.PfcpTxnLock.Unlock()

	n := 0

	for _, pending := range message.PfcpTxns {
		if pending != nil && pending.ResolveNodeIdToIp().Equal(nodeID.ResolveNodeIdToIp()) {
			n++
		}
	}

	return n
}

// An establishment or deletion that never left the SMF takes back the bookkeeping entry it made
// for its response. There will be no response, so nothing else removes it, and each failed send
// -- one per attempt for as long as the PFCP server is down -- added one more. The modification
// path already did this.
func TestARequestThatNeverWentOutLeavesNoPendingEntry(t *testing.T) {
	initTestSmfConfig()

	// A user plane no other test names, so the count below is this test's alone.
	upNodeID := *context.NewNodeID("127.0.0.78")

	log, err := zap.NewProductionConfig().Build()
	if err != nil {
		t.Fatalf("building a logger: %v", err)
	}

	smContext := &context.SMContext{
		PFCPContext: map[string]*context.PFCPSessionContext{
			"127.0.0.78": {NodeID: upNodeID, LocalSEID: 21, RemoteSEID: 22},
		},
		SubPduSessLog: log.Sugar(),
		SubPfcpLog:    log.Sugar(),
	}

	// No server, so udp.SendPfcp refuses after the entry has been made.
	setTestServer(t, nil)

	if err := message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upNodeID.ResolveNodeIdToIp().String(),
		nil, nil, nil, nil, 8808); err == nil {
		t.Fatal("an establishment the socket refused was reported as sent")
	}

	if n := pendingRequestsFor(upNodeID); n != 0 {
		t.Errorf("%d pending entries after a failed establishment, want 0", n)
	}

	if err := message.SendPfcpSessionDeletionRequest(upNodeID, smContext, 8808); err == nil {
		t.Fatal("a deletion the socket refused was reported as sent")
	}

	if n := pendingRequestsFor(upNodeID); n != 0 {
		t.Errorf("%d pending entries after a failed deletion, want 0", n)
	}

	// Association setup took the entry it made back only on the heartbeat and session paths; a failed
	// association attempt leaked one entry per try. It must take its own entry back too.
	if err := message.SendPfcpAssociationSetupRequest(upNodeID, 8808); err == nil {
		t.Fatal("an association setup the socket refused was reported as sent")
	}

	if n := pendingRequestsFor(upNodeID); n != 0 {
		t.Errorf("%d pending entries after a failed association setup, want 0", n)
	}
}

// An establishment that goes out but the user plane never answers takes back its bookkeeping entry
// too. TestARequestThatNeverWentOutLeavesNoPendingEntry covers the synchronous refusal, where the
// send never left the SMF; this covers the send that did leave and then timed out. That timeout is
// reported asynchronously, by establishmentSendErrorHandler, after the UDP transaction is already
// gone -- so no response will ever arrive to consume the seq->NodeID entry. Each unanswered
// establishment to an unreachable user plane leaked one until the handler took it back itself.
func TestAnEstablishmentTheUserPlaneNeverAnswersLeavesNoPendingEntry(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStatePfcpCreatePending)

	before := pendingRequestsFor(upNodeID)

	if err := message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upNodeID.ResolveNodeIdToIp().String(),
		nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for pendingRequestsFor(upNodeID) != before {
		if time.Now().After(deadline) {
			t.Fatalf("%d pending entries remain after an unanswered establishment, want %d",
				pendingRequestsFor(upNodeID), before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Taking the bookkeeping entry back is only half of what a tracked establishment's asynchronous
// timeout owes a create. The create FSM blocks on SBIPFCPCommunicationChan for one aggregate
// verdict, so a UPF that times out has to be folded out of the PendingUPF batch as a failure and --
// once that drains the batch -- deliver exactly one SessionEstablishFailed, or the create hangs
// forever. The sibling test above covers the transaction-cleanup half on a batch that was never
// populated; this registers the UPF in the batch first and covers the fold half, so it fails if
// foldEstablishmentFailureIntoBatch is dropped from establishmentSendErrorHandler.
func TestAnUnansweredEstablishmentFailsTheCreateBatch(t *testing.T) {
	upNodeID, smContext, port := unansweredUserPlane(t, context.SmStatePfcpCreatePending)

	upfKey := upNodeID.ResolveNodeIdToIp().String()
	smContext.AddPendingUPF(upfKey)

	before := pendingRequestsFor(upNodeID)

	if err := message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upfKey,
		nil, nil, nil, nil, port); err != nil {
		t.Fatalf("the request was not sent: %v", err)
	}

	verdict, got := awaitVerdict(smContext)
	if !got {
		t.Fatal("no aggregate verdict was queued after the only UPF's establishment timed out")
	}
	if verdict != context.SessionEstablishFailed {
		t.Errorf("verdict = %v, want SessionEstablishFailed", verdict)
	}

	select {
	case second := <-smContext.SBIPFCPCommunicationChan:
		t.Errorf("a second verdict %v was queued; the aggregate must be emitted once", second)
	default:
	}

	if !smContext.PendingUPFIsEmpty() {
		t.Errorf("the timed-out UPF was not folded out of the batch; PendingUPF still holds %v", smContext.PendingUPF)
	}

	if n := pendingRequestsFor(upNodeID); n != before {
		t.Errorf("%d pending entries remain after an unanswered establishment, want %d", n, before)
	}
}

// A PFCPContext lookup can fail before a local SEID is ever known -- e.g. an FQDN UPF whose address
// changed between SendPFCPRules registering the create batch (producer/datapath.go) and this call
// re-resolving the NodeID. That UPF can still be a tracked PendingUPF entry, so the failure must fold
// into the batch by the dispatch-time NodeID string instead of answering the waiter directly: a direct
// answer would let a multi-UPF create resume while another UPF's establishment request is still
// outstanding. This fails if the deferred failure path regresses to always answering the waiter
// directly whenever no local SEID is known.
func TestMissingPFCPContextFoldsIntoCreateBatch(t *testing.T) {
	initTestSmfConfig()

	const upNodeIDStr = "127.0.0.1"
	upNodeID := context.NodeID{
		NodeIdType:  context.NodeIdTypeIpv4Address,
		NodeIdValue: net.ParseIP(upNodeIDStr).To4(),
	}

	// No PFCPContext entry for upNodeIDStr, so the lookup in SendPfcpSessionEstablishmentRequest fails.
	smContext := &context.SMContext{
		SMContextState:           context.SmStatePfcpCreatePending,
		SBIPFCPCommunicationChan: make(chan context.PFCPSessionResponseStatus, 1),
	}
	// A second, still-outstanding UPF of the same create batch.
	smContext.ResetPendingUPF(context.PendingUPF{upNodeIDStr: true, "127.0.0.2": true})

	if err := message.SendPfcpSessionEstablishmentRequest(upNodeID, smContext, upNodeIDStr, nil, nil, nil, nil, 8810); err == nil {
		t.Fatal("expected an error sending the PFCP Session Establishment Request")
	}

	select {
	case verdict := <-smContext.SBIPFCPCommunicationChan:
		t.Errorf("a verdict %v was queued while another UPF of the batch is still pending", verdict)
	default:
	}

	if smContext.HasPendingUPF(upNodeIDStr) {
		t.Error("the failed UPF was not folded out of the batch")
	}
	if !smContext.HasPendingUPF("127.0.0.2") {
		t.Error("the still-outstanding UPF was dropped from the batch")
	}
}

// An LI modification writes nothing to the session's log, which tags every line with the SUPI,
// whether it is sent or goes unanswered. A subscriber's own modification logs its procedure before
// the send and its answer after it; an LI modification has neither, so a "sent" line, or a send
// failure, on its own would mark the subscriber, and the moment, as intercepted. The same
// unanswered modification sent for the subscriber logs both lines, so the empty log can only be
// because the LI one was kept out.
func TestAnLIModificationWritesNothingToTheSessionsLog(t *testing.T) {
	for _, tc := range []struct {
		name  string
		forLI bool
	}{{"for the subscriber", false}, {"for LI", true}} {
		t.Run(tc.name, func(t *testing.T) {
			upNodeID, smContext, port := unansweredUserPlane(t, context.SmStateActive)
			core, logs := observer.New(zapcore.DebugLevel)
			smContext.SubPfcpLog = zap.New(core).Sugar()
			smContext.SubPduSessLog = smContext.SubPfcpLog

			far := &context.FAR{FARID: 1, State: context.RULE_UPDATE, ApplyAction: context.ApplyAction{Forw: true, Dupl: tc.forLI}}
			var err error
			if tc.forLI {
				err = message.SendPfcpSessionModificationRequestForLI(upNodeID, smContext, []*context.FAR{far}, port)
			} else {
				err = message.SendPfcpSessionModificationRequest(upNodeID, smContext,
					nil, []*context.FAR{far}, nil, nil, nil, nil, nil, port)
			}
			if err != nil {
				t.Fatalf("the request was not sent: %v", err)
			}
			udp.WaitForAllTransactions()

			if tc.forLI {
				if n := logs.Len(); n != 0 {
					t.Errorf("the LI modification wrote %d lines to the session's log, want 0: %v", n, logs.All())
				}

				return
			}
			for _, line := range []string{"sent PFCP Session Modify Request", "PFCP Session Modification send failure"} {
				if logs.FilterMessageSnippet(line).Len() == 0 {
					t.Errorf("the subscriber's modification did not log %q, so an empty log for LI shows nothing", line)
				}
			}
		})
	}
}
