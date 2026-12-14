// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/wmnsk/go-pfcp/message"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// rollbackFixture is a create-pending session whose only UPF accepted its leg, with the SMF's PFCP
// socket and the UPF's both on loopback so the deletion the rollback sends can be read off the wire.
type rollbackFixture struct {
	smContext  *smf_context.SMContext
	upf        *net.UDPConn
	remoteSEID uint64
}

// rollbackUpfIP is where the SMF and the UPF both listen, and where the session is keyed.
const rollbackUpfIP = "127.0.0.1"

func newRollbackFixture(t *testing.T) *rollbackFixture {
	t.Helper()
	ip := rollbackUpfIP

	prevConfig := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prevConfig })
	disabled := false
	factory.SmfConfig = factory.Config{
		Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled}},
	}

	// The retry timing is shortened so that an unanswered deletion times out in milliseconds, not
	// seconds, and cannot outlive the test.
	retries, reqTimeout, rspTimeout := udp.GetRetryTimingForTest()
	udp.SetRetryTimingForTest(1, 50*time.Millisecond, 50*time.Millisecond)
	t.Cleanup(func() { udp.SetRetryTimingForTest(retries, reqTimeout, rspTimeout) })

	smfConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip), Port: 0})
	if err != nil {
		t.Fatalf("listening for the SMF: %v", err)
	}
	t.Cleanup(func() { _ = smfConn.Close() })
	prevServer := udp.GetServer()
	udp.SetServer(&udp.PfcpServer{Conn: smfConn})
	t.Cleanup(func() { udp.SetServer(prevServer) })

	upfConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip), Port: 0})
	if err != nil {
		t.Fatalf("listening for the UPF: %v", err)
	}
	t.Cleanup(func() { _ = upfConn.Close() })

	nodeID := smf_context.NewNodeID(ip)
	// The registry removes by NodeID, the first record it finds under it, so this fixture's UPF can be
	// removed exactly only while it is the one registered there. Another is one an earlier test left
	// behind, and removing this one could take that instead and leave this one registered.
	if other := smf_context.RetrieveUPFNodeByNodeID(*nodeID); other != nil {
		t.Fatalf("a UPF at %s is already registered, left behind by an earlier test", ip)
	}
	upf := smf_context.NewUPF(nodeID, nil)
	// The one removal of this UPF. A test can move its NodeID, so it is put back to the NodeID the UPF
	// was registered under first: removed under the moved one, a name would be resolved to find it.
	t.Cleanup(func() {
		upf.NodeID = *nodeID
		smf_context.RemoveUPFNodeByNodeID(*nodeID)
		for _, registered := range smf_context.RegisteredUPFs() {
			if registered == upf {
				t.Errorf("the fixture's UPF is still registered; another record at %s was removed in its place", ip)
			}
		}
	})
	upf.Port = uint16(upfConn.LocalAddr().(*net.UDPAddr).Port)

	// No rules on the tunnel: deactivation then has nothing to send, so the only message on the wire
	// is the deletion. singleUpfTunnel in the fsm tests is built the same way.
	node := smf_context.NewDataPathNode()
	node.UPF = upf
	dataPath := &smf_context.DataPath{IsDefaultPath: true, FirstDPNode: node}

	smContext := smf_context.NewSMContext("imsi-208930000000201", 21)
	t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
	smContext.Tunnel = &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{1: dataPath}}
	smContext.AllocateLocalSEIDForDataPath(dataPath)
	const remoteSEID = uint64(0xabcd0001)
	smContext.PFCPContext[ip].RemoteSEID = remoteSEID
	smContext.SMContextState = smf_context.SmStatePfcpCreatePending
	// Queued ahead of the blocking read in SendPfcpSessionReleaseReq, so the rollback completes
	// without a PFCP peer answering.
	smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseSuccess

	// Registered last, so it runs first. Nothing answers the deletion, so reading its datagram does not
	// mean the transaction behind it -- its retry goroutine and timeout handler -- has finished, and
	// that handler reads the server, retry timing and configuration the cleanups above restore. Wait
	// for it before they do, as startSmfPfcpSocket does.
	t.Cleanup(udp.WaitForAllTransactions)

	return &rollbackFixture{smContext: smContext, upf: upfConn, remoteSEID: remoteSEID}
}

// rollbackWatchdog is how long a test lets a rollback run before it is taken to be stuck.
const rollbackWatchdog = 5 * time.Second

// pfcpMessagesSent reports how many PFCP messages, of any type, the SMF has handed to its PFCP
// sender, as the sender counts them: on the N4 "Out" counter, when the send is made. Read there
// rather than off the wire, a message is seen however its datagram fares -- delivered late, out of
// order or not at all. A timeout or a failed write is what became of a send already counted, so it
// is not counted again.
func pfcpMessagesSent(t *testing.T) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gathering metrics: %v", err)
	}
	var sent float64
	for _, family := range families {
		if family.GetName() != "n4_messages_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["direction"] != "Out" {
				continue
			}
			if reason := labels["reason"]; reason == udp.ReasonTimeout || reason == udp.ReasonWriteError {
				continue
			}
			sent += metric.GetCounter().GetValue()
		}
	}
	return sent
}

// countPfcpMessagesSent starts counting the PFCP messages the SMF sends, and returns how many it has
// sent since. Transactions from before are drained first, so a late timeout of one of theirs is not
// counted as this test's.
func countPfcpMessagesSent(t *testing.T) func() float64 {
	t.Helper()
	udp.WaitForAllTransactions()
	before := pfcpMessagesSent(t)
	return func() float64 {
		t.Helper()
		return pfcpMessagesSent(t) - before
	}
}

// rollBack runs RollbackFailedCreate and reports whether it returned within rollbackWatchdog. One
// still waiting on its verdict then is handed one, so that it lets go of SMLock -- which the
// cleanups take -- and the test fails with a reason, instead of only on its process's deadline. A
// rollback stuck elsewhere is not freed by that, so a test calling this runs isolated (runsIsolated, in isolated_test.go).
func (f *rollbackFixture) rollBack() bool {
	done := make(chan struct{})
	go func() {
		RollbackFailedCreate(f.smContext)
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(rollbackWatchdog):
	}
	select {
	case f.smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseFailed:
	case <-done:
	}
	<-done
	return false
}

// verdictLeftQueued reports a verdict still on the session's channel once the rollback has returned.
// Nothing the rollback sends is answered with one, so a verdict there is one the rollback should
// have discarded -- and the next exchange on the session would read it for its own answer.
func (f *rollbackFixture) verdictLeftQueued() (smf_context.PFCPSessionResponseStatus, bool) {
	// The deletion's transaction, and the handler it runs if it ends without an answer, finish first:
	// a verdict that handler queues is queued by then, not after the channel was read.
	udp.WaitForAllTransactions()
	select {
	case verdict := <-f.smContext.SBIPFCPCommunicationChan:
		return verdict, true
	default:
		return 0, false
	}
}

// verdictDeadline stands in for the bound on the rollback's wait. It records the bounds the wait was
// armed with, and the deadline arrives only when the test lets it.
type verdictDeadline struct {
	mu      sync.Mutex
	armed   []time.Duration
	armedCh chan struct{} // closed when the wait is first armed
	expired chan time.Time
}

// holdTheWaitsDeadline replaces the bound on the rollback's wait with one the test lets arrive, and
// records the bound it was armed with: what bound the wait was given is read where it is armed, so a
// shorter one, or none, shows, and the wait is ended by its deadline without the test waiting it out.
func holdTheWaitsDeadline(t *testing.T) *verdictDeadline {
	t.Helper()
	d := &verdictDeadline{armedCh: make(chan struct{}), expired: make(chan time.Time, 1)}
	prev := newRollbackVerdictTimer
	t.Cleanup(func() { newRollbackVerdictTimer = prev })
	newRollbackVerdictTimer = func(bound time.Duration) (<-chan time.Time, func() bool) {
		d.mu.Lock()
		d.armed = append(d.armed, bound)
		if len(d.armed) == 1 {
			close(d.armedCh)
		}
		d.mu.Unlock()
		return d.expired, func() bool { return false }
	}
	return d
}

// arrive lets the deadline arrive.
func (d *verdictDeadline) arrive() {
	select {
	case d.expired <- time.Now():
	default:
	}
}

// armedOnceWithTheConfiguredBound reports whether the wait was armed once, with rollbackVerdictTimeout.
func (d *verdictDeadline) armedOnceWithTheConfiguredBound(t *testing.T) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.armed) != 1 || d.armed[0] != rollbackVerdictTimeout {
		t.Errorf("the rollback's wait was armed with %v, want once with %v", d.armed, rollbackVerdictTimeout)
	}
}

// rollBackToItsDeadline runs RollbackFailedCreate with its deadline held back until the deletion it
// sends has been answered, the answer matched and its transaction ended -- without a verdict -- and
// requires that the rollback is still waiting then: nothing but the deadline is left to end the wait.
// Only then does the deadline arrive. It reports whether the rollback returned; one that does not,
// within rollbackWatchdog of each step, is handed a verdict so that it lets go of SMLock.
func (f *rollbackFixture) rollBackToItsDeadline(t *testing.T, d *verdictDeadline, matched <-chan struct{}) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		RollbackFailedCreate(f.smContext)
		close(done)
	}()
	stuck := func() bool {
		select {
		case f.smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseFailed:
		case <-done:
		}
		<-done
		return false
	}

	select {
	case <-d.armedCh:
	case <-done:
		t.Error("the rollback returned without arming the bound on its wait")
		return true
	case <-time.After(rollbackWatchdog):
		t.Error("the rollback never armed the bound on its wait")
		return stuck()
	}
	select {
	case <-matched:
	case <-time.After(rollbackWatchdog):
		t.Error("the SMF never matched the UPF's answer to its deletion")
	}
	udp.WaitForAllTransactions()
	select {
	case <-done:
		t.Error("the rollback stopped waiting before its deadline, with the deletion answered and no verdict queued for it")
		return true
	default:
	}

	d.arrive()
	select {
	case <-done:
		return true
	case <-time.After(rollbackWatchdog):
		return stuck()
	}
}

// rollbackWarnings records what the rollback reports at warning level and above, which is where it
// says why its wait ended without a verdict.
func (f *rollbackFixture) rollbackWarnings() *observer.ObservedLogs {
	core, logs := observer.New(zapcore.WarnLevel)
	f.smContext.SubPfcpLog = zap.New(core).Sugar()
	return logs
}

// endedOnItsOwnDeadline reports whether the rollback's wait was ended by its own bound, as it says
// when it is.
func endedOnItsOwnDeadline(logs *observer.ObservedLogs) bool {
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, "no verdict on the pfcp session release") {
			return true
		}
	}
	return false
}

// answerTheDeletionWithoutAVerdict has the UPF answer the rollback's deletion, through a real SMF
// socket that drops what it receives once matched to its transaction. The answer ends the PFCP
// transaction, so neither a response handler nor the transaction's timeout handler queues a verdict
// for the session: what ends the rollback's wait can then only be its own bound.
//
// The transport's timeout is set beyond rollbackWatchdog, so that if the answer is not matched it
// cannot end the wait either; the cleanup requires that it was matched.
func (f *rollbackFixture) answerTheDeletionWithoutAVerdict(t *testing.T) (matched <-chan struct{}) {
	t.Helper()
	retries, reqTimeout, rspTimeout := udp.GetRetryTimingForTest()
	udp.SetRetryTimingForTest(1, 2*rollbackWatchdog, 2*rollbackWatchdog)
	t.Cleanup(func() { udp.SetRetryTimingForTest(retries, reqTimeout, rspTimeout) })

	matchedCh := make(chan struct{})
	var once sync.Once
	startSmfPfcpSocketDispatching(t, func(m *udp.Message) {
		if m.PfcpMessage.MessageType() == message.MsgTypeSessionDeletionResponse {
			once.Do(func() { close(matchedCh) })
		}
	})

	answered := make(chan struct{})
	go func() {
		defer close(answered)
		if err := f.upf.SetReadDeadline(time.Now().Add(rollbackWatchdog)); err != nil {
			t.Errorf("setting the read deadline: %v", err)
			return
		}
		buf := make([]byte, 2048)
		n, from, err := f.upf.ReadFromUDP(buf)
		if err != nil {
			t.Errorf("the UPF was sent no deletion to answer: %v", err)
			return
		}
		request, err := message.Parse(buf[:n])
		if err != nil {
			t.Errorf("parsing what the UPF was sent: %v", err)
			return
		}
		if request.MessageType() != message.MsgTypeSessionDeletionRequest {
			t.Errorf("the UPF was sent message type %d, want a Session Deletion Request", request.MessageType())
			return
		}
		response, err := message.NewSessionDeletionResponse(0, 0, 0, request.Sequence(), 0).Marshal()
		if err != nil {
			t.Errorf("encoding the UPF's answer: %v", err)
			return
		}
		if _, err := f.upf.WriteToUDP(response, from); err != nil {
			t.Errorf("sending the UPF's answer: %v", err)
		}
	}()
	// Registered after the socket's cleanup, so it runs first: the answer is in, and matched, before
	// the socket it goes to is closed.
	t.Cleanup(func() {
		<-answered
		select {
		case <-matchedCh:
		case <-time.After(rollbackWatchdog):
			t.Error("the SMF never matched the UPF's answer to its deletion, so the transaction was not ended by it")
		}
	})
	return matchedCh
}

// A create that fails as a whole -- another UPF rejected its leg, or this one was lost to a restart
// -- must not leave an accepted UPF holding its session. Removing the context drops the SEID mapping,
// so nothing could delete it afterwards, and the rule allocations are never given back.
func TestRollbackFailedCreateDeletesTheAcceptedLegAndReleasesTheTunnel(t *testing.T) {
	f := newRollbackFixture(t)
	sent := countPfcpMessagesSent(t)

	RollbackFailedCreate(f.smContext)

	if f.smContext.Tunnel != nil {
		t.Errorf("the tunnel was not released; the data path's rule allocations stay with a context about to be removed")
	}

	if err := f.upf.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("setting the read deadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, err := f.upf.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the accepted UPF was sent nothing; its session would be left behind: %v", err)
	}
	msg, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("parsing what the UPF was sent: %v", err)
	}
	deletion, ok := msg.(*message.SessionDeletionRequest)
	if !ok {
		t.Fatalf("the UPF was sent a %T, want a Session Deletion Request", msg)
	}
	if deletion.SEID() != f.remoteSEID {
		t.Errorf("the deletion is addressed to SEID %#x, want the UPF's own %#x", deletion.SEID(), f.remoteSEID)
	}
	// Nothing answers it, so it times out; drained, that timeout is recorded too. The counter the
	// no-send tests read counts the deletion once, and not its timeout as a second send.
	udp.WaitForAllTransactions()
	if n := sent(); n != 1 {
		t.Errorf("%v PFCP message(s) counted for the one deletion sent, once timed out", n)
	}
}

// Nothing is held by a context with no tunnel, and it must not wait for an answer that cannot come.
func TestRollbackFailedCreateWithNoTunnelReturnsWithoutSending(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	f := newRollbackFixture(t)
	f.smContext.Tunnel = nil
	// The fixture queues a verdict ahead of the wait; take it back, so that a rollback waiting when it
	// should not is left waiting, and fails, instead of reading it.
	<-f.smContext.SBIPFCPCommunicationChan

	sent := countPfcpMessagesSent(t)
	if !f.rollBack() {
		t.Fatal("the rollback of a context with no tunnel did not return")
	}

	if n := sent(); n != 0 {
		t.Errorf("%v PFCP message(s) were sent for a context that holds nothing", n)
	}
}

// A purged context's teardown belongs to its replacement, and the handlers do not answer its
// deletions, so waiting on one would never return.
func TestRollbackFailedCreateLeavesAPurgedContextToItsReplacement(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	f := newRollbackFixture(t)
	f.smContext.LocalPurged.Store(true)
	// As above: no verdict is queued, so a wait the rollback should not make is not ended by one.
	<-f.smContext.SBIPFCPCommunicationChan

	sent := countPfcpMessagesSent(t)
	if !f.rollBack() {
		t.Fatal("the rollback of a purged context did not return")
	}

	if f.smContext.Tunnel == nil {
		t.Errorf("the tunnel of a purged context was released by the rollback; the replacement owns that")
	}
	if n := sent(); n != 0 {
		t.Errorf("%v PFCP message(s) were sent for a purged context; its replacement owns the session", n)
	}
}

// A leg that never acknowledged the session -- the one that rejected its own -- holds nothing and has
// no SEID of its own to address a deletion to. None is sent, and the release must not wait for an
// answer to a request that was never made.
func TestRollbackFailedCreateSkipsALegThatNeverAcknowledged(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	f := newRollbackFixture(t)
	f.smContext.PFCPContext["127.0.0.1"].RemoteSEID = 0
	// The fixture queues a verdict ahead of the wait; take it back, so that only what the release
	// itself queues can resume it.
	<-f.smContext.SBIPFCPCommunicationChan

	sent := countPfcpMessagesSent(t)
	if !f.rollBack() {
		t.Fatal("the rollback waited for a deletion that was never sent")
	}

	if f.smContext.Tunnel != nil {
		t.Errorf("the tunnel was not released")
	}
	if n := sent(); n != 0 {
		t.Errorf("%v PFCP message(s) were sent to a node that holds no session", n)
	}
}

// An FQDN UPF's address can move after the rules are allocated. The rollback must still find the
// session where it was stored: deactivating the data path used to dereference the entry a fresh
// resolution named, and the teardown stopped before sending the deletion.
func TestRollbackFailedCreateDeletesTheSessionOfAnFqdnUpfWhoseAddressMoved(t *testing.T) {
	f := newRollbackFixture(t)

	const fqdn = "upf.rollback-moved.test"
	node := f.smContext.Tunnel.DataPathPool[1].FirstDPNode
	port := f.upf.LocalAddr().(*net.UDPAddr).Port
	// The session was allocated while the name resolved to 127.0.0.1, which is where it is keyed.
	node.UPF.NodeID = *smf_context.NewNodeID(fqdn)
	f.smContext.PFCPContext["127.0.0.1"].NodeID = node.UPF.NodeID
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP("127.0.0.2"))
	moved, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: port})
	if err != nil {
		t.Skipf("no second loopback address to move the UPF to: %v", err)
	}
	t.Cleanup(func() { _ = moved.Close() })

	RollbackFailedCreate(f.smContext)

	if f.smContext.Tunnel != nil {
		t.Errorf("the tunnel was not released")
	}
	if err = moved.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("setting the read deadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, err := moved.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the UPF at its new address was sent nothing; its session would be left behind: %v", err)
	}
	msg, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("parsing what the UPF was sent: %v", err)
	}
	deletion, ok := msg.(*message.SessionDeletionRequest)
	if !ok {
		t.Fatalf("the UPF was sent a %T, want a Session Deletion Request", msg)
	}
	if deletion.SEID() != f.remoteSEID {
		t.Errorf("the deletion is addressed to SEID %#x, want the UPF's own %#x", deletion.SEID(), f.remoteSEID)
	}
}

// The wait for the deletions' verdict ends on its own bound. A response the handler finds unusable
// can leave nothing to wake it, and the rollback holds SMLock throughout: waiting for good would
// leave the failed create's context, and the lock, held for good.
func TestRollbackFailedCreateStopsWaitingForAVerdictThatNeverComes(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	f := newRollbackFixture(t)
	// The fixture queues a verdict ahead of the wait; take it back, so that nothing answers.
	<-f.smContext.SBIPFCPCommunicationChan
	deadline := holdTheWaitsDeadline(t)
	matched := f.answerTheDeletionWithoutAVerdict(t)
	logs := f.rollbackWarnings()

	sent := countPfcpMessagesSent(t)
	if !f.rollBackToItsDeadline(t, deadline, matched) {
		t.Fatal("the rollback did not return once its deadline arrived")
	}
	// The warning says which branch ended the wait; this, that the branch was the configured bound
	// and not a shorter one.
	deadline.armedOnceWithTheConfiguredBound(t)
	if !endedOnItsOwnDeadline(logs) {
		t.Error("the rollback returned without its own deadline ending the wait")
	}
	// The one deletion, seen on the counter the no-send tests read: it does count a send.
	if n := sent(); n != 1 {
		t.Errorf("%v PFCP message(s) counted for the one deletion sent", n)
	}
	if verdict, left := f.verdictLeftQueued(); left {
		t.Errorf("a verdict %v was left queued after the rollback, where nothing was answered with one", verdict)
	}

	if !f.smContext.SMLock.TryLock() {
		// Let go of it for the rollback, so that the fixture's cleanup, which takes it, can finish.
		f.smContext.SMLock.Unlock()
		t.Fatal("the rollback returned with SMLock still held")
	}
	f.smContext.SMLock.Unlock()
}

// A verdict left on the channel by the failed establishment is not an answer to the deletions the
// rollback sends. Read as one -- the wait takes any verdict outside the release ones for a success --
// it ended the wait at once, with the deletions still in flight.
func TestRollbackFailedCreateDoesNotTakeAStaleEstablishmentVerdictForTheAnswer(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	f := newRollbackFixture(t)
	<-f.smContext.SBIPFCPCommunicationChan
	f.smContext.SBIPFCPCommunicationChan <- smf_context.SessionEstablishFailed

	deadline := holdTheWaitsDeadline(t)
	// Nothing but the rollback's own bound can then end the wait, so a wait that ends before the
	// deadline is let arrive was ended by the stale verdict.
	matched := f.answerTheDeletionWithoutAVerdict(t)
	logs := f.rollbackWarnings()

	sent := countPfcpMessagesSent(t)
	if !f.rollBackToItsDeadline(t, deadline, matched) {
		t.Fatal("the rollback did not return once its deadline arrived")
	}
	deadline.armedOnceWithTheConfiguredBound(t)
	if !endedOnItsOwnDeadline(logs) {
		t.Error("the rollback's wait was ended before its own deadline, by the stale verdict taken for the deletions' answer")
	}
	if n := sent(); n != 1 {
		t.Errorf("%v PFCP message(s) counted for the one deletion sent", n)
	}
	// Its own deadline can win the wait with the stale verdict still queued, if the rollback stopped
	// discarding it but reached the wait late; the verdict would then answer the next exchange.
	if verdict, left := f.verdictLeftQueued(); left {
		t.Errorf("the stale verdict %v was left queued after the rollback, for the next exchange to take as its answer", verdict)
	}
}

// The bound the other rollback tests reach at once is a real one. Armed as the rollback arms it, it
// wakes a wait no verdict comes to -- at the configured deadline, not before -- and the wait ends
// with the error the rollback logs. In a bubble, so the deadline is reached on the bubble's clock
// rather than waited out; isolated, since a wait the bound never wakes fails the bubble with a panic.
func TestTheRollbacksBoundWakesAWaitNoVerdictComesTo(t *testing.T) {
	if !runsIsolated(t) {
		return
	}
	synctest.Test(t, func(t *testing.T) {
		smContext := &smf_context.SMContext{
			SBIPFCPCommunicationChan: make(chan smf_context.PFCPSessionResponseStatus, 1),
			// Read if a verdict does come; one is sent below only to end a wait the bound did not.
			SubCtxLog: zap.NewNop().Sugar(),
		}
		start := time.Now()
		expired, stop := newRollbackVerdictTimer(rollbackVerdictTimeout)
		defer stop()
		woke := make(chan error, 1)
		go func() { woke <- awaitPfcpReleaseVerdict(smContext, expired) }()

		time.Sleep(rollbackVerdictTimeout - time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-woke:
			t.Fatalf("the wait had ended by %v, before its %v deadline: %v", time.Since(start), rollbackVerdictTimeout, err)
		default:
		}

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-woke:
			if err == nil || !strings.Contains(err.Error(), "no verdict on the pfcp session release") {
				t.Errorf("the wait ended with %v, want the rollback's own deadline", err)
			}
		default:
			// Answered, so that the bubble's goroutine can end and this failure is reported.
			smContext.SBIPFCPCommunicationChan <- smf_context.SessionReleaseFailed
			t.Errorf("the wait was not woken at its %v deadline; answered instead, it ended with %v",
				rollbackVerdictTimeout, <-woke)
		}
	})
}
