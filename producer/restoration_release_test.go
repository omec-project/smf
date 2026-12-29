// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const holderNodeIP = "10.0.0.88"

// pooledTwoRuleSession is newTwoRuleSession's session in the pool, as one a restoration can release.
func pooledTwoRuleSession(t *testing.T, supi string) *twoRuleSession {
	t.Helper()
	s := newTwoRuleSession(t, false)
	pooled := sessionOn(t, supi, 1, upfNodeIP)
	pooled.SMLock.Lock()
	pooled.Tunnel, pooled.PDUAddress = s.sm.Tunnel, s.sm.PDUAddress
	pooled.SmPolicyData = s.sm.SmPolicyData
	pooled.SelectedPDUSessionType = s.sm.SelectedPDUSessionType
	pooled.PDUAddress.UpfProvided = true // not from a pool of this SMF, to return it to
	pooled.PFCPContext[upfNodeIP].PDRs = map[uint16]*smf_context.PDR{}
	pooled.SMContextState = smf_context.SmStateActive
	pooled.SMLock.Unlock()
	s.sm = pooled
	s.withConnection(true)
	return s
}

// withHolder adds a second UPF to the end of the session's path, which still holds the session.
func (s *twoRuleSession) withHolder(t *testing.T) {
	t.Helper()
	node := smf_context.NewDataPathNode()
	node.UPF = smf_context.NewUPF(smf_context.NewNodeID(holderNodeIP), nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(node.UPF.NodeID) })
	node.UPF.UPFStatus = smf_context.AssociatedSetUpSuccess
	started := time.Now().Add(-time.Hour)
	node.UPF.RecoveryTimeStamp.RecoveryTimeStamp = started
	s.anchor().AddNext(node)
	node.AddPrev(s.anchor())
	s.sm.PFCPContext[holderNodeIP] = &smf_context.PFCPSessionContext{
		NodeID: node.UPF.NodeID, LocalSEID: 5088, RemoteSEID: 8, AcknowledgedAtRecovery: started,
		PDRs: map[uint16]*smf_context.PDR{},
	}
}

// A restoration can release a session while a modification's request is out. The wait for its answer ends,
// though no answer finds the session any longer, and the UE is sent no Modification Command beside the
// Release Command: the release's verdict was taken for the user plane's acceptance.
func TestAModificationOfASessionReleasedMeanwhileSendsNoCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		// ownAnswer is the user plane's, queued before the release took the session.
		ownAnswer, holder bool
	}{
		{"no deletion to send", false, false},
		{"a deletion to send", false, true},
		{"accepted before the release", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalSend, originalN1N2 := sendModificationRequest, sendQosN1N2TransferMsg
			t.Cleanup(func() { sendModificationRequest, sendQosN1N2TransferMsg = originalSend, originalN1N2 })
			s := pooledTwoRuleSession(t, "imsi-208930000000211")
			if tc.holder {
				s.withHolder(t)
			}
			sendModificationRequest = func(_ smf_context.NodeID, sm *smf_context.SMContext, _ []*smf_context.PDR, _ []*smf_context.FAR,
				_ []*smf_context.BAR, _ []*smf_context.QER, _ []*smf_context.PDR, _ []*smf_context.FAR, _ []*smf_context.QER, _ uint16,
			) error {
				if tc.ownAnswer {
					sm.QueuePFCPVerdict(smf_context.SessionUpdateSuccess)
				}
				if _, _, err := markReleasedAndBuild(sm, nil); err != nil {
					t.Logf("building the Release Command: %v", err)
				}
				if sm.QueuePFCPVerdict(smf_context.SessionUpdateTimeout) {
					t.Error("the release left the modification waiting for an answer that cannot come")
				}
				return nil
			}
			commands := 0
			sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { commands++; return nil }

			err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule()))
			if !errors.Is(err, errSessionNotModifiable) {
				t.Errorf("ApplyModification = %v, want the released session refused", err)
			}
			if commands != 0 {
				t.Errorf("%d Modification Command(s) sent for a released session", commands)
			}
			if s.sm.NwModificationPending || s.sm.RuleExchangeOut {
				t.Error("the released session still reads as being modified")
			}
		})
	}
}

// The verdict of a release that ended the wait is not the user plane's acceptance of the modification.
func TestAReleasesVerdictIsNotAModificationsSuccess(t *testing.T) {
	originalSend := sendModificationRequest
	t.Cleanup(func() { sendModificationRequest = originalSend })
	s := pooledTwoRuleSession(t, "imsi-208930000000215")
	sendModificationRequest = func(_ smf_context.NodeID, sm *smf_context.SMContext, _ []*smf_context.PDR, _ []*smf_context.FAR,
		_ []*smf_context.BAR, _ []*smf_context.QER, _ []*smf_context.PDR, _ []*smf_context.FAR, _ []*smf_context.QER, _ uint16,
	) error {
		sm.QueuePFCPVerdict(smf_context.SessionReleaseSuccess)
		return nil
	}

	if err := SendPfcpSessionModifyReq(s.sm, &pfcpParam{}); err == nil {
		t.Error("the release's verdict was taken for the user plane's acceptance")
	}
}

// The PCF is told that its rules cannot be enforced (TS 29.512 clause 5.7.3), as for any session being
// released, and not that the user plane failed.
func TestANotificationForASessionReleasedMeanwhileIsRefusedAsReleasing(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })
	s := pooledTwoRuleSession(t, "imsi-208930000000214")
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		if _, _, err := markReleasedAndBuild(sm, nil); err != nil {
			t.Logf("building the Release Command: %v", err)
		}
		return nil
	}
	txn := &transaction.Transaction{Req: models.SmPolicyNotification{SmPolicyDecision: s.withAddedRule()}, Ctxt: s.sm}

	if err := HandleSMPolicyUpdateNotify(txn); err == nil {
		t.Fatal("a policy update for a released session was accepted")
	}
	rsp, ok := txn.Rsp.(*httpwrapper.Response)
	if !ok {
		t.Fatalf("answer = %+v, want an HTTP response", txn.Rsp)
	}
	body, ok := rsp.Body.(*models.UpdateSmContext400Response)
	if !ok {
		t.Fatalf("answer body = %T, want the update error", rsp.Body)
	}
	jsonData := body.GetJsonData()
	problem := jsonData.GetError()
	if rsp.Status != http.StatusBadRequest || problem.GetCause() != "PCC_QOS_FLOW_EVENT" {
		t.Errorf("answer = %d %q, want 400 PCC_QOS_FLOW_EVENT", rsp.Status, problem.GetCause())
	}
}

// Nor is a revert that was out then one that failed: there is no user plane left to diverge.
func TestARevertOfASessionReleasedMeanwhileIsNoFailure(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	s := pooledTwoRuleSession(t, "imsi-208930000000212")
	sends := 0
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		if sends++; sends == 1 {
			return nil // the modification
		}
		if _, _, err := markReleasedAndBuild(sm, nil); err != nil {
			t.Logf("building the Release Command: %v", err)
		}
		return errors.New("the wait was ended")
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if sends != 2 {
		t.Fatalf("sent %d requests, want the modification and its revert", sends)
	}
	if s.sm.RevertFailed {
		t.Error("the released session is marked as one whose revert failed")
	}
}

// adapterTransport answers the PFCP deletions POSTed to the UPF adapter, and refuses everything else.
type adapterTransport struct {
	onDeletion func()
}

func (a adapterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Hostname() != "upf-adapter" {
		return nil, net.ErrClosed
	}
	a.onDeletion()
	answer := message.NewSessionDeletionResponse(0, 0, 0, 1, 0, ie.NewCause(ie.CauseRequestAccepted))
	body := make([]byte, answer.MarshalLen())
	if err := answer.MarshalTo(body); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

// The identifiers of a released session's rules go back to its UPFs' pools: nothing returns them once the
// context is gone. Deletions are sent with its lock free. Through the adapter each is
// an HTTP exchange, and the UE establishing the session again waits for that lock.
func TestAnUnrestorableSessionsDeletionsAreSentWithoutItsLock(t *testing.T) {
	s := pooledTwoRuleSession(t, "imsi-208930000000213")
	upf := s.anchor().UPF
	if !upf.HoldsPDR(s.allowUL.PDRID) {
		t.Fatal("precondition: the session's uplink PDR is not allocated from its UPF")
	}
	s.withHolder(t)
	originalConfig, originalTransport := factory.SmfConfig, http.DefaultTransport
	t.Cleanup(func() { factory.SmfConfig, http.DefaultTransport = originalConfig, originalTransport })
	noKafka := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		KafkaInfo: factory.KafkaInfo{EnableKafka: &noKafka}, EnableUpfAdapter: true,
	}}
	deletions := 0
	http.DefaultTransport = adapterTransport{onDeletion: func() {
		deletions++
		if !s.sm.SMLock.TryLock() {
			t.Error("the session's lock is held while its deletion is out")
			return
		}
		s.sm.SMLock.Unlock()
	}}

	if err := releaseOneSession(s.sm, nil); err != nil {
		t.Logf("telling the peers: %v", err)
	}
	for _, pdr := range []*smf_context.PDR{s.allowUL, s.allowDL} {
		if upf.HoldsPDR(pdr.PDRID) || upf.HoldsFAR(pdr.FAR.FARID) {
			t.Errorf("the released session still holds its PDR %d or FAR %d", pdr.PDRID, pdr.FAR.FARID)
		}
	}
	if deletions != 1 {
		t.Errorf("%d deletions sent, want one, to the UPF that holds the session", deletions)
	}
	// The UPF accepts it, for a session no longer registered. That is no failure to send it.
	if err := pfcp_message.SendPfcpSessionDeletionRequest(*smf_context.NewNodeID(holderNodeIP), s.sm, 0); err != nil {
		t.Errorf("an answered deletion of the removed session is reported as failed: %v", err)
	}
}
