// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/adapter"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
	"github.com/omec-project/util/mongoapi"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.uber.org/zap"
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
func (s *twoRuleSession) withHolder(t *testing.T) *smf_context.DataPathNode {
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
	return node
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
	if s.sm.RevertFailed || s.sm.FailedRevert != nil {
		t.Error("the released session is marked as one whose revert failed")
	}
}

// The user plane's answer to a revert that a release overtook finds no session: the release takes it out of
// the SEID index. Still owed, the revert would otherwise have the answer counted off the deletions'
// batch, and left as a verdict nobody waits for.
func TestALateAnswerToARevertLeavesTheReleaseAlone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause uint8
	}{
		{"an acceptance", ie.CauseRequestAccepted},
		{"a refusal", ie.CauseRequestRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disableUpfAdapter(t)
			const holderIP = "127.0.0.1"
			smContext, _ := sessionOnUPFs(t, holderIP)
			smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.IPv4(10, 60, 0, 12), UpfProvided: true}
			holder := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode.UPF
			holder.RecoveryTimeStamp.RecoveryTimeStamp = time.Now().Add(-time.Hour)
			pfcpContext := smContext.PFCPContext[holderIP]
			pfcpContext.AcknowledgedAtRecovery = holder.RecoveryTimeStamp.RecoveryTimeStamp
			seid := pfcpContext.LocalSEID
			if smf_context.GetSMContextBySEID(seid) != smContext {
				t.Fatal("precondition: an answer to the session's requests does not find it")
			}
			smContext.RevertOwed.Store(true)
			answer := &udp.Message{
				PfcpMessage: message.NewSessionModificationResponse(0, 0, seid, 1, 0, ie.NewCause(tc.cause)),
				EventData:   udp.PfcpEventData{LSEID: seid, Awaited: true},
			}

			if _, _, err := markReleasedAndBuild(smContext, nil); err != nil {
				t.Logf("building the Release Command: %v", err)
			}
			if err := adapter.HandlePfcpSessionModificationResponse(answer); err == nil {
				t.Error("the late answer was taken for the released session's")
			}
			if !smContext.HasPendingUPF(holderIP) {
				t.Error("the late answer was counted off the deletions still to be answered")
			}
			if !smContext.QueuePFCPVerdict(smf_context.SessionReleaseSuccess) {
				t.Error("the late answer left a verdict on the released session")
			}
		})
	}
}

// onTwoNodes is a session on two UPFs, both holding its dedicated rule, whose modifications the first
// answers with answers in turn and whose Commands cannot be sent. inForce, if not nil, runs while the
// modification is in force, before it is abandoned. It returns the second node.
func onTwoNodes(t *testing.T, inForce func(second *smf_context.DataPathNode), answers ...error) (*twoRuleSession, *smf_context.DataPathNode) {
	t.Helper()
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	s.sm.SubPfcpLog = zap.NewNop().Sugar()
	s.sm.PFCPContext[upfNodeIP].RemoteSEID = 7
	flow := models.NewFlowInformation()
	flow.SetFlowDescription("permit out ip from 192.168.250.1/32 to assigned")
	flow.SetPackFiltId("5")
	s.cirRule.SetFlowInfos([]models.FlowInformation{*flow})
	committedRule := s.cirRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule

	second := s.withHolder(t)
	sessQER, err := second.UPF.AddQER()
	if err != nil {
		t.Fatalf("AddQER: %v", err)
	}
	for _, tunnel := range tunnelsOf(second) {
		for _, name := range []string{allowRuleID, cirRuleID} {
			pdr, err := second.UPF.AddPDR()
			if err != nil {
				t.Fatalf("AddPDR: %v", err)
			}
			pdr.QER = []*smf_context.QER{sessQER}
			pdr.State, pdr.FAR.State = smf_context.RULE_CREATE, smf_context.RULE_CREATE
			tunnel.PDR[name] = pdr
			s.sm.PFCPContext[holderNodeIP].PDRs[pdr.PDRID] = pdr
		}
	}

	sends := 0
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		sends++
		return answers[sends-1]
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		if inForce != nil {
			inForce(second)
		}
		return errors.New("amf unreachable")
	}
	return s, second
}

// abandon applies the decision, whose Command cannot be sent, so that it is abandoned and reverted.
func (s *twoRuleSession) abandon(t *testing.T, decision *models.SmPolicyDecision, revertFails bool) {
	t.Helper()
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if s.sm.RevertFailed != revertFails {
		t.Fatalf("the revert failed: %v, want %v", s.sm.RevertFailed, revertFails)
	}
}

// failedRevertOnTwoNodes leaves a session on two UPFs with a failed revert of an added rule.
func failedRevertOnTwoNodes(t *testing.T) *twoRuleSession {
	t.Helper()
	s, _ := onTwoNodes(t, nil, nil, errModificationRefused)
	s.abandon(t, s.withAddedRule(), true)
	return s
}

// revertAnswers are the answers a revert can have, nil being its acceptance.
func revertAnswers() map[string]error {
	answers := map[string]error{"accepted": nil}
	for _, tc := range modificationFailures {
		answers[tc.name] = tc.failure
	}
	return answers
}

// An abandoned rule leaves every node of the path, whatever becomes of its revert, which is addressed to
// the first alone: a restoration sends each node its rules, and would install it on the others. One that
// another node was sent, by a restoration while the modification was in force, is withdrawn from there.
func TestAnAbandonedRuleLeavesTheOtherNodes(t *testing.T) {
	for name, answer := range revertAnswers() {
		for _, held := range []bool{false, true} {
			t.Run(fmt.Sprintf("revert %s, held %t", name, held), func(t *testing.T) {
				var abandoned []*smf_context.PDR
				s, second := onTwoNodes(t, func(second *smf_context.DataPathNode) {
					for _, tunnel := range tunnelsOf(second) {
						pdr := tunnel.PDR[addedRuleID]
						if held {
							pdr.State, pdr.FAR.State = smf_context.RULE_CREATE, smf_context.RULE_CREATE
						}
						abandoned = append(abandoned, pdr)
					}
				}, nil, answer)
				var pdrs []*smf_context.PDR
				var fars []*smf_context.FAR
				var qers []*smf_context.QER
				withWithdrawals(t, func(sm *smf_context.SMContext, upf *smf_context.UPF, param *pfcpParam) error {
					if upf != second.UPF {
						t.Errorf("the withdrawal was sent to %s, want %s", upf.NodeID.Key(), holderNodeIP)
					}
					// Another goroutine, such as the abandonment's report, can hold it for a moment.
					if !tryLockFor(&sm.SMLock, 5*time.Second) {
						t.Error("the session's lock is held while the withdrawal is sent")
					} else {
						sm.SMLock.Unlock()
					}
					pdrs, fars, qers = append(pdrs, param.removePDR...), append(fars, param.removeFAR...), append(qers, param.removeQER...)
					return nil
				})
				sessQER := second.UpLinkTunnel.PDR[allowRuleID].QER[0]

				s.abandon(t, s.withAddedRule(), answer != nil)

				if len(abandoned) != 2 {
					t.Fatalf("precondition: the second node had %d PDRs of the added rule, want 2", len(abandoned))
				}
				for dir, tunnel := range tunnelsOf(second) {
					if got := slices.Sorted(maps.Keys(tunnel.PDR)); !slices.Equal(got, slices.Sorted(slices.Values([]string{allowRuleID, cirRuleID}))) {
						t.Errorf("the second node's %s tunnel holds the rules %v, want the two committed ones", dir, got)
					}
				}
				for _, pdr := range abandoned {
					if slices.Contains(pdrs, pdr) != held || slices.Contains(fars, pdr.FAR) != held {
						t.Errorf("PDR %d or its FAR was withdrawn from the second node: %v, want %v", pdr.PDRID, !held, held)
					}
					for _, qer := range pdr.QER {
						if slices.Contains(qers, qer) != held {
							t.Errorf("QER %d was withdrawn from the second node: %v, want %v", qer.QERID, !held, held)
						}
					}
					if second.UPF.HoldsPDR(pdr.PDRID) || second.UPF.HoldsFAR(pdr.FAR.FARID) {
						t.Errorf("PDR %d of the abandoned rule, or its FAR, was not returned to the pool", pdr.PDRID)
					}
				}
				if slices.Contains(qers, sessQER) {
					t.Error("the session QER, which the remaining rules carry, was withdrawn")
				}
			})
		}
	}
}

// withWithdrawals has withdraw answer the withdrawals sent, runs session tasks at once, and returns the
// waits for the next attempt, each to be ended by calling it.
func withWithdrawals(t *testing.T, withdraw func(*smf_context.SMContext, *smf_context.UPF, *pfcpParam) error) *[]func() {
	t.Helper()
	originalSend, originalWait, originalQueue := sendWithdrawal, afterWithdrawalWait, queueSessionTask
	t.Cleanup(func() {
		sendWithdrawal, afterWithdrawalWait, queueSessionTask = originalSend, originalWait, originalQueue
	})
	retries := &[]func(){}
	if withdraw != nil {
		sendWithdrawal = withdraw
	}
	afterWithdrawalWait = func(_ time.Duration, retry func()) { *retries = append(*retries, retry) }
	queueSessionTask = func(_ *smf_context.SMContext, task func()) { task() }
	return retries
}

// heldAbandonedRule is a session on two UPFs whose second node was sent the rule it then abandons, and
// the function that abandons it and returns that rule's PDRs there.
func heldAbandonedRule(t *testing.T) (*twoRuleSession, *smf_context.UPF, func() []*smf_context.PDR) {
	t.Helper()
	var abandoned []*smf_context.PDR
	s, second := onTwoNodes(t, func(second *smf_context.DataPathNode) {
		for _, tunnel := range tunnelsOf(second) {
			pdr := tunnel.PDR[addedRuleID]
			pdr.State, pdr.FAR.State = smf_context.RULE_CREATE, smf_context.RULE_CREATE
			abandoned = append(abandoned, pdr)
		}
	}, nil, nil)
	return s, second.UPF, func() []*smf_context.PDR {
		s.abandon(t, s.withAddedRule(), false)
		return abandoned
	}
}

// checkAllocated checks whether the identifiers of the rules are allocated from upf's pools.
func checkAllocated(t *testing.T, upf *smf_context.UPF, pdrs []*smf_context.PDR, want bool) {
	t.Helper()
	if len(pdrs) != 2 {
		t.Fatalf("precondition: the second node had %d PDRs of the added rule, want 2", len(pdrs))
	}
	for _, pdr := range pdrs {
		if upf.HoldsPDR(pdr.PDRID) != want || upf.HoldsFAR(pdr.FAR.FARID) != want || upf.HoldsQER(pdr.QER[0].QERID) != want {
			t.Errorf("PDR %d, its FAR or its QER is allocated: %v, want %v", pdr.PDRID, !want, want)
		}
	}
}

// A withdrawal that fails is kept, with the rules' identifiers, and tried again until the UPF accepts it.
func TestAFailedWithdrawalIsTriedAgain(t *testing.T) {
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			s, upf, abandon := heldAbandonedRule(t)
			answer := tc.failure
			var asked [][]*smf_context.PDR
			retries := withWithdrawals(t, func(sm *smf_context.SMContext, _ *smf_context.UPF, param *pfcpParam) error {
				asked = append(asked, param.removePDR)
				if got := reissue(sm, *smf_context.NewNodeID(upfNodeIP)); got != reissueDeferred {
					t.Errorf("restoring the session while the withdrawal is out gave outcome %d, want it deferred", got)
				}
				return answer
			})

			pdrs := abandon()
			if len(s.sm.PendingWithdrawals) != 1 || len(*retries) != 1 {
				t.Fatalf("%d withdrawals are pending and %d retries due, want one of each", len(s.sm.PendingWithdrawals), len(*retries))
			}
			checkAllocated(t, upf, pdrs, true)
			if s.sm.RevertOwed.Load() || s.sm.RevertInFlight != nil || s.sm.RuleExchangeOut {
				t.Error("the session still waits for the withdrawal that failed")
			}

			answer = nil
			(*retries)[0]()
			if len(asked) != 2 || !slices.Equal(asked[0], asked[1]) {
				t.Errorf("the removals asked for are %v, want the same PDRs twice", asked)
			}
			if len(s.sm.PendingWithdrawals) != 0 || len(*retries) != 1 {
				t.Error("an accepted withdrawal is still pending")
			}
			checkAllocated(t, upf, pdrs, false)
		})
	}
}

// A UPF that refuses for good, as one that has removed the rules but whose answer was lost does (TS 29.244
// clause 6.3.3.3), is not asked for ever. The identifiers stay out of use until the session is released.
func TestAWithdrawalIsGivenUpInTheEnd(t *testing.T) {
	s, upf, abandon := heldAbandonedRule(t)
	attempts := 0
	retries := withWithdrawals(t, func(*smf_context.SMContext, *smf_context.UPF, *pfcpParam) error {
		attempts++
		return errModificationRefused
	})
	pdrs := abandon()
	for i := 0; i < len(*retries) && i < 2*maxWithdrawalAttempts; i++ {
		(*retries)[i]()
	}
	if attempts != maxWithdrawalAttempts {
		t.Errorf("the withdrawal was sent %d times, want %d", attempts, maxWithdrawalAttempts)
	}
	checkAllocated(t, upf, pdrs, true)

	s.sm.SMLock.Lock()
	takeDownTunnel(s.sm, true)
	s.sm.SMLock.Unlock()
	if len(s.sm.PendingWithdrawals) != 0 {
		t.Error("the released session still has a withdrawal pending")
	}
	checkAllocated(t, upf, pdrs, false)
}

// A UPF that has restarted lost the rules, and may have given the session's SEID to another: it is sent no
// withdrawal, and its restoration forgets the one pending.
func TestARestartedUPFIsSentNoWithdrawal(t *testing.T) {
	s, upf, abandon := heldAbandonedRule(t)
	upf.RecoveryTimeStamp.RecoveryTimeStamp = time.Now()
	retries := withWithdrawals(t, func(*smf_context.SMContext, *smf_context.UPF, *pfcpParam) error {
		t.Error("a withdrawal was sent to a UPF that lost the session")
		return nil
	})
	pdrs := abandon()
	// Costing no attempt, it is still due however often it is found so.
	for i := range 2 * maxWithdrawalAttempts {
		if len(*retries) != i+1 {
			t.Fatalf("%d retries were due after %d, want one more", len(*retries), i)
		}
		(*retries)[i]()
	}
	checkAllocated(t, upf, pdrs, true)

	if got := reissue(s.sm, upf.NodeID); got != reissueSent {
		t.Fatalf("restoring the session gave outcome %d, want it sent", got)
	}
	if len(s.sm.PendingWithdrawals) != 0 {
		t.Error("a withdrawal is pending for rules the UPF lost")
	}
	checkAllocated(t, upf, pdrs, false)
}

// A session that has ended is sent no withdrawal: no answer would find it, and the wait would not end.
func TestAnEndedSessionIsSentNoWithdrawal(t *testing.T) {
	for name, end := range map[string]func(*smf_context.SMContext){
		"after its release": func(sm *smf_context.SMContext) { sm.ChangeState(smf_context.SmStateRelease) },
		"after its purge":   func(sm *smf_context.SMContext) { sm.LocalPurged.Store(true) },
	} {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, while a request is out %t", name, during), func(t *testing.T) {
				s, _, abandon := heldAbandonedRule(t)
				attempts := 0
				retries := withWithdrawals(t, func(sm *smf_context.SMContext, _ *smf_context.UPF, _ *pfcpParam) error {
					if attempts++; during {
						end(sm)
						sm.ResetPendingUPF(smf_context.PendingUPF{holderNodeIP: true}) // the deletion's
					}
					return errModificationRefused
				})
				abandon()
				if !during {
					end(s.sm)
					(*retries)[0]()
				} else if len(*retries) != 0 || !s.sm.HasPendingUPF(holderNodeIP) {
					t.Errorf("%d retries are due, and the release awaits its deletion: %v; want none, and true", len(*retries), s.sm.HasPendingUPF(holderNodeIP))
				}
				if attempts != 1 {
					t.Errorf("%d withdrawals were sent, want the one before the session ended", attempts)
				}
				if s.sm.RevertOwed.Load() || s.sm.RevertInFlight != nil {
					t.Error("the ended session still waits for the withdrawal")
				}
			})
		}
	}
}

// The answer to a withdrawal reaches it through the response handler, whatever the session's state.
func TestAWithdrawalTakesTheUPFsAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   uint8
		pending int
	}{
		{"the rules are removed", ie.CauseRequestAccepted, 0},
		{"the removal is refused", ie.CauseRuleCreationModificationFailure, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disableUpfAdapter(t)
			const firstIP, holderIP = "127.0.0.1", "127.0.0.2"
			smContext, _ := sessionOnUPFs(t, firstIP, holderIP)
			holder := smContext.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode.Next().UPF
			started := time.Now().Add(-time.Hour)
			holder.RecoveryTimeStamp.RecoveryTimeStamp = started
			pfcpContext := smContext.PFCPContext[holderIP]
			pfcpContext.AcknowledgedAtRecovery = started
			pdr, err := holder.AddPDR()
			if err != nil {
				t.Fatalf("AddPDR: %v", err)
			}
			smContext.PendingWithdrawals = []*smf_context.PendingWithdrawal{{UPF: holder, NodeID: holder.NodeID, PDRs: []*smf_context.PDR{pdr}}}
			withWithdrawals(t, nil)
			original := sendModificationRequest
			t.Cleanup(func() { sendModificationRequest = original })
			sendModificationRequest = func(node smf_context.NodeID, _ *smf_context.SMContext, _ []*smf_context.PDR, _ []*smf_context.FAR,
				_ []*smf_context.BAR, _ []*smf_context.QER, _ []*smf_context.PDR, _ []*smf_context.FAR, _ []*smf_context.QER, _ uint16,
			) error {
				if node.Key() != holderIP {
					t.Errorf("the withdrawal was sent to %s, want %s", node.Key(), holderIP)
				}
				seid := pfcpContext.LocalSEID
				return adapter.HandlePfcpSessionModificationResponse(&udp.Message{
					PfcpMessage: message.NewSessionModificationResponse(0, 0, seid, 1, 0, ie.NewCause(tc.cause)),
					EventData:   udp.PfcpEventData{LSEID: seid, Awaited: true},
				})
			}

			queueWithdrawals(smContext)
			if got := len(smContext.PendingWithdrawals); got != tc.pending {
				t.Errorf("%d withdrawals are pending after the answer, want %d", got, tc.pending)
			}
			if holder.HoldsPDR(pdr.PDRID) != (tc.pending == 1) {
				t.Errorf("the PDR is allocated: %v, want %v", holder.HoldsPDR(pdr.PDRID), tc.pending == 1)
			}
		})
	}
}

// Each withdrawal has attempts of its own: one that a UPF refuses to the end does not keep another UPF,
// which comes back only then, from being asked.
func TestARefusedWithdrawalLeavesTheOthersTheirAttempts(t *testing.T) {
	const lateIP = "10.0.0.89"
	s, refusing, abandon := heldAbandonedRule(t)
	started := time.Now().Add(-time.Hour)
	late := smf_context.NewUPF(smf_context.NewNodeID(lateIP), nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(late.NodeID) })
	late.RecoveryTimeStamp.RecoveryTimeStamp = started
	late.UPFStatus = smf_context.NotAssociated
	s.sm.PFCPContext[lateIP] = &smf_context.PFCPSessionContext{
		NodeID: late.NodeID, LocalSEID: 5089, RemoteSEID: 9, AcknowledgedAtRecovery: started,
	}
	s.sm.PendingWithdrawals = []*smf_context.PendingWithdrawal{{UPF: late, NodeID: late.NodeID}}

	asked := map[*smf_context.UPF]int{}
	retries := withWithdrawals(t, func(_ *smf_context.SMContext, upf *smf_context.UPF, _ *pfcpParam) error {
		if asked[upf]++; upf == refusing {
			return errModificationRefused
		}
		return nil
	})
	abandon()
	next := 0
	for ; asked[refusing] < maxWithdrawalAttempts; next++ {
		if next == len(*retries) {
			t.Fatalf("no retry is due after %d attempts, want %d attempts", asked[refusing], maxWithdrawalAttempts)
		}
		(*retries)[next]()
	}
	// Found away once more, after the other's last attempt.
	for due := len(*retries); next < due; next++ {
		(*retries)[next]()
	}
	late.UPFStatus = smf_context.AssociatedSetUpSuccess
	for ; next < len(*retries); next++ {
		(*retries)[next]()
	}

	if asked[late] != 1 || asked[refusing] != maxWithdrawalAttempts {
		t.Errorf("the UPF that came back was asked %d times and the refusing one %d, want 1 and %d", asked[late], asked[refusing], maxWithdrawalAttempts)
	}
	if len(s.sm.PendingWithdrawals) != 1 || s.sm.PendingWithdrawals[0].UPF != refusing {
		t.Errorf("%d withdrawals are pending, want the refused one alone", len(s.sm.PendingWithdrawals))
	}
}

// A policy decision, held or just arrived, starts once the other UPFs have been asked to remove the
// abandoned rules, and not beside the task that asks them: tasks can reach the session's queue in any order.
func TestAPolicyDecisionWaitsForTheWithdrawal(t *testing.T) {
	for _, answer := range []error{nil, errModificationRefused} {
		t.Run(fmt.Sprintf("answer %v", answer), func(t *testing.T) {
			s, _, abandon := heldAbandonedRule(t)
			asked := 0
			withWithdrawals(t, func(*smf_context.SMContext, *smf_context.UPF, *pfcpParam) error {
				asked++
				return answer
			})
			var tasks []func()
			queueSessionTask = func(_ *smf_context.SMContext, task func()) { tasks = append(tasks, task) }
			abandon()

			// Both what holds a decision that arrives now, and what starts one held already, ask this.
			s.sm.SMLock.Lock()
			if !modificationInProgressLocked(s.sm) {
				t.Error("a policy decision arriving before the withdrawal would be applied at once")
			}
			s.sm.DeferredPolicyDecisions = []smf_context.DeferredPolicyDecision{{Decision: s.withAddedRule()}}
			startDeferredModificationLocked(s.sm)
			s.sm.SMLock.Unlock()
			if len(tasks) != 1 {
				t.Fatalf("%d tasks are queued, want the withdrawal alone", len(tasks))
			}

			tasks[0]()
			if asked != 1 {
				t.Errorf("the UPF was asked %d times, want once", asked)
			}
			if len(tasks) != 2 {
				t.Errorf("%d tasks were queued, want the held decision's after the withdrawal", len(tasks))
			}
			s.sm.SMLock.Lock()
			defer s.sm.SMLock.Unlock()
			if modificationInProgressLocked(s.sm) {
				t.Error("the withdrawal still holds policy decisions once the UPF has been asked")
			}
		})
	}
}

// A withdrawal survives a restart of the SMF, which resumes it at start: a UPF that retained its sessions
// still holds the rules (TS 29.244 clause 6.2.6.2.2). One that did not, or that has restarted, has lost them.
func TestAStoredWithdrawalIsResumedAtStart(t *testing.T) {
	for _, tc := range []struct {
		name                string
		retained, restarted bool
		asked               int
	}{
		{"sessions retained", true, false, 1},
		{"sessions deleted", false, false, 0},
		{"UPF restarted", true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOSTNAME", t3592TestOwner)
			s, upf, abandon := heldAbandonedRule(t)
			withWithdrawals(t, func(*smf_context.SMContext, *smf_context.UPF, *pfcpParam) error { return errModificationRefused })
			abandoned := abandon()
			if s.sm.WithdrawalOwner != t3592TestOwner {
				t.Errorf("the withdrawal is recorded as %q's, want %q's", s.sm.WithdrawalOwner, t3592TestOwner)
			}
			// readBack's datastore answers every lookup of a node with the one it holds, this one.
			for _, tunnel := range tunnelsOf(s.anchor()) {
				tunnel.SrcEndPoint = nil
			}
			s.sm.Ref = "urn:uuid:stored-withdrawal"
			restored := readBack(t, s.sm)
			smf_context.StoreSmContextPool(restored)
			t.Cleanup(func() { smf_context.GetSmContextPool().Delete(restored.Ref) })
			if modificationInProgressLocked(restored) {
				t.Error("the restored session holds policy decisions for a task that did not survive the restart")
			}

			upf.UPFStatus = smf_context.NotAssociated
			var asked []uint16
			retries := withWithdrawals(t, func(sm *smf_context.SMContext, to *smf_context.UPF, param *pfcpParam) error {
				if sm != restored || to != upf {
					t.Errorf("the withdrawal was sent to %s, want %s", to.NodeID.Key(), holderNodeIP)
				}
				if len(param.removeFAR) != len(abandoned) || len(param.removeQER) == 0 {
					t.Errorf("the withdrawal names %d FARs and %d QERs", len(param.removeFAR), len(param.removeQER))
				}
				for _, pdr := range param.removePDR {
					asked = append(asked, pdr.PDRID)
				}
				return nil
			})
			prev := mongoapi.CommonDBClient
			t.Cleanup(func() { mongoapi.CommonDBClient = prev })
			mongoapi.CommonDBClient = &pendingReleasesDB{refs: []string{restored.Ref}}
			ResumeStoredWithdrawals()
			if len(asked) != 0 || len(*retries) != 1 {
				t.Fatalf("before the UPF is associated, %d PDRs were withdrawn and %d retries are due, want none and one", len(asked), len(*retries))
			}

			upf.UPFStatus, upf.SessionsRetained = smf_context.AssociatedSetUpSuccess, tc.retained
			if tc.restarted {
				upf.RecoveryTimeStamp.RecoveryTimeStamp = time.Now()
			}
			(*retries)[0]()
			if want := tc.asked * len(abandoned); len(asked) != want {
				t.Errorf("%d PDRs were withdrawn, want %d", len(asked), want)
			}
			for _, pdr := range abandoned {
				if tc.asked > 0 && !slices.Contains(asked, pdr.PDRID) {
					t.Errorf("PDR %d was not withdrawn", pdr.PDRID)
				}
			}
			if len(restored.PendingWithdrawals) != 0 || restored.WithdrawalOwner != "" || len(*retries) != 1 {
				t.Error("a withdrawal is pending for rules the UPF no longer holds")
			}
			// The pools' identifiers are the live session's here, not the restored one's to return.
			checkAllocated(t, upf, abandoned, true)
		})
	}
}

// A withdrawal leaves the QERs that the node's remaining rules carry.
func TestAWithdrawalKeepsTheSessionQER(t *testing.T) {
	var sessQER *smf_context.QER
	s, _ := onTwoNodes(t, func(second *smf_context.DataPathNode) {
		sessQER = second.UpLinkTunnel.PDR[allowRuleID].QER[0]
		for _, tunnel := range tunnelsOf(second) {
			pdr := tunnel.PDR[addedRuleID]
			pdr.State = smf_context.RULE_CREATE
			decoded := *sessQER // a copy, as a session read back from the datastore has
			pdr.QER = append(pdr.QER, &decoded)
		}
	}, nil, nil)
	withdrawals := 0
	withWithdrawals(t, func(_ *smf_context.SMContext, _ *smf_context.UPF, param *pfcpParam) error {
		withdrawals++
		if slices.ContainsFunc(param.removeQER, func(qer *smf_context.QER) bool { return qer.QERID == sessQER.QERID }) {
			t.Error("the session QER was withdrawn with the abandoned rule")
		}
		return nil
	})
	s.abandon(t, s.withAddedRule(), false)
	if withdrawals != 1 {
		t.Errorf("%d withdrawals sent, want one", withdrawals)
	}
}

// A removal is sent to the first node alone, so the others still hold the rule, and the revert that brings
// it back leaves them the PDRs they hold. Replaced, they would be sent a second PDR with the same match
// fields, which TS 29.244 clause 5.2.1 does not allow, and the first could never be withdrawn.
func TestARevertOfARemovalKeepsTheRuleTheOtherNodesHold(t *testing.T) {
	for name, answer := range revertAnswers() {
		t.Run("revert "+name, func(t *testing.T) {
			s, second := onTwoNodes(t, nil, nil, answer)
			held := map[string]*smf_context.PDR{}
			for dir, tunnel := range tunnelsOf(second) {
				held[dir] = tunnel.PDR[cirRuleID]
			}
			allocated := func() (pdrs int) {
				for id := range uint16(50) {
					if second.UPF.HoldsPDR(id) {
						pdrs++
					}
				}
				return pdrs
			}
			pdrs, qers := allocated(), allocatedQERs(second.UPF)
			check := func(when string) {
				t.Helper()
				for dir, tunnel := range tunnelsOf(second) {
					if tunnel.PDR[cirRuleID] != held[dir] {
						t.Errorf("%s, the second node's %s tunnel has lost the PDR that node holds", when, dir)
					}
				}
				if got := allocated(); got != pdrs {
					t.Errorf("%s, %d PDRs are allocated on the second node, want %d", when, got, pdrs)
				}
				if got := allocatedQERs(second.UPF); !slices.Equal(got, qers) {
					t.Errorf("%s, QERs %v are allocated on the second node, want %v", when, got, qers)
				}
				if got := len(s.sm.PFCPContext[holderNodeIP].PDRs); got != pdrs {
					t.Errorf("%s, the second node's PFCP context names %d PDRs, want %d", when, got, pdrs)
				}
			}

			s.abandon(t, s.deleteDedicatedRule(), answer != nil)
			check("after the revert")
			if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP)); got != reissueSent {
				t.Fatalf("restoring the session gave outcome %d, want it sent", got)
			}
			check("after the restoration")
			for dir, tunnel := range tunnelsOf(s.anchor()) {
				if tunnel.PDR[cirRuleID] == nil {
					t.Errorf("the restoration does not install the committed rule on the first node's %s", dir)
				}
			}
		})
	}
}

// The restart of another node than the one a revert failed on has that node restored with the committed
// policy, and settles nothing: the first node still enforces the abandoned rules.
func TestARestorationOfAnotherNodeInstallsTheCommittedPolicy(t *testing.T) {
	s := failedRevertOnTwoNodes(t)
	if got := reissue(s.sm, *smf_context.NewNodeID(holderNodeIP)); got != reissueSent {
		t.Fatalf("restoring the session gave outcome %d, want it sent", got)
	}
	second := s.anchor().Next()
	for dir, tunnel := range tunnelsOf(second) {
		if len(tunnel.PDR) != 2 || tunnel.PDR[allowRuleID] == nil || tunnel.PDR[cirRuleID] == nil {
			t.Errorf("the restoration installs the rules %v on the %s, want the two committed ones", slices.Sorted(maps.Keys(tunnel.PDR)), dir)
		}
	}
	if !s.sm.RevertFailed || s.sm.FailedRevert == nil {
		t.Error("the failed revert was settled, though the node it failed on has not restarted")
	}
}

// Settling waits for a modification that is awaited, such as one deactivating the user plane: the build
// resets the record of the user planes yet to answer it.
func TestAFailedRevertIsNotSettledDuringAModification(t *testing.T) {
	s := failedRevertOnTwoNodes(t)
	s.sm.ChangeState(smf_context.SmStatePfcpModify)
	s.sm.AddPendingUPF(holderNodeIP)

	if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP)); got != reissueDeferred {
		t.Errorf("restoring the session gave outcome %d, want it deferred", got)
	}
	if !s.sm.HasPendingUPF(holderNodeIP) || s.sm.FailedRevert == nil {
		t.Error("the revert was settled while a modification was awaited")
	}
}

// The session a restoration settles is stored, or a restart of the SMF brings back the one the failed
// revert left.
func TestASettledSessionIsStored(t *testing.T) {
	for name, enabled := range map[string]bool{"datastore enabled": true, "datastore disabled": false} {
		t.Run(name, func(t *testing.T) {
			s := failedRevertOnTwoNodes(t)
			originalConfig, originalStore := factory.SmfConfig, storeSmContext
			t.Cleanup(func() { factory.SmfConfig, storeSmContext = originalConfig, originalStore })
			noKafka := false
			factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
				KafkaInfo: factory.KafkaInfo{EnableKafka: &noKafka}, EnableDbStore: enabled,
			}}
			stored := 0
			storeSmContext = func(sm *smf_context.SMContext) {
				sm.SMLock.Lock() // as the store does
				defer sm.SMLock.Unlock()
				stored++
				if sm.RevertFailed || sm.CurrentState() != smf_context.SmStateActive || s.anchor().UpLinkTunnel.PDR[addedRuleID] != nil {
					t.Errorf("what is stored is not the settled session: revert failed %t, state %s, rules %v",
						sm.RevertFailed, sm.CurrentState(), slices.Collect(maps.Keys(s.anchor().UpLinkTunnel.PDR)))
				}
			}

			for range 2 { // the second time, there is nothing to settle
				if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP)); got != reissueSent {
					t.Fatalf("restoring the session gave outcome %d, want it sent", got)
				}
				restorationGoroutines.Wait()
			}
			if want := map[bool]int{true: 1, false: 0}[enabled]; stored != want {
				t.Errorf("the session was stored %d times, want %d", stored, want)
			}
		})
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
