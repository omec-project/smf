// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/qos"
	"github.com/wmnsk/go-pfcp/ie"
	"go.uber.org/zap"
)

// modificationFailures are the ways SendPfcpSessionModifyReq fails, as it reports them, and whether
// the user plane then holds none of the modification.
var modificationFailures = []struct {
	name    string
	failure error
	notHeld bool
}{
	{"refused", fmt.Errorf("pfcp modification failure: %w", errModificationRefused), true},
	{"never sent", fmt.Errorf("pfcp session modification failed: %w", pfcp_message.ErrModificationNotSent), true},
	{"unanswered", errors.New("pfcp modification failure"), false},
}

// addedRuleID is a rule added beside the two-rule session's; its identifier is its QoS rule's.
const addedRuleID, addedQosID = "3", "2"

// withAddedRule is the session's decision with rule 3 added, on QoS data of its own.
func (s *twoRuleSession) withAddedRule() *models.SmPolicyDecision {
	flow := models.NewFlowInformation()
	flow.SetFlowDescription("permit out ip from 192.168.250.2/32 to assigned")
	flow.SetPackFiltId("7")
	added := models.NewPccRule(addedRuleID)
	added.SetRefQosData([]string{addedQosID})
	added.SetPrecedence(100)
	added.SetFlowInfos([]models.FlowInformation{*flow})
	qosData := models.NewQosData(addedQosID)
	qosData.SetVar5qi(2)

	allowRule, cirRule := s.allowRule, s.cirRule
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{allowRuleID: &allowRule, cirRuleID: &cirRule, addedRuleID: added})
	decision.SetQosDecs(map[string]*models.QosData{allowQosID: &s.allowQos, cirQosID: &s.cirQosSent, addedQosID: qosData})
	return roundTrip(decision)
}

// anchor is the node the session's rules are on.
func (s *twoRuleSession) anchor() *smf_context.DataPathNode {
	return s.sm.Tunnel.DataPathPool[1].FirstDPNode
}

// pdrIEs are the Create PDR and Update PDR IEs of the modification param describes.
func pdrIEs(t *testing.T, param *pfcpParam) []*ie.IE {
	t.Helper()
	req, err := pfcp_message.BuildPfcpSessionModificationRequest(1, 1, 2, net.ParseIP("10.0.0.1"),
		param.pdrList, param.farList, param.qerList, param.removePDR, param.removeFAR, param.removeQER)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	return append(append([]*ie.IE(nil), req.CreatePDR...), req.UpdatePDR...)
}

// pdrIDsOf are the IDs of the PDRs that the IEs of type typ (Create or Update PDR) in ies name.
func pdrIDsOf(t *testing.T, ies []*ie.IE, typ uint16) []uint16 {
	t.Helper()
	var ids []uint16
	for _, i := range ies {
		if i.Type != typ {
			continue
		}
		id, err := i.PDRID()
		if err != nil {
			t.Fatalf("a PDR in the request has no PDR ID: %v", err)
		}
		ids = append(ids, id)
	}
	return ids
}

// A modification the user plane refuses applied none of it (TS 29.244 clause 6.3.3.3), and one never
// sent never reached it, so the SMF takes back the rule it added: the rule's PDRs and FARs leave the
// tunnels. Left behind, its PDRs were named in an Update PDR by every later modification, which the
// user plane refuses for naming rules it does not hold, and re-installed by restoration when the UPF
// restarted. The rule added again is built afresh. A modification that went unanswered may have been
// applied, and is not taken back.
func TestAModificationTheUserPlaneDoesNotHoldIsTakenBack(t *testing.T) {
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			var sent []*pfcpParam
			sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, param *pfcpParam) error {
				sent = append(sent, param)
				return tc.failure
			}
			apply := func(decision *models.SmPolicyDecision) {
				t.Helper()
				if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
					t.Fatal("a failed modification was reported as applied")
				}
			}

			apply(s.withAddedRule())
			added := pdrIDsOf(t, pdrIEs(t, sent[0]), ie.CreatePDR)
			if len(added) != 2 {
				t.Fatalf("the request adding the rule creates PDRs %v, want its uplink and downlink PDRs", added)
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
				if _, kept := tunnel.PDR[addedRuleID]; kept == tc.notHeld {
					t.Errorf("the added rule's PDR is in the tunnel: %v, want %v", kept, !tc.notHeld)
				}
			}
			if !tc.notHeld {
				return
			}

			// An unrelated modification: the dedicated rule's rate changes.
			apply(s.rateChange())
			for _, id := range pdrIDsOf(t, pdrIEs(t, sent[1]), ie.UpdatePDR) {
				if slices.Contains(added, id) {
					t.Errorf("a later modification updates PDR %d, which the failed request was to create", id)
				}
			}

			apply(s.withAddedRule())
			if again := pdrIDsOf(t, pdrIEs(t, sent[2]), ie.CreatePDR); len(again) != 2 {
				t.Errorf("the request adding the rule again creates PDRs %v, want its uplink and downlink PDRs", again)
			}
		})
	}
}

// A revert that brings back a removed rule builds its PDRs afresh. Refused or never sent, it takes
// them back: they leave the tunnels, where they were rules the user plane does not hold. One that
// went unanswered keeps them, as the user plane may have created them.
func TestAFailedRevertOfARemovalTakesBackTheRuleItBroughtBack(t *testing.T) {
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
			t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			s.withConnection(true)
			flow := models.NewFlowInformation()
			flow.SetFlowDescription("permit out ip from 192.168.250.1/32 to assigned")
			flow.SetPackFiltId("5")
			s.cirRule.SetFlowInfos([]models.FlowInformation{*flow})
			committedRule := s.cirRule
			s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule

			sends := 0
			sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
				sends++
				if sends == 1 {
					return nil // the removal
				}
				return tc.failure // its revert
			}
			sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
				t.Fatal("the undeliverable modification was reported as delivered")
			}
			if sends != 2 {
				t.Fatalf("sent %d requests, want the removal and its revert", sends)
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
				if _, kept := tunnel.PDR[cirRuleID]; kept == tc.notHeld {
					t.Errorf("a PDR of the rule the revert brought back is in the tunnel: %v, want %v", kept, !tc.notHeld)
				}
			}
		})
	}
}

// A revert of a removal that cannot be built in full -- here the session AMBR its rules would need is
// gone -- is not sent, and takes back what it did build: the brought-back rule's PDRs.
func TestAnUnbuiltRevertOfARemovalTakesBackTheRuleItBroughtBack(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	flow := models.NewFlowInformation()
	flow.SetFlowDescription("permit out ip from 192.168.250.1/32 to assigned")
	flow.SetPackFiltId("5")
	s.cirRule.SetFlowInfos([]models.FlowInformation{*flow})
	committedRule := s.cirRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule

	sends := 0
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		sends++
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		s.emptyNode()
		s.sm.SmPolicyData.SmCtxtSessionRules.ActiveRule = nil
		return errors.New("amf unreachable")
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if sends != 1 {
		t.Fatalf("sent %d requests, want the removal alone: the revert could not be built", sends)
	}
	for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
		if pdr, kept := tunnel.PDR[cirRuleID]; kept {
			t.Errorf("PDR %d of the rule the unbuilt revert brought back is in the tunnel", pdr.PDRID)
		}
	}
}

// A restoration leaves the session alone while a policy update's request, or its revert's, is out: the
// request's rules are in the tunnels already, and an establishment carrying them would have the user
// plane enforce rules the answer then takes back. Whatever the answer, the session can be restored once
// it is acted on, and the tunnels then hold no rule the policy does not.
func TestARestorationWaitsForAPolicyUpdatesExchange(t *testing.T) {
	refused := modificationFailures[0].failure
	for _, tc := range []struct {
		name      string
		decision  func(*twoRuleSession) *models.SmPolicyDecision
		answers   []error // to the modification, then to its revert
		delivered bool    // whether the UE's Command could be sent
		added     bool    // whether the added rule is the session's afterwards
	}{
		{"modification accepted", (*twoRuleSession).withAddedRule, []error{nil}, true, true},
		{"modification refused", (*twoRuleSession).withAddedRule, []error{refused}, true, false},
		{"revert accepted", (*twoRuleSession).withAddedRule, []error{nil, nil}, false, false},
		{"revert refused", (*twoRuleSession).rateChange, []error{nil, refused}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
			t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

			const otherNodeIP = "10.0.0.8"
			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			s.withConnection(true)
			s.sm.SubPfcpLog = zap.NewNop().Sugar()
			// A delivered Command arms T3591, which would fire during a later test.
			t.Cleanup(func() {
				s.sm.SMLock.Lock()
				defer s.sm.SMLock.Unlock()
				s.sm.StopT3591()
			})
			s.sm.PFCPContext[upfNodeIP].RemoteSEID = 7
			s.sm.PFCPContext[otherNodeIP] = &smf_context.PFCPSessionContext{NodeID: *smf_context.NewNodeID(otherNodeIP), RemoteSEID: 8}

			sends := 0
			sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
				// The restart may be of either node: restoring one sends the other a modification.
				for nodeIP, seid := range map[string]uint64{upfNodeIP: 7, otherNodeIP: 8} {
					if got := reissue(sm, *smf_context.NewNodeID(nodeIP), nodeIP); got != reissueDeferred {
						t.Errorf("restoring %s while request %d is out gave outcome %d, want it deferred", nodeIP, sends+1, got)
					}
					if got := sm.PFCPContext[nodeIP].RemoteSEID; got != seid {
						t.Errorf("the deferred restoration of %s left its remote SEID %d, want %d", nodeIP, got, seid)
					}
				}
				answer := tc.answers[sends]
				sends++
				return answer
			}
			sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
				if tc.delivered {
					return nil
				}
				return errors.New("amf unreachable")
			}

			err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, tc.decision(s)))
			if applied := tc.delivered && tc.answers[0] == nil; (err == nil) != applied {
				t.Fatalf("the modification returned %v, want applied: %v", err, applied)
			}
			if sends != len(tc.answers) {
				t.Fatalf("sent %d requests, want %d", sends, len(tc.answers))
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
				if _, held := tunnel.PDR[addedRuleID]; held != tc.added {
					t.Errorf("the added rule's PDR is in the tunnel a restoration installs from: %v, want %v", held, tc.added)
				}
			}
			// Whether the session is restored is what is asked here; with no activated path, nothing is
			// posted to the network.
			s.sm.Tunnel.DataPathPool[1].Activated = false
			if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP), upfNodeIP); got != reissueSent {
				t.Errorf("restoring the anchor after the exchange gave outcome %d, want it sent", got)
			}
		})
	}
}

// The identifiers of a rule taken back are returned whether or not the UPF is associated. A restarted UPF
// refuses the modification while it is yet to re-associate, and the rule's PDRs leave the tunnels then
// like at any other time: nothing would return their identifiers later.
func TestARuleTakenBackFromAnUnassociatedUPFReturnsItsIdentifiers(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	upf := s.anchor().UPF
	var added []*smf_context.PDR
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
			if pdr := tunnel.PDR[addedRuleID]; pdr != nil {
				added = append(added, pdr)
			}
		}
		upf.UPFStatus = smf_context.NotAssociated // its restart is noticed while the request is out
		return modificationFailures[0].failure
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
		t.Fatal("a refused modification was reported as applied")
	}
	if len(added) != 2 {
		t.Fatalf("the modification built %d PDRs for the added rule, want its uplink and downlink PDRs", len(added))
	}
	for _, pdr := range added {
		if upf.HoldsPDR(pdr.PDRID) {
			t.Errorf("PDR %d of the rule taken back was not returned to the pool", pdr.PDRID)
		}
		if upf.HoldsFAR(pdr.FAR.FARID) {
			t.Errorf("FAR %d of the rule taken back was not returned to the pool", pdr.FAR.FARID)
		}
	}
}

// A restoration leaves the session alone from the abandonment of a modification, not only from when its
// revert is sent. In between, the abandoned rules are still in the tunnels, and an establishment sent
// then would install them and leave the revert no remote SEID to address.
func TestARestorationWaitsForARevertThatIsOwed(t *testing.T) {
	originalPfcp, originalN1N2, originalRestore := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg, restoreUserPlaneAsync
	t.Cleanup(func() {
		sendPfcpSessionModifyReq, sendQosN1N2TransferMsg, restoreUserPlaneAsync = originalPfcp, originalN1N2, originalRestore
	})

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	s.sm.SubPfcpLog = zap.NewNop().Sugar()
	const remoteSEID = 7
	s.sm.PFCPContext[upfNodeIP].RemoteSEID = remoteSEID

	var seids []uint64
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		seids = append(seids, sm.PFCPContext[upfNodeIP].RemoteSEID)
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }
	// The revert is held back, as its goroutine is until it is scheduled and has the lock.
	var revert func()
	restoreUserPlaneAsync = func(sm *smf_context.SMContext, abandoned *qos.PolicyUpdate) {
		revert = func() { restoreUserPlane(sm, abandoned) }
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}
	s.sm.SMLock.Lock()
	abandonModificationUnderLock(s.sm, "n1_reject", "ue_refused")
	s.sm.SMLock.Unlock()
	if revert == nil {
		t.Fatal("the abandoned modification started no revert")
	}

	if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP), upfNodeIP); got != reissueDeferred {
		t.Errorf("restoring the session while its revert is owed gave outcome %d, want it deferred", got)
	}
	revert()
	if len(seids) != 2 || seids[1] != remoteSEID {
		t.Errorf("the modification and its revert were addressed to SEIDs %v, want both to %d", seids, remoteSEID)
	}
	for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
		if _, held := tunnel.PDR[addedRuleID]; held {
			t.Error("the abandoned rule's PDR is in the tunnel a restoration installs from")
		}
	}

	// With no activated path, nothing is posted to the network.
	s.sm.Tunnel.DataPathPool[1].Activated = false
	if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP), upfNodeIP); got != reissueSent {
		t.Errorf("restoring the session after the revert gave outcome %d, want it sent", got)
	}
}

// A rule taken back returns the identifiers of the QERs only it carried: its PDRs are gone from the
// tunnels, so the session's release no longer finds them. The session QER, which the rules that remain
// carry, and those rules' own flow QERs stay allocated -- also in a session read back from the datastore,
// where each PDR holds its own copy of them. A session QER built for the rule alone goes with it. A
// modification that went unanswered keeps them all, as the user plane may hold them.
func TestARuleTakenBackReturnsTheQERsOnlyItCarried(t *testing.T) {
	for _, session := range []struct {
		name              string
		restored, emptied bool
		built             int // the QERs built for the added rule
	}{
		{"established rules remain", false, false, 2},
		{"restored from the datastore", true, false, 2},
		{"no other rule on the node", false, true, 3},
	} {
		for _, tc := range modificationFailures {
			t.Run(session.name+", "+tc.name, func(t *testing.T) {
				originalPfcp := sendPfcpSessionModifyReq
				t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

				s := newTwoRuleSession(t, session.restored)
				s.withPfcpContext()
				if session.emptied {
					s.emptyNode()
				}
				established := []*smf_context.QER{s.sessQER, s.allowULQER, s.allowDLQER, s.cirULQER, s.cirDLQER}
				built := map[uint32]bool{}
				sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
					for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
						for _, qer := range tunnel.PDR[addedRuleID].QER {
							built[qer.QERID] = true
						}
					}
					for _, qer := range established {
						delete(built, qer.QERID)
					}
					return tc.failure
				}

				if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
					t.Fatal("a failed modification was reported as applied")
				}
				if len(built) != session.built {
					t.Fatalf("the modification built QERs %v for the added rule, want %d", built, session.built)
				}
				upf := s.anchor().UPF
				for id := range built {
					if held := upf.HoldsQER(id); held == tc.notHeld {
						t.Errorf("QER %d built for the added rule is allocated: %v, want %v", id, held, !tc.notHeld)
					}
				}
				for _, qer := range established {
					if !upf.HoldsQER(qer.QERID) {
						t.Errorf("QER %d of the established rules was returned to the pool", qer.QERID)
					}
				}
			})
		}
	}
}

// A revert addressed to a user plane that restarted fails: that node no longer knows the session (TS
// 29.244 clause 6.3.3.3), or does not answer. The restoration that follows installs the committed policy
// and not the abandoned one, and the session can be modified again. The restart of another user plane
// settles nothing, since the one the revert failed on still enforces the abandoned rules.
func TestARestorationInstallsTheCommittedPolicyAfterAFailedRevert(t *testing.T) {
	for _, change := range []struct {
		name     string
		decision func(*twoRuleSession) *models.SmPolicyDecision
	}{
		{"rule added", (*twoRuleSession).withAddedRule},
		{"rate changed", (*twoRuleSession).rateChange},
		{"rule deleted", (*twoRuleSession).deleteDedicatedRule},
	} {
		for _, tc := range modificationFailures {
			t.Run(change.name+", "+tc.name, func(t *testing.T) {
				originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
				t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

				const otherNodeIP = "10.0.0.8"
				s := newTwoRuleSession(t, false)
				s.withPfcpContext()
				s.withConnection(true)
				s.sm.SubPfcpLog = zap.NewNop().Sugar()
				s.sm.PFCPContext[upfNodeIP].RemoteSEID = 7
				s.sm.PFCPContext[otherNodeIP] = &smf_context.PFCPSessionContext{NodeID: *smf_context.NewNodeID(otherNodeIP), RemoteSEID: 8}
				flow := models.NewFlowInformation()
				flow.SetFlowDescription("permit out ip from 192.168.250.1/32 to assigned")
				flow.SetPackFiltId("5")
				s.cirRule.SetFlowInfos([]models.FlowInformation{*flow})
				committedRule := s.cirRule
				s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule
				// The rates of the fixture's QoS data and session AMBR, as establishment programs them.
				committed := smf_context.MBR{ULMBR: 3000, DLMBR: 6000}
				s.cirULQER.MBR, s.cirDLQER.MBR = &committed, &committed
				s.sessQER.MBR = &smf_context.MBR{ULMBR: 150000, DLMBR: 200000}

				var abandoned []*smf_context.PDR
				sends := 0
				sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
					sends++
					if sends == 1 {
						return nil // the modification
					}
					for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
						if pdr := tunnel.PDR[addedRuleID]; pdr != nil {
							abandoned = append(abandoned, pdr)
						}
					}
					return tc.failure // its revert
				}
				sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

				if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, change.decision(s))); err == nil {
					t.Fatal("the undeliverable modification was reported as delivered")
				}
				if sends != 2 || !s.sm.RevertFailed {
					t.Fatalf("sent %d requests, revert failed: %v; want the modification and its failed revert", sends, s.sm.RevertFailed)
				}

				if revertFailedOn(s.sm, otherNodeIP) {
					t.Error("the restart of another node settles the revert that failed on this one")
				}
				if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP), upfNodeIP); got != reissueSent {
					t.Fatalf("restoring the session gave outcome %d, want it sent", got)
				}

				if s.sm.RevertFailed || s.sm.FailedRevert != nil {
					t.Error("the restored session is still marked as one whose revert failed")
				}
				if got := s.sm.CurrentState(); got != smf_context.SmStateActive {
					t.Errorf("the restored session is %s, want it active", got)
				}
				for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
					if len(tunnel.PDR) != 2 || tunnel.PDR[allowRuleID] == nil || tunnel.PDR[cirRuleID] == nil {
						t.Fatalf("the restoration installs the rules %v, want the two committed ones", slices.Sorted(maps.Keys(tunnel.PDR)))
					}
					carried := tunnel.PDR[cirRuleID].QER
					if len(carried) != 2 {
						t.Fatalf("the dedicated rule carries %d QERs, want its own and the session's", len(carried))
					}
					if !slices.ContainsFunc(carried, func(qer *smf_context.QER) bool { return qer.QERID == s.sessQER.QERID }) {
						t.Error("the dedicated rule does not carry the session QER")
					}
					if !slices.ContainsFunc(carried, func(qer *smf_context.QER) bool { return *qer.MBR == committed }) {
						t.Errorf("the dedicated rule carries no QER at its committed rate %v", committed)
					}
				}
				for _, pdr := range abandoned {
					if s.anchor().UPF.HoldsPDR(pdr.PDRID) || s.anchor().UPF.HoldsFAR(pdr.FAR.FARID) {
						t.Errorf("PDR %d of the abandoned rule, or its FAR, was not returned to the pool", pdr.PDRID)
					}
				}
			})
		}
	}
}

// undeliveredRemoval leaves the session with a failed revert of a rule's removal: the user plane accepts
// the removal, the UE's Command cannot be sent, and the revert is not built, since the committed rule it
// brings back has no flow information to build a PDR from.
func (s *twoRuleSession) undeliveredRemoval(t *testing.T) {
	t.Helper()
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error { return nil }
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if !s.sm.RevertFailed {
		t.Fatal("the revert that could not be built is not recorded as failed")
	}
}

// A failed revert that cannot be applied to the session's rules leaves them the abandoned ones, so the
// session is not restored with them.
func TestASessionWhoseFailedRevertCannotBeAppliedIsNotRestored(t *testing.T) {
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	s.sm.SubPfcpLog = zap.NewNop().Sugar()
	const remoteSEID = 7
	s.sm.PFCPContext[upfNodeIP].RemoteSEID = remoteSEID
	s.undeliveredRemoval(t)

	if got := reissue(s.sm, *smf_context.NewNodeID(upfNodeIP), upfNodeIP); got != reissueUnsettled {
		t.Errorf("restoring the session gave outcome %d, want it unsettled", got)
	}
	if got := s.sm.PFCPContext[upfNodeIP].RemoteSEID; got != remoteSEID {
		t.Errorf("the session's remote SEID is %d, want %d: no establishment was to be sent", got, remoteSEID)
	}
	if !s.sm.RevertFailed || s.sm.FailedRevert == nil {
		t.Error("the session is no longer marked as one whose revert failed")
	}
}

// The restart leaves such a session with no user plane, and no later sweep comes for it, so the run
// releases it with the others it could not restore.
func TestARunReleasesASessionWhoseFailedRevertCannotBeApplied(t *testing.T) {
	restoreQuickly(t)
	s := newTwoRuleSession(t, false)
	pooled := sessionOn(t, "imsi-208930000000181", 1, upfNodeIP)
	pooled.SMLock.Lock()
	pooled.Tunnel, pooled.PDUAddress = s.sm.Tunnel, s.sm.PDUAddress
	pooled.SmPolicyData = s.sm.SmPolicyData
	pooled.PDUAddress.UpfProvided = true // not from a pool of this SMF, to return it to
	pooled.PFCPContext[upfNodeIP].PDRs = map[uint16]*smf_context.PDR{}
	pooled.SMContextState = smf_context.SmStateActive
	pooled.SMLock.Unlock()
	s.sm = pooled
	s.withConnection(true)
	s.undeliveredRemoval(t)
	upf := s.anchor().UPF
	if !upf.HoldsPDR(s.allowUL.PDRID) {
		t.Fatal("precondition: the session's uplink PDR is not allocated from its UPF")
	}

	restoreSessions(*smf_context.NewNodeID(upfNodeIP), upfNodeIP, &restorationRun{})

	if smf_context.GetSMContext(pooled.Ref) != nil {
		t.Error("the run left a session in the pool with no user plane")
	}

	// Its rules' identifiers go back to the UPF's pools: nothing returns them once the context is gone.
	for _, pdr := range []*smf_context.PDR{s.allowUL, s.allowDL} {
		if upf.HoldsPDR(pdr.PDRID) || upf.HoldsFAR(pdr.FAR.FARID) {
			t.Errorf("the released session still holds its PDR %d or FAR %d", pdr.PDRID, pdr.FAR.FARID)
		}
		for _, qer := range pdr.QER {
			if upf.HoldsQER(qer.QERID) {
				t.Errorf("the released session still holds QER %d of its PDR %d", qer.QERID, pdr.PDRID)
			}
		}
	}
}

// The node a session is held on is told by the PFCP context it was allocated, not by the node's address
// as it resolves now: an FQDN UPF's address can move under the DNS refresh in between.
func TestAFailedRevertIsMatchedToItsNodeAfterItsAddressMoved(t *testing.T) {
	const fqdn, allocatedIP, movedIP = "upf.revert-drift.test", "10.0.0.17", "10.0.0.18"
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(allocatedIP))
	nodeID := *smf_context.NewNodeID(fqdn)

	s := newTwoRuleSession(t, false)
	s.sm.SubPfcpLog = zap.NewNop().Sugar()
	s.anchor().UPF.NodeID = nodeID
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(nodeID) })
	s.sm.PFCPContext = map[string]*smf_context.PFCPSessionContext{allocatedIP: {NodeID: nodeID, RemoteSEID: 7}}
	s.sm.FailedRevert = &qos.PolicyUpdate{}
	smf_context.InsertDnsHostIp(fqdn, net.ParseIP(movedIP))

	if !revertFailedOn(s.sm, allocatedIP) {
		t.Error("the failed revert is not found on the node the session was allocated on")
	}
	if revertFailedOn(s.sm, movedIP) {
		t.Error("the failed revert is found under an address the session is not held under")
	}
	markRulesUncreated(s.sm, allocatedIP)
	if s.allowUL.State != smf_context.RULE_INITIAL {
		t.Error("the rules on that node are not marked for the establishment to carry")
	}
}
