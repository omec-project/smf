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
			// Restored before, and not since: the count is compared with its value at the build.
			s.sm.PFCPContext[upfNodeIP].Reissued = 3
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

// Restoration does not wait for a modification that is out: while the lock is released for the
// exchange, it re-establishes the session with every rule in its tunnels, the one just built among
// them. The modification's refusal, or its failure to be sent, then says nothing of the rules the
// user plane holds, and the added rule is left in the tunnels rather than forgotten with its
// identifiers freed.
func TestAModificationARestorationOvertookIsNotTakenBack(t *testing.T) {
	for _, tc := range modificationFailures {
		if !tc.notHeld {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
				// reissue, as far as this concerns it: the rules are sent again under the lock.
				sm.SMLock.Lock()
				sm.PFCPContext[upfNodeIP].Reissued++
				sm.SMLock.Unlock()
				return tc.failure
			}

			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
				t.Fatal("a failed modification was reported as applied")
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
				if _, kept := tunnel.PDR[addedRuleID]; !kept {
					t.Error("the added rule's PDR left the tunnel, though a restoration sent it to the user plane")
				}
			}
		})
	}
}

// The ordering itself, with a real restoration: the anchor is restored while the modification adding
// a rule is out, its establishment carries the added rule, and the modification is then refused. The
// rule stays in the tunnels. A restoration whose establishment could not be sent carried nothing, and
// the rule is taken back.
func TestARealRestorationInTheSendWindowKeepsTheRulesItSent(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent bool
	}{
		{"establishment sent", true},
		{"establishment not sent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			s.sm.SubPfcpLog = zap.NewNop().Sugar()
			if tc.sent {
				restorationSends(t)
			} else {
				restorationSends(t, upfNodeIP)
			}
			restored := false
			sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
				restored = reissue(sm, upfNodeIP)
				return modificationFailures[0].failure
			}

			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
				t.Fatal("a failed modification was reported as applied")
			}
			if !restored {
				t.Fatal("the restoration did not run")
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
				if _, kept := tunnel.PDR[addedRuleID]; kept != tc.sent {
					t.Errorf("the added rule's PDR is in the tunnel: %v, want %v", kept, tc.sent)
				}
			}
		})
	}
}

// Only the nodes a restoration sent rules to keep them. Here another node's count moves and the
// anchor's does not, as when a restoration reached that node alone: the anchor's refusal still takes
// the added rule back there.
func TestANodeNoRestorationReachedIsStillTakenBack(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	const otherNodeIP = "10.0.0.8"
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.sm.PFCPContext[otherNodeIP] = &smf_context.PFCPSessionContext{}
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sm.SMLock.Lock()
		sm.PFCPContext[otherNodeIP].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.withAddedRule())); err == nil {
		t.Fatal("a failed modification was reported as applied")
	}
	for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
		if _, kept := tunnel.PDR[addedRuleID]; kept {
			t.Error("the added rule's PDR stayed on the anchor, which refused it; no restoration sent the anchor anything")
		}
	}
}

// Nor are the anchor's changed PDRs left changed: the anchor refused the change, and no restoration
// sent it anything.
func TestANodeNoRestorationReachedStillHasItsChangePutBack(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	const otherNodeIP = "10.0.0.8"
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.sm.PFCPContext[otherNodeIP] = &smf_context.PFCPSessionContext{}
	var qersSent map[uint32]bool
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sm.SMLock.Lock()
		qersSent = qerIDs(s.cirUL)
		sm.PFCPContext[otherNodeIP].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure
	}

	before := qerIDs(s.cirUL)
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); err == nil {
		t.Fatal("a failed modification was reported as applied")
	}
	if maps.Equal(qersSent, before) {
		t.Fatalf("the rate change left the dedicated rule's PDR on QERs %v; it changes nothing to put back", before)
	}
	if got := qerIDs(s.cirUL); !maps.Equal(got, before) {
		t.Errorf("the anchor's PDR is on QERs %v, want %v as before the change it refused", got, before)
	}
}

// A node's restorations are found through the NodeID its PFCP context was created with, not by
// resolving its address again: an FQDN UPF's address can move while the session is held, and its
// context stays under the address resolved when the session was allocated.
func TestARestorationOfANodeWhoseAddressMovedIsStillFound(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	const allocatedAt = "10.99.0.1"
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	recorded := s.sm.PFCPContext[upfNodeIP]
	recorded.NodeID = s.anchor().UPF.NodeID
	s.sm.PFCPContext = map[string]*smf_context.PFCPSessionContext{allocatedAt: recorded}
	var qersSent map[uint32]bool
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sm.SMLock.Lock()
		qersSent = qerIDs(s.cirUL)
		sm.PFCPContext[allocatedAt].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure
	}

	before := qerIDs(s.cirUL)
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); err == nil {
		t.Fatal("a failed modification was reported as applied")
	}
	if maps.Equal(qersSent, before) {
		t.Fatalf("the rate change left the dedicated rule's PDR on QERs %v; it changes nothing to put back", before)
	}
	if got := qerIDs(s.cirUL); !maps.Equal(got, qersSent) {
		t.Errorf("the PDR is on QERs %v; the restoration of the node it is on sent QERs %v", got, qersSent)
	}
}

// An established PDR the modification changed in place is not put back either: the restoration sent
// it as changed, and the SMF's copy stays what the user plane holds.
func TestAChangeARestorationOvertookIsNotPutBack(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	var qersSent map[uint32]bool
	var precedenceSent uint32
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sm.SMLock.Lock()
		// What the restoration's establishment carries: the PDR as it stands in the tunnel.
		qersSent, precedenceSent = qerIDs(s.cirUL), s.cirUL.Precedence
		sm.PFCPContext[upfNodeIP].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure
	}

	before := qerIDs(s.cirUL)
	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); err == nil {
		t.Fatal("a failed modification was reported as applied")
	}
	if maps.Equal(qersSent, before) {
		t.Fatalf("the rate change left the dedicated rule's PDR on QERs %v; it changes nothing to put back", before)
	}
	if got := qerIDs(s.cirUL); !maps.Equal(got, qersSent) || s.cirUL.Precedence != precedenceSent {
		t.Errorf("the PDR is on QERs %v, precedence %d; the restoration sent QERs %v, precedence %d",
			got, s.cirUL.Precedence, qersSent, precedenceSent)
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
			s.sm.PFCPContext[upfNodeIP].Reissued = 3 // restored before, and not since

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

// A revert a restoration overtook keeps the rule it brought back, as a modification does.
func TestAFailedRevertARestorationOvertookKeepsTheRuleItBroughtBack(t *testing.T) {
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
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sends++
		if sends == 1 {
			return nil // the removal
		}
		sm.SMLock.Lock()
		sm.PFCPContext[upfNodeIP].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure // its revert, refused
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if sends != 2 {
		t.Fatalf("sent %d requests, want the removal and its revert", sends)
	}
	for _, tunnel := range []*smf_context.GTPTunnel{s.anchor().UpLinkTunnel, s.anchor().DownLinkTunnel} {
		if _, kept := tunnel.PDR[cirRuleID]; !kept {
			t.Error("a PDR of the rule the revert brought back left the tunnel, though a restoration sent it to the user plane")
		}
	}
}

// A revert that changes an established PDR back, overtaken by a restoration, leaves the PDR as the
// restoration sent it, as a modification does.
func TestAChangeARevertsRestorationOvertookIsNotPutBack(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	var changed, qersSent map[uint32]bool
	var precedenceSent uint32
	sends := 0
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		sends++
		if sends == 1 {
			changed = qerIDs(s.cirUL)
			return nil // the rate change
		}
		sm.SMLock.Lock()
		qersSent, precedenceSent = qerIDs(s.cirUL), s.cirUL.Precedence
		sm.PFCPContext[upfNodeIP].Reissued++
		sm.SMLock.Unlock()
		return modificationFailures[0].failure // its revert, refused
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if sends != 2 {
		t.Fatalf("sent %d requests, want the rate change and its revert", sends)
	}
	if maps.Equal(qersSent, changed) {
		t.Fatalf("the revert left the dedicated rule's PDR on QERs %v; it changes nothing to put back", changed)
	}
	if got := qerIDs(s.cirUL); !maps.Equal(got, qersSent) || s.cirUL.Precedence != precedenceSent {
		t.Errorf("the PDR is on QERs %v, precedence %d; the restoration sent QERs %v, precedence %d",
			got, s.cirUL.Precedence, qersSent, precedenceSent)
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
