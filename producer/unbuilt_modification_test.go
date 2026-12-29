// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// A modification the SMF could not build in full is not sent. The update is committed and the UE
// told once the user plane has accepted what was built, so a rule left without a PDR or flow QER,
// or a PDR left on its old rates, would be enforced differently from what the UE and the policy
// record say. The revert refused a partial build already; a forward modification sent it.
func TestAModificationThatCannotBeBuiltInFullIsNotSent(t *testing.T) {
	sent := func(t *testing.T) *int {
		t.Helper()
		original, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
		t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = original, originalN1N2 })

		count := 0
		sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
			count++
			return nil
		}
		sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }
		return &count
	}

	// refused applies the update and checks what a refusal leaves: nothing sent, no procedure
	// running, nothing pending, and the session in the state it was in.
	refused := func(t *testing.T, s *twoRuleSession, update *qos.PolicyUpdate, count *int) {
		t.Helper()
		s.sm.ChangeState(smf_context.SmStateActive)
		s.sm.NwModificationPending = false

		err := ApplyModification(s.sm, update)
		if !errors.Is(err, ErrPfcpModifyFailed) {
			t.Fatalf("ApplyModification returned %v, want %v", err, ErrPfcpModifyFailed)
		}
		if *count != 0 {
			t.Errorf("%d modification(s) were sent to the user plane, want none", *count)
		}
		if s.sm.NwModificationPending || s.sm.NwModificationUnsent {
			t.Error("the refused modification is left looking as though it were running")
		}
		if len(s.sm.SmPolicyUpdates) != 0 {
			t.Errorf("%d update(s) left pending, want the refused one discarded", len(s.sm.SmPolicyUpdates))
		}
		if s.sm.SMContextState != smf_context.SmStateActive {
			t.Errorf("the session is %s, want it left Active", s.sm.SMContextState)
		}
	}

	t.Run("an added rule left without its flow QER leaves no PDR in the tunnels", func(t *testing.T) {
		count := sent(t)
		s := newTwoRuleSession(t, false)
		s.withPfcpContext()
		decision := s.addAppRule()
		// The rule names QoS data the decision does not carry, so its flow QERs cannot be built.
		delete(*decision.QosDecs, "2")

		refused(t, s, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision), count)

		node := s.sm.Tunnel.DataPathPool[1].FirstDPNode
		for dir, tunnel := range tunnelsOf(node) {
			if _, ok := tunnel.PDR["app"]; ok {
				t.Errorf("the %s tunnel still holds the PDR of the rule that was not sent", dir)
			}
			if len(tunnel.PDR) != 2 {
				t.Errorf("the %s tunnel holds %d PDRs, want the 2 established", dir, len(tunnel.PDR))
			}
		}
		if _, ok := s.sm.SmPolicyData.SmCtxtPccRules.PccRules["app"]; ok {
			t.Error("the refused rule was committed to the session's policy")
		}
	})

	t.Run("a rule whose uplink F-TEID is unknown keeps its PDRs as they were", func(t *testing.T) {
		count := sent(t)
		s := newTwoRuleSession(t, false)
		// Still carrying the CHOOSE it was established with, on a tunnel that has no TEID recorded.
		chosen := &smf_context.FTEID{Ch: true}
		s.cirUL.PDI.LocalFTeid = chosen
		s.sm.Tunnel.DataPathPool[1].FirstDPNode.UpLinkTunnel.TEID = 0
		heldQERs, heldPrecedence, heldState := qerIDs(s.cirUL), s.cirUL.Precedence, s.cirUL.State
		heldDLQERs := qerIDs(s.cirDL)

		refused(t, s, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange()), count)

		same := func(got, want map[uint32]bool) bool {
			if len(got) != len(want) {
				return false
			}
			for id := range want {
				if !got[id] {
					return false
				}
			}
			return true
		}
		if got := qerIDs(s.cirUL); !same(got, heldQERs) {
			t.Errorf("the uplink PDR carries QERs %v, want %v", got, heldQERs)
		}
		if got := qerIDs(s.cirDL); !same(got, heldDLQERs) {
			t.Errorf("the downlink PDR carries QERs %v, want %v", got, heldDLQERs)
		}
		if s.cirUL.Precedence != heldPrecedence || s.cirUL.State != heldState || s.cirUL.PDI.LocalFTeid != chosen {
			t.Errorf("the uplink PDR was left changed: precedence %d, state %v", s.cirUL.Precedence, s.cirUL.State)
		}
		if got := s.sm.SmPolicyData.SmCtxtQosData.QosData[cirQosID]; got.GetMaxbrUl() != s.cirQosSent.GetMaxbrUl() {
			t.Errorf("the refused rates were committed: %q", got.GetMaxbrUl())
		}
	})

	t.Run("a modification that builds in full is sent", func(t *testing.T) {
		count := sent(t)
		s := newTwoRuleSession(t, false)
		t.Cleanup(func() {
			s.sm.SMLock.Lock()
			s.sm.StopT3591()
			s.sm.SMLock.Unlock()
		})
		s.sm.ChangeState(smf_context.SmStateActive)
		s.sm.NwModificationPending = false

		// The control for the two above: nothing is refused when nothing failed to build.
		if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); errors.Is(err, ErrPfcpModifyFailed) {
			t.Fatalf("a modification that builds in full was refused: %v", err)
		}
		if *count != 1 {
			t.Errorf("%d modification(s) were sent, want 1", *count)
		}
	})
}

// discardBuiltRules gives back what the tunnel build took for the rules an update adds, and
// touches no other rule.
func TestDiscardBuiltRulesGivesBackOnlyTheAddedRulesPDRs(t *testing.T) {
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())}

	param := BuildPfcpParam(s.sm)
	if len(param.pdrList) == 0 {
		t.Fatal("the build made no PDR for the added rule")
	}
	node := s.sm.Tunnel.DataPathPool[1].FirstDPNode
	if node.UpLinkTunnel.PDR["app"] == nil || node.DownLinkTunnel.PDR["app"] == nil {
		t.Fatal("the build left the added rule without a PDR in a tunnel")
	}

	discardBuiltRules(s.sm, addedPccRules(s.sm), param)

	for dir, tunnel := range tunnelsOf(node) {
		if tunnel.PDR["app"] != nil {
			t.Errorf("the %s tunnel still holds the added rule's PDR", dir)
		}
		if tunnel.PDR[allowRuleID] == nil || tunnel.PDR[cirRuleID] == nil {
			t.Errorf("the %s tunnel lost an established rule's PDR", dir)
		}
	}
}

// A path of more than one UPF has the added rule's PDRs built on every node, so a refused build
// gives back every node's: each tunnel, each PFCP context, each UPF's identifiers. The rules the
// session was established with stay on both nodes.
func TestDiscardBuiltRulesGivesBackEveryNodeOfThePath(t *testing.T) {
	const secondNodeIP = "10.0.0.8"

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()

	upf2 := smf_context.NewUPF(smf_context.NewNodeID(secondNodeIP), nil)
	upf2.UPFStatus = smf_context.AssociatedSetUpSuccess
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(upf2.NodeID) })

	newPDR := func() *smf_context.PDR {
		pdr, err := upf2.AddPDR()
		if err != nil {
			t.Fatalf("AddPDR: %v", err)
		}
		return pdr
	}
	held := map[string]*smf_context.PDR{"ul": newPDR(), "dl": newPDR()}
	built := map[string]*smf_context.PDR{"ul": newPDR(), "dl": newPDR()}
	second := &smf_context.DataPathNode{
		UPF: upf2,
		UpLinkTunnel: &smf_context.GTPTunnel{PDR: map[string]*smf_context.PDR{
			allowRuleID: held["ul"], "app": built["ul"],
		}},
		DownLinkTunnel: &smf_context.GTPTunnel{PDR: map[string]*smf_context.PDR{
			allowRuleID: held["dl"], "app": built["dl"],
		}},
	}
	first := s.sm.Tunnel.DataPathPool[1].FirstDPNode
	first.AddNext(second)
	s.sm.PFCPContext[secondNodeIP] = &smf_context.PFCPSessionContext{
		NodeID: upf2.NodeID,
		PDRs: map[uint16]*smf_context.PDR{
			held["ul"].PDRID: held["ul"], held["dl"].PDRID: held["dl"],
			built["ul"].PDRID: built["ul"], built["dl"].PDRID: built["dl"],
		},
	}
	// The first node's PDRs for the added rule, as the build makes them.
	firstBuilt := map[string]*smf_context.PDR{}
	for dir, tunnel := range map[string]*smf_context.GTPTunnel{"ul": first.UpLinkTunnel, "dl": first.DownLinkTunnel} {
		pdr, err := first.UPF.AddPDR()
		if err != nil {
			t.Fatalf("AddPDR: %v", err)
		}
		tunnel.PDR["app"] = pdr
		firstBuilt[dir] = pdr
		s.sm.PFCPContext[upfNodeIP].PDRs[pdr.PDRID] = pdr
	}
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())}

	discardBuiltRules(s.sm, addedPccRules(s.sm), &pfcpParam{})

	for name, node := range map[string]*smf_context.DataPathNode{"first": first, "second": second} {
		for dir, tunnel := range tunnelsOf(node) {
			if tunnel.PDR["app"] != nil {
				t.Errorf("the %s node's %s tunnel still holds the added rule's PDR", name, dir)
			}
			if tunnel.PDR[allowRuleID] == nil {
				t.Errorf("the %s node's %s tunnel lost an established rule's PDR", name, dir)
			}
		}
	}

	ctx2 := s.sm.PFCPContext[secondNodeIP].PDRs
	for dir, pdr := range built {
		if ctx2[pdr.PDRID] != nil {
			t.Errorf("the second node's PFCP context still holds the added %s PDR", dir)
		}
	}
	for dir, pdr := range held {
		if ctx2[pdr.PDRID] == nil {
			t.Errorf("the second node's PFCP context lost the established %s PDR", dir)
		}
	}
	for dir, pdr := range firstBuilt {
		if s.sm.PFCPContext[upfNodeIP].PDRs[pdr.PDRID] != nil {
			t.Errorf("the first node's PFCP context still holds the added %s PDR", dir)
		}
	}

	// The identifiers are given back to the second UPF's pools, the established rules' kept.
	for dir, pdr := range built {
		if upf2.HoldsPDR(pdr.PDRID) {
			t.Errorf("PDR %d of the second node's added %s rule was not returned to its pool", pdr.PDRID, dir)
		}
		if upf2.HoldsFAR(pdr.FAR.FARID) {
			t.Errorf("FAR %d of the second node's added %s rule was not returned to its pool", pdr.FAR.FARID, dir)
		}
	}
	for dir, pdr := range held {
		if !upf2.HoldsPDR(pdr.PDRID) || !upf2.HoldsFAR(pdr.FAR.FARID) {
			t.Errorf("the second node's established %s rule lost its PDR or FAR identifier", dir)
		}
	}
}

// tunnelsOf names a node's two tunnels by direction.
func tunnelsOf(node *smf_context.DataPathNode) map[string]*smf_context.GTPTunnel {
	return map[string]*smf_context.GTPTunnel{"uplink": node.UpLinkTunnel, "downlink": node.DownLinkTunnel}
}

// allocatedQERs are the identifiers of the QERs allocated from upf's pool.
func allocatedQERs(upf *smf_context.UPF) (ids []uint32) {
	for id := range uint32(50) {
		if upf.HoldsQER(id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// The QERs a build allocated are returned whether or not a PDR carries them: a session QER built for rules
// that then got no PDR, and the flow QERs of established rules, which are put back on their old ones. A
// modification that went unanswered keeps its own, as the user plane may hold them.
func TestTheQERsOfAModificationNotAppliedAreReturned(t *testing.T) {
	t.Run("session QER of a rule that could not be built", func(t *testing.T) {
		s := newTwoRuleSession(t, false)
		s.withPfcpContext()
		s.emptyNode()
		before := allocatedQERs(s.anchor().UPF)
		decision := s.withAddedRule()
		decision.GetPccRules()[addedRuleID].FlowInfos = nil // nothing to build a PDR from

		if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
			t.Fatal("a modification that could not be built was reported as applied")
		}
		if after := allocatedQERs(s.anchor().UPF); !slices.Equal(after, before) {
			t.Errorf("QERs %v are allocated after the modification, want the %v before it", after, before)
		}
	})

	for _, tc := range modificationFailures {
		t.Run("flow QERs of a changed rule, "+tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })
			sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error { return tc.failure }
			s := newTwoRuleSession(t, false)
			s.withPfcpContext()
			before := allocatedQERs(s.anchor().UPF)

			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.rateChange())); err == nil {
				t.Fatal("a failed modification was reported as applied")
			}
			if after := allocatedQERs(s.anchor().UPF); slices.Equal(after, before) != tc.notHeld {
				t.Errorf("QERs %v are allocated after the modification, %v before it; returned: want %v", after, before, tc.notHeld)
			}
		})
	}
}

// withPoolsOfALaterStart gives the session's UPF new pools, as it has after the SMF restarts: they hold
// none of the identifiers the restored session's rules carry, and allocate the same ones again.
func (s *twoRuleSession) withPoolsOfALaterStart(t *testing.T) *smf_context.UPF {
	t.Helper()
	node := s.anchor()
	smf_context.RemoveUPFNodeByNodeID(node.UPF.NodeID)
	upf := smf_context.NewUPF(smf_context.NewNodeID(upfNodeIP), nil) // removed by newTwoRuleSession's cleanup
	upf.UPFStatus = smf_context.AssociatedSetUpSuccess
	upf.N3Interfaces = node.UPF.N3Interfaces
	node.UPF = upf
	return upf
}

// A build can allocate an identifier that a rule of a session read back from the datastore carries, given
// to it by an earlier start of the SMF. The QER built is returned all the same: the restored rule's is
// another QER, which this start's pool does not hold.
func TestAQERSharingARestoredRulesIdentifierIsReturned(t *testing.T) {
	for _, change := range []struct {
		name     string
		decision func(*twoRuleSession) *models.SmPolicyDecision
	}{
		{"flow QERs of a changed rule", (*twoRuleSession).rateChange},
		{"QERs of an added rule", (*twoRuleSession).withAddedRule},
	} {
		for _, tc := range modificationFailures {
			t.Run(change.name+", "+tc.name, func(t *testing.T) {
				originalPfcp := sendPfcpSessionModifyReq
				t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

				s := newTwoRuleSession(t, true)
				s.withPfcpContext()
				upf := s.withPoolsOfALaterStart(t)
				var built []uint32
				sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
					built = allocatedQERs(upf)
					return tc.failure
				}

				if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, change.decision(s))); err == nil {
					t.Fatal("a failed modification was reported as applied")
				}
				if !slices.Contains(built, s.sessQER.QERID) {
					t.Fatalf("precondition: the build allocated QERs %v, none with the restored session QER's identifier %d",
						built, s.sessQER.QERID)
				}
				want := built
				if tc.notHeld {
					want = nil
				}
				if after := allocatedQERs(upf); !slices.Equal(after, want) {
					t.Errorf("QERs %v are allocated after the modification, which built %v, want %v", after, built, want)
				}
			})
		}
	}
}

// So are those a revert's build allocated, for a revert the user plane refused, was never sent, or that
// could not be built. The session then keeps the QERs the abandoned modification left it with.
func TestTheQERsOfARevertNotAppliedAreReturned(t *testing.T) {
	// revertOf has the session's modification accepted by the user plane and not delivered to the UE. It
	// returns the QERs allocated between the modification and its revert, and after both.
	revertOf := func(t *testing.T, s *twoRuleSession, decision *models.SmPolicyDecision, revertErr error, undelivered func()) (before, after []uint32, sends int) {
		t.Helper()
		originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
		t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
		upf := s.anchor().UPF
		sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
			if sends++; sends == 1 {
				return nil // the modification
			}
			if slices.Equal(allocatedQERs(upf), before) {
				t.Error("precondition: the revert's build allocated no QER")
			}
			return revertErr
		}
		sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
			undelivered()
			before = allocatedQERs(upf)
			return errors.New("amf unreachable")
		}
		if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
			t.Fatal("the undeliverable modification was reported as delivered")
		}
		return before, allocatedQERs(upf), sends
	}
	session := func(t *testing.T) *twoRuleSession {
		s := newTwoRuleSession(t, false)
		s.withPfcpContext()
		s.withConnection(true)
		return s
	}

	for _, tc := range modificationFailures {
		t.Run("flow QERs of a changed rule, "+tc.name, func(t *testing.T) {
			s := session(t)
			before, after, sends := revertOf(t, s, s.rateChange(), tc.failure, func() {})
			if sends != 2 {
				t.Fatalf("sent %d requests, want the modification and its revert", sends)
			}
			if slices.Equal(after, before) != tc.notHeld {
				t.Errorf("QERs %v are allocated after the revert, %v before it; returned: want %v", after, before, tc.notHeld)
			}
		})
	}

	t.Run("session QER of a rule that could not be brought back", func(t *testing.T) {
		s := session(t)
		// The committed rule has no flow information, so the revert has nothing to build its PDRs from.
		committedRule := s.cirRule
		committedRule.FlowInfos = nil
		s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule
		before, after, sends := revertOf(t, s, s.deleteDedicatedRule(), nil, s.emptyNode)
		if sends != 1 {
			t.Fatalf("sent %d requests, want the removal alone: the revert could not be built", sends)
		}
		if !slices.Equal(after, before) {
			t.Errorf("QERs %v are allocated after the revert, want the %v before it", after, before)
		}
	})
}
