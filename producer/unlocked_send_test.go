// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"testing"

	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/qos"
)

// appFARs is the added rule's FARs as the session holds them.
func appFARs(s *twoRuleSession) []*smf_context.FAR {
	node := s.sm.Tunnel.DataPathPool[1].FirstDPNode
	var fars []*smf_context.FAR
	for _, tun := range []*smf_context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
		if pdr := tun.PDR["app"]; pdr != nil && pdr.FAR != nil {
			fars = append(fars, pdr.FAR)
		}
	}
	return fars
}

// stubOwedSends replaces the LI send settle asks for, recording each FAR's state when it is asked
// for, keyed by FAR, and whether the request it follows had returned.
func stubOwedSends(t *testing.T, fars func() []*smf_context.FAR, returned *bool) *[]map[*smf_context.FAR]smf_context.RuleState {
	t.Helper()

	original := sendOwedDuplication
	t.Cleanup(func() { sendOwedDuplication = original })
	var calls []map[*smf_context.FAR]smf_context.RuleState
	sendOwedDuplication = func(*smf_context.SMContext) {
		if !*returned {
			t.Error("the owed update was sent before the request that creates the rule was answered")
		}
		states := map[*smf_context.FAR]smf_context.RuleState{}
		for _, far := range fars() {
			states[far] = far.State
		}
		calls = append(calls, states)
	}

	return &calls
}

// A warrant that changes while a network-requested modification adding a rule is out reaches the
// added rule's FARs at the user plane. The request is built and sent with SMLock released, and
// Lawful Interception changes duplication under the lock, marking for update only FARs already
// applied. Handed the session's own FARs, the builder could encode an added FAR before the change
// and mark it applied after it: the FAR then read as duplicating while the user plane had it
// without, and nothing was marked to send. Marked applied before the request was answered, LI's
// update could reach the user plane ahead of the create and be lost. The builder is handed copies,
// LI finds the added FARs not yet applied and sends nothing for them, and once the user plane has
// answered they are marked for update and LI's send is asked for.
func TestAWarrantChangeWhileAnAddedRuleIsSentIsNotLost(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	t.Cleanup(func() {
		s.sm.SMLock.Lock()
		s.sm.StopT3591()
		s.sm.SMLock.Unlock()
	})

	var changed []*smf_context.FAR
	returned := false
	owed := stubOwedSends(t, func() []*smf_context.FAR { return changed }, &returned)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, p *pfcpParam) error {
		// A warrant activation, as applyCC makes it, while the request is out.
		sm.SMLock.Lock()
		changed = appFARs(s)
		own := map[*smf_context.FAR]bool{}
		for _, far := range changed {
			own[far] = true
			if far.State != smf_context.RULE_INITIAL {
				t.Errorf("FAR %d reads as state %d while the request creating it is out; LI would send "+
					"an update the user plane can receive before the create", far.FARID, far.State)
			}
			far.ApplyAction.Dupl = true
			if far.State == smf_context.RULE_CREATE {
				far.State = smf_context.RULE_UPDATE
			}
		}
		sm.SMLock.Unlock()

		for _, far := range p.farList {
			if own[far] {
				t.Error("the builder was handed one of the session's own FARs, which LI writes under the lock it does not hold")
			}
			// As the builder marks what it encodes.
			far.State = smf_context.RULE_CREATE
		}
		returned = true
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if len(changed) != 2 {
		t.Fatalf("the added rule has %d FARs, want 2", len(changed))
	}
	if len(*owed) != 1 {
		t.Fatalf("LI's send was asked for %d times, want once: the user plane keeps the added FARs "+
			"without duplication", len(*owed))
	}
	for _, far := range changed {
		if state := (*owed)[0][far]; state != smf_context.RULE_UPDATE {
			t.Errorf("FAR %d changed while its creation was out is in state %d when LI's send is asked "+
				"for, not marked for update: the send carries nothing for it", far.FARID, state)
		}
	}
}

// A modification nothing changed while it was out leaves the session's FARs as the builder left
// its copies, applied, and asks LI for nothing.
func TestAnUntouchedModificationLeavesItsFARsAppliedAndOwesNothing(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)
	t.Cleanup(func() {
		s.sm.SMLock.Lock()
		s.sm.StopT3591()
		s.sm.SMLock.Unlock()
	})

	var added []*smf_context.FAR
	returned := false
	owed := stubOwedSends(t, func() []*smf_context.FAR { return added }, &returned)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, p *pfcpParam) error {
		sm.SMLock.Lock()
		added = appFARs(s)
		sm.SMLock.Unlock()
		for _, far := range p.farList {
			far.State = smf_context.RULE_CREATE
		}
		returned = true
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if len(added) != 2 {
		t.Fatalf("the added rule has %d FARs, want 2", len(added))
	}
	for _, far := range added {
		if far.State != smf_context.RULE_CREATE {
			t.Errorf("FAR %d of an accepted request is in state %d, not RULE_CREATE: the next "+
				"modification would send it again", far.FARID, far.State)
		}
	}
	if len(*owed) != 0 {
		t.Errorf("LI's send was asked for %d times after a modification nothing changed", len(*owed))
	}
}

// A request that does not leave the SMF puts its rules back as they were, so the next modification
// sends them. A duplication change LI made while it was out stays on the session's FAR for that
// modification to carry, a FAR LI did not change is put back too, and nothing is owed: the user
// plane never had them.
func TestAModificationThatDidNotLeaveLeavesTheSessionsFARsToTheNext(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)

	var added []*smf_context.FAR
	returned := false
	owed := stubOwedSends(t, func() []*smf_context.FAR { return added }, &returned)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, p *pfcpParam) error {
		sm.SMLock.Lock()
		added = appFARs(s)
		if len(added) > 0 {
			added[0].ApplyAction.Dupl = true
		}
		sm.SMLock.Unlock()
		// The send failed before anything was built: the copies are left as they were.
		returned = true
		return errors.New("the request did not leave the SMF")
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())); err == nil {
		t.Fatal("the modification that did not leave was reported as sent")
	}

	if len(added) != 2 {
		t.Fatalf("the added rule has %d FARs, want 2", len(added))
	}
	for _, far := range added {
		if far.State != smf_context.RULE_INITIAL {
			t.Errorf("FAR %d of a request that never left is in state %d, not RULE_INITIAL: the next "+
				"modification would not create it", far.FARID, far.State)
		}
	}
	if !added[0].ApplyAction.Dupl {
		t.Errorf("FAR %d lost the duplication LI set while the request was out", added[0].FARID)
	}
	if added[1].ApplyAction.Dupl {
		t.Errorf("FAR %d, which LI did not change, carries duplication", added[1].FARID)
	}
	if len(*owed) != 0 {
		t.Errorf("LI's send was asked for %d times after a request that never left", len(*owed))
	}
}

// A request the user plane refused was built, so its copies read as applied, but the user plane
// holds none of the rules it added. A duplication change LI made while it was out owes the user
// plane nothing, and is not sent as an update to rules it does not have.
func TestARefusedModificationOwesNoUpdate(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.withConnection(true)

	var added []*smf_context.FAR
	returned := false
	owed := stubOwedSends(t, func() []*smf_context.FAR { return added }, &returned)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, p *pfcpParam) error {
		sm.SMLock.Lock()
		added = appFARs(s)
		for _, far := range added {
			far.ApplyAction.Dupl = true
		}
		sm.SMLock.Unlock()
		for _, far := range p.farList {
			far.State = smf_context.RULE_CREATE
		}
		returned = true
		return errors.New("the user plane refused the request")
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.addAppRule())); err == nil {
		t.Fatal("the refused modification was reported as applied")
	}

	if len(added) != 2 {
		t.Fatalf("the added rule has %d FARs, want 2", len(added))
	}
	for _, far := range added {
		if far.State == smf_context.RULE_UPDATE {
			t.Errorf("FAR %d of a refused request is marked for update, for a rule the user plane does not have", far.FARID)
		}
	}
	if len(*owed) != 0 {
		t.Errorf("LI's send was asked for %d times after a refused request", len(*owed))
	}
}

// The revert of an abandoned modification is sent with SMLock released too, and a warrant that
// changes while it is out reaches the FARs it re-creates in the same way: the builder is handed
// copies, LI finds the re-created FARs not yet applied, and once the user plane has accepted the
// revert they are marked for update and LI's send is asked for.
func TestAWarrantChangeWhileARevertIsSentIsNotLost(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	s.cirRule.FlowInfos = []models.FlowInformation{{
		FlowDescription: openapi.PtrString("permit out ip from 192.168.250.1/32 to assigned"),
		PackFiltId:      openapi.PtrString("5"),
	}}
	committedRule := s.cirRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule

	var changed []*smf_context.FAR
	sends := 0
	returned := false
	owed := stubOwedSends(t, func() []*smf_context.FAR { return changed }, &returned)
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, p *pfcpParam) error {
		sends++
		own := map[*smf_context.FAR]bool{}
		if sends == 2 {
			// The revert, re-creating the withdrawn rule. A warrant activation, as applyCC makes
			// it, while it is out.
			sm.SMLock.Lock()
			node := s.sm.Tunnel.DataPathPool[1].FirstDPNode
			for _, tun := range []*smf_context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if pdr := tun.PDR[cirRuleID]; pdr != nil && pdr.FAR != nil {
					changed = append(changed, pdr.FAR)
				}
			}
			for _, far := range changed {
				own[far] = true
				if far.State != smf_context.RULE_INITIAL {
					t.Errorf("FAR %d reads as state %d while the revert re-creating it is out; LI would "+
						"send an update the user plane can receive before the create", far.FARID, far.State)
				}
				far.ApplyAction.Dupl = true
				if far.State == smf_context.RULE_CREATE {
					far.State = smf_context.RULE_UPDATE
				}
			}
			sm.SMLock.Unlock()
		}
		for _, far := range p.farList {
			if own[far] {
				t.Error("the revert's builder was handed one of the session's own FARs, which LI writes under the lock it does not hold")
			}
			far.State = smf_context.RULE_CREATE
		}
		returned = true
		return nil
	}
	// Delivery fails, so ApplyModification reverts the withdrawal it has just programmed.
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}

	if sends != 2 {
		t.Fatalf("%d requests were sent, want the withdrawal and its revert", sends)
	}
	if len(changed) != 2 {
		t.Fatalf("the revert re-created %d FARs, want 2", len(changed))
	}
	if len(*owed) != 1 {
		t.Fatalf("LI's send was asked for %d times, want once: the user plane keeps the re-created "+
			"FARs without duplication", len(*owed))
	}
	for _, far := range changed {
		if state := (*owed)[0][far]; state != smf_context.RULE_UPDATE {
			t.Errorf("FAR %d changed while the revert was out is in state %d when LI's send is asked "+
				"for, not marked for update", far.FARID, state)
		}
	}
}
