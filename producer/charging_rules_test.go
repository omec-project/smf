// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/qos"
	"github.com/wmnsk/go-pfcp/ie"
)

const (
	allowChgID, cirChgID = "allow-chg", "cir-chg"
	allowRatingGroup     = 10
	cirRatingGroup       = 20
)

// withCharging turns charging on for the test, with a volume threshold so that a URR has a
// reporting trigger.
func withCharging(t *testing.T) {
	t.Helper()
	saved := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = saved })

	cfg := factory.Configuration{}
	if saved.Configuration != nil {
		cfg = *saved.Configuration
	}
	cfg.Charging = &factory.Charging{
		Enable: true, DefaultRatingGroup: 1, URR: &factory.ChargingURR{VolumeThresholdBytes: 8_000_000},
	}
	factory.SmfConfig.Configuration = &cfg
}

func chargingData(chgID string, ratingGroup int32) *models.ChargingData {
	chg := models.NewChargingData(chgID)
	chg.SetRatingGroup(ratingGroup)
	return chg
}

// chargedTwoRuleSession is the two-rule session with charging on, established as it is with
// charging: the catch-all charged on rating group 10, the dedicated rule on 20, each rating group's
// URR referred to by its rule's two PDRs.
type chargedTwoRuleSession struct {
	*twoRuleSession
	allowURR, cirURR *smf_context.URR
}

func newChargedTwoRuleSession(t *testing.T) *chargedTwoRuleSession {
	t.Helper()
	withCharging(t)

	s := &chargedTwoRuleSession{twoRuleSession: newTwoRuleSession(t, false)}
	s.allowRule.SetRefChgData([]string{allowChgID})
	s.cirRule.SetRefChgData([]string{cirChgID})
	allowRule, cirRule := s.allowRule, s.cirRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[allowRuleID] = &allowRule
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &cirRule
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[allowChgID] = chargingData(allowChgID, allowRatingGroup)
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID] = chargingData(cirChgID, cirRatingGroup)

	node := s.node()
	for ratingGroup, pdrs := range map[uint32][]*smf_context.PDR{
		allowRatingGroup: {s.allowUL, s.allowDL}, cirRatingGroup: {s.cirUL, s.cirDL},
	} {
		for _, pdr := range pdrs {
			if err := s.sm.AttachChargingURR(node, pdr, ratingGroup); err != nil {
				t.Fatalf("AttachChargingURR: %v", err)
			}
			pdr.URR.State = smf_context.RULE_CREATE
		}
	}
	s.allowURR, s.cirURR = s.allowUL.URR, s.cirUL.URR
	return s
}

func (s *chargedTwoRuleSession) node() *smf_context.DataPathNode {
	return s.sm.Tunnel.DataPathPool[1].FirstDPNode
}

// appRuleID names the rule withAppRule adds.
const appRuleID = "app"

// withAppRule adds to decision a rule appRuleID for the UE's traffic to 192.168.250.2, at precedence 100,
// on the allowed rule's QoS data and, unless chgID is empty, on charging data chgID.
func withAppRule(decision *models.SmPolicyDecision, chgID string) {
	flow := models.NewFlowInformation()
	flow.SetFlowDescription("permit out ip from 192.168.250.2/32 to assigned")
	flow.SetPackFiltId("7")
	rule := models.NewPccRule(appRuleID)
	rule.SetRefQosData([]string{allowQosID})
	if chgID != "" {
		rule.SetRefChgData([]string{chgID})
	}
	rule.SetPrecedence(100)
	rule.SetFlowInfos([]models.FlowInformation{*flow})
	rules := decision.GetPccRules()
	rules[appRuleID] = rule
	decision.SetPccRules(rules)
}

// decision is the whole decision again, as the PCF sends it, with chgDecs as given.
func (s *chargedTwoRuleSession) decision(chgDecs map[string]*models.ChargingData) *models.SmPolicyDecision {
	allowRule, cirRule := s.allowRule, s.cirRule
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{allowRuleID: &allowRule, cirRuleID: &cirRule})
	decision.SetQosDecs(map[string]*models.QosData{allowQosID: &s.allowQos, cirQosID: &s.cirQosSent})
	decision.SetChgDecs(chgDecs)
	return roundTrip(decision)
}

func (s *chargedTwoRuleSession) pend(decision *models.SmPolicyDecision) {
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)}
}

// request builds the modification param describes, as the UPF receives it.
func request(t *testing.T, param *pfcpParam) []*ie.IE {
	t.Helper()
	req, err := pfcp_message.BuildPfcpSessionModificationRequest(1, 1, 2, net.ParseIP("10.0.0.1"),
		param.pdrList, param.farList, param.qerList, urrsOfParam(param), param.removePDR, param.removeFAR,
		param.removeQER, param.removeURR)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	var ies []*ie.IE
	for _, list := range [][]*ie.IE{req.CreatePDR, req.UpdatePDR, req.CreateURR, req.UpdateURR, req.RemoveURR} {
		ies = append(ies, list...)
	}
	return ies
}

// urrsOfParam is what the sender adds to a request: the URRs its PDRs refer to.
func urrsOfParam(param *pfcpParam) []*smf_context.URR {
	urrs := append([]*smf_context.URR(nil), param.urrList...)
	for _, pdr := range param.pdrList {
		if pdr.URR != nil {
			urrs = append(urrs, pdr.URR)
		}
	}
	return urrs
}

func countIE(ies []*ie.IE, typ uint16) int {
	n := 0
	for _, i := range ies {
		if i.Type == typ {
			n++
		}
	}
	return n
}

// urrIDOf is the URR ID the Create or Update PDR for pdrID names, or 0.
func urrIDOf(t *testing.T, ies []*ie.IE, pdrID uint16) uint32 {
	t.Helper()
	for _, i := range ies {
		if i.Type != ie.CreatePDR && i.Type != ie.UpdatePDR {
			continue
		}
		if id, err := i.PDRID(); err != nil || id != pdrID {
			continue
		}
		urrID, err := i.URRID()
		if err != nil {
			return 0
		}
		return urrID
	}
	t.Fatalf("PDR %d is not in the request", pdrID)
	return 0
}

// clearsURRs reports whether the Update PDR for pdrID carries a URR ID of length 0, which asks the UP
// function to stop applying URRs to the PDR.
func clearsURRs(t *testing.T, ies []*ie.IE, pdrID uint16) bool {
	t.Helper()
	for _, i := range ies {
		if i.Type != ie.UpdatePDR {
			continue
		}
		if id, err := i.PDRID(); err != nil || id != pdrID {
			continue
		}
		children := i.ChildIEs
		if len(children) == 0 {
			var err error
			if children, err = ie.ParseMultiIEs(i.Payload); err != nil {
				t.Fatalf("the Update PDR for PDR %d does not parse: %v", pdrID, err)
			}
		}
		for _, c := range children {
			if c.Type == ie.URRID && len(c.Payload) == 0 {
				return true
			}
		}
		return false
	}
	t.Fatalf("PDR %d is not updated in the request", pdrID)
	return false
}

// A rule the update adds on a rating group the session has no URR for gets a URR of its own, created
// with it, and both of its PDRs refer to it.
func TestAnAddedRatingGroupGetsItsOwnURR(t *testing.T) {
	const appChgID, appRatingGroup = "app-chg", 30

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	decision := s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, cirRatingGroup),
		appChgID: chargingData(appChgID, appRatingGroup),
	})
	withAppRule(decision, appChgID)
	s.pend(decision)

	param := BuildPfcpParam(s.sm)
	if err := errors.Join(param.unbuilt...); err != nil {
		t.Fatalf("the update was not built: %v", err)
	}

	appUL, appDL := s.node().UpLinkTunnel.PDR[appRuleID], s.node().DownLinkTunnel.PDR[appRuleID]
	if appUL.URR == nil || appUL.URR != appDL.URR {
		t.Fatalf("the added rule's PDRs refer to URRs %v and %v, want one URR for both", appUL.URR, appDL.URR)
	}
	if appUL.URR.RatingGroup != appRatingGroup || appUL.URR == s.allowURR || appUL.URR == s.cirURR {
		t.Errorf("the added rule refers to %v, want a new URR for rating group %d", appUL.URR, appRatingGroup)
	}

	ies := request(t, param)
	if n := countIE(ies, ie.CreateURR); n != 1 {
		t.Errorf("the request carries %d Create URR, want 1 for rating group %d", n, appRatingGroup)
	}
	if id := urrIDOf(t, ies, appUL.PDRID); id != appUL.URR.URRID {
		t.Errorf("the added uplink PDR names URR %d, want %d", id, appUL.URR.URRID)
	}
	if len(param.removeURR) != 0 {
		t.Errorf("the update removes URRs %v, but every rating group keeps a rule", param.removeURR)
	}
}

// A rule added on a rating group the session already charges refers to that rating group's URR,
// and no other is created.
func TestAnAddedRuleOfAChargedRatingGroupSharesItsURR(t *testing.T) {
	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	decision := s.decision(nil)
	withAppRule(decision, cirChgID)
	s.pend(decision)

	param := BuildPfcpParam(s.sm)

	if urr := s.node().UpLinkTunnel.PDR[appRuleID].URR; urr != s.cirURR {
		t.Errorf("the added rule refers to %v, want rating group %d's URR %v", urr, cirRatingGroup, s.cirURR)
	}
	if n := countIE(request(t, param), ie.CreateURR); n != 0 {
		t.Errorf("the request creates %d URRs, but the rule's rating group has one", n)
	}
}

// The last rule of a rating group takes the rating group's URR with it, so that the UPF reports the
// usage it has left (TS 29.244 clause 5.2.2.3.1), and the URR's ID returns to the pool only once the
// UPF has accepted the removal.
func TestTheLastRuleOfARatingGroupTakesItsURRWithIt(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	t.Cleanup(func() {
		s.sm.SMLock.Lock()
		s.sm.StopT3591()
		s.sm.SMLock.Unlock()
	})
	upf := s.node().UPF

	var sent *pfcpParam
	heldWhileSent := false
	sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
		sent = p
		heldWhileSent = upf.HoldsURR(s.cirURR.URRID)
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return nil }

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if len(sent.removeURR) != 1 || sent.removeURR[0] != s.cirURR {
		t.Fatalf("the modification removes URRs %v, want rating group %d's %v", sent.removeURR, cirRatingGroup, s.cirURR)
	}
	if n := countIE(request(t, sent), ie.RemoveURR); n != 1 {
		t.Errorf("the request carries %d Remove URR, want 1", n)
	}
	if !heldWhileSent {
		t.Error("the URR's ID was returned to the pool before the UPF accepted its removal")
	}
	if upf.HoldsURR(s.cirURR.URRID) {
		t.Error("the removed URR's ID was not returned to the pool once the UPF accepted the removal")
	}
	if !upf.HoldsURR(s.allowURR.URRID) {
		t.Error("the URR of the rating group that keeps its rule was returned to the pool")
	}
}

// A rule removed beside another of its rating group leaves the rating group's URR in place.
func TestARatingGroupKeepsItsURRWhileARuleRemains(t *testing.T) {
	s := newChargedTwoRuleSession(t)
	// The catch-all is on the dedicated rule's rating group: both charge on 20.
	s.allowRule.SetRefChgData([]string{cirChgID})
	s.sm.SmPolicyData.SmCtxtPccRules.PccRules[allowRuleID].SetRefChgData([]string{cirChgID})
	for _, pdr := range []*smf_context.PDR{s.allowUL, s.allowDL} {
		pdr.URR = s.cirURR
	}
	s.pend(s.deleteDedicatedRule())

	param := BuildPfcpParam(s.sm)

	if len(param.removeURR) != 0 {
		t.Errorf("the update removes URRs %v, but rating group %d keeps the catch-all", param.removeURR, cirRatingGroup)
	}
}

// A charging-only change -- an operator's edit of the dedicated rule's rating group from 20 to 21 --
// moves the rule's PDRs to a URR for 21 and removes 20's, which no rule charges any more, so that
// later usage is reported on 21. Nothing is sent to
// the UE: it carries no charging data, and an empty Modification Command is one it discards.
func TestARatingGroupEditMovesTheRuleToTheNewRatingGroupsURR(t *testing.T) {
	const editedRatingGroup = 21
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	var sent *pfcpParam
	sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
		sent = p
		return nil
	}
	told := false
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		told = true
		return nil
	}

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, editedRatingGroup),
	}))
	if !update.ChangesOnlyCharging() {
		t.Fatal("an edit of a rating group alone does not read as a charging-only update")
	}
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if sent == nil {
		t.Fatal("no modification was sent to the user plane")
	}
	moved := s.cirUL.URR
	if moved == nil || moved == s.cirURR || moved.RatingGroup != editedRatingGroup || s.cirDL.URR != moved {
		t.Fatalf("the edited rule's PDRs refer to %v and %v, want one new URR for rating group %d",
			s.cirUL.URR, s.cirDL.URR, editedRatingGroup)
	}
	if s.allowUL.URR != s.allowURR {
		t.Error("the catch-all, whose rating group did not change, was moved to another URR")
	}

	ies := request(t, sent)
	if id := urrIDOf(t, ies, s.cirUL.PDRID); id != moved.URRID {
		t.Errorf("the Update PDR names URR %d, want the new URR %d", id, moved.URRID)
	}
	if countIE(ies, ie.CreateURR) != 1 || countIE(ies, ie.RemoveURR) != 1 {
		t.Errorf("the request carries %d Create URR and %d Remove URR, want one of each",
			countIE(ies, ie.CreateURR), countIE(ies, ie.RemoveURR))
	}
	if len(sent.removeURR) != 1 || sent.removeURR[0] != s.cirURR {
		t.Errorf("the modification removes %v, want rating group %d's URR", sent.removeURR, cirRatingGroup)
	}

	if told {
		t.Error("the UE was sent a Modification Command for a change to charging data alone")
	}
	if len(s.sm.SmPolicyUpdates) != 0 {
		t.Error("the charging-only update is still pending once the user plane has it")
	}
	if rg := s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID].GetRatingGroup(); rg != editedRatingGroup {
		t.Errorf("the committed charging data has rating group %d, want %d", rg, editedRatingGroup)
	}
	if s.sm.NwModificationPending {
		t.Error("the session still has a network modification pending after the charging-only update")
	}
}

// With no default rating group configured, a rule whose charging data the PCF deletes is no longer
// charged (TS 29.512 Table 5.6.2.6-1 NOTE 7): its PDRs refer to no URR, and its rating group's URR
// is removed so that the UPF reports the usage it has left.
func TestARuleThatLosesItsChargingDataIsNoLongerCharged(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newChargedTwoRuleSession(t)
	factory.SmfConfig.Configuration.Charging.DefaultRatingGroup = 0
	s.withPfcpContext()
	var sent *pfcpParam
	var ies []*ie.IE
	sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
		sent, ies = p, request(t, p)
		return nil
	}

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{cirChgID: nil}))
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if sent == nil {
		t.Fatal("no modification was sent to the user plane")
	}
	if s.cirUL.URR != nil || s.cirDL.URR != nil {
		t.Errorf("the rule without charging data still refers to %v and %v, want no URR", s.cirUL.URR, s.cirDL.URR)
	}
	if len(sent.removeURR) != 1 || sent.removeURR[0] != s.cirURR {
		t.Errorf("the modification removes %v, want rating group %d's URR", sent.removeURR, cirRatingGroup)
	}
	// The URR goes with the request: the PDRs need no URR ID of length 0, which a UPF that does not
	// know clause 5.6.3 refuses.
	for _, pdr := range []*smf_context.PDR{s.cirUL, s.cirDL} {
		if clearsURRs(t, ies, pdr.PDRID) {
			t.Errorf("the Update PDR for PDR %d carries a URR ID of length 0 though its URR is removed", pdr.PDRID)
		}
	}
	if s.allowUL.URR != s.allowURR {
		t.Error("the catch-all, whose charging data did not change, was moved to another URR")
	}
}

// A rule that loses its charging data while another rule keeps its rating group's URR is taken off
// that URR on the user plane too: its Update PDR carries a URR ID of length 0 (TS 29.244 clause
// 5.6.3), since one with none would leave the UP function applying the URR, and the uncharged
// traffic would still be billed to the rating group. The URR stays for the other rule.
func TestARuleLeavingASharedURRIsTakenOffItOnTheUserPlane(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newChargedTwoRuleSession(t)
	factory.SmfConfig.Configuration.Charging.DefaultRatingGroup = 0
	s.withPfcpContext()
	var sent *pfcpParam
	var ies []*ie.IE
	sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
		sent, ies = p, request(t, p) // as the UPF receives it, before it is accepted
		return nil
	}

	// Both rules on rating group 10 first.
	shared := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, allowRatingGroup),
	}))
	if err := ApplyModification(s.sm, shared); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}
	if s.cirUL.URR != s.allowURR {
		t.Fatalf("the dedicated rule refers to %v, want rating group %d's URR", s.cirUL.URR, allowRatingGroup)
	}

	uncharged := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: nil,
	}))
	sent = nil
	if err := ApplyModification(s.sm, uncharged); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}
	if sent == nil {
		t.Fatal("no modification was sent to the user plane")
	}
	for _, pdr := range []*smf_context.PDR{s.cirUL, s.cirDL} {
		if pdr.URR != nil {
			t.Errorf("PDR %d still refers to %v", pdr.PDRID, pdr.URR)
		}
		if !clearsURRs(t, ies, pdr.PDRID) {
			t.Errorf("the Update PDR for PDR %d does not ask the UPF to stop applying its URR", pdr.PDRID)
		}
		if pdr.URRCleared {
			t.Errorf("PDR %d is still marked to have its URRs cleared once the UPF accepted it", pdr.PDRID)
		}
	}
	if len(sent.removeURR) != 0 {
		t.Errorf("the modification removes %v, want none: rating group %d's URR still has the catch-all", sent.removeURR, allowRatingGroup)
	}
}

// A charging-only change that moves no rule to another rating group has nothing for the user plane
// either, and is recorded without a request.
func TestAChargingChangeThatMovesNoRuleIsRecorded(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		t.Error("a request was sent for a change that moves no rule to another rating group")
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		t.Error("the UE was told of a change to charging data alone")
		return nil
	}

	online := chargingData(cirChgID, cirRatingGroup)
	online.SetOnline(true)
	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: online,
	}))
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if !s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID].GetOnline() {
		t.Error("the changed charging data was not recorded")
	}
}

// A modification the user plane refuses leaves the edited rule's PDRs on the URR the UPF holds for
// them, not on the one the build gave them.
func TestARefusedRatingGroupEditLeavesTheRuleOnItsURR(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		return errors.New("refused")
	}

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, 21),
	}))
	if err := ApplyModification(s.sm, update); err == nil {
		t.Fatal("a refused modification was reported as applied")
	}

	if s.cirUL.URR != s.cirURR || s.cirDL.URR != s.cirURR {
		t.Errorf("after the refusal the edited rule's PDRs refer to %v and %v, want %v as before",
			s.cirUL.URR, s.cirDL.URR, s.cirURR)
	}
}

// The URRs built for a modification that is not sent go back to the pool with its PDRs.
func TestAnUnsentModificationGivesBackItsURRs(t *testing.T) {
	const appChgID = "app-chg"

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	decision := s.decision(map[string]*models.ChargingData{appChgID: chargingData(appChgID, 30)})
	withAppRule(decision, appChgID)
	s.pend(decision)
	param := BuildPfcpParam(s.sm)
	built := s.node().UpLinkTunnel.PDR[appRuleID].URR
	if built == nil || len(param.builtURRs) != 1 {
		t.Fatalf("the build allocated %d URRs (the rule refers to %v), want one", len(param.builtURRs), built)
	}

	// What the not-built path does.
	undoRequalified(param)
	discardBuiltRules(s.sm)
	discardBuiltURRs(s.sm, param)

	if s.node().UPF.HoldsURR(built.URRID) {
		t.Error("the URR built for the unsent rule was not returned to the pool")
	}
	if !s.node().UPF.HoldsURR(s.cirURR.URRID) || !s.node().UPF.HoldsURR(s.allowURR.URRID) {
		t.Error("an established rating group's URR was returned to the pool")
	}
}

// An added rule whose traffic is charged but that the build left without a URR -- the UPF's URR IDs
// run out -- makes the modification unbuilt, as a missing flow QER does, so that the session does
// not carry charged traffic unmetered. An added rule that is not charged needs none.
func TestAnAddedChargedRuleWithoutItsURRIsNotBuilt(t *testing.T) {
	const appChgID = "app-chg"

	s := newChargedTwoRuleSession(t)
	factory.SmfConfig.Configuration.Charging.DefaultRatingGroup = 0
	s.withPfcpContext()
	decision := s.decision(map[string]*models.ChargingData{appChgID: chargingData(appChgID, 30)})
	withAppRule(decision, appChgID)
	s.pend(decision)
	BuildPfcpParam(s.sm)
	if errs := unbuiltAddedRules(s.sm, s.node()); len(errs) != 0 {
		t.Fatalf("a rule built with its URR is reported unbuilt: %v", errs)
	}

	s.node().UpLinkTunnel.PDR[appRuleID].URR = nil // what the build leaves when AddURR fails
	errs := unbuiltAddedRules(s.sm, s.node())
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "no uplink URR") {
		t.Errorf("an added charged rule without its uplink URR is reported as %v, want one error naming it", errs)
	}

	uncharged := s.decision(nil)
	withAppRule(uncharged, "")
	s.pend(uncharged)
	if errs := unbuiltAddedRules(s.sm, s.node()); len(errs) != 0 {
		t.Errorf("an added rule that is not charged is reported unbuilt without a URR: %v", errs)
	}
}

// With charging off, a rule is built with no URR, as it always was.
func TestWithChargingOffAnAddedRuleHasNoURR(t *testing.T) {
	s := newTwoRuleSession(t, false)
	s.withPfcpContext()
	decision := s.rateChange()
	withAppRule(decision, "")
	s.sm.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)}

	param := BuildPfcpParam(s.sm)

	if urr := s.sm.Tunnel.DataPathPool[1].FirstDPNode.UpLinkTunnel.PDR[appRuleID].URR; urr != nil {
		t.Errorf("with charging off the added rule refers to %v", urr)
	}
	if n := countIE(request(t, param), ie.CreateURR); n != 0 {
		t.Errorf("with charging off the request creates %d URRs", n)
	}
}

// A modification the user plane refuses applied none of it (TS 29.244 clause 6.3.3.3), so the SMF
// takes back what it added: the added rule's PDRs leave the tunnels and its URR returns to the pool.
// Left behind, the PDRs were named in an Update PDR by every later modification, which the user
// plane refuses for naming rules it does not hold. The rule added again is built afresh, its URR
// created with it. A modification that went unanswered may have been applied, and is not taken back.
func TestARefusedModificationIsTakenBack(t *testing.T) {
	const appChgID = "app-chg"
	for _, tc := range []struct {
		name    string
		failure error
		refused bool
	}{
		{"refused", fmt.Errorf("pfcp modification failure: %w", errModificationRefused), true},
		{"unanswered", errors.New("pfcp modification failure"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			s := newChargedTwoRuleSession(t)
			s.withPfcpContext()
			var sent [][]*ie.IE
			var builtURR *smf_context.URR
			sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, param *pfcpParam) error {
				if builtURR == nil && len(param.builtURRs) == 1 {
					builtURR = param.builtURRs[0].urr
				}
				sent = append(sent, request(t, param))
				return tc.failure
			}
			apply := func(cirRatingGroup int32, withApp bool) {
				t.Helper()
				decision := s.decision(map[string]*models.ChargingData{
					allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, cirRatingGroup),
					appChgID: chargingData(appChgID, 30),
				})
				if withApp {
					withAppRule(decision, appChgID)
				}
				if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
					t.Fatal("a failed modification was reported as applied")
				}
			}

			apply(cirRatingGroup, true)
			if n := countIE(sent[0], ie.CreateURR); n != 1 {
				t.Fatalf("the request adding the rule carries %d Create URR, want 1", n)
			}
			added := pdrIDsOf(t, sent[0], ie.CreatePDR)
			if builtURR == nil {
				t.Fatal("the request adding the rule built no URR")
			}
			if tc.refused {
				if _, kept := s.node().UpLinkTunnel.PDR[appRuleID]; kept {
					t.Error("the refused rule's PDR is still in the tunnel")
				}
				if s.node().UPF.HoldsURR(builtURR.URRID) {
					t.Error("the refused rule's URR was not returned to the pool")
				}
			} else if _, kept := s.node().UpLinkTunnel.PDR[appRuleID]; !kept {
				t.Error("the unanswered rule's PDR was taken out of the tunnel, though the user plane may hold it")
			}

			if !tc.refused {
				return
			}

			// An unrelated modification: the dedicated rule moves to another rating group.
			apply(21, false)
			for _, id := range pdrIDsOf(t, sent[1], ie.UpdatePDR) {
				if slices.Contains(added, id) {
					t.Errorf("a later modification updates PDR %d, which the refused request was to create", id)
				}
			}

			apply(cirRatingGroup, true)
			if n := countIE(sent[2], ie.CreateURR); n != 1 {
				t.Errorf("the request adding the rule again carries %d Create URR, want 1", n)
			}
		})
	}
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
