// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"maps"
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
	"github.com/wmnsk/go-pfcp/message"
	"go.uber.org/zap"
)

const (
	allowRatingGroup = 10
	cirRatingGroup   = 20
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
const appRuleID = "3"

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

// A rule re-pointed at other charging data, with nothing else of it changed, is a change for the user
// plane alone, as an edit of the charging data itself is: its PDRs move to the new rating group's
// URR, keeping their QERs, the uplink one naming the installed F-TEID, and the UE is sent nothing.
// Read as a modified rule, it was requalified and the UE sent a Modification Command that repeated
// the rule's QoS rule, or carried no QoS IE at all for a rule without QoS data.
func TestARuleRepointedAtOtherChargingDataIsChargingOnly(t *testing.T) {
	const otherChgID, otherRatingGroup = "other-chg", 30
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	establishedUplinkTunnel(s.sm, s.node())
	s.cirUL.PDI.LocalFTeid = &smf_context.FTEID{V4: true, Ch: true, Chid: true, ChooseId: 1}
	s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[otherChgID] = chargingData(otherChgID, otherRatingGroup)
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

	heldUL, heldDL := qerIDs(s.cirUL), qerIDs(s.cirDL)
	s.cirRule.SetRefChgData([]string{otherChgID})
	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(nil))
	if !update.ChangesOnlyCharging() {
		t.Fatal("a rule re-pointed at other charging data does not read as a charging-only update")
	}
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if sent == nil {
		t.Fatal("no modification was sent to the user plane")
	}
	moved := s.cirUL.URR
	if moved == nil || moved.RatingGroup != otherRatingGroup || s.cirDL.URR != moved {
		t.Fatalf("the re-pointed rule's PDRs refer to %v and %v, want one URR for rating group %d",
			s.cirUL.URR, s.cirDL.URR, otherRatingGroup)
	}
	if !maps.Equal(qerIDs(s.cirUL), heldUL) || !maps.Equal(qerIDs(s.cirDL), heldDL) ||
		len(sent.qerList) != 0 || len(sent.removeQER) != 0 {
		t.Errorf("the re-pointed rule was requalified: QERs %v and %v, want %v and %v; %d created, %d removed",
			qerIDs(s.cirUL), qerIDs(s.cirDL), heldUL, heldDL, len(sent.qerList), len(sent.removeQER))
	}
	if f := s.cirUL.PDI.LocalFTeid; f == nil || f.Ch || f.Teid != 0x1234 {
		t.Errorf("the uplink PDR is updated with F-TEID %+v, want the installed TEID 0x1234", f)
	}
	if ies := request(t, sent); countIE(ies, ie.CreateURR) != 1 || countIE(ies, ie.RemoveURR) != 1 {
		t.Errorf("the request carries %d Create URR and %d Remove URR, want one of each",
			countIE(ies, ie.CreateURR), countIE(ies, ie.RemoveURR))
	}
	if len(sent.removeURR) != 1 || sent.removeURR[0] != s.cirURR {
		t.Errorf("the modification removes %v, want rating group %d's URR", sent.removeURR, cirRatingGroup)
	}
	if told {
		t.Error("the UE was sent a Modification Command for a change to the charging data a rule refers to")
	}
	if got := s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID].GetRefChgData(); !slices.Equal(got, []string{otherChgID}) {
		t.Errorf("the committed rule refers to charging data %v, want %v", got, []string{otherChgID})
	}
	if len(s.sm.SmPolicyUpdates) != 0 || s.sm.NwModificationPending {
		t.Error("the charging-only update is still pending once the user plane has it")
	}
}

// A rating group edit moves an established uplink PDR to another URR without requalifying its rule,
// and the Update PDR's PDI replaces the one the UPF holds. It names the F-TEID the UPF allocated,
// as a requalified rule's does, not the CHOOSE the PDR was established with, under which the
// reference UPF matched any TEID. When that F-TEID is not known, the PDR is left as it is.
func TestARatingGroupEditNamesTheInstalledFTEID(t *testing.T) {
	established := func(t *testing.T) *chargedTwoRuleSession {
		s := newChargedTwoRuleSession(t)
		establishedUplinkTunnel(s.sm, s.node())
		for _, pdr := range []*smf_context.PDR{s.allowUL, s.cirUL} {
			pdr.PDI.LocalFTeid = &smf_context.FTEID{V4: true, Ch: true, Chid: true, ChooseId: 1}
		}
		s.pend(s.decision(map[string]*models.ChargingData{
			allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, 21),
		}))
		return s
	}

	t.Run("the update names it", func(t *testing.T) {
		s := established(t)
		chosen := s.cirUL.PDI.LocalFTeid
		heldUL, heldDL := qerIDs(s.cirUL), qerIDs(s.cirDL)
		param := BuildPfcpParam(s.sm)
		if len(param.unbuilt) != 0 {
			t.Fatalf("not built: %v", param.unbuilt)
		}
		if !param.touches(s.cirUL) {
			t.Fatal("the edited rule's uplink PDR is not updated")
		}

		req, err := pfcp_message.BuildPfcpSessionModificationRequest(1, 1, 2, net.ParseIP("10.0.0.1"),
			param.pdrList, param.farList, param.qerList, urrsOfParam(param), param.removePDR, param.removeFAR,
			param.removeQER, param.removeURR)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		wire, err := req.Marshal()
		if err != nil {
			t.Fatalf("encoding the request: %v", err)
		}
		sent, err := message.ParseSessionModificationRequest(wire)
		if err != nil {
			t.Fatalf("decoding the request: %v", err)
		}
		var f *ie.FTEIDFields
		for _, update := range sent.UpdatePDR {
			if id, err := update.PDRID(); err != nil || id != s.cirUL.PDRID {
				continue
			}
			pdi, err := update.PDI()
			if err != nil {
				t.Fatalf("the uplink Update PDR has no PDI: %v", err)
			}
			for _, x := range pdi {
				if x.Type == ie.FTEID {
					if f, err = x.FTEID(); err != nil {
						t.Fatalf("decoding the F-TEID: %v", err)
					}
				}
			}
		}
		if f == nil || f.HasCh() || f.HasChID() || f.TEID != 0x1234 || !f.IPv4Address.Equal(net.ParseIP("10.0.0.70")) {
			t.Errorf("the uplink Update PDR names F-TEID %+v, want TEID 0x1234 at 10.0.0.70 with no CHOOSE", f)
		}

		undoRequalified(param)
		if s.cirUL.PDI.LocalFTeid != chosen {
			t.Errorf("after a refused update the uplink PDR names %+v, want the F-TEID it had, %+v",
				s.cirUL.PDI.LocalFTeid, chosen)
		}
		if s.cirUL.URR != s.cirURR || s.cirDL.URR != s.cirURR {
			t.Errorf("after a refused update the rule's PDRs refer to %v and %v, want the URR they had, %v",
				s.cirUL.URR, s.cirDL.URR, s.cirURR)
		}
		if !maps.Equal(qerIDs(s.cirUL), heldUL) || !maps.Equal(qerIDs(s.cirDL), heldDL) {
			t.Errorf("after a refused update the rule's QERs are %v and %v, want %v and %v",
				qerIDs(s.cirUL), qerIDs(s.cirDL), heldUL, heldDL)
		}
	})

	t.Run("an unknown F-TEID leaves the uplink PDR alone", func(t *testing.T) {
		s := established(t)
		s.node().UPF.N3Interfaces = nil
		param := BuildPfcpParam(s.sm)
		if param.touches(s.cirUL) || s.cirUL.URR != s.cirURR {
			t.Errorf("the uplink PDR is updated (%v) or moved to URR %v, with an F-TEID the SMF does not know",
				param.touches(s.cirUL), s.cirUL.URR)
		}
		if len(param.unbuilt) == 0 {
			t.Error("the update is not recorded as not built")
		}
	})
}

// In an update that also changes something else, a rule re-pointed at other charging data, and at
// nothing else, is still not requalified: its PDRs move to the new rating group's URR and keep their
// QERs, while a rule the update really changes is requalified. A rule re-pointed at other charging
// data whose QoS data changes too is requalified, and moved to the new URR as well.
func TestAMixedUpdateRequalifiesOnlyTheRulesItChanges(t *testing.T) {
	const otherChgID, otherRatingGroup = "other-chg", 30
	established := func(t *testing.T) *chargedTwoRuleSession {
		s := newChargedTwoRuleSession(t)
		establishedUplinkTunnel(s.sm, s.node())
		for _, pdr := range []*smf_context.PDR{s.allowUL, s.cirUL} {
			pdr.PDI.LocalFTeid = &smf_context.FTEID{V4: true, Ch: true, Chid: true, ChooseId: 1}
		}
		s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[otherChgID] = chargingData(otherChgID, otherRatingGroup)
		s.cirRule.SetRefChgData([]string{otherChgID})
		return s
	}
	movedToOther := func(t *testing.T, s *chargedTwoRuleSession) {
		t.Helper()
		if moved := s.cirUL.URR; moved == nil || moved.RatingGroup != otherRatingGroup || s.cirDL.URR != moved {
			t.Errorf("the re-pointed rule's PDRs refer to %v and %v, want one URR for rating group %d",
				s.cirUL.URR, s.cirDL.URR, otherRatingGroup)
		}
		if f := s.cirUL.PDI.LocalFTeid; f == nil || f.Ch || f.Teid != 0x1234 {
			t.Errorf("the re-pointed rule's uplink PDR names F-TEID %+v, want the installed TEID 0x1234", f)
		}
	}

	t.Run("beside a rule the update changes", func(t *testing.T) {
		s := established(t)
		s.allowRule.SetPrecedence(s.allowRule.GetPrecedence() + 5)
		s.pend(s.decision(nil))
		update := s.sm.SmPolicyUpdates[0]
		if update.ChangesOnlyCharging() {
			t.Fatal("an update that changes a rule's precedence reads as a charging-only update")
		}
		requalified := requalifiedPccRules(s.sm)
		if _, ok := requalified[allowRuleID]; !ok {
			t.Errorf("the rule whose precedence changed is not requalified: %v", requalified)
		}
		if _, ok := requalified[cirRuleID]; ok {
			t.Errorf("the rule re-pointed at other charging data alone is requalified: %v", requalified)
		}

		heldUL, heldDL := qerIDs(s.cirUL), qerIDs(s.cirDL)
		param := BuildPfcpParam(s.sm)
		if len(param.unbuilt) != 0 {
			t.Fatalf("not built: %v", param.unbuilt)
		}
		if !param.touches(s.allowUL) || !param.touches(s.allowDL) {
			t.Error("the rule whose precedence changed is not updated")
		}
		if !param.touches(s.cirUL) || !param.touches(s.cirDL) {
			t.Error("the re-pointed rule's PDRs are not updated")
		}
		if !maps.Equal(qerIDs(s.cirUL), heldUL) || !maps.Equal(qerIDs(s.cirDL), heldDL) {
			t.Errorf("the re-pointed rule's QERs are %v and %v, want %v and %v",
				qerIDs(s.cirUL), qerIDs(s.cirDL), heldUL, heldDL)
		}
		movedToOther(t, s)
	})

	t.Run("with its QoS data changed too", func(t *testing.T) {
		s := established(t)
		s.cirRule.SetRefQosData([]string{allowQosID})
		s.pend(s.decision(nil))
		if s.sm.SmPolicyUpdates[0].PccRuleUpdate.ChangesOnlyChargingOf(cirRuleID) {
			t.Fatal("a rule re-pointed at other QoS data as well reads as changing only its charging data")
		}
		if ref, ok := requalifiedPccRules(s.sm)[cirRuleID]; !ok || ref != allowQosID {
			t.Fatalf("the rule is requalified on %q (%v), want on its new QoS data %q", ref, ok, allowQosID)
		}

		chosen, heldUL := s.cirUL.PDI.LocalFTeid, qerIDs(s.cirUL)
		param := BuildPfcpParam(s.sm)
		if len(param.unbuilt) != 0 {
			t.Fatalf("not built: %v", param.unbuilt)
		}
		if maps.Equal(qerIDs(s.cirUL), heldUL) {
			t.Error("the rule re-pointed at other QoS data kept the flow QER it had")
		}
		movedToOther(t, s)

		undoRequalified(param)
		if s.cirUL.URR != s.cirURR || s.cirUL.PDI.LocalFTeid != chosen || !maps.Equal(qerIDs(s.cirUL), heldUL) {
			t.Errorf("after a refused update the uplink PDR has URR %v, F-TEID %+v and QERs %v, want %v, %+v and %v",
				s.cirUL.URR, s.cirUL.PDI.LocalFTeid, qerIDs(s.cirUL), s.cirURR, chosen, heldUL)
		}
	})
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

// A restoration while the modification is out waits for its answer, so the refused edit is undone in full
// before the session's rules are sent anywhere: the PDRs are back on the URR they had, and the one built
// for the new rating group is back in the pool.
func TestARefusedRatingGroupEditIsUndoneBeforeARestoration(t *testing.T) {
	originalPfcp := sendPfcpSessionModifyReq
	t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	s.sm.SubPfcpLog = zap.NewNop().Sugar()
	var built *smf_context.URR
	sendPfcpSessionModifyReq = func(sm *smf_context.SMContext, _ *pfcpParam) error {
		if got := reissue(sm, upfNodeIP); got != reissueDeferred {
			t.Errorf("restoring the session while the edit is out gave outcome %d, want it deferred", got)
		}
		built = s.cirUL.URR
		return errModificationRefused
	}

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, 21),
	}))
	if err := ApplyModification(s.sm, update); err == nil {
		t.Fatal("a refused modification was reported as applied")
	}

	if built == nil || built == s.cirURR {
		t.Fatalf("the edit was sent with the rule on %v, want the URR of the new rating group", built)
	}
	if s.cirUL.URR != s.cirURR || s.cirDL.URR != s.cirURR {
		t.Errorf("after the refusal the edited rule's PDRs refer to %v and %v, want %v as before",
			s.cirUL.URR, s.cirDL.URR, s.cirURR)
	}
	if s.node().UPF.HoldsURR(built.URRID) {
		t.Errorf("URR %d, built for the refused edit, is still allocated", built.URRID)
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
	discardBuiltRules(s.sm, addedPccRules(s.sm))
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

// A modification the user plane refuses applied none of it (TS 29.244 clause 6.3.3.3), and one never
// sent never reached it, so the SMF takes back what it added: the added rule's PDRs leave the tunnels
// and its URR returns to the pool. Left behind, the PDRs were named in an Update PDR by every later
// modification, which the user plane refuses for naming rules it does not hold, and the URR, which
// no PDR refers to, was never freed. The rule added again is built afresh, its URR created with it.
// A modification that went unanswered may have been applied, and is not taken back.
func TestAModificationTheUserPlaneDoesNotHoldGivesBackItsURR(t *testing.T) {
	const appChgID = "app-chg"
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			reports := captureRuleReports(t)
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
			if tc.notHeld {
				if _, kept := s.node().UpLinkTunnel.PDR[appRuleID]; kept {
					t.Error("the rule's PDR is still in the tunnel")
				}
				if s.node().UPF.HoldsURR(builtURR.URRID) {
					t.Error("the rule's URR was not returned to the pool")
				}
			} else if _, kept := s.node().UpLinkTunnel.PDR[appRuleID]; !kept {
				t.Error("the unanswered rule's PDR was taken out of the tunnel, though the user plane may hold it")
			}

			if !tc.notHeld {
				// The PCF is told the rule is not installed, as for any failed addition; the UPF may
				// hold its URR, which the rule added again uses rather than creating another.
				want := fmt.Sprintf("%s %s [%s]", models.RULESTATUS_INACTIVE, models.FAILURECODE_NF_MAL, appRuleID)
				if !slices.Contains(*reports, want) {
					t.Errorf("reports sent = %q, want %q among them", *reports, want)
				}
				apply(cirRatingGroup, true)
				if n := countIE(sent[1], ie.CreateURR); n != 0 {
					t.Errorf("the request adding the unanswered rule again carries %d Create URR, want its URR reused", n)
				}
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

// A revert the user plane refuses, or that is never sent, gives back the URR built for it: the edited
// rule's PDRs stay on the URR the abandoned modification gave them, and no PDR refers to the built
// one. A revert that went unanswered keeps it, as the user plane may have created it.
func TestAFailedRevertGivesBackTheURRTheUserPlaneDoesNotHold(t *testing.T) {
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })

			// The dedicated rule moved to rating group 21, the user plane programmed, the UE not yet told.
			s := newChargedTwoRuleSession(t)
			s.withPfcpContext()
			s.pend(s.decision(map[string]*models.ChargingData{
				allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, 21),
			}))
			changed := BuildPfcpParam(s.sm)
			if len(changed.builtURRs) != 1 {
				t.Fatalf("the change built %d URRs, want one", len(changed.builtURRs))
			}
			changed.builtURRs[0].urr.State = smf_context.RULE_CREATE
			forgetRemovedURRs(s.sm, changed)
			s.sm.NwModificationPending = true
			movedTo := s.cirUL.URR

			var reverted *pfcpParam
			sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
				reverted = p
				return tc.failure
			}
			if revertModification(s.sm, s.sm.NwModificationGen) {
				t.Fatal("the failed revert was reported as putting the user plane back")
			}
			if reverted == nil || len(reverted.builtURRs) != 1 {
				t.Fatalf("the revert sent %+v, want one URR built for it", reverted)
			}

			if s.cirUL.URR != movedTo || s.cirDL.URR != movedTo {
				t.Errorf("after the failed revert the rule's PDRs refer to %v and %v, want %v", s.cirUL.URR, s.cirDL.URR, movedTo)
			}
			built := reverted.builtURRs[0].urr
			if held := s.node().UPF.HoldsURR(built.URRID); held == tc.notHeld {
				t.Errorf("the URR built for the revert is held: %v, want %v", held, !tc.notHeld)
			}
		})
	}
}

// A revert that brings back a removed rule builds its PDRs afresh, and a URR for its rating group,
// whose URR left with the rule. Refused or never sent, it takes both back: the PDRs leave the tunnels,
// and with nothing referring to it the URR returns to the pool. Left in the tunnels, the PDRs were
// rules the user plane does not hold, and kept the URR from being freed. One that went unanswered
// keeps both, as the user plane may have created them.
func TestAFailedRevertOfARemovalGivesBackTheURRBuiltForIt(t *testing.T) {
	for _, tc := range modificationFailures {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
			t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

			s := newChargedTwoRuleSession(t)
			s.withPfcpContext()
			s.withConnection(true)
			flow := models.NewFlowInformation()
			flow.SetFlowDescription("permit out ip from 192.168.250.1/32 to assigned")
			flow.SetPackFiltId("5")
			s.cirRule.SetFlowInfos([]models.FlowInformation{*flow})
			committedRule := s.cirRule
			s.sm.SmPolicyData.SmCtxtPccRules.PccRules[cirRuleID] = &committedRule

			var sends []*pfcpParam
			sendPfcpSessionModifyReq = func(_ *smf_context.SMContext, p *pfcpParam) error {
				sends = append(sends, p)
				if len(sends) == 1 {
					return nil // the removal
				}
				return tc.failure // its revert
			}
			sendQosN1N2TransferMsg = func(*smf_context.SMContext) error { return errors.New("amf unreachable") }

			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
				t.Fatal("the undeliverable modification was reported as delivered")
			}
			if len(sends) != 2 || len(sends[1].builtURRs) != 1 {
				t.Fatalf("sent %d requests, the revert building %v; want the removal and a revert building one URR", len(sends), sends)
			}

			built := sends[1].builtURRs[0].urr
			if held := s.node().UPF.HoldsURR(built.URRID); held == tc.notHeld {
				t.Errorf("the URR built for the revert is held: %v, want %v", held, !tc.notHeld)
			}
			for _, tunnel := range []*smf_context.GTPTunnel{s.node().UpLinkTunnel, s.node().DownLinkTunnel} {
				if _, kept := tunnel.PDR[cirRuleID]; kept == tc.notHeld {
					t.Errorf("a PDR of the rule the revert brought back is in the tunnel: %v, want %v", kept, !tc.notHeld)
				}
			}
		})
	}
}

// A revert of a removal that cannot be built in full -- here the session AMBR its rules would need is
// gone -- is not sent, and takes back what it did build: the brought-back rule's PDRs, and the URR
// they refer to.
func TestAnUnbuiltRevertOfARemovalGivesBackTheURRBuiltForIt(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })

	s := newChargedTwoRuleSession(t)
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
	held := func() []uint32 {
		var ids []uint32
		for id := uint32(1); id <= 64; id++ {
			if s.node().UPF.HoldsURR(id) {
				ids = append(ids, id)
			}
		}
		return ids
	}
	var before []uint32
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		s.emptyNode()
		s.sm.SmPolicyData.SmCtxtSessionRules.ActiveRule = nil
		before = held()
		return errors.New("amf unreachable")
	}

	if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.deleteDedicatedRule())); err == nil {
		t.Fatal("the undeliverable modification was reported as delivered")
	}
	if sends != 1 {
		t.Fatalf("sent %d requests, want the removal alone: the revert could not be built", sends)
	}
	if after := held(); !slices.Equal(after, before) {
		t.Errorf("URRs held after the unbuilt revert: %v, before it: %v", after, before)
	}
	for _, tunnel := range []*smf_context.GTPTunnel{s.node().UpLinkTunnel, s.node().DownLinkTunnel} {
		if pdr, kept := tunnel.PDR[cirRuleID]; kept {
			t.Errorf("PDR %d of the rule the unbuilt revert brought back is in the tunnel", pdr.PDRID)
		}
	}
}

// A decision that repeats the rules, changes only their charging data and asks to be told of rule 2's
// resource allocation is answered, as a decision that changes nothing is: with the method changed and no
// rating group, recorded without the user plane; with rule 2's rating group changed, once the user plane
// has the rule's new URR.
func TestAChargingOnlyUpdateOfAChargedSessionReportsTheAllocationItIsAskedAbout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cirData  func() *models.ChargingData
		wantPfcp bool
	}{
		{"method", func() *models.ChargingData {
			online := chargingData(cirChgID, cirRatingGroup)
			online.SetOnline(true)
			return online
		}, false},
		{"rating group", func() *models.ChargingData { return chargingData(cirChgID, cirRatingGroup+1) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
			t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
			sent := captureRuleReports(t)
			s := newChargedTwoRuleSession(t)
			s.withPfcpContext()
			pfcpSent := false
			sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
				pfcpSent = true
				return nil
			}
			sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
				t.Error("a charging-only update was sent to the UE")
				return nil
			}

			decision := s.decision(map[string]*models.ChargingData{
				allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: tc.cirData(),
			})
			decision.SetLastReqRuleData([]models.RequestedRuleData{*models.NewRequestedRuleData(
				[]string{cirRuleID}, []models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})})
			update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)
			if !update.ChangesOnlyCharging() {
				t.Fatal("precondition: the update changes only charging data")
			}
			if err := ApplyModification(s.sm, update); err != nil {
				t.Fatalf("ApplyModification: %v", err)
			}
			if pfcpSent != tc.wantPfcp {
				t.Errorf("sent to the user plane: %v, want %v", pfcpSent, tc.wantPfcp)
			}
			if want := fmt.Sprintf("%s  [%s]", models.RULESTATUS_ACTIVE, cirRuleID); !slices.Equal(*sent, []string{want}) {
				t.Errorf("reports sent = %q, want %q", *sent, want)
			}
		})
	}
}

// A change to a rule's charging data modifies the rule (TS 29.512 clause 4.2.6.2.1): when the change
// cannot be carried out -- the new rating group's URR is not built, or the user plane refuses it -- the
// PCF is told that the rule stays as it was.
func TestAFailedChargingDataChangeIsReportedForItsRule(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(*chargedTwoRuleSession)
		err   error
	}{
		{"not built", func(s *chargedTwoRuleSession) { s.node().UPF.UPFStatus = smf_context.NotAssociated }, nil},
		{"refused by the user plane", func(*chargedTwoRuleSession) {}, fmt.Errorf("pfcp modification failure: %w", errModificationRefused)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalPfcp := sendPfcpSessionModifyReq
			t.Cleanup(func() { sendPfcpSessionModifyReq = originalPfcp })
			sent := captureRuleReports(t)
			s := newChargedTwoRuleSession(t)
			s.withPfcpContext()
			sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error { return tc.err }
			tc.spoil(s)

			decision := s.decision(map[string]*models.ChargingData{
				allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, cirRatingGroup+1),
			})
			if err := ApplyModification(s.sm, qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, decision)); err == nil {
				t.Fatal("the failed change was reported as applied")
			}
			want := fmt.Sprintf("%s %s [%s]", models.RULESTATUS_ACTIVE, models.FAILURECODE_NF_MAL, cirRuleID)
			if !slices.Equal(*sent, []string{want}) {
				t.Errorf("reports sent = %q, want %q", *sent, want)
			}
		})
	}
}

// With charging on, a charging-only decision that moves no rule's traffic to another rating group --
// here the dedicated rule's charging data turned online, on the same rating group -- is recorded as
// one that changes nothing is, before anything a modification procedure starts with: a modification
// in flight keeps its generation, its state and the user plane it waits on. One that moves a rating
// group needs the user plane, and goes through the procedure.
func TestAChargingOnlyDecisionMovingNoRatingGroupLeavesTheModificationInFlightAlone(t *testing.T) {
	originalPfcp, originalN1N2 := sendPfcpSessionModifyReq, sendQosN1N2TransferMsg
	t.Cleanup(func() { sendPfcpSessionModifyReq, sendQosN1N2TransferMsg = originalPfcp, originalN1N2 })
	sendPfcpSessionModifyReq = func(*smf_context.SMContext, *pfcpParam) error {
		t.Error("a charging-only decision moving no rating group was sent to the user plane")
		return nil
	}
	sendQosN1N2TransferMsg = func(*smf_context.SMContext) error {
		t.Error("the UE was sent a Modification Command for a change to charging data alone")
		return nil
	}

	s := newChargedTwoRuleSession(t)
	s.withPfcpContext()
	s.sm.SMContextState = smf_context.SmStatePfcpModify
	s.sm.NwModificationGen = 7
	s.sm.PendingUPF = smf_context.PendingUPF{upfNodeIP: true}
	online := chargingData(cirChgID, cirRatingGroup)
	online.SetOnline(true)

	update := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: online,
	}))
	if err := ApplyModification(s.sm, update); err != nil {
		t.Fatalf("ApplyModification: %v", err)
	}

	if s.sm.NwModificationGen != 7 || s.sm.SMContextState != smf_context.SmStatePfcpModify || !s.sm.PendingUPF[upfNodeIP] {
		t.Errorf("generation %d, state %v, waiting on %v; want 7, PfcpModify, %s", s.sm.NwModificationGen,
			s.sm.SMContextState, s.sm.PendingUPF, upfNodeIP)
	}
	if !s.sm.SmPolicyData.SmCtxtChargingData.ChargingData[cirChgID].GetOnline() {
		t.Error("the charging data turned online was not committed")
	}
}

// Only the nodes BuildPfcpParam programs with URRs count: a PDR on a path not activated, whose URR is
// another rating group's, or on a node that is not its path's anchor, which holds none, is not one a
// charging-only decision moves, and the decision has nothing for the user plane. On the activated
// path's anchor, a rule whose rating group changes is.
func TestOnlyAnActivatedPathsRatingGroupsMove(t *testing.T) {
	s := newChargedTwoRuleSession(t)
	online := chargingData(cirChgID, cirRatingGroup)
	online.SetOnline(true)
	sameGroups := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: online,
	}))

	inactive := &smf_context.DataPath{FirstDPNode: &smf_context.DataPathNode{
		UPF:          s.node().UPF,
		UpLinkTunnel: &smf_context.GTPTunnel{PDR: map[string]*smf_context.PDR{cirRuleID: {URR: &smf_context.URR{RatingGroup: 99}}}},
	}}
	s.sm.Tunnel.DataPathPool[2] = inactive
	if movesRatingGroups(s.sm, sameGroups) {
		t.Error("a PDR on a path not activated reads as moving to another rating group")
	}

	// A ULCL path's first node is an I-UPF, which holds no URR: its PDRs are not on any rating group's.
	anchor := &smf_context.DataPathNode{UPF: s.node().UPF}
	s.sm.Tunnel.DataPathPool[3] = &smf_context.DataPath{Activated: true, FirstDPNode: &smf_context.DataPathNode{
		UPF:            s.node().UPF,
		UpLinkTunnel:   &smf_context.GTPTunnel{PDR: map[string]*smf_context.PDR{cirRuleID: {}}},
		DownLinkTunnel: &smf_context.GTPTunnel{SrcEndPoint: anchor, PDR: map[string]*smf_context.PDR{}},
	}}
	if movesRatingGroups(s.sm, sameGroups) {
		t.Error("an I-UPF's PDR, which holds no URR, reads as moving to another rating group")
	}

	moved := qos.BuildSmPolicyUpdate(&s.sm.SmPolicyData, s.decision(map[string]*models.ChargingData{
		allowChgID: chargingData(allowChgID, allowRatingGroup), cirChgID: chargingData(cirChgID, cirRatingGroup+1),
	}))
	if !movesRatingGroups(s.sm, moved) {
		t.Error("the dedicated rule's rating group edit does not read as moving it")
	}
}
