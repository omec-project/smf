// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/qos"
)

func withChargingOn(t *testing.T, defaultRatingGroup uint32) {
	t.Helper()
	saved := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = saved })
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{Charging: &factory.Charging{
		Enable: true, DefaultRatingGroup: defaultRatingGroup,
		URR: &factory.ChargingURR{VolumeThresholdBytes: 1_000_000, TimeThresholdSeconds: 60},
	}}}
}

// twoNodePath is an I-UPF in front of the anchor, as a ULCL session has it, each with the PFCP
// context a session reaching tunnel activation has.
func twoNodePath(t *testing.T, smContext *SMContext) (iupf, anchor *DataPathNode) {
	t.Helper()
	newNode := func(ip string) *DataPathNode {
		upf := NewUPF(NewNodeID(ip), nil)
		upf.UPFStatus = AssociatedSetUpSuccess
		t.Cleanup(func() { RemoveUPFNodeByNodeID(upf.NodeID) })
		smContext.PFCPContext[ip] = &PFCPSessionContext{PDRs: make(map[uint16]*PDR), NodeID: upf.NodeID, LocalSEID: 1}
		return &DataPathNode{
			UPF:            upf,
			UpLinkTunnel:   &GTPTunnel{PDR: make(map[string]*PDR)},
			DownLinkTunnel: &GTPTunnel{PDR: make(map[string]*PDR)},
		}
	}
	iupf, anchor = newNode("10.0.9.1"), newNode("10.0.9.2")
	iupf.AddNext(anchor)
	anchor.AddPrev(iupf)
	return iupf, anchor
}

func activate(t *testing.T, smContext *SMContext, nodes ...*DataPathNode) {
	t.Helper()
	for _, node := range nodes {
		if err := node.ActivateUpLinkTunnel(smContext); err != nil {
			t.Fatalf("ActivateUpLinkTunnel: %v", err)
		}
		if err := node.ActivateDownLinkTunnel(smContext); err != nil {
			t.Fatalf("ActivateDownLinkTunnel: %v", err)
		}
	}
}

// Traffic is metered at the anchor only. Every packet of a ULCL path crosses both nodes, so a URR on
// each would count it twice; the I-UPF's PDRs refer to none. A session established with no PCC
// rule is charged on the configured default rating group.
func TestOnlyTheAnchorMetersAndTheDefaultRuleIsChargedOnTheDefaultRatingGroup(t *testing.T) {
	withChargingOn(t, 7)
	smContext := NewSMContext(testSupi, 12)
	iupf, anchor := twoNodePath(t, smContext)

	activate(t, smContext, iupf, anchor)

	for dir, pdr := range map[string]*PDR{"uplink": iupf.UpLinkTunnel.PDR["default"], "downlink": iupf.DownLinkTunnel.PDR["default"]} {
		if pdr.URR != nil {
			t.Errorf("the I-UPF's %s PDR refers to %v; only the anchor meters", dir, pdr.URR)
		}
	}
	ul, dl := anchor.UpLinkTunnel.PDR["default"], anchor.DownLinkTunnel.PDR["default"]
	if ul.URR == nil || ul.URR != dl.URR {
		t.Fatalf("the anchor's PDRs refer to %v and %v, want one URR for both", ul.URR, dl.URR)
	}
	if ul.URR.RatingGroup != 7 || ul.URR.VolumeThreshold != 1_000_000 || ul.URR.TimeThreshold != 60 {
		t.Errorf("the anchor's URR is %v, want rating group 7 with the configured thresholds", ul.URR)
	}
	if ul.URR.State != RULE_INITIAL {
		t.Errorf("the new URR is in state %v, want RULE_INITIAL, so that it is created with its PDRs", ul.URR.State)
	}
}

// Each PCC rule is charged on the rating group of the charging data it references, and rules on
// one rating group share its URR. A rule with no charging data, or with charging data that names no
// rating group, is not charged (TS 29.512 Table 5.6.2.6-1 NOTE 7) unless a default rating group is
// configured, and then it is charged on that.
func TestEachRuleIsChargedOnItsChargingDatasRatingGroup(t *testing.T) {
	for _, tc := range []struct {
		name               string
		defaultRatingGroup uint32
		urrs               int
	}{
		{name: "no default", urrs: 2},
		{name: "default 1", defaultRatingGroup: 1, urrs: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withChargingOn(t, tc.defaultRatingGroup)
			smContext := NewSMContext(testSupi, 13)
			_, anchor := twoNodePath(t, smContext)
			anchor.UpLinkTunnel.SrcEndPoint = nil // a single-node path

			chg := func(id string, ratingGroup int32) *models.ChargingData {
				c := models.NewChargingData(id)
				if ratingGroup != 0 {
					c.SetRatingGroup(ratingGroup)
				}
				return c
			}
			rule := func(id string, chgRef ...string) *models.PccRule {
				r := models.NewPccRule(id)
				r.SetRefChgData(chgRef)
				return r
			}
			decision := models.NewSmPolicyDecision()
			decision.SetChgDecs(map[string]*models.ChargingData{
				"c10": chg("c10", 10), "c20": chg("c20", 20), "c-none": chg("c-none", 0),
			})
			rules := map[string]*models.PccRule{
				"a": rule("a", "c10"), "b": rule("b", "c20"), "c": rule("c", "c10"),
				"plain": rule("plain"), "unrated": rule("unrated", "c-none"),
			}

			want := map[string]uint32{
				"a": 10, "b": 20, "c": 10, "plain": tc.defaultRatingGroup, "unrated": tc.defaultRatingGroup,
			}
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{{SmPolicyDecision: decision}}
			for name, r := range rules {
				pdr, err := anchor.UPF.AddPDR()
				if err != nil {
					t.Fatalf("AddPDR: %v", err)
				}
				if err := smContext.AttachChargingURR(anchor, pdr, smContext.RatingGroupOfRule(r)); err != nil {
					t.Fatalf("AttachChargingURR: %v", err)
				}
				anchor.UpLinkTunnel.PDR[name] = pdr
			}

			for name, ratingGroup := range want {
				urr := anchor.UpLinkTunnel.PDR[name].URR
				switch {
				case ratingGroup == 0 && urr != nil:
					t.Errorf("rule %s is charged on rating group %d, want it not charged", name, urr.RatingGroup)
				case ratingGroup != 0 && (urr == nil || urr.RatingGroup != ratingGroup):
					t.Errorf("rule %s is charged on %+v, want rating group %d", name, urr, ratingGroup)
				}
			}
			if anchor.UpLinkTunnel.PDR["a"].URR != anchor.UpLinkTunnel.PDR["c"].URR {
				t.Error("two rules on rating group 10 refer to different URRs")
			}
			if n := len(anchor.ChargingURRs()); n != tc.urrs {
				t.Errorf("the session has %d URRs, want %d", n, tc.urrs)
			}
		})
	}
}

// Releasing the session returns each URR's ID to the pool once, though both of its PDRs hand it
// back; and a URR that is not the one the pool holds under its ID frees nothing, so a stale copy
// cannot take the ID from the URR it went to since.
func TestTeardownReturnsASharedURROnce(t *testing.T) {
	withChargingOn(t, 1)
	smContext := NewSMContext(testSupi, 14)
	_, anchor := twoNodePath(t, smContext)
	anchor.UpLinkTunnel.SrcEndPoint = nil
	activate(t, smContext, anchor)
	urr := anchor.UpLinkTunnel.PDR["default"].URR

	stale := *urr
	if err := anchor.UPF.RemoveURR(&stale); err != nil {
		t.Fatalf("RemoveURR: %v", err)
	}
	if !anchor.UPF.HoldsURR(urr.URRID) {
		t.Fatal("a copy of the URR freed the ID the pool holds for the URR itself")
	}

	(&DataPath{FirstDPNode: anchor}).DeactivateTunnelAndPDR(smContext)

	if anchor.UPF.HoldsURR(urr.URRID) {
		t.Error("the released session's URR is still allocated")
	}
}
