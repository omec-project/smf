// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/qos"
)

// RatingGroupOfRule is the rating group the traffic of rule is charged on: that of the charging data
// the rule references, as the pending decision leaves it (a PCC rule references at most one, TS
// 29.512 Table 5.6.2.6-1 NOTE 1), or the configured default when it references none the SMF can
// charge on. It is 0 when the traffic is not charged: a rule without charging data is not subject
// to charging (NOTE 7 of the same table) unless a default rating group is configured.
func (smContext *SMContext) RatingGroupOfRule(rule *models.PccRule) uint32 {
	var decision *models.SmPolicyDecision
	if len(smContext.SmPolicyUpdates) > 0 {
		decision = smContext.SmPolicyUpdates[0].SmPolicyDecision
	}
	return smContext.RatingGroupOfRuleUnder(decision, rule)
}

// RatingGroupOfRuleUnder is RatingGroupOfRule with decision, which need not be pending yet, applied
// to the committed policy.
func (smContext *SMContext) RatingGroupOfRuleUnder(decision *models.SmPolicyDecision, rule *models.PccRule) uint32 {
	refs := rule.GetRefChgData()
	if len(refs) == 0 {
		return factory.SmfConfig.Configuration.DefaultRatingGroup()
	}

	chg := qos.DecidedChargingData(decision, &smContext.SmPolicyData, refs[0])
	if ratingGroup, ok := chg.GetRatingGroupOk(); ok && *ratingGroup > 0 {
		return uint32(*ratingGroup)
	}

	// Debug: the SMF reads a rule's rating group for each of its PDRs and on every policy update.
	logger.CtxLog.Debugf("PCC rule %s references charging data %q with no positive rating group; "+
		"its traffic is charged on the default rating group, if one is configured", rule.GetPccRuleId(), refs[0])
	return factory.SmfConfig.Configuration.DefaultRatingGroup()
}

// AttachChargingURR has pdr, built on node for traffic charged on ratingGroup, refer to that rating
// group's URR, with charging on and node the anchor of its path, or to none for a ratingGroup of 0,
// traffic that is not charged. The anchor is the one node every packet of the path crosses once; a
// URR on each node of a ULCL path would count every packet once per node.
func (smContext *SMContext) AttachChargingURR(node *DataPathNode, pdr *PDR, ratingGroup uint32) error {
	if !factory.SmfConfig.Configuration.ChargingEnabled() || !node.IsAnchorUPF() {
		return nil
	}
	if ratingGroup == 0 {
		if pdr.URR != nil {
			pdr.URR, pdr.URRCleared = nil, true
		}
		return nil
	}

	urr, err := smContext.chargingURR(node, ratingGroup)
	if err != nil {
		return fmt.Errorf("no URR for rating group %d on UPF %s: %w", ratingGroup, node.GetNodeIP(), err)
	}
	pdr.URR, pdr.URRCleared = urr, false
	return nil
}

// chargingURR is the URR of ratingGroup on node: the one a PDR there already refers to, or a new
// one carrying the configured thresholds, to be created with the PDR that first refers to it.
func (smContext *SMContext) chargingURR(node *DataPathNode, ratingGroup uint32) (*URR, error) {
	if urr := node.ChargingURRs()[ratingGroup]; urr != nil {
		return urr, nil
	}

	urr, err := node.UPF.AddURR(ratingGroup)
	if err != nil {
		return nil, err
	}
	urr.VolumeThreshold, urr.TimeThreshold = factory.SmfConfig.Configuration.ChargingThresholds()

	logger.CtxLog.Infof("UE [%s]: URR %d for rating group %d on UPF %s", smContext.Supi, urr.URRID, ratingGroup, node.GetNodeIP())
	return urr, nil
}

// ChargingURRs are the URRs the node's PDRs refer to, by rating group.
func (node *DataPathNode) ChargingURRs() map[uint32]*URR {
	urrs := make(map[uint32]*URR)
	for _, tunnel := range []*GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
		if tunnel == nil {
			continue
		}
		for _, pdr := range tunnel.PDR {
			if pdr != nil && pdr.URR != nil {
				urrs[pdr.URR.RatingGroup] = pdr.URR
			}
		}
	}
	return urrs
}
