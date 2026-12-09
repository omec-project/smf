// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"context"
	"fmt"
	"net"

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

// ChargingMethods is the charging method of each rating group of the session once the pending
// decision is applied, true for online: an explicit online flag decides; with online unset and
// offline set, the method is offline; with both unset, the SMF's configured default applies
// (TS 29.512 Table 5.6.2.11-1 NOTE 1). Rules sharing a rating group that disagree make it online:
// quota management then covers all of its traffic, where offline would leave the online rule's
// traffic unchecked. A session established with no PCC rule has the default rating group, if one
// is configured, on the default method, and keeps it for its default PDRs once rules are added;
// traffic that is not charged has none.
func (smContext *SMContext) ChargingMethods() map[uint32]bool {
	var decision *models.SmPolicyDecision
	if len(smContext.SmPolicyUpdates) > 0 {
		decision = smContext.SmPolicyUpdates[0].SmPolicyDecision
	}
	return smContext.chargingMethods(decision)
}

// chargingMethods is ChargingMethods with decision applied to the committed policy; nil reads the
// committed policy alone.
func (smContext *SMContext) chargingMethods(decision *models.SmPolicyDecision) map[uint32]bool {
	defaultOnline := factory.SmfConfig.Configuration.ChargingOnlineByDefault()

	names := make(map[string]bool)
	for name := range decision.GetPccRules() {
		names[name] = true
	}
	for name := range smContext.SmPolicyData.SmCtxtPccRules.PccRules {
		names[name] = true
	}

	methods := make(map[uint32]bool)
	for name := range names {
		rule := qos.DecidedPccRule(decision, &smContext.SmPolicyData, name)
		if rule == nil {
			continue
		}
		online := defaultOnline
		if refs := rule.GetRefChgData(); len(refs) > 0 {
			chg := qos.DecidedChargingData(decision, &smContext.SmPolicyData, refs[0])
			if flag, ok := chg.GetOnlineOk(); ok {
				online = *flag
			} else if flag, ok := chg.GetOfflineOk(); ok && *flag {
				online = false
			}
		}
		if ratingGroup := smContext.RatingGroupOfRuleUnder(decision, rule); ratingGroup != 0 {
			methods[ratingGroup] = methods[ratingGroup] || online
		}
	}
	if len(names) == 0 {
		if ratingGroup := factory.SmfConfig.Configuration.DefaultRatingGroup(); ratingGroup != 0 {
			methods[ratingGroup] = defaultOnline
		}
	}
	// The default PDRs of a session established with no PCC rule stay when rules are added, and go
	// on metering its other traffic. A PCC rule can itself be named "default", and its PDRs are
	// stored under that name too: they are then the rule's, on its method, counted above.
	if qos.DecidedPccRule(decision, &smContext.SmPolicyData, "default") == nil {
		for _, ratingGroup := range smContext.defaultPDRRatingGroups() {
			methods[ratingGroup] = methods[ratingGroup] || defaultOnline
		}
	}
	return methods
}

// defaultPDRRatingGroups are the rating groups of the URRs the session's default PDRs refer to:
// those its tunnels were given when it was established with no PCC rule.
func (smContext *SMContext) defaultPDRRatingGroups() []uint32 {
	if smContext.Tunnel == nil {
		return nil
	}
	var ratingGroups []uint32
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			for _, tunnel := range []*GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}
				if pdr := tunnel.PDR["default"]; pdr != nil && pdr.URR != nil {
					ratingGroups = append(ratingGroups, pdr.URR.RatingGroup)
				}
			}
		}
	}
	return ratingGroups
}

// AdoptUEAddress has the session's charging identify the PDU session by ip, the UE address the UPF
// chose, in its updates and release.
func (smContext *SMContext) AdoptUEAddress(ip net.IP) {
	if session := smContext.ChargingSession.Load(); session != nil {
		session.SetUEIPv4(ip.String())
	}
}

// releaseCharging releases the session's charging data resource, once: every path that ends a PDU
// session -- UE or network release, a failed establishment's rollback, restoration -- removes its
// context. The release and rollback paths do so after the PFCP session's deletion, whose final usage
// has been counted by then. A replaced session (its UE establishing the same PDU session ID again)
// is removed before its PFCP deletion, which is not waited for: the usage since its last report is
// not counted. Released in the background: the CHF is not waited for under SMLock. Usage the SMF has
// counted reaches the session first: the release waits for a delivery in progress (AcceptUsage).
func (smContext *SMContext) releaseCharging() {
	if session := smContext.ChargingSession.Load(); session != nil {
		smContext.awaitUsageDelivery()
		go session.Release(context.Background())
	}
}

// awaitUsageDelivery returns once no usage is being counted and delivered: AcceptUsage holds the
// usage lock until the sink has the reports.
func (smContext *SMContext) awaitUsageDelivery() {
	smContext.usageLock.Lock()
	defer smContext.usageLock.Unlock()
}
