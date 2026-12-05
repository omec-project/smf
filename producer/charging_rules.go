// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/qos"
)

// builtURR is a URR a modification's build allocated, with the node whose pool it came from.
type builtURR struct {
	node *context.DataPathNode
	urr  *context.URR
}

// referencedURRs is the set of URRs the PDRs on node refer to, leaving out the PDRs in except.
func referencedURRs(node *context.DataPathNode, except map[*context.PDR]bool) map[*context.URR]bool {
	urrs := make(map[*context.URR]bool)
	for _, tunnel := range []*context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
		if tunnel == nil {
			continue
		}
		for _, pdr := range tunnel.PDR {
			if pdr != nil && pdr.URR != nil && !except[pdr] {
				urrs[pdr.URR] = true
			}
		}
	}
	return urrs
}

func pdrSet(pdrs []*context.PDR) map[*context.PDR]bool {
	set := make(map[*context.PDR]bool, len(pdrs))
	for _, pdr := range pdrs {
		set[pdr] = true
	}
	return set
}

// movesRatingGroups reports whether update, applied to the committed policy, moves an established
// rule's traffic to another rating group's URR on a node BuildPfcpParam programs: the first node of
// each activated path, when it is its path's anchor. A charging-only update that moves none has
// nothing for the user plane. The update is not pending yet; the caller holds SMLock.
func movesRatingGroups(smContext *context.SMContext, update *qos.PolicyUpdate) bool {
	if !factory.SmfConfig.Configuration.ChargingEnabled() || smContext.Tunnel == nil {
		return false
	}

	for _, dataPath := range smContext.Tunnel.DataPathPool {
		node := dataPath.FirstDPNode
		if !dataPath.Activated || node == nil || !node.IsAnchorUPF() {
			continue
		}
		for _, tunnel := range []*context.GTPTunnel{node.DownLinkTunnel, node.UpLinkTunnel} {
			if tunnel == nil {
				continue
			}
			for name, pdr := range tunnel.PDR {
				if pdr == nil {
					continue
				}
				ratingGroup := factory.SmfConfig.Configuration.DefaultRatingGroup()
				if rule := qos.DecidedPccRule(update.SmPolicyDecision, &smContext.SmPolicyData, name); rule != nil {
					ratingGroup = smContext.RatingGroupOfRuleUnder(update.SmPolicyDecision, rule)
				}
				current := uint32(0)
				if pdr.URR != nil {
					current = pdr.URR.RatingGroup
				}
				if current != ratingGroup {
					return true
				}
			}
		}
	}
	return false
}

// rechargeRules points each established PDR on node at the URR of the rating group its rule is
// charged on once the pending update is applied, when that is not the one it refers to: the
// update can change the rule's charging data reference, or only the charging data it references,
// such as an operator's edit of its rating group. The PDRs the update adds were built with the
// right URR, and those it deletes go.
func rechargeRules(smContext *context.SMContext, pfcpParam *pfcpParam, node *context.DataPathNode,
	deleted map[string]*models.PccRule,
) {
	if !factory.SmfConfig.Configuration.ChargingEnabled() || !node.IsAnchorUPF() {
		return
	}

	added := addedPccRules(smContext)
	decision := smContext.SmPolicyUpdates[0].SmPolicyDecision
	queued := pdrSet(pfcpParam.pdrList)

	for _, tunnel := range []*context.GTPTunnel{node.DownLinkTunnel, node.UpLinkTunnel} {
		if tunnel == nil {
			continue
		}
		for name, pdr := range tunnel.PDR {
			if _, gone := deleted[name]; pdr == nil || added[name] != nil || gone {
				continue
			}

			ratingGroup := factory.SmfConfig.Configuration.DefaultRatingGroup()
			if rule := qos.DecidedPccRule(decision, &smContext.SmPolicyData, name); rule != nil {
				ratingGroup = smContext.RatingGroupOfRule(rule)
			}
			current := uint32(0)
			if pdr.URR != nil {
				current = pdr.URR.RatingGroup
			}
			if current == ratingGroup {
				continue
			}

			// An uplink PDR that requalifyRule has not updated still carries the CHOOSE it was
			// established with, and an Update PDR's PDI replaces the one the UPF holds, so it
			// names the installed F-TEID, as requalifyRule's update does.
			var fteid *context.FTEID
			if local := pdr.PDI.LocalFTeid; local != nil && local.Ch {
				if fteid = installedUplinkFTEID(smContext, node); fteid == nil {
					pfcpParam.unbuilt = append(pfcpParam.unbuilt,
						fmt.Errorf("PCC rule %s: the F-TEID of its uplink tunnel is not known", name))
					continue
				}
			}

			previous := pdr.URR
			if err := smContext.AttachChargingURR(node, pdr, ratingGroup); err != nil {
				pfcpParam.unbuilt = append(pfcpParam.unbuilt, fmt.Errorf("PCC rule %s: %w", name, err))
				continue
			}
			recordRequalified(pfcpParam, pdr, previous)
			if fteid != nil {
				pdr.PDI.LocalFTeid = fteid
			}

			if !queued[pdr] {
				pdr.State = context.RULE_UPDATE
				pfcpParam.pdrList = append(pfcpParam.pdrList, pdr)
				queued[pdr] = true
			}
			smContext.AddPendingUPF(node.GetNodeIP())
		}
	}
}

// recordRequalified records pdr as the build changed it, with previous as the URR it referred to,
// unless it is recorded already: the first record holds what the PDR carried before the build.
func recordRequalified(pfcpParam *pfcpParam, pdr *context.PDR, previous *context.URR) {
	for _, r := range pfcpParam.requalified {
		if r.pdr == pdr {
			return
		}
	}
	pfcpParam.requalified = append(pfcpParam.requalified, requalifiedPDR{
		pdr: pdr, qer: pdr.QER, urr: previous, precedence: pdr.Precedence, state: pdr.State,
		localFTeid: pdr.PDI.LocalFTeid,
	})
}

// settleURRs queues for removal each URR the PDRs on node referred to before the build, in before,
// that none of them refers to after it, and records the URRs the build allocated there. A rating
// group's URR is removed with its last PDR, so that the UPF reports its usage then (TS 29.244
// clause 5.2.2.3.1), rather than with the session. A PDR taken off a URR the request removes needs
// no URR ID of length 0: the URR goes with the request. Only a PDR leaving a URR that other PDRs
// keep is told to stop applying it.
func settleURRs(pfcpParam *pfcpParam, node *context.DataPathNode, before map[*context.URR]bool) {
	after := referencedURRs(node, pdrSet(pfcpParam.removePDR))
	removed := make(map[*context.URR]bool)
	for urr := range before {
		if !after[urr] {
			pfcpParam.removeURR = append(pfcpParam.removeURR, urr)
			removed[urr] = true
		}
	}
	for _, r := range pfcpParam.requalified {
		if r.pdr.URRCleared && removed[r.urr] {
			r.pdr.URRCleared = false
		}
	}
	for urr := range after {
		if urr.State == context.RULE_INITIAL && !before[urr] {
			pfcpParam.builtURRs = append(pfcpParam.builtURRs, builtURR{node: node, urr: urr})
		}
	}
}

// discardBuiltURRs returns to their pools the URRs the build allocated that no PDR refers to any
// more, for a modification that is not sent. The caller has put the PDRs back as they were.
func discardBuiltURRs(smContext *context.SMContext, pfcpParam *pfcpParam) {
	for _, built := range pfcpParam.builtURRs {
		if referencedURRs(built.node, nil)[built.urr] {
			continue
		}
		if err := built.node.UPF.RemoveURR(built.urr); err != nil {
			smContext.SubPduSessLog.Warnf("returning URR %d to the pool: %v", built.urr.URRID, err)
		}
	}
}

// forgetRemovedURRs returns to their pools the URRs the user plane has just accepted removing. Each
// UPF frees only a URR its own pool holds, so asking every node of the session is safe.
func forgetRemovedURRs(smContext *context.SMContext, pfcpParam *pfcpParam) {
	for _, urr := range pfcpParam.removeURR {
		for _, dataPath := range smContext.Tunnel.DataPathPool {
			for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
				if node.UPF == nil {
					continue
				}
				if err := node.UPF.RemoveURR(urr); err != nil {
					smContext.SubPduSessLog.Warnf("returning URR %d to the pool: %v", urr.URRID, err)
				}
			}
		}
	}
}
