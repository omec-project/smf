// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/omec-project/nas/v2/nasType"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/util"
)

// GTPTunnel represents the GTP tunnel information
type GTPTunnel struct {
	SrcEndPoint  *DataPathNode
	DestEndPoint *DataPathNode

	PDR  map[string]*PDR
	TEID uint32
	// IPv4Address is the address of the F-TEID the UPF assigned to this tunnel, with TEID, or nil
	// while none has been assigned. A UPF chooses it (TS 29.244 clause 5.5.3) and it can differ from
	// the address the SMF reaches the UPF's PFCP endpoint at, so the FAR of the UPF before it on the
	// path sends there rather than to an address configured for the UPF.
	IPv4Address net.IP
}

type DataPathNode struct {
	UPF *UPF
	// DataPathToAN *DataPathDownLink
	// DataPathToDN map[string]*DataPathUpLink //uuid to DataPathLink

	UpLinkTunnel   *GTPTunnel
	DownLinkTunnel *GTPTunnel
	// for UE Routing Topology
	// for special case:
	// branching & leafnode

	// InUse                bool
	IsBranchingPoint bool
	// DLDataPathLinkForPSA *DataPathUpLink
	// BPUpLinkPDRs         map[string]*DataPathDownLink // uuid to UpLink
}

type DataPath struct {
	// Data Path Double Link List
	FirstDPNode *DataPathNode
	// meta data
	Destination       Destination
	Activated         bool
	IsDefaultPath     bool
	HasBranchingPoint bool
}

type DataPathPool map[int64]*DataPath

type Destination struct {
	DestinationIP   string
	DestinationPort string
	Url             string
}

func NewDataPathNode() *DataPathNode {
	node := &DataPathNode{
		UpLinkTunnel:   &GTPTunnel{PDR: make(map[string]*PDR)},
		DownLinkTunnel: &GTPTunnel{PDR: make(map[string]*PDR)},
	}
	return node
}

func NewDataPath() *DataPath {
	dataPath := &DataPath{
		Destination: Destination{
			DestinationIP:   "",
			DestinationPort: "",
			Url:             "",
		},
	}

	return dataPath
}

func NewDataPathPool() DataPathPool {
	pool := make(map[int64]*DataPath)
	return pool
}

func (node *DataPathNode) AddNext(next *DataPathNode) {
	node.DownLinkTunnel.SrcEndPoint = next
}

func (node *DataPathNode) AddPrev(prev *DataPathNode) {
	node.UpLinkTunnel.SrcEndPoint = prev
}

func (node *DataPathNode) Next() *DataPathNode {
	if node.DownLinkTunnel == nil {
		return nil
	}
	next := node.DownLinkTunnel.SrcEndPoint
	return next
}

func (node *DataPathNode) Prev() *DataPathNode {
	if node.UpLinkTunnel == nil {
		return nil
	}
	prev := node.UpLinkTunnel.SrcEndPoint
	return prev
}

func (node *DataPathNode) ActivateUpLinkTunnel(smContext *SMContext) error {
	var err error
	var pdr *PDR
	var flowQer *QER
	logger.CtxLog.Debugln("in ActivateUpLinkTunnel")
	node.UpLinkTunnel.SrcEndPoint = node.Prev()
	node.UpLinkTunnel.DestEndPoint = node

	destUPF := node.UPF

	// Iterate through PCC Rules to install PDRs.
	//
	// There may be no pending update: the user plane is also rebuilt when an undelivered
	// modification is reverted, and reverting discards the update first. Indexing unconditionally
	// takes the SMF down on that path.
	var pccRuleUpdate *qos.PccRulesUpdate
	if len(smContext.SmPolicyUpdates) > 0 {
		pccRuleUpdate = smContext.SmPolicyUpdates[0].PccRuleUpdate
	}

	if pccRuleUpdate != nil {
		addRules := pccRuleUpdate.GetAddPccRuleUpdate()

		for name, rule := range addRules {
			if pdr, err = destUPF.BuildCreatePdrFromPccRule(rule); err == nil {
				qosRef := ""
				if len(rule.GetRefQosData()) > 0 {
					qosRef = rule.GetRefQosData()[0]
				}
				tcRef := ""
				if len(rule.GetRefTcData()) > 0 {
					tcRef = rule.GetRefTcData()[0]
				}
				// Add PCC Rule Qos Data QER
				if flowQer, err = node.CreatePccRuleQer(smContext, qosRef, tcRef); err == nil && flowQer != nil {
					pdr.QER = append(pdr.QER, flowQer)
				} else if err != nil {
					logger.PduSessLog.Warnf("skip PCC-rule QER for rule %s: %v", name, err)
				}
				// Set PDR in Tunnel
				node.UpLinkTunnel.PDR[name] = pdr
			} else {
				// A rule that cannot be described is dropped from the uplink, and silently before:
				// the traffic it was to match is then handled by whatever rule remains, with
				// nothing said about it anywhere.
				logger.PduSessLog.Warnf("skip PCC rule %s on the uplink: %v", name, err)
			}
		}
	} else {
		// Default PDR
		if pdr, err = destUPF.AddPDR(); err != nil {
			logger.CtxLog.Errorln("in ActivateUpLinkTunnel UPF IP:", node.UPF.NodeID.ResolveNodeIdToIp().String())
			logger.CtxLog.Errorln("allocate PDR error:", err)
			return fmt.Errorf("add PDR failed: %s", err)
		} else {
			node.UpLinkTunnel.PDR["default"] = pdr
		}
	}

	if err = smContext.PutPDRtoPFCPSession(destUPF.NodeID, node.UpLinkTunnel.PDR); err != nil {
		logger.CtxLog.Errorln("put PDR Error:", err)
		return err
	}

	return nil
}

func (node *DataPathNode) ActivateDownLinkTunnel(smContext *SMContext) error {
	var err error
	var pdr *PDR
	var flowQer *QER
	node.DownLinkTunnel.SrcEndPoint = node.Next()
	node.DownLinkTunnel.DestEndPoint = node

	destUPF := node.UPF
	// Iterate through PCC Rules to install PDRs.
	//
	// There may be no pending update: the user plane is also rebuilt when an undelivered
	// modification is reverted, and reverting discards the update first. Indexing unconditionally
	// takes the SMF down on that path.
	var pccRuleUpdate *qos.PccRulesUpdate
	if len(smContext.SmPolicyUpdates) > 0 {
		pccRuleUpdate = smContext.SmPolicyUpdates[0].PccRuleUpdate
	}
	if pccRuleUpdate != nil {
		addRules := pccRuleUpdate.GetAddPccRuleUpdate()
		for name, rule := range addRules {
			if pdr, err = destUPF.BuildCreatePdrFromPccRule(rule); err == nil {
				// The references are optional, exactly as on the uplink path above: a PCC rule
				// that names neither is a rule with no QoS data of its own, not a reason to index
				// past the end of an empty slice and take the SMF down.
				qosRef := ""
				if len(rule.GetRefQosData()) > 0 {
					qosRef = rule.GetRefQosData()[0]
				}

				tcRef := ""
				if len(rule.GetRefTcData()) > 0 {
					tcRef = rule.GetRefTcData()[0]
				}

				// Add PCC Rule Qos Data QER
				if flowQer, err = node.CreatePccRuleQer(smContext, qosRef, tcRef); err == nil && flowQer != nil {
					pdr.QER = append(pdr.QER, flowQer)
				} else if err != nil {
					logger.PduSessLog.Warnf("skip PCC-rule QER for rule %s: %v", name, err)
				}
				// Set PDR in Tunnel
				node.DownLinkTunnel.PDR[name] = pdr
			} else {
				// A rule that cannot be described is dropped from the downlink, and silently before:
				// the traffic it was to match is then handled by whatever rule remains, with
				// nothing said about it anywhere.
				logger.PduSessLog.Warnf("skip PCC rule %s on the downlink: %v", name, err)
			}
		}
	} else {
		// Default PDR
		if pdr, err = destUPF.AddPDR(); err != nil {
			logger.CtxLog.Errorln("in ActivateDownLinkTunnel UPF IP:", node.UPF.NodeID.ResolveNodeIdToIp().String())
			logger.CtxLog.Errorln("allocate PDR Error:", err)
			return fmt.Errorf("add PDR failed: %s", err)
		} else {
			node.DownLinkTunnel.PDR["default"] = pdr
		}
	}

	// Put PDRs in PFCP session
	if err = smContext.PutPDRtoPFCPSession(destUPF.NodeID, node.DownLinkTunnel.PDR); err != nil {
		logger.CtxLog.Errorln("put PDR error:", err)
		return err
	}

	return nil
}

func (node *DataPathNode) DeactivateUpLinkTunnel(smContext *SMContext) {
	for name, pdr := range node.UpLinkTunnel.PDR {
		if pdr != nil {
			logger.CtxLog.Infof("deactivated UpLinkTunnel PDR name[%v], id[%v]", name, pdr.PDRID)

			// Remove PDR from PFCP Session
			smContext.RemovePDRfromPFCPSession(node.UPF.NodeID, pdr)

			if smContext.restoredFromStore {
				// Its rules were allocated by an earlier incarnation, and this one may have given
				// the same identifiers to a live session since: freeing them, or removing what the
				// UPF's pools hold under them, would take them from that session.
				continue
			}

			// Remove of UPF
			err := node.UPF.RemovePDR(pdr)
			if err != nil {
				logger.CtxLog.Warnln("deactivated UpLinkTunnel", err)
			}

			if far := pdr.FAR; far != nil {
				err = node.UPF.RemoveFAR(far)
				if err != nil {
					logger.CtxLog.Warnln("deactivated UpLinkTunnel", err)
				}

				bar := far.BAR
				if bar != nil {
					err = node.UPF.RemoveBAR(bar)
					if err != nil {
						logger.CtxLog.Warnln("deactivated UpLinkTunnel", err)
					}
				}
			}
			if qerList := pdr.QER; qerList != nil {
				for _, qer := range qerList {
					if qer != nil {
						err = node.UPF.RemoveQER(qer)
						if err != nil {
							logger.CtxLog.Warnln("deactivated UpLinkTunnel", err)
						}
					}
				}
			}
		}
	}
	// The uplink's own tunnel. Resetting the downlink from here emptied its PDR map before
	// DeactivateDownLinkTunnel had walked it, so every downlink PDR, FAR and QER stayed allocated
	// on the user plane for the life of the process -- on ordinary session release as much as on
	// the rollback below.
	node.UpLinkTunnel = &GTPTunnel{}
}

func (node *DataPathNode) DeactivateDownLinkTunnel(smContext *SMContext) {
	for name, pdr := range node.DownLinkTunnel.PDR {
		if pdr != nil {
			logger.CtxLog.Infof("deactivated DownLinkTunnel PDR name[%v], id[%v]", name, pdr.PDRID)

			// Remove PDR from PFCP Session
			smContext.RemovePDRfromPFCPSession(node.UPF.NodeID, pdr)

			if smContext.restoredFromStore {
				// Its rules were allocated by an earlier incarnation, and this one may have given
				// the same identifiers to a live session since: freeing them, or removing what the
				// UPF's pools hold under them, would take them from that session.
				continue
			}

			// Remove from UPF
			err := node.UPF.RemovePDR(pdr)
			if err != nil {
				logger.CtxLog.Warnln("deactivated DownLinkTunnel", err)
			}

			if far := pdr.FAR; far != nil {
				err = node.UPF.RemoveFAR(far)
				if err != nil {
					logger.CtxLog.Warnln("deactivated DownLinkTunnel", err)
				}

				bar := far.BAR
				if bar != nil {
					err = node.UPF.RemoveBAR(bar)
					if err != nil {
						logger.CtxLog.Warnln("deactivated DownLinkTunnel", err)
					}
				}
			}
			if qerList := pdr.QER; qerList != nil {
				for _, qer := range qerList {
					if qer != nil {
						err = node.UPF.RemoveQER(qer)
						if err != nil {
							logger.CtxLog.Warnln("deactivated UpLinkTunnel", err)
						}
					}
				}
			}
		}
	}
	node.DownLinkTunnel = &GTPTunnel{}
}

func (node *DataPathNode) GetUPFID() (id string, err error) {
	node_ip := node.GetNodeIP()
	var exist bool

	if id, exist = smfContext.UserPlaneInformation.UPFsIPtoID[node_ip]; !exist {
		AllocateUPFID()
		if id, exist = smfContext.UserPlaneInformation.UPFsIPtoID[node_ip]; !exist {
			err = fmt.Errorf("UPNode IP %s doesn't exist in smfcfg.yaml", node_ip)
			return "", err
		}
	}

	return id, nil
}

func (node *DataPathNode) GetNodeIP() (ip string) {
	ip = node.UPF.NodeID.ResolveNodeIdToIp().String()
	return
}

func (node *DataPathNode) IsANUPF() bool {
	if node.Prev() == nil {
		return true
	} else {
		return false
	}
}

func (node *DataPathNode) IsAnchorUPF() bool {
	if node.Next() == nil {
		return true
	} else {
		return false
	}
}

func (dataPathPool DataPathPool) GetDefaultPath() (dataPath *DataPath) {
	for _, path := range dataPathPool {
		if path.IsDefaultPath {
			dataPath = path
			return
		}
	}
	return
}

// FindNode returns the node on this data path whose UPF is configured with nodeID, or nil if none is.
//
// The match is on the configured NodeID (NodeID.Equal), not on a resolved address: a response's UPF
// and the node describing it share the same configured NodeID, so comparing those identities
// correlates them without resolving either -- even for an FQDN UPF whose address has drifted since
// dispatch. An earlier version resolved both sides to an IP and compared the strings; a DNS refresh
// landing between the caller's resolution and this one made the same configured UPF fail to match, so
// its F-TEID update was skipped while its acceptance still counted -- and a successful create could
// then advertise the access tunnel's old TEID. Used to apply an establishment response's F-TEID to the
// node that actually sent it, instead of assuming it is the access node.
func (dataPath *DataPath) FindNode(nodeID NodeID) *DataPathNode {
	for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
		if node.UPF != nil && node.UPF.NodeID.Equal(nodeID) {
			return node
		}
	}
	return nil
}

// OwnsUplinkPDR reports whether pdrID is one of the PDRs of this node's uplink tunnel.
func (node *DataPathNode) OwnsUplinkPDR(pdrID uint16) bool {
	return node != nil && node.UpLinkTunnel.ownsPDR(pdrID)
}

// OwnsDownlinkPDR reports whether pdrID is one of the PDRs of this node's downlink tunnel.
func (node *DataPathNode) OwnsDownlinkPDR(pdrID uint16) bool {
	return node != nil && node.DownLinkTunnel.ownsPDR(pdrID)
}

func (tunnel *GTPTunnel) ownsPDR(pdrID uint16) bool {
	if tunnel == nil {
		return false
	}
	for _, pdr := range tunnel.PDR {
		if pdr != nil && pdr.PDRID == pdrID {
			return true
		}
	}
	return false
}

// configuredN9IP is the address of upf's N9 interface for the session's DNN in the configuration.
// A UPF configured without one is an error, not a nil interface whose address is then read.
func configuredN9IP(upf *UPF, smContext *SMContext) (net.IP, error) {
	iface := upf.GetInterface(models.UPINTERFACETYPE_N9, smContext.Dnn)
	if iface == nil {
		return nil, fmt.Errorf("UPF[%s] has no N9 interface for DNN %q", upf.NodeID.ResolveNodeIdToIp(), smContext.Dnn)
	}
	return iface.IP(smContext.SelectedPDUSessionType)
}

// n9Address is where a FAR sends to reach tunnel: the address of the F-TEID its UPF assigned, once
// it has, and otherwise configured, the address configured for that UPF's N9 interface.
func n9Address(tunnel *GTPTunnel, configured net.IP) net.IP {
	if ip := tunnel.IPv4Address.To4(); ip != nil {
		return ip
	}
	return configured
}

// RefreshN9FARs points every FAR that forwards from one UPF of the path to the next over N9 at the
// F-TEID the receiving UPF assigned to its end of the tunnel: the uplink FARs of a UPF at the uplink
// tunnel of the UPF after it, and the downlink FARs at the downlink tunnel of the UPF before it.
//
// The UPFs choose those F-TEIDs (TS 29.244 clause 5.5.3) and return them only in their responses, so
// a FAR built when the path was activated names a TEID of 0. A FAR whose tunnel has no F-TEID yet is
// left alone. A downlink FAR given one starts forwarding: it was built buffering, as the session's
// downlink must not go to TEID 0, and buffering for an idle UE is for the UPF that terminates N3,
// not for one forwarding over N9.
//
// A FAR not yet installed is changed in place and goes out with its creation. The installed ones it
// changes are marked for update and returned by node, for an update to that node's UPF.
func (dataPath *DataPath) RefreshN9FARs() map[*DataPathNode][]*FAR {
	changed := make(map[*DataPathNode][]*FAR)
	for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
		if next := node.Next(); next != nil && node.UpLinkTunnel != nil {
			for _, pdr := range sortedPDRs(node.UpLinkTunnel.PDR) {
				if refreshN9FAR(pdr.FAR, next.UpLinkTunnel) {
					changed[node] = append(changed[node], pdr.FAR)
				}
			}
		}
		if prev := node.Prev(); prev != nil && node.DownLinkTunnel != nil {
			for _, pdr := range sortedPDRs(node.DownLinkTunnel.PDR) {
				if refreshN9FAR(pdr.FAR, prev.DownLinkTunnel) {
					changed[node] = append(changed[node], pdr.FAR)
				}
			}
		}
	}
	return changed
}

// refreshN9FAR points far at to's F-TEID, and reports whether it changed an installed FAR.
func refreshN9FAR(far *FAR, to *GTPTunnel) bool {
	if far == nil || far.ForwardingParameters == nil || far.ForwardingParameters.OuterHeaderCreation == nil ||
		to == nil || to.TEID == 0 {
		return false
	}
	ohc := far.ForwardingParameters.OuterHeaderCreation
	ip := n9Address(to, ohc.Ipv4Address)
	// Only a FAR buffering for want of this F-TEID starts forwarding. Any other action, such as a
	// gate a PCC rule has closed, is the action the FAR is meant to have.
	action := far.ApplyAction
	if action.Buff {
		action = ApplyAction{Forw: true}
	}
	if ohc.Teid == to.TEID && ohc.Ipv4Address.Equal(ip) && far.ApplyAction == action {
		return false
	}
	ohc.Teid = to.TEID
	ohc.Ipv4Address = ip
	far.ApplyAction = action
	if far.State != RULE_CREATE {
		return false
	}
	far.State = RULE_UPDATE
	return true
}

// sortedPDRs returns pdrs ordered by PDR ID, so what is built from them does not follow map order.
func sortedPDRs(pdrs map[string]*PDR) []*PDR {
	out := make([]*PDR, 0, len(pdrs))
	for _, pdr := range pdrs {
		if pdr != nil {
			out = append(out, pdr)
		}
	}
	slices.SortFunc(out, func(a, b *PDR) int { return cmp.Compare(a.PDRID, b.PDRID) })
	return out
}

// FindDownlinkNode returns the node, across every path in the pool, whose UPF is configured with
// nodeID and whose downlink tunnel owns pdrID, or nil if none does.
func (dataPathPool DataPathPool) FindDownlinkNode(nodeID NodeID, pdrID uint16) *DataPathNode {
	for _, key := range slices.Sorted(maps.Keys(dataPathPool)) {
		path := dataPathPool[key]
		if path == nil {
			continue
		}
		for node := path.FirstDPNode; node != nil; node = node.Next() {
			if node.UPF != nil && node.UPF.NodeID.Equal(nodeID) && node.OwnsDownlinkPDR(pdrID) {
				return node
			}
		}
	}
	return nil
}

// FindUplinkNode returns the node, across every path in the pool, whose UPF is configured with
// nodeID and whose uplink tunnel owns pdrID, or nil if none does.
func (dataPathPool DataPathPool) FindUplinkNode(nodeID NodeID, pdrID uint16) *DataPathNode {
	for _, key := range slices.Sorted(maps.Keys(dataPathPool)) {
		path := dataPathPool[key]
		if path == nil {
			continue
		}
		for node := path.FirstDPNode; node != nil; node = node.Next() {
			if node.UPF != nil && node.UPF.NodeID.Equal(nodeID) && node.OwnsUplinkPDR(pdrID) {
				return node
			}
		}
	}
	return nil
}

// FindNode returns the node, across every path in the pool, that the establishment response from
// nodeID describes, or nil if the UPF is on none of them.
//
// A response can come from a UPF that sits only on a non-default path (SendPFCPRules sends to every
// activated path, and EstablishPSA2 to the branch's activating path, which is a pool member), so
// searching the default path alone rejects valid answers. pdrID is the PDR the response created; a
// UPF shared by several paths has one tunnel per path, and the node whose tunnel owns that PDR is the
// one the F-TEID belongs to. When no tunnel claims the PDR (or pdrID is unknown) the first matching
// node is returned, preferring the default path, so the choice does not depend on map order.
func (dataPathPool DataPathPool) FindNode(nodeID NodeID, pdrID uint16, havePDRID bool) *DataPathNode {
	keys := make([]int64, 0, len(dataPathPool))
	for key := range dataPathPool {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		pi, pj := dataPathPool[keys[i]], dataPathPool[keys[j]]
		if pi != nil && pj != nil && pi.IsDefaultPath != pj.IsDefaultPath {
			return pi.IsDefaultPath
		}
		return keys[i] < keys[j]
	})

	var fallback *DataPathNode
	for _, key := range keys {
		path := dataPathPool[key]
		if path == nil {
			continue
		}
		node := path.FindNode(nodeID)
		if node == nil {
			continue
		}
		if havePDRID && node.OwnsUplinkPDR(pdrID) {
			return node
		}
		if fallback == nil {
			fallback = node
		}
	}
	return fallback
}

func (dataPath *DataPath) String() string {
	firstDPNode := dataPath.FirstDPNode

	var str strings.Builder

	str.WriteString("DataPath Meta Information\n")
	fmt.Fprintf(&str, "Activated: %t\n", dataPath.Activated)
	fmt.Fprintf(&str, "IsDefault Path: %t\n", dataPath.IsDefaultPath)
	fmt.Fprintf(&str, "Has Braching Point: %t\n", dataPath.HasBranchingPoint)
	fmt.Fprintf(&str, "Destination IP: %s\n", dataPath.Destination.DestinationIP)
	fmt.Fprintf(&str, "Destination Port: %s\n", dataPath.Destination.DestinationPort)

	str.WriteString("DataPath Routing Information\n")
	index := 1
	for curDPNode := firstDPNode; curDPNode != nil; curDPNode = curDPNode.Next() {
		fmt.Fprintf(&str, "%dth Node in the Path\n", index)
		fmt.Fprintf(&str, "Current UPF IP: %s\n", curDPNode.GetNodeIP())
		if curDPNode.Prev() != nil {
			fmt.Fprintf(&str, "Previous UPF IP: %s\n", curDPNode.Prev().GetNodeIP())
		} else {
			str.WriteString("Previous UPF IP: None\n")
		}

		if curDPNode.Next() != nil {
			fmt.Fprintf(&str, "Next UPF IP: %s\n", curDPNode.Next().GetNodeIP())
		} else {
			str.WriteString("Next UPF IP: None\n")
		}

		index++
	}

	return str.String()
}

func (dataPath *DataPath) validateDataPathUpfStatus() error {
	firstDPNode := dataPath.FirstDPNode
	for curDataPathNode := firstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
		logger.PduSessLog.Infof("nodes in Data Path [%v] and status [%v]",
			curDataPathNode.UPF.NodeID.ResolveNodeIdToIp().String(), curDataPathNode.UPF.UPFStatus.String())
		if curDataPathNode.UPF.UPFStatus != AssociatedSetUpSuccess {
			logger.PduSessLog.Errorf("UPF [%v] in DataPath not associated",
				curDataPathNode.UPF.NodeID.ResolveNodeIdToIp().String())
			return fmt.Errorf("UPF not associated in DataPath")
		}
	}
	return nil
}

func (dataPath *DataPath) ActivateUlDlTunnel(smContext *SMContext) error {
	firstDPNode := dataPath.FirstDPNode
	logger.PduSessLog.Debugln("in ActivateTunnelAndPDR")
	logger.PduSessLog.Debugln(dataPath.String())
	// Activate Tunnels
	for curDataPathNode := firstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
		logger.PduSessLog.Debugln("current DP Node IP:", curDataPathNode.UPF.NodeID.ResolveNodeIdToIp().String())
		if err := curDataPathNode.ActivateUpLinkTunnel(smContext); err != nil {
			logger.CtxLog.Warnln(err)
			return err
		}
		if err := curDataPathNode.ActivateDownLinkTunnel(smContext); err != nil {
			logger.CtxLog.Warnln(err)
			return err
		}
	}
	return nil
}

// gateStatusOf is the gates a PCC rule's traffic control data describes: its flow status says whether
// the uplink gate, the downlink gate or both are open (TS 29.512 clause 4.2.6.2.2, with the values of
// TS 29.514 clause 5.6.3.12). A flow on hold in one direction has only the other open. With no
// traffic control data, or no status in it, both gates are open: the attribute's default is ENABLED
// (TS 29.512 clause 5.6.2.10).
//
// REMOVED asks for the flow to be removed, which is not a gate. It closes both: the flow it describes
// is not authorized.
func gateStatusOf(tc *models.TrafficControlData) *GateStatus {
	gates := &GateStatus{ULGate: GateOpen, DLGate: GateOpen}
	if tc == nil {
		return gates
	}

	switch tc.GetFlowStatus() {
	case models.FLOWSTATUS_ENABLED_UPLINK:
		gates.DLGate = GateClose
	case models.FLOWSTATUS_ENABLED_DOWNLINK:
		gates.ULGate = GateClose
	case models.FLOWSTATUS_DISABLED, models.FLOWSTATUS_REMOVED:
		gates.ULGate, gates.DLGate = GateClose, GateClose
	}

	return gates
}

func (dpNode *DataPathNode) CreatePccRuleQer(smContext *SMContext, qosData string, tcData string) (*QER, error) {
	// A rule's QER is built from the update that carries the rule, so there is nothing to build
	// from when none is pending. Reported rather than returned as an empty success: the caller
	// appends what it gets to the PDR, and a nil there is dereferenced later by the PFCP builders.
	if len(smContext.SmPolicyUpdates) == 0 {
		return nil, fmt.Errorf("no pending SM policy update for UE [%s]: the rule's QER cannot be built", smContext.Supi)
	}
	// Read as the session will have them once the update is applied, not from the decision alone:
	// a decision that repeats a rule can leave out QoS data or traffic control data it does not
	// change, and a QER built without them failed for the one or opened a closed gate for the other.
	smPolicyDec := smContext.SmPolicyUpdates[0].SmPolicyDecision
	refQos := qos.DecidedQosData(smPolicyDec, &smContext.SmPolicyData, qosData)
	tc := qos.DecidedTcData(smPolicyDec, &smContext.SmPolicyData, tcData)
	if refQos == nil {
		return nil, fmt.Errorf("missing QoS data reference %q", qosData)
	}

	// Parsed at full width, as the radio's and the UE's descriptions of the flow are: an identifier
	// that only narrows into one would mark the rule's packets with another flow's QFI.
	qfi, err := qos.ParseQosFlowId(refQos.GetQosId())
	if err != nil {
		return nil, fmt.Errorf("QoS data reference %q: %w", qosData, err)
	}

	gateStatus := gateStatusOf(tc)

	var flowQER *QER

	if newQER, err := dpNode.UPF.AddQER(); err != nil {
		logger.PduSessLog.Errorln("new QER failed")
		return nil, err
	} else {
		newQER.QFI.QFI = qfi

		// Flow Status
		newQER.GateStatus = gateStatus

		// The session rule supplies the fallback rate when the QoS data names none. It can be
		// absent: a modification that adds a PCC rule without changing session rules leaves
		// SessRuleUpdate nil, and SelectedSessionRule then falls back to the committed active
		// rule, which is itself nil on a session that never had one. Dereferencing it takes the
		// SMF down on the ordinary case of an application function adding a flow mid-session.
		var ulMbr, dlMbr string
		if sessRule := smContext.SelectedSessionRule(); sessRule != nil && sessRule.HasAuthSessAmbr() {
			ulMbr = sessRule.AuthSessAmbr.GetUplink()
			dlMbr = sessRule.AuthSessAmbr.GetDownlink()
		} else {
			logger.PduSessLog.Warnf("no session-level AMBR for UE [%s]; the flow's own rates are the only bound",
				smContext.Supi)
		}
		// Trimmed, as BuildGBR trims the guaranteed rates: a value that is only whitespace is
		// unconfigured and falls back to the session AMBR, as the gNB's maximum rate does, rather
		// than normalizing to nothing and capping the flow at 0 kbps.
		if maxbrUl := strings.TrimSpace(refQos.GetMaxbrUl()); maxbrUl != "" {
			ulMbr = maxbrUl
		}
		if maxbrDl := strings.TrimSpace(refQos.GetMaxbrDl()); maxbrDl != "" {
			dlMbr = maxbrDl
		}

		// Rates, normalized as the guaranteed ones are: a policy's "10.0 Mbps" or "10Mbps" read
		// raw is 0 kbps. Policy updates build their QERs here, and the builder they used before
		// normalized.
		newQER.MBR = &MBR{
			ULMBR: util.BitRateTokbps(util.NormalizeBitRate(ulMbr)),
			DLMBR: util.BitRateTokbps(util.NormalizeBitRate(dlMbr)),
		}

		// The guaranteed rate is programmed here as well as on the policy-update path. Setting it
		// only there means a configured guarantee reaches the UPF on a policy edit and is silently
		// dropped when the session is established, so it disappears whenever the UE re-attaches —
		// which reads as intermittent rather than as unimplemented. Unlike the maximum rate there
		// is no session-level fallback: a guarantee is a commitment to one flow, and the session
		// AMBR is a ceiling on all of them.
		if newQER.GBR = BuildGBR(refQos); newQER.GBR != nil {
			logger.PduSessLog.Infof("CreatePccRuleQer: GBR set [UL=%d kbps, DL=%d kbps] for QoSId [%s]",
				newQER.GBR.ULGBR, newQER.GBR.DLGBR, refQos.GetQosId())
		} else {
			logger.PduSessLog.Infof("CreatePccRuleQer: no GBR configured for QoSId [%s]", refQos.GetQosId())
		}

		flowQER = newQER
	}

	return flowQER, nil
}

// CreateSessRuleQer builds the session-level QER, the one every PDR on the path carries.
//
// It returns a QER or an error, never a nil QER with no error: ActivateTunnelAndPDR appends what
// it returns to every PDR without looking, and the PFCP builders dereference each one, so a nil
// handed back as success moves the failure somewhere that cannot say what went wrong.
func (dpNode *DataPathNode) CreateSessRuleQer(smContext *SMContext) (*QER, error) {
	var flowQER *QER

	// The session-level rate is the session rule's, and there is no session-level QER without it.
	// It can be absent: a modification that adds a PCC rule without changing session rules leaves
	// SessRuleUpdate nil, and the fallback to the committed active rule is itself nil on a session
	// that never had one.
	sessionRule := smContext.SelectedSessionRule()
	if sessionRule == nil || !sessionRule.HasAuthSessAmbr() {
		return nil, fmt.Errorf("no session-level AMBR for UE [%s]: the session QER cannot be built", smContext.Supi)
	}

	// The default QoS flow comes from the pending update where there is one and from committed
	// state otherwise. The user plane is also rebuilt with nothing pending -- reverting an
	// undelivered modification discards the update first -- and indexing there took the SMF down.
	// A pending decision need not repeat a default flow it leaves unchanged, and then the committed
	// one is the session's.
	var defQosData *models.QosData
	if len(smContext.SmPolicyUpdates) > 0 {
		defQosData = qos.GetDefaultQoSDataFromPolicyDecision(smContext.SmPolicyUpdates[0].SmPolicyDecision)
	}
	if defQosData == nil {
		defQosData = qos.GetCommittedDefaultQosData(&smContext.SmPolicyData)
	}

	if defQosData == nil {
		return nil, fmt.Errorf("no default QoS flow for UE [%s]: the session QER cannot be built", smContext.Supi)
	}
	// Parsed at full width, and before a QER is allocated, as CreatePccRuleQer does.
	qfi, err := qos.ParseQosFlowId(defQosData.GetQosId())
	if err != nil {
		return nil, fmt.Errorf("default QoS flow: %w", err)
	}
	if newQER, err := dpNode.UPF.AddQER(); err != nil {
		logger.PduSessLog.Errorln("new QER failed")
		return nil, err
	} else {
		newQER.QFI.QFI = qfi
		newQER.GateStatus = &GateStatus{
			ULGate: GateOpen,
			DLGate: GateOpen,
		}
		newQER.MBR = &MBR{
			ULMBR: util.BitRateTokbps(sessionRule.AuthSessAmbr.GetUplink()),
			DLMBR: util.BitRateTokbps(sessionRule.AuthSessAmbr.GetDownlink()),
		}

		flowQER = newQER
	}

	return flowQER, nil
}

// ueIpAddressIE builds the UE IP Address IE for a PDI of this session.
//
// A UPF that allocates is asked to choose (CHV4), except for a session on a staticIpInfo address:
// that one is named, or the UPF allocates over it and the SMF adopts its choice.
//
// Where the UPF allocates, a staticIpInfo address has to be outside the UPF's own pool. PFCP
// cannot reserve it there, and the SMF cannot check it: the UPF's pool is not signalled over N4.
func ueIpAddressIE(smContext *SMContext, upf *UPF) UEIPAddress {
	if upf.IsUpfSupportUeIpAddrAlloc() && !smContext.HasStaticUeIpAddr() {
		return UEIPAddress{CHV4: true}
	}

	return UEIPAddress{V4: true, Ipv4Address: smContext.PDUAddress.Ip.To4()}
}

// ActivateUpLinkPdr
func (dpNode *DataPathNode) ActivateUpLinkPdr(smContext *SMContext, defQER *QER, defPrecedence uint32) error {
	ueIpAddr := ueIpAddressIE(smContext, dpNode.UPF)

	curULTunnel := dpNode.UpLinkTunnel
	for name, ULPDR := range curULTunnel.PDR {
		ULPDR.QER = append(ULPDR.QER, defQER)

		// Set Default precedence
		if ULPDR.Precedence == 0 {
			ULPDR.Precedence = defPrecedence
		}

		ULPDR.PDI.SourceInterface = SourceInterface{InterfaceValue: SourceInterfaceAccess}
		// One CHOOSE ID across the tunnel's PDRs, so the UPF gives them one F-TEID (TS 29.244
		// clause 5.5.3). The RAN is told a single uplink TEID for the PDU session, and a PDR on a
		// TEID of its own matches no packet: without this, which rule's TEID the RAN was told
		// followed map order, and uplink the told rule did not match was dropped. V4 because
		// clause 8.2.3 requires V4 or V6 even with CHOOSE, and the SMF builds IPv4-only sessions:
		// the PDN type is IPv4 and the F-TEID the UPF assigns is read back as IPv4.
		ULPDR.PDI.LocalFTeid = &FTEID{
			V4:       true,
			Ch:       true,
			Chid:     true,
			ChooseId: uplinkTunnelChooseId,
		}
		ULPDR.PDI.UEIPAddress = &ueIpAddr
		ULPDR.PDI.NetworkInstance = nasType.Dnn(smContext.Dnn)
		ULPDR.OuterHeaderRemoval = &OuterHeaderRemoval{
			OuterHeaderRemovalDescription: OuterHeaderRemovalGtpUUdpIpv4,
		}

		ULFAR := ULPDR.FAR
		ULFAR.ApplyAction = ApplyAction{
			Buff: false,
			Drop: false,
			Dupl: false,
			Forw: true,
			Nocp: false,
		}
		ULFAR.ForwardingParameters = &ForwardingParameters{
			DestinationInterface: DestinationInterface{
				InterfaceValue: DestinationInterfaceCore,
			},
			NetworkInstance: []byte(smContext.Dnn),
		}

		if dpNode.IsAnchorUPF() {
			ULFAR.ForwardingParameters.
				DestinationInterface.InterfaceValue = DestinationInterfaceSgiLanN6Lan
		}

		if nextULDest := dpNode.Next(); nextULDest != nil {
			nextULTunnel := nextULDest.UpLinkTunnel
			if upIP, err := configuredN9IP(nextULTunnel.DestEndPoint.UPF, smContext); err != nil {
				logger.CtxLog.Errorf("activate UpLink PDR[%v] failed %v", name, err)
				return err
			} else {
				ULFAR.ForwardingParameters.OuterHeaderCreation = &OuterHeaderCreation{
					OuterHeaderCreationDescription: OuterHeaderCreationGtpUUdpIpv4,
					Ipv4Address:                    n9Address(nextULTunnel, upIP),
					Teid:                           nextULTunnel.TEID,
				}
			}
		}
		logger.CtxLog.Infof("activate UpLink PDR[%v]:[%v]", name, ULPDR)
	}
	return nil
}

func (dpNode *DataPathNode) ActivateDlLinkPdr(smContext *SMContext, defQER *QER, defPrecedence uint32) error {
	curDLTunnel := dpNode.DownLinkTunnel

	ueIpAddr := ueIpAddressIE(smContext, dpNode.UPF)

	for name, DLPDR := range curDLTunnel.PDR {
		logger.CtxLog.Infof("activate Downlink PDR[%v]:[%v]", name, DLPDR)
		DLPDR.QER = append(DLPDR.QER, defQER)

		if DLPDR.Precedence == 0 {
			DLPDR.Precedence = defPrecedence
		}

		if !dpNode.IsAnchorUPF() {
			DLPDR.OuterHeaderRemoval = &OuterHeaderRemoval{
				OuterHeaderRemovalDescription: OuterHeaderRemovalGtpUUdpIpv4,
			}
		}

		DLPDR.PDI.SourceInterface = SourceInterface{InterfaceValue: SourceInterfaceCore}
		DLPDR.PDI.UEIPAddress = &ueIpAddr
		// A UPF with one after it on the path receives the downlink from that UPF over N9, in a
		// GTP-U tunnel the UPF after it can send to only once this one has assigned its F-TEID
		// (TS 29.244 clause 5.5.3). See DataPath.RefreshN9FARs.
		if !dpNode.IsAnchorUPF() {
			DLPDR.PDI.LocalFTeid = &FTEID{
				V4:       true,
				Ch:       true,
				Chid:     true,
				ChooseId: downlinkTunnelChooseId,
			}
		}

		DLFAR := DLPDR.FAR

		logger.PduSessLog.Debugln("current DP Node IP:", dpNode.UPF.NodeID.ResolveNodeIdToIp().String())
		logger.PduSessLog.Debugln("before DLPDR OuterHeaderCreation")
		if nextDLDest := dpNode.Prev(); nextDLDest != nil {
			logger.PduSessLog.Debugln("in DLPDR OuterHeaderCreation")
			nextDLTunnel := nextDLDest.DownLinkTunnel

			DLFAR.ApplyAction = ApplyAction{
				Buff: true,
				Drop: false,
				Dupl: false,
				Forw: false,
				Nocp: true,
			}

			if nextDLDest.UPF == nil {
				logger.CtxLog.Errorf("nextDLDest.UPF is nil, cannot proceed with Downlink PDR setup for node: %v", nextDLDest)
				return fmt.Errorf("nextDLDest.UPF is nil")
			}

			if upIP, err := configuredN9IP(nextDLDest.UPF, smContext); err != nil {
				logger.CtxLog.Errorf("activate Downlink PDR[%v] failed %v", name, err)
				return err
			} else {
				DLFAR.ForwardingParameters = &ForwardingParameters{
					DestinationInterface: DestinationInterface{InterfaceValue: DestinationInterfaceAccess},
					OuterHeaderCreation: &OuterHeaderCreation{
						OuterHeaderCreationDescription: OuterHeaderCreationGtpUUdpIpv4,
						Ipv4Address:                    n9Address(nextDLTunnel, upIP),
						Teid:                           nextDLTunnel.TEID,
					},
				}
			}
		} else {
			// The node with no previous one is the one facing the access network, and each of its
			// downlink PDRs forwards there through its own FAR. Reading the PDR named "default"
			// instead found none on a path activated under PCC rules, which name a PDR per rule.
			if anIP := smContext.Tunnel.ANInformation.IPAddress; anIP != nil {
				DLFAR.ForwardingParameters = new(ForwardingParameters)
				DLFAR.ForwardingParameters.DestinationInterface.InterfaceValue = DestinationInterfaceAccess
				DLFAR.ForwardingParameters.NetworkInstance = []byte(smContext.Dnn)
				DLFAR.ForwardingParameters.OuterHeaderCreation = new(OuterHeaderCreation)

				dlOuterHeaderCreation := DLFAR.ForwardingParameters.OuterHeaderCreation
				dlOuterHeaderCreation.OuterHeaderCreationDescription = OuterHeaderCreationGtpUUdpIpv4
				dlOuterHeaderCreation.Teid = smContext.Tunnel.ANInformation.TEID
				dlOuterHeaderCreation.Ipv4Address = smContext.Tunnel.ANInformation.IPAddress.To4()
			}
		}
		logger.CtxLog.Infof("activate Downlink PDR[%v]:[%v]", name, DLPDR)
	}
	return nil
}

// ActivateTunnelAndPDR
func (dataPath *DataPath) ActivateTunnelAndPDR(smContext *SMContext, precedence uint32) error {
	// Check if UPF association is good
	if err := dataPath.validateDataPathUpfStatus(); err != nil {
		logger.PduSessLog.Errorln("one or more UPF in DataPath not associated")
		return err
	}

	// Allocate Local SEIDs
	smContext.AllocateLocalSEIDForDataPath(dataPath)

	// Allocate UL/DL PDRs for the Tunnels
	if err := dataPath.ActivateUlDlTunnel(smContext); err != nil {
		logger.PduSessLog.Errorf("activate UL/DL tunnel error %v", err.Error())
		dataPath.DeactivateTunnelAndPDR(smContext)

		return err
	}

	// Activate PDR
	for curDataPathNode := dataPath.FirstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
		// Add flow QER
		defQER, err := curDataPathNode.CreateSessRuleQer(smContext)
		if err != nil {
			logger.CtxLog.Errorf("failed to create session rule QER: %v", err)
			// What the tunnels above allocated goes back. The caller refuses the session and never
			// releases it, and releasing is the only thing that returns PDR, FAR and QER ids to
			// the user plane's pools -- removing the SM context does not. A cause that repeats,
			// which a policy supplying no session rule does, would otherwise exhaust them one
			// refused session at a time.
			dataPath.DeactivateTunnelAndPDR(smContext)

			return err
		}

		logger.CtxLog.Debugln("calculate", curDataPathNode.UPF.PFCPAddr().String())

		if curDataPathNode.UPF.IsUpfSupportUeIpAddrAlloc() && smContext.HasStaticUeIpAddr() {
			logger.CtxLog.Infof("UPF[%s] allocates UE addresses; naming %s's static address %s in "+
				"its rules, which the UPF's own pool must not contain",
				curDataPathNode.UPF.PFCPAddr(), smContext.Supi, smContext.PDUAddress.Ip)
		}

		// Setup UpLink PDR
		if curDataPathNode.UpLinkTunnel != nil {
			if err := curDataPathNode.ActivateUpLinkPdr(smContext, defQER, precedence); err != nil {
				logger.CtxLog.Errorf("failed to activate UpLink PDR for node %v: %+v", curDataPathNode.GetNodeIP(), err)
			}
		}

		// Setup DownLink PDR
		if curDataPathNode.DownLinkTunnel != nil {
			if err := curDataPathNode.ActivateDlLinkPdr(smContext, defQER, precedence); err != nil {
				logger.CtxLog.Errorf("activate DlLink PDR error %v", err.Error())
			}
		}

		ueIpAddr := ueIpAddressIE(smContext, curDataPathNode.UPF)

		if curDataPathNode.DownLinkTunnel != nil {
			if curDataPathNode.DownLinkTunnel.SrcEndPoint == nil {
				for _, DNDLPDR := range curDataPathNode.DownLinkTunnel.PDR {
					DNDLPDR.PDI.SourceInterface = SourceInterface{InterfaceValue: SourceInterfaceCore}
					DNDLPDR.PDI.NetworkInstance = nasType.Dnn(smContext.Dnn)
					DNDLPDR.PDI.UEIPAddress = &ueIpAddr
				}
			}
		}
	}

	dataPath.Activated = true
	logger.CtxLog.Debugln("dataPath successfully activated")
	return nil
}

func (dataPath *DataPath) DeactivateTunnelAndPDR(smContext *SMContext) {
	firstDPNode := dataPath.FirstDPNode

	// Deactivate Tunnels
	for curDataPathNode := firstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
		if curDataPathNode.UPF == nil {
			// A data path read back from the datastore can name a UPF this process does not hold.
			continue
		}
		curDataPathNode.DeactivateUpLinkTunnel(smContext)
		curDataPathNode.DeactivateDownLinkTunnel(smContext)
	}

	dataPath.Activated = false
}

// BuildGBR turns the guaranteed rates on a QoS decision into the PFCP GBR IE, or nil when neither
// direction carries one.
//
// A guarantee in one direction only is honoured rather than discarded. Requiring both silently
// dropped the whole guarantee when an operator configured one, which is a plausible thing to want
// and the likelier one on a satellite link, where the return path is the scarce direction. TS
// 29.244 carries both rates in the same IE and zero in a direction means no guaranteed rate there,
// so the unconfigured direction is left at zero rather than invented.
//
// Each direction is converted only when it was configured. BitRateTokbps happens to return zero
// for an empty string, by way of the error path in its Atoi, but that is incidental rather than
// intended and is not something to build on.
//
// Trimmed as it is read, so a value that is only whitespace counts as unconfigured. Left untrimmed
// it is not the empty string, so it produced a GBR IE carrying zero in both directions -- which
// tells the user plane there is a guaranteed rate of nothing, rather than that there is none.
func BuildGBR(qosData *models.QosData) *GBR {
	var gbrul, gbrdl string
	if qosData.HasGbrUl() {
		gbrul = strings.TrimSpace(qosData.GetGbrUl())
	}
	if qosData.HasGbrDl() {
		gbrdl = strings.TrimSpace(qosData.GetGbrDl())
	}
	if gbrul == "" && gbrdl == "" {
		return nil
	}

	gbr := &GBR{}
	if gbrul != "" {
		gbr.ULGBR = util.BitRateTokbps(util.NormalizeBitRate(gbrul))
	}
	if gbrdl != "" {
		gbr.DLGBR = util.BitRateTokbps(util.NormalizeBitRate(gbrdl))
	}
	return gbr
}
