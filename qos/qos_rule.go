// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
)

const (
	OperationCodeCreateNewQoSRule                                   uint8 = 1
	OperationCodeDeleteExistingQoSRule                              uint8 = 2
	OperationCodeModifyExistingQoSRuleAndAddPacketFilters           uint8 = 3
	OperationCodeModifyExistingQoSRuleAndReplaceAllPacketFilters    uint8 = 4
	OperationCodeModifyExistingQoSRuleAndDeletePacketFilters        uint8 = 5
	OperationCodeModifyExistingQoSRuleWithoutModifyingPacketFilters uint8 = 6
)

const (
	PacketFilterDirectionDownlink      uint8 = 1
	PacketFilterDirectionUplink        uint8 = 2
	PacketFilterDirectionBidirectional uint8 = 3
)

const (
	// DefaultDQR is the default QoS rule indication of a rule that is not the session's default one
	// (TS 24.501 table 9.11.4.13.1). A rule being deleted never is: the UE answers the deletion of
	// the default QoS rule by releasing the PDU session (TS 24.501 clause 6.3.2.4, item a) 4)).
	DefaultDQR uint8 = 0

	// QFI is not included for delete (see MarshalBinary), keep as zero for clarity.
	DefaultQFI uint8 = 0
)

// TS 24.501 Table 9.11.4.13.1
const (
	PFComponentTypeMatchAll                       uint8 = 0x01
	PFComponentTypeIPv4RemoteAddress              uint8 = 0x10
	PFComponentTypeIPv4LocalAddress               uint8 = 0x11
	PFComponentTypeIPv6RemoteAddress              uint8 = 0x21
	PFComponentTypeIPv6LocalAddress               uint8 = 0x23
	PFComponentTypeProtocolIdentifierOrNextHeader uint8 = 0x30
	PFComponentTypeSingleLocalPort                uint8 = 0x40
	PFComponentTypeLocalPortRange                 uint8 = 0x41
	PFComponentTypeSingleRemotePort               uint8 = 0x50
	PFComponentTypeRemotePortRange                uint8 = 0x51
	PFComponentTypeSecurityParameterIndex         uint8 = 0x60
	PFComponentTypeTypeOfServiceOrTrafficClass    uint8 = 0x70
	PFComponentTypeFlowLabel                      uint8 = 0x80
	PFComponentTypeDestinationMACAddress          uint8 = 0x81
	PFComponentTypeSourceMACAddress               uint8 = 0x82
	PFComponentType8021Q_CTAG_VID                 uint8 = 0x83
	PFComponentType8021Q_STAG_VID                 uint8 = 0x84
	PFComponentType8021Q_CTAG_PCPOrDEI            uint8 = 0x85
	PFComponentType8021Q_STAG_PCPOrDEI            uint8 = 0x86
	PFComponentTypeEthertype                      uint8 = 0x87
)

const (
	PacketFilterIdBitmask uint8 = 0x0f
)

type IPFilterRulePortRange struct {
	lowLimit  string
	highLimit string
}

type IPFilterRuleIpAddrV4 struct {
	addr string
	mask string
}

type IPFilterRule struct {
	protoId                string
	sPort, dPort           string
	sPortRange, dPortRange IPFilterRulePortRange
	sAddrv4, dAddrv4       IPFilterRuleIpAddrV4
}

type PacketFilterComponent struct {
	ComponentValue []byte
	ComponentType  uint8
}

type PacketFilter struct {
	Content       []PacketFilterComponent
	Direction     uint8
	Identifier    uint8 // only 0-15
	ContentLength uint8
}

type QosRule struct {
	PacketFilterList []PacketFilter
	Identifier       uint8 // 0 0 0 0 0 0 0 1	QRI 1 to 1 1 1 1 1 1 1 1	QRI 255
	OperationCode    uint8
	DQR              uint8
	Segregation      uint8
	Precedence       uint8
	QFI              uint8
	Length           uint8
}

func BuildAddDefaultQosRule(defQFI uint8) *QosRule {
	defQosRule := &QosRule{
		Identifier:    255,
		DQR:           0x00,
		OperationCode: OperationCodeCreateNewQoSRule,
		Precedence:    255,
		QFI:           defQFI,
		PacketFilterList: []PacketFilter{
			{
				Identifier: 255,
				Direction:  PacketFilterDirectionBidirectional,
			},
		},
	}

	defPfc := PacketFilterComponent{
		ComponentType: PFComponentTypeMatchAll,
		// ComponentValue: NA for Match All
	}
	defQosRule.PacketFilterList[0].Content = []PacketFilterComponent{defPfc}
	defQosRule.PacketFilterList[0].ContentLength = 0x01

	return defQosRule
}

func BuildQosRules(smPolicyUpdates *PolicyUpdate) QoSRules {
	qosRules := QoSRules{}

	smPolicyDecision := smPolicyUpdates.SmPolicyDecision
	pccRulesUpdate := smPolicyUpdates.PccRuleUpdate

	// New Rules to be added
	if pccRulesUpdate != nil && pccRulesUpdate.add != nil {
		for pccRuleName, pccRuleVal := range pccRulesUpdate.add {
			logger.QosLog.Infof("building QoS Rule from PCC rule [%s]", pccRuleName)
			if len(pccRuleVal.GetRefQosData()) == 0 {
				logger.QosLog.Warnf("skip QoS rule build for PCC rule [%s]: missing QoS reference", pccRuleName)
				continue
			}
			refQosData := GetQoSDataFromPolicyDecision(smPolicyDecision, pccRuleVal.RefQosData[0])
			qosRule := BuildAddQoSRuleFromPccRule(pccRuleVal, refQosData, OperationCodeCreateNewQoSRule)
			if qosRule == nil {
				logger.QosLog.Warnf("skip QoS rule build for PCC rule [%s]: no QoS data, no usable identifier, or no flows to build packet filters from", pccRuleName)
				continue
			}
			qosRules = append(qosRules, *qosRule)
		}
	}

	if pccRulesUpdate != nil && pccRulesUpdate.mod != nil {
		for pccRuleName, pccRuleVal := range pccRulesUpdate.mod {
			logger.QosLog.Infof("building QoS Rule from modified PCC rule [%s]", pccRuleName)
			if len(pccRuleVal.GetRefQosData()) == 0 {
				logger.QosLog.Warnf("skip QoS rule modify for PCC rule [%s]: missing QoS reference", pccRuleName)
				continue
			}
			refQosData := GetQoSDataFromPolicyDecision(smPolicyDecision, pccRuleVal.RefQosData[0])
			qosRule := BuildModifyQosRuleFromPccRule(pccRuleVal, refQosData, OperationCodeModifyExistingQoSRuleAndReplaceAllPacketFilters)
			if qosRule == nil {
				logger.QosLog.Warnf("skip QoS rule modify for PCC rule [%s]: no QoS data, no usable identifier, or no flows to build packet filters from", pccRuleName)
				continue
			}
			qosRules = append(qosRules, *qosRule)
		}
	}

	// Rules to be deleted
	if pccRulesUpdate != nil && pccRulesUpdate.del != nil {
		for id := range pccRulesUpdate.del {
			logger.QosLog.Infof("building delete QoS Rule for PCC rule [%s]", id)

			qosRule := BuildDeleteQosRuleFromPccRule(id)
			if qosRule != nil {
				qosRules = append(qosRules, *qosRule)
			}
		}
	}
	return qosRules
}

// BuildQosRulesPDUMod constructs a list of QoS rules for a PDU Session Modification Command
// based on policy updates (add, modify, delete) from the SM Policy Decision.
// It returns a slice of QoSRules ready to be encoded in NAS messages.
func BuildQosRulesPDUMod(smPolicyUpdates *PolicyUpdate) QoSRules {
	qosRules := QoSRules{}

	// Extract the SM Policy Decision and PCC Rule updates
	smPolicyDecision := smPolicyUpdates.SmPolicyDecision
	pccRulesUpdate := smPolicyUpdates.PccRuleUpdate

	// ===============================
	// Add new QoS rules
	// ===============================
	if pccRulesUpdate != nil && pccRulesUpdate.add != nil {
		for pccRuleName, pccRuleVal := range pccRulesUpdate.add {
			logger.QosLog.Infof("building QoS Rule from PCC rule [%s]", pccRuleName)

			if len(pccRuleVal.GetRefQosData()) == 0 {
				logger.QosLog.Warnf("skip QoS rule build for PCC rule [%s]: missing QoS reference", pccRuleName)
				continue
			}
			// Get reference QoS data from SM Policy Decision using the RefQosData index
			refQosData := GetQoSDataFromPolicyDecision(smPolicyDecision, pccRuleVal.RefQosData[0])

			// Build a new QoS rule from the PCC rule and reference QoS data
			qosRule := BuildAddQoSRuleFromPccRule(pccRuleVal, refQosData, OperationCodeCreateNewQoSRule)
			if qosRule == nil {
				logger.QosLog.Warnf("skip QoS rule build for PCC rule [%s]: no QoS data, no usable identifier, or no flows to build packet filters from", pccRuleName)
				continue
			}
			// Append the constructed rule to the list
			qosRules = append(qosRules, *qosRule)
		}
	}

	// ===============================
	// Modify existing QoS rules
	// ===============================
	if pccRulesUpdate != nil && pccRulesUpdate.mod != nil {
		for pccRuleName, pccRuleVal := range pccRulesUpdate.mod {
			logger.QosLog.Infof("building QoS Rule from modified PCC rule [%s]", pccRuleName)

			// Get reference QoS data for modification
			if len(pccRuleVal.GetRefQosData()) == 0 {
				logger.QosLog.Warnf("skip QoS rule modify for PCC rule [%s]: missing QoS reference", pccRuleName)
				continue
			}
			refQosData := GetQoSDataFromPolicyDecision(smPolicyDecision, pccRuleVal.RefQosData[0])

			// Build a QoS rule for modification (OperationCode can be same as create depending on implementation)
			qosRule := BuildModifyQosRuleFromPccRule(pccRuleVal, refQosData, OperationCodeModifyExistingQoSRuleAndReplaceAllPacketFilters)
			if qosRule == nil {
				logger.QosLog.Warnf("skip QoS rule modify for PCC rule [%s]: no QoS data, no usable identifier, or no flows to build packet filters from", pccRuleName)
				continue
			}

			// Append modified rule to the list
			qosRules = append(qosRules, *qosRule)
		}
	}

	// ===============================
	//  Delete QoS rules
	// ===============================
	if pccRulesUpdate != nil && pccRulesUpdate.del != nil {
		for id, pccRuleName := range pccRulesUpdate.del {
			logger.QosLog.Infof("Processing PCC rule deletion: ID='%s', Rule=%+v", id, pccRuleName)

			// Build a delete QoS rule based on the PCC rule ID
			qosRule := BuildDeleteQosRuleFromPccRule(id)

			// Only append if the rule was successfully created
			if qosRule != nil {
				qosRules = append(qosRules, *qosRule)

				logger.QosLog.Infof(
					"Built Delete QoS Rule -> Identifier=%d, OperationCode=%d, DQR=%d, QFI=%d",
					qosRule.Identifier, qosRule.OperationCode, qosRule.DQR, qosRule.QFI,
				)
			} else {
				logger.QosLog.Warnf("Skipping QoS rule build for PCC rule ID='%s' (nil returned)", id)
			}
		}

		for i, qr := range qosRules {
			logger.QosLog.Infof("Final QoS Rule[%d] -> Identifier=%d, OperationCode=%d, DQR=%d, QFI=%d",
				i, qr.Identifier, qr.OperationCode, qr.DQR, qr.QFI)
		}

		logger.QosLog.Infof("Total delete QoS Rules built: %d", len(qosRules))
	}

	// Return the complete list of QoS rules (added, modified, deleted)
	return qosRules
}

// CheckRuleIDs reports the PCC rules the update adds or changes whose identifier cannot be a QoS
// rule identifier. Such a rule cannot be described to the UE, so it must not be given to the user
// plane and the radio as though the UE had it. A rule that names no QoS data gets no QoS rule, and
// its identifier is not used.
func CheckRuleIDs(update *PolicyUpdate) error {
	if update == nil {
		return nil
	}

	var errs []error
	for _, rules := range []map[string]*models.PccRule{
		update.PccRuleUpdate.GetAddPccRuleUpdate(), update.PccRuleUpdate.GetModPccRuleUpdate(),
	} {
		for _, rule := range rules {
			if len(rule.GetRefQosData()) == 0 {
				continue
			}
			if _, err := ParseQosRuleId(rule.GetPccRuleId()); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

// qosRuleIdentity is the QoS rule identifier and the QFI a PCC rule's QoS rule carries, and whether it
// has both. The identifiers are read at full width: narrowed to uint8, rule 257 replaced the UE's
// rule 1, and one that is not a number became rule 0, which TS 24.501 subclause 9.11.4.13 does not
// allow the network to set.
func qosRuleIdentity(pccRule *models.PccRule, qosData *models.QosData) (ruleID, qfi uint8, ok bool) {
	ruleID, err := ParseQosRuleId(pccRule.GetPccRuleId())
	if err != nil {
		logger.QosLog.Errorf("not telling the UE about PCC rule %q: %v", pccRule.GetPccRuleId(), err)
		return 0, 0, false
	}

	qfi, err = ParseQosFlowId(qosData.GetQosId())
	if err != nil {
		logger.QosLog.Errorf("not telling the UE about PCC rule %q: %v", pccRule.GetPccRuleId(), err)
		return 0, 0, false
	}

	return ruleID, qfi, true
}

func BuildAddQoSRuleFromPccRule(pccRule *models.PccRule, qosData *models.QosData, pccRuleOpCode uint8) *QosRule {
	if pccRule == nil || qosData == nil {
		return nil
	}

	// A rule that names no flows carries no packet filters, and a rule that creates or replaces
	// all of them without one is not a rule the UE can install (TS 24.501 subclause 9.11.4.13).
	// The user plane refuses the same shape -- BuildCreatePdrFromPccRule has no flow to build a
	// PDI from -- so building it here would announce to the UE a rule nothing enforces.
	if len(pccRule.FlowInfos) == 0 {
		return nil
	}

	qosRuleID, qfi, ok := qosRuleIdentity(pccRule, qosData)
	if !ok {
		return nil
	}

	qRule := QosRule{
		Identifier:    qosRuleID,
		DQR:           btou(qosData.GetDefQosFlowIndication()),
		OperationCode: pccRuleOpCode,
		Precedence:    uint8(pccRule.GetPrecedence()),
		QFI:           qfi,
	}

	qRule.BuildPacketFilterListFromPccRule(pccRule)

	return &qRule
}

// BuildModifyQosRuleFromPccRule constructs a QoSRule modification based on
// PCC rule updates and QoS data.
func BuildModifyQosRuleFromPccRule(pccRule *models.PccRule, qosData *models.QosData, pccRuleOpCode uint8) *QosRule {
	if pccRule == nil || qosData == nil {
		return nil
	}

	// A rule that names no flows carries no packet filters, and a rule that creates or replaces
	// all of them without one is not a rule the UE can install (TS 24.501 subclause 9.11.4.13).
	// The user plane refuses the same shape -- BuildCreatePdrFromPccRule has no flow to build a
	// PDI from -- so building it here would announce to the UE a rule nothing enforces.
	if len(pccRule.FlowInfos) == 0 {
		return nil
	}

	qosRuleID, qfi, ok := qosRuleIdentity(pccRule, qosData)
	if !ok {
		return nil
	}

	qRule := QosRule{
		Identifier:    qosRuleID,
		DQR:           0,
		OperationCode: pccRuleOpCode,
		Precedence:    uint8(pccRule.GetPrecedence()),
		QFI:           qfi,
	}

	// Only build packet filter list if the operation involves packet filter changes
	switch pccRuleOpCode {
	case OperationCodeModifyExistingQoSRuleAndAddPacketFilters,
		OperationCodeModifyExistingQoSRuleAndReplaceAllPacketFilters,
		OperationCodeModifyExistingQoSRuleAndDeletePacketFilters:
		qRule.BuildPacketFilterListFromPccRule(pccRule)
	case OperationCodeModifyExistingQoSRuleWithoutModifyingPacketFilters:
		// No packet filter changes needed
	}

	return &qRule
}

// BuildDeleteQosRuleFromPccRule constructs a QoSRule deletion request for a given PCC rule.
// This is used when the PCC rule is removed and the corresponding QoS rule
// needs to be deleted.
func BuildDeleteQosRuleFromPccRule(pccRuleId string) *QosRule {
	if pccRuleId == "" {
		logger.QosLog.Warnf("BuildDeleteQosRuleFromPccRule: empty PCC rule ID, skipping")
		return nil
	}

	qosRuleID, err := ParseQosRuleId(pccRuleId)
	if err != nil {
		logger.QosLog.Warnf("BuildDeleteQosRuleFromPccRule: invalid PCC rule ID (cannot derive QoS Rule Identifier), skipping: %v", err)
		return nil
	}
	qRule := QosRule{
		Identifier:    qosRuleID,
		OperationCode: OperationCodeDeleteExistingQoSRule,
		DQR:           DefaultDQR,
		QFI:           DefaultQFI,
	}

	return &qRule
}

func btou(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// ParseQosRuleId reads a PCC rule identifier as the QoS rule identifier this SMF gives its rule,
// which is 1 to 255 (TS 24.501 subclause 9.11.4.13).
func ParseQosRuleId(pccRuleId string) (uint8, error) {
	id, err := strconv.Atoi(pccRuleId)
	if err != nil {
		return 0, fmt.Errorf("PCC rule id %q is not a number: %w", pccRuleId, err)
	}
	if id < 1 || id > math.MaxUint8 {
		return 0, fmt.Errorf("%d is not an assignable QoS rule identifier", id)
	}

	return uint8(id), nil
}

func (q *QosRule) BuildPacketFilterListFromPccRule(pccRule *models.PccRule) {
	pfList := []PacketFilter{}

	// Iterate through
	for _, flow := range pccRule.FlowInfos {
		pf := GetPacketFilterFromFlowInfo(&flow)
		pfList = append(pfList, pf)
	}
	q.PacketFilterList = pfList
}

func GetPacketFilterFromFlowInfo(flowInfo *models.FlowInformation) PacketFilter {
	pf := &PacketFilter{
		Identifier: GetPfId(flowInfo.GetPackFiltId()),
		Direction:  GetPfDirectionFromPccFlowInfo(flowInfo.GetFlowDirection()),
	}

	// Fill PF component contents
	pf.GetPfContent(flowInfo.GetFlowDescription())

	return *pf
}

func GetPfId(pfID string) uint8 {
	if pfID == "" {
		logger.QosLog.Warn("PackFiltId is empty, defaulting to 0")
		return 0
	}

	id, err := strconv.Atoi(pfID)
	if err != nil {
		logger.QosLog.Errorf("Error converting PackFiltId [%s] to int: %v. Defaulting to 0", pfID, err)
		return 0
	}

	return uint8(id) & PacketFilterIdBitmask
}

// Get Packet Filter Directions
func GetPfDirectionFromPccFlowInfo(flowDir models.FlowDirectionRm) uint8 {
	switch flowDir {
	case models.FLOWDIRECTIONRM_UPLINK:
		return PacketFilterDirectionUplink
	case models.FLOWDIRECTIONRM_DOWNLINK:
		return PacketFilterDirectionDownlink
	case models.FLOWDIRECTIONRM_BIDIRECTIONAL:
		return PacketFilterDirectionBidirectional
	default:
		// TODO: Error Log
		return PacketFilterDirectionBidirectional
	}
}

// e.x. permit out ip-proto from x.x.x.x/maskbits port/port-range to assigned(x.x.x.x/maskbits) port/port-range
//
//	0		1 	2		3	  4   				5   		   6 	7						8
//
// See spec 29212-5.4.2 / 29512-5.6.3.2
func DecodeFlowDescToIPFilters(flowDesc string) *IPFilterRule {
	// Tokenize flow desc and make PF components
	pfcTags := strings.Fields(flowDesc)

	// get PF tags into IP filter components
	ipfRule := &IPFilterRule{}

	// Protocol Id/Next Header
	ipfRule.protoId = pfcTags[2]

	// decode source IP/mask
	ipfRule.decodeIpFilterAddrv4(true, pfcTags[4])

	// decode source port/port-range (optional)
	if pfcTags[6] == "to" {
		// decode source port/port-range
		ipfRule.decodeIpFilterPortInfo(true, pfcTags[5])

		// decode destination IP/mask
		ipfRule.decodeIpFilterAddrv4(false, pfcTags[7])

		// decode destination port/port-range(optional), if any
		if len(pfcTags) == 9 {
			ipfRule.decodeIpFilterPortInfo(false, pfcTags[8])
		}
	} else {
		// decode destination IP/mask
		ipfRule.decodeIpFilterAddrv4(false, pfcTags[6])

		// decode destination port/port-range(optional), if any
		if len(pfcTags) == 8 {
			ipfRule.decodeIpFilterPortInfo(false, pfcTags[7])
		}
	}

	return ipfRule
}

// IsMatchAllIPFilter reports whether the filter matches every packet of the
// PDU session: any protocol, any remote address, the UE's assigned address
// and no port restriction. A "match-all type" component must be the only
// component of a packet filter (TS 24.501 clause 9.11.4.13), so a filter that
// restricts the protocol or a port must not collapse to match-all.
func (ipf *IPFilterRule) IsMatchAllIPFilter() bool {
	return ipf.protoId == "ip" &&
		ipf.sAddrv4.addr == "any" &&
		ipf.dAddrv4.addr == "assigned" &&
		ipf.sPort == "" && ipf.dPort == "" &&
		ipf.sPortRange == (IPFilterRulePortRange{}) &&
		ipf.dPortRange == (IPFilterRulePortRange{})
}

func (ipfRule *IPFilterRule) decodeIpFilterPortInfo(source bool, tag string) {
	// check if it is single port or range
	ports := strings.Split(tag, "-")

	if len(ports) > 1 { // port range
		if source {
			ipfRule.sPortRange.lowLimit = ports[0]
			ipfRule.sPortRange.highLimit = ports[1]
		} else {
			ipfRule.dPortRange.lowLimit = ports[0]
			ipfRule.dPortRange.highLimit = ports[1]
		}
	} else {
		if source {
			ipfRule.sPort = ports[0]
		} else {
			ipfRule.dPort = ports[0]
		}
	}
}

func (ipfRule *IPFilterRule) decodeIpFilterAddrv4(source bool, tag string) {
	ipAndMask := strings.Split(tag, "/")
	if source {
		ipfRule.sAddrv4.addr = ipAndMask[0] // can be x.x.x.x or "any"
	} else {
		ipfRule.dAddrv4.addr = ipAndMask[0] // can be x.x.x.x or "assigned"
	}

	// mask can be nil
	if len(ipAndMask) > 1 {
		if source {
			ipfRule.sAddrv4.mask = ipAndMask[1]
		} else {
			ipfRule.dAddrv4.mask = ipAndMask[1]
		}
	}
}

func (pf *PacketFilter) GetPfContent(flowDesc string) {
	pfcList := []PacketFilterComponent{}

	ipf := DecodeFlowDescToIPFilters(flowDesc)

	// Make Packet Filter Component from decoded IPFilters

	// MatchAll Packet Filter
	if ipf.IsMatchAllIPFilter() {
		pfc := &PacketFilterComponent{
			ComponentType: PFComponentTypeMatchAll,
		}

		pfcList = append(pfcList, *pfc)
		pf.ContentLength += 1
		pf.Content = pfcList
		return
	}

	// Protocol identifier/Next header type
	if pfc, plen := BuildPFCompProtocolId(ipf.protoId); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Remote Addr
	if pfc, plen := buildPFCompAddr(false, ipf.sAddrv4); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Remote Port
	if pfc, plen := buildPFCompPort(false, ipf.sPort); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Remote Port range
	if pfc, plen := buildPFCompPortRange(false, ipf.sPortRange); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Local Addr
	if pfc, plen := buildPFCompAddr(true, ipf.dAddrv4); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Local Port
	if pfc, plen := buildPFCompPort(true, ipf.dPort); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	// Local Port range
	if pfc, plen := buildPFCompPortRange(true, ipf.dPortRange); pfc != nil {
		pfcList = append(pfcList, *pfc)
		pf.ContentLength += plen
	}

	pf.Content = pfcList
}

func buildPFCompAddr(local bool, val IPFilterRuleIpAddrV4) (*PacketFilterComponent, uint8) {
	component := PFComponentTypeIPv4RemoteAddress

	if local {
		component = PFComponentTypeIPv4LocalAddress
		// if local address value- "assigned" then don't need to set it
		if val.addr == "assigned" {
			return nil, 0
		}
	} else {
		// if remote address value- "any" then don't need to set it
		if val.addr == "any" {
			return nil, 0
		}
	}

	pfc := &PacketFilterComponent{
		ComponentType:  component,
		ComponentValue: make([]byte, 0),
	}

	var addr, mask []byte

	if ipAddr := net.ParseIP(val.addr); ipAddr == nil {
		return nil, 0
	} else {
		// check if it is valid v4 addr
		if v4addr := ipAddr.To4(); v4addr == nil {
			return nil, 0
		} else {
			addr = []byte(v4addr)
			pfc.ComponentValue = append(pfc.ComponentValue, addr...)
		}
	}

	if val.mask != "" {
		maskInt, err := strconv.Atoi(val.mask)
		if err != nil {
			logger.QosLog.Errorf("error converting mask to int: %s", err)
		}
		mask = net.CIDRMask(maskInt, 32)
		pfc.ComponentValue = append(pfc.ComponentValue, mask...)
	} else {
		mask = net.CIDRMask(32, 32)
		pfc.ComponentValue = append(pfc.ComponentValue, mask...)
	}

	return pfc, 9
}

func buildPFCompPort(local bool, val string) (*PacketFilterComponent, uint8) {
	if val == "" {
		return nil, 0
	}

	component := PFComponentTypeSingleRemotePort
	if local {
		component = PFComponentTypeSingleLocalPort
	}

	pfc := &PacketFilterComponent{
		ComponentType:  component,
		ComponentValue: make([]byte, 2),
	}

	if port, err := strconv.Atoi(val); err == nil {
		port16 := uint16(port)
		pfc.ComponentValue = []byte{byte(port16 >> 8), byte(port16 & 0xff)}
	}
	return pfc, 3
}

func buildPFCompPortRange(local bool, val IPFilterRulePortRange) (*PacketFilterComponent, uint8) {
	if val.lowLimit == "" || val.highLimit == "" {
		return nil, 0
	}

	component := PFComponentTypeRemotePortRange
	if local {
		component = PFComponentTypeLocalPortRange
	}

	pfc := &PacketFilterComponent{
		ComponentType:  component,
		ComponentValue: make([]byte, 4),
	}

	// low port value
	if port, err := strconv.Atoi(val.lowLimit); err == nil {
		port16 := uint16(port)
		pfc.ComponentValue = []byte{byte(port16 >> 8), byte(port16 & 0xff)}
	}

	// high port value
	if port, err := strconv.Atoi(val.highLimit); err == nil {
		port16 := uint16(port)
		pfc.ComponentValue = append(pfc.ComponentValue, byte(port16>>8), byte(port16&0xff))
	}
	return pfc, 5
}

func BuildPFCompProtocolId(val string) (*PacketFilterComponent, uint8) {
	if val == "ip" {
		return nil, 0
	}

	pfc := &PacketFilterComponent{
		ComponentType:  PFComponentTypeProtocolIdentifierOrNextHeader,
		ComponentValue: make([]byte, 1),
	}

	if pfcVal, err := strconv.Atoi(val); err == nil {
		bs := make([]byte, 4)
		binary.BigEndian.PutUint32(bs, uint32(pfcVal))
		pfc.ComponentValue = []byte{bs[3]}
	} else {
		return nil, 0
	}

	return pfc, 2
}

func (pf *PacketFilter) MarshalBinary() (data []byte, err error) {
	packetFilterBuffer := bytes.NewBuffer(nil)
	header := 0 | pf.Direction<<4 | pf.Identifier
	// write header
	err = packetFilterBuffer.WriteByte(header)
	if err != nil {
		return nil, err
	}
	// write length of packet filter
	err = packetFilterBuffer.WriteByte(pf.ContentLength) // uint8(len(pf.Content)))
	if err != nil {
		return nil, err
	}

	for _, content := range pf.Content {
		err = packetFilterBuffer.WriteByte(content.ComponentType)
		if err != nil {
			return nil, err
		}
		_, err = packetFilterBuffer.Write(content.ComponentValue)
		if err != nil {
			return nil, err
		}
	}
	/*
		err = packetFilterBuffer.WriteByte(pf.Content)
		if err != nil {
			return nil, err
		}

		if pf.ComponentType == PacketFilterComponentTypeMatchAll || pf.Component == nil {
			_, err = packetFilterBuffer.Write(pf.Component)
			if err != nil {
				return nil, err
			}
		}
	*/
	return packetFilterBuffer.Bytes(), nil
}

func (r *QosRule) MarshalBinary() ([]byte, error) {
	ruleContentBuffer := bytes.NewBuffer(nil)

	// write rule content Header
	ruleContentHeader := r.OperationCode<<5 | r.DQR<<4 | uint8(len(r.PacketFilterList))
	ruleContentBuffer.WriteByte(ruleContentHeader)

	packetFilterListBuffer := &bytes.Buffer{}
	for _, pf := range r.PacketFilterList {
		var packetFilterBytes []byte
		if retPacketFilterByte, err := pf.MarshalBinary(); err != nil {
			return nil, err
		} else {
			packetFilterBytes = retPacketFilterByte
		}

		if _, err := packetFilterListBuffer.Write(packetFilterBytes); err != nil {
			return nil, err
		}
	}

	// write QoS
	if _, err := ruleContentBuffer.ReadFrom(packetFilterListBuffer); err != nil {
		return nil, err
	}
	if r.OperationCode != OperationCodeDeleteExistingQoSRule {
		// Only for Create/Modify
		if err := ruleContentBuffer.WriteByte(r.Precedence); err != nil {
			return nil, err
		}
		segregationAndQFIByte := r.Segregation<<6 | r.QFI
		if err := ruleContentBuffer.WriteByte(segregationAndQFIByte); err != nil {
			return nil, err
		}
	}

	ruleBuffer := bytes.NewBuffer(nil)
	// write QoS rule identifier
	if err := ruleBuffer.WriteByte(r.Identifier); err != nil {
		return nil, err
	}

	// write QoS rule length
	if err := binary.Write(ruleBuffer, binary.BigEndian, uint16(ruleContentBuffer.Len())); err != nil {
		return nil, err
	}

	// write QoS rule Content
	if _, err := ruleBuffer.ReadFrom(ruleContentBuffer); err != nil {
		return nil, err
	}

	return ruleBuffer.Bytes(), nil
}

type QoSRules []QosRule

func (rs QoSRules) MarshalBinary() (data []byte, err error) {
	qosRulesBuffer := bytes.NewBuffer(nil)

	for _, rule := range rs {
		var ruleBytes []byte
		if retRuleBytes, err := rule.MarshalBinary(); err != nil {
			return nil, err
		} else {
			ruleBytes = retRuleBytes
		}

		if _, err := qosRulesBuffer.Write(ruleBytes); err != nil {
			return nil, err
		}
	}
	return qosRulesBuffer.Bytes(), nil
}
