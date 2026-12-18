// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/omec-project/openapi/v2/models"
)

func (obj *IPFilterRule) String() string {
	return fmt.Sprintf("IPFilter content: ProtocolId:[%v], Source:[Ip:[%v], Mask:[%v], Port:[%v] Port-range [%v-%v]],Destination [Ip [%v], Mask [%v], Port [%v], Port-range [%v-%v]]",
		obj.protoId, obj.sAddrv4.addr, obj.sAddrv4.mask, obj.sPort, obj.sPortRange.lowLimit, obj.sPortRange.highLimit, obj.dAddrv4.addr, obj.sAddrv4.mask, obj.dPort, obj.dPortRange.lowLimit, obj.dPortRange.highLimit)
}

func (obj QosRule) String() string {
	return fmt.Sprintf("QosRule:[Id:[%v], Precedence:[%v], OpCode:[%v]], DQR:[%v], QFI:[%v], PacketFilters:[%v]",
		obj.Identifier, obj.Precedence, RuleOperation(obj.OperationCode), obj.DQR, obj.QFI, obj.PacketFilterList)
}

func (obj PacketFilter) String() string {
	return fmt.Sprintf("\nPacketFilter:[Id:[%v], direction:[%v], content:[\n%v]]", obj.Identifier, PfDirectionString(obj.Direction), obj.Content)
}

func (obj PacketFilterComponent) String() string {
	switch obj.ComponentType {
	case PFComponentTypeSingleLocalPort:
		fallthrough
	case PFComponentTypeSingleRemotePort:
		return fmt.Sprintf("PFComponent content: type:[%v] value:[%v]\n",
			PfcString(obj.ComponentType), binary.BigEndian.Uint16(obj.ComponentValue))
	case PFComponentTypeLocalPortRange:
		fallthrough
	case PFComponentTypeRemotePortRange:
		return fmt.Sprintf("PFComponent content: type:[%v] value:[%v-%v]\n",
			PfcString(obj.ComponentType), binary.BigEndian.Uint16(obj.ComponentValue[:2]), binary.BigEndian.Uint16(obj.ComponentValue[2:]))
	default:
		return fmt.Sprintf("PFComponent content: type:[%v] value:[%v]\n", PfcString(obj.ComponentType), obj.ComponentValue)
	}
}

func RuleOperation(op uint8) string {
	switch op {
	case OperationCodeCreateNewQoSRule:
		return "CreateNewQoSRule"
	case OperationCodeDeleteExistingQoSRule:
		return "DeleteExistingQoSRule"
	case OperationCodeModifyExistingQoSRuleAndAddPacketFilters:
		return "ModifyExistingQoSRuleAndAddPacketFilters"
	case OperationCodeModifyExistingQoSRuleAndReplaceAllPacketFilters:
		return "ModifyExistingQoSRuleAndReplaceAllPacketFilters"
	case OperationCodeModifyExistingQoSRuleAndDeletePacketFilters:
		return "ModifyExistingQoSRuleAndDeletePacketFilters"
	case OperationCodeModifyExistingQoSRuleWithoutModifyingPacketFilters:
		return "ModifyExistingQoSRuleWithoutModifyingPacketFilters"
	default:
		return "invalid"
	}
}

func PfDirectionString(dir uint8) string {
	switch dir {
	case PacketFilterDirectionDownlink:
		return "Downlink"
	case PacketFilterDirectionUplink:
		return "Uplink"
	case PacketFilterDirectionBidirectional:
		return "Bidirectional"
	default:
		return "Unspecified"
	}
}

func PfcString(pfcType uint8) string {
	switch pfcType {
	case PFComponentTypeMatchAll:
		return "MatchAll"
	case PFComponentTypeIPv4RemoteAddress:
		return "IPv4RemoteAddress"
	case PFComponentTypeIPv4LocalAddress:
		return "IPv4LocalAddress"
	case PFComponentTypeIPv6RemoteAddress:
		return "IPv6RemoteAddress"
	case PFComponentTypeIPv6LocalAddress:
		return "IPv6LocalAddress"
	case PFComponentTypeProtocolIdentifierOrNextHeader:
		return "ProtocolIdentifierOrNextHeader"
	case PFComponentTypeSingleLocalPort:
		return "SingleLocalPort"
	case PFComponentTypeLocalPortRange:
		return "LocalPortRange"
	case PFComponentTypeSingleRemotePort:
		return "SingleRemotePort"
	case PFComponentTypeRemotePortRange:
		return "RemotePortRange"
	case PFComponentTypeSecurityParameterIndex:
		return "SecurityParameterIndex"
	case PFComponentTypeTypeOfServiceOrTrafficClass:
		return "TypeOfServiceOrTrafficClass"
	case PFComponentTypeFlowLabel:
		return "FlowLabel"
	case PFComponentTypeDestinationMACAddress:
		return "DestinationMACAddress"
	case PFComponentTypeSourceMACAddress:
		return "SourceMACAddress"
	case PFComponentType8021Q_CTAG_VID:
		return "8021Q_CTAG_VID"
	case PFComponentType8021Q_STAG_VID:
		return "8021Q_STAG_VID"
	case PFComponentType8021Q_CTAG_PCPOrDEI:
		return "8021Q_CTAG_PCPOrDEI"
	case PFComponentType8021Q_STAG_PCPOrDEI:
		return "8021Q_STAG_PCPOrDEI"
	case PFComponentTypeEthertype:
		return "Ethertype"
	default:
		return "invalid"
	}
}

func SmPolicyDecisionString(smPolicy *models.SmPolicyDecision) string {
	// PCC Rules
	str := "\nPCC Rules: "
	for name, rule := range smPolicy.GetPccRules() {
		str = str + fmt.Sprintf("\n[name:[%v], %v]", name, PccRuleString(rule))
	}

	// Session Rules
	str = str + "\nSession Rules: "
	for name, rule := range smPolicy.GetSessRules() {
		str = str + fmt.Sprintf("\n[name:[%v], %v]", name, SessRuleString(rule))
	}

	// Qos Data
	str = str + "\nQosData: "
	for name, qosData := range smPolicy.GetQosDecs() {
		str = str + fmt.Sprintf("\n[name:[%v], %v]", name, QosDataString(qosData))
	}

	// TC Data
	str = str + "\nTCData: "
	for name, tcData := range smPolicy.GetTraffContDecs() {
		str = str + fmt.Sprintf("\n[name:[%v], %v]", name, TCDataString(tcData))
	}
	return str
}

func QosDataString(q *models.QosData) string {
	if q == nil {
		return ""
	}
	return fmt.Sprintf("QosData:[QosId:[%v], Var5QI:[%v], MaxBrUl:[%v], MaxBrDl:[%v], GBrUl:[%v], GBrDl:[%v], PriorityLevel:[%v], ARP:[%v], DQFI:[%v]]",
		q.GetQosId(), q.GetVar5qi(), q.GetMaxbrUl(), q.GetMaxbrDl(), q.GetGbrUl(), q.GetGbrDl(), q.GetPriorityLevel(), q.GetArp(), q.GetDefQosFlowIndication())
}

func SessRuleString(s *models.SessionRule) string {
	if s == nil {
		return ""
	}
	// A deletion carries neither, and a decision that fails validation is still logged.
	if !s.HasAuthSessAmbr() || !s.HasAuthDefQos() {
		return fmt.Sprintf("SessRule:[RuleId:[%v]]", s.GetSessRuleId())
	}
	return fmt.Sprintf("SessRule:[RuleId:[%v], Ambr:[Dl:[%v], Ul:[%v]], AuthDefQos:[Var5QI:[%v], PriorityLevel:[%v], ARP:[%v]]]",
		s.GetSessRuleId(), s.AuthSessAmbr.GetDownlink(), s.AuthSessAmbr.GetUplink(), s.AuthDefQos.GetVar5qi(), s.AuthDefQos.GetPriorityLevel(), s.AuthDefQos.GetArp())
}

func PccRuleString(pcc *models.PccRule) string {
	if pcc == nil {
		return ""
	}

	// A deletion carries no QoS reference.
	refQosData := ""
	if len(pcc.GetRefQosData()) > 0 {
		refQosData = pcc.GetRefQosData()[0]
	}

	return fmt.Sprintf("PccRule:[RuleId:[%v], Precdence:[%v], RefQosData:[%v], flow:[%v]]",
		pcc.GetPccRuleId(), pcc.GetPrecedence(), refQosData, PccFlowInfosString(pcc.GetFlowInfos()))
}

func TCDataString(tcData *models.TrafficControlData) string {
	if tcData == nil {
		return ""
	}
	return fmt.Sprintf("TC Data:[Id:[%v], FlowStatus:[%v]]", tcData.GetTcId(), tcData.GetFlowStatus())
}

func PccFlowInfosString(flows []models.FlowInformation) []string {
	var flowStrs []string
	for _, flow := range flows {
		str := fmt.Sprintf("\nFlowInfo:[flowDesc:[%v], PFId:[%v], direction:[%v]]",
			flow.GetFlowDescription(), flow.GetPackFiltId(), flow.GetFlowDirection())

		flowStrs = append(flowStrs, str)
	}
	return flowStrs
}

func (obj PolicyUpdate) String() string {
	return fmt.Sprintf("Policy Update:[\nPccRule:[%v], \nSessRules:[%v], \nQosData:[%v], \nTcData:[%v]]",
		obj.PccRuleUpdate, obj.SessRuleUpdate, obj.QosFlowUpdate, obj.TCUpdate)
}

func (obj PccRulesUpdate) String() string {
	str := "\nPCC Rule Changes:"

	// To be added
	var strAdd strings.Builder
	for name, rule := range obj.add {
		fmt.Fprintf(&strAdd, "\n[name:[%v], %v", name, PccRuleString(rule))
	}
	str += fmt.Sprintf("\n[to add:[%v]]", strAdd.String())

	// To be modified
	var strMod strings.Builder
	for name, rule := range obj.mod {
		fmt.Fprintf(&strMod, "\n[name:[%v], %v", name, PccRuleString(rule))
	}
	str += fmt.Sprintf("\n[to mod:[%v]]", strMod.String())

	// To be deleted
	var strDel strings.Builder
	for name, rule := range obj.del {
		fmt.Fprintf(&strDel, "\n[name:[%v], %v", name, PccRuleString(rule))
	}
	str += fmt.Sprintf("\n[to del:[%v]]", strDel.String())

	return str
}

func (obj SessRulesUpdate) String() string {
	str := "\nSess Rule Changes:"

	// To be added
	var strAdd strings.Builder
	for name, rule := range obj.add {
		fmt.Fprintf(&strAdd, "\n[name:[%v], %v", name, SessRuleString(rule))
	}
	str += fmt.Sprintf("\n[to add:[%v]]", strAdd.String())

	// To be modified
	var strMod strings.Builder
	for name, rule := range obj.mod {
		fmt.Fprintf(&strMod, "\n[name:[%v], %v", name, SessRuleString(rule))
	}
	str += fmt.Sprintf("\n[to mod:[%v]]", strMod.String())

	// To be deleted
	var strDel strings.Builder
	for name, rule := range obj.del {
		fmt.Fprintf(&strDel, "\n[name:[%v], %v", name, SessRuleString(rule))
	}
	str += fmt.Sprintf("\n[to del:[%v]]", strDel.String())

	return str
}

func (obj QosFlowsUpdate) String() string {
	str := "\nQos Data Changes:"

	// To be added
	var strAdd strings.Builder
	for name, val := range obj.add {
		fmt.Fprintf(&strAdd, "\n[name:[%v], %v", name, QosDataString(val))
	}
	str += fmt.Sprintf("\n[to add:[%v]]", strAdd.String())

	// To be modified
	var strMod strings.Builder
	for name, val := range obj.mod {
		fmt.Fprintf(&strMod, "\n[name:[%v], %v", name, QosDataString(val))
	}
	str += fmt.Sprintf("\n[to mod:[%v]]", strMod.String())

	// To be deleted
	var strDel strings.Builder
	for name, val := range obj.del {
		fmt.Fprintf(&strDel, "\n[name:[%v], %v", name, QosDataString(val))
	}
	str += fmt.Sprintf("\n[to del:[%v]]", strDel.String())

	return str
}

func (obj TrafficControlUpdate) String() string {
	str := "\nTC Data Changes:"

	// To be added
	var strAdd strings.Builder
	for name, val := range obj.add {
		fmt.Fprintf(&strAdd, "\n[name:[%v], %v", name, TCDataString(val))
	}
	str += fmt.Sprintf("\n[to add:[%v]]", strAdd.String())

	// To be modified
	var strMod strings.Builder
	for name, val := range obj.mod {
		fmt.Fprintf(&strMod, "\n[name:[%v], %v", name, TCDataString(val))
	}
	str += fmt.Sprintf("\n[to mod:[%v]]", strMod.String())

	// To be deleted
	var strDel strings.Builder
	for name, val := range obj.del {
		fmt.Fprintf(&strDel, "\n[name:[%v], %v", name, TCDataString(val))
	}
	str += fmt.Sprintf("\n[to del:[%v]]", strDel.String())

	return str
}
