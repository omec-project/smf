// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/omec-project/ngap/v2/aper"
	"github.com/omec-project/ngap/v2/ngapType"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/util"
)

const DefaultNonGBR5QI = 9

// maxNgapBitRate is the upper bound of the NGAP Bit Rate IE (TS 38.413 clause 9.3.1.4).
const maxNgapBitRate = 4000000000000

// buildGBRQosInformation builds the GBR QoS Flow Information IE for a flow with the given 5QI.
//
// The resource type comes from qos.StandardizedResourceType (TS 23.501 Table 5.7.4-1).
// TS 38.413 clause 9.3.1.12 requires the IE for GBR QoS flows and has the NG-RAN node ignore it
// otherwise, and clause 8.2.3.4 has the node fail a GBR flow that arrives without it. So:
//   - a standardized non-GBR 5QI gets no IE, whatever rates are configured;
//   - a standardized GBR or delay-critical GBR 5QI always gets the IE, with a zero guarantee in
//     any direction that configures none, so the radio admits the flow rather than failing it;
//   - a 5QI whose resource type is not standardized gets the IE only when a guaranteed rate is
//     configured, as BuildGBR does for the user plane.
//
// A missing maximum rate falls back to the session AMBR, as CreatePccRuleQer does for the user
// plane, and an unconfigured guaranteed direction stays zero. An unusable rate, or a guaranteed
// rate above its maximum, is an error rather than a silently omitted IE: omitting it would still
// send the flow, without the admission parameters a GBR flow needs.
func buildGBRQosInformation(fiveQI int32, qosFlow *models.QosData, sessRule *models.SessionRule) (*ngapType.GBRQosInformation, error) {
	resourceType, standardized := qos.StandardizedResourceType(fiveQI)
	if standardized && !qos.IsGBRResourceType(resourceType) {
		return nil, nil
	}
	standardizedGBR := standardized && qos.IsGBRResourceType(resourceType)

	// Trimmed as they are read, as BuildGBR and CreatePccRuleQer read them for the user plane, so a
	// value that is only whitespace counts as unconfigured rather than failing to parse.
	var gbrDl, gbrUl, maxbrDl, maxbrUl string
	if qosFlow != nil {
		gbrDl, gbrUl = strings.TrimSpace(qosFlow.GetGbrDl()), strings.TrimSpace(qosFlow.GetGbrUl())
		maxbrDl, maxbrUl = strings.TrimSpace(qosFlow.GetMaxbrDl()), strings.TrimSpace(qosFlow.GetMaxbrUl())
	}
	if gbrDl == "" && gbrUl == "" && !standardizedGBR {
		return nil, nil
	}

	if sessRule != nil && sessRule.AuthSessAmbr != nil {
		if maxbrDl == "" {
			maxbrDl = sessRule.AuthSessAmbr.Downlink
		}
		if maxbrUl == "" {
			maxbrUl = sessRule.AuthSessAmbr.Uplink
		}
	}

	var err error
	toBitRate := func(name, rate string) ngapType.BitRate {
		if rate == "" || err != nil {
			return ngapType.BitRate{}
		}
		bps, parseErr := StringToBitRate(rate)
		if parseErr != nil {
			err = fmt.Errorf("%s: %w", name, parseErr)
			return ngapType.BitRate{}
		}
		if bps > maxNgapBitRate {
			err = fmt.Errorf("%s %q exceeds the NGAP maximum of %d bps", name, rate, uint64(maxNgapBitRate))
			return ngapType.BitRate{}
		}
		return ngapType.BitRate{Value: int64(bps)}
	}
	gbr := &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    toBitRate("maximum DL flow bit rate", maxbrDl),
		MaximumFlowBitRateUL:    toBitRate("maximum UL flow bit rate", maxbrUl),
		GuaranteedFlowBitRateDL: toBitRate("guaranteed DL flow bit rate", gbrDl),
		GuaranteedFlowBitRateUL: toBitRate("guaranteed UL flow bit rate", gbrUl),
	}
	if err != nil {
		return nil, err
	}
	if gbr.MaximumFlowBitRateDL.Value < gbr.GuaranteedFlowBitRateDL.Value {
		return nil, fmt.Errorf("guaranteed DL flow bit rate %d bps exceeds the maximum %d bps",
			gbr.GuaranteedFlowBitRateDL.Value, gbr.MaximumFlowBitRateDL.Value)
	}
	if gbr.MaximumFlowBitRateUL.Value < gbr.GuaranteedFlowBitRateUL.Value {
		return nil, fmt.Errorf("guaranteed UL flow bit rate %d bps exceeds the maximum %d bps",
			gbr.GuaranteedFlowBitRateUL.Value, gbr.MaximumFlowBitRateUL.Value)
	}
	return gbr, nil
}

func buildAllocationAndRetentionPriority(qosFlow *models.QosData, sessRule *models.SessionRule) ngapType.AllocationAndRetentionPriority {
	priorityLevel := int64(8)
	preemptCap := ngapType.PreEmptionCapabilityPresentMayTriggerPreEmption
	preemptVul := ngapType.PreEmptionVulnerabilityPresentNotPreEmptable

	if sessRule != nil && sessRule.AuthDefQos != nil {
		if value := sessRule.AuthDefQos.GetPriorityLevel(); value > 0 {
			priorityLevel = int64(value)
		}
		if sessRule.AuthDefQos.Arp != nil {
			if value := sessRule.AuthDefQos.Arp.GetPriorityLevel(); value > 0 {
				priorityLevel = int64(value)
			}
			if sessRule.AuthDefQos.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
				preemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
			}
			if sessRule.AuthDefQos.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
				preemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
			}
		}
	}

	if qosFlow != nil {
		if value := qosFlow.GetPriorityLevel(); value > 0 {
			priorityLevel = int64(value)
		}
		if qosFlow.Arp != nil {
			if value := qosFlow.Arp.GetPriorityLevel(); value > 0 {
				priorityLevel = int64(value)
			}
			// The flow's ARP replaces the authorized default one whole: a flag it leaves at its
			// default value is not to be taken from the session rule.
			preemptCap = ngapType.PreEmptionCapabilityPresentMayTriggerPreEmption
			if qosFlow.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
				preemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
			}
			preemptVul = ngapType.PreEmptionVulnerabilityPresentNotPreEmptable
			if qosFlow.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
				preemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
			}
		}
	}

	return ngapType.AllocationAndRetentionPriority{
		PriorityLevelARP:        ngapType.PriorityLevelARP{Value: priorityLevel},
		PreEmptionCapability:    ngapType.PreEmptionCapability{Value: preemptCap},
		PreEmptionVulnerability: ngapType.PreEmptionVulnerability{Value: preemptVul},
	}
}

// sessionAmbrToBps converts a session AMBR for the gNB. NGAP carries the AMBR in bps and has no
// need of the whole-kbps rounding util.BitRateTokbps applies for the user plane's benefit -- that
// rounding reached the gNB as 1000 for "1500 bps" and 0 for "500 bps" when this went through
// BitRateTokbps -- so this reads util.BitRateToBps directly, the same parser BitRateTokbps itself
// is built on.
func sessionAmbrToBps(ambr string) int64 {
	bps := util.BitRateToBps(ambr)
	// Rejected here, before the int64 cast: NGAP's BitRate is signed, so a magnitude between
	// int64's and uint64's range would otherwise wrap around to a negative rate.
	if bps > math.MaxInt64 {
		return 0
	}
	return int64(bps)
}

func BuildPDUSessionResourceSetupRequestTransfer(ctx *SMContext) ([]byte, error) {
	// A session whose tunnel was released, or that never had an access leg, has nothing to describe.
	// A report from the user plane can reach this for one, so it is an error, not a dereference.
	if ctx.Tunnel == nil {
		return nil, fmt.Errorf("session has no user plane tunnel")
	}
	defaultPath := ctx.Tunnel.DataPathPool.GetDefaultPath()
	if defaultPath == nil || defaultPath.FirstDPNode == nil ||
		defaultPath.FirstDPNode.UPF == nil || defaultPath.FirstDPNode.UpLinkTunnel == nil {
		return nil, fmt.Errorf("session has no access leg to describe")
	}
	ANUPF := defaultPath.FirstDPNode
	UpNode := ANUPF.UPF
	teidOct := make([]byte, 4)
	binary.BigEndian.PutUint32(teidOct, ANUPF.UpLinkTunnel.TEID)

	resourceSetupRequestTransfer := ngapType.PDUSessionResourceSetupRequestTransfer{}

	// PDU Session Aggregate Maximum Bit Rate
	// This IE is Conditional and shall be present when at least one NonGBR QoS flow is being setup.
	// TODO: should check if there is at least one NonGBR QoS flow
	ie := ngapType.PDUSessionResourceSetupRequestTransferIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionAggregateMaximumBitRate
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	sessRule := ctx.SelectedSessionRule()
	if sessRule == nil || sessRule.AuthSessAmbr == nil {
		return nil, fmt.Errorf("no PDU Session AMBR")
	}
	ie.Value = ngapType.PDUSessionResourceSetupRequestTransferIEsValue{
		Present: ngapType.PDUSessionResourceSetupRequestTransferIEsPresentPDUSessionAggregateMaximumBitRate,
		PDUSessionAggregateMaximumBitRate: &ngapType.PDUSessionAggregateMaximumBitRate{
			PDUSessionAggregateMaximumBitRateDL: ngapType.BitRate{
				Value: sessionAmbrToBps(sessRule.AuthSessAmbr.Downlink),
			},
			PDUSessionAggregateMaximumBitRateUL: ngapType.BitRate{
				Value: sessionAmbrToBps(sessRule.AuthSessAmbr.Uplink),
			},
		},
	}
	resourceSetupRequestTransfer.ProtocolIEs.List = append(resourceSetupRequestTransfer.ProtocolIEs.List, ie)

	// UL NG-U UP TNL Information
	ie = ngapType.PDUSessionResourceSetupRequestTransferIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDULNGUUPTNLInformation
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	UpNode.UpfLock.RLock()
	if len(UpNode.N3Interfaces) == 0 {
		UpNode.UpfLock.RUnlock()
		return nil, fmt.Errorf("no N3Interfaces available in UPF node")
	}
	n3IP, err := UpNode.N3Interfaces[0].IP(ctx.SelectedPDUSessionType)
	UpNode.UpfLock.RUnlock()
	if err != nil {
		return nil, err
	}
	ie.Value = ngapType.PDUSessionResourceSetupRequestTransferIEsValue{
		Present: ngapType.PDUSessionResourceSetupRequestTransferIEsPresentULNGUUPTNLInformation,
		ULNGUUPTNLInformation: &ngapType.UPTransportLayerInformation{
			Present: ngapType.UPTransportLayerInformationPresentGTPTunnel,
			GTPTunnel: &ngapType.GTPTunnel{
				TransportLayerAddress: ngapType.TransportLayerAddress{
					Value: aper.BitString{
						Bytes:     n3IP,
						BitLength: uint64(len(n3IP) * 8),
					},
				},
				GTPTEID: ngapType.GTPTEID{Value: teidOct},
			},
		},
	}

	resourceSetupRequestTransfer.ProtocolIEs.List = append(resourceSetupRequestTransfer.ProtocolIEs.List, ie)

	// PDU Session Type
	ie = ngapType.PDUSessionResourceSetupRequestTransferIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionType
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value = ngapType.PDUSessionResourceSetupRequestTransferIEsValue{
		Present: ngapType.PDUSessionResourceSetupRequestTransferIEsPresentPDUSessionType,
		PDUSessionType: &ngapType.PDUSessionType{
			Value: ngapType.PDUSessionTypePresentIpv4,
		},
	}
	resourceSetupRequestTransfer.ProtocolIEs.List = append(resourceSetupRequestTransfer.ProtocolIEs.List, ie)

	// Get Qos Flows
	var qosAddFlows map[string]*models.QosData

	// Initialise QosFlows with existing Ctxt QosFlows, if any
	if len(ctx.SmPolicyData.SmCtxtQosData.QosData) > 0 {
		// Not the ones whose flow was released with its last rule: only their QoS data is left.
		qosAddFlows = make(map[string]*models.QosData, len(ctx.SmPolicyData.SmCtxtQosData.QosData))
		for name, qosData := range ctx.SmPolicyData.SmCtxtQosData.QosData {
			if !ctx.SmPolicyData.SmCtxtQosData.Released[name] {
				qosAddFlows[name] = qosData
			}
		}
	}

	// PCF has provided some update
	if len(ctx.SmPolicyUpdates) > 0 {
		smPolicyUpdates := ctx.SmPolicyUpdates[0]
		if smPolicyUpdates.QosFlowUpdate != nil && smPolicyUpdates.QosFlowUpdate.GetAddQosFlowUpdate() != nil {
			qosAddFlows = smPolicyUpdates.QosFlowUpdate.GetAddQosFlowUpdate()
		}
	}

	// QoS Flow Setup Request List
	if len(qosAddFlows) > 0 {
		ie = ngapType.PDUSessionResourceSetupRequestTransferIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDQosFlowSetupRequestList
		ie.Criticality.Value = ngapType.CriticalityPresentReject

		var qosFlowsList []ngapType.QosFlowSetupRequestItem
		for _, qosFlow := range qosAddFlows {
			allocationAndRetentionPriority := buildAllocationAndRetentionPriority(qosFlow, sessRule)
			// TS 38.413 clause 8.2.1.4: a GBR flow set up without its GBR QoS Flow Information
			// is failed by the radio.
			gbrInfo, err := buildGBRQosInformation(qosFlow.GetVar5qi(), qosFlow, sessRule)
			if err != nil {
				return nil, fmt.Errorf("QoS flow %q: invalid GBR QoS parameters: %w", qosFlow.GetQosId(), err)
			}

			// Parsed at full width: narrowed to uint8, a QoS id of 257 set up flow 1, and one that is
			// not a number flow 0, which TS 23.501 table 5.7.1.1 does not assign.
			qfi, err := qos.ParseQosFlowId(qosFlow.GetQosId())
			if err != nil {
				return nil, fmt.Errorf("QoS flow to set up: %w", err)
			}

			qosFlowItem := ngapType.QosFlowSetupRequestItem{
				QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: int64(qfi)},
				QosFlowLevelQosParameters: ngapType.QosFlowLevelQosParameters{
					QosCharacteristics: ngapType.QosCharacteristics{
						Present: ngapType.QosCharacteristicsPresentNonDynamic5QI,
						NonDynamic5QI: &ngapType.NonDynamic5QIDescriptor{
							FiveQI: ngapType.FiveQI{
								Value: int64(qosFlow.GetVar5qi()),
							},
						},
					},
					AllocationAndRetentionPriority: allocationAndRetentionPriority,
					GBRQosInformation:              gbrInfo,
				},
			}
			qosFlowsList = append(qosFlowsList, qosFlowItem)
		}

		ie.Value = ngapType.PDUSessionResourceSetupRequestTransferIEsValue{
			Present: ngapType.PDUSessionResourceSetupRequestTransferIEsPresentQosFlowSetupRequestList,
			QosFlowSetupRequestList: &ngapType.QosFlowSetupRequestList{
				List: qosFlowsList,
			},
		}

		resourceSetupRequestTransfer.ProtocolIEs.List = append(resourceSetupRequestTransfer.ProtocolIEs.List, ie)
	}
	/*else {
		//Do not Delete- Might have to enable default Session rule based flow later

		// QoS Flow Setup Request List
		// Get QFI from PCF
		ie = ngapType.PDUSessionResourceSetupRequestTransferIEs{}
		ie.Id.Value = ngapType.ProtocolIEIDQosFlowSetupRequestList
		ie.Criticality.Value = ngapType.CriticalityPresentReject

		arpPreemptCap := ngapType.PreEmptionCapabilityPresentMayTriggerPreEmption
		if sessRule.AuthDefQos.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
			arpPreemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
		}

		arpPreemptVul := ngapType.PreEmptionVulnerabilityPresentNotPreEmptable
		if sessRule.AuthDefQos.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
			arpPreemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
		}
		//Default Session Rule
		ie.Value = ngapType.PDUSessionResourceSetupRequestTransferIEsValue{
			Present: ngapType.PDUSessionResourceSetupRequestTransferIEsPresentQosFlowSetupRequestList,
			QosFlowSetupRequestList: &ngapType.QosFlowSetupRequestList{

				List: []ngapType.QosFlowSetupRequestItem{
					{
						QosFlowIdentifier: ngapType.QosFlowIdentifier{
							Value: int64(sessRule.AuthDefQos.Var5qi), //DefaultNonGBR5QI,
						},
						QosFlowLevelQosParameters: ngapType.QosFlowLevelQosParameters{
							QosCharacteristics: ngapType.QosCharacteristics{
								Present: ngapType.QosCharacteristicsPresentNonDynamic5QI,
								NonDynamic5QI: &ngapType.NonDynamic5QIDescriptor{
									FiveQI: ngapType.FiveQI{
										Value: int64(sessRule.AuthDefQos.Var5qi), //DefaultNonGBR5QI,
									},
								},
							},
							AllocationAndRetentionPriority: ngapType.AllocationAndRetentionPriority{
								PriorityLevelARP: ngapType.PriorityLevelARP{
									Value: int64(sessRule.AuthDefQos.Arp.PriorityLevel), //15,
								},
								PreEmptionCapability: ngapType.PreEmptionCapability{
									Value: arpPreemptCap, //ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption,
								},
								PreEmptionVulnerability: ngapType.PreEmptionVulnerability{
									Value: arpPreemptVul, //ngapType.PreEmptionVulnerabilityPresentNotPreEmptable,
								},
							},
						},
					},
				},
			},
		}
		resourceSetupRequestTransfer.ProtocolIEs.List = append(resourceSetupRequestTransfer.ProtocolIEs.List, ie)
	}*/

	if buf, err := aper.MarshalWithParams(resourceSetupRequestTransfer, "valueExt"); err != nil {
		return nil, fmt.Errorf("encode resourceSetupRequestTransfer failed: %s", err)
	} else {
		return buf, nil
	}
}

// BuildPDUSessionResourceModifyRequestTransfer builds and encodes
// the NGAP PDUSessionResourceModifyRequestTransfer message.
// This is used to update the RAN with QoS flow changes (add/modify/delete).
// 3GPP TS 38.413 8.2.3v16.2.0 (NGAP: PDU Session Resource Modify Request)
func BuildPDUSessionResourceModifyRequestTransfer(ctx *SMContext) ([]byte, error) {
	// Start logging with SUPI and Session ID
	ctx.SubPduSessLog.Infof(
		"Building PDUSessionResourceModifyRequestTransfer for SUPI[%s], PDU Session ID[%d]",
		ctx.Supi, ctx.PDUSessionID,
	)

	resourceModifyRequestTransfer := ngapType.PDUSessionResourceModifyRequestTransfer{}

	// There is no "release only" reading of a decision here, as there is none in BuildPfcpParam. A
	// PCC rule the PCF deletes arrives as a NULL map entry (TS 29.512 clause 4.2.6.2.1), and taking
	// any such entry, or an empty map, as "release only" released the session's default QoS flow and
	// left out every flow the same decision added or modified. The flows a decision withdraws are
	// named for release below (releasedQosFlowItems), beside whatever it adds or modifies.
	// ----------------------------------------------------
	// Step 1: Read the session-level parameters
	// ----------------------------------------------------

	// Get selected session rule
	sessRule := ctx.SelectedSessionRule()
	if sessRule == nil {
		ctx.SubPduSessLog.Error("SelectedSessionRule is nil")
		return nil, fmt.Errorf("sessRule is nil")
	}

	// Session AMBR must be present
	if sessRule.AuthSessAmbr == nil {
		ctx.SubPduSessLog.Error("AuthSessAmbr is nil")
		return nil, fmt.Errorf("no PDU Session AMBR")
	}

	// Extract AMBR values
	gbdownlink := sessionAmbrToBps(sessRule.AuthSessAmbr.Downlink)
	gbuplink := sessionAmbrToBps(sessRule.AuthSessAmbr.Uplink)

	// Default QoS params
	var qfi int32
	var qi int32
	var defaultFlow *models.QosData
	priority := int32(8)

	// Prefer deriving QFI from existing SM context QoS data (QosId carries the QFI)
	for _, qd := range ctx.SmPolicyData.SmCtxtQosData.QosData {
		if qd != nil && qd.GetDefQosFlowIndication() {
			defaultID, parseErr := qos.ParseQosFlowId(qd.GetQosId())
			if parseErr != nil {
				// Same reason as everywhere else in this builder: narrowing first makes 257 into
				// flow 1, and the fallback below would ask the radio about it.
				ctx.SubPduSessLog.Errorf("default QoS data %q carries no usable flow identifier: %v", qd.GetQosId(), parseErr)

				break
			}

			qfi = int32(defaultID)
			defaultFlow = qd
			break
		}
	}
	if qfi == 0 {
		ctx.SubPduSessLog.Error("could not determine default QFI from SM context")
		return nil, fmt.Errorf("default QFI not found")
	}

	if sessRule.AuthDefQos != nil {
		qi = sessRule.AuthDefQos.GetVar5qi()
		if sessRule.AuthDefQos.Arp != nil {
			if v := sessRule.AuthDefQos.Arp.GetPriorityLevel(); v > 0 {
				priority = v
			}
		}
	}

	// ----------------------------------------------------
	// Step 2: Check QoS Policy Decision overrides
	// ----------------------------------------------------
	if len(ctx.SmPolicyUpdates) > 0 {
		policyDecision := ctx.SmPolicyUpdates[0].SmPolicyDecision
		if policyDecision != nil {
			for _, qos := range policyDecision.GetQosDecs() {
				// Use the default QoS flow to derive session-level parameters to avoid
				// nondeterminism when multiple QoS decisions exist.
				if !qos.GetDefQosFlowIndication() {
					continue
				}

				ctx.SubPduSessLog.Infof(
					"QoSId=%s, Var5QI=%d, GBR: UL=%s, DL=%s, MBR: UL=%s, DL=%s",
					qos.GetQosId(), qos.GetVar5qi(), qos.GetGbrUl(), qos.GetGbrDl(), qos.GetMaxbrUl(), qos.GetMaxbrDl(),
				)
				// Override AMBR with GBR if available
				if qos.GetGbrDl() != "" {
					if val, err := StringToBitRate(qos.GetGbrDl()); err == nil {
						gbdownlink = int64(val)
					}
				}
				if qos.GetGbrUl() != "" {
					if val, err := StringToBitRate(qos.GetGbrUl()); err == nil {
						gbuplink = int64(val)
					}
				}
				qi = qos.GetVar5qi()
				// The decision's 5QI is the one sent for the default flow, so its rates are the
				// ones that describe that flow, not the committed rates the SM context still holds.
				defaultFlow = qos
				break
			}
		}
	}
	ctx.SubPduSessLog.Infof("Using QoS: DL = %d bps, UL = %d bps, qfi = %d , arp = %d ",
		gbdownlink, gbuplink, qfi, priority)

	// Add AMBR IE to NGAP message
	ie := ngapType.PDUSessionResourceModifyRequestTransferIEs{
		Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDPDUSessionAggregateMaximumBitRate},
		Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
		Value: ngapType.PDUSessionResourceModifyRequestTransferIEsValue{
			Present: ngapType.PDUSessionResourceModifyRequestTransferIEsPresentPDUSessionAggregateMaximumBitRate,
			PDUSessionAggregateMaximumBitRate: &ngapType.PDUSessionAggregateMaximumBitRate{
				PDUSessionAggregateMaximumBitRateDL: ngapType.BitRate{Value: gbdownlink},
				PDUSessionAggregateMaximumBitRateUL: ngapType.BitRate{Value: gbuplink},
			},
		},
	}
	resourceModifyRequestTransfer.ProtocolIEs.List = append(resourceModifyRequestTransfer.ProtocolIEs.List, ie)

	// Default ARP values
	arpPreemptCap := ngapType.PreEmptionCapabilityPresentMayTriggerPreEmption
	arpPreemptVul := ngapType.PreEmptionVulnerabilityPresentNotPreEmptable

	// ----------------------------------------------------
	// Step 3: Handle policy updates (QoS flow add/modify)
	// ----------------------------------------------------
	if len(ctx.SmPolicyUpdates) > 0 {
		policyUpdate := ctx.SmPolicyUpdates[0]
		if policyUpdate != nil && policyUpdate.QosFlowUpdate != nil {
			ctx.SubPduSessLog.Infof("Found QoS flow updates in policy updates")

			// Handle modified flows first
			if len(policyUpdate.QosFlowUpdate.GetModified()) > 0 {
				for qosId, qosData := range policyUpdate.QosFlowUpdate.GetModified() {
					if qosData != nil {
						ctx.SubPduSessLog.Infof("Modified QoS data: QosId[%s], Var5QI=%d", qosId, qosData.GetVar5qi())
						// Convert QosId string to int
						if qfiVal, err := strconv.Atoi(qosData.GetQosId()); err == nil {
							qfi = int32(qfiVal)
						} else {
							ctx.SubPduSessLog.Errorf("Invalid QosId string: %s", qosData.GetQosId())
						}
						// Apply priority and ARP if present
						if qosData.GetPriorityLevel() > 0 {
							if pl := qosData.PriorityLevel.Get(); pl != nil {
								priority = *pl
							}
						}
						if qosData.Arp != nil {
							if pl := qosData.Arp.PriorityLevel.Get(); pl != nil {
								priority = *pl
							}
							if qosData.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
								arpPreemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
							}
							if qosData.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
								arpPreemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
							}
						}
						break
					}
				}
			}

			// Handle added flows if no modified ones
			if len(policyUpdate.QosFlowUpdate.GetAdded()) > 0 {
				for qosId, qosData := range policyUpdate.QosFlowUpdate.GetAdded() {
					if qosData != nil {
						ctx.SubPduSessLog.Infof("Added QoS data: QosId[%s], Var5QI=%d", qosId, qosData.GetVar5qi())
						if qfiVal, err := strconv.Atoi(qosData.GetQosId()); err == nil {
							qfi = int32(qfiVal)
						} else {
							ctx.SubPduSessLog.Errorf("Invalid QosId string: %s", qosData.GetQosId())
						}
						if qosData.GetPriorityLevel() > 0 {
							if pl := qosData.PriorityLevel.Get(); pl != nil {
								priority = *pl
							}
						}
						if qosData.Arp != nil {
							if pl := qosData.Arp.PriorityLevel.Get(); pl != nil {
								priority = *pl
							}
							if qosData.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
								arpPreemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
							}
							if qosData.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
								arpPreemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
							}
						}
						break
					}
				}
			}
		}
	}

	// Apply ARP defaults from session rule if not overridden
	if sessRule.AuthDefQos != nil && sessRule.AuthDefQos.Arp != nil {
		if sessRule.AuthDefQos.Arp.PreemptCap == models.PREEMPTIONCAPABILITY_NOT_PREEMPT {
			arpPreemptCap = ngapType.PreEmptionCapabilityPresentShallNotTriggerPreEmption
		}
		if sessRule.AuthDefQos.Arp.PreemptVuln == models.PREEMPTIONVULNERABILITY_PREEMPTABLE {
			arpPreemptVul = ngapType.PreEmptionVulnerabilityPresentPreEmptable
		}
	}

	ctx.SubPduSessLog.Infof(
		"Final QoS Flow: QFI = %d, Priority = %d, PreemptCap = %d, PreemptVul = %d",
		qfi, priority, arpPreemptCap, arpPreemptVul,
	)

	// Build the QoS AddOrModify list from the flows this modification actually concerns.
	//
	// It used to carry exactly one item, whose QFI came from scanning for the session's *default*
	// flow indication. So a modification that added or changed dedicated flows asked the radio
	// about none of them: the UE was told about every flow over NAS while the radio was told about
	// one, which is the divergence the realignment procedure exists to repair after the fact —
	// manufactured here, in the request. Observed on a cluster: NAS rules built for QFI 2 and
	// QFI 3, gNB asked about QFI 2 alone.
	//
	// The establishment path in this file has always built its list by iterating the policy delta.
	// This does the same, over both the added and the modified flows, since a modification may do
	// either. The single default flow remains the fallback for an update that names no flows at
	// all — a session-level change — which is the only case the old behaviour was right for.
	//
	// A flow whose identifier does not parse is dropped rather than narrowed:
	// GetQosFlowIdFromQosId returns 0 for an identifier it cannot read, and TS 23.501 table
	// 5.7.1.1 gives the assignable range as 1 to 63. Sending 0 would put a malformed item in the request. Dropping every named flow is not a
	// quiet fallback to the default flow, though - that would re-create the very divergence this
	// block exists to prevent - so it fails the build instead.
	var modifyFlows []ngapType.QosFlowAddOrModifyRequestItem
	namedFlows := 0
	if len(ctx.SmPolicyUpdates) > 0 && ctx.SmPolicyUpdates[0].QosFlowUpdate != nil {
		flowUpdate := ctx.SmPolicyUpdates[0].QosFlowUpdate
		for _, group := range []map[string]*models.QosData{flowUpdate.GetAdded(), flowUpdate.GetModified()} {
			for _, qosFlow := range group {
				if qosFlow == nil {
					continue
				}
				namedFlows++

				flowID, err := qos.ParseQosFlowId(qosFlow.GetQosId())
				if err != nil {
					// Parsed at full width rather than range-checked after narrowing: an
					// identifier of 257 narrows to 1, which passes any check made afterwards and
					// would modify whatever flow 1 is on this session.
					ctx.SubPduSessLog.Errorf("skipping QoS flow %q: %v", qosFlow.GetQosId(), err)

					continue
				}
				gbrInfo, err := buildGBRQosInformation(qosFlow.GetVar5qi(), qosFlow, sessRule)
				if err != nil {
					ctx.SubPduSessLog.Errorf("QoS flow %d has invalid GBR QoS parameters: %v", flowID, err)
					return nil, fmt.Errorf("QoS flow %d: invalid GBR QoS parameters: %w", flowID, err)
				}
				modifyFlows = append(modifyFlows, ngapType.QosFlowAddOrModifyRequestItem{
					QosFlowIdentifier: ngapType.QosFlowIdentifier{
						Value: int64(flowID),
					},
					QosFlowLevelQosParameters: &ngapType.QosFlowLevelQosParameters{
						QosCharacteristics: ngapType.QosCharacteristics{
							Present: ngapType.QosCharacteristicsPresentNonDynamic5QI,
							NonDynamic5QI: &ngapType.NonDynamic5QIDescriptor{
								FiveQI: ngapType.FiveQI{Value: int64(qosFlow.GetVar5qi())},
							},
						},
						AllocationAndRetentionPriority: buildAllocationAndRetentionPriority(qosFlow, sessRule),
						GBRQosInformation:              gbrInfo,
					},
				})
			}
		}
	}

	// A modification that names only deletions is a different case from one that names nothing.
	//
	// After a partial rejection the SMF withdraws the flows the radio refused. Those were never
	// built at the radio, so there is nothing there to change: the UE needs the NAS withdrawal and
	// the user plane needs its rules removed, but the radio does not. Falling through to the
	// default flow below would spend a radio reconfiguration per partial rejection re-asserting a
	// flow nobody asked about — on a constrained air interface, the same cost the pacing elsewhere
	// in this work exists to avoid.
	//
	// The transfer is still built and sent: its other IEs carry the session-level changes, and
	// every IE in it is optional, so omitting this one is well formed. A release list would be the
	// fuller answer and the builder cannot express one yet; that is recorded as a limitation, and
	// it does not bite here because the refused flows were never established.
	if namedFlows > 0 && len(modifyFlows) == 0 {
		ctx.SubPduSessLog.Errorf("modification names %d QoS flow(s), none with a usable identifier", namedFlows)
		return nil, fmt.Errorf("no usable QoS flow identifier among %d named flow(s)", namedFlows)
	}

	deleteOnly := len(modifyFlows) == 0 && policyUpdateDeletesFlows(ctx)

	if len(modifyFlows) == 0 && !deleteOnly {
		ctx.SubPduSessLog.Infof("modification names no QoS flows; asking the radio about the default flow %d", qfi)
		// The default flow has the parameters of its QoS data, which binds its rules to it and has them
		// apply, and the authorized default QoS only where that data has none (TS 23.503 clause 6.2.2.4):
		// what the UE is told of the flow, and what the session records. A change of the authorized default
		// QoS alone does not change the flow (TS 23.503 clause 6.1.3.2.4, NOTE 3).
		if v := defaultFlow.GetVar5qi(); v > 0 {
			qi = v
		}
		gbrInfo, err := buildGBRQosInformation(qi, defaultFlow, sessRule)
		if err != nil {
			ctx.SubPduSessLog.Errorf("default QoS flow %d has invalid GBR QoS parameters: %v", qfi, err)
			return nil, fmt.Errorf("default QoS flow %d: invalid GBR QoS parameters: %w", qfi, err)
		}
		modifyFlows = []ngapType.QosFlowAddOrModifyRequestItem{{
			QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: int64(qfi)},
			QosFlowLevelQosParameters: &ngapType.QosFlowLevelQosParameters{
				QosCharacteristics: ngapType.QosCharacteristics{
					Present: ngapType.QosCharacteristicsPresentNonDynamic5QI,
					NonDynamic5QI: &ngapType.NonDynamic5QIDescriptor{
						FiveQI: ngapType.FiveQI{Value: int64(qi)},
					},
				},
				AllocationAndRetentionPriority: buildAllocationAndRetentionPriority(defaultFlow, sessRule),
				GBRQosInformation:              gbrInfo,
			},
		}}
	}

	if deleteOnly {
		ctx.SubPduSessLog.Infof("modification carries only deletions; the radio is asked to add or modify nothing")
	} else {
		ctx.SubPduSessLog.Infof("asking the radio to add or modify %d QoS flow(s)", len(modifyFlows))
		ie = buildQosFlowAddOrModifyIE(modifyFlows)
		resourceModifyRequestTransfer.ProtocolIEs.List = append(resourceModifyRequestTransfer.ProtocolIEs.List, ie)
	}

	// Whatever else the transfer carries, the flows an ordinary deletion withdraws are named for
	// release. Without it the radio keeps a bearer for a flow the SMF and the UE have both
	// dropped, and nothing says so: the uplink still has somewhere to arrive.
	//
	// A modification correcting a rejection is the exception: the flows it deletes are the ones the
	// radio itself refused, and therefore never established, so they are not named. The established
	// flows its withdrawn rules leave without a rule are (qos.PolicyUpdate.ReleaseOrphanedFlows).
	//
	// The default flow is named only when the decision itself deletes its QoS data: one left without
	// a PCC rule is not orphaned (qos.PolicyUpdate.OrphanedFlows).
	if released := releasedQosFlowItems(ctx); len(released) > 0 {
		ctx.SubPduSessLog.Infof("asking the radio to release %d QoS flow(s)", len(released))
		resourceModifyRequestTransfer.ProtocolIEs.List = append(resourceModifyRequestTransfer.ProtocolIEs.List,
			buildQosFlowToReleaseIE(released))
	}

	// ----------------------------------------------------
	// Step 4: Encode NGAP message
	// ----------------------------------------------------
	ctx.SubPduSessLog.Info("Encoding PDUSessionResourceModifyRequestTransfer structure")
	if buf, err := aper.MarshalWithParams(resourceModifyRequestTransfer, "valueExt"); err != nil {
		ctx.SubPduSessLog.Errorf("Failed to encode PDUSessionResourceModifyRequestTransfer: %v", err)
		return nil, fmt.Errorf("encode resourceModifyRequestTransfer failed: %w", err)
	} else {
		ctx.SubPduSessLog.Infof("Successfully built and encoded PDUSessionResourceModifyRequestTransfer")
		return buf, nil
	}
}

// StringToBitRate converts a provisioned QoS rate such as "1.5 Mbps", "128Kbps" or " 2 mbps " to
// bps. It canonicalizes the spelling with util.NormalizeBitRate and parses with util.ParseBitRate,
// the same pair the user plane's rates go through (BuildGBR, CreatePccRuleQer), so the gNB and
// the UPF are given the same rate for the same string. Units: bps, Kbps, Mbps, Gbps, Tbps, in any
// case.
func StringToBitRate(s string) (uint64, error) {
	return util.ParseBitRate(util.NormalizeBitRate(s))
}

func BuildPDUSessionResourceReleaseCommandTransfer(ctx *SMContext) (buf []byte, err error) {
	resourceReleaseCommandTransfer := ngapType.PDUSessionResourceReleaseCommandTransfer{
		Cause: ngapType.Cause{
			Present: ngapType.CausePresentNas,
			Nas: &ngapType.CauseNas{
				Value: ngapType.CauseNasPresentNormalRelease,
			},
		},
	}
	buf, err = aper.MarshalWithParams(resourceReleaseCommandTransfer, "valueExt")
	if err != nil {
		return nil, err
	}
	return
}

// TS 38.413 9.3.4.9
func BuildPathSwitchRequestAcknowledgeTransfer(ctx *SMContext) ([]byte, error) {
	ANUPF := ctx.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode
	UpNode := ANUPF.UPF
	teidOct := make([]byte, 4)
	binary.BigEndian.PutUint32(teidOct, ANUPF.UpLinkTunnel.TEID)

	pathSwitchRequestAcknowledgeTransfer := ngapType.PathSwitchRequestAcknowledgeTransfer{}

	// UL NG-U UP TNL Information(optional) TS 38.413 9.3.2.2
	pathSwitchRequestAcknowledgeTransfer.
		ULNGUUPTNLInformation = new(ngapType.UPTransportLayerInformation)

	ULNGUUPTNLInformation := pathSwitchRequestAcknowledgeTransfer.ULNGUUPTNLInformation
	ULNGUUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	ULNGUUPTNLInformation.GTPTunnel = new(ngapType.GTPTunnel)

	UpNode.UpfLock.RLock()
	if len(UpNode.N3Interfaces) == 0 {
		UpNode.UpfLock.RUnlock()
		return nil, fmt.Errorf("no N3Interfaces available in UPF node")
	}
	n3IP, err := UpNode.N3Interfaces[0].IP(ctx.SelectedPDUSessionType)
	UpNode.UpfLock.RUnlock()
	if err != nil {
		return nil, err
	}
	gtpTunnel := ULNGUUPTNLInformation.GTPTunnel
	gtpTunnel.GTPTEID.Value = teidOct
	gtpTunnel.TransportLayerAddress.Value = aper.BitString{
		Bytes:     n3IP,
		BitLength: uint64(len(n3IP) * 8),
	}

	// Security Indication(optional) TS 38.413 9.3.1.27
	pathSwitchRequestAcknowledgeTransfer.SecurityIndication = new(ngapType.SecurityIndication)
	securityIndication := pathSwitchRequestAcknowledgeTransfer.SecurityIndication
	// TODO: use real value
	securityIndication.IntegrityProtectionIndication.Value = ngapType.IntegrityProtectionIndicationPresentNotNeeded
	// TODO: use real value
	securityIndication.ConfidentialityProtectionIndication.Value = ngapType.ConfidentialityProtectionIndicationPresentNotNeeded

	integrityProtectionInd := securityIndication.IntegrityProtectionIndication.Value
	if integrityProtectionInd == ngapType.IntegrityProtectionIndicationPresentRequired ||
		integrityProtectionInd == ngapType.IntegrityProtectionIndicationPresentPreferred {
		securityIndication.MaximumIntegrityProtectedDataRateUL = new(ngapType.MaximumIntegrityProtectedDataRate)
		// TODO: use real value
		securityIndication.MaximumIntegrityProtectedDataRateUL.Value = ngapType.MaximumIntegrityProtectedDataRatePresentBitrate64kbs
	}

	if buf, err := aper.MarshalWithParams(pathSwitchRequestAcknowledgeTransfer, "valueExt"); err != nil {
		return nil, err
	} else {
		return buf, nil
	}
}

func BuildHandoverCommandTransfer(ctx *SMContext) ([]byte, error) {
	ANUPF := ctx.Tunnel.DataPathPool.GetDefaultPath().FirstDPNode
	UpNode := ANUPF.UPF
	teidOct := make([]byte, 4)
	binary.BigEndian.PutUint32(teidOct, ANUPF.UpLinkTunnel.TEID)
	handoverCommandTransfer := ngapType.HandoverCommandTransfer{}

	handoverCommandTransfer.DLForwardingUPTNLInformation = new(ngapType.UPTransportLayerInformation)
	handoverCommandTransfer.DLForwardingUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	handoverCommandTransfer.DLForwardingUPTNLInformation.GTPTunnel = new(ngapType.GTPTunnel)

	UpNode.UpfLock.RLock()
	if len(UpNode.N3Interfaces) == 0 {
		UpNode.UpfLock.RUnlock()
		return nil, fmt.Errorf("no N3Interfaces available in UPF node")
	}
	n3IP, err := UpNode.N3Interfaces[0].IP(ctx.SelectedPDUSessionType)
	UpNode.UpfLock.RUnlock()
	if err != nil {
		return nil, err
	}
	gtpTunnel := handoverCommandTransfer.DLForwardingUPTNLInformation.GTPTunnel
	gtpTunnel.GTPTEID.Value = teidOct
	gtpTunnel.TransportLayerAddress.Value = aper.BitString{
		Bytes:     n3IP,
		BitLength: uint64(len(n3IP) * 8),
	}

	buf, err1 := aper.MarshalWithParams(handoverCommandTransfer, "valueExt")
	if err1 != nil {
		return nil, err1
	}
	return buf, nil
}

// buildQosFlowAddOrModifyIE wraps the flows the radio is being asked to add or modify.
func buildQosFlowAddOrModifyIE(flows []ngapType.QosFlowAddOrModifyRequestItem) ngapType.PDUSessionResourceModifyRequestTransferIEs {
	return ngapType.PDUSessionResourceModifyRequestTransferIEs{
		Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDQosFlowAddOrModifyRequestList},
		Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
		Value: ngapType.PDUSessionResourceModifyRequestTransferIEsValue{
			Present: ngapType.PDUSessionResourceModifyRequestTransferIEsPresentQosFlowAddOrModifyRequestList,
			QosFlowAddOrModifyRequestList: &ngapType.QosFlowAddOrModifyRequestList{
				List: flows,
			},
		},
	}
}

// releasedQosFlowItems names the QoS flows the pending update withdraws, for the radio to release.
//
// The cause is a NAS normal release: the flow is going away because the policy no longer has it,
// not because anything failed.
func releasedQosFlowItems(ctx *SMContext) []ngapType.QosFlowWithCauseItem {
	if len(ctx.SmPolicyUpdates) == 0 {
		return nil
	}
	update := ctx.SmPolicyUpdates[0]
	if update == nil {
		return nil
	}

	var items []ngapType.QosFlowWithCauseItem

	release := func(name, identifier string) {
		qfi, err := qos.ParseQosFlowId(identifier)
		if err != nil {
			ctx.SubPduSessLog.Warnf("deleted QoS data %q carries no usable flow identifier (%v); the radio is not asked to release it", name, err)

			return
		}

		items = append(items, ngapType.QosFlowWithCauseItem{
			QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: int64(qfi)},
			Cause: ngapType.Cause{
				Present: ngapType.CausePresentNas,
				Nas:     &ngapType.CauseNas{Value: ngapType.CauseNasPresentNormalRelease},
			},
		})
	}

	// A decision that deletes PCC rules or moves them can leave flows without a rule. The
	// NAS descriptions name the same ones: told to drop the flow and not told to release the
	// bearer, the UE and the radio would disagree.
	for name, flow := range update.OrphanedFlows {
		release(name, flow.GetQosId())
	}

	// The flows a correction deletes are the ones the radio refused, which it never established.
	var deleted map[string]*models.QosData
	if !update.Corrective {
		deleted = update.QosFlowUpdate.GetDeleted()
	}
	for qosID := range deleted {
		// The committed entry, not the map key. A deletion arrives as an empty QosData, so the
		// entry itself no longer carries its identifier -- but the session's committed state still
		// does, under the same name, and that is where the flow being withdrawn is described.
		//
		// The key is not that identifier. TS 29.512 keys qosDecs by the QoS data id, and a
		// conformant decision agrees with itself, but this core's own policy names them things
		// like "QosData2" for a flow whose QosId is "2" -- so reading the key skipped every
		// ordinary deletion and left the bearer up at the radio. The key is the fallback, for a
		// decision that deletes something this session never committed.
		//
		// What the fallback risks, said plainly: a key that parses but names nothing this session
		// holds asks the radio to release whatever flow that number is on, which for a decision
		// mixing the two conventions would be a live bearer the policy never withdrew. It is kept
		// because the conformant case is exactly the one it serves, and because names of this
		// core's own shape do not parse at all -- they reach the warning below, not a wrong flow.
		//
		// Parsed at full width either way: GetQosFlowIdFromQosId narrows to uint8 before anything
		// can range-check it, so a QoS id of 257 arrives as 1 and the radio is asked to release
		// whatever flow 1 is on this session.
		identifier := qosID
		if committed, held := ctx.SmPolicyData.SmCtxtQosData.QosData[qosID]; held && committed.GetQosId() != "" {
			identifier = committed.GetQosId()
		}

		release(qosID, identifier)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].QosFlowIdentifier.Value < items[j].QosFlowIdentifier.Value
	})
	return items
}

// buildQosFlowToReleaseIE wraps the released flows in the IE that carries them.
func buildQosFlowToReleaseIE(items []ngapType.QosFlowWithCauseItem) ngapType.PDUSessionResourceModifyRequestTransferIEs {
	return ngapType.PDUSessionResourceModifyRequestTransferIEs{
		Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDQosFlowToReleaseList},
		Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
		Value: ngapType.PDUSessionResourceModifyRequestTransferIEsValue{
			Present:              ngapType.PDUSessionResourceModifyRequestTransferIEsPresentQosFlowToReleaseList,
			QosFlowToReleaseList: &ngapType.QosFlowListWithCause{List: items},
		},
	}
}

// policyUpdateDeletesFlows reports whether the pending update withdraws QoS flows. It is what
// separates a corrective modification, which names only deletions, from one that names nothing at
// all — the two need opposite things from the radio.
//
// A change of the default flow is a change of its QoS data, which the update names as a modified
// flow; a change of the authorized default QoS alone leaves the flow as it is (TS 23.503 clause
// 6.2.2.4), so it does not make a deletion anything other than delete-only.
func policyUpdateDeletesFlows(ctx *SMContext) bool {
	if len(ctx.SmPolicyUpdates) == 0 {
		return false
	}
	update := ctx.SmPolicyUpdates[0]
	if update == nil {
		return false
	}
	// A correction only withdraws, if only PCC rules on a flow that stays.
	if update.Corrective {
		return true
	}

	if len(update.OrphanedFlows) > 0 {
		return true
	}

	if update.QosFlowUpdate == nil {
		return len(update.PccRuleUpdate.GetDelPccRuleUpdate()) > 0
	}

	return len(update.QosFlowUpdate.GetDeleted()) > 0
}
