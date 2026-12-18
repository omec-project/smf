// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"net"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

type Flag uint8

func BuildPfcpHeartbeatRequest(sequenceNumber uint32, recoveryTimeStamp time.Time) *message.HeartbeatRequest {
	return message.NewHeartbeatRequest(
		sequenceNumber,
		ie.NewRecoveryTimeStamp(recoveryTimeStamp),
		nil,
	)
}

func BuildPfcpHeartbeatResponse(sequenceNumber uint32, recoveryTimeStamp time.Time) *message.HeartbeatResponse {
	return message.NewHeartbeatResponse(
		sequenceNumber,
		ie.NewRecoveryTimeStamp(recoveryTimeStamp),
	)
}

// BuildPfcpAssociationSetupRequest builds the request that sets up the association with a UP function.
//
// With retainSessions it asks the UP function to keep the PFCP sessions of any association it already
// holds for this node ID: TS 29.244 clause 6.2.6.2.2 has it delete them otherwise. A PFCP Session
// Retention Information IE naming no CP PFCP Entity IP Address asks for all of them. It is asked for
// only when the SMF keeps its sessions in the datastore: one that does not cannot find them again
// after a restart, and a UP function that kept them would hold them for good.
func BuildPfcpAssociationSetupRequest(sequenceNumber uint32, recoveryTimeStamp time.Time, nodeID string, retainSessions bool) *message.AssociationSetupRequest {
	ies := []*ie.IE{
		ie.NewNodeIDHeuristic(nodeID),
		ie.NewRecoveryTimeStamp(recoveryTimeStamp),
		ie.NewCPFunctionFeatures(0),
	}
	if retainSessions {
		ies = append(ies, ie.NewPFCPSessionRetentionInformation(nil))
	}
	return message.NewAssociationSetupRequest(sequenceNumber, ies...)
}

func BuildPfcpAssociationSetupResponse(cause uint8, recoveryTimeStamp time.Time, nodeID string) *message.AssociationSetupResponse {
	return message.NewAssociationSetupResponse(
		1,
		ie.NewNodeIDHeuristic(nodeID),
		ie.NewCause(cause),
		ie.NewRecoveryTimeStamp(recoveryTimeStamp),
		ie.NewCPFunctionFeatures(0),
	)
}

func BuildPfcpAssociationReleaseResponse(cause uint8, nodeID string) *message.AssociationReleaseResponse {
	return message.NewAssociationReleaseResponse(
		1,
		ie.NewNodeIDHeuristic(nodeID),
		ie.NewCause(cause),
	)
}

// setBit sets the bit at the given position to the specified value (true or false)
// Positions go from 1 to 8
func (f *Flag) setBit(position uint8, value bool) {
	if position < 1 || position > 8 {
		return
	}
	if value {
		*f |= 1 << (position - 1)
	} else {
		*f &= ^(1 << (position - 1))
	}
}

func createPDIIE(pdi *context.PDI) *ie.IE {
	createPDIIes := make([]*ie.IE, 0)
	createPDIIes = append(createPDIIes,
		ie.NewSourceInterface(pdi.SourceInterface.InterfaceValue),
	)

	if pdi.LocalFTeid != nil {
		fteidFlags := new(Flag)
		fteidFlags.setBit(1, pdi.LocalFTeid.V4)
		fteidFlags.setBit(2, pdi.LocalFTeid.V6)
		fteidFlags.setBit(3, pdi.LocalFTeid.Ch)
		fteidFlags.setBit(4, pdi.LocalFTeid.Chid)
		createPDIIes = append(createPDIIes,
			ie.NewFTEID(
				uint8(*fteidFlags),
				pdi.LocalFTeid.Teid,
				pdi.LocalFTeid.Ipv4Address,
				pdi.LocalFTeid.Ipv6Address,
				pdi.LocalFTeid.ChooseId,
			),
		)
	}

	createPDIIes = append(createPDIIes,
		ie.NewNetworkInstance(string(pdi.NetworkInstance)),
	)
	if pdi.UEIPAddress != nil {
		ueIPAddressflags := new(Flag)
		ueIPAddressflags.setBit(1, pdi.UEIPAddress.V6)
		ueIPAddressflags.setBit(2, pdi.UEIPAddress.V4)
		ueIPAddressflags.setBit(3, pdi.UEIPAddress.Sd)
		ueIPAddressflags.setBit(4, pdi.UEIPAddress.Ipv6d)
		ueIPAddressflags.setBit(5, pdi.UEIPAddress.CHV4)
		ueIPAddressflags.setBit(6, pdi.UEIPAddress.CHV6)
		createPDIIes = append(createPDIIes,
			ie.NewUEIPAddress(
				uint8(*ueIPAddressflags),
				pdi.UEIPAddress.Ipv4Address.String(),
				pdi.UEIPAddress.Ipv6Address.String(),
				pdi.UEIPAddress.Ipv6PrefixDelegationBits,
				0,
			),
		)
	}

	if pdi.ApplicationID != "" {
		createPDIIes = append(createPDIIes, ie.NewApplicationID(pdi.ApplicationID))
	}

	if pdi.SDFFilter != nil {
		createPDIIes = append(createPDIIes, ie.NewSDFFilter(
			string(pdi.SDFFilter.FlowDescription),
			string(pdi.SDFFilter.TosTrafficClass),
			string(pdi.SDFFilter.SecurityParameterIndex),
			string(pdi.SDFFilter.FlowLabel),
			0,
		),
		)
	}

	return ie.NewPDI(createPDIIes...)
}

func pdrToCreatePDR(pdr *context.PDR) *ie.IE {
	ies := make([]*ie.IE, 0)
	ies = append(ies, ie.NewPDRID(pdr.PDRID))
	ies = append(ies, ie.NewPrecedence(pdr.Precedence))
	ies = append(ies, createPDIIE(&pdr.PDI))
	if pdr.OuterHeaderRemoval != nil {
		ies = append(ies, ie.NewOuterHeaderRemoval(pdr.OuterHeaderRemoval.OuterHeaderRemovalDescription, 0))
	}
	if pdr.FAR != nil {
		ies = append(ies, ie.NewFARID(pdr.FAR.FARID))
	}
	for _, qer := range pdr.QER {
		if qer != nil {
			ies = append(ies, ie.NewQERID(qer.QERID))
		}
	}
	if pdr.URR != nil {
		ies = append(ies, ie.NewURRID(pdr.URR.URRID))
	}
	return ie.NewCreatePDR(ies...)
}

func farToCreateFAR(far *context.FAR) *ie.IE {
	createFARies := make([]*ie.IE, 0)
	createFARies = append(createFARies, ie.NewFARID(far.FARID))
	applyActionflag := new(Flag)
	applyActionflag.setBit(1, far.ApplyAction.Drop)
	applyActionflag.setBit(2, far.ApplyAction.Forw)
	applyActionflag.setBit(3, far.ApplyAction.Buff)
	applyActionflag.setBit(4, far.ApplyAction.Nocp)
	applyActionflag.setBit(5, far.ApplyAction.Dupl)
	createFARies = append(createFARies, ie.NewApplyAction(uint8(*applyActionflag)))
	if far.BAR != nil {
		createFARies = append(createFARies, ie.NewBARID(far.BAR.BARID))
	}
	if far.ForwardingParameters != nil {
		forwardingParametersIEs := make([]*ie.IE, 0)
		forwardingParametersIEs = append(forwardingParametersIEs, ie.NewDestinationInterface(far.ForwardingParameters.DestinationInterface.InterfaceValue))
		forwardingParametersIEs = append(forwardingParametersIEs, ie.NewNetworkInstance(string(far.ForwardingParameters.NetworkInstance)))
		if far.ForwardingParameters.OuterHeaderCreation != nil {
			forwardingParametersIEs = append(forwardingParametersIEs, ie.NewOuterHeaderCreation(
				far.ForwardingParameters.OuterHeaderCreation.OuterHeaderCreationDescription,
				far.ForwardingParameters.OuterHeaderCreation.Teid,
				far.ForwardingParameters.OuterHeaderCreation.Ipv4Address.String(),
				far.ForwardingParameters.OuterHeaderCreation.Ipv6Address.String(),
				far.ForwardingParameters.OuterHeaderCreation.PortNumber,
				0,
				0,
			))
		}

		if far.ForwardingParameters.ForwardingPolicyID != "" {
			forwardingParametersIEs = append(forwardingParametersIEs, ie.NewForwardingPolicy(far.ForwardingParameters.ForwardingPolicyID))
		}
		createFARies = append(createFARies, ie.NewForwardingParameters(forwardingParametersIEs...))
	}
	return ie.NewCreateFAR(createFARies...)
}

func qerToCreateQER(qer *context.QER) *ie.IE {
	createQERies := make([]*ie.IE, 0)
	createQERies = append(createQERies, ie.NewQERID(qer.QERID))
	if qer.GateStatus != nil {
		createQERies = append(createQERies, ie.NewGateStatus(qer.GateStatus.ULGate, qer.GateStatus.DLGate))
	}
	createQERies = append(createQERies, ie.NewQFI(qer.QFI.QFI))
	if qer.MBR != nil {
		createQERies = append(createQERies, ie.NewMBR(qer.MBR.ULMBR, qer.MBR.DLMBR))
	}
	if qer.GBR != nil {
		createQERies = append(createQERies, ie.NewGBR(qer.GBR.ULGBR, qer.GBR.DLGBR))
	}
	return ie.NewCreateQER(createQERies...)
}

// urrToCreateURR builds the Create URR IE for urr (TS 29.244 Table 7.5.2.4-1). Volume is always
// measured, duration as well when there is a time threshold to measure it against (clause
// 8.2.40); each threshold set is a reporting trigger (clause 8.2.19).
func urrToCreateURR(urr *context.URR) *ie.IE {
	var triggers Flag
	triggers.setBit(2, urr.VolumeThreshold > 0) // VOLTH
	triggers.setBit(3, urr.TimeThreshold > 0)   // TIMTH

	durat := 0
	if urr.TimeThreshold > 0 {
		durat = 1
	}

	ies := []*ie.IE{
		ie.NewURRID(urr.URRID),
		ie.NewMeasurementMethod(0, 1, durat),
		// Octets 5 to 7 are the IE's fixed part (TS 29.244 clause 8.2.19, Figure 8.2.19-1).
		ie.NewReportingTriggers(uint8(triggers), 0, 0),
	}
	if urr.VolumeThreshold > 0 {
		ies = append(ies, ie.NewVolumeThreshold(0x01, urr.VolumeThreshold, 0, 0)) // TOVOL
	}
	if urr.TimeThreshold > 0 {
		ies = append(ies, ie.NewTimeThreshold(time.Duration(urr.TimeThreshold)*time.Second))
	}
	return ie.NewCreateURR(ies...)
}

func pdrToUpdatePDR(pdr *context.PDR) *ie.IE {
	updatePDRies := make([]*ie.IE, 0)
	updatePDRies = append(updatePDRies, ie.NewPDRID(pdr.PDRID))
	updatePDRies = append(updatePDRies, ie.NewPrecedence(pdr.Precedence))
	updatePDRies = append(updatePDRies, createPDIIE(&pdr.PDI))
	if pdr.OuterHeaderRemoval != nil {
		updatePDRies = append(updatePDRies, ie.NewOuterHeaderRemoval(pdr.OuterHeaderRemoval.OuterHeaderRemovalDescription, 0))
	}
	if pdr.FAR != nil {
		updatePDRies = append(updatePDRies, ie.NewFARID(pdr.FAR.FARID))
	}
	for _, qer := range pdr.QER {
		if qer != nil {
			updatePDRies = append(updatePDRies, ie.NewQERID(qer.QERID))
		}
	}
	switch {
	case pdr.URR != nil:
		updatePDRies = append(updatePDRies, ie.NewURRID(pdr.URR.URRID))
	case pdr.URRCleared:
		// A URR ID with a length of 0 asks the UP function to stop applying URRs to the PDR
		// (TS 29.244 clause 5.6.3); leaving the IE out would keep the URRs it applies.
		updatePDRies = append(updatePDRies, ie.New(ie.URRID, nil))
	}
	return ie.NewUpdatePDR(updatePDRies...)
}

func farToUpdateFAR(far *context.FAR) *ie.IE {
	updateFARies := make([]*ie.IE, 0)
	updateFARies = append(updateFARies, ie.NewFARID(far.FARID))

	if far.BAR != nil {
		updateFARies = append(updateFARies, ie.NewBARID(far.BAR.BARID))
	}

	applyActionflag := new(Flag)
	applyActionflag.setBit(1, far.ApplyAction.Drop)
	applyActionflag.setBit(2, far.ApplyAction.Forw)
	applyActionflag.setBit(3, far.ApplyAction.Buff)
	applyActionflag.setBit(4, far.ApplyAction.Nocp)
	applyActionflag.setBit(5, far.ApplyAction.Dupl)
	updateFARies = append(updateFARies, ie.NewApplyAction(uint8(*applyActionflag)))

	if far.ForwardingParameters != nil {
		forwardingParametersIEs := make([]*ie.IE, 0)
		forwardingParametersIEs = append(forwardingParametersIEs, ie.NewDestinationInterface(far.ForwardingParameters.DestinationInterface.InterfaceValue))
		forwardingParametersIEs = append(forwardingParametersIEs, ie.NewNetworkInstance(string(far.ForwardingParameters.NetworkInstance)))
		if far.ForwardingParameters.OuterHeaderCreation != nil {
			forwardingParametersIEs = append(forwardingParametersIEs, ie.NewOuterHeaderCreation(
				far.ForwardingParameters.OuterHeaderCreation.OuterHeaderCreationDescription,
				far.ForwardingParameters.OuterHeaderCreation.Teid,
				far.ForwardingParameters.OuterHeaderCreation.Ipv4Address.String(),
				far.ForwardingParameters.OuterHeaderCreation.Ipv6Address.String(),
				far.ForwardingParameters.OuterHeaderCreation.PortNumber,
				0,
				0,
			))
		}
		if far.ForwardingParameters.PFCPSMReqFlags != nil {
			pfcpSMReqFlag := new(Flag)
			pfcpSMReqFlag.setBit(1, far.ForwardingParameters.PFCPSMReqFlags.Drobu)
			pfcpSMReqFlag.setBit(2, far.ForwardingParameters.PFCPSMReqFlags.Sndem)
			pfcpSMReqFlag.setBit(3, far.ForwardingParameters.PFCPSMReqFlags.Qaurr)
			forwardingParametersIEs = append(forwardingParametersIEs, ie.NewPFCPSMReqFlags(uint8(*pfcpSMReqFlag)))
			// reset original far sndem flag
			far.ForwardingParameters.PFCPSMReqFlags = nil
		}

		if far.ForwardingParameters.ForwardingPolicyID != "" {
			forwardingParametersIEs = append(forwardingParametersIEs, ie.NewForwardingPolicy(far.ForwardingParameters.ForwardingPolicyID))
		}
		updateFARies = append(updateFARies, ie.NewUpdateForwardingParameters(forwardingParametersIEs...))
	}
	return ie.NewUpdateFAR(updateFARies...)
}

func BuildPfcpSessionEstablishmentRequest(
	sequenceNumber uint32,
	nodeID string,
	fseidIpv4Address net.IP,
	localSeid uint64,
	pdrList []*context.PDR,
	farList []*context.FAR,
	qerList []*context.QER,
	urrList []*context.URR,
) (*message.SessionEstablishmentRequest, error) {
	ies := make([]*ie.IE, 0)
	ies = append(ies, ie.NewNodeIDHeuristic(nodeID))
	ies = append(ies, ie.NewFSEID(localSeid, fseidIpv4Address, nil))

	for _, pdr := range pdrList {
		if pdr.State == context.RULE_INITIAL {
			ies = append(ies, pdrToCreatePDR(pdr))
		}
		// Created, like the FARs and QERs below. Left at RULE_INITIAL, the first modification to
		// carry the PDR without marking it re-created it under the same identifier. Restoration
		// sets every rule back to RULE_INITIAL itself before re-establishing, so it is not relying
		// on this.
		pdr.State = context.RULE_CREATE
	}

	for _, far := range farList {
		if far.State == context.RULE_INITIAL {
			ies = append(ies, farToCreateFAR(far))
		}
		far.State = context.RULE_CREATE
	}

	qerMap := make(map[uint32]*context.QER)
	for _, qer := range qerList {
		qerMap[qer.QERID] = qer
	}
	for _, filteredQER := range qerMap {
		if filteredQER.State == context.RULE_INITIAL {
			ies = append(ies, qerToCreateQER(filteredQER))
		}
		filteredQER.State = context.RULE_CREATE
	}

	for _, urr := range distinctURRs(urrList) {
		if urr.State == context.RULE_INITIAL {
			ies = append(ies, urrToCreateURR(urr))
		}
		urr.State = context.RULE_CREATE
	}

	ies = append(ies, ie.NewPDNType(ie.PDNTypeIPv4))

	return message.NewSessionEstablishmentRequest(
		1,
		0,
		0,
		sequenceNumber,
		0,
		ies...,
	), nil
}

// TODO: Replace dummy value in PFCP message
func BuildPfcpSessionModificationRequest(
	sequenceNumber uint32,
	localSEID uint64,
	remoteSEID uint64,
	fseidIPv4Address net.IP,
	pdrList []*context.PDR,
	farList []*context.FAR,
	qerList []*context.QER,
	urrList []*context.URR,
	removePDR []*context.PDR,
	removeFAR []*context.FAR,
	removeQER []*context.QER,
	removeURR []*context.URR,
) (*message.SessionModificationRequest, error) {
	ies := make([]*ie.IE, 0)
	ies = append(ies, ie.NewFSEID(localSEID, fseidIPv4Address, nil))

	for _, pdr := range pdrList {
		switch pdr.State {
		case context.RULE_INITIAL:
			ies = append(ies, pdrToCreatePDR(pdr))
		case context.RULE_UPDATE:
			ies = append(ies, pdrToUpdatePDR(pdr))
		case context.RULE_REMOVE:
			ies = append(ies, ie.NewRemovePDR(ie.NewPDRID(pdr.PDRID)))
		}
		pdr.State = context.RULE_CREATE
	}

	for _, far := range farList {
		switch far.State {
		case context.RULE_INITIAL:
			ies = append(ies, farToCreateFAR(far))
		case context.RULE_UPDATE:
			ies = append(ies, farToUpdateFAR(far))
		case context.RULE_REMOVE:
			ies = append(ies, ie.NewRemoveFAR(ie.NewFARID(far.FARID)))
		}
		far.State = context.RULE_CREATE
	}

	for _, qer := range qerList {
		switch qer.State {
		case context.RULE_INITIAL:
			ies = append(ies, qerToCreateQER(qer))
		}
		qer.State = context.RULE_CREATE
	}

	for _, urr := range distinctURRs(urrList) {
		if urr.State == context.RULE_INITIAL {
			ies = append(ies, urrToCreateURR(urr))
		}
		urr.State = context.RULE_CREATE
	}

	for _, pdr := range removePDR {
		if pdr != nil {
			ies = append(ies, buildRemovePDRIE(pdr))
		}
	}

	for _, far := range removeFAR {
		if far != nil {
			ies = append(ies, buildRemoveFARIE(far))
		}
	}

	for _, qer := range removeQER {
		if qer != nil {
			ies = append(ies, buildRemoveQERIE(qer))
		}
	}

	for _, urr := range distinctURRs(removeURR) {
		ies = append(ies, ie.NewRemoveURR(ie.NewURRID(urr.URRID)))
	}
	return message.NewSessionModificationRequest(
		0,
		0,
		remoteSEID,
		sequenceNumber,
		0,
		ies...,
	), nil
}

func BuildPfcpSessionDeletionRequest(
	sequenceNumber uint32,
	localSEID uint64,
	remoteSEID uint64,
	fseidIPv4Address net.IP,
) *message.SessionDeletionRequest {
	return message.NewSessionDeletionRequest(
		1,
		0,
		remoteSEID,
		sequenceNumber,
		12,
		ie.NewFSEID(localSEID, fseidIPv4Address, nil),
	)
}

func BuildPfcpSessionReportResponse(cause uint8, drobu bool, seqFromUPF uint32, seid uint64) *message.SessionReportResponse {
	flag := new(Flag)
	if drobu {
		flag.setBit(1, true)
	}
	return message.NewSessionReportResponse(
		0,
		0,
		seid,
		seqFromUPF,
		0,
		ie.NewCause(cause),
		ie.NewPFCPSRRspFlags(uint8(*flag)),
	)
}

func buildRemovePDRIE(pdr *context.PDR) *ie.IE {
	return ie.NewRemovePDR(ie.NewPDRID(pdr.PDRID))
}

func buildRemoveFARIE(far *context.FAR) *ie.IE {
	return ie.NewRemoveFAR(ie.NewFARID(far.FARID))
}

func buildRemoveQERIE(qer *context.QER) *ie.IE {
	return ie.NewRemoveQER(ie.NewQERID(qer.QERID))
}

// distinctURRs is urrs with each URR once, in order. A URR is shared by the PDRs of its rating group,
// so a list gathered from PDRs names it once per PDR, and an IE repeated for one rule is an error
// at the UPF.
func distinctURRs(urrs []*context.URR) []*context.URR {
	seen := make(map[*context.URR]bool, len(urrs))
	distinct := make([]*context.URR, 0, len(urrs))
	for _, urr := range urrs {
		if urr == nil || seen[urr] {
			continue
		}
		seen[urr] = true
		distinct = append(distinct, urr)
	}
	return distinct
}
