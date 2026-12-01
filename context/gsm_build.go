// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasConvert"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/nas/v2/nasType"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/nasconv"
	"github.com/omec-project/smf/qos"
	errors "github.com/omec-project/smf/smferrors"
)

const (
	PTI uint8 = 0 // indicates that the request is initiated by the core network.
)

// sessionAmbrForNas encodes a session AMBR for the UE. nasconv.ModelsToSessionAMBR reads each
// direction's unit from the second token without looking, so a rate with no unit -- "10", which a
// policy can carry -- indexed past the end and took the SMF down building the UE's establishment
// accept or modification command: the defect this change fixed in the user plane's converter and
// the gNB's, on the third path the same string travels.
//
// A direction with no unit is encoded as a rate of zero -- byte for byte what the function already
// produces when a direction's number cannot be read -- and zero is what the user plane and the gNB
// are given for the same string, so the three ends still agree. Refusing the message instead would be worse: the Session-AMBR is
// mandatory in the accept, and its caller logs a build failure and sends the transfer without it.
func sessionAmbrForNas(ambr *models.Ambr) nasType.SessionAMBR {
	readable := *ambr

	if len(strings.Split(readable.Uplink, " ")) < 2 {
		readable.Uplink = "0 Kbps"
	}

	if len(strings.Split(readable.Downlink, " ")) < 2 {
		readable.Downlink = "0 Kbps"
	}

	return nasconv.ModelsToSessionAMBR(&readable)
}

func BuildGSMPDUSessionEstablishmentAccept(smContext *SMContext) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionEstablishmentAccept)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionEstablishmentAccept = nasMessage.NewPDUSessionEstablishmentAccept(0x0)
	pDUSessionEstablishmentAccept := m.PDUSessionEstablishmentAccept

	// Read defensively: every field on the way here can be absent, and the accept is built after
	// the user plane, so a session that got this far with no session rule is one whose build was
	// refused and carried on anyway. Dereferencing blindly turns that into a panic in a builder
	// that cannot say what went wrong.
	sessRule := smContext.SelectedSessionRule()
	if sessRule == nil || sessRule.AuthSessAmbr == nil {
		return nil, fmt.Errorf("no active session rule for UE [%s]: the establishment accept carries no Session-AMBR", smContext.Supi)
	}

	pDUSessionEstablishmentAccept.SetPDUSessionID(uint8(smContext.PDUSessionID))
	pDUSessionEstablishmentAccept.SetMessageType(nas.MsgTypePDUSessionEstablishmentAccept)
	pDUSessionEstablishmentAccept.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionEstablishmentAccept.SetPTI(smContext.Pti)

	if v := smContext.EstAcceptCause5gSMValue; v != 0 {
		pDUSessionEstablishmentAccept.Cause5GSM = nasType.NewCause5GSM(nasMessage.PDUSessionEstablishmentAcceptCause5GSMType)
		pDUSessionEstablishmentAccept.SetCauseValue(v)
	}
	pDUSessionEstablishmentAccept.SetPDUSessionType(smContext.SelectedPDUSessionType)

	pDUSessionEstablishmentAccept.SetSSCMode(1)
	pDUSessionEstablishmentAccept.SessionAMBR = sessionAmbrForNas(sessRule.AuthSessAmbr)
	pDUSessionEstablishmentAccept.SessionAMBR.SetLen(uint8(len(pDUSessionEstablishmentAccept.SessionAMBR.Octet)))

	qoSRules := qos.BuildQosRules(smContext.SmPolicyUpdates[0])

	qosRulesBytes, err := qoSRules.MarshalBinary()
	if err != nil {
		return nil, err
	}

	pDUSessionEstablishmentAccept.AuthorizedQosRules.SetLen(uint16(len(qosRulesBytes)))
	pDUSessionEstablishmentAccept.SetQosRule(qosRulesBytes)

	if smContext.PDUAddress.Ip != nil {
		addr, addrLen := smContext.PDUAddressToNAS()
		pDUSessionEstablishmentAccept.PDUAddress = nasType.NewPDUAddress(nasMessage.PDUSessionEstablishmentAcceptPDUAddressType)
		pDUSessionEstablishmentAccept.PDUAddress.SetLen(addrLen)
		pDUSessionEstablishmentAccept.SetPDUSessionTypeValue(smContext.SelectedPDUSessionType)
		pDUSessionEstablishmentAccept.SetPDUAddressInformation(addr)
	}

	// Get Authorized QoS Flow Descriptions
	authQfd := qos.BuildAuthorizedQosFlowDescriptions(smContext.SmPolicyUpdates[0])
	// Add Default Qos Flow
	// authQfd.AddDefaultQosFlowDescription(smContext.SmPolicyUpdates[0].SessRuleUpdate.ActiveSessRule)

	pDUSessionEstablishmentAccept.AuthorizedQosFlowDescriptions = nasType.NewAuthorizedQosFlowDescriptions(nasMessage.PDUSessionEstablishmentAcceptAuthorizedQosFlowDescriptionsType)
	pDUSessionEstablishmentAccept.AuthorizedQosFlowDescriptions.SetLen(authQfd.IeLen)
	pDUSessionEstablishmentAccept.SetQoSFlowDescriptions(authQfd.Content)
	// pDUSessionEstablishmentAccept.AuthorizedQosFlowDescriptions.SetLen(6)
	// pDUSessionEstablishmentAccept.SetQoSFlowDescriptions([]uint8{uint8(authDefQos.Var5qi), 0x20, 0x41, 0x01, 0x01, 0x09})

	var sd [3]uint8

	if byteArray, err := hex.DecodeString(smContext.Snssai.GetSd()); err != nil {
		return nil, err
	} else {
		copy(sd[:], byteArray)
	}

	pDUSessionEstablishmentAccept.SNSSAI = nasType.NewSNSSAI(nasMessage.ULNASTransportSNSSAIType)
	pDUSessionEstablishmentAccept.SNSSAI.SetLen(4)
	pDUSessionEstablishmentAccept.SetSST(uint8(smContext.Snssai.Sst))
	pDUSessionEstablishmentAccept.SetSD(sd)

	dnn := []byte(smContext.Dnn)
	pDUSessionEstablishmentAccept.DNN = nasType.NewDNN(nasMessage.ULNASTransportDNNType)
	pDUSessionEstablishmentAccept.DNN.SetLen(uint8(len(dnn)))
	pDUSessionEstablishmentAccept.SetDNN(dnn)

	if smContext.ProtocolConfigurationOptions.DNSIPv4Request || smContext.ProtocolConfigurationOptions.DNSIPv6Request || smContext.ProtocolConfigurationOptions.IPv4LinkMTURequest || smContext.ProtocolConfigurationOptions.PCSCFIPv4Request {
		pDUSessionEstablishmentAccept.ExtendedProtocolConfigurationOptions = nasType.NewExtendedProtocolConfigurationOptions(
			nasMessage.PDUSessionEstablishmentAcceptExtendedProtocolConfigurationOptionsType,
		)
		protocolConfigurationOptions := nasConvert.NewProtocolConfigurationOptions()

		// IPv4 DNS
		if smContext.ProtocolConfigurationOptions.DNSIPv4Request {
			err := protocolConfigurationOptions.AddDNSServerIPv4Address(smContext.DNNInfo.DNS.IPv4Addr)
			if err != nil {
				smContext.SubGsmLog.Warnln("error while adding DNS IPv4 Addr:", err)
			}
		}

		// IPv6 DNS
		if smContext.ProtocolConfigurationOptions.DNSIPv6Request {
			err := protocolConfigurationOptions.AddDNSServerIPv6Address(smContext.DNNInfo.DNS.IPv6Addr)
			if err != nil {
				smContext.SubGsmLog.Warnln("error while adding DNS IPv6 Addr:", err)
			}
		}

		// MTU
		if smContext.ProtocolConfigurationOptions.IPv4LinkMTURequest {
			err := protocolConfigurationOptions.AddIPv4LinkMTU(smContext.DNNInfo.MTU)
			if err != nil {
				smContext.SubGsmLog.Warnln("error while adding MTU:", err)
			}
		}

		// IPv4 P-CSCF
		if smContext.ProtocolConfigurationOptions.PCSCFIPv4Request {
			pcsfIpStr := factory.SmfConfig.Configuration.PCSCFInfo.IPv4Addr
			smContext.SubGsmLog.Infof("PCSCF Info from configuration: %v", pcsfIpStr)
			smContext.SubGsmLog.Infof("PCSCF Info: %v", SMF_Self().PCSCFInfo)
			pcscfInfo := SMF_Self().PCSCFInfo
			if pcscfInfo.IPv4Addr != "" {
				pcsfIpStr = pcscfInfo.IPv4Addr
			} else {
				smContext.SubGsmLog.Warn("PCSCFInfo.IPv4Addr is empty in global SMF context, using config fallback")
			}
			smContext.SubGsmLog.Infof("PCSCF Ip: %v", pcsfIpStr)
			pcscfIP := net.ParseIP(pcsfIpStr).To4()
			if pcscfIP == nil {
				smContext.SubGsmLog.Warnln("Invalid P-CSCF IPv4 address")
			} else {
				err := protocolConfigurationOptions.AddPCSCFIPv4Address(pcscfIP)
				if err != nil {
					smContext.SubGsmLog.Warnln("Error while adding P-CSCF IPv4 Addr: ", err)
				}
			}
		}

		pcoContents := protocolConfigurationOptions.Marshal()
		pcoContentsLength := len(pcoContents)
		pDUSessionEstablishmentAccept.
			ExtendedProtocolConfigurationOptions.
			SetLen(uint16(pcoContentsLength))
		pDUSessionEstablishmentAccept.SetExtendedProtocolConfigurationOptionsContents(pcoContents)
	}
	return m.PlainNasEncode()
}

func BuildGSMPDUSessionEstablishmentReject(smContext *SMContext, cause uint8) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionEstablishmentReject)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionEstablishmentReject = nasMessage.NewPDUSessionEstablishmentReject(0x0)
	pDUSessionEstablishmentReject := m.PDUSessionEstablishmentReject

	pDUSessionEstablishmentReject.SetMessageType(nas.MsgTypePDUSessionEstablishmentReject)
	pDUSessionEstablishmentReject.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionEstablishmentReject.SetPDUSessionID(uint8(smContext.PDUSessionID))
	pDUSessionEstablishmentReject.SetCauseValue(cause)
	pDUSessionEstablishmentReject.SetPTI(smContext.Pti)

	return m.PlainNasEncode()
}

// BuildGSMPDUSessionModificationRejectWithCause builds a PDU SESSION MODIFICATION REJECT for a
// modification the network will not perform.
//
// 3GPP Reference: TS 24.501 subclause 8.3.8.
//
// The PDU session identity and the PTI are taken from the request rather than from the SM context.
// The identity may not match the context at all — that is one of the reasons for refusing — and
// the PTI identifies the UE's procedure, so echoing the context's value would leave the UE unable
// to match the reject to what it asked for.
func BuildGSMPDUSessionModificationRejectWithCause(pduSessionID int32, pti uint8, cause string) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionModificationReject)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionModificationReject = nasMessage.NewPDUSessionModificationReject(0x0)
	pDUSessionModificationReject := m.PDUSessionModificationReject

	pDUSessionModificationReject.SetMessageType(nas.MsgTypePDUSessionModificationReject)
	pDUSessionModificationReject.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionModificationReject.SetPDUSessionID(uint8(pduSessionID))
	pDUSessionModificationReject.SetPTI(pti)
	pDUSessionModificationReject.SetCauseValue(errors.ErrorCause[cause])

	// No Back-off timer value IE. TS 24.501 subclause 6.4.2.4.3 item a has the UE fall back to its
	// configured SM Retry Timer, or 12 minutes, when the network sends #32 without one — which is
	// the behaviour wanted here. Sending the IE would also require the Re-attempt indicator to be
	// meaningful, and neither is mandatory.
	return m.PlainNasEncode()
}

func BuildGSMPDUSessionReleaseCommand(smContext *SMContext) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionReleaseCommand)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionReleaseCommand = nasMessage.NewPDUSessionReleaseCommand(0x0)
	pDUSessionReleaseCommand := m.PDUSessionReleaseCommand

	pDUSessionReleaseCommand.SetMessageType(nas.MsgTypePDUSessionReleaseCommand)
	pDUSessionReleaseCommand.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionReleaseCommand.SetPDUSessionID(uint8(smContext.PDUSessionID))
	pDUSessionReleaseCommand.SetPTI(smContext.Pti)
	pDUSessionReleaseCommand.SetCauseValue(0x0)

	return m.PlainNasEncode()
}

// 3GPP Reference: TS 24.501, Section 8.3.4 – "PDU Session Modification Command"
func BuildGSMPDUSessionModificationCommand(smContext *SMContext) ([]byte, error) {
	// Initialize NAS message
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()

	// Set NAS Message Type and Extended Protocol Discriminator for SM messages
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionModificationCommand)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)

	// Create PDUSessionModificationCommand IE
	m.PDUSessionModificationCommand = nasMessage.NewPDUSessionModificationCommand(0x0)
	pDUSessionModificationCommand := m.PDUSessionModificationCommand

	pDUSessionModificationCommand.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionModificationCommand.SetPDUSessionID(uint8(smContext.PDUSessionID))

	// PTI = 0 indicates core-initiated request
	pDUSessionModificationCommand.SetPTI(PTI)

	pDUSessionModificationCommand.SetMessageType(nas.MsgTypePDUSessionModificationCommand)

	// ===============================
	// Set Session-AMBR if available
	// ===============================
	if len(smContext.SmPolicyUpdates) > 0 &&
		smContext.SmPolicyUpdates[0].SessRuleUpdate != nil &&
		smContext.SmPolicyUpdates[0].SessRuleUpdate.ActiveSessRule != nil &&
		smContext.SmPolicyUpdates[0].SessRuleUpdate.ActiveSessRule.AuthSessAmbr != nil {
		modAmbr := sessionAmbrForNas(smContext.SmPolicyUpdates[0].SessRuleUpdate.ActiveSessRule.AuthSessAmbr)
		pDUSessionModificationCommand.SessionAMBR = &modAmbr
		// Optional here, so it carries its IEI; the converter builds the establishment accept's
		// mandatory one, which has none, and the IE went out unidentified.
		pDUSessionModificationCommand.SessionAMBR.SetIei(nasMessage.PDUSessionModificationCommandSessionAMBRType)
		pDUSessionModificationCommand.SessionAMBR.SetLen(uint8(len(pDUSessionModificationCommand.SessionAMBR.Octet)))

		smContext.SubGsmLog.Infof("Session-AMBR set for PDU Session Modification Command")
	}

	// ===============================
	// Build Authorized QoS Flow Descriptions
	// ===============================
	// Only when there is one to describe. The IE has a minimum length (TS 24.501 subclause
	// 9.11.4.12), and a Command carrying it empty is one a UE discards without answering.
	if len(smContext.SmPolicyUpdates) > 0 {
		authQfd := qos.BuildAuthorizedQosFlowDescriptions(smContext.SmPolicyUpdates[0])
		if authQfd.IsEmpty() {
			smContext.SubGsmLog.Infof("no QoS flow descriptions to authorize; leaving the IE out")
		} else {
			if pDUSessionModificationCommand.AuthorizedQosFlowDescriptions == nil {
				pDUSessionModificationCommand.AuthorizedQosFlowDescriptions = nasType.NewAuthorizedQosFlowDescriptions(
					nasMessage.PDUSessionModificationCommandAuthorizedQosFlowDescriptionsType)
			}
			pDUSessionModificationCommand.AuthorizedQosFlowDescriptions.SetLen(authQfd.IeLen)
			pDUSessionModificationCommand.SetQoSFlowDescriptions(authQfd.Content)
		}
	}

	// ===============================
	// Build Authorized QoS Rules
	// ===============================
	if len(smContext.SmPolicyUpdates) > 0 {
		qoSRules := qos.BuildQosRulesPDUMod(smContext.SmPolicyUpdates[0])

		for _, r := range qoSRules {
			smContext.SubGsmLog.Debugf("Built QoS Rule ID: %d, QFI: %d, PF Count: %d",
				r.Identifier, r.QFI, len(r.PacketFilterList))
			for _, pf := range r.PacketFilterList {
				smContext.SubGsmLog.Debugf("PF ID: %d, Dir: %d, Content: %v",
					pf.Identifier, pf.Direction, pf.Content)
			}
		}

		// Marshal QoS rules to binary
		qosRulesBytes, err := qoSRules.MarshalBinary()
		if err != nil {
			smContext.SubGsmLog.Errorf("Failed to marshal QoS rules: %v", err)
			return nil, fmt.Errorf("failed to marshal QoS rules: %w", err)
		}

		smContext.SubGsmLog.Debugf("QoS Rules raw (hex): %x", qosRulesBytes)
		smContext.SubGsmLog.Debugf("QoS Rules length: %d", len(qosRulesBytes))

		// If there are QoS rules, create the Authorized QoS Rules IE
		if len(qosRulesBytes) > 0 {
			pDUSessionModificationCommand.AuthorizedQosRules = nasType.NewAuthorizedQosRules(
				nas.MsgTypePDUSessionModificationCommand)
			pDUSessionModificationCommand.AuthorizedQosRules.SetIei(0x7A)
			pDUSessionModificationCommand.AuthorizedQosRules.SetLen(uint16(len(qosRulesBytes)))
			pDUSessionModificationCommand.SetQosRule(qosRulesBytes)

			smContext.SubGsmLog.Debugf("AuthorizedQoS IE len: %d", pDUSessionModificationCommand.AuthorizedQosRules.GetLen())
			smContext.SubGsmLog.Debugf("AuthorizedQoS IE hex: %x", pDUSessionModificationCommand.GetQosRule())
		}
	}

	smContext.SubGsmLog.Infof("PDU Session Modification Command built successfully for Session ID: %d", smContext.PDUSessionID)

	// Encode NAS message to bytes
	encoded, err := m.PlainNasEncode()
	if err != nil {
		smContext.SubGsmLog.Errorf("Encoding failed: %v", err)
		return nil, err
	}

	smContext.SubGsmLog.Infof("Successfully encoded message, length: %d, hex: %x", len(encoded), encoded)
	return encoded, nil
}

func BuildGSMPDUSessionReleaseReject(smContext *SMContext) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionReleaseReject)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionReleaseReject = nasMessage.NewPDUSessionReleaseReject(0x0)
	pDUSessionReleaseReject := m.PDUSessionReleaseReject

	pDUSessionReleaseReject.SetMessageType(nas.MsgTypePDUSessionReleaseReject)
	pDUSessionReleaseReject.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)

	pDUSessionReleaseReject.SetPDUSessionID(uint8(smContext.PDUSessionID))

	pDUSessionReleaseReject.SetPTI(smContext.Pti)
	// TODO: fix to real value
	pDUSessionReleaseReject.SetCauseValue(nasMessage.Cause5GSMRequestRejectedUnspecified)

	return m.PlainNasEncode()
}

func BuildGSMPDUSessionReleaseRejectWithCause(smContext *SMContext, pduSessionID int32, cause string) ([]byte, error) {
	m := nas.NewMessage()
	m.GsmMessage = nas.NewGsmMessage()
	m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionReleaseReject)
	m.GsmHeader.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	m.PDUSessionReleaseReject = nasMessage.NewPDUSessionReleaseReject(0x0)
	pDUSessionReleaseRejectWithCause := m.PDUSessionReleaseReject
	pDUSessionReleaseRejectWithCause.SetMessageType(nas.MsgTypePDUSessionReleaseReject)
	pDUSessionReleaseRejectWithCause.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
	pDUSessionReleaseRejectWithCause.SetPDUSessionID(uint8(pduSessionID))
	pDUSessionReleaseRejectWithCause.SetPTI(smContext.Pti)
	uint8Cause := errors.ErrorCause[cause]
	pDUSessionReleaseRejectWithCause.SetCauseValue(uint8Cause)
	return m.PlainNasEncode()
}
