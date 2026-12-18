// SPDX-FileCopyrightText: 2026 Intel Corporation
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

// Package nasconv translates between OpenAPI models and NAS protocol types.
//
// It is owned by SMF so the NAS protocol library can remain independent of
// OpenAPI-generated SBI models.
package nasconv

import (
	"encoding/binary"

	"github.com/omec-project/nas/v2/logger"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/nas/v2/nasType"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/util"
)

func PDUSessionTypeToModels(nasPDUSessionType uint8) models.PduSessionType {
	switch nasPDUSessionType {
	case nasMessage.PDUSessionTypeIPv4:
		return models.PDUSESSIONTYPE_IPV4
	case nasMessage.PDUSessionTypeIPv6:
		return models.PDUSESSIONTYPE_IPV6
	case nasMessage.PDUSessionTypeIPv4IPv6:
		return models.PDUSESSIONTYPE_IPV4_V6
	case nasMessage.PDUSessionTypeUnstructured:
		return models.PDUSESSIONTYPE_UNSTRUCTURED
	case nasMessage.PDUSessionTypeEthernet:
		return models.PDUSESSIONTYPE_ETHERNET
	default:
		return ""
	}
}

func ModelsToPDUSessionType(pduSessionType models.PduSessionType) uint8 {
	switch pduSessionType {
	case models.PDUSESSIONTYPE_IPV4:
		return nasMessage.PDUSessionTypeIPv4
	case models.PDUSESSIONTYPE_IPV6:
		return nasMessage.PDUSessionTypeIPv6
	case models.PDUSESSIONTYPE_IPV4_V6:
		return nasMessage.PDUSessionTypeIPv4IPv6
	case models.PDUSESSIONTYPE_UNSTRUCTURED:
		return nasMessage.PDUSessionTypeUnstructured
	case models.PDUSESSIONTYPE_ETHERNET:
		return nasMessage.PDUSessionTypeEthernet
	default:
		return 0
	}
}

func ModelsToSessionAMBR(ambr *models.Ambr) nasType.SessionAMBR {
	logger.ConvertLog.Infof("%v", ambr)

	result := nasType.SessionAMBR{}
	encodeSessionAMBR(ambr.GetUplink(), result.SetSessionAMBRForUplink, result.SetUnitForSessionAMBRForUplink, "uplink")
	encodeSessionAMBR(ambr.GetDownlink(), result.SetSessionAMBRForDownlink, result.SetUnitForSessionAMBRForDownlink, "downlink")
	return result
}

// encodeSessionAMBR encodes one direction of the Session-AMBR (TS 24.501 clause 9.11.4.14) with
// util.EncodeNasBitRate, the encoder the QoS flow descriptions' rates use, so the UE is told the
// rate the gNB and the user plane enforce. Its own 16-bit integer read gave a fractional AMBR such
// as "1.5 Mbps" no magnitude at all while the gNB was told 1500000 bps and the user plane 1500
// kbps. A rate that cannot be carried exactly is rounded down: the UE is not told it may send
// more than the network enforces.
//
// A rate that cannot be read is encoded as zero in units of 1 Kbps, which is what the gNB and the
// user plane are given for it too.
func encodeSessionAMBR(value string, setRate func([2]byte), setUnit func(uint8), direction string) {
	rate, unit, err := util.EncodeNasBitRate(value, false)
	if err != nil {
		logger.ConvertLog.Warnf("%s AMBR parse failed: %+v", direction, err)
		rate, unit = 0, nasMessage.SessionAMBRUnit1Kbps
	}
	var bitRateBytes [2]byte
	binary.BigEndian.PutUint16(bitRateBytes[:], rate)
	setRate(bitRateBytes)
	setUnit(unit)
}
