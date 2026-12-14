// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"

	"github.com/omec-project/smf/factory"
)

type PCSCFInfo struct {
	IPv4Addr string `yaml:"ipv4,omitempty"`
	IPv6Addr string `yaml:"ipv6,omitempty"`
}

// pcscfIPv4 returns the P-CSCF IPv4 address to give the UE in the PCO (TS 24.008 clause
// 10.5.6.3, used by TS 24.501 clause 6.4.1.3): the address configured for the session's DNN when
// there is one, otherwise the SMF-wide address, falling back to the static configuration. It
// returns nil when none of them is a valid IPv4 address.
func (smContext *SMContext) pcscfIPv4() net.IP {
	if smContext.DNNInfo != nil && smContext.DNNInfo.PCSCFIPv4 != nil {
		return smContext.DNNInfo.PCSCFIPv4
	}

	pcscfIPStr := SMF_Self().PCSCFInfo.IPv4Addr
	if pcscfIPStr == "" {
		smContext.SubGsmLog.Warn("PCSCFInfo.IPv4Addr is empty in global SMF context, using config fallback")
		pcscfIPStr = factory.SmfConfig.Configuration.PCSCFInfo.IPv4Addr
	}

	return net.ParseIP(pcscfIPStr).To4()
}
