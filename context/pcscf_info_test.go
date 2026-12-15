// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"testing"

	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/smf/factory"
	"go.uber.org/zap"
)

func TestBuildSnssaiSmfInfoPcscfIPv4(t *testing.T) {
	tests := []struct {
		name  string
		pcscf *string
		want  net.IP
	}{
		{name: "per-DNN address", pcscf: new("10.0.0.10"), want: net.ParseIP("10.0.0.10").To4()},
		{name: "not configured", pcscf: nil, want: nil},
		{name: "invalid address", pcscf: new("not-an-ip"), want: nil},
		{name: "IPv6 address is not an IPv4 P-CSCF", pcscf: new("2001:db8::1"), want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sm := nfConfigApi.SessionManagement{
				IpDomain: []nfConfigApi.IpDomain{{DnnName: "ims", PcscfIpv4: tc.pcscf, Mtu: 1400}},
			}
			info := buildSnssaiSmfInfo(&sm, nil)
			got := info.DnnInfos["ims"].PCSCFIPv4
			if !got.Equal(tc.want) {
				t.Fatalf("PCSCFIPv4 = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSMContextPcscfIPv4(t *testing.T) {
	const globalPcscf = "10.0.0.2"

	prevGlobal := SMF_Self().PCSCFInfo
	prevConfig := factory.SmfConfig
	t.Cleanup(func() {
		SMF_Self().PCSCFInfo = prevGlobal
		factory.SmfConfig = prevConfig
	})
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		PCSCFInfo: factory.PCSCFInfo{IPv4Addr: "10.0.0.3"},
	}}

	tests := []struct {
		name     string
		dnnInfo  *SnssaiSmfDnnInfo
		globalIP string
		want     string
	}{
		{name: "per-DNN address wins", dnnInfo: &SnssaiSmfDnnInfo{PCSCFIPv4: net.ParseIP("10.0.0.1").To4()}, globalIP: globalPcscf, want: "10.0.0.1"},
		{name: "global address without per-DNN one", dnnInfo: &SnssaiSmfDnnInfo{}, globalIP: globalPcscf, want: globalPcscf},
		{name: "no DNN info", dnnInfo: nil, globalIP: globalPcscf, want: globalPcscf},
		{name: "static configuration fallback", dnnInfo: &SnssaiSmfDnnInfo{}, globalIP: "", want: "10.0.0.3"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			SMF_Self().PCSCFInfo = PCSCFInfo{IPv4Addr: tc.globalIP}
			smContext := &SMContext{DNNInfo: tc.dnnInfo, SubGsmLog: zap.NewNop().Sugar()}
			if got := smContext.pcscfIPv4(); !got.Equal(net.ParseIP(tc.want)) {
				t.Fatalf("pcscfIPv4() = %v, want %s", got, tc.want)
			}
		})
	}
}
