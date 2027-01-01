// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"slices"
	"testing"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasConvert"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// A UE may ask for IPv4 and IPv6 DNS servers alike. It is given those that are configured, and the
// absence of an IPv6 one, which is the only case while sessions are IPv4-only, is no fault to warn of.
func TestEstablishmentAcceptCarriesTheConfiguredDnsServers(t *testing.T) {
	ipv4, ipv6 := net.ParseIP("10.0.0.53"), net.ParseIP("2001:db8::53")
	for _, tc := range []struct {
		name string
		dns  DNS
		want []uint16
	}{
		{"IPv4 only", DNS{IPv4Addr: ipv4}, []uint16{nasMessage.DNSServerIPv4AddressDL}},
		{"IPv4 and IPv6", DNS{IPv4Addr: ipv4, IPv6Addr: ipv6}, []uint16{nasMessage.DNSServerIPv4AddressDL, nasMessage.DNSServerIPv6AddressDL}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, warnings := observer.New(zapcore.WarnLevel)
			smContext := modifyingContext(t, nil)
			smContext.SubGsmLog = zap.New(core).Sugar()
			smContext.Snssai = models.NewSnssai(1)
			smContext.PDUAddress = &UeIpAddr{Ip: net.ParseIP("10.1.0.12").To4()}
			smContext.SelectedPDUSessionType = nasMessage.PDUSessionTypeIPv4
			smContext.DNNInfo = &SnssaiSmfDnnInfo{DNS: tc.dns}
			smContext.ProtocolConfigurationOptions = &ProtocolConfigurationOptions{DNSIPv4Request: true, DNSIPv6Request: true}
			decision := models.NewSmPolicyDecision()
			decision.SetQosDecs(smContext.SmPolicyData.SmCtxtQosData.QosData)
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

			encoded, err := BuildGSMPDUSessionEstablishmentAccept(smContext)
			if err != nil {
				t.Fatalf("build accept: %v", err)
			}
			message := nas.NewMessage()
			if err := message.PlainNasDecode(&encoded); err != nil {
				t.Fatalf("decode accept: %v", err)
			}
			options := nasConvert.NewProtocolConfigurationOptions()
			if err := options.UnMarshal(message.PDUSessionEstablishmentAccept.GetExtendedProtocolConfigurationOptionsContents()); err != nil {
				t.Fatalf("decode protocol configuration options: %v", err)
			}
			var got []uint16
			for _, container := range options.ProtocolOrContainerList {
				got = append(got, container.ProtocolOrContainerID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("containers = %#x, want %#x", got, tc.want)
			}
			if warnings.Len() != 0 {
				t.Errorf("warned: %v", warnings.All())
			}
		})
	}
}
