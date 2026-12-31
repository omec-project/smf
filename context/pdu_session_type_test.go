// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/nas/v2/nasType"
	"github.com/omec-project/openapi/v2/models"
	"go.uber.org/zap"
)

// The type selected is one that the subscription and the SMF both allow. The SMF builds IPv4 sessions
// only, whatever else the subscription allows (TS 24.501 clauses 6.4.1.3 and 6.4.1.4.1).
func TestSelectedPDUSessionTypeIsOneTheSmfSupports(t *testing.T) {
	const (
		ipv4         = nasMessage.PDUSessionTypeIPv4
		ipv6         = nasMessage.PDUSessionTypeIPv6
		ipv4v6       = nasMessage.PDUSessionTypeIPv4IPv6
		ethernet     = nasMessage.PDUSessionTypeEthernet
		unstructured = nasMessage.PDUSessionTypeUnstructured
		ipv4Only     = nasMessage.Cause5GSMPDUSessionTypeIPv4OnlyAllowed
	)
	everyType := []models.PduSessionType{
		models.PDUSESSIONTYPE_IPV4, models.PDUSESSIONTYPE_IPV6, models.PDUSESSIONTYPE_IPV4_V6, models.PDUSESSIONTYPE_ETHERNET,
	}
	onlyIPv4 := []models.PduSessionType{models.PDUSESSIONTYPE_IPV4}

	original := SMF_Self().SupportedPDUSessionType
	t.Cleanup(func() { SMF_Self().SupportedPDUSessionType = original })
	SMF_Self().SupportedPDUSessionType = IPV4

	for _, tc := range []struct {
		name        string
		subscribed  []models.PduSessionType
		requested   uint8
		want        uint8 // 0 when refused
		wantCause   uint8 // the 5GSM cause of the accept
		wantUnknown bool  // refused as an unknown PDU session type
	}{
		{name: "IPv4", subscribed: everyType, requested: ipv4, want: ipv4},
		{name: "IPv4v6", subscribed: everyType, requested: ipv4v6, want: ipv4, wantCause: ipv4Only},
		{name: "IPv6", subscribed: everyType, requested: ipv6},
		{name: "Ethernet", subscribed: everyType, requested: ethernet, wantUnknown: true},
		{name: "Unstructured", subscribed: everyType, requested: unstructured, wantUnknown: true},
		{name: "IPv4v6 with an IPv4 subscription", subscribed: onlyIPv4, requested: ipv4v6, want: ipv4, wantCause: ipv4Only},
		{name: "IPv6 with an IPv4 subscription", subscribed: onlyIPv4, requested: ipv6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var types models.PduSessionTypes
			types.SetDefaultSessionType(models.PDUSESSIONTYPE_IPV4)
			types.SetAllowedSessionTypes(tc.subscribed)
			smContext := &SMContext{SubCtxLog: zap.NewNop().Sugar(), SubGsmLog: zap.NewNop().Sugar()}
			smContext.DnnConfiguration.SetPduSessionTypes(types)
			request := nasMessage.NewPDUSessionEstablishmentRequest(0)
			request.PDUSessionType = nasType.NewPDUSessionType(nasMessage.PDUSessionEstablishmentRequestPDUSessionTypeType)
			request.SetPDUSessionTypeValue(tc.requested)

			err := smContext.HandlePDUSessionEstablishmentRequest(request)
			if (err != nil) != (tc.want == 0) {
				t.Fatalf("error = %v, want one: %v", err, tc.want == 0)
			}
			if got := errors.Is(err, ErrUnknownPDUSessionType); got != tc.wantUnknown {
				t.Errorf("refused as an unknown type: %v, want %v (%v)", got, tc.wantUnknown, err)
			}
			if err != nil {
				return
			}
			if smContext.SelectedPDUSessionType != tc.want || smContext.EstAcceptCause5gSMValue != tc.wantCause {
				t.Errorf("selected type %d with cause %d, want %d with cause %d",
					smContext.SelectedPDUSessionType, smContext.EstAcceptCause5gSMValue, tc.want, tc.wantCause)
			}
		})
	}
}
