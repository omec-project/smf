// SPDX-FileCopyrightText: 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package nasconv

import (
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
)

func TestPDUSessionTypeConversions(t *testing.T) {
	for _, tc := range []struct {
		nas   uint8
		model models.PduSessionType
	}{
		{nasMessage.PDUSessionTypeIPv4, models.PDUSESSIONTYPE_IPV4},
		{nasMessage.PDUSessionTypeIPv6, models.PDUSESSIONTYPE_IPV6},
		{nasMessage.PDUSessionTypeIPv4IPv6, models.PDUSESSIONTYPE_IPV4_V6},
		{nasMessage.PDUSessionTypeEthernet, models.PDUSESSIONTYPE_ETHERNET},
		{nasMessage.PDUSessionTypeUnstructured, models.PDUSESSIONTYPE_UNSTRUCTURED},
	} {
		if got := PDUSessionTypeToModels(tc.nas); got != tc.model {
			t.Fatalf("PDUSessionTypeToModels(%d) = %q, want %q", tc.nas, got, tc.model)
		}
		if got := ModelsToPDUSessionType(tc.model); got != tc.nas {
			t.Fatalf("ModelsToPDUSessionType(%q) = %d, want %d", tc.model, got, tc.nas)
		}
	}
}

func TestModelsToSessionAMBR(t *testing.T) {
	got := ModelsToSessionAMBR(models.NewAmbr("10 Mbps", "20 Kbps"))
	if rate := got.GetSessionAMBRForUplink(); rate != [2]byte{0, 10} {
		t.Fatalf("uplink rate = %v, want [0 10]", rate)
	}
	if unit := got.GetUnitForSessionAMBRForUplink(); unit != nasMessage.SessionAMBRUnit1Mbps {
		t.Fatalf("uplink unit = %d, want Mbps", unit)
	}
	if rate := got.GetSessionAMBRForDownlink(); rate != [2]byte{0, 20} {
		t.Fatalf("downlink rate = %v, want [0 20]", rate)
	}
	if unit := got.GetUnitForSessionAMBRForDownlink(); unit != nasMessage.SessionAMBRUnit1Kbps {
		t.Fatalf("downlink unit = %d, want Kbps", unit)
	}
}

// The UE is told the Session-AMBR the gNB and the user plane enforce. Its own 16-bit integer read
// gave a fractional rate no magnitude at all, while the other two were given the rate.
func TestModelsToSessionAMBREncodesEveryReadableRate(t *testing.T) {
	for _, tc := range []struct {
		rate     string
		wantRate [2]byte
		wantUnit uint8
	}{
		// Whole rates keep the unit they were written in, as they always did.
		{"10 Mbps", [2]byte{0, 10}, nasMessage.SessionAMBRUnit1Mbps},
		{"2 Gbps", [2]byte{0, 2}, nasMessage.SessionAMBRUnit1Gbps},
		{"1 Tbps", [2]byte{0, 1}, nasMessage.SessionAMBRUnit1Tbps},
		{"1 Pbps", [2]byte{0, 1}, nasMessage.SessionAMBRUnit1Pbps},
		// Fractional rates: 1500 x 1 Kbps and 2250 x 1 Mbps.
		{"1.5 Mbps", [2]byte{0x05, 0xDC}, nasMessage.SessionAMBRUnit1Kbps},
		{"2.25 Gbps", [2]byte{0x08, 0xCA}, nasMessage.SessionAMBRUnit1Mbps},
		// Spellings the gNB and user plane read: lowercase, concatenated, in bps.
		{"10 mbps", [2]byte{0, 10}, nasMessage.SessionAMBRUnit1Mbps},
		{"10Mbps", [2]byte{0, 10}, nasMessage.SessionAMBRUnit1Mbps},
		{"64000 bps", [2]byte{0, 64}, nasMessage.SessionAMBRUnit1Kbps},
		// Too large for 16 bits in its unit: 31250 x 16 Mbps, rather than wrapping around.
		{"500000 Mbps", [2]byte{0x7A, 0x12}, nasMessage.SessionAMBRUnit16Mbps},
		// Rounded down when no unit carries it exactly: 263001 Kbps is 16437 x 16 Kbps.
		{"263.001 Mbps", [2]byte{0x40, 0x35}, nasMessage.SessionAMBRUnit16Kbps},
		// A rate that cannot be read is zero, as it is for the gNB and the user plane.
		{"10", [2]byte{}, nasMessage.SessionAMBRUnit1Kbps},
		{"fast", [2]byte{}, nasMessage.SessionAMBRUnit1Kbps},
	} {
		got := ModelsToSessionAMBR(models.NewAmbr(tc.rate, tc.rate))
		if rate, unit := got.GetSessionAMBRForUplink(), got.GetUnitForSessionAMBRForUplink(); rate != tc.wantRate || unit != tc.wantUnit {
			t.Errorf("%q: uplink encoded as %v in unit %#x, want %v in unit %#x", tc.rate, rate, unit, tc.wantRate, tc.wantUnit)
		}
		if rate, unit := got.GetSessionAMBRForDownlink(), got.GetUnitForSessionAMBRForDownlink(); rate != tc.wantRate || unit != tc.wantUnit {
			t.Errorf("%q: downlink encoded as %v in unit %#x, want %v in unit %#x", tc.rate, rate, unit, tc.wantRate, tc.wantUnit)
		}
	}
}
