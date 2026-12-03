// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"fmt"
	"testing"
)

// A rate that is not a whole number in its unit; goconst asks for a name.
const fractionalRate = "1.5 Mbps"

// The UE is told the rate the gNB and the user plane are told. The unit codes are TS 24.501
// Table 9.11.4.13.1: 0x01 1 Kbps, 0x02 4 Kbps, 0x03 16 Kbps, 0x06 1 Mbps, 0x07 4 Mbps,
// 0x08 16 Mbps, 0x0B 1 Gbps, 0x10 1 Tbps.
func TestGetBitRate(t *testing.T) {
	for _, test := range []struct {
		rate     string
		wantVal  uint16
		wantUnit uint8
	}{
		// A whole Kbps, Mbps or Gbps rate that fits keeps the encoding it always had.
		{"100 Mbps", 100, QFBitRate1Mbps},
		{"2000 Kbps", 2000, QFBitRate1Kbps},
		{"2 Gbps", 2, QFBitRate1Gbps},
		{"65535 Mbps", 65535, QFBitRate1Mbps},
		// Spellings the gNB and user plane read the same way.
		{"128 kbps", 128, QFBitRate1Kbps},
		{"10Mbps", 10, QFBitRate1Mbps},
		{" 10 mbps ", 10, QFBitRate1Mbps},
		// Fractional rates used to be truncated: "1.5 Mbps" reached the UE as 1 Mbps.
		{fractionalRate, 1500, QFBitRate1Kbps},
		{"2.25 Gbps", 2250, QFBitRate1Mbps},
		// Units with no direct NAS code used to fall back to Mbps.
		{"64000 bps", 64, QFBitRate1Kbps},
		{"1 Tbps", 1, 0x10}, // a whole number of Tbps keeps its unit, as the Session-AMBR always did
		// Magnitudes too large for 16 bits in the written unit used to wrap around.
		{"100000 Mbps", 25000, 0x07},
		{"100000 Kbps", 25000, 0x02},
		// Not a multiple of any coarser unit: the finest unit it fits in, rounded down.
		{"262145 Kbps", 16384, 0x03},
	} {
		val, unit := GetBitRate(test.rate, false)
		if val != test.wantVal || unit != test.wantUnit {
			t.Errorf("GetBitRate(%q) = (%d, %#x), want (%d, %#x)", test.rate, val, unit, test.wantVal, test.wantUnit)
		}
	}
}

func TestIsZeroBitRateAgreesWithGetBitRate(t *testing.T) {
	for rate, want := range map[string]bool{
		"0 Mbps":       true,
		"0.0 Kbps":     true,
		"500 bps":      true, // below the 1 Kbps granularity: GetBitRate would encode zero
		"10":           true,
		"-1 Mbps":      true,
		"1 Xbps":       true,
		"1 Kbps":       false,
		fractionalRate: false,
		"1000 bps":     false,
	} {
		if got := isZeroBitRate(rate); got != want {
			t.Errorf("isZeroBitRate(%q) = %t, want %t", rate, got, want)
		}
		if !want {
			if val, _ := GetBitRate(rate, false); val == 0 {
				t.Errorf("GetBitRate(%q) encodes zero for a rate isZeroBitRate keeps", rate)
			}
		}
	}
}

// decodeNasBitRate is the UE's reading of an encoded rate, in kbps.
func decodeNasBitRate(val uint16, unit uint8) uint64 {
	index := int(unit) - 1
	m := uint64(1)
	for range index / 5 {
		m *= 1000
	}
	for range index % 5 {
		m *= 4
	}
	return uint64(val) * m
}

func TestGetBitRateRoundsUpWhenAsked(t *testing.T) {
	for _, test := range []struct {
		rate     string
		wantVal  uint16
		wantUnit uint8
	}{
		// Exact encodings are not rounded either way.
		{"100 Mbps", 100, QFBitRate1Mbps},
		{fractionalRate, 1500, QFBitRate1Kbps},
		// 263001 Kbps fits no unit exactly: 16438 x 16 Kbps rather than 16437.
		{"263.001 Mbps", 16438, 0x03},
		// Below 1 Kbps of remainder: up to the next whole Kbps.
		{"1500 bps", 2, QFBitRate1Kbps},
	} {
		val, unit := GetBitRate(test.rate, true)
		if val != test.wantVal || unit != test.wantUnit {
			t.Errorf("GetBitRate(%q, true) = (%d, %#x), want (%d, %#x)", test.rate, val, unit, test.wantVal, test.wantUnit)
		}
	}
}

func encodedRate(t *testing.T, qfd *QoSFlowDescription, paramID uint8) uint64 {
	t.Helper()
	for _, param := range qfd.ParamList {
		if param.ParamId == paramID {
			c := param.ParamContent
			return decodeNasBitRate(uint16(c[1])<<8|uint16(c[2]), c[0])
		}
	}
	t.Fatalf("parameter %#x not encoded", paramID)
	return 0
}

// The UE must never be told a GFBR above the MFBR for a flow whose configured rates are in order.
// Rounding both down did that for MFBR "263.001 Mbps" and GFBR "263 Mbps": the MFBR landed on
// 16437 x 16 Kbps = 262992 Kbps, below the GFBR's exact 263000.
func TestEncodedGFBRNeverExceedsEncodedMFBR(t *testing.T) {
	pairs := [][2]string{{"263 Mbps", "263.001 Mbps"}}
	for _, gfbrKbps := range []uint64{1, 999, 65535, 65536, 262143, 262145, 1000001, 263000, 16777217} {
		for _, extra := range []uint64{0, 1, 3, 15, 999} {
			pairs = append(pairs, [2]string{
				fmt.Sprintf("%d Kbps", gfbrKbps), fmt.Sprintf("%d Kbps", gfbrKbps+extra),
			})
		}
	}

	for _, pair := range pairs {
		gfbr, mfbr := pair[0], pair[1]
		qfd := &QoSFlowDescription{}
		qfd.addQosFlowRateParam(mfbr, QFDParameterIdMfbrUl)
		qfd.addQosFlowRateParam(gfbr, QFDParameterIdGfbrUl)
		encodedMFBR, encodedGFBR := encodedRate(t, qfd, QFDParameterIdMfbrUl), encodedRate(t, qfd, QFDParameterIdGfbrUl)
		if encodedGFBR > encodedMFBR {
			t.Errorf("GFBR %q / MFBR %q encoded as %d / %d Kbps: the guarantee exceeds the maximum",
				gfbr, mfbr, encodedGFBR, encodedMFBR)
		}
	}
}
