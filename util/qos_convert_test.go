// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package util

import "testing"

// Rates the tests below share; goconst asks for names.
const (
	// subKbpsRate is not a whole number of Kbps.
	subKbpsRate = "1500 bps"
	// fractionalRate is not a whole number in its unit.
	fractionalRate = "1.5 Mbps"
	// inexactNasRate is 263001 Kbps, which no NAS bit rate unit carries exactly in 16 bits.
	inexactNasRate = "263.001 Mbps"
)

func TestParseBitRate(t *testing.T) {
	for _, test := range []struct {
		rate    string
		want    uint64
		wantErr bool
	}{
		{rate: "128 Kbps", want: 128000},
		{rate: "10 mbps", want: 10000000},
		{rate: subKbpsRate, want: 1500},
		{rate: "4 Tbps", want: 4000000000000},
		{rate: "2 Pbps", want: 2000000000000000},
		{rate: "0 bps", want: 0},
		{rate: "18446744073709551615 bps", want: 18446744073709551615},
		// Decimal magnitudes, as the gNB's own parser (ngapConvert.UEAmbrToInt64) reads them.
		{rate: fractionalRate, want: 1500000},
		{rate: "0.25 Kbps", want: 250},
		{rate: "1.1 Mbps", want: 1100000},
		{rate: "2.0005 Kbps", want: 2001},
		// Scaled exactly: a float reads this as 500.49999999999994 bps and rounds it to 500.
		{rate: "0.5005 Kbps", want: 501},
		{rate: "0.5 bps", want: 1},
		{rate: "0.4999 bps", want: 0},
		{rate: inexactNasRate, want: 263001000},
		{rate: "18446744073709551615.4 bps", want: 18446744073709551615},
		{rate: "18446744073709551615.5 bps", wantErr: true},
		{rate: "18446744.073709551 Tbps", want: 18446744073709551000},
		{rate: "18446744.073709552 Tbps", wantErr: true},
		{rate: "18446744073709551616 bps", wantErr: true},
		{rate: "18446745 Tbps", wantErr: true},
		{rate: "-1 Mbps", wantErr: true},
		{rate: "-1.5 Mbps", wantErr: true},
		{rate: ".5 Mbps", wantErr: true},
		{rate: "1. Mbps", wantErr: true},
		{rate: "1.5.1 Mbps", wantErr: true},
		{rate: "1e3 Kbps", wantErr: true},
		{rate: "1.5e3 Kbps", wantErr: true},
		{rate: "NaN Mbps", wantErr: true},
		{rate: "Inf Mbps", wantErr: true},
		{rate: "10 Xbps", wantErr: true},
		{rate: "10", wantErr: true},
		{rate: "", wantErr: true},
	} {
		got, err := ParseBitRate(test.rate)
		if test.wantErr {
			if err == nil {
				t.Errorf("ParseBitRate(%q) = %d, want an error", test.rate, got)
			}
			if bps := BitRateToBps(test.rate); bps != 0 {
				t.Errorf("BitRateToBps(%q) = %d, want 0 for a rate that cannot be read", test.rate, bps)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("ParseBitRate(%q) = %d, %v, want %d", test.rate, got, err, test.want)
		}
		if bps := BitRateToBps(test.rate); bps != test.want {
			t.Errorf("BitRateToBps(%q) = %d, want %d", test.rate, bps, test.want)
		}
	}
}

// A normalized fractional rate reaches the user plane instead of reading as no rate.
func TestBitRateTokbpsReadsAFractionalRate(t *testing.T) {
	for rate, want := range map[string]uint64{
		fractionalRate: 1500,
		"1.50Mbps":     1500,
		"2.25 Gbps":    2250000,
		"0.5 Kbps":     0, // whole kbps, as the user plane's rate fields carry
	} {
		if got := BitRateTokbps(NormalizeBitRate(rate)); got != want {
			t.Errorf("BitRateTokbps(NormalizeBitRate(%q)) = %d, want %d", rate, got, want)
		}
	}
}

// The unit ladder is TS 24.501 Table 9.11.4.14.1: code n counts in multiples of
// 4^((n-1)%5) * 1000^((n-1)/5) Kbps.
func TestEncodeNasBitRate(t *testing.T) {
	for _, test := range []struct {
		rate     string
		roundUp  bool
		wantVal  uint16
		wantUnit uint8
		wantErr  bool
	}{
		{rate: "100 Mbps", wantVal: 100, wantUnit: 6},
		{rate: "65535 Kbps", wantVal: 65535, wantUnit: 1},
		{rate: "3 Pbps", wantVal: 3, wantUnit: 21},
		{rate: fractionalRate, wantVal: 1500, wantUnit: 1},
		{rate: "65536 Kbps", wantVal: 16384, wantUnit: 2},
		{rate: inexactNasRate, wantVal: 16437, wantUnit: 3},
		{rate: inexactNasRate, roundUp: true, wantVal: 16438, wantUnit: 3},
		{rate: subKbpsRate, wantVal: 1, wantUnit: 1},
		{rate: subKbpsRate, roundUp: true, wantVal: 2, wantUnit: 1},
		{rate: "18446744073709551615 bps", wantVal: 18446, wantUnit: 21}, // 256 Tbps would need 72057
		{rate: "10", wantErr: true},
		{rate: "", wantErr: true},
	} {
		val, unit, err := EncodeNasBitRate(test.rate, test.roundUp)
		if test.wantErr {
			if err == nil {
				t.Errorf("EncodeNasBitRate(%q) = (%d, %d), want an error", test.rate, val, unit)
			}
			continue
		}
		if err != nil || val != test.wantVal || unit != test.wantUnit {
			t.Errorf("EncodeNasBitRate(%q, %t) = (%d, %d, %v), want (%d, %d)",
				test.rate, test.roundUp, val, unit, err, test.wantVal, test.wantUnit)
		}
	}
}
