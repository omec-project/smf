// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package util

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

const (
	bpsUnit  = "bps"
	kbpsUnit = "kbps"
	mbpsUnit = "mbps"
	gbpsUnit = "gbps"
	tbpsUnit = "tbps"
	pbpsUnit = "pbps"
)

// ParseBitRate is the single place a bitrate string is parsed into a number: every unit-aware
// consumer of these strings -- the user plane's kbps rates (BitRateToBps, BitRateTokbps), the
// gNB's raw bps AMBR in context.sessionAmbrToBps and the gNB's flow bit rates in
// context.StringToBitRate -- is built on this, so there is exactly one reading of what "10 Mbps"
// or "1.5 Mbps" means rather than parsers that drift apart on how they split or round. When two
// of them did, "1.5 Mbps" reached the gNB as 1500000 bps and the user plane as nothing.
//
// Split on a single space and read the first two tokens, deliberately: that is how the radio's
// side of the same rate is parsed (ngapConvert.UEAmbrToInt64). Without a unit there is nothing to
// scale by, and the unit is read from s[1] a few lines down -- so a value like "10", which a
// policy can carry and NormalizeBitRate passes through unchanged when it recognises no unit,
// indexed past the end and took the process with it.
//
// A whole magnitude is read as an integer, so it converts exactly up to the top of uint64. A
// decimal one ("1.5") is accepted as ngapConvert.UEAmbrToInt64 accepts it, scaled exactly and
// rounded half up to a whole bps; only plain decimal digits are read that way, so "NaN", "Inf"
// and exponents are rejected.
func ParseBitRate(bitrate string) (uint64, error) {
	s := strings.Split(bitrate, " ")
	if len(s) < 2 {
		return 0, fmt.Errorf("bitrate %q has no unit", bitrate)
	}

	// Matched case-insensitively: a policy's "10 mbps" is as valid as "10 Mbps", and the caller
	// reaching this directly (sessionAmbrToBps, the raw-string MBR read in CreateSessRuleQer) has
	// no other chance to canonicalize the casing before it is read.
	var multiplier uint64
	switch strings.ToLower(s[1]) {
	case bpsUnit:
		multiplier = 1
	case kbpsUnit:
		multiplier = 1000
	case mbpsUnit:
		multiplier = 1000000
	case gbpsUnit:
		multiplier = 1000000000
	case tbpsUnit:
		multiplier = 1000000000000
	case pbpsUnit:
		multiplier = 1000000000000000
	default:
		return 0, fmt.Errorf("bitrate %q has an unsupported unit", bitrate)
	}

	if isDecimal(s[0]) {
		return scaleDecimal(s[0], multiplier, bitrate)
	}

	// Read unsigned: a negative magnitude is a syntax error here rather than something to wrap
	// around to an enormous unsigned rate.
	magnitude, err := strconv.ParseUint(s[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bitrate %q has no usable magnitude", bitrate)
	}

	// Rejected here, before multiplying: a magnitude this large would otherwise wrap around
	// silently in the scaled units instead of being treated like any other malformed value.
	if magnitude > math.MaxUint64/multiplier {
		return 0, fmt.Errorf("bitrate %q overflows", bitrate)
	}
	return magnitude * multiplier, nil
}

// scaleDecimal converts a decimal magnitude to bps exactly, rounding half up to a whole bps. The
// arithmetic is rational rather than floating point: a float reads "0.5005 Kbps" as
// 500.49999999999994 bps and rounds it to 500, below a 501 bps rate configured beside it.
func scaleDecimal(magnitude string, multiplier uint64, bitrate string) (uint64, error) {
	value, ok := new(big.Rat).SetString(magnitude)
	if !ok {
		return 0, fmt.Errorf("bitrate %q has no usable magnitude", bitrate)
	}
	value.Mul(value, new(big.Rat).SetUint64(multiplier))

	quotient, remainder := new(big.Int).QuoRem(value.Num(), value.Denom(), new(big.Int))
	if remainder.Lsh(remainder, 1).Cmp(value.Denom()) >= 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	if !quotient.IsUint64() {
		return 0, fmt.Errorf("bitrate %q overflows", bitrate)
	}
	return quotient.Uint64(), nil
}

// isDecimal reports whether s is a plain non-negative decimal with a fractional part, such as
// "1.5" or "0.25": digits on both sides of a single point.
func isDecimal(s string) bool {
	whole, fraction, found := strings.Cut(s, ".")
	if !found || whole == "" || fraction == "" {
		return false
	}
	for _, part := range []string{whole, fraction} {
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// BitRateToBps is ParseBitRate for callers that treat a rate they cannot read as no rate: it
// returns zero instead of an error.
func BitRateToBps(bitrate string) uint64 {
	bps, err := ParseBitRate(bitrate)
	if err != nil {
		return 0
	}
	return bps
}

// BitRateTokbps rounds a bitrate down to whole kbps, for the user plane's MBR/GBR rate fields.
// The rounding is for the user plane's benefit alone: it is why NGAP's AMBR reads BitRateToBps
// directly instead of going through this.
func BitRateTokbps(bitrate string) uint64 {
	return BitRateToBps(bitrate) / 1000
}

func NormalizeBitRate(br string) string {
	br = strings.TrimSpace(br)
	if br == "" {
		return br
	}

	fields := strings.Fields(br)
	numeric, unit := "", ""
	if len(fields) >= 2 {
		numeric = fields[0]
		unit = strings.Join(fields[1:], " ")
	} else {
		// Handle concatenated forms like "100Mbps" / "100mbps"
		s := fields[0]
		lower := strings.ToLower(s)
		for _, u := range []string{pbpsUnit, tbpsUnit, gbpsUnit, mbpsUnit, kbpsUnit, bpsUnit} {
			if strings.HasSuffix(lower, u) {
				numeric = s[:len(s)-len(u)]
				unit = u
				break
			}
		}
		if numeric == "" {
			numeric = s
		}
	}
	if strings.Contains(numeric, ".") {
		numeric = strings.TrimRight(strings.TrimRight(numeric, "0"), ".")
		if numeric == "" {
			numeric = "0"
		}
	}

	// Canonicalize unit casing to match BitRateTokbps
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case bpsUnit:
		unit = bpsUnit
	case kbpsUnit:
		unit = "Kbps"
	case mbpsUnit:
		unit = "Mbps"
	case gbpsUnit:
		unit = "Gbps"
	case tbpsUnit:
		unit = "Tbps"
	case pbpsUnit:
		unit = "Pbps"
	default:
		unit = strings.TrimSpace(unit)
	}

	if unit != "" {
		return strings.TrimSpace(numeric + " " + unit)
	}
	return strings.TrimSpace(numeric)
}

// nasBitRateUnits is the number of unit codes in TS 24.501 Table 9.11.4.14.1 (Session-AMBR) and
// Table 9.11.4.13.1 (GFBR/MFBR): code n, from 1 to 25, counts in multiples of
// 4^((n-1)%5) * 1000^((n-1)/5) Kbps -- 1, 4, 16, 64, 256 Kbps, 1 Mbps, ... 256 Pbps.
const nasBitRateUnits = 25

// nasBitRateUnitKbps is the size, in Kbps, of NAS bit rate unit code index+1.
func nasBitRateUnitKbps(index int) uint64 {
	m := uint64(1)
	for range index / 5 {
		m *= 1000
	}
	for range index % 5 {
		m *= 4
	}
	return m
}

// EncodeNasBitRate encodes a rate for NAS as a 16-bit value and a unit code from TS 24.501 Table
// 9.11.4.14.1 / 9.11.4.13.1, which the Session-AMBR and the QoS flow descriptions' GFBR and MFBR
// share. The rate is read with ParseBitRate, as the gNB's and the user plane's are, so the UE is
// told the rate they are.
//
// A whole number of Kbps, Mbps, Gbps, Tbps or Pbps that fits in 16 bits is encoded in the unit it
// was written in. Any other rate -- a fractional one, one in bps, one too large for 16 bits in its
// unit -- is encoded in the finest unit that carries it exactly, or failing that the finest unit
// it fits in, rounded down or, when roundUp is set, up. The protocol's smallest unit is 1 Kbps.
func EncodeNasBitRate(rate string, roundUp bool) (uint16, uint8, error) {
	normalized := NormalizeBitRate(rate)
	bps, err := ParseBitRate(normalized)
	if err != nil {
		return 0, 0, err
	}

	if fields := strings.Fields(normalized); len(fields) == 2 {
		if magnitude, err := strconv.ParseUint(fields[0], 10, 16); err == nil {
			// Codes 1, 6, 11, 16 and 21 are 1 Kbps, 1 Mbps, 1 Gbps, 1 Tbps and 1 Pbps.
			switch strings.ToLower(fields[1]) {
			case kbpsUnit:
				return uint16(magnitude), 1, nil
			case mbpsUnit:
				return uint16(magnitude), 6, nil
			case gbpsUnit:
				return uint16(magnitude), 11, nil
			case tbpsUnit:
				return uint16(magnitude), 16, nil
			case pbpsUnit:
				return uint16(magnitude), 21, nil
			}
		}
	}

	kbps := bps / 1000
	if roundUp && bps%1000 != 0 {
		kbps++
	}
	for i := range nasBitRateUnits {
		if m := nasBitRateUnitKbps(i); kbps%m == 0 && kbps/m <= math.MaxUint16 {
			return uint16(kbps / m), uint8(i + 1), nil
		}
	}
	for i := range nasBitRateUnits {
		m := nasBitRateUnitKbps(i)
		value := kbps / m
		if roundUp && kbps%m != 0 {
			value++
		}
		if value <= math.MaxUint16 {
			return uint16(value), uint8(i + 1), nil
		}
	}
	return math.MaxUint16, nasBitRateUnits, nil
}
