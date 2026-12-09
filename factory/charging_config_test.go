// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"math"
	"testing"
)

// A usage reporting rule must ask for at least one reporting trigger (TS 29.244 clause 8.2.19), and
// with charging on the SMF provisions one for every rating group, offline ones included, which no
// quota covers. A charging configuration that sets no threshold would have every one refused. The
// UPF adapter's datapath handles no URRs, and its response handlers capture no usage. A negative
// retransmission count, request timeout or limit of charging condition changes is refused too.
func TestChargingWithoutAReportingTriggerIsRefused(t *testing.T) {
	negative := -1
	for name, tc := range map[string]struct {
		charging *Charging
		adapter  bool
		refused  bool
	}{
		"charging off":          {charging: &Charging{}},
		"no charging block":     {},
		"no threshold":          {charging: &Charging{Enable: true}, refused: true},
		"empty urr block":       {charging: &Charging{Enable: true, URR: &ChargingURR{}}, refused: true},
		"volume threshold only": {charging: &Charging{Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}}},
		"time threshold only":   {charging: &Charging{Enable: true, URR: &ChargingURR{TimeThresholdSeconds: 1}}},
		"default rating group above int32": {charging: &Charging{
			Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}, DefaultRatingGroup: math.MaxInt32 + 1,
		}, refused: true},
		"with the UPF adapter": {charging: &Charging{Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}}, adapter: true, refused: true},
		"negative retransmissions": {charging: &Charging{
			Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}, Retransmissions: &negative,
		}, refused: true},
		"zero retransmissions": {charging: &Charging{
			Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}, Retransmissions: new(int),
		}},
		"negative request timeout": {charging: &Charging{
			Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}, RequestTimeoutSeconds: -1,
		}, refused: true},
		"negative condition changes": {charging: &Charging{
			Enable: true, URR: &ChargingURR{VolumeThresholdBytes: 1}, MaxChargingConditionChanges: -1,
		}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Configuration{Charging: tc.charging, EnableUpfAdapter: tc.adapter}).validateCharging()
			if refused := err != nil; refused != tc.refused {
				t.Errorf("refused = %v (%v), want %v", refused, err, tc.refused)
			}
		})
	}
}

// Traffic no charging data names is not charged unless a default rating group is configured
// (TS 29.512 Table 5.6.2.6-1 NOTE 7).
func TestTheDefaultRatingGroup(t *testing.T) {
	if got := (&Configuration{Charging: &Charging{Enable: true}}).DefaultRatingGroup(); got != 0 {
		t.Errorf("with none configured the default rating group is %d, want 0 (not charged)", got)
	}
	if got := (&Configuration{Charging: &Charging{DefaultRatingGroup: 42}}).DefaultRatingGroup(); got != 42 {
		t.Errorf("the configured default rating group reads as %d, want 42", got)
	}
}
