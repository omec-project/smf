// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"time"

	"github.com/omec-project/smf/factory"
)

// T3591 values from 3GPP TS 24.501 table 10.3.2, the network-side 5GSM timer table.
const (
	// T3591Default applies to terrestrial access.
	T3591Default = 16 * time.Second

	// T3591Satellite applies to access via a satellite NG-RAN cell. NOTE 5 of that table
	// restricts it to satellite NG-RAN RAT type NR(MEO) or NR(GEO); NR(LEO) is not named
	// and therefore takes T3591Default, as does NR(OTHER_SAT).
	T3591Satellite = 22 * time.Second

	// T3591MaxRetriesDefault: NOTE 1 of that table — "Typically, the procedures are aborted on
	// the fifth expiry of the relevant timer" — so the command is retransmitted on the first four.
	T3591MaxRetriesDefault = 4
)

// T3592 values from the same table. The release timer takes the values the modification timer
// does, and the same NOTE 1 and NOTE 5; TS 24.501 subclause 6.3.3.5 item a) spells the abort on
// the fifth expiry out for this procedure.
const (
	T3592Default           = T3591Default
	T3592Satellite         = T3591Satellite
	T3592MaxRetriesDefault = T3591MaxRetriesDefault
)

// NasTimerSource records which layer decided a NAS timer value. The value alone is not enough
// to diagnose with: a session running the terrestrial value over a geostationary link aborts
// procedures early, and the symptom is indistinguishable from a UE that did not answer. Knowing
// whether the value came from configuration, from the network, or from a fallback is what
// separates the two.
type NasTimerSource string

const (
	// NasTimerSourceConfig means an operator set the value explicitly.
	NasTimerSourceConfig NasTimerSource = "config"

	// NasTimerSourceIndication means the AMF told us the extended NAS-SM timer applies.
	NasTimerSourceIndication NasTimerSource = "indication"

	// NasTimerSourceDefault means neither was available and the terrestrial value applies.
	NasTimerSourceDefault NasTimerSource = "default"
)

// ResolveT3591 returns the T3591 value for a session and the layer that decided it.
//
// TS 24.501 subclause 4.23.4 makes the AMF's extended NAS-SM timer indication the selector for
// the satellite value; the SMF is told rather than inferring it from the RAT type. Nothing
// guarantees the indication arrives, however — it depends on the RAN advertising the Rel-18
// RATInformation IE — so an explicit configured value takes precedence over it. A deployment
// that has had to configure the value has usually done so because the automatic path did not
// work, and a site is one orbit.
func ResolveT3591(cfg *factory.TimerValue, extendedNasSmTimer bool) (time.Duration, NasTimerSource) {
	return resolveNasSmTimer(cfg, extendedNasSmTimer, T3591Default, T3591Satellite)
}

// ResolveT3592 returns the T3592 value for a session and the layer that decided it, by the same
// precedence as ResolveT3591. It is resolved when the release procedure starts, which is when
// TS 24.501 subclause 4.23.4 has the value calculated.
func ResolveT3592(cfg *factory.TimerValue, extendedNasSmTimer bool) (time.Duration, NasTimerSource) {
	return resolveNasSmTimer(cfg, extendedNasSmTimer, T3592Default, T3592Satellite)
}

func resolveNasSmTimer(cfg *factory.TimerValue, extendedNasSmTimer bool, terrestrial, satellite time.Duration) (time.Duration, NasTimerSource) {
	if cfg != nil && cfg.ExpireTime > 0 {
		return cfg.ExpireTime, NasTimerSourceConfig
	}
	if extendedNasSmTimer {
		return satellite, NasTimerSourceIndication
	}
	return terrestrial, NasTimerSourceDefault
}

// EffectiveT3591 reports whether the retransmission timer should run for a session and how many
// times the command may be retransmitted, tolerating a configuration block that was never
// populated.
//
// An absent block means defaults, not "disabled". The timer is the only thing that stops an
// unacknowledged modification from being recorded as applied, so whether it runs must not depend
// on init-time defaulting having been reached. Only an explicit enable: false turns it off.
func EffectiveT3591(cfg *factory.TimerValue) (enabled bool, maxRetries int) {
	return effectiveNasSmTimer(cfg, T3591MaxRetriesDefault)
}

// EffectiveT3592 is EffectiveT3591 for the release timer. An absent block means defaults here too:
// without the timer a Release Command the UE never receives leaves the session waiting for an
// answer that will not come.
func EffectiveT3592(cfg *factory.TimerValue) (enabled bool, maxRetries int) {
	return effectiveNasSmTimer(cfg, T3592MaxRetriesDefault)
}

func effectiveNasSmTimer(cfg *factory.TimerValue, defaultRetries int) (enabled bool, maxRetries int) {
	if cfg == nil {
		return true, defaultRetries
	}
	enabled = cfg.Enable == nil || *cfg.Enable
	maxRetries = cfg.MaxRetryTimes
	if maxRetries <= 0 {
		maxRetries = defaultRetries
	}
	return enabled, maxRetries
}
