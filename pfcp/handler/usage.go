// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"github.com/wmnsk/go-pfcp/ie"
)

// malformedUsageReport reports whether one of reportIEs lacks an IE every Usage Report carries --
// URR ID, UR-SEQN or Usage Report Trigger (TS 29.244 Table 7.5.8.3-1) -- or carries a measurement
// that does not decode.
func malformedUsageReport(reportIEs []*ie.IE) bool {
	for _, reportIE := range reportIEs {
		if _, err := reportIE.URRID(); err != nil {
			return true
		}
		if _, err := reportIE.URSEQN(); err != nil {
			return true
		}
		if _, err := triggerOctets(reportIE); err != nil {
			return true
		}
		if undecodableMeasurement(reportIE) != nil {
			return true
		}
	}
	return false
}

// undecodableMeasurement is the error decoding a Volume Measurement or Duration Measurement a usage
// report carries, as one cut short. Each is decoded, not only the first of its type, which is all
// go-pfcp's accessors on the grouped IE read. Either may be absent, which is no error.
func undecodableMeasurement(reportIE *ie.IE) error {
	children, err := reportIE.UsageReport()
	if err != nil {
		return err
	}
	for _, child := range children {
		switch child.Type {
		case ie.VolumeMeasurement:
			if _, err := child.VolumeMeasurement(); err != nil {
				return err
			}
		case ie.DurationMeasurement:
			if _, err := child.DurationMeasurement(); err != nil {
				return err
			}
		}
	}
	return nil
}

// triggerOctets is the payload of a usage report's Usage Report Trigger IE, however many octets the
// UPF sends, at least one. TS 29.244 Figure 8.2.41-1 has three and go-pfcp's accessor wants two, so
// a UPF sending one would otherwise have every report refused as malformed.
func triggerOctets(reportIE *ie.IE) ([]byte, error) {
	children, err := reportIE.UsageReport()
	if err != nil {
		return nil, err
	}
	for _, child := range children {
		if child.Type == ie.UsageReportTrigger && len(child.Payload) > 0 {
			return child.Payload, nil
		}
	}
	return nil, ie.ErrIENotFound
}
