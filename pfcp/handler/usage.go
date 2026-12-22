// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/logger"
	"github.com/wmnsk/go-pfcp/ie"
)

// captureUsage accounts for the Usage Report IEs of a Session Report Request, Session Modification
// Response or Session Deletion Response from the UPF holding the session's PFCP session localSEID,
// and returns how many it counted.
func captureUsage(smContext *smf_context.SMContext, localSEID uint64, reportIEs []*ie.IE) int {
	return len(smContext.AcceptUsage(localSEID, parseUsageReports(smContext, reportIEs)))
}

// parseUsageReports reads Usage Report IEs (TS 29.244 Tables 7.5.8.3-1, 7.5.5.2-1, 7.5.7.2-1). One
// missing an IE it must carry -- URR ID, UR-SEQN, Usage Report Trigger -- has nothing to be
// accounted against, and is left out. So is one whose measurement does not decode: counted, it
// would bill a volume or duration the UPF did not report. A Session Report Request carrying one is
// refused before this (malformedUsageReport); a response cannot be, and the report's usage is lost,
// logged with its URR.
func parseUsageReports(smContext *smf_context.SMContext, reportIEs []*ie.IE) []smf_context.UsageReport {
	reports := make([]smf_context.UsageReport, 0, len(reportIEs))
	for _, reportIE := range reportIEs {
		urrID, err := reportIE.URRID()
		if err != nil {
			logger.PfcpLog.Warnf("UE [%s]: a usage report without its URR ID: %v", smContext.Supi, err)
			continue
		}
		seq, err := reportIE.URSEQN()
		if err != nil {
			logger.PfcpLog.Warnf("UE [%s]: usage report of URR %d without its UR-SEQN: %v", smContext.Supi, urrID, err)
			continue
		}
		trigger, err := triggerOctets(reportIE)
		if err != nil {
			logger.PfcpLog.Warnf("UE [%s]: usage report of URR %d without its trigger: %v", smContext.Supi, urrID, err)
			continue
		}

		if err := undecodableMeasurement(reportIE); err != nil {
			logger.PfcpLog.Warnf("UE [%s]: usage report of URR %d with a measurement that does not decode: %v", smContext.Supi, urrID, err)
			continue
		}

		report := smf_context.UsageReport{URRID: urrID, URSEQN: seq, Triggers: usageReportTriggers(trigger)}
		if start, err := reportIE.StartTime(); err == nil {
			report.StartTime = start
		}
		if end, err := reportIE.EndTime(); err == nil {
			report.EndTime = end
		}
		if volume, err := reportIE.VolumeMeasurement(); err == nil {
			if volume.HasULVOL() {
				report.UplinkVolume = volume.UplinkVolume
			}
			if volume.HasDLVOL() {
				report.DownlinkVolume = volume.DownlinkVolume
			}
			// A UPF reports all three counters of a volume-measured URR (TS 29.244 clause
			// 5.2.2.3.1), though the encoding lets each be left out (clause 8.2.44). The total is
			// what is charged and what the session's volume limit counts, so a report of both
			// directions without it is taken to report their sum. A report of one direction has
			// no total: the other is unknown, not zero.
			switch {
			case volume.HasTOVOL():
				report.TotalVolume = volume.TotalVolume
			case volume.HasULVOL() && volume.HasDLVOL():
				report.TotalVolume = volume.UplinkVolume + volume.DownlinkVolume
			}
		}
		if duration, err := reportIE.DurationMeasurement(); err == nil {
			report.Duration = uint32(duration.Seconds())
		}
		reports = append(reports, report)
	}
	return reports
}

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

// usageReportTriggers reads the Usage Report Trigger IE's octets (TS 29.244 clause 8.2.41).
func usageReportTriggers(octets []byte) smf_context.UsageReportTriggers {
	bit := func(octet int, b uint8) bool {
		return len(octets) > octet && octets[octet]&b != 0
	}
	return smf_context.UsageReportTriggers{
		Periodic:         bit(0, 0x01),
		VolumeThreshold:  bit(0, 0x02),
		TimeThreshold:    bit(0, 0x04),
		QuotaHoldingTime: bit(0, 0x08),
		Immediate:        bit(0, 0x80),
		VolumeQuota:      bit(1, 0x01),
		TimeQuota:        bit(1, 0x02),
		Termination:      bit(1, 0x08),
		QuotaValidity:    bit(2, 0x08),
	}
}
