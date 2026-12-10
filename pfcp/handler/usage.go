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
// accounted against, and is left out.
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

		report := smf_context.UsageReport{URRID: urrID, URSEQN: seq, Triggers: usageReportTriggers(trigger)}
		if start, err := reportIE.StartTime(); err == nil {
			report.StartTime = start
		}
		if end, err := reportIE.EndTime(); err == nil {
			report.EndTime = end
		}
		if volume, err := reportIE.VolumeMeasurement(); err == nil {
			if volume.HasTOVOL() {
				report.TotalVolume = volume.TotalVolume
			}
			if volume.HasULVOL() {
				report.UplinkVolume = volume.UplinkVolume
			}
			if volume.HasDLVOL() {
				report.DownlinkVolume = volume.DownlinkVolume
			}
		}
		if duration, err := reportIE.DurationMeasurement(); err == nil {
			report.Duration = uint32(duration.Seconds())
		}
		reports = append(reports, report)
	}
	return reports
}

// triggerOctets is the payload of a usage report's Usage Report Trigger IE, however many octets the
// UPF sends. go-pfcp's accessor wants the three of the current release, and a UPF sending fewer
// would have every report dropped uncounted while it was answered as accepted.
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
