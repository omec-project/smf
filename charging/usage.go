// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package charging

import "time"

// UsageReport is the usage the UPF reported for one URR (TS 29.244 Table 7.5.8.3-1), with the rating
// group the URR meters. Volumes are the usage since the URR's previous report: the UPF resets its
// counts each time it reports (TS 29.244 clause 5.2.2.3.1).
type UsageReport struct {
	StartTime      time.Time
	EndTime        time.Time
	Triggers       UsageReportTriggers
	TotalVolume    uint64
	UplinkVolume   uint64
	DownlinkVolume uint64
	// Duration is in seconds of traffic.
	Duration    uint32
	RatingGroup uint32
	URRID       uint32
	URSEQN      uint32
}

// UsageReportTriggers are the reasons the UPF gives for a usage report (TS 29.244 clause 8.2.41),
// those the SMF provisions or receives.
type UsageReportTriggers struct {
	Periodic         bool // PERIO
	VolumeThreshold  bool // VOLTH
	TimeThreshold    bool // TIMTH
	QuotaHoldingTime bool // QUHTI
	Immediate        bool // IMMER
	VolumeQuota      bool // VOLQU
	TimeQuota        bool // TIMQU
	Termination      bool // TERMR: the URR's last report, on its removal or the session's deletion
	QuotaValidity    bool // QUVTI
}
