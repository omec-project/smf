// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"github.com/omec-project/smf/charging"
	"github.com/omec-project/smf/logger"
)

// UsageReport is the usage the UPF reported for one URR; see charging.UsageReport.
type UsageReport = charging.UsageReport

// UsageReportTriggers are the reasons the UPF gives for a usage report; see
// charging.UsageReportTriggers.
type UsageReportTriggers = charging.UsageReportTriggers

// UsageSink receives the usage reports the SMF accepts, in the order it accepts them. Converged
// charging sets it; with none, accepted usage is dropped. It is called with the session's usage lock
// held, so it must not wait for the SM context's lock or call back into the session's usage.
var UsageSink func(smContext *SMContext, reports []UsageReport)

// urrKey names a URR in a session: URR IDs are unique only within the PFCP session of one UPF,
// which the session's local SEID for that UPF names.
type urrKey struct {
	localSEID uint64
	urrID     uint32
}

// trackedURR is what the SMF needs to account for a URR's usage reports: the rating group to bill
// them to and the UR-SEQNs already counted. It outlives the URR's removal, because the UPF may report
// a removed URR's last usage after the modification that removed it (TS 29.244 clause 5.2.2.3.1).
type trackedURR struct {
	urr         *URR
	ratingGroup uint32
	counted     seqWindow
}

// seqWindow is the set of UR-SEQNs counted for a URR: the highest, and the 64 below it. A report
// can arrive after a later one -- a retransmission of one whose response was lost -- and is counted
// all the same; one already counted is not counted again. The UPF holds one report of a URR
// outstanding at a time, so a report older than the window is a duplicate.
//
// UR-SEQNs are compared as serial numbers, modulo 2^32: the UR-SEQN is an Unsigned32 that wraps from
// 4294967295 to 0, and a report after the wrap is newer than the one before it, not 4 billion behind.
type seqWindow struct {
	highest uint32
	below   uint64 // bit i set: highest-1-i counted
	any     bool
}

// count records seq and reports whether it was not counted before.
func (w *seqWindow) count(seq uint32) bool {
	switch {
	case !w.any:
		w.highest, w.below, w.any = seq, 0, true
		return true
	case seq != w.highest && seq-w.highest < 1<<31:
		shift := uint64(seq - w.highest)
		if shift > 64 {
			w.below = 0
		} else {
			// The old highest becomes bit shift-1 below the new one.
			w.below = w.below<<shift | 1<<(shift-1)
		}
		w.highest = seq
		return true
	case seq == w.highest:
		return false
	default:
		distance := uint64(w.highest - seq)
		if distance > 64 {
			return false
		}
		bit := uint64(1) << (distance - 1)
		if w.below&bit != 0 {
			return false
		}
		w.below |= bit
		return true
	}
}

// TrackURRs records the URRs a request to the UPF holding the session's PFCP session localSEID is
// about to carry. A URR about to be created starts counting UR-SEQNs afresh: the UPF numbers a new
// URR's reports from 0, and a restarted one numbers re-created URRs from 0 again.
func (smContext *SMContext) TrackURRs(localSEID uint64, urrs []*URR) {
	if len(urrs) == 0 {
		return
	}

	smContext.usageLock.Lock()
	defer smContext.usageLock.Unlock()

	if smContext.trackedURRs == nil {
		smContext.trackedURRs = make(map[urrKey]*trackedURR)
	}
	for _, urr := range urrs {
		key := urrKey{localSEID: localSEID, urrID: urr.URRID}
		if tracked := smContext.trackedURRs[key]; tracked != nil && tracked.urr == urr && urr.State != RULE_INITIAL {
			continue
		}
		smContext.trackedURRs[key] = &trackedURR{urr: urr, ratingGroup: urr.RatingGroup}
	}
}

// AcceptUsage returns the reports, from the UPF holding the session's PFCP session localSEID, that
// are to be counted, each with the rating group its URR meters, and hands them to the UsageSink. A
// report whose UR-SEQN was counted before is left out, as is one for a URR the session never had:
// billing that to any rating group would be a guess.
func (smContext *SMContext) AcceptUsage(localSEID uint64, reports []UsageReport) []UsageReport {
	if len(reports) == 0 {
		return nil
	}

	// Held until the sink has the reports, not only while they are counted. A report counted and not
	// yet delivered is lost if the session's charging is released in between, and its UPF's
	// retransmission is then a duplicate; releaseCharging waits on this lock for that reason.
	smContext.usageLock.Lock()
	defer smContext.usageLock.Unlock()
	accepted := make([]UsageReport, 0, len(reports))
	for _, report := range reports {
		tracked := smContext.trackedURRs[urrKey{localSEID: localSEID, urrID: report.URRID}]
		if tracked == nil {
			logger.PfcpLog.Warnf("UE [%s]: usage report for URR %d, which the session does not have; not counted",
				smContext.Supi, report.URRID)
			continue
		}
		if !tracked.counted.count(report.URSEQN) {
			logger.PfcpLog.Infof("UE [%s]: usage report UR-SEQN %d of URR %d was counted before; not counted again",
				smContext.Supi, report.URSEQN, report.URRID)
			continue
		}
		report.RatingGroup = tracked.ratingGroup
		accepted = append(accepted, report)
	}

	if len(accepted) > 0 && UsageSink != nil {
		UsageSink(smContext, accepted)
	}
	return accepted
}
