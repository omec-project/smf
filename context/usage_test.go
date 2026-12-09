// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"
)

// Each UR-SEQN of a URR is counted at most once, whatever the order reports arrive in within the
// window of 64.
func TestEachURSEQNIsCountedOnce(t *testing.T) {
	var w seqWindow
	for _, step := range []struct {
		seq  uint32
		want bool
		why  string
	}{
		{0, true, "the first report"},
		{0, false, "its duplicate"},
		{1, true, "the next"},
		// "Reports out of order": 4 is lost, 5 is counted, and the UPF then retransmits 4.
		{3, true, "the one after"},
		{5, true, "a report after one that was lost"},
		{4, true, "the lost report, retransmitted after the later one was counted"},
		{4, false, "the lost report again"},
		{5, false, "the later report again"},
		{2, true, "a report from further back, never counted"},
		{100, true, "a report far ahead"},
		{36, true, "a report 64 below the highest, the edge of the window"},
		{35, false, "a report older than the window, which the UPF has resent long ago"},
		{99, true, "the one just below the highest"},
		{99, false, "and again"},
	} {
		if got := w.count(step.seq); got != step.want {
			t.Errorf("UR-SEQN %d (%s): counted %v, want %v", step.seq, step.why, got, step.want)
		}
	}
}

// The UR-SEQN wraps from 4294967295 to 0, and the reports after the wrap are counted like any
// others: compared as plain integers, every one of them read as older than the window.
func TestURSEQNsAreCountedAcrossTheWrap(t *testing.T) {
	var w seqWindow
	for _, step := range []struct {
		seq  uint32
		want bool
		why  string
	}{
		{4294967294, true, "a report just before the wrap"},
		{0, true, "a report after one that was lost, past the wrap"},
		{1, true, "the next"},
		{4294967295, true, "the lost report, retransmitted after the wrap"},
		{4294967295, false, "the lost report again"},
		{0, false, "a report past the wrap again"},
		{4294967294, false, "the report before the wrap again"},
		{4294967231, false, "a report older than the window, behind the wrap"},
		{64, true, "a report further on"},
	} {
		if got := w.count(step.seq); got != step.want {
			t.Errorf("UR-SEQN %d (%s): counted %v, want %v", step.seq, step.why, got, step.want)
		}
	}
}

// A report is billed to the rating group of the URR it names. A URR the session never had has no
// rating group to bill it to -- the default would be a guess -- and a removed URR keeps its own, as
// the UPF may report its last usage after the modification that removed it.
func TestUsageIsBilledToItsURRsRatingGroup(t *testing.T) {
	const seid = 77
	smContext := NewSMContext(testSupi, 21)
	rg10 := &URR{URRID: 1, RatingGroup: 10}
	rg20 := &URR{URRID: 2, RatingGroup: 20}
	smContext.TrackURRs(seid, []*URR{rg10, rg20})
	rg10.State, rg20.State = RULE_CREATE, RULE_CREATE

	var sunk []UsageReport
	saved := UsageSink
	UsageSink = func(_ *SMContext, reports []UsageReport) { sunk = append(sunk, reports...) }
	t.Cleanup(func() { UsageSink = saved })

	accepted := smContext.AcceptUsage(seid, []UsageReport{
		{URRID: 1, URSEQN: 0, UplinkVolume: 100},
		{URRID: 2, URSEQN: 0, UplinkVolume: 200},
		{URRID: 9, URSEQN: 0, UplinkVolume: 900},
	})

	if len(accepted) != 2 || accepted[0].RatingGroup != 10 || accepted[1].RatingGroup != 20 {
		t.Fatalf("accepted %+v, want URR 1 on rating group 10 and URR 2 on 20, and nothing for URR 9", accepted)
	}
	if len(sunk) != 2 {
		t.Errorf("the sink received %d reports, want the 2 accepted", len(sunk))
	}
	if got := smContext.AcceptUsage(seid+1, []UsageReport{{URRID: 1, URSEQN: 1}}); len(got) != 0 {
		t.Errorf("a report from another UPF's PFCP session was billed through this one's URR 1: %+v", got)
	}

	// URR 2 is removed: its PDRs and the URR go, and the tracking stays.
	if got := smContext.AcceptUsage(seid, []UsageReport{{URRID: 2, URSEQN: 1, Triggers: UsageReportTriggers{Termination: true}}}); len(got) != 1 || got[0].RatingGroup != 20 {
		t.Errorf("the late report of the removed URR was billed as %+v, want rating group 20", got)
	}
}

// A URR the UPF creates again numbers its reports from 0 again: a restarted UPF re-created it, or
// the ID went to a new URR. Counting on from before would drop its first reports as duplicates.
func TestARecreatedURRCountsAfresh(t *testing.T) {
	const seid = 78
	smContext := NewSMContext(testSupi, 22)
	urr := &URR{URRID: 1, RatingGroup: 10}
	smContext.TrackURRs(seid, []*URR{urr})
	urr.State = RULE_CREATE
	if len(smContext.AcceptUsage(seid, []UsageReport{{URRID: 1, URSEQN: 0}, {URRID: 1, URSEQN: 1}})) != 2 {
		t.Fatal("precondition: the first two reports were not counted")
	}

	// Sent again in a later request, still created: nothing starts afresh.
	smContext.TrackURRs(seid, []*URR{urr})
	if len(smContext.AcceptUsage(seid, []UsageReport{{URRID: 1, URSEQN: 1}})) != 0 {
		t.Error("a URR carried again by a request lost its count, and a duplicate was counted")
	}

	// Re-created on a restarted UPF.
	urr.State = RULE_INITIAL
	smContext.TrackURRs(seid, []*URR{urr})
	if len(smContext.AcceptUsage(seid, []UsageReport{{URRID: 1, URSEQN: 0}})) != 1 {
		t.Error("the re-created URR's first report was taken for a duplicate")
	}

	// The ID given to a new URR, on another rating group.
	replacement := &URR{URRID: 1, RatingGroup: 30, State: RULE_CREATE}
	smContext.TrackURRs(seid, []*URR{replacement})
	if got := smContext.AcceptUsage(seid, []UsageReport{{URRID: 1, URSEQN: 1}}); len(got) != 1 || got[0].RatingGroup != 30 {
		t.Errorf("the report of the URR now holding ID 1 was billed as %+v, want rating group 30", got)
	}
}
