// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package message_test

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/message"
)

// One Create URR per rating group goes in the establishment, however many PDRs share it, and each
// PDR names its own rating group's URR. A URR measures
// volume, and duration only when it has a time threshold to measure against; each threshold is a
// reporting trigger (TS 29.244 clauses 8.2.40, 8.2.19).
func TestTheEstablishmentCreatesEachRatingGroupsURROnce(t *testing.T) {
	volumeOnly := &context.URR{URRID: 1, RatingGroup: 10, VolumeThreshold: 8_000_000}
	both := &context.URR{URRID: 2, RatingGroup: 20, VolumeThreshold: 1_000, TimeThreshold: 60}
	far := &context.FAR{FARID: 1}
	pdrs := []*context.PDR{
		{PDRID: 1, Precedence: 255, FAR: far, URR: volumeOnly},
		{PDRID: 2, Precedence: 255, FAR: far, URR: volumeOnly},
		{PDRID: 3, Precedence: 200, FAR: far, URR: both},
		{PDRID: 4, Precedence: 200, FAR: far, URR: both},
	}

	msg, err := message.BuildPfcpSessionEstablishmentRequest(1, cpNodeID, net.ParseIP(cpNodeID), 1,
		pdrs, []*context.FAR{far}, nil, []*context.URR{volumeOnly, volumeOnly, both, both})
	if err != nil {
		t.Fatalf("building the establishment: %v", err)
	}

	if len(msg.CreateURR) != 2 {
		t.Fatalf("the establishment carries %d Create URR, want one per rating group, 2", len(msg.CreateURR))
	}
	for _, createPDR := range msg.CreatePDR {
		pdrID, err := createPDR.PDRID()
		if err != nil {
			t.Fatalf("a Create PDR without its ID: %v", err)
		}
		urrID, err := createPDR.URRID()
		if err != nil {
			t.Fatalf("Create PDR %d names no URR: %v", pdrID, err)
		}
		if want := map[uint16]uint32{1: 1, 2: 1, 3: 2, 4: 2}[pdrID]; urrID != want {
			t.Errorf("Create PDR %d names URR %d, want %d", pdrID, urrID, want)
		}
	}

	for _, createURR := range msg.CreateURR {
		urrID, err := createURR.URRID()
		if err != nil {
			t.Fatalf("a Create URR without its ID: %v", err)
		}
		method, err := createURR.MeasurementMethod()
		if err != nil {
			t.Fatalf("URR %d: no Measurement Method: %v", urrID, err)
		}
		triggers, err := createURR.ReportingTriggers()
		if err != nil {
			t.Fatalf("URR %d: no Reporting Triggers: %v", urrID, err)
		}
		// Octets 5, 6 and 7 are the IE's fixed part (TS 29.244 clause 8.2.19).
		if len(triggers) != 3 || triggers[2] != 0 {
			t.Errorf("URR %d reporting triggers %#x, want three octets, the third without REEMR or UPINT", urrID, triggers)
		}
		threshold, err := createURR.VolumeThreshold()
		if err != nil {
			t.Fatalf("URR %d: no Volume Threshold: %v", urrID, err)
		}

		switch urrID {
		case 1:
			if method != 0x02 {
				t.Errorf("URR 1 measurement method %#x, want VOLUM alone", method)
			}
			if triggers[0] != 0x02 || triggers[1] != 0 {
				t.Errorf("URR 1 reporting triggers %#x, want VOLTH alone", triggers)
			}
			if !threshold.HasTOVOL() || threshold.TotalVolume != 8_000_000 {
				t.Errorf("URR 1 volume threshold %+v, want 8000000 octets in total", threshold)
			}
			if _, err := createURR.TimeThreshold(); err == nil {
				t.Error("URR 1 carries a Time Threshold it was not configured with")
			}
		case 2:
			if method != 0x03 {
				t.Errorf("URR 2 measurement method %#x, want VOLUM and DURAT", method)
			}
			if triggers[0] != 0x06 {
				t.Errorf("URR 2 reporting triggers %#x, want VOLTH and TIMTH", triggers)
			}
			if tt, err := createURR.TimeThreshold(); err != nil || tt != 60*time.Second {
				t.Errorf("URR 2 time threshold %v (%v), want 60 s", tt, err)
			}
		}
	}

	if volumeOnly.State != context.RULE_CREATE || both.State != context.RULE_CREATE {
		t.Error("a URR the establishment created is not marked created, so a modification would create it again")
	}
}

// A modification creates a URR it carries for the first time, not one the UPF has, and removes
// the URRs it is given to remove, each once.
func TestAModificationCreatesNewURRsAndRemovesOldOnes(t *testing.T) {
	held := &context.URR{URRID: 1, RatingGroup: 10, VolumeThreshold: 1, State: context.RULE_CREATE}
	added := &context.URR{URRID: 2, RatingGroup: 30, VolumeThreshold: 1}
	removed := &context.URR{URRID: 3, RatingGroup: 20, VolumeThreshold: 1, State: context.RULE_CREATE}

	msg, err := message.BuildPfcpSessionModificationRequest(1, 1, 2, net.ParseIP(cpNodeID), nil, nil, nil,
		[]*context.URR{held, added, added}, nil, nil, nil, []*context.URR{removed, removed})
	if err != nil {
		t.Fatalf("building the modification: %v", err)
	}

	if len(msg.CreateURR) != 1 {
		t.Fatalf("the modification carries %d Create URR, want 1", len(msg.CreateURR))
	}
	if id, err := msg.CreateURR[0].URRID(); err != nil || id != added.URRID {
		t.Errorf("the modification creates URR %d, want %d", id, added.URRID)
	}
	if len(msg.RemoveURR) != 1 {
		t.Fatalf("the modification carries %d Remove URR, want 1", len(msg.RemoveURR))
	}
	if id, err := msg.RemoveURR[0].URRID(); err != nil || id != removed.URRID {
		t.Errorf("the modification removes URR %d, want %d", id, removed.URRID)
	}
}
