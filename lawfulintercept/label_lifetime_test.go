// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"strings"
	"testing"
	"time"

	"github.com/omec-project/util/li/iri"
	"github.com/omec-project/util/li/store"
	"github.com/omec-project/util/li/types"
	"github.com/omec-project/util/li/x2x3"
)

const testLabel = types.XID("cccccccc-3333-4333-8333-333333333333")

// TestASharedProductIDKeepsTheSurvivingTasksNumbering: X1 does not refuse two tasks carrying
// one ProductID, and their records then number in the same contexts. Ending or relabelling one
// of them must leave those contexts to the other, whose next record would otherwise number from
// zero again, repeating numbers the mediation function has already seen. The label's contexts go
// only when no task delivers under it. The store is written before applyTaskChange runs, as util
// does it.
func TestASharedProductIDKeepsTheSurvivingTasksNumbering(t *testing.T) {
	const otherLabel = types.XID("dddddddd-4444-4444-8444-444444444444")
	task := func(xid types.XID, supi string) types.InterceptTask {
		return types.InterceptTask{
			XID:       xid,
			ProductID: testLabel,
			Targets:   []types.TargetIdentifier{{Type: types.TargetSUPI, Value: supi}},
			Products:  []types.ProductType{types.ProductIRI},
			State:     types.TaskActive,
		}
	}
	a := task("11111111-1111-4111-8111-111111111111", "262019876543210")
	b := task("22222222-2222-4222-8222-222222222222", "262019876543211")
	c := task("33333333-3333-4333-8333-333333333333", "262019876543212")

	sub := &subsystem{
		store: store.New(),
		neID:  testNEID,
		ids:   x2x3.NewIdentity(testNEID, smfInterceptionPoint),
	}
	for _, tk := range []types.InterceptTask{a, b, c} {
		if !sub.store.Activate(tk) {
			t.Fatal("activate")
		}
	}
	for _, corr := range [][x2x3.CorrelationIDLength]byte{{1}, {2}} {
		sub.ids.Attributes(parseXID(testLabel), corr, time.Now(), nil, nil)
	}
	if n := sub.ids.Contexts(); n != 2 {
		t.Fatalf("numbering contexts = %d, want 2: the state this test tracks was never created", n)
	}

	// a relabelled away from the shared label: b still delivers under it.
	movedA := a
	movedA.ProductID = otherLabel
	sub.store.Activate(movedA)
	sub.applyTaskChange(&a, &movedA)
	if n := sub.ids.Contexts(); n != 2 {
		t.Fatalf("numbering contexts = %d after one of the tasks sharing a label was relabelled, "+
			"want 2: the others' next record would repeat a sequence number", n)
	}

	// c withdrawn: b still delivers under the label.
	sub.store.Deactivate(c.XID)
	sub.applyTaskChange(&c, nil)
	if n := sub.ids.Contexts(); n != 2 {
		t.Fatalf("numbering contexts = %d after a task was withdrawn while another still delivers "+
			"under its label, want 2", n)
	}

	sub.store.Deactivate(a.XID)
	sub.applyTaskChange(&movedA, nil)
	sub.store.Deactivate(b.XID)
	sub.applyTaskChange(&b, nil)
	if n := sub.ids.Contexts(); n != 0 {
		t.Errorf("numbering contexts = %d after the last task delivering under the label was "+
			"withdrawn, want 0", n)
	}
}

// TestARecordReadBeforeATaskChangeIsNumberedAgainstTheTaskAfterIt pauses a record between the
// read of the tasks that receive it and its numbering — every caller reads them under the
// session's lock and delivers after releasing it — and changes the task in that window the way
// util does: the store first, then applyTaskChange.
//
// A withdrawal: the record must not be delivered, and must leave no numbering behind. Numbered
// from the copy read before the withdrawal, it recreated the released label's numbering at zero
// and was delivered under a warrant that had ended. A relabel: the record goes under the new
// label, and nothing is numbered under the old one.
func TestARecordReadBeforeATaskChangeIsNumberedAgainstTheTaskAfterIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(sub *subsystem, task types.InterceptTask)
		want   []types.XID
	}{
		{
			name: "a withdrawal",
			change: func(sub *subsystem, task types.InterceptTask) {
				sub.store.Deactivate(task.XID)
				sub.applyTaskChange(&task, nil)
			},
		},
		{
			name: "relabelled",
			change: func(sub *subsystem, task types.InterceptTask) {
				moved := task
				moved.ProductID = testLabel
				sub.store.Activate(moved)
				sub.applyTaskChange(&task, &moved)
			},
			want: []types.XID{testLabel},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := iriTask()
			st := store.New()
			if !st.Activate(task) {
				t.Fatal("activate")
			}
			capture := &captureSender{}
			sub := &subsystem{
				store: st, senderFor: func(string) sender { return capture },
				ids: x2x3.NewIdentity(testNEID, smfInterceptionPoint), neID: testNEID,
			}

			beforeNumbering = func() { tc.change(sub, task) }
			t.Cleanup(func() { beforeNumbering = nil })

			sub.deliverIRI([]types.InterceptTask{task}, [8]byte{1}, task.Targets, time.Now(),
				iri.SMFPDUSessionRelease{SUPI: iri.IMSI("262019876543210"), PDUSessionID: 5})

			if len(capture.pdus) != len(tc.want) {
				t.Fatalf("delivered %d records, want %d", len(capture.pdus), len(tc.want))
			}
			for i, p := range capture.pdus {
				if p.XID != parseXID(tc.want[i]) {
					t.Errorf("record %d delivered under %x, want %s", i, p.XID, tc.want[i])
				}
			}
			if n, want := sub.ids.Contexts(), len(tc.want); n != want {
				t.Errorf("numbering contexts = %d, want %d: a record numbered after its label was "+
					"released leaves numbering that no task will release", n, want)
			}
		})
	}
}

// TestAnMDF2ThatCannotBeDeliveredToIsNotUsed: the configured MDF2 serves a task that names no
// destination, so one this element cannot deliver to would let such a task be acknowledged and
// held as running while every record it produced failed. Interception still starts — a task
// naming its own destinations needs no MDF2 — the ADMF is told, and a task naming no destination
// is refused. The usable address is the control.
func TestAnMDF2ThatCannotBeDeliveredToIsNotUsed(t *testing.T) {
	for _, tc := range []struct {
		name, mdf2 string
		usable     bool
	}{
		{"a host and a port", testDestinationAddr, true},
		{"no port", "mdf.example.org", false},
		{"port zero", "192.0.2.9:0", false},
		{"no host", ":7777", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admf := newADMFStub(t)
			cert, key, ca, _ := loopbackPKI(t)
			t.Cleanup(func() { active.Store(nil) })

			if err := Init(Config{
				NEID: testNEID, X1Listen: testListenEphemeral, MDF2: tc.mdf2,
				Cert: cert, Key: key, CACert: ca,
				AdmfURL: admf.srv.URL, AdmfID: testADMFID,
			}); err != nil {
				t.Fatalf("Init: %v: an MDF2 must not stop interception for tasks that name their "+
					"own destinations", err)
			}
			sub := active.Load()
			if sub == nil {
				t.Fatal("interception did not start")
			}

			task := iriTask()
			task.Deliveries = nil
			err := sub.canApplyHere(task)
			if tc.usable {
				if err != nil {
					t.Errorf("with MDF2 %q, a task naming no destination was refused: %v", tc.mdf2, err)
				}
				return
			}
			if err == nil {
				t.Errorf("with MDF2 %q, a task naming no destination was accepted, though nothing "+
					"it produced could be delivered", tc.mdf2)
			}
			if joined := awaitReport(t, admf, "invalidConfig"); !strings.Contains(joined, "invalidConfig") {
				t.Errorf("the ADMF was not told the configured MDF2 cannot be used:\n%s", joined)
			}
		})
	}
}

// TestAnMDF3ThatCannotBeDeliveredToIsNotUsed is the content side of the test above: a configured
// MDF3 this element cannot deliver to is reported and not given to the trigger registry, so a
// task ordering content and naming no destination is refused at X1 rather than acknowledged
// and then failing at the UPF. The usable address is the control.
func TestAnMDF3ThatCannotBeDeliveredToIsNotUsed(t *testing.T) {
	for _, tc := range []struct {
		name, mdf3 string
		usable     bool
	}{
		{"a host and a port", testMDF3Addr, true},
		{"no port", "mdf3.example.org", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admf := newADMFStub(t)
			cert, key, ca, _ := loopbackPKI(t)
			t.Cleanup(func() { active.Store(nil) })

			if err := Init(Config{
				NEID: testNEID, X1Listen: testListenEphemeral, MDF2: testDestinationAddr, MDF3: tc.mdf3,
				UPFTriggers: []UPFTrigger{{NodeID: trigNodeA, X1URL: "https://192.0.2.50:8443", NEID: testUPFNEID1}},
				Cert:        cert, Key: key, CACert: ca,
				AdmfURL: admf.srv.URL, AdmfID: testADMFID,
			}); err != nil {
				t.Fatalf("Init: %v", err)
			}
			sub := active.Load()
			if sub == nil || sub.triggers == nil {
				t.Fatal("interception did not start with a trigger registry")
			}
			// The registry's keepalive and reconciliation run until stopped; left running they
			// would be found by the tests that check nothing outlives its subsystem.
			t.Cleanup(sub.triggers.Stop)

			task := iriTask()
			task.Products = []types.ProductType{types.ProductCC}
			task.Deliveries = nil
			err := sub.canApplyHere(task)
			if tc.usable {
				if err != nil {
					t.Errorf("with MDF3 %q, a content task naming no destination was refused: %v", tc.mdf3, err)
				}
				return
			}
			if err == nil {
				t.Errorf("with MDF3 %q, a content task naming no destination was accepted", tc.mdf3)
			}
			if joined := awaitReport(t, admf, "invalidConfig"); !strings.Contains(joined, "invalidConfig") {
				t.Errorf("the ADMF was not told the configured MDF3 cannot be used:\n%s", joined)
			}
		})
	}
}
