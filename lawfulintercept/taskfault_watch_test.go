// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"strings"
	"testing"
	"time"

	"github.com/omec-project/util/li/types"
)

// TestInitStartsTheTaskFaultWatcher: the task-fault watcher is the only thing that reports a
// warrant's state faults to the ADMF and retracts them (TS 103 221-1 clause 6.5.2.1). Started
// anywhere but Init, or not at all, the faults taskFaults answers would reach nobody. Driven end
// to end: a trigger a point of interception reports as not running is reported against the
// warrant it serves. The retraction needs an answer bound to the ADMF's certificate, which this plain stub
// cannot give; util's x1 tests cover it against a bound ADMF.
func TestInitStartsTheTaskFaultWatcher(t *testing.T) {
	restoreInterval, restoreStop := taskFaultInterval, taskFaultStop
	stop := make(chan struct{})
	taskFaultInterval, taskFaultStop = 50*time.Millisecond, stop
	t.Cleanup(func() { taskFaultInterval, taskFaultStop = restoreInterval, restoreStop })

	cert, key, ca := liPKI(t)
	admf := newADMFStub(t)
	poi := newFakePOI(t)
	t.Cleanup(func() { active.Store(nil) })

	if err := Init(Config{
		NEID:     testNEID,
		X1Listen: testListenEphemeral,
		MDF2:     testDestinationAddr,
		Cert:     cert, Key: key, CACert: ca,
		AdmfURL: admf.srv.URL, AdmfID: testADMFID,
		KeepaliveDisabled: true,
		UPFTriggers:       []UPFTrigger{{NodeID: trigNodeA, X1URL: poi.srv.URL, NEID: testUPFNEID1}},
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sub := active.Load()
	t.Cleanup(sub.triggers.Stop)

	t.Cleanup(func() {
		close(stop)
		sub.faultWatch.Wait()
	})
	warrant := types.InterceptTask{
		XID:      testXIDCovering,
		Products: []types.ProductType{types.ProductCC},
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
	}
	if !sub.store.Activate(warrant) {
		t.Fatal("Activate failed")
	}

	const trigger = types.XID("trigger-unhealthy")
	sub.triggers.mu.Lock()
	sub.triggers.installed[triggerKey(warrant.XID, "sess-1", trigNodeA)] = installedTrigger{
		xid: trigger, warrant: warrant.XID,
	}
	sub.triggers.mu.Unlock()
	sub.triggers.noteUnhealthy(trigger, warrant.XID, "duplicationNotProgrammed")

	awaitTaskReport(t, admf, string(warrant.XID), "NonTerminatingFault")
}

// awaitTaskReport waits for a task report of the given type naming xid to reach the ADMF.
func awaitTaskReport(t *testing.T, admf *admfStub, xid, reportType string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, body := range admf.received() {
			if strings.Contains(body, xid) && strings.Contains(body, reportType) {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("no %s report for %s reached the ADMF; received:\n%s",
		reportType, xid, strings.Join(admf.received(), "\n"))
}
