// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"fmt"
	"testing"

	"github.com/omec-project/util/li/store"
	"github.com/omec-project/util/li/types"
)

// ActivateForTest installs a subsystem whose store holds task, for a test outside this package,
// and returns the X1 activation of task: the scan of live sessions reportStartOfInterception runs,
// waited for.
func ActivateForTest(t *testing.T, task types.InterceptTask) (activate func()) {
	t.Helper()
	st := store.New()
	if !st.Activate(task) {
		t.Fatalf("failed to activate test task %+v", task)
	}
	sub := &subsystem{store: st}
	active.Store(sub)
	t.Cleanup(func() { active.Store(nil) })

	return func() {
		sub.reportStartOfInterception(task, nil)
		sub.scans.Wait()
	}
}

// TriggeringForTest installs a subsystem whose store holds a CC warrant for SUPI 262019876543210
// and which triggers a fake POI at each of nodes, for a test outside this package, and returns
// the number of ActivateTaskRequests the POI at a node has received.
func TriggeringForTest(t *testing.T, nodes ...string) (activations func(node string) int) {
	t.Helper()
	pois := make(map[string]*fakePOI, len(nodes))
	cfg := Config{NEID: testNEID, MDF3: testMDF3Addr}
	for i, node := range nodes {
		pois[node] = newFakePOI(t)
		cfg.UPFTriggers = append(cfg.UPFTriggers,
			UPFTrigger{NodeID: node, X1URL: pois[node].srv.URL, NEID: fmt.Sprintf("upf-%d", i)})
	}
	sub := &subsystem{neID: testNEID, triggers: mustRegistry(cfg), store: store.New()}
	if !sub.store.Activate(types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}) {
		t.Fatal("failed to activate the warrant")
	}
	active.Store(sub)
	t.Cleanup(func() { active.Store(nil) })

	return func(node string) int { return pois[node].countMessages("ActivateTaskRequest") }
}
