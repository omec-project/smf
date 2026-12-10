// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"testing"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/adapter"
)

// The adapter's twin of the native handler's TestANativeAssociationLossIsReportedToLIOnce.
func TestAnAdapterAssociationLossIsReportedToLIOnce(t *testing.T) {
	var told int
	prev := adapter.POIRestarted
	adapter.POIRestarted = func(context.NodeID) { told++ }
	t.Cleanup(func() { adapter.POIRestarted = prev })

	nodeID := context.NewNodeID("127.0.0.92")
	upf := context.NewUPF(nodeID, nil)
	t.Cleanup(func() { context.RemoveUPFNodeByNodeID(*nodeID) })
	upf.UPFStatus = context.AssociatedSetUpSuccess

	for range 3 {
		adapter.SetUpfInactive(*nodeID)
	}

	if told != 1 {
		t.Errorf("LI was told of one association loss %d times, want once", told)
	}
	if upf.UPFStatus != context.NotAssociated {
		t.Errorf("UPFStatus = %v after the loss, want NotAssociated", upf.UPFStatus)
	}
}
