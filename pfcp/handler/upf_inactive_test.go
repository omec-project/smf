// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package handler_test

import (
	"testing"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/handler"
)

// Every establishment in flight when a UPF's association went is answered with No Established
// PFCP Association, and only the first answer is the loss: Lawful Interception is told once.
// Told on each, it discarded whatever the keepalive round had re-installed at the POI meanwhile
// and started its reconciliation over.
func TestANativeAssociationLossIsReportedToLIOnce(t *testing.T) {
	var told int
	prev := handler.POIRestarted
	handler.POIRestarted = func(context.NodeID) { told++ }
	t.Cleanup(func() { handler.POIRestarted = prev })

	nodeID := context.NewNodeID("127.0.0.91")
	upf := context.NewUPF(nodeID, nil)
	t.Cleanup(func() { context.RemoveUPFNodeByNodeID(*nodeID) })
	upf.UPFStatus = context.AssociatedSetUpSuccess

	for range 3 {
		handler.SetUpfInactive(*nodeID, "SessionEstablishmentResponse")
	}

	if told != 1 {
		t.Errorf("LI was told of one association loss %d times, want once", told)
	}
	if upf.UPFStatus != context.NotAssociated {
		t.Errorf("UPFStatus = %v after the loss, want NotAssociated", upf.UPFStatus)
	}
}
