// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"maps"
	"slices"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/pfcp/message"
)

// n9Update is the FARs of one UPF that forward to another UPF of the session, to be updated there.
type n9Update struct {
	nodeID context.NodeID
	port   uint16
	fars   []*context.FAR
}

// collectN9Updates points the FARs between the UPFs of the paths at the F-TEIDs those UPFs have
// assigned (see context.DataPath.RefreshN9FARs), and returns the installed ones it changed by the
// PFCP context key of their UPF. The caller holds SMLock.
func collectN9Updates(smContext *context.SMContext, paths []*context.DataPath) map[string]*n9Update {
	updates := make(map[string]*n9Update)
	for _, path := range paths {
		for node, fars := range path.RefreshN9FARs() {
			key, ok := smContext.PFCPContextKeyForNode(node.UPF.NodeID)
			if !ok {
				key = node.GetNodeIP()
			}
			update := updates[key]
			if update == nil {
				update = &n9Update{nodeID: node.UPF.NodeID, port: node.UPF.PFCPPort()}
				updates[key] = update
			}
			update.fars = append(update.fars, fars...)
		}
	}
	return updates
}

// activatedPaths returns the session's activated data paths, in path ID order.
func activatedPaths(pool context.DataPathPool) []*context.DataPath {
	var paths []*context.DataPath
	for _, id := range slices.Sorted(maps.Keys(pool)) {
		if path := pool[id]; path != nil && path.Activated {
			paths = append(paths, path)
		}
	}
	return paths
}

// UpdateN9FARs completes the establishment of a session whose paths cross more than one UPF. Each
// UPF chooses the F-TEIDs of its end of the GTP-U tunnels between them (TS 29.244 clause 5.5.3) and
// returns them in its establishment response, so the FAR forwarding to that end went out to the
// UPF before it naming a TEID of 0. Once every response is in, the create calls this to update
// those FARs on their UPFs, one UPF at a time, before the session is reported established: until
// then the uplink and downlink between the UPFs go nowhere.
//
// A session whose paths have a single UPF has no such FAR, and nothing is sent. It returns an error
// when an update could not be sent or was not accepted. The caller holds neither SMLock nor the
// transaction's lock, and nothing else is in flight for the session: it is create-pending.
func UpdateN9FARs(smContext *context.SMContext) error {
	smContext.SMLock.Lock()
	var updates map[string]*n9Update
	if smContext.Tunnel != nil {
		updates = collectN9Updates(smContext, activatedPaths(smContext.Tunnel.DataPathPool))
	}
	smContext.SMLock.Unlock()
	if len(updates) == 0 {
		return nil
	}

	// The modification response handlers answer the channel while this is set, the session being
	// create-pending rather than in SmStatePfcpModify.
	smContext.N9UpdateOwed.Store(true)
	defer smContext.N9UpdateOwed.Store(false)

	for _, key := range slices.Sorted(maps.Keys(updates)) {
		update := updates[key]
		smContext.ResetPendingUPF(context.PendingUPF{key: true})
		smContext.SubPfcpLog.Infof("updating %d FAR(s) on UPF[%s] to forward to the F-TEIDs the session's other UPFs assigned",
			len(update.fars), key)
		if err := message.SendAwaitedPfcpSessionModificationRequest(
			update.nodeID, smContext, nil, update.fars, nil, nil, nil, nil, nil, update.port); err != nil {
			smContext.ResetPendingUPF(nil)
			return fmt.Errorf("sending the update of the FARs between the session's UPFs to UPF[%s]: %w", key, err)
		}
		if status := <-smContext.SBIPFCPCommunicationChan; status != context.SessionUpdateSuccess {
			return fmt.Errorf("UPF[%s] did not accept the update of the FARs between the session's UPFs: %v", key, status)
		}
	}
	return nil
}
