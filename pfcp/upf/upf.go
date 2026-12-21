// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package upf

import (
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/lawfulintercept"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/pfcp/message"
)

const (
	maxHeartbeatRetry        = 3  // sec
	maxHeartbeatInterval     = 10 // sec
	maxUpfProbeRetryInterval = 10 // sec
	// associationSetupTimeout bounds how long a UPF may sit in AssociatedSettingUp: neither
	// this loop nor the heartbeat loop acts on that state, so a lost or delayed Association
	// Setup Response would otherwise strand the UPF there forever.
	associationSetupTimeout = 20 * time.Second
)

func InitPfcpHeartbeatRequest() {
	// Iterate through all UPFs and send heartbeat to active UPFs
	for {
		time.Sleep(maxHeartbeatInterval * time.Second)
		heartbeatAll()
	}
}

// heartbeatAll is one round of the heartbeat loop. It covers every UPF the SMF holds a record
// for, not only the configured ones: TS 29.244 clause 5.8.2 has the CP function check a UP
// function's responsiveness for as long as their association is established, and leaving the
// configuration does not end the association. A UPF that hears nothing from the SMF drops the
// association after its own read timeout, together with every session on it, so going quiet
// while the configuration is empty, or omits the UPF, loses state it may be about to use again.
// heartbeatUpf skips records that are not associated.
func heartbeatAll() {
	for _, upf := range context.RegisteredUPFs() {
		heartbeatUpf(upf)
	}
}

// heartbeatUpf is one heartbeat for one user plane, split out of the loop as probeUpf is so that
// what it counts can be tested.
func heartbeatUpf(upf *context.UPF) {
	upf.UpfLock.Lock()
	defer upf.UpfLock.Unlock()

	if (upf.UPFStatus == context.AssociatedSetUpSuccess) && upf.NHeartBeat < maxHeartbeatRetry {
		err := message.SendHeartbeatRequest(upf.NodeID, upf.Port) // needs lock in sync rsp(adapter mode)
		if err != nil {
			logger.PfcpLog.Errorf("send pfcp heartbeat request failed: %v for UPF[%v, %v]: ", err, upf.NodeID, upf.NodeID.ResolveNodeIdToIp())
		}

		// Counted whether or not the send succeeded. NHeartBeat is the number of heartbeats this
		// user plane has not answered -- each response resets it -- and a heartbeat that could not
		// be delivered is one it has not answered. Counting only successful sends meant a user
		// plane behind an adapter that was down, or refusing, never reached the limit, and was
		// never declared lost however long it stayed unreachable.
		upf.NHeartBeat++
	} else if upf.NHeartBeat == maxHeartbeatRetry {
		// No N4 "Out/Failure" is counted here: this branch sends nothing, and each heartbeat that
		// actually failed to send -- synchronously (reportSendFailure) or asynchronously (the
		// startTxLifeCycle fallback) -- is already counted once by the layer that sent it. Counting
		// again here, for a send that did not happen, recorded one more failure than there were
		// heartbeats. The UPF is still declared lost; that transition is an association-state change,
		// not a send, so it is logged rather than booked against the send-failure metric.
		logger.PfcpLog.Errorf("pfcp heartbeat failure for UPF: [%v]", upf.NodeID)
		// This branch is taken on every heartbeat interval until the UPF answers again, and only
		// the first is the loss: the heartbeats that reached the limit were sent while it was
		// associated.
		lost := upf.UPFStatus == context.AssociatedSetUpSuccess
		upf.UPFStatus = context.NotAssociated

		// Lawful Interception: this UPF has stopped answering, so what it holds is
		// no longer knowable — and the claims this element keeps for it are worse
		// than useless. They make `plan` skip every triple as already claimed, so
		// nothing re-installs when the UPF comes back, and they keep
		// `keepaliveDue` true, so this element goes on telling a POI it may not be
		// reaching that its triggering function is present — which is precisely
		// what disables that POI's own fail-safe.
		//
		// Discarding them is the same conclusion the heartbeat mismatch and the
		// re-association paths reach, by the route that reaches it first: a claim
		// that cannot be true must not be treated as one.
		//
		// Once per loss. Repeated on every interval, it discarded the triggers each
		// keepalive round had just re-installed at a POI whose X1 still answered (an
		// adapter outage stops PFCP only), so every intercepted session there lost its
		// content for a moment once a minute, with a restart reported each time.
		if lost {
			poiRestarted(upf.NodeID)
		}
	}
}

// poiRestarted is lawfulintercept.POIRestarted, held here so a test can count the calls.
var poiRestarted = lawfulintercept.POIRestarted

func ProbeInactiveUpfs() {
	// Iterate through all UPFs and send PFCP request to inactive UPFs
	for {
		time.Sleep(maxUpfProbeRetryInterval * time.Second)
		upfs := context.SMF_Self().UserPlaneInformation
		if upfs == nil {
			continue
		}
		for _, upf := range upfs.UPFs {
			probeUpf(upf)
		}
	}
}

// probeUpf resets a UPF stuck in AssociatedSettingUp past associationSetupTimeout, then (re)sends
// the PFCP Association Setup Request for any UPF that is still not associated. On a successful
// send it marks the UPF AssociatedSettingUp with a fresh AssociationSetupSentAt, so a retry issued
// from here is covered by the same timeout as one issued from service.Start, instead of relying on
// the next probe interval to notice a send that never got a response.
func probeUpf(upNode *context.UPNode) {
	upNode.UPF.UpfLock.Lock()
	defer upNode.UPF.UpfLock.Unlock()

	if upNode.UPF.UPFStatus == context.AssociatedSettingUp &&
		time.Since(upNode.UPF.AssociationSetupSentAt) > associationSetupTimeout {
		logger.PfcpLog.Warnf("pfcp association setup response never arrived for UPF[%v]; retrying", upNode.NodeID)
		upNode.UPF.UPFStatus = context.NotAssociated
	}
	if upNode.UPF.UPFStatus == context.NotAssociated {
		if err := message.SendPfcpAssociationSetupRequest(upNode.NodeID, upNode.Port); err != nil {
			logger.PfcpLog.Errorf("send pfcp association setup request failed: %v ", err)
			return
		}
		upNode.UPF.UPFStatus = context.AssociatedSettingUp
		upNode.UPF.AssociationSetupSentAt = time.Now()
	}
}
