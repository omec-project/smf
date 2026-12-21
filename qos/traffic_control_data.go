// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"

	"github.com/omec-project/openapi/v2/models"
)

type TrafficControlUpdate struct {
	add, mod, del map[string]*models.TrafficControlData
}

func GetTrafficControlUpdate(tcData map[string]*models.TrafficControlData, ctxtTcData map[string]*models.TrafficControlData) *TrafficControlUpdate {
	if len(tcData) == 0 {
		return nil
	}

	change := TrafficControlUpdate{
		add: make(map[string]*models.TrafficControlData),
		mod: make(map[string]*models.TrafficControlData),
		del: make(map[string]*models.TrafficControlData),
	}

	// Compare against Ctxt rules to get added or modified rules
	for name, pcfTc := range tcData {
		tc := models.NewTrafficControlDataWithDefaults()
		if pcfTc != nil {
			*tc = *pcfTc
		}
		// an entry with no identifier is a deletion
		if tc.GetTcId() == "" {
			change.del[name] = tc
			continue
		}

		// match against SM ctxt Rules for add/mod
		if ctxtTc := ctxtTcData[name]; ctxtTc == nil {
			change.add[name] = tc
		} else if GetTCDataChanges(tc, ctxtTc) {
			change.mod[name] = tc
		}
	}

	return &change
}

// GetModified returns the traffic control entries the decision changes.
func (upd *TrafficControlUpdate) GetModified() map[string]*models.TrafficControlData {
	if upd == nil {
		return nil
	}

	return upd.mod
}

func CommitTrafficControlUpdate(smCtxtPolData *SmCtxtPolicyData, update *TrafficControlUpdate) {
	// Iterate through Add/Mod/Del TC

	// Add new tc
	if len(update.add) > 0 {
		maps.Copy(smCtxtPolData.SmCtxtTCData.TrafficControlData, update.add)
	}

	// Modified entries replace what was committed, for the reason CommitQosFlowDescUpdate gives.
	maps.Copy(smCtxtPolData.SmCtxtTCData.TrafficControlData, update.mod)

	// Del Rules
	if len(update.del) > 0 {
		for name := range update.del {
			delete(smCtxtPolData.SmCtxtTCData.TrafficControlData, name)
		}
	}
}

func GetTCDataChanges(pcfTc, ctxtTc *models.TrafficControlData) bool {
	if pcfTc == nil || ctxtTc == nil {
		return true
	}

	// By value, for the reason GetQosDataChanges gives: compared by pointer, every entry of a decoded
	// decision read as modified.
	if pcfTc.GetTcId() != ctxtTc.GetTcId() ||
		!sameValue(pcfTc.FlowStatus, ctxtTc.FlowStatus) ||
		// muteNotif defaults to false (TS 29.512 clause 5.6.2.10).
		pcfTc.GetMuteNotif() != ctxtTc.GetMuteNotif() ||
		!sameNullable(pcfTc.TrafficSteeringPolIdDl, ctxtTc.TrafficSteeringPolIdDl) ||
		!sameNullable(pcfTc.TrafficSteeringPolIdUl, ctxtTc.TrafficSteeringPolIdUl) {
		return true
	}

	if !compareRedirectInfo(pcfTc.RedirectInfo, ctxtTc.RedirectInfo) {
		return true
	}

	if !compareRouteToLocations(pcfTc.GetRouteToLocs(), ctxtTc.GetRouteToLocs()) {
		return true
	}

	if !compareUpPathChgEvent(pcfTc.UpPathChgEvent.Get(), ctxtTc.UpPathChgEvent.Get()) {
		return true
	}

	return false
}

func compareRedirectInfo(a, b *models.RedirectInformation) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	return sameValue(a.RedirectEnabled, b.RedirectEnabled) &&
		sameValue(a.RedirectAddressType, b.RedirectAddressType) &&
		sameValue(a.RedirectServerAddress, b.RedirectServerAddress)
}

func compareRouteToLocations(a, b []models.RouteToLocation) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i].GetDnai() != b[i].GetDnai() ||
			!sameNullable(a[i].RouteProfId, b[i].RouteProfId) ||
			!compareRouteInformation(a[i].RouteInfo.Get(), b[i].RouteInfo.Get()) {
			return false
		}
	}
	return true
}

func compareRouteInformation(a, b *models.RouteInformation) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	return sameValue(a.Ipv4Addr, b.Ipv4Addr) &&
		sameValue(a.Ipv6Addr, b.Ipv6Addr) &&
		a.GetPortNumber() == b.GetPortNumber()
}

func compareUpPathChgEvent(a, b *models.UpPathChgEvent) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.GetNotificationUri() == b.GetNotificationUri() &&
		a.GetNotifCorreId() == b.GetNotifCorreId() &&
		a.GetDnaiChgType() == b.GetDnaiChgType()
}
