// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"maps"
	"reflect"

	"github.com/omec-project/openapi/v2/models"
)

// ChargingDataUpdate is what a decision does to the charging data in force (TS 29.512 clause
// 5.6.2.11), as the traffic control update is for traffic control data.
type ChargingDataUpdate struct {
	add, mod, del map[string]*models.ChargingData
}

func GetChargingDataUpdate(chgData, ctxtChgData map[string]*models.ChargingData) *ChargingDataUpdate {
	if len(chgData) == 0 {
		return nil
	}

	change := ChargingDataUpdate{
		add: make(map[string]*models.ChargingData),
		mod: make(map[string]*models.ChargingData),
		del: make(map[string]*models.ChargingData),
	}

	for name, pcfChg := range chgData {
		chg := models.NewChargingDataWithDefaults()
		if pcfChg != nil {
			*chg = *pcfChg
		}
		// an entry with no identifier is a deletion
		if chg.GetChgId() == "" {
			change.del[name] = chg
			continue
		}

		if ctxtChg := ctxtChgData[name]; ctxtChg == nil {
			change.add[name] = chg
		} else if !reflect.DeepEqual(*chg, *ctxtChg) {
			change.mod[name] = chg
		}
	}

	return &change
}

// GetModified returns the charging data entries the decision changes.
func (upd *ChargingDataUpdate) GetModified() map[string]*models.ChargingData {
	if upd == nil {
		return nil
	}

	return upd.mod
}

func (upd *ChargingDataUpdate) changes() bool {
	return upd != nil && len(upd.add)+len(upd.mod)+len(upd.del) > 0
}

// CommitChargingDataUpdate applies update to the committed charging data. Modified entries replace
// what was committed, as for traffic control data.
func CommitChargingDataUpdate(smCtxtPolData *SmCtxtPolicyData, update *ChargingDataUpdate) {
	if smCtxtPolData.SmCtxtChargingData.ChargingData == nil {
		smCtxtPolData.SmCtxtChargingData.ChargingData = make(map[string]*models.ChargingData)
	}
	maps.Copy(smCtxtPolData.SmCtxtChargingData.ChargingData, update.add)
	maps.Copy(smCtxtPolData.SmCtxtChargingData.ChargingData, update.mod)
	for name := range update.del {
		delete(smCtxtPolData.SmCtxtChargingData.ChargingData, name)
	}
}
