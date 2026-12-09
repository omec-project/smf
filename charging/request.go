// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package charging

import (
	"time"

	"github.com/omec-project/openapi/v2/models"
)

// SessionInfo identifies the PDU session a charging session charges (TS 32.255 clause 6.2).
type SessionInfo struct {
	Snssai       *models.Snssai
	Supi         string
	Dnn          string
	UEIPv4       string
	RatType      models.RatType
	PDUSessionID int32
}

// Identity is the SMF as the CHF is told it, in nfConsumerIdentification.
type Identity struct {
	// NfInstanceID is the SMF's NF instance ID, its nFName (TS 32.291 clause 6.1.6.2.1.4).
	NfInstanceID string
	IPv4         string
}

// container is a closed used-unit container waiting for the request that reports it.
type container struct {
	ratingGroup uint32
	unit        models.UsedUnitContainer
}

// newContainer closes report into a used-unit container numbered seq (TS 32.291 Table
// 6.1.6.2.1.10-1), with the quota-management indicator of its rating group's charging method and
// the trigger that closed it.
func newContainer(report UsageReport, seq int32, online bool) container {
	unit := models.NewUsedUnitContainer(seq)
	unit.SetUplinkVolume(report.UplinkVolume)
	unit.SetDownlinkVolume(report.DownlinkVolume)
	unit.SetTotalVolume(report.TotalVolume)
	unit.SetTime(int32(min(report.Duration, uint32(1<<31-1))))
	if online {
		unit.SetQuotaManagementIndicator(models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING)
	} else {
		unit.SetQuotaManagementIndicator(models.QUOTAMANAGEMENTINDICATOR_OFFLINE_CHARGING)
	}
	if trigger, ok := containerTrigger(report.Triggers, online); ok {
		unit.SetTriggers([]models.Trigger{trigger})
	}
	if !report.EndTime.IsZero() {
		unit.SetTriggerTimestamp(report.EndTime.UTC())
	}
	if !report.StartTime.IsZero() || !report.EndTime.IsZero() {
		usage := models.NewPDUContainerInformation()
		if !report.StartTime.IsZero() {
			usage.SetTimeofFirstUsage(report.StartTime.UTC())
		}
		if !report.EndTime.IsZero() {
			usage.SetTimeofLastUsage(report.EndTime.UTC())
		}
		unit.SetPDUContainerInformation(*usage)
	}
	return container{ratingGroup: report.RatingGroup, unit: *unit}
}

// containerTrigger is the trigger that closed a container, from the reason the UPF gave for the
// report (TS 32.255 Table 5.2.1.4.1, TS 32.291 clause 6.1.6.3.6). An online rating group's
// thresholds and quotas are quota management, reported at once; an offline one's thresholds are its
// data volume and time limits, whose default category is deferred. A URR's last report
// -- its removal, or the session's end -- closes it for good.
func containerTrigger(triggers UsageReportTriggers, online bool) (models.Trigger, bool) {
	immediate, deferred := models.TRIGGERCATEGORY_IMMEDIATE_REPORT, models.TRIGGERCATEGORY_DEFERRED_REPORT
	var typ models.TriggerType
	category := immediate
	switch {
	case triggers.Termination:
		typ = models.TRIGGERTYPE_FINAL
	case online && (triggers.VolumeQuota || triggers.TimeQuota):
		typ = models.TRIGGERTYPE_QUOTA_EXHAUSTED
	case online && (triggers.VolumeThreshold || triggers.TimeThreshold):
		typ = models.TRIGGERTYPE_QUOTA_THRESHOLD
	case online && triggers.QuotaHoldingTime:
		typ = models.TRIGGERTYPE_QHT
	case online && triggers.QuotaValidity:
		typ = models.TRIGGERTYPE_VALIDITY_TIME
	case triggers.VolumeThreshold:
		typ, category = models.TRIGGERTYPE_VOLUME_LIMIT, deferred
	case triggers.TimeThreshold || triggers.Periodic:
		typ, category = models.TRIGGERTYPE_TIME_LIMIT, deferred
	default:
		return models.Trigger{}, false
	}
	trigger := models.NewTrigger(category)
	trigger.SetTriggerType(typ)
	return *trigger, true
}

// immediateTrigger is a request-level trigger of the immediate category.
func immediateTrigger(typ models.TriggerType) models.Trigger {
	trigger := models.NewTrigger(models.TRIGGERCATEGORY_IMMEDIATE_REPORT)
	trigger.SetTriggerType(typ)
	return *trigger
}

// buildRequest builds a Charging Data Request numbered seq for the session (TS 32.291 clause
// 6.1.6.2.1.1, TS 32.255 clause 6.2). Each rating group in requested gets a requested unit of volume
// octets, or an empty one for the CHF to size; each container reports under its rating group, in
// the order given.
func buildRequest(identity Identity, info SessionInfo, seq int32, now time.Time,
	requested []uint32, volume uint64, containers []container, triggers []models.Trigger,
) *models.ChargingDataRequest {
	nf := models.NewNFIdentification(models.NODEFUNCTIONALITY_SMF)
	if identity.NfInstanceID != "" {
		nf.SetNFName(identity.NfInstanceID)
	}
	if identity.IPv4 != "" {
		nf.SetNFIPv4Address(identity.IPv4)
	}

	request := models.NewChargingDataRequest(*nf, now.UTC(), seq)
	request.SetSubscriberIdentifier(info.Supi)

	pdu := models.NewPDUSessionInformationChf(info.PDUSessionID, info.Dnn)
	if info.Snssai != nil {
		pdu.SetNetworkSlicingInfo(*models.NewNetworkSlicingInfo(*info.Snssai))
	}
	if info.RatType != "" {
		pdu.SetRatType(info.RatType)
	}
	if info.UEIPv4 != "" {
		address := models.NewPDUAddress()
		address.SetPduIPv4Address(info.UEIPv4)
		pdu.SetPduAddress(*address)
	}
	chargingInfo := models.NewPDUSessionChargingInformation()
	chargingInfo.SetPduSessionInformation(*pdu)
	request.SetPDUSessionChargingInformation(*chargingInfo)

	usage := make([]models.MultipleUnitUsage, 0, len(requested)+len(containers))
	index := make(map[uint32]int)
	entry := func(ratingGroup uint32) *models.MultipleUnitUsage {
		if i, ok := index[ratingGroup]; ok {
			return &usage[i]
		}
		index[ratingGroup] = len(usage)
		usage = append(usage, *models.NewMultipleUnitUsage(int32(ratingGroup)))
		return &usage[len(usage)-1]
	}
	for _, ratingGroup := range requested {
		unit := models.NewRequestedUnit()
		if volume > 0 {
			unit.SetTotalVolume(volume)
		}
		entry(ratingGroup).SetRequestedUnit(*unit)
	}
	for _, c := range containers {
		e := entry(c.ratingGroup)
		e.SetUsedUnitContainer(append(e.GetUsedUnitContainer(), c.unit))
	}
	if len(usage) > 0 {
		request.SetMultipleUnitUsage(usage)
	}
	if len(triggers) > 0 {
		request.SetTriggers(triggers)
	}
	return request
}
