// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"time"

	"github.com/omec-project/smf/charging"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
)

// defaultRetransmissions is how many times a charging request whose outcome is unknown is retried,
// when none is configured.
const defaultRetransmissions = 2

// startCharging opens the session's converged charging, with charging on: a charging session that
// creates its charging data resource at the CHF now, before the user plane is programmed. The
// attempts of this create share one RequestTimeout, since the establishment waits for it. A create
// that fails leaves the session to be established (continue, the only failure handling this SMF
// has): its usage is still measured, and the create is tried again with its next report, or at its
// release.
func startCharging(smContext *smf_context.SMContext) {
	self := smf_context.SMF_Self()
	if self.CHF == nil {
		return
	}

	info := charging.SessionInfo{
		Snssai:       smContext.Snssai,
		Supi:         smContext.Supi,
		Dnn:          smContext.Dnn,
		RatType:      smContext.RatType,
		PDUSessionID: smContext.PDUSessionID,
	}
	if smContext.PDUAddress != nil && smContext.PDUAddress.Ip != nil {
		info.UEIPv4 = smContext.PDUAddress.Ip.String()
	}
	identity := charging.Identity{NfInstanceID: self.NfInstanceID, IPv4: self.RegisterIPv4}

	session := charging.NewSession(self.CHF, identity, info, chargingLimits(factory.SmfConfig.Configuration),
		smContext.ChargingMethods())
	smContext.ChargingSession.Store(session)

	if err := session.Create(context.Background()); err != nil {
		smContext.SubPduSessLog.Warnf("converged charging: %v; the session continues, and the create is "+
			"tried again with its next report", err)
	}
}

func chargingLimits(cfg *factory.Configuration) charging.Limits {
	c := cfg.Charging
	limits := charging.Limits{
		SessionVolume:   c.SessionVolumeLimitBytes,
		SessionTime:     time.Duration(c.SessionTimeLimitSeconds) * time.Second,
		MaxContainers:   c.MaxChargingConditionChanges,
		RequestTimeout:  time.Duration(c.RequestTimeoutSeconds) * time.Second,
		Retransmissions: defaultRetransmissions,
	}
	if c.Retransmissions != nil {
		limits.Retransmissions = *c.Retransmissions
	}
	if c.OnlineCharging != nil {
		limits.InitialVolume = c.OnlineCharging.InitialQuotaBytes
		limits.UpdateVolume = c.OnlineCharging.UpdateQuotaBytes
	}
	return limits
}

// ReportUsage hands the usage the SMF accepted from the UPF to the session's charging. It is the
// context's UsageSink.
func ReportUsage(smContext *smf_context.SMContext, reports []smf_context.UsageReport) {
	if session := smContext.ChargingSession.Load(); session != nil {
		session.Report(reports)
	}
}

// reportRemovedRatingGroups reports at once the last usage of the rating groups whose URRs a
// modification removed: the end of a rating group's last service data flow is an immediate trigger
// (TS 32.255 Table 5.2.1.4.1). That usage came in the modification response, or the UPF sends it
// later in a Session Report Request.
func reportRemovedRatingGroups(smContext *smf_context.SMContext, removed []*smf_context.URR) {
	if len(removed) == 0 {
		return
	}
	session := smContext.ChargingSession.Load()
	if session == nil {
		return
	}
	ratingGroups := make([]uint32, 0, len(removed))
	for _, urr := range removed {
		ratingGroups = append(ratingGroups, urr.RatingGroup)
	}
	session.ReportRemoved(ratingGroups)
}
