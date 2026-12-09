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

// startCharging opens the session's converged charging, with charging on: a charging session whose
// charging data resource the CHF is asked to create now, on a goroutine of its own. The
// establishment does not wait for it: the caller holds the session's lock, and a CHF or NRF that
// does not answer would hold every establishment for the create's RequestTimeout. Usage reported
// before the resource exists waits for it, and a release waits for the create. The UE's address is
// left out of the create when a UPF chooses it and the UPF's has not arrived by then: the SMF's is
// provisional, and goes back to the pool once the UPF's replaces it, which the session then takes up
// (SMContext.AdoptUEAddress). A create that fails leaves the session as it is (continue, the only
// failure handling this SMF has): its usage is still measured, and the create is tried again with
// its next report, or at its release.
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
	if smContext.PDUAddress != nil && smContext.PDUAddress.Ip != nil && !smContext.UEAddressChosenByUPF() {
		info.UEIPv4 = smContext.PDUAddress.Ip.String()
	}
	identity := charging.Identity{NfInstanceID: self.NfInstanceID, IPv4: self.RegisterIPv4}

	session := charging.NewSession(self.CHF, identity, info, chargingLimits(factory.SmfConfig.Configuration),
		smContext.ChargingMethods())
	smContext.ChargingSession.Store(session)

	go func() {
		if err := session.Create(context.Background()); err != nil {
			smContext.SubPduSessLog.Warnf("converged charging: %v; the session continues, and the create is "+
				"tried again with its next report", err)
		}
	}()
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

// reportRemovedRatingGroups records the URRs a modification removes, so that the last usage of
// their rating groups is reported at once when it arrives: the end of a rating group's last service
// data flow is an immediate trigger (TS 32.255 Table 5.2.1.4.1). That usage comes in the modification
// response, or the UPF sends it later in a Session Report Request. Called before the modification is
// sent, so that an update the response's usage starts -- a session limit it reaches, an immediate
// report beside it -- asks no units for them; takeBackRemovedRatingGroups undoes it if the
// modification fails.
func reportRemovedRatingGroups(smContext *smf_context.SMContext, removed []*smf_context.URR) {
	if session := smContext.ChargingSession.Load(); session != nil && len(removed) > 0 {
		session.ReportRemoved(removedURRs(removed))
	}
}

// takeBackRemovedRatingGroups undoes reportRemovedRatingGroups for a modification that failed.
func takeBackRemovedRatingGroups(smContext *smf_context.SMContext, removed []*smf_context.URR) {
	if session := smContext.ChargingSession.Load(); session != nil && len(removed) > 0 {
		session.TakeBackRemoved(removedURRs(removed))
	}
}

func removedURRs(urrs []*smf_context.URR) []charging.RemovedURR {
	removed := make([]charging.RemovedURR, 0, len(urrs))
	for _, urr := range urrs {
		removed = append(removed, charging.RemovedURR{RatingGroup: urr.RatingGroup, URRID: urr.URRID})
	}
	return removed
}
