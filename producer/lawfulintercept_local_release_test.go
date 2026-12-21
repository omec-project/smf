// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"testing"
	"time"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/transaction"
)

// liTeardown records the teardown hooks and whether the session still had its user plane when
// its release was reported.
type liTeardown struct {
	released, untasked int
	userPlaneAtReport  bool
}

func captureLITeardown(t *testing.T) *liTeardown {
	t.Helper()
	c := &liTeardown{}
	release, untrigger := liReportRelease, liUntriggerCC
	liReportRelease = func(sc *smf_context.SMContext) {
		c.released++
		c.userPlaneAtReport = sc.Tunnel != nil
	}
	liUntriggerCC = func(*smf_context.SMContext) { c.untasked++ }
	t.Cleanup(func() { liReportRelease, liUntriggerCC = release, untrigger })

	return c
}

func (c *liTeardown) check(t *testing.T) {
	t.Helper()
	if c.released != 1 || c.untasked != 1 {
		t.Fatalf("release reported %d time(s), triggers withdrawn %d time(s); want each once", c.released, c.untasked)
	}
	if !c.userPlaneAtReport {
		t.Error("the release was reported after the user plane was released")
	}
}

// Every way upstream ends a session locally reports its release to Lawful Interception and
// withdraws its triggers once, before the user plane goes. A trigger left installed keeps this
// element's keepalives to the POI flowing, which is what stops the POI's fail-safe from reclaiming
// it, so a path that misses the withdrawal leaves interception running for a session that is gone.
func TestALocalReleaseIsReportedBeforeTheUserPlaneGoes(t *testing.T) {
	t.Run("a 5GSM STATUS saying the UE has no such session", func(t *testing.T) {
		smContext, _, _ := statusSession(t)
		li := captureLITeardown(t)

		sendStatus(t, smContext, uint8(smContext.PDUSessionID), smf_context.PTI, nasMessage.Cause5GSMInvalidPDUSessionIdentity)

		if smf_context.GetSMContext(smContext.Ref) != nil {
			t.Fatal("precondition: the status did not release the session")
		}
		li.check(t)
	})

	t.Run("T3592's last expiry", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		smContext := releasingSession(t)
		original := terminatePolicyAssociation
		t.Cleanup(func() { terminatePolicyAssociation = original })
		terminatePolicyAssociation = func(*smf_context.SMContext, *models.ReleaseSmContextRequest) {}
		smContext.SMLock.Lock()
		beginReleaseLocked(smContext, t3592TestPti)
		startT3592Locked(smContext)
		timer := smContext.T3592
		smContext.SMLock.Unlock()
		li := captureLITeardown(t)

		abortReleaseIfCurrent(smContext, timer)

		if smf_context.GetSMContext(smContext.Ref) != nil {
			t.Fatal("precondition: the abort did not release the session")
		}
		li.check(t)
	})

	t.Run("T3592's last expiry for a replaced session", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		const supi, pduSessionID = "imsi-208930000000595", 10
		original := smf_context.NewSMContext(supi, pduSessionID)
		smContext := readBack(t, original)
		smf_context.RemoveSMContext(original.Ref)
		smf_context.StoreSmContextPool(smContext)
		t.Cleanup(func() { smf_context.RemoveSMContext(smContext.Ref) })
		replacement := smf_context.NewSMContext(supi, pduSessionID)
		t.Cleanup(func() { smf_context.RemoveSMContext(replacement.Ref) })
		smContext.Tunnel = &smf_context.UPTunnel{DataPathPool: smf_context.DataPathPool{}}
		smContext.SMLock.Lock()
		beginReleaseLocked(smContext, t3592TestPti)
		startT3592Locked(smContext)
		timer := smContext.T3592
		smContext.SMLock.Unlock()
		li := captureLITeardown(t)

		abortReleaseIfCurrent(smContext, timer)

		if !smContext.SupersededByAnother() {
			t.Fatal("precondition: the session was not taken as replaced")
		}
		li.check(t)
	})

	t.Run("T3592's last expiry for a release another instance completed", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		smContext := releasingSession(t)
		original := completedElsewhere
		t.Cleanup(func() { completedElsewhere = original })
		completedElsewhere = func(*smf_context.SMContext) bool { return true }
		smContext.SMLock.Lock()
		beginReleaseLocked(smContext, t3592TestPti)
		startT3592Locked(smContext)
		timer := smContext.T3592
		smContext.SMLock.Unlock()
		li := captureLITeardown(t)

		abortReleaseIfCurrent(smContext, timer)

		if smf_context.GetSMContext(smContext.Ref) != nil {
			t.Fatal("precondition: the abort did not drop the session")
		}
		// The release is the completing instance's to report; this instance's triggers are its own.
		if li.released != 0 || li.untasked != 1 {
			t.Errorf("release reported %d time(s), triggers withdrawn %d time(s); want 0 and 1", li.released, li.untasked)
		}
	})

	t.Run("the Release Complete of a Command answering a failed modification", func(t *testing.T) {
		withT3592Config(t, &factory.TimerValue{ExpireTime: time.Hour})
		smContext := sessionWhoseModificationEnds(t, modificationOutcomes[0])
		smContext.PDUAddress.UpfProvided = true
		request := models.UpdateSmContextRequest{}
		data := models.NewSmContextUpdateData()
		data.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
		request.SetJsonData(*data)
		if err := HandlePDUSessionSMContextUpdate(&transaction.Transaction{Req: request, Ctxt: smContext}); err != nil {
			t.Fatalf("the update was not answered: %v", err)
		}
		if smContext.Tunnel == nil {
			t.Fatal("precondition: the failed modification should have left the tunnel")
		}
		li := captureLITeardown(t)

		sendN1(t, smContext, encodeReleaseComplete(t, uint8(smContext.PDUSessionID), smf_context.PTI))

		if smf_context.GetSMContext(smContext.Ref) != nil {
			t.Fatal("precondition: the Release Complete did not release the session")
		}
		li.check(t)
	})
}
