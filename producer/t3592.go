// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/util"
)

// errReleaseSuperseded reports a T3592 retransmission that was not sent because the release it
// belonged to had already ended.
var errReleaseSuperseded = errors.New("the release this command belongs to has already ended")

// retransmitReleaseCommand is the send a T3592 expiry makes, replaceable so a test can see the
// retransmission without an AMF.
var retransmitReleaseCommand = sendReleaseCommandRetransmission

// t3592Config is the configured T3592 block, or nil when there is no configuration at all.
func t3592Config() *factory.TimerValue {
	if factory.SmfConfig.Configuration == nil {
		return nil
	}
	return factory.SmfConfig.Configuration.T3592
}

// beginReleaseLocked records that a PDU SESSION RELEASE COMMAND carrying pti is on its way to the UE,
// whether or not T3592 is then armed for it. It reports false, and changes nothing, when a release is
// already pending: a second Command for the same session is a copy of the first, and must neither
// replace its PTI nor give it a fresh retry budget. The caller holds SMLock.
//
// A network-requested modification in progress ends here, without the revert an abandonment would
// schedule: the user plane is going. Left running, T3591 would retransmit a Modification Command
// during the teardown, and its last expiry would revert the user plane and put the session back in
// SmStateActive after the tunnel has gone. Every other mark of the modification goes with it, so
// that a late answer finds nothing to act on: a radio answer finds RanAnswerPending clear and starts
// no revert or correction, and a Modification Complete finds no staged update to commit. Decisions
// held behind it go too: there is no session left to apply them to. The PCF is not told of the
// discarded updates; its association is about to be terminated.
func beginReleaseLocked(smContext *smfContext.SMContext, pti uint8) bool {
	if smContext.NwReleasePending {
		return false
	}
	smContext.NwReleasePending = true
	smContext.ReleasePti = pti
	smContext.ReleaseOwner = releaseOwnerID()
	smContext.StopT3591()
	smContext.NwModificationUnsent = false
	smContext.RanAnswerPending = false
	smContext.Realign = nil
	smContext.CommittedBeforeRanAnswer = nil
	smContext.SmPolicyUpdates = nil
	smContext.DeferredPolicyDecisions = nil

	// Stored now, ahead of the Command and the user plane's deletion, through the writer that orders
	// every write of the session: stored only when the transaction ends, after both, a restart in
	// between would restore the session as one not being released, and its Release Complete would be
	// ignored.
	err := storeReleaseLocked(smContext)
	if err != nil {
		smContext.SubPduSessLog.Warnf("the release could not be stored before its Command is sent: %v", err)
	}
	smContext.ReleaseStored = err == nil && factory.SmfConfig.Configuration.EnableDbStore
	return true
}

// storeReleaseLocked is the store beginReleaseLocked makes when the datastore is enabled, behind a
// seam so that a test can see what is stored without one. The caller holds SMLock.
var storeReleaseLocked = func(smContext *smfContext.SMContext) error {
	if !factory.SmfConfig.Configuration.EnableDbStore {
		return nil
	}
	return smfContext.StoreSmContextLocked(smContext, releaseStoreBound)
}

// releaseStoreBound bounds the wait for the release's store, which beginReleaseLocked makes holding
// SMLock: a datastore that does not answer must not hold the session.
const releaseStoreBound = 2 * time.Second

// startReleaseByTransfer starts a network-requested release whose Command has no answer to the AMF
// to ride on, and sends it through the AMF's N1N2 message transfer instead, with T3592 supervising
// it. It takes SMLock itself. The Command carries no PTI (TS 24.501 subclause 6.3.3.2). Nothing is
// sent when a release is already pending: its own Command and timer carry on.
//
// The transfer carries N1 only. Its one caller releases a session whose user plane connection is
// deactivated -- the AMF's paging for it failed -- and TS 23.502 clause 4.3.4.2 step 3b has the
// SMF leave out the N2 SM Resource Release request when the user plane connection is not
// activated.
func startReleaseByTransfer(smContext *smfContext.SMContext) {
	if beginReleaseByTransfer(smContext) {
		queueFirstReleaseCommand(smContext)
	}
}

// beginReleaseByTransfer records the release that startReleaseByTransfer sends, and stores it, taking
// SMLock itself. It reports false when a release is already pending. Called ahead of anything the
// release tears down, so that a restart in between finds the release recorded, resumes it, and
// accepts its Release Complete.
func beginReleaseByTransfer(smContext *smfContext.SMContext) bool {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	return beginReleaseLocked(smContext, smfContext.PTI)
}

// queueFirstReleaseCommand sends the first Command of a release beginReleaseByTransfer recorded, and
// then starts T3592.
func queueFirstReleaseCommand(smContext *smfContext.SMContext) {
	smContext.SMLock.Lock()
	budget := releaseSendBudget(smContext)
	smContext.SMLock.Unlock()

	// The first copy goes now, on its own goroutine: the send takes SMLock and can wait on AMF
	// discovery, and the caller has its own answer to give. The send is read here, not on the
	// goroutine, which can outlive the caller.
	//
	// T3592 starts once that send has returned, whether or not it got through, so that a slow AMF
	// does not use up the interval the UE has to answer. Only while this release is still current:
	// the release ends with the session's removal, and a T3592 already running belongs to a Command
	// sent meanwhile.
	//
	// Queued as a session task, not run on a goroutine of its own: the caller is the transaction
	// answering the AMF's failure notification, and a send that took SMLock first would hold that
	// answer for as long as the transfer takes.
	send := retransmitReleaseCommand
	stillCurrent := func() bool {
		return smContext.NwReleasePending && smContext.T3592 == nil && smContext.SMContextState != smfContext.SmStateRelease
	}
	queueSessionTask(smContext, func() {
		err := send(smContext, stillCurrent, budget)
		if err != nil && !errors.Is(err, errReleaseSuperseded) {
			smContext.SubPduSessLog.Errorf("sending the PDU Session Release Command failed: %v; T3592 repeats it", err)
		}

		smContext.SMLock.Lock()
		defer smContext.SMLock.Unlock()
		if stillCurrent() {
			startT3592Locked(smContext)
		}
	})
}

// releaseSendBudget is the deadline for one send of the Command: one T3592 interval, so that a
// stale AMF cannot hold the session lock into the next expiry.
func releaseSendBudget(smContext *smfContext.SMContext) time.Duration {
	interval, _ := smfContext.ResolveT3592(t3592Config(), smContext.ExtendedNasSmTimer)
	return interval
}

func init() {
	smfContext.ReleaseRestored = func(smContext *smfContext.SMContext) { resumeRestoredRelease(smContext) }
}

// resumeRestoredRelease starts T3592 again for a session restored from the datastore with its
// release pending, so that the release still ends in bounded time after a restart: with the Release
// Complete, or with a local release once the UE has had the Command five more times.
//
// Called for a session restored on demand, and at start for every session stored with its release
// pending (ResumeStoredReleases), whichever comes first; the second finds T3592 running.
//
// It reports whether T3592 supervises the release afterwards. Only the instance that started the
// release resumes it: another SMF instance sharing the datastore may still be supervising it, and a
// second T3592 here would repeat its Commands and run its teardown again. A release this instance
// does not own still ends with the UE's Release Complete, wherever that arrives.
//
// Only a session read back from the datastore is resumed. A release this process started is
// already on its way: its first Command may still be queued, and resuming it here would start
// T3592 ahead of that Command.
//
// The Command is sent again first, and T3592 started once it has gone, as for a release's first
// Command: whether the Command reached the UE before the restart is not known, and starting T3592
// without one would take an interval, and a retransmission, from the UE. A copy the UE has already
// answered is answered again (TS 24.501 clause 6.3.3.3). A resumption that finds the Command
// already queued queues another, which finds T3592 running and sends nothing.
func resumeRestoredRelease(smContext *smfContext.SMContext) bool {
	smContext.SMLock.Lock()
	if !smContext.NwReleasePending || smContext.SMContextState == smfContext.SmStateRelease || !smContext.RestoredFromStore() {
		supervised := smContext.NwReleasePending && smContext.T3592 != nil
		smContext.SMLock.Unlock()
		return supervised
	}
	if smContext.T3592 != nil {
		smContext.SMLock.Unlock()
		return true
	}
	if owner, me := smContext.ReleaseOwner, releaseOwnerID(); owner != me || me == "" {
		smContext.SubPduSessLog.Infof("restored with its release pending, started by SMF instance %q; not resuming T3592 here (this instance is %q)",
			owner, me)
		smContext.SMLock.Unlock()
		return false
	}
	smContext.SubPduSessLog.Infof("restored with its release pending (PTI %d); sending its Command again and resuming T3592", smContext.ReleasePti)
	smContext.SMLock.Unlock()
	queueFirstReleaseCommand(smContext)
	return true
}

// startT3592Locked starts T3592 for the pending release's PDU SESSION RELEASE COMMAND, once it is
// ready to go to the AMF (TS 24.501 subclause 6.3.3.2). The caller holds SMLock and has called
// beginReleaseLocked.
//
// On each of the first four expiries the Command is retransmitted, and on the fifth the procedure
// is aborted (subclause 6.3.3.5 item a). The Release Complete stops the timer (subclause 6.3.3.3)
// by removing the context, as does anything else that removes it.
//
// The value is resolved here, when the release procedure starts, as TS 24.501 subclause 4.23.4
// requires, and is not recalculated while the procedure runs.
func startT3592Locked(smContext *smfContext.SMContext) {
	// A Command sent afresh starts the procedure afresh: the timer of an earlier one must not run
	// beside it.
	smContext.StopT3592()

	cfg := t3592Config()
	enabled, maxRetries := smfContext.EffectiveT3592(cfg)
	if !enabled {
		smContext.SubPduSessLog.Warnln("T3592 is disabled by configuration; an unanswered PDU Session Release Command will be neither retransmitted nor aborted")
		return
	}
	interval, source := smfContext.ResolveT3592(cfg, smContext.ExtendedNasSmTimer)
	metrics.IncrementNasTimerStats("T3592", string(source), interval.String())

	// Restarting, not on a fixed ticker: a copy that took most of an interval to get through the AMF
	// still gives the UE a whole interval to answer it before the next expiry.
	var timer *smfContext.Timer
	timer = smfContext.NewRestartingTimer(interval, maxRetries,
		func(expireTimes int32) {
			smContext.SubPduSessLog.Warnf("T3592 expired (%d of %d), retransmitting PDU Session Release Command",
				expireTimes, maxRetries)
			// Only while this timer is still the session's T3592: an expiry already due when the
			// Release Complete stopped it can still arrive. Bounded by one interval, so that a
			// stale AMF cannot hold the session lock into the next expiry.
			err := retransmitReleaseCommand(smContext, func() bool { return smContext.T3592 == timer }, interval)
			switch {
			case errors.Is(err, errReleaseSuperseded):
				smContext.SubPduSessLog.Infoln("a T3592 expiry arrived for a release that has already ended; not retransmitting")
			case err != nil:
				smContext.SubPduSessLog.Errorf("retransmitting the PDU Session Release Command failed: %v", err)
			}
		},
		func() {
			// Queued, not run on the timer's goroutine: the local release waits on the user plane
			// and the PCF, and the session's transaction slot keeps it from running beside another
			// exchange on the session's one PFCP response channel.
			queueSessionTask(smContext, func() { abortReleaseIfCurrent(smContext, timer) })
		})
	smContext.T3592 = timer

	smContext.SubPduSessLog.Infof("T3592 started at %s (decided by %s) with %d retransmissions before the release is aborted",
		interval, source, maxRetries)
}

// sendReleaseCommandRetransmission sends the PDU SESSION RELEASE COMMAND again, N1 only, with the
// PTI of the first transmission. stillCurrent is checked under SMLock before anything is built and
// the lock is held across the transfer, as for the T3591 retransmission: the Release Complete is
// handled under the same lock, so it either lands before the check, which then fails, or after
// the copy has gone out. Because the lock is held, AMF discovery and every send attempt share one
// deadline, budget: the session handles nothing else until the transfer returns.
//
// The radio's part is repeated only while it is unanswered: see the N2 release request below.
func sendReleaseCommandRetransmission(smContext *smfContext.SMContext, stillCurrent func() bool, budget time.Duration) error {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	if !stillCurrent() {
		return errReleaseSuperseded
	}
	// Nor for a session that a later one for the same PDU session has replaced: the AMF finds the
	// session by subscriber and PDU session ID, and would release the replacement. Nor for one whose
	// release another SMF instance sharing the datastore has completed -- the UE's Release Complete
	// reached it, and it removed the stored session.
	if smContext.SupersededByAnother() {
		smContext.SubPduSessLog.Warnln("the session has been replaced by a later one for the same PDU session; not sending its Release Command")
		return errReleaseSuperseded
	}
	if completedElsewhere(smContext) {
		smContext.SubPduSessLog.Infoln("the session is no longer stored: its release has been completed by another SMF instance; not sending its Release Command")
		return errReleaseSuperseded
	}

	n1n2Request := models.NewN1N2MessageTransferRequest()
	defer util.CleanupMultipartTempFiles(n1n2Request)

	nasBuf, err := smfContext.BuildGSMPDUSessionReleaseCommandWithPTI(smContext, smContext.ReleasePti)
	if err != nil {
		return fmt.Errorf("build PDU Session Release Command: %w", err)
	}
	nasFile, err := util.CreatePayloadTempFile(nasBuf)
	if err != nil {
		return fmt.Errorf("stage the N1 payload: %w", err)
	}
	n1MessageClass, err := models.NewN1MessageClassFromValue("SM")
	if err != nil {
		return fmt.Errorf("create N1 message class: %w", err)
	}
	jsonData := models.NewN1N2MessageTransferReqData()
	jsonData.SetPduSessionId(smContext.PDUSessionID)
	jsonData.SetN1MessageContainer(*models.NewN1MessageContainer(*n1MessageClass, *models.NewRefToBinaryData("GSM_NAS")))
	n1n2Request.SetBinaryDataN1Message(nasFile)

	// Until the user plane connection is deactivated the radio has not answered the N2 release
	// request that went with the first Command -- that Command may never have reached the AMF -- so
	// the copy carries one too (TS 23.502 clause 4.3.4.2 step 3b). The radio's release response
	// deactivates the connection, and from then on the copies are N1 only.
	if releaseCarriesN2(smContext) {
		n2Buf, buildErr := smfContext.BuildPDUSessionResourceReleaseCommandTransfer(smContext)
		if buildErr != nil {
			return fmt.Errorf("build PDUSessionResourceReleaseCommandTransfer: %w", buildErr)
		}
		n2File, stageErr := util.CreatePayloadTempFile(n2Buf)
		if stageErr != nil {
			return fmt.Errorf("stage the N2 payload: %w", stageErr)
		}
		n2InfoContent := models.NewN2InfoContent(models.RefToBinaryData{ContentId: "N2SmInformation"})
		n2InfoContent.SetNgapIeType(models.NGAPIETYPE_PDU_RES_REL_CMD)
		smInfo := models.NewN2SmInformation(smContext.PDUSessionID)
		smInfo.SetN2InfoContent(*n2InfoContent)
		if smContext.Snssai != nil {
			smInfo.SetSNssai(*smContext.Snssai)
		}
		n2InfoContainer := models.NewN2InfoContainer(models.N2INFORMATIONCLASS_SM)
		n2InfoContainer.SetSmInfo(*smInfo)
		jsonData.SetN2InfoContainer(*n2InfoContainer)
		n1n2Request.SetBinaryDataN2Information(n2File)
	}
	n1n2Request.SetJsonData(*jsonData)

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	rspData, err := consumer.SendN1N2TransferWithRediscovery(ctx, smContext, n1n2Request)
	if err != nil {
		return fmt.Errorf("N1N2 transfer: %w", err)
	}
	if rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_N1_MSG_NOT_TRANSFERRED {
		return fmt.Errorf("N1N2 transfer refused: %v", rspData.GetCause())
	}
	return nil
}

// abortReleaseIfCurrent aborts the release on T3592's fifth expiry (TS 24.501 subclause 6.3.3.5
// item a), unless the timer has been superseded meanwhile -- by the Release Complete, most likely,
// queued ahead of this task.
//
// The specification says only that the procedure is aborted. The SMF has already decided the
// session is going, and the UE has had the Command five times; keeping the context would hold the
// UE's address and the PCF's association for a session nobody will use. So the session is
// released locally, as for a UE that reports it does not have the session (subclause 6.5.3), and
// the AMF is told that it is gone, since no Release Complete will arrive to tell it.
func abortReleaseIfCurrent(smContext *smfContext.SMContext, timer *smfContext.Timer) {
	smContext.SMLock.Lock()
	if smContext.T3592 != timer {
		smContext.SMLock.Unlock()
		smContext.SubPduSessLog.Infoln("a T3592 expiry arrived for a release that has already ended; ignoring it")
		return
	}
	// A session replaced by a later one for the same PDU session, or whose release another SMF
	// instance has completed, is only dropped here. Its policy association is keyed by subscriber and
	// PDU session ID, so terminating it could terminate the replacement's, and the AMF has already
	// been told, or is telling, of the session that holds the ID now.
	if superseded, elsewhere := smContext.SupersededByAnother(), completedElsewhere(smContext); superseded || elsewhere {
		smContext.SubPduSessLog.Infof("T3592 ran out for a release that is no longer this session's to end (replaced %v, completed elsewhere %v); dropping it",
			superseded, elsewhere)
		smContext.LocalPurged.Store(true)
		// Lawful Interception IRI-POI: a replaced session ends here as ReleaseRestoredSession ends
		// one, and owes the same record and withdrawal; one its replacement has reported reports
		// nothing more. A release completed elsewhere was reported by the instance that completed
		// it, but the triggers this instance registered for the session, a restored one's included,
		// are withdrawn here: left registered, they keep this instance's keepalives to the POI going.
		if superseded {
			reportAndUntask(smContext)
		} else {
			liUntriggerCC(smContext)
		}
		smfContext.RemoveSMContextLocked(smContext)
		// The replaced session's user plane is deleted, as ReleaseRestoredSession deletes it; the one
		// completed elsewhere has had it deleted there.
		if superseded && smContext.Tunnel != nil {
			releaseTunnel(smContext)
		}
		smContext.SMLock.Unlock()
		return
	}
	smContext.SubPduSessLog.Errorf("aborting PDU session release: supi %s, pdu session %d, the UE did not answer the PDU Session Release Command; releasing the session locally",
		smContext.Supi, smContext.PDUSessionID)
	releaseSessionLocallyLocked(smContext)
	smfContext.RemoveSMContextLocked(smContext)
	smContext.SMLock.Unlock()

	notifyReleased(smContext)
}

// resumeListingRetryDelays are the waits between attempts at listing the stored sessions to resume at
// start: about ten minutes in all. A variable so that a test need not wait them.
var resumeListingRetryDelays = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second,
	time.Minute, time.Minute, time.Minute, time.Minute, time.Minute, time.Minute, time.Minute, time.Minute,
}

// listStoredToResume lists, at start, the sessions this instance stored with what, work that only it
// resumes. It lists none when the instance has no identity, or the datastore does not answer.
func listStoredToResume(what string, list func(owner string) ([]string, error)) []string {
	// Only this instance's: the datastore can be shared with other SMF instances, and work of theirs,
	// which they still supervise, must not be started a second time here.
	owner := releaseOwnerID()
	if owner == "" {
		logger.PduSessLog.Warnf("this instance has no stable identity (host name); the sessions it stored with %s are not resumed at start", what)
		return nil
	}
	// Listed again after a failure, with growing delays, for as long as resumeListingRetryDelays
	// lasts: a datastore still coming up with this instance would otherwise leave all that it holds
	// unsupervised, and a release whose Command never reached the UE has nothing else to resume it.
	refs, err := list(owner)
	for attempt := 0; err != nil && attempt < len(resumeListingRetryDelays); attempt++ {
		delay := resumeListingRetryDelays[attempt]
		logger.PduSessLog.Warnf("the sessions stored with %s could not be listed; trying again in %v: %v", what, delay, err)
		time.Sleep(delay)
		refs, err = list(owner)
	}
	if err != nil {
		logger.PduSessLog.Errorf("the sessions stored with %s could not be listed; giving up, and none is resumed at start: %v", what, err)
		return nil
	}
	return refs
}

// ResumeStoredReleases resumes, at start, the release of every session this instance stored with
// its release pending. Resumed only when a request named it, the release of a session whose UE never got the
// Command, and so sends nothing, would never end, and its record and user plane would be held for
// good. Each is admitted as a request would admit it (smfContext.GetSMContext), so that one
// superseded by a later session is released instead, and the admission resumes T3592 for it.
func ResumeStoredReleases() {
	refs := listStoredToResume("their release pending", smfContext.StoredRefsWithReleasePending)
	// A session already in memory -- loaded by a release request from the AMF, say, which does not
	// resume the release -- is resumed here too, and only a release T3592 now supervises is counted.
	resumed := 0
	for _, ref := range refs {
		if smContext := smfContext.GetSMContext(ref); smContext != nil && resumeRestoredRelease(smContext) {
			resumed++
		}
	}
	if len(refs) > 0 {
		logger.PduSessLog.Infof("resumed the release of %d of %d session(s) stored with their release pending", resumed, len(refs))
	}
}

// completedElsewhere reports whether the session's release has been completed by another SMF
// instance sharing the datastore: the session is no longer stored, although this instance has not
// removed it. A lookup that fails is taken as stored. Always false without the datastore, and for a
// session whose release the datastore never confirmed holding: one missing from it may never have
// been stored, and is then released here in full.
//
// A variable so that a test can say what another instance did without a datastore.
var completedElsewhere = func(smContext *smfContext.SMContext) bool {
	if !factory.SmfConfig.Configuration.EnableDbStore || !smContext.ReleaseStored && !smContext.RestoredFromStore() {
		return false
	}
	return !smfContext.StoredByRef(smContext.Ref)
}

// releaseOwnerID is smfContext.ReleaseOwnerID, a variable so that a test can give this instance
// no identity, which a host always has.
var releaseOwnerID = smfContext.ReleaseOwnerID

// releaseCarriesN2 reports whether a PDU Session Release Command goes with the N2 request to
// release the session's radio resources: only while its user plane connection is activated (TS
// 23.502 clause 4.3.4.2 step 3b). Taken as activated unless known to be deactivated -- while it is
// being activated, or was never recorded -- since an N2 request for resources the radio no longer
// holds does no harm, and one left out leaves them held. The caller holds SMLock.
func releaseCarriesN2(smContext *smfContext.SMContext) bool {
	return smContext.UpCnxState != models.UPCNXSTATE_DEACTIVATED
}
