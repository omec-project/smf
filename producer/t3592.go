// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"errors"
	"fmt"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	smfContext "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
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

// startT3592Locked starts T3592 for a PDU SESSION RELEASE COMMAND that has just been handed to the
// AMF (TS 24.501 subclause 6.3.3.2). The caller holds SMLock.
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

	smContext.ReleasePti = smContext.Pti

	var timer *smfContext.Timer
	timer = smfContext.NewTimer(interval, maxRetries,
		func(expireTimes int32) {
			smContext.SubPduSessLog.Warnf("T3592 expired (%d of %d), retransmitting PDU Session Release Command",
				expireTimes, maxRetries)
			// Only while this timer is still the session's T3592: an expiry already due when the
			// Release Complete stopped it can still arrive.
			err := retransmitReleaseCommand(smContext, func() bool { return smContext.T3592 == timer })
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
// the copy has gone out.
//
// The radio's part is not repeated. T3592 supervises the NAS procedure only, and the NGAP release
// that went with the first Command is answered, or not, on its own.
func sendReleaseCommandRetransmission(smContext *smfContext.SMContext, stillCurrent func() bool) error {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	if !stillCurrent() {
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
	n1n2Request.SetJsonData(*jsonData)
	n1n2Request.SetBinaryDataN1Message(nasFile)

	rspData, err := consumer.SendN1N2TransferWithRediscovery(context.Background(), smContext, n1n2Request)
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
	smContext.SubPduSessLog.Errorf("aborting PDU session release: supi %s, pdu session %d, the UE did not answer the PDU Session Release Command; releasing the session locally",
		smContext.Supi, smContext.PDUSessionID)
	releaseSessionLocallyLocked(smContext)
	smfContext.RemoveSMContextLocked(smContext)
	smContext.SMLock.Unlock()

	notifyReleased(smContext)
}
