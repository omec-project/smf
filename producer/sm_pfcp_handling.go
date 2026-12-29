// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"time"

	smf_context "github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
)

// errModificationRefused is the user plane refusing a modification. It applied none of it (TS 29.244
// clause 6.3.3.3), unlike a modification that went unanswered, which it may have applied.
var errModificationRefused = errors.New("the user plane refused the modification")

// notApplied reports whether err, from SendPfcpSessionModifyReq, is a modification the user plane
// holds none of: one it refused, or one never sent.
func notApplied(err error) bool {
	return errors.Is(err, errModificationRefused) || errors.Is(err, pfcp_message.ErrModificationNotSent)
}

// sendModificationRequest is the send SendPfcpSessionModifyReq makes, replaceable so a test can have
// the request go out and then hand the caller the user plane's answer.
var sendModificationRequest = pfcp_message.SendAwaitedPfcpSessionModificationRequest

func SendPfcpSessionModifyReq(smContext *smf_context.SMContext, pfcpParam *pfcpParam) error {
	// Read before the send rather than dereferenced through it. A session being torn down while a
	// modification is on its way has no tunnel, and the callers that revert a modification reach
	// here precisely when something has gone wrong -- so the path that exists to put a session
	// back must not be the one that ends the process.
	//
	// Read once. The policy-update caller drops SMLock before calling this, and release clears the
	// tunnel under that lock, so a check followed by a second read of the field can find it gone
	// between the two -- the guard would narrow the window, not close it.
	tunnel := smContext.Tunnel
	if tunnel == nil {
		return fmt.Errorf("%w: it has no tunnel to send through", pfcp_message.ErrModificationNotSent)
	}

	defaultPath := tunnel.DataPathPool.GetDefaultPath()
	if defaultPath == nil || defaultPath.FirstDPNode == nil || defaultPath.FirstDPNode.UPF == nil {
		return fmt.Errorf("%w: it has no user plane on its default path", pfcp_message.ErrModificationNotSent)
	}

	return exchangeModification(smContext, defaultPath.FirstDPNode.UPF, pfcpParam)
}

// exchangeModification sends upf the modification and waits for its answer. The caller has recorded upf in
// PendingUPF, does not hold SMLock, and has the session in SmStatePfcpModify or a revert owed on it: the
// response handlers deliver the answer in no other case.
func exchangeModification(smContext *smf_context.SMContext, upf *smf_context.UPF, pfcpParam *pfcpParam) error {
	if err := sendModificationRequest(upf.NodeID, smContext,
		pfcpParam.pdrList, pfcpParam.farList, pfcpParam.barList, pfcpParam.qerList,
		pfcpParam.removePDR, pfcpParam.removeFAR, pfcpParam.removeQER, upf.PFCPPort()); err != nil {
		// Returning rather than waiting, whatever failed: the answer that ends the wait is put on
		// the channel by dispatching the user plane's response, and every failure here is a
		// failure to dispatch one. Waiting would wait for a response nobody will send.
		smContext.SubCtxLog.Errorf("pfcp session modification failure: %+v", err)

		return fmt.Errorf("pfcp session modification failed: %w", err)
	}

	PFCPResponseStatus := <-smContext.SBIPFCPCommunicationChan

	switch PFCPResponseStatus {
	case smf_context.SessionUpdateSuccess:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Update Success")

	case smf_context.SessionUpdateFailed:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Update Failed")
		return fmt.Errorf("pfcp modification failure: %w", errModificationRefused)
	case smf_context.SessionUpdateTimeout:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Modification Timeout")

		err := fmt.Errorf("pfcp modification failure")
		return err
	case smf_context.SessionUpdateNotSent:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Modification not sent")
		return fmt.Errorf("pfcp modification failure: %w", pfcp_message.ErrModificationNotSent)
	default:
		// Not an answer to this request: a release that reached the session meanwhile ends the wait with
		// its own verdict. What the user plane made of the modification is not known.
		return fmt.Errorf("pfcp modification failure: the wait for the answer was ended by verdict %v", PFCPResponseStatus)
	}

	return nil
}

func SendPfcpSessionReleaseReq(smContext *smf_context.SMContext) error {
	// release UPF data tunnel
	releaseTunnel(smContext)

	return awaitPfcpReleaseVerdict(smContext, nil)
}

// awaitPfcpReleaseVerdict waits for the verdict of a release already sent. A nil timeout waits for
// as long as it takes, which is what a release whose caller can wait does; a channel that fires ends
// the wait with an error, for the caller that cannot.
func awaitPfcpReleaseVerdict(smContext *smf_context.SMContext, timeout <-chan time.Time) error {
	select {
	case PFCPResponseStatus := <-smContext.SBIPFCPCommunicationChan:
		switch PFCPResponseStatus {
		case smf_context.SessionReleaseSuccess:
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Release Success")
			return nil
		case smf_context.SessionReleaseTimeout:
			smContext.SubCtxLog.Errorln("PDUSessionSMContextUpdate, PFCP Session Release Failed")
			return fmt.Errorf("pfcp session release timeout")
		case smf_context.SessionReleaseFailed:
			smContext.SubCtxLog.Errorln("PDUSessionSMContextUpdate, PFCP Session Release Failed")
			return fmt.Errorf("pfcp session release failed")
		}
		return nil
	case <-timeout:
		return fmt.Errorf("no verdict on the pfcp session release")
	}
}

// releaseTunnelBounded is SendPfcpSessionReleaseReq for a caller that holds SMLock and removes the context
// whatever the verdict: it waits at most rollbackVerdictTimeout for it.
func releaseTunnelBounded(smContext *smf_context.SMContext) error {
	releaseTunnel(smContext)
	expired, stop := newRollbackVerdictTimer(rollbackVerdictTimeout)
	defer stop()

	return awaitPfcpReleaseVerdict(smContext, expired)
}

// rollbackVerdictTimeout bounds how long RollbackFailedCreate, and the local release of a session the UE
// does not have, wait for the deletions' verdict.
//
// The wait is normally ended by the UDP layer, which answers a deletion that went unanswered when its
// retries run out. It cannot be relied on to be: a response that arrives and is parseable completes
// the transaction, and the handler may then find it unusable and queue nothing. Both hold SMLock for the
// whole wait and the context is only removed after it returns, so an unbounded wait would leave that
// context, and the lock, held for good.
const rollbackVerdictTimeout = 30 * time.Second

// newRollbackVerdictTimer arms the bound on such a wait, returning the channel that
// ends it and the function that disarms it. A variable so a test can see what bound the wait was
// given, at the point the wait is armed, and end it at once instead of waiting it out.
var newRollbackVerdictTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
	timer := time.NewTimer(d)
	return timer.C, timer.Stop
}

// RollbackFailedCreate undoes what a create that has failed leaves behind, ahead of the context's
// removal. A create fails as a whole -- one UPF rejected its leg, or one that had accepted its own
// was lost to a restart -- while the UPFs that did accept still hold a PFCP session and forwarding
// rules, and the SMF still holds the PDR, FAR and QER allocations the data path made. Removing the
// context alone drops the only record of both: the SEID mapping goes, so nothing can ever delete the
// accepted sessions, and the allocations are never returned to their UPFs' pools.
//
// It is the release procedure run on a session that never became active: the state moves to
// SmStatePfcpRelease, which is what the deletion response handlers and the send-failure answers are
// gated on, releaseTunnel deactivates the data path and sends the deletions, and the wait for the
// verdict is the same. A leg that holds no session -- the one that rejected -- answers its deletion
// with a refusal, which ends the wait the same way an acceptance does.
//
// Nothing is done for a context with no tunnel (already released, so nothing is held) or one that
// has been purged and replaced: the replacement's own release owns its teardown, and the handlers
// do not answer a purged context's deletions, so waiting on one would never return.
//
// The wait is bounded by rollbackVerdictTimeout, independently of the transport's own retry
// timeouts. A failed or unanswered deletion is logged and not returned: the create has failed
// whatever it says, and the context is removed either way.
func RollbackFailedCreate(smContext *smf_context.SMContext) {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	// Lawful Interception: the create-failure handler withdrew the session's triggers before the
	// AMF was told of the failure, and released SMLock for that. A UPF whose acceptance arrives in
	// between is triggered by its answer, and this is the last point before the context goes.
	// Silent no-op unless LI is configured.
	liUntriggerCC(smContext)

	if smContext.Tunnel == nil {
		return
	}
	if smContext.LocalPurged.Load() {
		smContext.SubPfcpLog.Infof("session has been purged and replaced; leaving its teardown to the replacement")
		return
	}

	smContext.ChangeState(smf_context.SmStatePfcpRelease)
	// Anything already on the channel is not an answer to the deletions about to be sent: it is left
	// from the establishment that failed, and the wait below reads any verdict outside the release
	// ones as a success, which would end it with the deletions still in flight. No deletion response
	// can precede the send, and SMLock is held, so nothing of theirs can be taken by mistake.
	select {
	case stale := <-smContext.SBIPFCPCommunicationChan:
		smContext.SubPfcpLog.Debugf("discarded a verdict %v left from the failed create", stale)
	default:
	}
	if err := releaseTunnelBounded(smContext); err != nil {
		smContext.SubPfcpLog.Warnf("rolling back the failed create: %v", err)
	}
}
