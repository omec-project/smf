// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"errors"
	"fmt"

	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/producer"
	"github.com/omec-project/smf/transaction"
)

// Define SM Context level Events
type SmEvent uint

const (
	SmEventInvalid SmEvent = iota
	SmEventPduSessCreate
	SmEventPduSessModify
	SmEventPduSessRelease
	SmEventPfcpSessCreate
	SmEventPfcpSessCreateFailure
	SmEventPfcpSessModify
	SmEventPfcpSessRelease
	SmEventPduSessN1N2Transfer
	SmEventPduSessN1N2TransferFailureIndication
	SmEventPolicyUpdateNotify
	SmEventMax
)

type SmEventData struct {
	Txn any
}

// Define FSM Func Point Struct here
type eventHandler func(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error)

var SmfFsmHandler [smf_context.SmStateMax][SmEventMax]eventHandler

// liEstablishmentFailed is the Lawful Interception hook for an establishment that cannot complete,
// held in a variable so a test can see that the handlers reaching rejectFailedEstablishment raise
// it: the hook is a silent no-op unless LI is configured, so a handler that stopped calling it would
// look like one that does.
var liEstablishmentFailed = producer.ReportEstablishmentFailure

func init() {
	// Initilise with default invalid handler
	for state := range smf_context.SmStateMax {
		for event := range SmEventMax {
			SmfFsmHandler[state][event] = EmptyEventHandler
		}
	}

	InitFsm()
	transaction.InitTxnFsm(SmfTxnFsmHandle)
	producer.SetSessionTaskQueue(queueSessionTask)
}

// Override with specific handler
func InitFsm() {
	SmfFsmHandler[smf_context.SmStateInit][SmEventPduSessCreate] = HandleStateInitEventPduSessCreate
	SmfFsmHandler[smf_context.SmStatePfcpCreatePending][SmEventPfcpSessCreate] = HandleStatePfcpCreatePendingEventPfcpSessCreate
	SmfFsmHandler[smf_context.SmStatePfcpCreatePending][SmEventPfcpSessCreateFailure] = HandleStatePfcpCreatePendingEventPfcpSessCreateFailure
	SmfFsmHandler[smf_context.SmStateN1N2TransferPending][SmEventPduSessN1N2Transfer] = HandleStateN1N2TransferPendingEventN1N2Transfer
	SmfFsmHandler[smf_context.SmStateActive][SmEventPduSessModify] = HandleStateActiveEventPduSessModify
	// The UE's acknowledgement of a network-requested modification can arrive while the session is
	// still in PfcpModify: the state changes only after the N1/N2 transfer call returns, and on a
	// short link the UE can answer before the AMF has answered us. Without this the acknowledgement
	// met EmptyEventHandler and was dropped, after which T3591 retransmitted a command the UE had
	// already accepted and eventually abandoned a modification that had succeeded.
	SmfFsmHandler[smf_context.SmStatePfcpModify][SmEventPduSessModify] = HandleStateActiveEventPduSessModify
	// A UE-requested modification can also arrive for a context that was never established or is
	// being torn down: TS 24.501 subclause 6.4.2.6 item b still requires the #43 reject. Before this,
	// the event met EmptyEventHandler, HandleUpdateN1Msg's refusal was never reached, and the AMF got
	// a bare 500 with no N1 answer. HandleStateActiveEventPduSessModify is not reused here because it
	// returns SmStateActive on success, which would reactivate a session this refusal does not.
	SmfFsmHandler[smf_context.SmStateInit][SmEventPduSessModify] = HandleInactiveStateEventPduSessModify
	SmfFsmHandler[smf_context.SmStateInActivePending][SmEventPduSessModify] = HandleInactiveStateEventPduSessModify
	SmfFsmHandler[smf_context.SmStateActive][SmEventPduSessRelease] = HandleStateActiveEventPduSessRelease
	// The AMF can send ReleaseSmContext (TS 29.502 clause 5.2.2.3.2) before the UE's Release
	// Complete arrives for a release the NAS path already started: HandleStateActiveEventPduSessModify
	// above leaves such a context in SmStateInActivePending, not SmStateActive. Without this,
	// SmEventPduSessRelease met EmptyEventHandler here, the API returned HTTP 500, and the context
	// was never removed. producer.HandlePDUSessionSMContextRelease already tolerates this: it skips
	// the PFCP delete for the Tunnel this path already released, and ReleaseUeIpAddr is idempotent,
	// so the same handler is safe to reuse rather than needing a InActivePending-specific one.
	SmfFsmHandler[smf_context.SmStateInActivePending][SmEventPduSessRelease] = HandleStateActiveEventPduSessRelease
	SmfFsmHandler[smf_context.SmStateActive][SmEventPduSessN1N2TransferFailureIndication] = HandleStateActiveEventPduSessN1N2TransFailInd
	SmfFsmHandler[smf_context.SmStateActive][SmEventPolicyUpdateNotify] = HandleStateActiveEventPolicyUpdateNotify
}

func HandleEvent(smContext *smf_context.SMContext, event SmEvent, eventData SmEventData) error {
	ctxtState := smContext.SMContextState
	smContext.SubFsmLog.Debugf("handle fsm event[%v], state[%v] ", event.String(), ctxtState.String())
	if nextState, err := SmfFsmHandler[smContext.SMContextState][event](event, &eventData); err != nil {
		smContext.SubFsmLog.Errorf("fsm state[%v] event[%v], next-state[%v] error, %v",
			smContext.SMContextState.String(), event.String(), nextState.String(), err.Error())
		return err
	} else {
		smContext.ChangeState(nextState)
	}

	return nil
}

type SmfTxnFsm struct{}

var SmfTxnFsmHandle SmfTxnFsm

func EmptyEventHandler(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)
	smCtxt.SubFsmLog.Errorf("unhandled event[%s] ", event.String())
	return smCtxt.SMContextState, fmt.Errorf("fsm error, unhandled event[%s] and event data[%s] ", event.String(), eventData.String())
}

func HandleStateInitEventPduSessCreate(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	if err := producer.HandlePDUSessionSMContextCreate(eventData.Txn); err != nil {
		txn := eventData.Txn.(*transaction.Transaction)
		txn.Err = err
		return smf_context.SmStateInit, fmt.Errorf("pdu session create: %v", err)
	}

	return smf_context.SmStatePfcpCreatePending, nil
}

func HandleStatePfcpCreatePendingEventPfcpSessCreate(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	// The create owns the session until it leaves this state, whatever else touches the context
	// meanwhile: restoration consults this, not SMContextState, which ChangeState writes without
	// SMLock. Marked before the rules go out so that no response precedes it, and ended by
	// ChangeState rather than here: the state still reads create-pending after the verdict is read,
	// through the AMF failure notification and the rollback on the failure path.
	smCtxt.BeginCreate()
	producer.SendPFCPRules(smCtxt)
	smCtxt.SubFsmLog.Debug("waiting for pfcp session establish response")
	// FinishCreate hands back the verdict, a failure when a UPF that had accepted its leg restarted
	// and lost it while the create was in flight.
	switch smCtxt.FinishCreate(<-smCtxt.SBIPFCPCommunicationChan) {
	case smf_context.SessionEstablishSuccess:
		smCtxt.SubFsmLog.Debug("pfcp session establish response success")
		// The UPFs of a path crossing more than one have only now told the session the F-TEIDs
		// their neighbours forward to. A failure here is the establishment's: the rollback the
		// failure path begins releases every UPF that accepted.
		if err := producer.UpdateN9FARs(smCtxt); err != nil {
			smCtxt.SubFsmLog.Errorf("pfcp session establish failure: %v", err)
			return smf_context.SmStatePfcpCreatePending, fmt.Errorf("pfcp establishment failure: %w", err)
		}
		return smf_context.SmStateN1N2TransferPending, nil
	case smf_context.SessionEstablishFailed:
		fallthrough
	default:
		smCtxt.SubFsmLog.Errorf("pfcp session establish response failure")
		return smf_context.SmStatePfcpCreatePending, fmt.Errorf("pfcp establishment failure")
	}
}

func HandleStateN1N2TransferPendingEventN1N2Transfer(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.SendPduSessN1N2Transfer(smCtxt, true); err != nil {
		if errors.Is(err, producer.ErrEstablishmentNotBuilt) {
			// Nothing was sent, and the user plane already holds the session. Reject it and roll
			// it back as a failed create is, rather than leave it parked here with rules installed
			// that no UE or radio will use.
			smCtxt.SubFsmLog.Errorf("rejecting the establishment: %v", err)
			return rejectFailedEstablishment(smCtxt)
		}
		smCtxt.SubFsmLog.Errorf("N1N2 transfer failure error, %v ", err.Error())
		return smf_context.SmStateN1N2TransferPending, fmt.Errorf("N1N2 Transfer failure error, %v ", err.Error())
	}
	return smf_context.SmStateActive, nil
}

func HandleStatePfcpCreatePendingEventPfcpSessCreateFailure(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	return rejectFailedEstablishment(smCtxt)
}

// rejectFailedEstablishment ends an establishment that cannot complete: it sends the UE a PDU
// Session Establishment Reject, commits the pending policy as failed, releases whatever the user
// plane holds and removes the context.
func rejectFailedEstablishment(smCtxt *smf_context.SMContext) (smf_context.SMContextState, error) {
	// The create never finished establishing, so remove the context instead of leaving it parked in
	// SmStatePfcpCreatePending or SmStateN1N2TransferPending forever with no terminal Kafka event.
	// Deferred so the removal runs whether the N1N2 transfer failure notification to the AMF succeeds
	// or errors out; HandleEvent's follow-up ChangeState is a no-op once this has already moved the
	// context to the terminal SmStateRelease.
	defer smf_context.RemoveSMContext(smCtxt.Ref)
	// Not every UPF on the path need have failed: a leg that was accepted still holds a PFCP session
	// and forwarding rules, and the SMF still holds the data path's rule allocations. Removing the
	// context drops the only record of both, so they are released first. Deferred after the removal,
	// so that it runs before it.
	defer producer.RollbackFailedCreate(smCtxt)

	// Lawful Interception IRI-POI: every PFCP establishment failure ends here, and so does an
	// establishment whose Accept could not be built after the user plane accepted it, so this is
	// where a tasked subject's failed establishment is reported and its triggers withdrawn -- before
	// the context, and the session state the record and the withdrawal read, are removed.
	liEstablishmentFailed(smCtxt)

	// sending n1n2 transfer failure to amf
	if err := producer.SendPduSessN1N2Transfer(smCtxt, false); err != nil {
		smCtxt.SubFsmLog.Errorf("N1N2 transfer failure error, %v ", err.Error())
		return smf_context.SmStateN1N2TransferPending, fmt.Errorf("N1N2 Transfer failure error, %v ", err.Error())
	}
	return smf_context.SmStateInit, nil
}

// HandleStateActiveEventPduSessModify runs the update pipeline and returns the state
// HandlePDUSessionSMContextUpdate's own dispatch already left the context in, rather than assuming
// success always means SmStateActive: a UE-initiated release (TS 24.501 clause 6.3.3) moves the
// context to SmStatePfcpRelease then SmStateInActivePending internally before returning, and a
// hardcoded SmStateActive here would have HandleEvent's unconditional ChangeState stomp that back
// to Active immediately after -- reactivating a session whose user plane was just torn down and
// hiding the isSmContextInactive guards in n1n2_data_handler.go from ever seeing the real state on
// a subsequent retransmission.
func HandleStateActiveEventPduSessModify(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.HandlePDUSessionSMContextUpdate(eventData.Txn); err != nil {
		smCtxt.SubFsmLog.Errorf("sm context update error, %v ", err.Error())
		return smCtxt.SMContextState, err
	}
	return smCtxt.SMContextState, nil
}

// HandleInactiveStateEventPduSessModify runs the update pipeline for a context that is not active,
// without assuming it becomes active on success: HandlePDUSessionSMContextUpdate's own
// SmStateInit/SmStateInActivePending/SmStateRelease branch already answers 200 OK without changing
// state, and leaves the next state at whatever the call left it (e.g. SmStateRelease if the N1
// message it answered was a PDUSessionReleaseComplete).
func HandleInactiveStateEventPduSessModify(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.HandlePDUSessionSMContextUpdate(eventData.Txn); err != nil {
		smCtxt.SubFsmLog.Errorf("sm context update error, %v ", err.Error())
		return smCtxt.SMContextState, err
	}
	return smCtxt.SMContextState, nil
}

func HandleStateActiveEventPduSessRelease(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.HandlePDUSessionSMContextRelease(eventData.Txn); err != nil {
		smCtxt.SubFsmLog.Errorf("sm context release error, %v ", err.Error())
		return smf_context.SmStateInit, err
	}
	return smf_context.SmStateInit, nil
}

func HandleStateActiveEventPduSessN1N2TransFailInd(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.HandlePduSessN1N2TransFailInd(eventData.Txn); err != nil {
		smCtxt.SubFsmLog.Errorf("error while processing HandlePduSessN1N2TransferFailureIndication, %v ", err.Error())
		return smf_context.SmStateInit, err
	}

	// A paging failure does not end a network-requested modification. The AMF reports it when its
	// paging gives up, which says nothing about a Command already sent: T3591 retransmits it, and the
	// UE's answer can still come. That answer is handled only in an update-capable state, so in
	// SmStateInit it was dropped while T3591 ran on, and the modification was abandoned although the
	// UE had applied it. The same holds once the UE has completed and the radio has not answered
	// (RanAnswerPending): its answer comes on the same update path, and in SmStateInit a refusal would
	// go uncorrected and a held decision be dropped. A paging failure with neither a modification nor
	// a release pending still ends in SmStateInit, as it did before.
	// Nor does it end a release whose Command awaits the UE's answer: the session keeps the state it
	// waits in, where the Release Complete is handled -- SmStateActive for a release that followed a
	// failed modification, SmStateInActivePending for one the paging failure itself started.
	smCtxt.SMLock.Lock()
	modifying := (smCtxt.NwModificationPending || smCtxt.RanAnswerPending) &&
		smCtxt.SMContextState == smf_context.SmStateActive
	releasing, state := smCtxt.NwReleasePending, smCtxt.SMContextState
	smCtxt.SMLock.Unlock()
	if releasing {
		return state, nil
	}
	if modifying {
		return smf_context.SmStateActive, nil
	}

	return smf_context.SmStateInit, nil
}

func HandleStateActiveEventPolicyUpdateNotify(event SmEvent, eventData *SmEventData) (smf_context.SMContextState, error) {
	txn := eventData.Txn.(*transaction.Transaction)
	smCtxt := txn.Ctxt.(*smf_context.SMContext)

	if err := producer.HandleSMPolicyUpdateNotify(eventData.Txn); err != nil {
		txn.Err = err
		smCtxt.SubFsmLog.Errorf("sm policy update error, %v ", err.Error())
		return stateAfterPolicyUpdate(smCtxt), fmt.Errorf("pdu session create error, %v ", err.Error())
	}

	return stateAfterPolicyUpdate(smCtxt), nil
}

// stateAfterPolicyUpdate is SmStateActive, unless the session was released meanwhile: the UE can
// answer the Command that it has no such session before the transfer that carried it returns, and a
// session that is gone must not be active again.
func stateAfterPolicyUpdate(smContext *smf_context.SMContext) smf_context.SMContextState {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	if smContext.SMContextState == smf_context.SmStateRelease {
		return smf_context.SmStateRelease
	}

	return smf_context.SmStateActive
}

// queueSessionTask runs task as a transaction in the session's queue: after whatever the session is
// doing now, and before whatever arrives for it later.
func queueSessionTask(smContext *smf_context.SMContext, task func()) {
	txn := transaction.NewTransaction(task, nil, svcmsgtypes.SessionTask)
	txn.Ctxt = smContext
	go txn.StartTxnLifeCycle(SmfTxnFsmHandle)
}
