// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"fmt"
	"net/http"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/producer"
	"github.com/omec-project/smf/smferrors"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
)

func (SmfTxnFsm) TxnInit(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	txn.TxnFsmLog.Debugf("handle event[%v]", transaction.TxnEventInit.String())
	return transaction.TxnEventDecode, nil
}

func (SmfTxnFsm) TxnDecode(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	return transaction.TxnEventLoadCtxt, nil
}

func (SmfTxnFsm) TxnLoadCtxt(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	switch txn.MsgType {
	case svcmsgtypes.CreateSmContext:
		req := txn.Req.(models.PostSmContextsRequest)
		createData, _ := req.GetJsonDataOk()
		if smCtxtRef, err := smf_context.ResolveRef(createData.GetSupi(), createData.GetPduSessionId()); err == nil {
			// Previous context exist
			err := producer.HandlePduSessionContextReplacement(smCtxtRef)
			if err != nil {
				txn.TxnFsmLog.Errorf("handle event[%v], next-event[%v], error[%v]",
					transaction.TxnEventLoadCtxt.String(), transaction.TxnEventFailure.String(), err)
			}
		} else if factory.SmfConfig.Configuration.EnableDbStore {
			// After a restart the previous session may be in the datastore only.
			smf_context.ReleaseStoredSessions(createData.GetSupi(), createData.GetPduSessionId())
		}
		// Create fresh context
		txn.Ctxt = smf_context.NewSMContext(createData.GetSupi(), createData.GetPduSessionId())
		CtxtKey, err := smf_context.ResolveRef(createData.GetSupi(), createData.GetPduSessionId())
		if err != nil {
			txn.TxnFsmLog.Errorf("handle event[%v], next-event[%v], error[%v]",
				transaction.TxnEventLoadCtxt.String(), transaction.TxnEventFailure.String(), err)
		}
		txn.CtxtKey = CtxtKey
	case svcmsgtypes.UpdateSmContext:
		fallthrough
	case svcmsgtypes.SmPolicyUpdateNotification:
		txn.Ctxt = smf_context.GetSMContext(txn.CtxtKey)
	case svcmsgtypes.ReleaseSmContext:
		// A release names the session its sender holds, and is honoured even for a stored session a
		// later one has superseded; refusing it would leave the sender holding a session nothing serves.
		txn.Ctxt = smf_context.GetSMContextForRelease(txn.CtxtKey)

	case svcmsgtypes.PfcpSessCreate:
		fallthrough
		// txn.Ctxt = smf_context.GetSMContext(txn.CtxtKey)
	case svcmsgtypes.N1N2MessageTransfer:
		// Pre-loaded- No action
	case svcmsgtypes.PfcpSessCreateFailure:
		// Pre-loaded- No action
	case svcmsgtypes.N1N2MessageTransferFailureNotification:
		txn.Ctxt = smf_context.GetSMContext(txn.CtxtKey)
	case svcmsgtypes.SessionTask:
		// Pre-loaded- No action
	default:
		txn.TxnFsmLog.Errorf("handle event[%v], next-event[%v], unknown msgtype [%v]",
			transaction.TxnEventLoadCtxt.String(), transaction.TxnEventFailure.String(), txn.MsgType)
		return transaction.TxnEventFailure, fmt.Errorf("invalid Msg to load Txn")
	}

	if txn.Ctxt.(*smf_context.SMContext) == nil {
		txn.TxnFsmLog.Errorf("handle event[%v], ctxt [%v] not found", transaction.TxnEventLoadCtxt.String(), txn.CtxtKey)
		return transaction.TxnEventFailure, fmt.Errorf("ctxt not found")
	}

	return transaction.TxnEventCtxtPost, nil
}

func (SmfTxnFsm) TxnCtxtPost(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	smContext := txn.Ctxt.(*smf_context.SMContext)

	// Lock the bus before modifying
	smContext.SMTxnBusLock.Lock()
	defer smContext.SMTxnBusLock.Unlock()

	// If already Active Txn running then post it to SMF Txn Bus
	if smContext.ActiveTxn != nil {
		smContext.TxnBus = smContext.TxnBus.AddTxn(txn)

		// Txn has been posted and shall be scheduled later
		txn.TxnFsmLog.Debugf("event[%v], next-event[%v], txn queued", transaction.TxnEventCtxtPost.String(), transaction.TxnEventExit.String())
		return transaction.TxnEventQueue, nil
	}

	// No other Txn running, lets proceed with current Txn. It takes the slot here, in the same hold of
	// the lock as the check: taken only in TxnCtxtRun, two transactions arriving together could both
	// find it free and run at once.
	smContext.ActiveTxn = txn

	return transaction.TxnEventRun, nil
}

func (SmfTxnFsm) TxnCtxtRun(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	smContext := txn.Ctxt.(*smf_context.SMContext)

	// There shouldn't be any active Txn if current Txn has reached to Run state
	// Probably, abort it
	smContext.SMTxnBusLock.Lock()
	defer smContext.SMTxnBusLock.Unlock()

	if smContext.ActiveTxn != nil && smContext.ActiveTxn != txn {
		logger.TxnFsmLog.Errorf("active transaction [%v] not completed", smContext.ActiveTxn)
	}

	// make current txn as Active now, move it to processing
	smContext.ActiveTxn = txn
	return transaction.TxnEventProcess, nil
}

func (SmfTxnFsm) TxnProcess(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	smContext := txn.Ctxt.(*smf_context.SMContext)
	if smContext == nil {
		txn.TxnFsmLog.Errorf("event[%v], next-event[%v], SM context invalid", transaction.TxnEventProcess.String(), transaction.TxnEventFailure.String())
		return transaction.TxnEventFailure, fmt.Errorf("TxnProcess, invalid SM Ctxt")
	}

	// A revert can run outside this queue -- the NAS and NGAP handlers restore the user plane on a
	// goroutine of their own -- and waits on the session's one PFCP response channel like every
	// exchange a transaction makes, which carries no correlation: two exchanges in flight at once can
	// each take the other's answer. So nothing queued for the session starts until an owed revert has
	// finished. T3591's expiry, the realignment's correction and a held policy decision run as tasks
	// in this queue, and wait here like any other. Waited on here,
	// before the handler takes SMLock, because the revert needs SMLock to build and this holds
	// nothing; a transaction already running when the revert became owed holds SMLock, so the
	// revert's build waits for it instead.
	smContext.WaitForOwedRevert()

	// Work the SMF queued for the session itself: it runs here, in the session's slot, and needs no
	// state machine -- what it does is decided by the session as it finds it.
	if txn.MsgType == svcmsgtypes.SessionTask {
		txn.Req.(func())()
		return transaction.TxnEventSuccess, nil
	}

	var event SmEvent

	// A session released while this transaction was queued -- by T3592's abort, say, ahead of a
	// Release Complete -- is answered as not found, and is not put back in the pool: put back, later
	// requests would find a session that is gone. The check and the reinsertion are made in one hold
	// of SMLock, under which the session is removed.
	smContext.SMLock.Lock()
	released := smContext.SMContextState == smf_context.SmStateRelease
	if !released && factory.SmfConfig.Configuration.EnableDbStore {
		smContextPool := smf_context.GetSmContextPool()
		if _, ok := smContextPool.Load(smContext.Ref); !ok {
			smf_context.StoreSmContextPool(smContext)
		}
	}
	smContext.SMLock.Unlock()
	if released {
		if rsp := contextNotFoundRsp(txn); rsp != nil {
			txn.Rsp = rsp
		}
		return transaction.TxnEventFailure, fmt.Errorf("TxnProcess, SM context %s has been released", smContext.Ref)
	}

	switch txn.MsgType {
	case svcmsgtypes.CreateSmContext:
		event = SmEventPduSessCreate
	case svcmsgtypes.UpdateSmContext:
		event = SmEventPduSessModify
		// req := txn.Req.(models.UpdateSmContextRequest)
	case svcmsgtypes.ReleaseSmContext:
		event = SmEventPduSessRelease
	case svcmsgtypes.PfcpSessCreate:
		event = SmEventPfcpSessCreate
	case svcmsgtypes.PfcpSessCreateFailure:
		event = SmEventPfcpSessCreateFailure
	case svcmsgtypes.N1N2MessageTransfer:
		event = SmEventPduSessN1N2Transfer
	case svcmsgtypes.N1N2MessageTransferFailureNotification:
		event = SmEventPduSessN1N2TransferFailureIndication
	case svcmsgtypes.SmPolicyUpdateNotification:
		event = SmEventPolicyUpdateNotify
	default:
		event = SmEventInvalid
	}

	eventData := SmEventData{Txn: txn}

	if err := HandleEvent(smContext, event, eventData); err != nil {
		smContext.SubFsmLog.Errorf("handle event[%v], err [%s]", transaction.TxnEventProcess.String(), err.Error())
		return transaction.TxnEventFailure, err
	}
	return transaction.TxnEventSuccess, nil
}

func (SmfTxnFsm) TxnSuccess(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	switch txn.MsgType {
	case svcmsgtypes.PfcpSessCreate:

		nextTxn := transaction.NewTransaction(nil, nil, svcmsgtypes.N1N2MessageTransfer)
		nextTxn.Ctxt = txn.Ctxt
		smContext := txn.Ctxt.(*smf_context.SMContext)
		smContext.SMTxnBusLock.Lock()
		smContext.TxnBus = smContext.TxnBus.AddTxn(nextTxn)
		smContext.SMTxnBusLock.Unlock()
		go func(nextTxn *transaction.Transaction) {
			// Initiate N1N2 Transfer

			// nextTxn.StartTxnLifeCycle(SmfTxnFsmHandle)
			<-nextTxn.Status
		}(nextTxn)
	}

	// put Success Rsp
	txn.Status <- true
	return transaction.TxnEventSave, nil
}

// hasSMContext reports whether the transaction found its SM context. A lookup that finds none
// leaves a nil *SMContext in txn.Ctxt, which as an interface value is not nil.
func hasSMContext(txn *transaction.Transaction) bool {
	smContext, _ := txn.Ctxt.(*smf_context.SMContext)
	return smContext != nil
}

// contextNotFoundRsp is the answer to a request naming a session that does not exist, or has been
// released, or nil for a message that has none.
func contextNotFoundRsp(txn *transaction.Transaction) *httpwrapper.Response {
	switch txn.MsgType {
	case svcmsgtypes.UpdateSmContext:
		logger.PduSessLog.Warnf("PDUSessionSMContextUpdate, SMContext[%s] is not found", txn.CtxtKey)

		jsonData := models.NewSmContextUpdateError(smferrors.SMContextNotFound)
		jsonData.SetUpCnxState(models.UPCNXSTATE_DEACTIVATED)
		errBody := models.NewUpdateSmContext400Response()
		errBody.SetJsonData(*jsonData)
		return &httpwrapper.Response{
			Header: nil,
			Status: http.StatusNotFound,
			Body:   errBody,
		}

	case svcmsgtypes.ReleaseSmContext:
		logger.PduSessLog.Warnf("PDUSessionSMContextRelease [%s] is not found", txn.CtxtKey)

		problemDetails := models.NewProblemDetails()
		problemDetails.SetType("Resource Not Found")
		problemDetails.SetTitle("SMContext Ref is not found")
		problemDetails.SetStatus(int32(http.StatusNotFound))
		problemDetails.SetCause(utils.CauseContextNotFound)
		// 4xx/5xx Error not defined in spec 29502 for Release SM ctxt error
		// Send Not Found
		return &httpwrapper.Response{
			Header: nil,
			Status: http.StatusNotFound,
			Body:   problemDetails,
		}

	case svcmsgtypes.SmPolicyUpdateNotification:
		// Without a response the notification is answered 500, which the PCF reads as a fault of the
		// SMF's rather than of the session: TS 29.500 clause 5.2.7.2, "If the specified target
		// resource does not exist, the NF shall reject the HTTP method with the HTTP status code
		// "404 Not Found"."
		logger.PduSessLog.Warnf("SMPolicyUpdateNotification, SMContext[%s] is not found", txn.CtxtKey)

		problemDetails := models.NewProblemDetails()
		problemDetails.SetType("Resource Not Found")
		problemDetails.SetTitle("SMContext Ref is not found")
		problemDetails.SetStatus(int32(http.StatusNotFound))
		return &httpwrapper.Response{
			Header: nil,
			Status: http.StatusNotFound,
			Body:   problemDetails,
		}
	}
	return nil
}

func (SmfTxnFsm) TxnFailure(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	// Put Failure Rsp
	switch txn.MsgType {
	case svcmsgtypes.PfcpSessCreate:
		if txn.Ctxt != nil && txn.Ctxt.(*smf_context.SMContext).SMContextState == smf_context.SmStatePfcpCreatePending {
			nextTxn := transaction.NewTransaction(nil, nil, svcmsgtypes.PfcpSessCreateFailure)
			nextTxn.Ctxt = txn.Ctxt
			smContext := txn.Ctxt.(*smf_context.SMContext)
			smContext.SMTxnBusLock.Lock()
			smContext.TxnBus = smContext.TxnBus.AddTxn(nextTxn)
			smContext.SMTxnBusLock.Unlock()
			go func(nextTxn *transaction.Transaction) {
				// Initiate N1N2 Transfer

				// nextTxn.StartTxnLifeCycle(SmfTxnFsmHandle)
				<-nextTxn.Status
			}(nextTxn)
		}

	case svcmsgtypes.UpdateSmContext, svcmsgtypes.ReleaseSmContext, svcmsgtypes.SmPolicyUpdateNotification:
		if !hasSMContext(txn) {
			txn.Rsp = contextNotFoundRsp(txn)
		}
	}
	txn.Status <- false
	return transaction.TxnEventEnd, nil
}

func (SmfTxnFsm) TxnAbort(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	return transaction.TxnEventEnd, nil
}

func (SmfTxnFsm) TxnSave(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	if factory.SmfConfig.Configuration.EnableDbStore {
		smContext := txn.Ctxt.(*smf_context.SMContext)
		// Serialize while locked, write to MongoDB asynchronously. AsyncStoreSmContextInDB
		// itself skips the write under lock if RemoveSMContext has released this context, so
		// the check and the enqueue can't race with RemoveSMContext's own locked delete.
		// txn.Status was already sent in TxnSuccess, so the HTTP response has already
		// been returned; the DB write does not need to be on the critical path.
		smf_context.AsyncStoreSmContextInDB(smContext)
	}
	return transaction.TxnEventEnd, nil
}

func (SmfTxnFsm) TxnTimeout(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	return transaction.TxnEventEnd, nil
}

func (SmfTxnFsm) TxnCollision(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	return transaction.TxnEventEnd, nil
}

func (SmfTxnFsm) TxnEnd(txn *transaction.Transaction) (transaction.TxnEvent, error) {
	txn.TransactionEnd()

	smContext := txn.Ctxt.(*smf_context.SMContext)
	if smContext == nil {
		return transaction.TxnEventExit, nil
	}

	// Lock txnbus to access
	smContext.SMTxnBusLock.Lock()
	defer smContext.SMTxnBusLock.Unlock()

	// Reset Active Txn
	smContext.ActiveTxn = nil

	var nextTxn *transaction.Transaction
	// Active Txn is over, now Pull out head Txn and Run it
	if len(smContext.TxnBus) > 0 {
		nextTxn, smContext.TxnBus = smContext.TxnBus.PopTxn()
		// The slot passes straight to it. Left free until it reaches TxnCtxtRun, a transaction
		// arriving meanwhile would find it free and run alongside it.
		smContext.ActiveTxn = nextTxn
		txn.NextTxn = nextTxn
		return transaction.TxnEventRun, nil
	}

	return transaction.TxnEventExit, nil
}

/// Suggestions
//1. Global pipeline for txns
//2. Memory alloc pool for txns
