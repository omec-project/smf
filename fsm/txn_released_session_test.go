// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package fsm

import (
	"net/http"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/util/httpwrapper"
	"go.uber.org/zap"
)

// A request queued behind the release of its session -- a Release Complete behind T3592's abort,
// say -- is answered as not found, and the session is not put back in the pool, where later requests
// would find it.
func TestARequestQueuedBehindItsSessionsReleaseFindsItGone(t *testing.T) {
	prev := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = prev })
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{EnableDbStore: true}}

	sm := &smf_context.SMContext{
		Ref:           "urn:uuid:released-while-queued",
		SubFsmLog:     zap.NewNop().Sugar(),
		SubCtxLog:     zap.NewNop().Sugar(),
		SubPduSessLog: zap.NewNop().Sugar(),
	}
	sm.SMContextState = smf_context.SmStateRelease

	txn := transaction.NewTransaction(models.UpdateSmContextRequest{}, nil, svcmsgtypes.UpdateSmContext)
	txn.Ctxt = sm
	txn.CtxtKey = sm.Ref

	event, err := (SmfTxnFsm{}).TxnProcess(txn)
	if err == nil || event != transaction.TxnEventFailure {
		t.Errorf("TxnProcess = %v, %v; want a failure for a released session", event, err)
	}
	if _, ok := smf_context.GetSmContextPool().Load(sm.Ref); ok {
		smf_context.GetSmContextPool().Delete(sm.Ref)
		t.Error("the released session was put back in the pool")
	}
	if rsp, ok := txn.Rsp.(*httpwrapper.Response); !ok || rsp.Status != http.StatusNotFound {
		t.Errorf("answer = %+v, want 404", txn.Rsp)
	}
}
