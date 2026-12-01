// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"sync/atomic"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
)

var changingDecisionSeq atomic.Int64

// changingDecision is a policy decision that changes the session, so that it runs as a modification
// procedure. An empty decision changes nothing and is recorded without one; each call names a
// session rule no earlier call did, so that a decision does not repeat one committed before it.
func changingDecision() *models.SmPolicyDecision {
	id := fmt.Sprintf("changing-rule-%d", changingDecisionSeq.Add(1))
	rules := map[string]*models.SessionRule{id: {SessRuleId: id}}

	return &models.SmPolicyDecision{SessRules: &rules}
}

// changingUpdate is changingDecision as an update against a session with nothing committed.
func changingUpdate() *qos.PolicyUpdate {
	var committed qos.SmCtxtPolicyData
	committed.Initialize()

	return qos.BuildSmPolicyUpdate(&committed, changingDecision())
}
