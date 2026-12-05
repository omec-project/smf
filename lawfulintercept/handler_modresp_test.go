// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept_test

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/handler"
	"github.com/omec-project/smf/pfcp/lisequence"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/omec-project/util/mongoapi"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func nilCtxTestConfig() {
	if factory.SmfConfig.Configuration == nil {
		factory.SmfConfig = factory.Config{
			Configuration: &factory.Configuration{
				KafkaInfo:        factory.KafkaInfo{EnableKafka: new(false)},
				EnableUpfAdapter: false,
			},
		}
	}
}

// answeringUPF is the UPF the LI modifications in these tests were sent to.
const answeringUPF = "5.5.5.5"

func modRsp(seid uint64, seq uint32) *udp.Message {
	return &udp.Message{
		RemoteAddr:  &net.UDPAddr{IP: net.ParseIP("4.4.4.4"), Port: 8805},
		PfcpMessage: message.NewSessionModificationResponse(0, 0, seid, seq, 0, ie.NewCause(ie.CauseRequestAccepted)),
	}
}

// The nil guard from omec-project/smf#643 sits after the interception block rather
// than immediately after the context lookup.
// TestLIModificationResponseNoSMContextIsDiscarded and TestLIAnswerSurvivesAReleasedSession
// pin both halves of that placement.

func TestLIModificationResponseNoSMContextIsDiscarded(t *testing.T) {
	nilCtxTestConfig()

	// A sequence number no test marks: one another test left as an LI tombstone would
	// take the response out through the interception block, and the guard would go
	// unexercised.
	const seq uint32 = 0xC0FFEE
	if _, held, _ := lisequence.Take(seq); held {
		t.Fatalf("sequence %#x is held as an LI modification, so the nil guard would not be reached", seq)
	}

	orig := handler.LIModificationAnswered
	handler.LIModificationAnswered = func(lisequence.Request, uint8, bool) {
		t.Error("a response to the session's own modification was handed to LI")
	}
	defer func() { handler.LIModificationAnswered = orig }()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("handler panicked on a response for a released session: %v", r)
		}
	}()

	handler.HandlePfcpSessionModificationResponse(modRsp(0xDEADBEEF, seq))
}

// countingDB is a datastore that holds nothing and counts the reads made of it.
type countingDB struct {
	mongoapi.DBInterface
	reads atomic.Int32
}

func (d *countingDB) RestfulAPIGetOne(string, bson.M) (map[string]any, error) {
	d.reads.Add(1)

	return nil, nil
}

// An LI answer is taken before the session is looked up. With the datastore enabled the lookup
// reads it for a SEID the index does not hold -- a session restored from the datastore, or one
// that has ended -- and an answer waiting on that read is one the sweep may meanwhile have
// counted as unanswered.
func TestAnLIAnswerDoesNotReadTheDatastore(t *testing.T) {
	db := &countingDB{}
	prevClient, prevConfig := mongoapi.CommonDBClient, factory.SmfConfig.Configuration
	off := false
	factory.SmfConfig.Configuration = &factory.Configuration{
		EnableDbStore: true,
		KafkaInfo:     factory.KafkaInfo{EnableKafka: &off},
	}
	mongoapi.CommonDBClient = db
	t.Cleanup(func() {
		mongoapi.CommonDBClient = prevClient
		factory.SmfConfig.Configuration = prevConfig
	})

	const seq uint32 = 0xC0FFEF
	req := lisequence.Request{SEID: 0x7fff0000000000c1, NodeID: answeringUPF, Duplicating: true}
	lisequence.Mark(seq, req)

	var called bool
	orig := handler.LIModificationAnswered
	handler.LIModificationAnswered = func(r lisequence.Request, _ uint8, _ bool) {
		called = r == req
	}
	defer func() { handler.LIModificationAnswered = orig }()

	handler.HandlePfcpSessionModificationResponse(modRsp(req.SEID, seq))

	if !called {
		t.Error("the LI answer was not handed to LI")
	}
	if n := db.reads.Load(); n != 0 {
		t.Errorf("the LI answer read the datastore %d times before it was taken", n)
	}
}

// The reason the guard cannot sit at the lookup. A modification this element sent
// for interception is answered on the sequence number alone, and it must still be
// answered when the session it referred to has since been released. Guarding at the
// lookup would discard the answer, and a refused activation would never be retried.
func TestLIAnswerSurvivesAReleasedSession(t *testing.T) {
	nilCtxTestConfig()

	const seq uint32 = 4243
	req := lisequence.Request{SEID: 0xDEADBEEF, NodeID: answeringUPF, Duplicating: true}
	lisequence.Mark(seq, req)

	var gotReq lisequence.Request
	var gotCause uint8
	var gotAnswered, called bool

	orig := handler.LIModificationAnswered
	handler.LIModificationAnswered = func(r lisequence.Request, cause uint8, answered bool) {
		gotReq, gotCause, gotAnswered, called = r, cause, answered, true
	}
	defer func() { handler.LIModificationAnswered = orig }()

	// No SM context is registered for this SEID, so the lookup yields nil.
	handler.HandlePfcpSessionModificationResponse(modRsp(0xDEADBEEF, seq))

	if !called {
		t.Fatal("the interception answer was not made for a released session; the nil guard is placed too early")
	}
	if gotReq.NodeID != req.NodeID || gotReq.Duplicating != req.Duplicating {
		t.Errorf("answered with the wrong request: got %+v, want %+v", gotReq, req)
	}
	if !gotAnswered || gotCause != ie.CauseRequestAccepted {
		t.Errorf("answered=%v cause=%d, want answered=true cause=%d", gotAnswered, gotCause, ie.CauseRequestAccepted)
	}
	if _, _, first := lisequence.Take(seq); first {
		t.Error("the sequence was not answered, so the interception block did not run")
	}
}
