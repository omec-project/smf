// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"sync/atomic"
	"testing"

	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/lisequence"
	"github.com/omec-project/util/mongoapi"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// countingDB is a datastore that holds nothing and counts the reads made of it.
type countingDB struct {
	mongoapi.DBInterface
	reads atomic.Int32
}

func (d *countingDB) RestfulAPIGetOne(string, bson.M) (map[string]any, error) {
	d.reads.Add(1)

	return nil, nil
}

// The LI paths that ask whether a session they already knew of is still live ask the pool, not
// the datastore. The datastore read blocks on Mongo, on a retry's, a sweep's or a reconciliation's
// goroutine, and for a stored document admits the session into the pool and announces it restored
// -- a session this process may have released.
func TestTheLIPathsDoNotReadTheDatastore(t *testing.T) {
	sub, _, _ := outcomeFixture(t)
	countingModifier(t)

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

	// A session this process no longer holds.
	gone := lisequence.Request{SEID: 0x7fff000000000001, NodeID: trigNodeA, Duplicating: true}
	sub.noteModificationFailed(gone, notAppliedDetail(gone))

	for _, step := range []struct {
		name string
		run  func()
	}{
		{"the task-fault read", func() { sub.failedModificationsFor(testXIDPrimary) }},
		{"the give-up's marking", func() { sub.leaveForTheNextPass(gone) }},
		{"the retry", func() { sub.resend(gone) }},
		{"the given-up retry", func() { sub.resendGivenUp(gone) }},
		{"the reconciliation's coverage", func() {
			sessionsCovered(ccTaskFor(testSUPI), []string{"a-ref-this-process-does-not-hold"})
		}},
	} {
		before := db.reads.Load()
		step.run()
		if n := db.reads.Load() - before; n != 0 {
			t.Errorf("%s read the datastore %d times for a session the pool does not hold", step.name, n)
		}
	}
}
