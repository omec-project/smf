// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"sync/atomic"
	"testing"

	"github.com/omec-project/smf/factory"
	"github.com/omec-project/util/li/types"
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
// the datastore. The datastore read blocks on Mongo, on a reconciliation's goroutine, and for a
// stored document admits the session into the pool and announces it restored -- a session this
// process may have released.
func TestTheLIPathsDoNotReadTheDatastore(t *testing.T) {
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

	task := types.InterceptTask{
		XID:      testXIDPrimary,
		Targets:  []types.TargetIdentifier{{Type: types.TargetSUPI, Value: "262019876543210"}},
		Products: []types.ProductType{types.ProductCC},
		State:    types.TaskActive,
	}
	sessionsCovered(task, []string{"a-ref-this-process-does-not-hold"})
	if n := db.reads.Load(); n != 0 {
		t.Errorf("the reconciliation's coverage read the datastore %d times for a session the pool does not hold", n)
	}
}
