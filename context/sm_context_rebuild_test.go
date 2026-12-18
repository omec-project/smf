// SPDX-FileCopyrightText: 2026 Forsway Solutions AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func amfProfileWithNamfComm(apiPrefix string) models.NFProfileDiscovery {
	var commService models.NFService
	commService.SetServiceInstanceId("namf-comm")
	commService.SetServiceName(models.SERVICENAME_NAMF_COMM)
	commService.SetApiPrefix(apiPrefix)
	var prof models.NFProfileDiscovery
	prof.SetNfInstanceId("amf-instance-1")
	prof.SetNfType(models.NFTYPE_AMF)
	prof.SetNfStatus(models.NFSTATUS_REGISTERED)
	prof.SetNfServiceList(map[string]models.NFService{commService.GetServiceInstanceId(): commService})
	return prof
}

func TestRebuildCommunicationClient_WithNamfComm_BuildsClientAndSetsApiRoot(t *testing.T) {
	const apiPrefix = "http://10.42.0.42:29518"

	smCtx := &SMContext{}
	smCtx.AMFProfile = amfProfileWithNamfComm(apiPrefix)

	smCtx.RebuildCommunicationClient()

	if smCtx.CommunicationClient == nil {
		t.Fatalf("expected CommunicationClient to be non-nil after RebuildCommunicationClient")
	}
	// Ensure the apiRoot variable was wired through to the configuration.
	cfg := smCtx.CommunicationClient.GetConfig()
	if cfg == nil || len(cfg.Servers) == 0 {
		t.Fatalf("expected client configuration with at least one server")
	}
	apiRootVar, ok := cfg.Servers[0].Variables["apiRoot"]
	if !ok {
		t.Fatalf("expected apiRoot variable to be present on server[0]")
	}
	if apiRootVar.DefaultValue != apiPrefix {
		t.Errorf("apiRoot DefaultValue = %q, want %q", apiRootVar.DefaultValue, apiPrefix)
	}
}

func TestRebuildCommunicationClient_NoServices_LeavesClientNil(t *testing.T) {
	smCtx := &SMContext{}
	// AMFProfile.NfServiceList is nil here.

	smCtx.RebuildCommunicationClient()

	if smCtx.CommunicationClient != nil {
		t.Errorf("expected CommunicationClient to remain nil when NfServiceList is nil")
	}
}

func TestRebuildCommunicationClient_NoNamfComm_LeavesClientNil(t *testing.T) {
	smCtx := &SMContext{}
	var nfService models.NFService
	nfService.SetServiceInstanceId("namf-evts")
	nfService.SetServiceName(models.SERVICENAME_NAMF_EVTS)
	nfService.SetApiPrefix("http://10.42.0.42:29518")
	var prof models.NFProfileDiscovery
	prof.SetNfInstanceId("amf-instance-2")
	prof.SetNfType(models.NFTYPE_AMF)
	prof.SetNfStatus(models.NFSTATUS_REGISTERED)
	prof.SetNfServiceList(map[string]models.NFService{"namf-evts": nfService})
	smCtx.AMFProfile = prof

	smCtx.RebuildCommunicationClient()

	if smCtx.CommunicationClient != nil {
		t.Errorf("expected CommunicationClient to remain nil when no namf-comm service is present")
	}
}

// Belt-and-braces: a fresh build replaces any previously held client.
func TestRebuildCommunicationClient_RebuildReplacesExistingClient(t *testing.T) {
	const firstApiPrefix = "http://10.42.0.10:29518"
	const secondApiPrefix = "http://10.42.0.20:29518"

	smCtx := &SMContext{}
	smCtx.AMFProfile = amfProfileWithNamfComm(firstApiPrefix)
	smCtx.RebuildCommunicationClient()
	if smCtx.CommunicationClient == nil {
		t.Fatalf("setup: expected non-nil CommunicationClient after first build")
	}
	first := smCtx.CommunicationClient

	smCtx.AMFProfile = amfProfileWithNamfComm(secondApiPrefix)
	smCtx.RebuildCommunicationClient()

	if smCtx.CommunicationClient == nil {
		t.Fatalf("expected non-nil CommunicationClient after second build")
	}
	if smCtx.CommunicationClient == first {
		t.Errorf("expected a fresh CommunicationClient instance after rebuild, got the same pointer")
	}
	apiRootVar := smCtx.CommunicationClient.GetConfig().Servers[0].Variables["apiRoot"]
	if !strings.Contains(apiRootVar.DefaultValue, "10.42.0.20") {
		t.Errorf("apiRoot DefaultValue = %q, expected it to reflect the second AMF endpoint", apiRootVar.DefaultValue)
	}
}

// A pending release and its PTI survive the round trip through the datastore's JSON: a restart must
// not make a session the SMF has decided to release look as though it were not being released.
func TestAPendingReleaseIsPersisted(t *testing.T) {
	// Written as StoreSmContextInDB writes it, read back as GetSMContextByRefInDB reads it.
	doc := ToBsonM(&SMContext{Ref: "urn:uuid:release", NwReleasePending: true, ReleasePti: 5})
	if doc == nil {
		t.Fatal("the session could not be encoded for the datastore")
	}
	if doc["nwReleasePending"] != true || doc["releasePti"] != float64(5) {
		t.Errorf("stored nwReleasePending %v, releasePti %v; want true, 5", doc["nwReleasePending"], doc["releasePti"])
	}
	// Decoded on their own: a bare context's zero-valued nested fields do not decode, and the fields
	// under test do not depend on them.
	var restored struct {
		NwReleasePending bool  `json:"nwReleasePending"`
		ReleasePti       uint8 `json:"releasePti"`
	}
	if err := json.Unmarshal(mapToByte(doc), &restored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !restored.NwReleasePending || restored.ReleasePti != 5 {
		t.Errorf("restored pending %v, PTI %d; want true, 5", restored.NwReleasePending, restored.ReleasePti)
	}
}

// A release is stored through the ordered writer, and the store waits for the write to be applied --
// but no longer than its bound.
func TestStoreSmContextLockedWaitsForTheOrderedWrite(t *testing.T) {
	prevQueues := smContextWriteQueues
	t.Cleanup(func() { smContextWriteQueues = prevQueues })
	queue := make(chan smContextWriteReq, 1)
	smContextWriteQueues = []chan smContextWriteReq{queue}

	applied := make(chan bson.M, 1)
	go func() {
		req := <-queue
		applied <- req.bsonDoc
		req.done <- nil
	}()
	smContext := &SMContext{Ref: "urn:uuid:ordered", NwReleasePending: true, ReleasePti: 3}
	if err := StoreSmContextLocked(smContext, 5*time.Second); err != nil {
		t.Fatalf("StoreSmContextLocked returned %v", err)
	}
	if doc := <-applied; doc["nwReleasePending"] != true {
		t.Errorf("the written document carries nwReleasePending %v, want true", doc["nwReleasePending"])
	}

	// Nobody applies this one: the wait gives up at its bound, and the write stays queued in order.
	if err := StoreSmContextLocked(smContext, 10*time.Millisecond); err == nil {
		t.Error("a write never applied was reported as stored")
	}
	if len(queue) != 1 {
		t.Error("the write was not queued")
	}
}

// A full shard queue does not hold the caller past the bound either: the bound covers queueing the
// write as well as applying it, and a write not accepted in time is not queued.
func TestStoreSmContextLockedDoesNotWaitOnAFullQueuePastItsBound(t *testing.T) {
	prevQueues := smContextWriteQueues
	t.Cleanup(func() { smContextWriteQueues = prevQueues })
	full := make(chan smContextWriteReq, 1)
	full <- smContextWriteReq{ref: "urn:uuid:ahead"}
	smContextWriteQueues = []chan smContextWriteReq{full}

	returned := make(chan error, 1)
	go func() { returned <- StoreSmContextLocked(&SMContext{Ref: "urn:uuid:behind"}, 20*time.Millisecond) }()
	select {
	case err := <-returned:
		if err == nil {
			t.Error("a write the full queue never accepted was reported as stored")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the store waited on the full queue past its bound")
	}
	if len(full) != 1 {
		t.Error("the queue's order changed")
	}
}
