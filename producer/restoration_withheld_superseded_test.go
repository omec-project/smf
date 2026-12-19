// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/context"
	"github.com/prometheus/client_golang/prometheus"
)

// A release that is superseded after it last looked, and before it holds the session, must leave
// the session to the run that superseded it. That run restores it against the incarnation that is
// current; releasing it then removes a session that is carrying traffic again and sends its UE a
// Release Command.
func TestAReleaseSupersededBeforeItHoldsASessionLeavesItToTheLaterRestoration(t *testing.T) {
	restoreQuickly(t)
	calls := captureLI(t)
	const nodeIP = supersededReleaseNode
	nodeID := *context.NewNodeID(nodeIP)
	associatedUpfAt(t, nodeIP)
	restorationsInProgress.Delete(nodeIP)
	t.Cleanup(func() { restorationsInProgress.Delete(nodeIP) })

	// The AMF counts the Release Commands it is asked to deliver.
	var releaseCommands atomic.Int32
	amf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/n1-n2-messages") {
			releaseCommands.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"cause":"N1_N2_TRANSFER_INITIATED"}`)); err != nil {
				t.Error(err)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(amf.Close)

	session := sessionOn(t, "imsi-208930000000920", 1, nodeIP)
	t.Cleanup(func() { context.RemoveSMContext(session.Ref) })
	servedBy(session, amf.URL)

	// Between the release's last look at whether it was superseded and its taking the session's
	// lock, the node restarts again: the restoration for that restart supersedes the release,
	// re-issues the session, and the node accepts it. The release goes on only once that
	// restoration has finished, so whatever the release then records about the node is the last
	// word on it, and a superseded release that records anything is seen to.
	const acceptedAs = 4242
	interleaved, laterRunFinished := false, false
	beforeWithheldRelease = func() {
		RestoreSessionsOnUPF(nodeID, time.Unix(1_790_000_960, 0))
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !laterRunFinished {
			session.SMLock.Lock()
			if pfcp := session.PFCPContext[nodeIP]; pfcp.RemoteSEID == 0 && pfcp.ClearedByRestoration {
				pfcp.RemoteSEID = acceptedAs
				interleaved = true
			}
			session.SMLock.Unlock()
			// The later run is recorded against the node until it has finished.
			_, running := restorationsInProgress.Load(nodeIP)
			laterRunFinished = interleaved && !running
			time.Sleep(time.Millisecond)
		}
	}
	t.Cleanup(func() { beforeWithheldRelease = nil })

	// Counters, so read as what this test adds to them.
	releasedBefore := restorationOutcomeOn(t, "released")
	restoredBefore := restorationOutcomeOn(t, "restored")

	if !ReleaseSessionsOnUPF(nodeID, nodeIP, time.Unix(1_790_000_900, 0)) {
		t.Fatal("precondition: the release did not start")
	}
	waitForBackgroundRestorations(t)

	if !interleaved || !laterRunFinished {
		t.Fatal("precondition: the later restoration did not re-issue the session and finish between the " +
			"release's check and its taking the session's lock")
	}
	session.SMLock.Lock()
	state, remoteSEID := session.SMContextState, session.PFCPContext[nodeIP].RemoteSEID
	session.SMLock.Unlock()
	if state == context.SmStateRelease {
		t.Errorf("the superseded release removed a session the later restoration had restored")
	}
	if context.GetSMContextInPool(session.Ref) == nil {
		t.Errorf("the restored session is no longer in the pool")
	}
	if remoteSEID != acceptedAs {
		t.Errorf("the restored session's remote identifier is %d, want %d", remoteSEID, acceptedAs)
	}
	if got := releaseCommands.Load(); got != 0 {
		t.Errorf("the UE of the restored session was sent %d Release Command(s), want none", got)
	}
	if calls.released != 0 || calls.untasked != 0 {
		t.Errorf("the restored session's release was reported %d time(s) and its triggers withdrawn %d "+
			"time(s), want neither", calls.released, calls.untasked)
	}
	if got := unrestoredOn(t, nodeIP); got != 0 {
		t.Errorf("the node reports %v session(s) without service, want 0: its only session was restored", got)
	}
	if got := restorationOutcomeOn(t, "released") - releasedBefore; got != 0 {
		t.Errorf("the node counts %v more session(s) released, want 0: its only session was restored", got)
	}
	if got := restorationOutcomeOn(t, "restored") - restoredBefore; got != 1 {
		t.Errorf("the node counts %v more session(s) restored, want 1", got)
	}
}

// The question is asked once the release holds the session's lock. A run superseded while it waits
// for that lock was not superseded when its caller last looked, and the later run re-issues the
// session under the same lock, so nothing else orders the two.
func TestAReleaseAsksWhetherItWasSupersededOnceItHoldsTheSession(t *testing.T) {
	calls := captureLI(t)
	wait := lockAcquireTimeout
	lockAcquireTimeout = 5 * time.Second
	t.Cleanup(func() { lockAcquireTimeout = wait })

	session := sessionOn(t, "imsi-208930000000921", 1, "10.30.1.21")
	t.Cleanup(func() { context.RemoveSMContext(session.Ref) })
	run := &restorationRun{recovery: time.Unix(1_790_000_900, 0)}

	session.SMLock.Lock()
	result := make(chan error, 1)
	go func() { result <- releaseOneSession(session, run) }()
	// Long enough for the release to be waiting for the lock. Should it not be yet, it still finds
	// the run superseded, so this cannot fail a release that asks under the lock.
	time.Sleep(20 * time.Millisecond)
	run.supersede()
	session.SMLock.Unlock()

	if err := <-result; !errors.Is(err, errRunSuperseded) {
		t.Errorf("the release returned %v, want %v", err, errRunSuperseded)
	}
	session.SMLock.Lock()
	state := session.SMContextState
	session.SMLock.Unlock()
	if state == context.SmStateRelease || context.GetSMContextInPool(session.Ref) == nil {
		t.Errorf("a run superseded while it waited for the session released it")
	}
	if calls.released != 0 || calls.untasked != 0 {
		t.Errorf("the session's release was reported %d time(s) and its triggers withdrawn %d time(s), "+
			"want neither", calls.released, calls.untasked)
	}
}

// supersededReleaseNode is the user plane the superseded-release test restarts.
const supersededReleaseNode = "10.30.1.20"

// restorationOutcomeOn reads how many of that user plane's sessions this SMF counts under outcome.
func restorationOutcomeOn(t *testing.T, outcome string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gathering metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "smf_upf_restoration_sessions_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["upf"] == supersededReleaseNode && labels["outcome"] == outcome {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// servedBy names peerURL as the session's AMF, so a Release Command for it is observable there.
func servedBy(session *context.SMContext, peerURL string) {
	session.SMLock.Lock()
	defer session.SMLock.Unlock()
	session.Supi = session.Identifier
	session.AnType = models.ACCESSTYPE__3_GPP_ACCESS
	session.AMFProfile.SetNfInstanceId("nf")
	session.AMFProfile.SetNfType(models.NFTYPE_AMF)
	session.AMFProfile.SetNfStatus(models.NFSTATUS_REGISTERED)
	var service models.NFService
	service.SetServiceInstanceId(string(models.SERVICENAME_NAMF_COMM))
	service.SetServiceName(models.SERVICENAME_NAMF_COMM)
	service.SetApiPrefix(peerURL)
	service.SetNfServiceStatus(models.NFSERVICESTATUS_REGISTERED)
	service.SetScheme(models.URISCHEME_HTTP)
	session.AMFProfile.SetNfServiceList(map[string]models.NFService{service.GetServiceInstanceId(): service})
}
