// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
//
// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/Npcf_SMPolicyControl"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/charging"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/adapter"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// The upf-adapter dispatcher carries its own copy of the release-and-adopt block, so it needs its
// own proof that the report goes out. The two handlers are mutually exclusive and have drifted
// before -- one function with two call sites only prevents that if both call sites are pinned.
func TestAdapterEstablishmentResponseReportsTheUpfAllocatedAddress(t *testing.T) {
	const (
		smfIpv4 = "192.168.139.18"
		upfIpv4 = "192.168.100.2"
	)

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(models.SmPolicyDecision{}); err != nil {
			t.Errorf("encode decision: %v", err)
		}
	}))
	defer server.Close()

	if factory.SmfConfig.Configuration == nil {
		factory.SmfConfig = factory.Config{
			Configuration: &factory.Configuration{
				KafkaInfo:        factory.KafkaInfo{EnableKafka: new(bool)},
				EnableUpfAdapter: true,
			},
		}
	}

	nodeID := smf_context.NewNodeID("3.3.3.3")
	// Registered, so that the response is handled to the end rather than refused after the
	// address has been reported.
	smf_context.NewUPF(nodeID, nil)
	t.Cleanup(func() { smf_context.RemoveUPFNodeByNodeID(*nodeID) })
	smContext := smf_context.NewSMContext("imsi-001010123456798", 10)
	smContext.Tunnel = &smf_context.UPTunnel{
		DataPathPool: smf_context.DataPathPool{
			10: &smf_context.DataPath{
				IsDefaultPath: true,
				FirstDPNode: &smf_context.DataPathNode{
					UPF:          &smf_context.UPF{NodeID: *nodeID},
					UpLinkTunnel: &smf_context.GTPTunnel{},
				},
			},
		},
	}
	smContext.AllocateLocalSEIDForDataPath(&smf_context.DataPath{
		FirstDPNode: &smf_context.DataPathNode{UPF: &smf_context.UPF{NodeID: *nodeID}},
	})
	seid := smContext.PFCPContext[nodeID.ResolveNodeIdToIp().String()].LocalSEID

	cfg := Npcf_SMPolicyControl.NewConfiguration()
	serverConfig := &cfg.Servers[0]
	apiRootVar := serverConfig.Variables["apiRoot"]
	apiRootVar.DefaultValue = server.URL
	serverConfig.Variables["apiRoot"] = apiRootVar
	smContext.SMPolicyClient = Npcf_SMPolicyControl.NewAPIClient(cfg)
	smContext.PolicyReportedIpv4 = smfIpv4

	allocator, err := smf_context.NewIPAllocator("192.168.139.0/24")
	if err != nil {
		t.Fatalf("build the UE IP allocator: %v", err)
	}
	smContext.DNNInfo = &smf_context.SnssaiSmfDnnInfo{UeIPAllocator: allocator}
	smContext.PDUAddress = &smf_context.UeIpAddr{Ip: net.ParseIP(smfIpv4)}
	chargedAddress := chargedAtStubCHF(t, smContext)

	adapter.InsertPfcpTxn(1, nodeID)
	rsp := message.NewSessionEstablishmentResponse(
		0, 0, seid, 1, 0,
		ie.NewCause(ie.CauseRequestAccepted),
		ie.NewNodeID("3.3.3.3", "", ""),
		ie.NewRecoveryTimeStamp(time.Now()),
		ie.NewFSEID(0xABCD, net.ParseIP("3.3.3.3"), nil),
		ie.NewCreatedPDR(
			ie.NewFTEID(0, 4321, net.ParseIP("192.168.1.1"), nil, 0),
			ie.NewUEIPAddress(0x02, upfIpv4, "", 0, 0),
		),
	)

	if err := adapter.HandlePfcpSessionEstablishmentResponse(&udp.Message{
		RemoteAddr:  &net.UDPAddr{IP: net.ParseIP("3.3.3.3"), Port: 8805},
		PfcpMessage: rsp,
	}); err != nil {
		t.Fatalf("the establishment response was refused: %v", err)
	}

	if smContext.PDUAddress == nil || smContext.PDUAddress.Ip.String() != upfIpv4 {
		t.Fatalf("the adapter handler did not adopt the UPF address; PDUAddress = %+v", smContext.PDUAddress)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("PCF was called %d times by the adapter establishment response, want 1", got)
	}
	if smContext.PolicyReportedIpv4 != upfIpv4 {
		t.Errorf("PolicyReportedIpv4 = %q, want %q", smContext.PolicyReportedIpv4, upfIpv4)
	}
	// The charging session identifies the PDU session by the UPF's address from here on.
	if got := chargedAddress(); got != upfIpv4 {
		t.Errorf("the charging release names UE address %q, want the UPF's %q", got, upfIpv4)
	}
}

// chargedAtStubCHF gives smContext a charging session whose resource a stub CHF has created, with no
// UE address, and returns a function that releases it and gives the UE address its release names.
func chargedAtStubCHF(t *testing.T, smContext *smf_context.SMContext) func() string {
	t.Helper()
	released := make(chan models.ChargingDataRequest, 1)
	chf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/release") {
			var request models.ChargingDataRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("the release does not decode: %v", err)
			}
			released <- request
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Location", "/nchf-convergedcharging/v3/chargingdata/ref-w")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
			t.Errorf("writing the answer: %v", err)
		}
	}))
	t.Cleanup(chf.Close)
	discover := func(context.Context) (*models.SearchResult, error) {
		profile := models.NewNFProfileDiscovery("chf-w", models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
		service := models.NewNFService("chf-w-cc", models.SERVICENAME_NCHF_CONVERGEDCHARGING, nil,
			models.URISCHEME_HTTP, models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix(chf.URL)
		profile.SetNfServices([]models.NFService{*service})
		return models.NewSearchResult(0, []models.NFProfileDiscovery{*profile}), nil
	}
	session := charging.NewSession(charging.NewCHF(discover, nil), charging.Identity{},
		charging.SessionInfo{Supi: smContext.Supi}, charging.Limits{}, nil)
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	smContext.ChargingSession.Store(session)
	return func() string {
		session.Release(context.Background())
		select {
		case request := <-released:
			info := request.GetPDUSessionChargingInformation()
			pdu := info.GetPduSessionInformation()
			address := pdu.GetPduAddress()
			return address.GetPduIPv4Address()
		case <-time.After(3 * time.Second):
			t.Fatal("the CHF received no release")
			return ""
		}
	}
}
