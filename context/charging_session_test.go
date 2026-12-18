// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/charging"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/qos"
)

const chg10 = "c10"

func chargingDataWith(id string, ratingGroup int32, online, offline *bool) *models.ChargingData {
	chg := models.NewChargingData(id)
	chg.SetRatingGroup(ratingGroup)
	if online != nil {
		chg.SetOnline(*online)
	}
	if offline != nil {
		chg.SetOffline(*offline)
	}
	return chg
}

func ruleCharged(id, chgID string) *models.PccRule {
	rule := models.NewPccRule(id)
	if chgID != "" {
		rule.SetRefChgData([]string{chgID})
	}
	return rule
}

// The charging method of each rating group: an explicit online flag decides; online unset and offline set is offline; neither set is
// the SMF's default, online when online charging is configured; rules sharing a rating group that
// disagree make it online.
func TestEachRatingGroupsChargingMethod(t *testing.T) {
	yes, no := true, false
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{
		"online":     ruleCharged("online", chg10),
		"offline":    ruleCharged("offline", "c20"),
		"unset":      ruleCharged("unset", "c30"),
		"conflict-a": ruleCharged("conflict-a", "c40-online"),
		"conflict-b": ruleCharged("conflict-b", "c40-offline"),
	})
	decision.SetChgDecs(map[string]*models.ChargingData{
		chg10:         chargingDataWith(chg10, 10, &yes, nil),
		"c20":         chargingDataWith("c20", 20, nil, &yes),
		"c30":         chargingDataWith("c30", 30, nil, nil),
		"c40-online":  chargingDataWith("c40-online", 40, &yes, nil),
		"c40-offline": chargingDataWith("c40-offline", 40, &no, &yes),
	})

	for name, onlineByDefault := range map[string]bool{"offline by default": false, "online by default": true} {
		t.Run(name, func(t *testing.T) {
			saved := factory.SmfConfig
			t.Cleanup(func() { factory.SmfConfig = saved })
			cfg := &factory.Configuration{Charging: &factory.Charging{Enable: true}}
			if onlineByDefault {
				cfg.Charging.OnlineCharging = &factory.ChargingOnline{}
			}
			factory.SmfConfig = factory.Config{Configuration: cfg}

			smContext := NewSMContext(testSupi, 31)
			smContext.SmPolicyData.Initialize()
			smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

			want := map[uint32]bool{10: true, 20: false, 30: onlineByDefault, 40: true}
			if got := smContext.ChargingMethods(); len(got) != len(want) {
				t.Fatalf("methods %v, want %v", got, want)
			} else {
				for ratingGroup, online := range want {
					if got[ratingGroup] != online {
						t.Errorf("rating group %d online = %v, want %v", ratingGroup, got[ratingGroup], online)
					}
				}
			}
		})
	}
}

// recordingCHF is a CHF that counts the releases it receives and hands each create's request to
// creates, and each release's to released, if given.
func recordingCHF(t *testing.T, creates, released chan<- models.ChargingDataRequest) (*charging.CHF, *atomic.Int32) {
	t.Helper()
	var releases atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/release"):
			releases.Add(1)
			if released != nil {
				var request models.ChargingDataRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("the release does not decode: %v", err)
				}
				released <- request
			}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/chargingdata"):
			if creates != nil {
				var request models.ChargingDataRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("the create does not decode: %v", err)
				}
				creates <- request
			}
			w.Header().Set("Location", "/nchf-convergedcharging/v3/chargingdata/ref-9")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			if _, err := w.Write([]byte(`{"invocationTimeStamp":"2026-12-06T10:00:00Z","invocationSequenceNumber":1}`)); err != nil {
				t.Errorf("writing the answer: %v", err)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)
	discover := func(context.Context) (*models.SearchResult, error) {
		profile := models.NewNFProfileDiscovery("chf-9", models.NFTYPE_CHF, models.NFSTATUS_REGISTERED)
		service := models.NewNFService("chf-9-cc", models.SERVICENAME_NCHF_CONVERGEDCHARGING, nil,
			models.URISCHEME_HTTP, models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix(server.URL)
		profile.SetNfServices([]models.NFService{*service})
		return models.NewSearchResult(0, []models.NFProfileDiscovery{*profile}), nil
	}
	return charging.NewCHF(discover, nil), &releases
}

// Every path that ends a PDU session removes its context, and the charging data resource is
// released then, once, however many paths end it; a context removed again releases nothing more.
func TestRemovingTheContextReleasesItsChargingOnce(t *testing.T) {
	saved := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = saved })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled}}}
	chf, releases := recordingCHF(t, nil, nil)
	smContext := NewSMContext(testSupi, 32)
	session := charging.NewSession(chf, charging.Identity{}, charging.SessionInfo{Supi: testSupi}, charging.Limits{}, nil)
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	smContext.ChargingSession.Store(session)

	smContext.SMLock.Lock()
	RemoveSMContextLocked(smContext)
	RemoveSMContextLocked(smContext)
	smContext.SMLock.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for releases.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := releases.Load(); n != 1 {
		t.Errorf("the CHF received %d releases, want 1", n)
	}
}

// The charging method is re-derived from each decision committed, not frozen at the create: a policy
// update can move a rating group between online and offline.
func TestACommittedDecisionUpdatesTheChargingMethods(t *testing.T) {
	saved := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = saved })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		Charging: &factory.Charging{Enable: true}, KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled},
	}}

	creates := make(chan models.ChargingDataRequest, 1)
	chf, _ := recordingCHF(t, creates, nil)
	smContext := NewSMContext(testSupi, 33)
	smContext.SmPolicyData.Initialize()
	session := charging.NewSession(chf, charging.Identity{}, charging.SessionInfo{}, charging.Limits{}, map[uint32]bool{10: false})
	smContext.ChargingSession.Store(session)

	yes := true
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"r": ruleCharged("r", chg10)})
	decision.SetChgDecs(map[string]*models.ChargingData{chg10: chargingDataWith(chg10, 10, &yes, nil)})
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}
	if err := smContext.CommitSmPolicyDecision(true); err != nil {
		t.Fatalf("CommitSmPolicyDecision: %v", err)
	}

	// An online rating group is asked units for in the create.
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	create := <-creates
	asked := false
	for _, usage := range create.GetMultipleUnitUsage() {
		asked = asked || usage.GetRatingGroup() == 10 && usage.HasRequestedUnit()
	}
	if !asked {
		t.Error("rating group 10 is still charged offline after a committed decision made it online")
	}
}

// An establishment discarded -- its transfer failed, or the UE was sent a reject -- leaves the
// charging methods as the session took them from the establishment's decision while it was pending,
// though nothing of it was committed: the rollback's last usage of an online rating group is
// reported online, as the create asked units for it.
func TestADiscardedEstablishmentKeepsTheChargingMethods(t *testing.T) {
	saved := factory.SmfConfig
	t.Cleanup(func() { factory.SmfConfig = saved })
	disabled := false
	factory.SmfConfig = factory.Config{Configuration: &factory.Configuration{
		Charging: &factory.Charging{Enable: true}, KafkaInfo: factory.KafkaInfo{EnableKafka: &disabled},
	}}
	released := make(chan models.ChargingDataRequest, 1)
	chf, _ := recordingCHF(t, nil, released)
	smContext := NewSMContext(testSupi, 40)
	smContext.SmPolicyData.Initialize()

	yes := true
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"r": ruleCharged("r", chg10)})
	decision.SetChgDecs(map[string]*models.ChargingData{chg10: chargingDataWith(chg10, 10, &yes, nil)})
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}
	session := charging.NewSession(chf, charging.Identity{}, charging.SessionInfo{}, charging.Limits{}, smContext.ChargingMethods())
	smContext.ChargingSession.Store(session)
	if err := session.Create(context.Background()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := smContext.CommitSmPolicyDecision(false); err != nil {
		t.Fatalf("CommitSmPolicyDecision: %v", err)
	}
	session.Report([]charging.UsageReport{{RatingGroup: 10, TotalVolume: 5_000, Triggers: charging.UsageReportTriggers{Termination: true}}})
	session.Release(context.Background())

	select {
	case release := <-released:
		var containers []models.UsedUnitContainer
		for _, usage := range release.GetMultipleUnitUsage() {
			containers = append(containers, usage.GetUsedUnitContainer()...)
		}
		if len(containers) != 1 || containers[0].GetQuotaManagementIndicator() != models.QUOTAMANAGEMENTINDICATOR_ONLINE_CHARGING {
			t.Errorf("the release carries %+v, want the online rating group's last usage marked online", containers)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the CHF received no release")
	}
}

// A session established with no PCC rule keeps its default PDRs when an application rule is added,
// and they go on metering the rest of its traffic on the default rating group: that rating group
// keeps its charging method, online here, beside the added rule's.
func TestTheDefaultRatingGroupKeepsItsMethodWhenARuleIsAdded(t *testing.T) {
	withChargingOn(t, 7)
	factory.SmfConfig.Configuration.Charging.OnlineCharging = &factory.ChargingOnline{}
	smContext := NewSMContext(testSupi, 34)
	smContext.SmPolicyData.Initialize()
	iupf, anchor := twoNodePath(t, smContext)
	activate(t, smContext, iupf, anchor)
	smContext.Tunnel = NewUPTunnel()
	dataPath := NewDataPath()
	dataPath.FirstDPNode, dataPath.Activated = iupf, true
	smContext.Tunnel.AddDataPath(dataPath)

	no := false
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"app": ruleCharged("app", chg10)})
	decision.SetChgDecs(map[string]*models.ChargingData{chg10: chargingDataWith(chg10, 10, &no, nil)})
	smContext.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, decision)}

	got := smContext.ChargingMethods()
	if online, ok := got[7]; !ok || !online {
		t.Errorf("methods %v: the default rating group 7, still metered by the default PDRs, is not online", got)
	}
	if online, ok := got[10]; !ok || online {
		t.Errorf("methods %v: the added rule's rating group 10 is not offline", got)
	}
}

// A PCC rule named "default" has its PDRs stored under that name, as the default PDRs of a session
// established with no PCC rule are. They are the rule's, and an offline rule stays offline: read as
// the default PDRs, they put its rating group on the default method, online here.
func TestAPCCRuleNamedDefaultKeepsItsOwnMethod(t *testing.T) {
	withChargingOn(t, 7)
	factory.SmfConfig.Configuration.Charging.OnlineCharging = &factory.ChargingOnline{}
	smContext := NewSMContext(testSupi, 36)
	smContext.SmPolicyData.Initialize()
	_, anchor := twoNodePath(t, smContext)
	smContext.Tunnel = NewUPTunnel()
	dataPath := NewDataPath()
	dataPath.FirstDPNode, dataPath.Activated = anchor, true
	smContext.Tunnel.AddDataPath(dataPath)

	pdr, err := anchor.UPF.AddPDR()
	if err != nil {
		t.Fatalf("AddPDR: %v", err)
	}
	if err := smContext.AttachChargingURR(anchor, pdr, 10); err != nil {
		t.Fatalf("AttachChargingURR: %v", err)
	}
	anchor.UpLinkTunnel.PDR["default"] = pdr
	no := false
	smContext.SmPolicyData.SmCtxtPccRules.PccRules["default"] = ruleCharged("default", chg10)
	smContext.SmPolicyData.SmCtxtChargingData.ChargingData[chg10] = chargingDataWith(chg10, 10, &no, nil)

	got := smContext.ChargingMethods()
	if online, ok := got[10]; !ok || online {
		t.Errorf("methods %v: the offline rule named default does not leave rating group 10 offline", got)
	}
}

// Usage the SMF has counted reaches the charging session before its release. A report counted while
// the session ends is not lost between being counted and being delivered: its retransmission would
// be a duplicate, not counted again.
func TestTheReleaseWaitsForCountedUsageToBeDelivered(t *testing.T) {
	const seid = 78
	chf, _ := recordingCHF(t, nil, nil)
	smContext := NewSMContext(testSupi, 35)
	smContext.ChargingSession.Store(charging.NewSession(chf, charging.Identity{}, charging.SessionInfo{}, charging.Limits{}, nil))
	urr := &URR{URRID: 1, RatingGroup: 10}
	smContext.TrackURRs(seid, []*URR{urr})
	urr.State = RULE_CREATE

	inSink, delivered := make(chan struct{}), atomic.Bool{}
	saved := UsageSink
	UsageSink = func(*SMContext, []UsageReport) {
		close(inSink)
		time.Sleep(200 * time.Millisecond)
		delivered.Store(true)
	}
	t.Cleanup(func() { UsageSink = saved })

	go smContext.AcceptUsage(seid, []UsageReport{{URRID: 1, URSEQN: 0, UplinkVolume: 100}})
	<-inSink
	smContext.releaseCharging()

	if !delivered.Load() {
		t.Error("the release started while counted usage was still on its way to the charging session")
	}
}
