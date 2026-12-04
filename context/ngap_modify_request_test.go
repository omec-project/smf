// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"testing"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/ngap/v2/aper"
	"github.com/omec-project/ngap/v2/ngapType"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/qos"
	"go.uber.org/zap"
)

// modifyingContext is a session with a modification pending that adds two dedicated QoS flows,
// which is what an application function asking for audio and video produces.
// Repeated across the context tests; goconst asks for names.
const (
	testRuleID1         = "rule-1"
	testSessionAmbr     = "50 Mbps"
	testUnparsableQosID = "not-a-number"
)

func modifyingContext(t *testing.T, added map[string]*models.QosData) *SMContext {
	t.Helper()

	ctx := &SMContext{
		Supi:          "imsi-208930100007487",
		PDUSessionID:  10,
		SubPduSessLog: zap.NewNop().Sugar(),
		SubCtxLog:     zap.NewNop().Sugar(),
	}
	sessionRule := models.NewSessionRule(testRuleID1)
	sessionRule.SetAuthSessAmbr(*models.NewAmbr(testSessionAmbr, testSessionAmbr))
	authDefQos := models.NewAuthorizedDefaultQos()
	authDefQos.SetVar5qi(9)
	sessionRule.SetAuthDefQos(*authDefQos)
	ctx.SmPolicyData.SmCtxtSessionRules.ActiveRule = sessionRule
	// A default flow exists, so the old behaviour had something to fall back on. If the list is
	// still built from it, the assertions below catch that rather than passing on an empty session.
	defQos := models.NewQosData("1")
	defQos.SetVar5qi(9)
	defQos.SetDefQosFlowIndication(true)
	ctx.SmPolicyData.SmCtxtQosData.QosData = map[string]*models.QosData{"1": defQos}

	// Built through the real delta function rather than a test-only constructor, so the test
	// exercises the same shape production produces.
	pcfQosData := make(map[string]*models.QosData, len(added)+1)
	pcfQosData["1"] = defQos
	for id, qd := range added {
		pcfQosData[id] = qd
	}
	ctx.SmPolicyUpdates = []*qos.PolicyUpdate{{
		QosFlowUpdate: qos.GetQosFlowDescUpdate(pcfQosData, ctx.SmPolicyData.SmCtxtQosData.QosData),
	}}
	return ctx
}

func decodeModifyRequest(t *testing.T, encoded []byte) *ngapType.QosFlowAddOrModifyRequestList {
	t.Helper()

	transfer := ngapType.PDUSessionResourceModifyRequestTransfer{}
	if err := aper.UnmarshalWithParams(encoded, &transfer, "valueExt"); err != nil {
		t.Fatalf("the transfer this SMF produced does not decode: %v", err)
	}
	for _, ie := range transfer.ProtocolIEs.List {
		if ie.Id.Value == ngapType.ProtocolIEIDQosFlowAddOrModifyRequestList {
			return ie.Value.QosFlowAddOrModifyRequestList
		}
	}
	return nil
}

func assertGBR(t *testing.T, item ngapType.QosFlowAddOrModifyRequestItem, want *ngapType.GBRQosInformation) {
	t.Helper()
	if item.QosFlowLevelQosParameters == nil {
		t.Fatalf("QFI %d has no QoS parameters", item.QosFlowIdentifier.Value)
	}
	gbr := item.QosFlowLevelQosParameters.GBRQosInformation
	if (gbr == nil) != (want == nil) || (gbr != nil && *gbr != *want) {
		t.Errorf("QFI %d GBR QoS information = %+v, want %+v", item.QosFlowIdentifier.Value, gbr, want)
	}
}

// The radio must be asked about every flow the modification concerns.
//
// The request used to carry exactly one item, taken from the session's default flow indication.
// So a modification adding dedicated flows asked the radio about none of them: the UE was told
// about all of them over NAS while the radio was told about one, which is the divergence the
// realignment procedure exists to repair — manufactured in the request itself. Observed on a
// cluster as NAS rules for QFI 2 and QFI 3 with the gNB asked about QFI 2 alone.
func TestModifyRequestCarriesEveryFlowTheModificationConcerns(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData1.SetMaxbrUl("128 Kbps")
	qosData1.SetMaxbrDl("1.5 Mbps")
	qosData1.SetGbrUl("64 Kbps")
	qosData1.SetGbrDl("96kbps")
	qosData2 := models.NewQosData("3")
	qosData2.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		"2": qosData1,
		"3": qosData2,
	})

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeModifyRequest(t, encoded)
	if list == nil {
		t.Fatal("no QoS flow add-or-modify list in the request")
	}
	if len(list.List) != 2 {
		t.Fatalf("flows in the request = %d, want 2: the radio must be asked about every flow the UE is told about", len(list.List))
	}

	seen := map[int64]bool{}
	for _, item := range list.List {
		seen[item.QosFlowIdentifier.Value] = true
		var want *ngapType.GBRQosInformation
		if item.QosFlowIdentifier.Value == 2 {
			want = &ngapType.GBRQosInformation{
				MaximumFlowBitRateDL:    ngapType.BitRate{Value: 1500000},
				MaximumFlowBitRateUL:    ngapType.BitRate{Value: 128000},
				GuaranteedFlowBitRateDL: ngapType.BitRate{Value: 96000},
				GuaranteedFlowBitRateUL: ngapType.BitRate{Value: 64000},
			}
		} else {
			// 5QI 2 is GBR with no configured rates: the IE is still required, guaranteeing zero
			// under the session AMBR.
			want = &ngapType.GBRQosInformation{
				MaximumFlowBitRateDL: ngapType.BitRate{Value: 50000000},
				MaximumFlowBitRateUL: ngapType.BitRate{Value: 50000000},
			}
		}
		assertGBR(t, item, want)
	}
	for _, want := range []int64{2, 3} {
		if !seen[want] {
			t.Errorf("QFI %d is missing from the request; the UE will believe it exists and the radio will not have built it", want)
		}
	}
	if seen[1] {
		t.Error("the default flow was included; this modification does not concern it")
	}
}

// A modification that names no flows still has to ask about something, and the default flow is
// the right fallback — that is the one case the old single-item behaviour was correct for.
func TestModifyRequestFallsBackToTheDefaultFlowWhenNoFlowsAreNamed(t *testing.T) {
	ctx := modifyingContext(t, nil)

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeModifyRequest(t, encoded)
	if list == nil || len(list.List) != 1 {
		t.Fatalf("flows in the request = %v, want exactly the default flow", list)
	}
	if got := list.List[0].QosFlowIdentifier.Value; got != 1 {
		t.Errorf("QFI = %d, want the default flow 1", got)
	}
	assertGBR(t, list.List[0], nil)
}

func TestModifyRequestUsesConfiguredGBRForDefaultFlow(t *testing.T) {
	ctx := modifyingContext(t, nil)
	// A GBR default flow, as a DNN configuration may set up (TS 23.501 clause 5.7.2.7).
	ctx.SmPolicyData.SmCtxtSessionRules.ActiveRule.AuthDefQos.SetVar5qi(1)
	defaultFlow := ctx.SmPolicyData.SmCtxtQosData.QosData["1"]
	defaultFlow.SetMaxbrUl("128 Kbps")
	defaultFlow.SetGbrUl("64 Kbps")

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	list := decodeModifyRequest(t, encoded)
	if list == nil || len(list.List) != 1 {
		t.Fatalf("flows in the request = %v, want exactly the default flow", list)
	}
	assertGBR(t, list.List[0], &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL:    ngapType.BitRate{Value: 128000},
		GuaranteedFlowBitRateUL: ngapType.BitRate{Value: 64000},
	})
}

func TestModifyRequestUsesModifiedFlowGBR(t *testing.T) {
	ctx := modifyingContext(t, nil)
	committed := models.NewQosData("2")
	committed.SetVar5qi(1)
	committed.SetGbrUl("32 Kbps")
	ctx.SmPolicyData.SmCtxtQosData.QosData["2"] = committed
	modified := models.NewQosData("2")
	modified.SetVar5qi(1)
	modified.SetMaxbrUl("64 Kbps")
	modified.SetGbrUl("64 Kbps")
	ctx.SmPolicyUpdates[0].QosFlowUpdate = qos.GetQosFlowDescUpdate(
		map[string]*models.QosData{"2": modified}, ctx.SmPolicyData.SmCtxtQosData.QosData)

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	list := decodeModifyRequest(t, encoded)
	if list == nil || len(list.List) != 1 || list.List[0].QosFlowIdentifier.Value != 2 {
		t.Fatalf("flows in the request = %v, want modified flow 2", list)
	}
	assertGBR(t, list.List[0], &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL:    ngapType.BitRate{Value: 64000},
		GuaranteedFlowBitRateUL: ngapType.BitRate{Value: 64000},
	})
}

func TestModifyRequestUsesDecisionGBRForDefaultFlow(t *testing.T) {
	ctx := modifyingContext(t, nil)
	committed := ctx.SmPolicyData.SmCtxtQosData.QosData["1"]
	committed.SetGbrUl("32 Kbps")
	decided := models.NewQosData("1")
	decided.SetVar5qi(1)
	decided.SetDefQosFlowIndication(true)
	decided.SetMaxbrUl("256 Kbps")
	decided.SetGbrUl("128 Kbps")
	decision := models.NewSmPolicyDecision()
	decision.SetQosDecs(map[string]*models.QosData{"1": decided})
	ctx.SmPolicyUpdates[0].SmPolicyDecision = decision

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	list := decodeModifyRequest(t, encoded)
	if list == nil || len(list.List) != 1 {
		t.Fatalf("flows in the request = %v, want exactly the default flow", list)
	}
	assertGBR(t, list.List[0], &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL:    ngapType.BitRate{Value: 256000},
		GuaranteedFlowBitRateUL: ngapType.BitRate{Value: 128000},
	})
}

// An invalid GBR flow must fail the build: dropping only its GBR QoS Flow Information would still
// send the flow, without the admission parameters TS 38.413 requires for a GBR QoS flow.
func TestModifyRequestRejectsInvalidGBRFlow(t *testing.T) {
	invalid := models.NewQosData("2")
	invalid.SetVar5qi(1)
	invalid.SetMaxbrUl("64 Kbps")
	invalid.SetGbrUl("128 Kbps")
	ctx := modifyingContext(t, map[string]*models.QosData{"2": invalid})

	if encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx); err == nil {
		t.Fatalf("build succeeded with %d bytes, want an error for GFBR above MFBR", len(encoded))
	}
}

// TS 38.413 clause 8.2.3.4: the radio fails a GBR flow that arrives without GBR QoS Flow
// Information, so a GBR 5QI with no configured guarantee still carries the IE, guaranteeing zero.
func TestModifyRequestCarriesGBRInformationForGBRFlowWithoutGuaranteedRate(t *testing.T) {
	flow := models.NewQosData("2")
	flow.SetVar5qi(1)
	flow.SetMaxbrUl("64 Kbps")
	ctx := modifyingContext(t, map[string]*models.QosData{"2": flow})

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	list := decodeModifyRequest(t, encoded)
	if list == nil || len(list.List) != 1 {
		t.Fatalf("flows in the request = %v, want flow 2", list)
	}
	assertGBR(t, list.List[0], &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL: ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL: ngapType.BitRate{Value: 64000},
	})
}

func TestModifyRequestRejectsInvalidDefaultFlowGBR(t *testing.T) {
	ctx := modifyingContext(t, nil)
	ctx.SmPolicyData.SmCtxtSessionRules.ActiveRule.AuthDefQos.SetVar5qi(1)
	defaultFlow := ctx.SmPolicyData.SmCtxtQosData.QosData["1"]
	defaultFlow.SetMaxbrDl("1 Mbps")
	defaultFlow.SetGbrDl("2 Mbps")

	if _, err := BuildPDUSessionResourceModifyRequestTransfer(ctx); err == nil {
		t.Fatal("build succeeded, want an error for default flow GFBR above MFBR")
	}
}

func TestBuildGBRQosInformationRejectsUnusableRates(t *testing.T) {
	for name, set := range map[string]func(*models.QosData){
		"MFBR above NGAP range": func(f *models.QosData) { f.SetMaxbrUl("4001 Tbps") },
		"unparsable MFBR":       func(f *models.QosData) { f.SetMaxbrDl("invalid") },
		"negative GFBR":         func(f *models.QosData) { f.SetGbrUl("-1 Kbps") },
		"unparsable GFBR":       func(f *models.QosData) { f.SetGbrDl("fast") },
	} {
		t.Run(name, func(t *testing.T) {
			flow := models.NewQosData("2")
			flow.SetMaxbrUl("1 Mbps")
			flow.SetMaxbrDl("1 Mbps")
			flow.SetGbrUl("128 Kbps")
			flow.SetGbrDl("128 Kbps")
			set(flow)
			if got, err := buildGBRQosInformation(1, flow, nil); err == nil {
				t.Errorf("GBR information = %+v, want an error", got)
			}
		})
	}
}

func TestBuildGBRQosInformationConvertsBitRates(t *testing.T) {
	for _, test := range []struct {
		rate    string
		want    int64
		wantErr bool
	}{
		{rate: "128 kbps", want: 128000},
		{rate: "128Kbps", want: 128000},
		{rate: "1.5 Mbps", want: 1500000},
		{rate: " 2mbps ", want: 2000000},
		{rate: "1500 bps", want: 1500},
		{rate: "4 Tbps", want: 4000000000000},
		{rate: "0 bps", want: 0},
		{rate: "4.1 Tbps", wantErr: true},
		{rate: "18446744073709551616 bps", wantErr: true},
		{rate: "NaN Mbps", wantErr: true},
		{rate: "Inf Mbps", wantErr: true},
		{rate: "invalid", wantErr: true},
	} {
		t.Run(test.rate, func(t *testing.T) {
			flow := models.NewQosData("2")
			flow.SetMaxbrUl(test.rate)
			flow.SetMaxbrDl("0 bps")
			flow.SetGbrDl("0 bps")
			flow.SetGbrUl(test.rate)
			got, err := buildGBRQosInformation(1, flow, nil)
			if test.wantErr {
				if err == nil {
					t.Errorf("GBR information = %+v, want an error", got)
				}
				return
			}
			if err != nil || got == nil || got.GuaranteedFlowBitRateUL.Value != test.want ||
				got.MaximumFlowBitRateUL.Value != test.want {
				t.Errorf("GBR information = %+v, err = %v, want %d bps", got, err, test.want)
			}
		})
	}
}

func TestBuildGBRQosInformationNilFlow(t *testing.T) {
	if got, err := buildGBRQosInformation(9, nil, nil); got != nil || err != nil {
		t.Errorf("GBR information = %+v, err = %v, want neither for a non-GBR flow with no data", got, err)
	}
	if got, err := buildGBRQosInformation(200, nil, nil); got != nil || err != nil {
		t.Errorf("GBR information = %+v, err = %v, want neither for an unknown 5QI with no data", got, err)
	}
	if got, err := buildGBRQosInformation(1, nil, nil); err != nil || got == nil || *got != (ngapType.GBRQosInformation{}) {
		t.Errorf("GBR information = %+v, err = %v, want an all-zero IE for a GBR 5QI with no data", got, err)
	}
}

// TS 38.413 clause 9.3.1.12: the IE is required for GBR QoS flows and ignored otherwise.
func TestBuildGBRQosInformationGatesOnResourceType(t *testing.T) {
	for _, test := range []struct {
		fiveQI int32
		want   bool
	}{
		{1, true}, {65, true}, {82, true}, // standardized GBR and delay-critical GBR
		{5, false}, {9, false}, {80, false}, // standardized non-GBR
		{200, true}, // not standardized: the configured guarantee decides
	} {
		flow := models.NewQosData("2")
		flow.SetVar5qi(test.fiveQI)
		flow.SetMaxbrUl("1 Mbps")
		flow.SetGbrUl("500 Kbps")
		got, err := buildGBRQosInformation(test.fiveQI, flow, nil)
		if err != nil {
			t.Errorf("5QI %d: unexpected error %v", test.fiveQI, err)
			continue
		}
		if !test.want {
			if got != nil {
				t.Errorf("5QI %d GBR information = %+v, want none for a non-GBR 5QI", test.fiveQI, got)
			}
			continue
		}
		if got == nil || got.MaximumFlowBitRateUL.Value != 1000000 || got.GuaranteedFlowBitRateUL.Value != 500000 {
			t.Errorf("5QI %d GBR information = %+v, want configured UL rates", test.fiveQI, got)
		}
	}
}

// A rate cap alone does not make a flow GBR.
func TestBuildGBRQosInformationOmitsIEWithoutGuaranteedRate(t *testing.T) {
	flow := models.NewQosData("2")
	flow.SetMaxbrUl("1 Mbps")
	if got, err := buildGBRQosInformation(200, flow, nil); got != nil || err != nil {
		t.Errorf("GBR information = %+v, err = %v, want neither when only a maximum rate is configured", got, err)
	}
}

func TestBuildGBRQosInformationRejectsGuaranteedRateAboveMaximum(t *testing.T) {
	flow := models.NewQosData("2")
	flow.SetVar5qi(1)
	flow.SetMaxbrUl("10 Kbps")
	flow.SetGbrUl("11 Kbps")
	flow.SetMaxbrDl("20 Kbps")
	flow.SetGbrDl("10 Kbps")
	if got, err := buildGBRQosInformation(1, flow, nil); err == nil {
		t.Errorf("GBR information = %+v, want an error when uplink GFBR exceeds MFBR", got)
	}

	flow.SetMaxbrUl("11 Kbps")
	if got, err := buildGBRQosInformation(1, flow, nil); err != nil || got == nil ||
		got.MaximumFlowBitRateUL.Value != 11000 || got.GuaranteedFlowBitRateUL.Value != 11000 {
		t.Errorf("GBR information = %+v, err = %v, want UL MFBR and GFBR both 11000 bps", got, err)
	}

	flow.SetGbrDl("21 Kbps")
	if got, err := buildGBRQosInformation(1, flow, nil); err == nil {
		t.Errorf("GBR information = %+v, want an error when downlink GFBR exceeds MFBR", got)
	}
}

// A guarantee with no maximum rate takes the session AMBR as its maximum, as the user plane does,
// rather than being rejected against a zero maximum.
func TestBuildGBRQosInformationFallsBackToSessionAMBR(t *testing.T) {
	flow := models.NewQosData("2")
	flow.SetGbrUl("10 Mbps")
	sessionRule := models.NewSessionRule(testRuleID1)
	sessionRule.SetAuthSessAmbr(*models.NewAmbr("25 Mbps", "50 Mbps"))

	got, err := buildGBRQosInformation(1, flow, sessionRule)
	want := &ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL:    ngapType.BitRate{Value: 25000000},
		GuaranteedFlowBitRateUL: ngapType.BitRate{Value: 10000000},
	}
	if err != nil || got == nil || *got != *want {
		t.Errorf("GBR information = %+v, err = %v, want %+v", got, err, want)
	}

	flow.SetMaxbrUl("12 Mbps")
	got, err = buildGBRQosInformation(1, flow, sessionRule)
	want.MaximumFlowBitRateUL.Value = 12000000
	if err != nil || got == nil || *got != *want {
		t.Errorf("GBR information with explicit UL MBR = %+v, err = %v, want %+v", got, err, want)
	}

	flow.SetGbrUl("30 Mbps")
	flow.SetMaxbrUl("")
	if got, err := buildGBRQosInformation(1, flow, sessionRule); err == nil {
		t.Errorf("GBR information = %+v, want an error when GFBR exceeds the AMBR fallback", got)
	}
}

// A corrective modification carries only deletions, and the radio must not be asked to modify a
// flow that was never in question.
//
// After a partial rejection the SMF withdraws the flows the radio refused. Those flows were never
// built at the radio, so the correct N2 content is nothing — the UE needs the NAS withdrawal and
// the user plane needs its rules removed, but the radio has no state to change. The no-flows
// fallback above was written for a modification that names none at all, such as a session-AMBR
// change, and a delete-only update reaches it too. Falling back there spends a radio
// reconfiguration per partial rejection to re-assert a flow nobody asked about, which on a
// constrained air interface is exactly the cost the rest of this work is careful about.
func TestCorrectiveModificationDoesNotAskTheRadioAboutTheDefaultFlow(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData2 := models.NewQosData("3")
	qosData2.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		"2": qosData1,
		"3": qosData2,
	})

	// The radio refused flow 3; RemoveFlows prunes the pending update to what was established and
	// returns the delete-only corrective, which is what the realignment sends.
	corrective := ctx.SmPolicyUpdates[0].RemoveFlows(qos.RefusedFlowSet([]int64{3}))
	if corrective == nil {
		t.Fatal("no corrective was produced, so the rest of this test would pass vacuously")
	}
	ctx.SmPolicyUpdates = []*qos.PolicyUpdate{corrective}

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("building the corrective transfer failed: %v", err)
	}

	list := decodeModifyRequest(t, encoded)
	if list == nil {
		return // nothing asked of the radio, which is the correct answer
	}
	var qfis []int64
	for _, item := range list.List {
		qfis = append(qfis, item.QosFlowIdentifier.Value)
	}
	t.Errorf("the corrective asked the radio to add or modify QoS flow(s) %v; it carries only deletions, so the radio should be asked for nothing",
		qfis)
}

// A QoS identifier that does not parse must not reach the radio as QFI 0.
//
// GetQosFlowIdFromQosId returns 0 for an identifier it cannot read, and TS 23.501 table 5.7.1.1
// gives the assignable range as 1 to 63, so 0 in the request is malformed. RefusedFlowSet already
// drops out-of-range identifiers coming the other way; this is the same rule applied outbound.
func TestModifyRequestDropsUnusableQosFlowIdentifiers(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData2 := models.NewQosData(testUnparsableQosID)
	qosData2.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		"2":                 qosData1,
		testUnparsableQosID: qosData2,
	})

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeModifyRequest(t, encoded)
	if list == nil {
		t.Fatal("no QoS flow add-or-modify list in the request")
	}
	for _, item := range list.List {
		if item.QosFlowIdentifier.Value < 1 || item.QosFlowIdentifier.Value > 63 {
			t.Errorf("QFI %d is not assignable and must not be sent", item.QosFlowIdentifier.Value)
		}
	}
	if len(list.List) != 1 || list.List[0].QosFlowIdentifier.Value != 2 {
		t.Errorf("request carries %d flow(s), want only QFI 2: the readable flow still has to be asked about", len(list.List))
	}
}

// If nothing the modification names can be identified, the build fails rather than quietly
// falling back to the default flow. The fallback is for an update that names no flows at all; using
// it here would ask the radio about a flow the modification does not concern while saying nothing
// about the ones it does - the divergence this builder was fixed to stop producing.
func TestModifyRequestFailsWhenNoNamedFlowIsIdentifiable(t *testing.T) {
	qosData := models.NewQosData(testUnparsableQosID)
	qosData.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		testUnparsableQosID: qosData,
	})

	if _, err := BuildPDUSessionResourceModifyRequestTransfer(ctx); err == nil {
		t.Fatal("build succeeded; a modification whose flows cannot be identified must not be sent")
	}
}

// An identifier that cannot be a QoS flow identifier must not become one on the way to the radio.
//
// GetQosFlowIdFromQosId narrows to uint8 before any range check can run, so a policy naming 257
// reaches the request as QFI 1 -- an identifier that is very likely to exist on the session and
// belongs to a different flow. The radio would then be asked to modify that one.
func TestModifyRequestSkipsAnIdentifierThatIsNotAQosFlowIdentifier(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData2 := models.NewQosData("257")
	qosData2.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		"2":   qosData1,
		"257": qosData2,
	})

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeModifyRequest(t, encoded)
	if list == nil {
		t.Fatal("no QoS flow add-or-modify list in the request")
	}

	for _, item := range list.List {
		if item.QosFlowIdentifier.Value == 1 {
			t.Error("QoS id 257 was sent as QFI 1: the narrowing made it a flow this modification does not concern")
		}
	}

	if len(list.List) != 1 || list.List[0].QosFlowIdentifier.Value != 2 {
		t.Errorf("flows in the request = %v, want only QFI 2", list.List)
	}
}

// decodeReleaseList returns the QoS Flow to Release List the transfer carries, or nil.
func decodeReleaseList(t *testing.T, encoded []byte) *ngapType.QosFlowListWithCause {
	t.Helper()
	var transfer ngapType.PDUSessionResourceModifyRequestTransfer
	if err := aper.UnmarshalWithParams(encoded, &transfer, "valueExt"); err != nil {
		t.Fatalf("the transfer this SMF produced does not decode: %v", err)
	}
	for _, ie := range transfer.ProtocolIEs.List {
		if ie.Id.Value == ngapType.ProtocolIEIDQosFlowToReleaseList {
			return ie.Value.QosFlowToReleaseList
		}
	}
	return nil
}

// A flow an ordinary deletion withdraws has to be named for release, or the radio keeps a bearer
// for a flow the SMF and the UE have both dropped and the uplink still has somewhere to arrive.
func TestModifyRequestNamesTheFlowsAnOrdinaryDeletionWithdraws(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData2 := models.NewQosData("3")
	qosData2.SetVar5qi(2)

	ctx := modifyingContext(t, map[string]*models.QosData{
		"2": qosData1,
		"3": qosData2,
	})
	// What the PCF sends when it withdraws a rule: flow 3 is established on the session and absent
	// from the decision, so the delta deletes it. Built through the same delta function production
	// uses, and it is not the realignment RemoveFlows produces.
	qosData3 := models.NewQosData("3")
	qosData3.SetVar5qi(2)
	ctx.SmPolicyData.SmCtxtQosData.QosData["3"] = qosData3
	// A withdrawn flow arrives as an entry with no QosId, which is how the PCF says "deleted" and
	// what GetQosFlowDescUpdate reads as a deletion -- the identifier is the key.
	qosData4 := models.NewQosData("2")
	qosData4.SetVar5qi(1)
	remaining := map[string]*models.QosData{
		"1": ctx.SmPolicyData.SmCtxtQosData.QosData["1"],
		"2": qosData4,
		"3": {},
	}
	ctx.SmPolicyUpdates[0].QosFlowUpdate = qos.GetQosFlowDescUpdate(remaining, ctx.SmPolicyData.SmCtxtQosData.QosData)

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("building the transfer failed: %v", err)
	}

	released := decodeReleaseList(t, encoded)
	if released == nil || len(released.List) == 0 {
		t.Fatal("the transfer names no flow for release, so the radio keeps serving the withdrawn one")
	}
	if got := released.List[0].QosFlowIdentifier.Value; got != 3 {
		t.Errorf("released QFI = %d, want 3", got)
	}
	if cause := released.List[0].Cause; cause.Present != ngapType.CausePresentNas ||
		cause.Nas == nil || cause.Nas.Value != ngapType.CauseNasPresentNormalRelease {
		t.Errorf("release cause = %+v, want a NAS normal release", cause)
	}
}

// The corrective modification is the exception. Its deletions are the flows the radio refused, so
// they were never established there: asking for their release would name a QFI the radio has no
// record of, for a realignment whose whole purpose is to stop claiming they exist.
func TestCorrectiveModificationAsksForNoRelease(t *testing.T) {
	qosData1 := models.NewQosData("2")
	qosData1.SetVar5qi(1)
	qosData2 := models.NewQosData("3")
	qosData2.SetVar5qi(2)
	ctx := modifyingContext(t, map[string]*models.QosData{
		"2": qosData1,
		"3": qosData2,
	})

	corrective := ctx.SmPolicyUpdates[0].RemoveFlows(qos.RefusedFlowSet([]int64{3}))
	if corrective == nil {
		t.Fatal("no corrective was produced, so the rest of this test would pass vacuously")
	}
	ctx.SmPolicyUpdates = []*qos.PolicyUpdate{corrective}

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("building the corrective transfer failed: %v", err)
	}

	if released := decodeReleaseList(t, encoded); released != nil && len(released.List) > 0 {
		t.Errorf("the corrective asked the radio to release %d flow(s) it never established",
			len(released.List))
	}
}

// The release list is built from the names of deleted QoS data, and those go on the wire as flow
// identifiers. GetQosFlowIdFromQosId narrows to uint8 before anything can range-check it, so a
// QoS id of 257 arrives as 1 — and the radio is asked to release whatever flow 1 is on this
// session, which is very likely one it is carrying.
func TestModifyRequestDoesNotReleaseAFlowAnIdentifierOnlyNarrowsInto(t *testing.T) {
	ctx := modifyingContext(t, nil)

	qosDecs := map[string]*models.QosData{
		"257": {},
		"3":   {},
	}
	decision := models.NewSmPolicyDecision()
	decision.SetQosDecs(qosDecs)
	ctx.SmPolicyUpdates = []*qos.PolicyUpdate{qos.BuildSmPolicyUpdate(&ctx.SmPolicyData, decision)}

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	transfer := ngapType.PDUSessionResourceModifyRequestTransfer{}
	if err := aper.UnmarshalWithParams(encoded, &transfer, "valueExt"); err != nil {
		t.Fatalf("the transfer this SMF produced does not decode: %v", err)
	}

	for _, ie := range transfer.ProtocolIEs.List {
		if ie.Id.Value != ngapType.ProtocolIEIDQosFlowToReleaseList || ie.Value.QosFlowToReleaseList == nil {
			continue
		}

		for _, item := range ie.Value.QosFlowToReleaseList.List {
			if item.QosFlowIdentifier.Value == 1 {
				t.Error("QoS id 257 was asked to be released as QFI 1: the narrowing made it a flow this session may well be carrying")
			}
		}
	}
}

// A deletion is named by whatever the decision keys it under, and that key is not the flow
// identifier: this core's policy writes names like "QosData2" for a flow whose QosId is "2".
// Reading the key therefore skipped every ordinary deletion and left the bearer up at the radio,
// which is the opposite of what the release list exists for. The identifier comes from the
// session's committed description of the flow, which survives the deletion that empties the entry.
func TestModifyRequestReleasesAFlowNamedByAReferenceRatherThanItsIdentifier(t *testing.T) {
	ctx := modifyingContext(t, nil)

	const (
		reference = "QosData7"
		flowID    = "7"
	)

	// What the session has in force: the flow, under the name the policy uses for it.
	qosData := models.NewQosData(flowID)
	qosData.SetVar5qi(9)
	ctx.SmPolicyData.SmCtxtQosData.QosData[reference] = qosData

	// And the decision that withdraws it. A deletion is an entry the policy sends empty under the
	// name the flow is filed under -- not an entry it leaves out -- so the name is all the
	// decision carries and the identifier has to come from what the session has committed.
	decision := map[string]*models.QosData{
		"1":       ctx.SmPolicyData.SmCtxtQosData.QosData["1"],
		reference: {},
	}
	ctx.SmPolicyUpdates[0].QosFlowUpdate = qos.GetQosFlowDescUpdate(decision, ctx.SmPolicyData.SmCtxtQosData.QosData)

	released := releasedQosFlowItems(ctx)
	if len(released) != 1 {
		t.Fatalf("released %d flows, want the one the decision withdrew: a deletion named by reference is skipped and its bearer stays up", len(released))
	}

	if got := released[0].QosFlowIdentifier.Value; got != 7 {
		t.Errorf("released flow %d, want 7 -- the identifier of the flow, not the name it is filed under", got)
	}
}

// A decision whose PCC rules are empty or unusable takes the release-only path, and that path
// returns before the release list is built from the policy's deletions. So a decision that also
// withdrew a dedicated flow had the withdrawal dropped: its bearer stayed up at the radio with no
// rule behind it, which is the fault the release list exists to fix, reached through the one path
// that never reached it.
func TestReleaseOnlyAlsoReleasesTheFlowsTheDecisionWithdraws(t *testing.T) {
	ctx := modifyingContext(t, nil)

	// A flow this session holds, withdrawn by the decision under the name it was committed under.
	ctx.SmPolicyData.SmCtxtQosData.QosData["QosData7"] = models.NewQosData("7")
	ctx.SmPolicyUpdates[0].QosFlowUpdate = qos.GetQosFlowDescUpdate(
		map[string]*models.QosData{"QosData7": {}},
		ctx.SmPolicyData.SmCtxtQosData.QosData,
	)

	// And a PCC rule with no identity, which is what puts this decision on the release-only path.
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"": {}})
	ctx.SmPolicyUpdates[0].SmPolicyDecision = decision

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeReleaseList(t, encoded)
	if list == nil {
		t.Fatal("no release list in the request")
	}

	seen := map[int64]bool{}
	for _, item := range list.List {
		seen[item.QosFlowIdentifier.Value] = true
	}

	if !seen[7] {
		t.Errorf("QFI 7 is not released; its bearer stays up at the radio with no rule behind it (released: %v)", seen)
	}

	if !seen[1] {
		t.Errorf("the default flow is no longer released on this path (released: %v)", seen)
	}
}

// A decision that withdraws PCC rules and carries no QoS-flow update at all reaches the UE through
// the NAS descriptions, which fall back to the rule ids. The release list has to fall back with
// them: otherwise the UE is told to drop the flow while the radio keeps the bearer, which is the
// disagreement this list exists to end, in the one shape that skipped it.
func TestAPccOnlyDeletionIsAlsoReleasedAtTheRadio(t *testing.T) {
	ctx := modifyingContext(t, nil)

	// No QoS-flow update at all, and one PCC rule withdrawn under the id of the flow it carried.
	ctx.SmPolicyUpdates[0].QosFlowUpdate = nil
	ctx.SmPolicyUpdates[0].PccRuleUpdate = qos.GetPccRulesUpdate(
		map[string]*models.PccRule{"5": {}},
		map[string]*models.PccRule{"5": {PccRuleId: "5"}},
	)

	encoded, err := BuildPDUSessionResourceModifyRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	list := decodeReleaseList(t, encoded)
	if list == nil {
		t.Fatal("no release list in the request; the radio keeps a bearer the UE has been told to drop")
	}

	seen := map[int64]bool{}
	for _, item := range list.List {
		seen[item.QosFlowIdentifier.Value] = true
	}

	if !seen[5] {
		t.Errorf("QFI 5 is not released (released: %v)", seen)
	}
}

// settingUpContext is a session ready for its setup transfer, with the given flows to set up.
func settingUpContext(t *testing.T, flows map[string]*models.QosData) *SMContext {
	t.Helper()

	node := NewDataPathNode()
	node.UPF = &UPF{N3Interfaces: []UPFInterfaceInfo{{IPv4EndPointAddresses: []net.IP{net.ParseIP("10.0.0.1")}}}}
	node.UpLinkTunnel = &GTPTunnel{TEID: 1}
	ctx := &SMContext{
		Supi:                   "imsi-208930100007487",
		PDUSessionID:           10,
		SelectedPDUSessionType: nasMessage.PDUSessionTypeIPv4,
		Tunnel: &UPTunnel{DataPathPool: DataPathPool{
			1: &DataPath{IsDefaultPath: true, FirstDPNode: node},
		}},
	}
	sessionRule := models.NewSessionRule(testRuleID1)
	sessionRule.SetAuthSessAmbr(*models.NewAmbr(testSessionAmbr, testSessionAmbr))
	ctx.SmPolicyData.SmCtxtSessionRules.ActiveRule = sessionRule
	ctx.SmPolicyData.SmCtxtQosData.QosData = flows
	return ctx
}

func decodeSetupRequest(t *testing.T, encoded []byte) *ngapType.QosFlowSetupRequestList {
	t.Helper()

	transfer := ngapType.PDUSessionResourceSetupRequestTransfer{}
	if err := aper.UnmarshalWithParams(encoded, &transfer, "valueExt"); err != nil {
		t.Fatalf("the transfer this SMF produced does not decode: %v", err)
	}
	for _, ie := range transfer.ProtocolIEs.List {
		if ie.Id.Value == ngapType.ProtocolIEIDQosFlowSetupRequestList {
			return ie.Value.QosFlowSetupRequestList
		}
	}
	return nil
}

// TS 38.413 clause 8.2.1.4: the radio fails a GBR flow set up without GBR QoS Flow Information.
func TestSetupRequestCarriesGBRInformationForGBRFlows(t *testing.T) {
	defaultFlow := models.NewQosData("1")
	defaultFlow.SetVar5qi(9)
	defaultFlow.SetDefQosFlowIndication(true)
	gbrFlow := models.NewQosData("2")
	gbrFlow.SetVar5qi(1)
	gbrFlow.SetMaxbrDl("1 Mbps")
	gbrFlow.SetGbrDl("512 Kbps")
	ctx := settingUpContext(t, map[string]*models.QosData{"1": defaultFlow, "2": gbrFlow})

	encoded, err := BuildPDUSessionResourceSetupRequestTransfer(ctx)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	list := decodeSetupRequest(t, encoded)
	if list == nil || len(list.List) != 2 {
		t.Fatalf("flows in the request = %v, want 2", list)
	}
	for _, item := range list.List {
		gbr := item.QosFlowLevelQosParameters.GBRQosInformation
		switch item.QosFlowIdentifier.Value {
		case 1:
			if gbr != nil {
				t.Errorf("non-GBR default flow carries GBR QoS information %+v", gbr)
			}
		case 2:
			want := ngapType.GBRQosInformation{
				MaximumFlowBitRateDL:    ngapType.BitRate{Value: 1000000},
				MaximumFlowBitRateUL:    ngapType.BitRate{Value: 50000000},
				GuaranteedFlowBitRateDL: ngapType.BitRate{Value: 512000},
			}
			if gbr == nil || *gbr != want {
				t.Errorf("GBR flow GBR QoS information = %+v, want %+v", gbr, want)
			}
		default:
			t.Errorf("unexpected QFI %d", item.QosFlowIdentifier.Value)
		}
	}
}

func TestSetupRequestRejectsInvalidGBRFlow(t *testing.T) {
	gbrFlow := models.NewQosData("2")
	gbrFlow.SetVar5qi(1)
	gbrFlow.SetMaxbrDl("256 Kbps")
	gbrFlow.SetGbrDl("512 Kbps")
	ctx := settingUpContext(t, map[string]*models.QosData{"2": gbrFlow})

	if _, err := BuildPDUSessionResourceSetupRequestTransfer(ctx); err == nil {
		t.Fatal("build succeeded, want an error for GFBR above MFBR")
	}
}

// The gNB and the UPF are given the same rate for the same string. Fractional rates used to reach
// the gNB as written and the user plane as nothing, because the two read them with different
// parsers; they now share util.ParseBitRate. The user plane carries whole kbps (TS 29.244), so
// the rates here are whole kbps for the comparison to be exact.
func TestGNBAndUserPlaneAgreeOnFractionalRates(t *testing.T) {
	const qosID = "2"
	flow := models.NewQosData(qosID)
	flow.SetVar5qi(1)
	flow.SetMaxbrUl("1.5 Mbps")
	flow.SetMaxbrDl("2.25Mbps")
	flow.SetGbrUl("0.5 Mbps")
	flow.SetGbrDl(" 1.25 mbps ")
	decision := models.NewSmPolicyDecision()
	decision.SetQosDecs(map[string]*models.QosData{qosID: flow})
	smContext := &SMContext{
		Supi:            testSupi,
		SmPolicyUpdates: []*qos.PolicyUpdate{{SmPolicyDecision: decision}},
	}
	withSessionAmbr(smContext)

	qer, err := (&DataPathNode{UPF: qerCapableUPF()}).CreatePccRuleQer(smContext, qosID, "")
	if err != nil || qer == nil || qer.MBR == nil || qer.GBR == nil {
		t.Fatalf("CreatePccRuleQer = %+v, %v; want a QER with MBR and GBR", qer, err)
	}
	gnb, err := buildGBRQosInformation(flow.GetVar5qi(), flow, smContext.SelectedSessionRule())
	if err != nil || gnb == nil {
		t.Fatalf("buildGBRQosInformation = %+v, %v; want GBR QoS information", gnb, err)
	}

	for _, rate := range []struct {
		name     string
		upfKbps  uint64
		gnbBps   int64
		wantKbps uint64
	}{
		{"UL MBR", qer.MBR.ULMBR, gnb.MaximumFlowBitRateUL.Value, 1500},
		{"DL MBR", qer.MBR.DLMBR, gnb.MaximumFlowBitRateDL.Value, 2250},
		{"UL GBR", qer.GBR.ULGBR, gnb.GuaranteedFlowBitRateUL.Value, 500},
		{"DL GBR", qer.GBR.DLGBR, gnb.GuaranteedFlowBitRateDL.Value, 1250},
	} {
		if rate.upfKbps != rate.wantKbps || rate.gnbBps != int64(rate.wantKbps)*1000 {
			t.Errorf("%s: UPF %d kbps, gNB %d bps; want %d kbps at both", rate.name, rate.upfKbps, rate.gnbBps, rate.wantKbps)
		}
	}
}

// A rate that is only whitespace is unconfigured, as BuildGBR treats it for the user plane, not a
// rate that fails to parse and aborts the whole setup or modification.
func TestBuildGBRQosInformationTreatsWhitespaceRatesAsUnconfigured(t *testing.T) {
	sessionRule := models.NewSessionRule(testRuleID1)
	sessionRule.SetAuthSessAmbr(*models.NewAmbr("25 Mbps", "50 Mbps"))

	flow := models.NewQosData("2")
	flow.SetGbrUl(" ")
	flow.SetGbrDl(testGbrDownlink)
	flow.SetMaxbrUl("  ")
	got, err := buildGBRQosInformation(1, flow, sessionRule)
	want := ngapType.GBRQosInformation{
		MaximumFlowBitRateDL:    ngapType.BitRate{Value: 50000000},
		MaximumFlowBitRateUL:    ngapType.BitRate{Value: 25000000},
		GuaranteedFlowBitRateDL: ngapType.BitRate{Value: 2000000},
	}
	if err != nil || got == nil || *got != want {
		t.Errorf("GBR information = %+v, err = %v, want %+v", got, err, want)
	}

	// Whitespace in both guaranteed directions of a non-standardized 5QI is no guarantee at all.
	flow.SetGbrDl("\t")
	if got, err := buildGBRQosInformation(200, flow, sessionRule); got != nil || err != nil {
		t.Errorf("GBR information = %+v, err = %v, want neither when no guarantee is configured", got, err)
	}
}

// A maximum rate that is only whitespace falls back to the session AMBR at the user plane, as it
// does at the gNB, instead of normalizing to nothing and capping the flow at 0 kbps.
func TestCreatePccRuleQerTreatsWhitespaceMaximumRateAsUnconfigured(t *testing.T) {
	const qosID = "2"
	flow := models.NewQosData(qosID)
	flow.SetMaxbrUl(" ")
	flow.SetMaxbrDl("10 Mbps")
	decision := models.NewSmPolicyDecision()
	decision.SetQosDecs(map[string]*models.QosData{qosID: flow})
	smContext := &SMContext{
		Supi:            testSupi,
		SmPolicyUpdates: []*qos.PolicyUpdate{{SmPolicyDecision: decision}},
	}
	withSessionAmbr(smContext)

	qer, err := (&DataPathNode{UPF: qerCapableUPF()}).CreatePccRuleQer(smContext, qosID, "")
	if err != nil || qer == nil || qer.MBR == nil {
		t.Fatalf("CreatePccRuleQer = %+v, %v; want a QER with an MBR", qer, err)
	}
	if qer.MBR.ULMBR != 50000 || qer.MBR.DLMBR != 10000 {
		t.Errorf("MBR = UL %d / DL %d kbps, want the 50000 kbps session AMBR for UL and 10000 for DL",
			qer.MBR.ULMBR, qer.MBR.DLMBR)
	}
}

// Decimal rates are scaled exactly before the guaranteed rate is checked against the maximum. A
// float reads "0.5005 Kbps" as 500.49999999999994 bps, rounds it to 500, and rejected a valid flow
// whose 501 bps guarantee equals that maximum.
func TestBuildGBRQosInformationComparesDecimalRatesExactly(t *testing.T) {
	flow := models.NewQosData("2")
	flow.SetMaxbrUl("0.5005 Kbps")
	flow.SetGbrUl("501 bps")
	got, err := buildGBRQosInformation(1, flow, nil)
	if err != nil || got == nil || got.MaximumFlowBitRateUL.Value != 501 || got.GuaranteedFlowBitRateUL.Value != 501 {
		t.Errorf("GBR information = %+v, err = %v, want UL MFBR and GFBR both 501 bps", got, err)
	}
}
