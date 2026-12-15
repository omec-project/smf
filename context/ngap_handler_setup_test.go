// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/ngap/v2/aper"
	"github.com/omec-project/ngap/v2/ngapType"
	"go.uber.org/zap"
)

func TestHandlePDUSessionResourceSetupUnsuccessfulTransfer(t *testing.T) {
	transfer := ngapType.PDUSessionResourceSetupUnsuccessfulTransfer{
		Cause: ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentRadioResourcesNotAvailable,
			},
		},
	}
	b, err := aper.MarshalWithParams(transfer, "valueExt")
	if err != nil {
		t.Fatalf("encoding the setup unsuccessful transfer: %v", err)
	}

	ctx := &SMContext{SubPduSessLog: zap.NewNop().Sugar()}
	cause, err := HandlePDUSessionResourceSetupUnsuccessfulTransfer(b, ctx)
	if err != nil {
		t.Fatalf("decoding the setup unsuccessful transfer: %v", err)
	}
	if cause.Present != ngapType.CausePresentRadioNetwork || cause.RadioNetwork == nil ||
		cause.RadioNetwork.Value != ngapType.CauseRadioNetworkPresentRadioResourcesNotAvailable {
		t.Fatalf("cause = %+v, want radio network radio-resources-not-available", cause)
	}
}

func TestHandlePDUSessionResourceSetupUnsuccessfulTransferMalformed(t *testing.T) {
	ctx := &SMContext{SubPduSessLog: zap.NewNop().Sugar()}
	if _, err := HandlePDUSessionResourceSetupUnsuccessfulTransfer([]byte{0xff}, ctx); err == nil {
		t.Fatal("expected an error for a malformed transfer")
	}
}
