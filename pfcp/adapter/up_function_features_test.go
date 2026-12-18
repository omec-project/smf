// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/adapter"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// The adapter's association response handler must record the UP Function Features as the native
// one does: only one of the two runs in a deployment, and without UEIP recorded the SMF never asks
// the UPF to allocate a UE IP address (TS 29.244 clause 5.21.1). A response without the IE says the
// UPF supports no feature (TS 29.244 Table 7.4.4.2-1), so it replaces what an earlier one recorded.
func TestTheAdapterRecordsTheUPFunctionFeatures(t *testing.T) {
	off := false
	if factory.SmfConfig.Configuration == nil {
		factory.SmfConfig = factory.Config{
			Configuration: &factory.Configuration{
				KafkaInfo:        factory.KafkaInfo{EnableKafka: &off},
				EnableUpfAdapter: false,
			},
		}
	}
	ueip := &context.UPFunctionFeatures{SupportedFeatures1: context.UpFunctionFeatures1Ueip}
	for _, tc := range []struct {
		name     string
		before   *context.UPFunctionFeatures
		features []*ie.IE
		wantUeip bool
	}{
		// Octet 7 bit 3 is UEIP (TS 29.244 clause 8.2.25).
		{"UEIP advertised", nil, []*ie.IE{ie.NewUPFunctionFeatures(0x00, 0x00, 0x04, 0x00)}, true},
		{"features without UEIP", ueip, []*ie.IE{ie.NewUPFunctionFeatures(0x00, 0x00, 0x00, 0x00)}, false},
		{"no features IE", ueip, nil, false},
		{"undecodable features IE", ueip, []*ie.IE{ie.NewUPFunctionFeatures(0x04)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "1.1.1.12"
			nodeID := context.NewNodeID(ip)
			unchanged := time.Unix(1_790_000_000, 0)
			upf := context.NewUPF(nodeID, nil)
			upf.RecoveryTimeStamp = context.RecoveryTimeStamp{RecoveryTimeStamp: unchanged}
			upf.UPFunctionFeatures = tc.before
			t.Cleanup(func() { context.RemoveUPFNodeByNodeID(*nodeID) })

			ies := append([]*ie.IE{
				ie.NewCause(ie.CauseRequestAccepted), ie.NewNodeID(ip, "", ""),
				ie.NewRecoveryTimeStamp(unchanged),
			}, tc.features...)
			if err := adapter.HandleAdapterPfcpRsp(message.NewAssociationSetupResponse(1, ies...), nil); err != nil {
				t.Fatalf("handling the association response: %v", err)
			}

			if got := upf.IsUpfSupportUeIpAddrAlloc(); got != tc.wantUeip {
				t.Errorf("after the response the UPF supports UE IP allocation %v, want %v", got, tc.wantUeip)
			}
		})
	}
}
