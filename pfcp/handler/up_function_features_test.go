// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package handler

import (
	"testing"
	"time"

	"github.com/omec-project/smf/context"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

type featuresCase struct {
	name     string
	before   *context.UPFunctionFeatures
	features []*ie.IE
	wantUeip bool
}

func featuresCases() []featuresCase {
	ueip := &context.UPFunctionFeatures{SupportedFeatures1: context.UpFunctionFeatures1Ueip}
	return []featuresCase{
		// Octet 7 bit 3 is UEIP (TS 29.244 clause 8.2.25).
		{"UEIP advertised", nil, []*ie.IE{ie.NewUPFunctionFeatures(0x00, 0x00, 0x04, 0x00)}, true},
		{"features without UEIP", ueip, []*ie.IE{ie.NewUPFunctionFeatures(0x00, 0x00, 0x00, 0x00)}, false},
		{"no features IE", ueip, nil, false},
		{"undecodable features IE", ueip, []*ie.IE{ie.NewUPFunctionFeatures(0x04)}, false},
	}
}

// The native twin of the adapter's test: each association response records the UPF's features
// afresh, and one without the UP Function Features IE says the UPF supports none (TS 29.244
// Table 7.4.4.2-1), so it replaces what an earlier association recorded.
func TestTheAssociationResponseRecordsTheUPFunctionFeatures(t *testing.T) {
	configured()
	for _, tc := range featuresCases() {
		t.Run(tc.name, func(t *testing.T) {
			nodeIP := "10.41.0.3"
			unchanged := time.Now().Add(-time.Hour)
			upf := upfHolding(t, nodeIP, unchanged)
			upf.UPFStatus = context.AssociatedSettingUp
			upf.UPFunctionFeatures = tc.before
			pfcp_message.InsertPfcpTxn(92, context.NewNodeID(nodeIP))

			ies := append([]*ie.IE{
				ie.NewCause(ie.CauseRequestAccepted), ie.NewNodeID(nodeIP, "", ""),
				ie.NewRecoveryTimeStamp(unchanged),
			}, tc.features...)
			HandlePfcpAssociationSetupResponse(&udp.Message{
				RemoteAddr:  at(nodeIP),
				PfcpMessage: message.NewAssociationSetupResponse(92, ies...),
			})

			if got := upf.IsUpfSupportUeIpAddrAlloc(); got != tc.wantUeip {
				t.Errorf("after the response the UPF supports UE IP allocation %v, want %v", got, tc.wantUeip)
			}
		})
	}
}

// An association the UPF sets up carries its features in the request (TS 29.244 Table 7.4.4.1-1),
// and nothing else will tell the SMF of them: without this, a UPF that associates first is never
// asked to allocate UE IP addresses.
func TestTheAssociationRequestRecordsTheUPFunctionFeatures(t *testing.T) {
	configured()
	for _, tc := range featuresCases() {
		t.Run(tc.name, func(t *testing.T) {
			nodeIP := "10.41.0.4"
			unchanged := time.Now().Add(-time.Hour)
			upf := upfHolding(t, nodeIP, unchanged)
			upf.UPFunctionFeatures = tc.before

			ies := append([]*ie.IE{
				ie.NewNodeID(nodeIP, "", ""), ie.NewRecoveryTimeStamp(unchanged),
			}, tc.features...)
			HandlePfcpAssociationSetupRequest(&udp.Message{
				RemoteAddr:  at(nodeIP),
				PfcpMessage: message.NewAssociationSetupRequest(5, ies...),
			})

			if got := upf.IsUpfSupportUeIpAddrAlloc(); got != tc.wantUeip {
				t.Errorf("after the request the UPF supports UE IP allocation %v, want %v", got, tc.wantUeip)
			}
		})
	}
}
