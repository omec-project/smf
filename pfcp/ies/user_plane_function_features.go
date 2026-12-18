// Copyright 2024 Canonical Ltd.
//
// SPDX-License-Identifier: Apache-2.0
//
// This file exists because the way SupportedFeatures are represented here is different from the go-pfcp library.

package ies

import (
	"encoding/binary"
	"fmt"

	"github.com/omec-project/smf/context"
	"github.com/wmnsk/go-pfcp/ie"
)

// RecordUPFunctionFeatures stores, on upf, the features carried by the UP Function Features IE of
// a PFCP Association Setup Request from the UPF, or of an accepted PFCP Association Setup Response.
//
// Every handler of either message calls it, the native ones and the UPF adapter's, because
// whichever of them sets up the association is the only one to see the UPF's features: a feature
// recorded on one path alone is one the others never see, and UEIP (TS 29.244 clause 5.21.1) is
// what decides whether the SMF asks the UPF to allocate the UE IP address.
//
// TS 29.244 Tables 7.4.4.1-1 and 7.4.4.2-1 have the UP function include the IE only if it supports
// at least one feature, so a message without it says the UPF supports none, and replaces what an
// earlier association recorded. An IE that cannot be decoded leaves no features recorded: the SMF
// then falls back to what it needs no feature for, such as allocating UE IP addresses itself.
func RecordUPFunctionFeatures(upf *context.UPF, featuresIE *ie.IE) error {
	upf.UPFunctionFeatures = nil
	if featuresIE == nil {
		return nil
	}
	features, err := UnmarshalUserPlaneFunctionFeatures(featuresIE.Payload)
	if err != nil {
		return err
	}
	upf.UPFunctionFeatures = features
	return nil
}

func UnmarshalUserPlaneFunctionFeatures(data []byte) (*context.UPFunctionFeatures, error) {
	length := uint16(len(data))

	u := &context.UPFunctionFeatures{}

	var idx uint16 = 0
	// Octet 5 to 6
	if length < idx+2 {
		return nil, fmt.Errorf("inadequate TLV length: %d", length)
	}

	// Additional Supported-Features
	if length >= 2 {
		u.SupportedFeatures = binary.LittleEndian.Uint16(data[idx : idx+2])
	}

	if length >= 4 {
		// Additional Supported-Features 1
		idx += 2
		u.SupportedFeatures1 = binary.LittleEndian.Uint16(data[idx : idx+2])
	}

	if length == 6 {
		// Additional Supported-Features 2
		idx += 2
		u.SupportedFeatures2 = binary.LittleEndian.Uint16(data[idx : idx+2])
	}

	return u, nil
}
