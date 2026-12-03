// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

func TestStandardizedResourceType(t *testing.T) {
	for _, test := range []struct {
		fiveQI           int32
		want             models.QosResourceType
		wantStandardized bool
	}{
		{1, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{4, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{65, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{67, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{71, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{76, models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true},
		{82, models.QOSRESOURCETYPE_CRITICAL_GBR, true},
		{90, models.QOSRESOURCETYPE_CRITICAL_GBR, true},
		{5, models.QOSRESOURCETYPE_NON_GBR, true},
		{9, models.QOSRESOURCETYPE_NON_GBR, true},
		{10, models.QOSRESOURCETYPE_NON_GBR, true},
		{69, models.QOSRESOURCETYPE_NON_GBR, true},
		{80, models.QOSRESOURCETYPE_NON_GBR, true},
		{0, "", false},
		{11, "", false},
		{128, "", false},
		{255, "", false},
	} {
		got, standardized := StandardizedResourceType(test.fiveQI)
		if got != test.want || standardized != test.wantStandardized {
			t.Errorf("StandardizedResourceType(%d) = (%q, %t), want (%q, %t)",
				test.fiveQI, got, standardized, test.want, test.wantStandardized)
		}
	}
}

func TestIsGBRResourceType(t *testing.T) {
	for resourceType, want := range map[models.QosResourceType]bool{
		models.QOSRESOURCETYPE_NON_CRITICAL_GBR: true,
		models.QOSRESOURCETYPE_CRITICAL_GBR:     true,
		models.QOSRESOURCETYPE_NON_GBR:          false,
		"":                                      false,
	} {
		if got := IsGBRResourceType(resourceType); got != want {
			t.Errorf("IsGBRResourceType(%q) = %t, want %t", resourceType, got, want)
		}
	}
}
