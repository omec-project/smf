// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import "github.com/omec-project/openapi/v2/models"

// StandardizedResourceType returns the resource type TS 23.501 Table 5.7.4-1 assigns to a
// standardized 5QI. The second result is false for a 5QI the table does not standardize, such as
// an operator-specific one, whose resource type has to come from elsewhere.
func StandardizedResourceType(fiveQI int32) (models.QosResourceType, bool) {
	switch fiveQI {
	case 1, 2, 3, 4, 65, 66, 67, 71, 72, 73, 74, 75, 76:
		return models.QOSRESOURCETYPE_NON_CRITICAL_GBR, true
	case 82, 83, 84, 85, 86, 87, 88, 89, 90:
		return models.QOSRESOURCETYPE_CRITICAL_GBR, true
	case 5, 6, 7, 8, 9, 10, 69, 70, 79, 80:
		return models.QOSRESOURCETYPE_NON_GBR, true
	default:
		return "", false
	}
}

// IsGBRResourceType reports whether a resource type is GBR or delay-critical GBR, the two that
// carry guaranteed and maximum flow bit rates.
func IsGBRResourceType(resourceType models.QosResourceType) bool {
	return resourceType == models.QOSRESOURCETYPE_NON_CRITICAL_GBR ||
		resourceType == models.QOSRESOURCETYPE_CRITICAL_GBR
}
