// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package pdusession

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A media type is case-insensitive, and its parameters do not change it (RFC 9110 section 8.3.1): a JSON
// body sent so is decoded as JSON. The body here is malformed, so decoding it is reported as a malformed
// request; a media type the API does not take is reported as such.
func TestTheContentTypeIsReadAsAMediaType(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		contentType string
		want        int
	}{
		{"application/json", http.StatusBadRequest},
		{"Application/JSON; charset=utf-8", http.StatusBadRequest},
		{" application/json ;charset=utf-8", http.StatusBadRequest},
		{"text/plain", http.StatusUnsupportedMediaType},
		{"", http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.contentType, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sm-contexts", strings.NewReader("{"))
			ctx.Request.Header.Set("Content-Type", tc.contentType)

			HTTPPostSmContexts(ctx)

			if recorder.Code != tc.want {
				t.Errorf("status = %d, want %d", recorder.Code, tc.want)
			}
		})
	}
}
