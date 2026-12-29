// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"testing"
)

func TestTunnelProxyAllowsOnlyPostOnJournalRoutes(t *testing.T) {
	for _, path := range []string{"/api/live/journal/s1", "/api/live/journal-access/s1", "/api/live/journal-approve"} {
		if !isAllowedBrowserProxyRoute(http.MethodPost, path) {
			t.Errorf("POST %s must be proxied over the tunnel", path)
		}
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			if isAllowedBrowserProxyRoute(method, path) {
				t.Errorf("%s %s must be rejected", method, path)
			}
		}
	}
	for _, path := range []string{"/api/live/journal", "/api/live/journal/s1/x", "/api/live/journal-approve/s1"} {
		if isAllowedBrowserProxyRoute(http.MethodPost, path) {
			t.Errorf("POST %s must be rejected", path)
		}
	}
}
