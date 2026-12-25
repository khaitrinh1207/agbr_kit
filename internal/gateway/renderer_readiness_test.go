// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package gateway

import (
	"encoding/json"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type readinessRoundTrip func(*http.Request) (*http.Response, error)

func (f readinessRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestGatewayHealthRequiresVerifiedRenderer(t *testing.T) {
	for _, row := range []struct {
		name     string
		upstream int
		body     string
		want     int
		state    string
	}{
		{"legacy", 200, `{"ok":true}`, 503, "not_tested"}, {"credible", 200, `{"ok":true,"browserReadiness":{"state":"ready"}}`, 200, "ready"}, {"blocked", 503, `{"ok":false,"browserReadiness":{"state":"blocked","reason":"sandbox_unverified"}}`, 503, "blocked"}, {"false-green", 200, `{"ok":true,"browserReadiness":{"state":"checking"}}`, 503, "checking"},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := &Server{serverVersion: "test", udsClient: &http.Client{Transport: readinessRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/internal/health" {
					t.Fatal(r.URL.Path)
				}
				return &http.Response{StatusCode: row.upstream, Body: io.NopCloser(strings.NewReader(row.body)), Header: make(http.Header)}, nil
			})}}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1/health", nil))
			var h protocol.HealthResponse
			if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
				t.Fatal(err)
			}
			if w.Code != row.want || h.BrowserReadiness == nil || h.BrowserReadiness.State != row.state || h.OK != (row.want == 200) {
				t.Errorf("%d %s", w.Code, w.Body.String())
			}
		})
	}
}
