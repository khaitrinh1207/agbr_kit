// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package setup

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWaitForHealthRequiresVerifiedRenderer(t *testing.T) {
	for _, row := range []struct {
		name, body, want string
		status           int
	}{
		{"legacy", `{"ok":true}`, "not_tested", 200}, {"blocked", `{"ok":true,"browserReadiness":{"state":"blocked","reason":"sandbox_unverified"}}`, "sandbox_unverified", 200}, {"checking", `{"ok":true,"browserReadiness":{"state":"checking"}}`, "checking", 200}, {"unhealthy", `{"ok":false,"browserReadiness":{"state":"ready"}}`, "timed out", 200}, {"unavailable", `{"ok":true,"browserReadiness":{"state":"ready"}}`, "timed out", 503}, {"ready", `{"ok":true,"browserReadiness":{"state":"ready"}}`, "", 200},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(row.status); fmt.Fprint(w, row.body) }))
			defer s.Close()
			err := WaitForHealth(context.Background(), s.Listener.Addr().(*net.TCPAddr).Port, 0)
			if row.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), row.want) {
				t.Errorf("got %v want %s", err, row.want)
			}
		})
	}
}
