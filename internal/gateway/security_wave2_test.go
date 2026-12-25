// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func wave2Server(t *testing.T, up *httptest.Server, cert bool) (*Server, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "keys.json")
	key, _, err := auth.AddOwned(file, auth.AddKeyOptions{ClientID: "fixture", Label: "test", Owner: auth.DefaultKeystoreOwner, Scopes: &auth.KeyScopes{MaxDirectSessions: 1, MaxTunnels: 1, AllowedModes: []string{"classic"}}})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(file)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewServer(ServerConfig{Keystore: ks, SplitProxy: proxy.NewSplitProxy(proxy.SplitProxyConfig{}), AllowedOrigins: []string{"https://example.invalid"}, RequireClientCert: cert})
	if err != nil {
		t.Fatal(err)
	}
	if up != nil {
		gw.udsTransport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", up.Listener.Addr().String())
		}
	}
	t.Cleanup(gw.Close)
	return gw, key
}
func TestWave2MTLSFileRoutesAndCORS(t *testing.T) {
	gw, key := wave2Server(t, nil, true)
	for _, route := range []struct{ method, path string }{{"POST", "/mcp"}, {"POST", "/sessions/id/files"}, {"GET", "/sessions/id/files/name"}, {"OPTIONS", "/mcp"}, {"OPTIONS", "/sessions/id/files"}} {
		req := httptest.NewRequest(route.method, "http://127.0.0.1"+route.path, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Origin", "https://example.invalid")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		if w.Code != 401 {
			t.Errorf("%s %s got %d", route.method, route.path, w.Code)
		}
	}
	req := httptest.NewRequest("OPTIONS", "https://127.0.0.1/sessions/id/files", nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&x509.Certificate{}}}}
	req.Header.Set("Origin", "https://example.invalid")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	if w.Code != 204 || !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "MCP-Protocol-Version") || !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "MCP-Protocol-Version") {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	req = httptest.NewRequest("GET", "https://127.0.0.1/sessions/id/files/name", nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&x509.Certificate{}}}}
	w = httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Errorf("missing bearer accepted: %d", w.Code)
	}
}
func TestWave2DirectQuotaAndModeHeader(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	calls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/internal/tunnels/") {
			w.WriteHeader(204)
			return
		}
		if r.Header.Get(protocol.HeaderAllowedModes) != "classic" {
			t.Errorf("scope mismatch")
		}
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			once.Do(func() { close(entered) })
			<-release
			w.WriteHeader(500)
			return
		}
		w.Header().Set(protocol.HeaderMcpSessionID, "fixture-sid")
		w.WriteHeader(200)
	}))
	defer up.Close()
	gw, key := wave2Server(t, up, false)
	invoke := func() int {
		r := httptest.NewRequest("POST", "http://127.0.0.1/mcp", strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set(protocol.HeaderAllowedModes, "code,classic")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)
		return w.Code
	}
	result := make(chan int, 1)
	go func() { result <- invoke() }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no upstream init")
	}
	for i := 0; i < 8; i++ {
		if code := invoke(); code != 429 {
			t.Errorf("pending direct cap: %d", code)
		}
	}
	close(release)
	if <-result != 500 {
		t.Fatal("first failure mismatch")
	}
	if code := invoke(); code != 200 {
		t.Fatalf("rollback: %d", code)
	}
	if code := invoke(); code != 429 {
		t.Fatalf("active cap: %d", code)
	}
	gw.mu.RLock()
	defer gw.mu.RUnlock()
	if len(gw.pendingDirect) != 0 || len(gw.directSessions) != 1 {
		t.Fatal("quota ledger mismatch")
	}
}

type blockedHijack struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
}

func (w *blockedHijack) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	close(w.entered)
	<-w.release
	return nil, nil, errors.New("fixture hijack failure")
}
func TestWave2TunnelQuotaPendingAndRollback(t *testing.T) {
	gw, key := wave2Server(t, nil, false)
	req := func() *http.Request {
		r := httptest.NewRequest("GET", "http://127.0.0.1"+protocol.TunnelUpgradePath, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Upgrade", protocol.TunnelUpgradeHeader)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set(protocol.HeaderProtocolVersion, "1")
		return r
	}
	w := &blockedHijack{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() { gw.ServeHTTP(w, req()); close(done) }()
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no hijack")
	}
	for i := 0; i < 8; i++ {
		other := httptest.NewRecorder()
		gw.ServeHTTP(other, req())
		if other.Code != 429 {
			t.Errorf("pending tunnel cap: %d", other.Code)
		}
	}
	close(w.release)
	<-done
	other := httptest.NewRecorder()
	gw.ServeHTTP(other, req())
	if other.Code != 500 {
		t.Errorf("rollback: %d", other.Code)
	}
	gw.mu.RLock()
	defer gw.mu.RUnlock()
	if len(gw.pendingTunnels) != 0 {
		t.Fatal(gw.pendingTunnels)
	}
}
