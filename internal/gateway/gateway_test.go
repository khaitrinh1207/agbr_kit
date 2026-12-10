// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

func dialTestTunnel(t *testing.T, addr, token string) (*yamux.Session, string, func()) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %d\r\nAuthorization: Bearer %s\r\nContent-Length: 0\r\n\r\n",
		protocol.TunnelUpgradePath,
		protocol.TunnelUpgradeHeader,
		protocol.HeaderProtocolVersion,
		protocol.ProtocolVersion,
		token,
	)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read upgrade resp: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		t.Fatalf("upgrade status=%d body=%s", resp.StatusCode, string(body))
	}
	tunnelID := resp.Header.Get(protocol.HeaderTunnelID)
	wrapped := protocol.NewBufferedConn(conn, br)
	sess, err := yamux.Client(wrapped, protocol.NewYamuxConfig(io.Discard))
	if err != nil {
		_ = conn.Close()
		t.Fatalf("yamux.Client: %v", err)
	}
	cleanup := func() {
		_ = sess.Close()
		_ = conn.Close()
	}
	return sess, tunnelID, cleanup
}

func TestGatewayLoopbackHostGuardHealthTunnelProxyHeaderStripAndRevocation(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	rawKey, keyRec, err := auth.Add(keyPath, "client-gw", "dev")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Mock agbr-browser over UDS using a short path under macOS/Windows sockaddr_un limits.
	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var mu sync.Mutex
	var deletedTunnels []string
	var lastMCPHeaders http.Header

	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/internal/health":
				zeroInt := 0
				zeroFloat := 0.0
				zeroInt64 := int64(0)
				memUsed := 512
				memLimit := 4096
				shmTotal := 1024
				cpuCores := 4.0
				memGate := 80
				shmGate := 80
				minDisk := 1024
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(protocol.HealthResponse{
					OK:                  true,
					PlaywrightVersion:   "1.65.2",
					ToolMode:            "code",
					Workers:             protocol.HealthWorkers{Warm: 1, Active: 2, Max: 6, Draining: &zeroInt},
					MemoryWorkingSetPct: 12.5,
					MemoryUsedMiB:       &memUsed,
					MemoryLimitMiB:      &memLimit,
					MemorySource:        "cgroup-v2",
					ShmPct:              0,
					ShmUsedMiB:          &zeroInt,
					ShmTotalMiB:         &shmTotal,
					CPUPct:              &zeroFloat,
					CPUCores:            &cpuCores,
					LoadAvg1m:           &zeroFloat,
					FilesFreeMiB:        4096,
					UptimeSec:           &zeroInt64,
					Thresholds: &protocol.HealthThresholds{
						MemoryAdmissionPct: &memGate,
						ShmAdmissionPct:    &shmGate,
						MinFilesFreeMiB:    &minDisk,
						MaxSessions:        &zeroInt,
					},
				})
			case r.Method == http.MethodPost && r.URL.Path == "/mcp":
				mu.Lock()
				lastMCPHeaders = r.Header.Clone()
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/tunnels/"):
				tid := strings.TrimPrefix(r.URL.Path, "/internal/tunnels/")
				mu.Lock()
				deletedTunnels = append(deletedTunnels, tid)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      sp,
		BrowserSockPath: sockPath,
		ProxyAdvertise:  "agbr-gateway:3128",
		YamuxLogOutput:  io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	gwSrv := httptest.NewServer(gw)
	defer gwSrv.Close()

	// 1. Non-loopback Host header rejected (DNS-rebinding defense)
	reqEvil, _ := http.NewRequest(http.MethodGet, gwSrv.URL+"/health", nil)
	reqEvil.Host = "evil.attacker.example"
	respEvil, err := http.DefaultClient.Do(reqEvil)
	if err != nil {
		t.Fatal(err)
	}
	_ = respEvil.Body.Close()
	if respEvil.StatusCode != http.StatusForbidden {
		t.Fatalf("evil Host status=%d, want 403", respEvil.StatusCode)
	}

	// 2. Direct loopback GET /health aggregates agbr-browser playwrightVersion and preserves enriched zero-valid telemetry
	respHealth, err := http.Get(gwSrv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var health protocol.HealthResponse
	if err := json.NewDecoder(respHealth.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	_ = respHealth.Body.Close()
	if respHealth.StatusCode != http.StatusOK || !health.OK || health.PlaywrightVersion != "1.65.2" ||
		health.Workers.Max != 6 || health.Workers.Draining == nil || *health.Workers.Draining != 0 ||
		health.MemoryUsedMiB == nil || *health.MemoryUsedMiB != 512 || health.MemorySource != "cgroup-v2" ||
		health.ShmUsedMiB == nil || *health.ShmUsedMiB != 0 || health.ShmTotalMiB == nil || *health.ShmTotalMiB != 1024 ||
		health.CPUPct == nil || *health.CPUPct != 0 || health.LoadAvg1m == nil || *health.LoadAvg1m != 0 ||
		health.UptimeSec == nil || *health.UptimeSec != 0 ||
		health.Thresholds == nil || health.Thresholds.MaxSessions == nil || *health.Thresholds.MaxSessions != 0 {
		t.Fatalf("unexpected /health: status=%d body=%+v", respHealth.StatusCode, health)
	}

	// 3. Upgrade tunnel over yamux + verify net/http proxying strips forged X-AGBR-* headers
	gwAddr := strings.TrimPrefix(gwSrv.URL, "http://")
	sess, tunnelID, cleanup := dialTestTunnel(t, gwAddr, rawKey)
	defer cleanup()

	tunClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return sess.Open()
			},
		},
		Timeout: 5 * time.Second,
	}

	// Update Mode B rules over tunnel PUT /v1/vpn-rules
	rulesReq, _ := http.NewRequest(http.MethodPut, "http://agbr-gateway.tunnel/v1/vpn-rules", bytes.NewBufferString(`{"vpnDomains":["staging.internal.corp"],"vpnCidrs":["10.20.0.0/16"]}`))
	rulesResp, err := tunClient.Do(rulesReq)
	if err != nil || rulesResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/vpn-rules failed: resp=%v err=%v", rulesResp, err)
	}
	_ = rulesResp.Body.Close()

	// POST /mcp with spoofed X-AGBR-Client-Id must be overwritten with authentic clientId + tunnelId + proxyUrl
	mcpReq, _ := http.NewRequest(http.MethodPost, "http://agbr-gateway.tunnel/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	mcpReq.Header.Set("X-AGBR-Client-Id", "spoofed-attacker")
	mcpReq.Header.Set("X-AGBR-Tunnel-Id", "spoofed-tunnel")
	mcpReq.Header.Set("X-AGBR-Proxy-Url", "http://evil:1234")
	mcpResp, err := tunClient.Do(mcpReq)
	if err != nil || mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp over tunnel failed: resp=%v err=%v", mcpResp, err)
	}
	_ = mcpResp.Body.Close()

	mu.Lock()
	gotClient := lastMCPHeaders.Get(protocol.HeaderClientID)
	gotTunnel := lastMCPHeaders.Get(protocol.HeaderTunnelID)
	gotProxy := lastMCPHeaders.Get(protocol.HeaderProxyURL)
	mu.Unlock()
	if gotClient != "client-gw" || gotTunnel != tunnelID || !strings.HasPrefix(gotProxy, "http://"+tunnelID+":") {
		t.Fatalf("trusted header injection failed: client=%q tunnel=%q proxy=%q", gotClient, gotTunnel, gotProxy)
	}

	// 3b. Path traversal attempts must be rejected before ever reaching agbr-browser UDS.
	for _, bad := range []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/api/live/../../internal/tunnels/victim"},
		{http.MethodPost, "/api/live/../../sessions/s1/files"},
		{http.MethodDelete, "/internal/tunnels/victim"},
		{http.MethodGet, "/api/live/%2e%2e/%2e%2e/internal/health"},
	} {
		travReq, _ := http.NewRequest(bad.method, "http://agbr-gateway.tunnel"+bad.path, nil)
		travReq.URL.Path = bad.path
		travResp, err := tunClient.Do(travReq)
		if err != nil {
			t.Fatalf("traversal request %s %s transport error: %v", bad.method, bad.path, err)
		}
		_ = travResp.Body.Close()
		if travResp.StatusCode != http.StatusForbidden && travResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 403/404 for traversal %s %s, got %d", bad.method, bad.path, travResp.StatusCode)
		}
	}

	// 4. Revoking kid immediately disconnects tunnel and invokes DELETE /internal/tunnels/:tunnelId
	gw.RevokeKids([]string{keyRec.Kid})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		reaped := len(deletedTunnels) > 0
		mu.Unlock()
		if reaped && gw.ActiveTunnelCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	gotDeleted := append([]string(nil), deletedTunnels...)
	mu.Unlock()
	if len(gotDeleted) != 1 || gotDeleted[0] != tunnelID {
		t.Fatalf("expected DELETE /internal/tunnels/%s on revocation, got %v", tunnelID, gotDeleted)
	}
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("expected UDS socket still alive: %v", err)
	}
}

func TestGatewayDirectStreamableHTTPMCP(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	aliceKey, aliceRec, err := auth.Add(keyPath, "client-alice", "alice")
	if err != nil {
		t.Fatal(err)
	}
	bobKey, _, err := auth.Add(keyPath, "client-bob", "bob")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var mu sync.Mutex
	var deletedTunnels []string
	var lastHeaders http.Header
	failInit := false

	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/mcp" && r.Method == http.MethodPost {
				mu.Lock()
				lastHeaders = r.Header.Clone()
				shouldFail := failInit
				mu.Unlock()
				if shouldFail {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"code":"queue_full"}`)
					return
				}
				sid := r.Header.Get(protocol.HeaderMcpSessionID)
				if sid == "" {
					sid = "direct-sess-1"
				}
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
				return
			}
			if r.URL.Path == "/mcp" && r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/internal/tunnels/") && r.Method == http.MethodDelete {
				mu.Lock()
				deletedTunnels = append(deletedTunnels, strings.TrimPrefix(r.URL.Path, "/internal/tunnels/"))
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:         ks,
		SplitProxy:       sp,
		BrowserSockPath:  sockPath,
		ProxyAdvertise:   "agbr-gateway:3128",
		AllowedHosts:     []string{"browser.example.com", "https://malformed.example.com", "bad:notaport"},
		DirectSessionTTL: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	ts := httptest.NewServer(gw)
	defer ts.Close()

	// 1. /health MUST stay strictly loopback-only even when GATEWAY_ALLOWED_HOSTS is set.
	healthReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/health", nil)
	healthReq.Host = "browser.example.com"
	resp, err := http.DefaultClient.Do(healthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for /health with external Host, got %d", resp.StatusCode)
	}

	// 2. Non-empty Origin header rejected on /mcp with 403.
	originReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	originReq.Host = "browser.example.com"
	originReq.Header.Set("Origin", "https://evil.example")
	originReq.Header.Set("Authorization", "Bearer "+aliceKey)
	resp, err = http.DefaultClient.Do(originReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for browser Origin on /mcp, got %d", resp.StatusCode)
	}

	// 3. Authenticated GET /mcp returns 405 with Allow: POST, DELETE.
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	getReq.Host = "browser.example.com"
	getReq.Header.Set("Authorization", "Bearer "+aliceKey)
	resp, err = http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(resp.Header.Get("Allow"), "POST") {
		t.Fatalf("expected 405 Allow: POST, DELETE for GET /mcp, got %d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}

	// 4. Failed initialize cleans up proxy credentials and does not track a session.
	mu.Lock()
	failInit = true
	mu.Unlock()
	failReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	failReq.Host = "browser.example.com"
	failReq.Header.Set("Authorization", "Bearer "+aliceKey)
	resp, err = http.DefaultClient.Do(failReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gw.ActiveDirectSessionCount() != 0 {
		t.Fatalf("expected 0 direct sessions after failed init, got %d", gw.ActiveDirectSessionCount())
	}

	// 5. Valid initialize strips spoofed headers, registers direct session, blocks cross-client hijack, and supports revocation.
	mu.Lock()
	failInit = false
	mu.Unlock()
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp?mode=code", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	initReq.Host = "browser.example.com"
	initReq.Header.Set("Authorization", "Bearer "+aliceKey)
	initReq.Header.Set(protocol.HeaderClientID, "spoofed")
	resp, err = http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get(protocol.HeaderMcpSessionID) != "direct-sess-1" {
		t.Fatalf("unexpected direct initialize response: status=%d sid=%q", resp.StatusCode, resp.Header.Get(protocol.HeaderMcpSessionID))
	}
	mu.Lock()
	gotClient := lastHeaders.Get(protocol.HeaderClientID)
	gotAuth := lastHeaders.Get("Authorization")
	mu.Unlock()
	if gotClient != "client-alice" || gotAuth != "" {
		t.Fatalf("expected trusted client-alice and stripped Authorization, got client=%q auth=%q", gotClient, gotAuth)
	}

	// Cross-client Bob cannot use Alice's direct session -> 403.
	hijackReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	hijackReq.Host = "browser.example.com"
	hijackReq.Header.Set("Authorization", "Bearer "+bobKey)
	hijackReq.Header.Set(protocol.HeaderMcpSessionID, "direct-sess-1")
	resp, err = http.DefaultClient.Do(hijackReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-client direct session hijack, got %d", resp.StatusCode)
	}

	// Malformed URL entries in GATEWAY_ALLOWED_HOSTS must never match "https" or invalid ports.
	badHostReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	badHostReq.Host = "https"
	badHostReq.Header.Set("Authorization", "Bearer "+aliceKey)
	resp, err = http.DefaultClient.Do(badHostReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for malformed Host 'https', got %d", resp.StatusCode)
	}

	// Revoking Alice's kid tears down direct session over UDS.
	gw.RevokeKids([]string{aliceRec.Kid})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(deletedTunnels)
		mu.Unlock()
		if n > 0 && gw.ActiveDirectSessionCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	gotDeleted := len(deletedTunnels)
	mu.Unlock()
	if gotDeleted != 1 || gw.ActiveDirectSessionCount() != 0 {
		t.Fatalf("expected direct session reaped on revocation, deleted=%d active=%d", gotDeleted, gw.ActiveDirectSessionCount())
	}

	// Dedicated short-TTL server verifies idle direct session reaping.
	reapGW, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:         ks,
		SplitProxy:       proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath:  sockPath,
		ProxyAdvertise:   "agbr-gateway:3128",
		AllowedHosts:     []string{"browser.example.com"},
		DirectSessionTTL: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	reapTS := httptest.NewServer(reapGW)
	defer reapTS.Close()
	defer reapGW.Close()

	bobInit, _ := http.NewRequest(http.MethodPost, reapTS.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	bobInit.Host = "browser.example.com"
	bobInit.Header.Set("Authorization", "Bearer "+bobKey)
	resp, err = http.DefaultClient.Do(bobInit)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if reapGW.ActiveDirectSessionCount() != 1 {
		t.Fatalf("expected 1 active direct session before idle reap, got %d", reapGW.ActiveDirectSessionCount())
	}
	reapDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(reapDeadline) {
		if reapGW.ActiveDirectSessionCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if reapGW.ActiveDirectSessionCount() != 0 {
		t.Fatalf("expected direct session reaped after idle TTL, still have %d", reapGW.ActiveDirectSessionCount())
	}
}

func TestGatewayLoopbackCASyncAndDynamicHasLocalPortsHeader(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	rawKey, _, err := auth.Add(keyPath, "client-loopback", "dev")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var (
		mu              sync.Mutex
		pushedCAPEM     string
		localPortEvents []bool
		seenHasLocal    []string
	)
	udsSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/internal/loopback-ca":
				var body protocol.LoopbackCARequest
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				pushedCAPEM = body.CertPEM
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true,"changed":true}`))
			case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/internal/tunnels/") && strings.HasSuffix(r.URL.Path, "/local-ports"):
				var body protocol.TunnelLocalPortsRequest
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				localPortEvents = append(localPortEvents, body.HasLocalPorts)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			case r.Method == http.MethodPost && r.URL.Path == "/mcp":
				mu.Lock()
				seenHasLocal = append(seenHasLocal, r.Header.Get(protocol.HeaderHasLocalPorts))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer udsSrv.Close()

	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}
	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{LoopbackCA: loopbackCA})
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      sp,
		LoopbackCA:      loopbackCA,
		BrowserSockPath: sockPath,
		ProxyAdvertise:  "agbr-gateway:3128",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	if err := gw.SyncLoopbackCA(context.Background()); err != nil {
		t.Fatalf("SyncLoopbackCA: %v", err)
	}
	mu.Lock()
	gotPEM := pushedCAPEM
	mu.Unlock()
	if gotPEM != string(loopbackCA.CertPEM()) {
		t.Fatalf("expected pushed LoopbackCA PEM to match gateway CA")
	}

	gwTS := httptest.NewServer(gw)
	defer gwTS.Close()

	// Connect over yamux tunnel and toggle localPorts dynamically.
	rawConn, err := net.Dial("tcp", strings.TrimPrefix(gwTS.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = fmt.Fprintf(rawConn, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: %s\r\nAuthorization: Bearer %s\r\n%s: %d\r\n\r\n",
		protocol.TunnelUpgradePath, protocol.TunnelUpgradeHeader, rawKey, protocol.HeaderProtocolVersion, protocol.ProtocolVersion)
	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("tunnel upgrade failed: resp=%v err=%v", resp, err)
	}
	sess, err := yamux.Client(protocol.NewBufferedConn(rawConn, br), protocol.NewYamuxConfig(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	tunClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return sess.Open() },
		},
	}

	// 1. Before localPorts are configured -> X-AGBR-Has-Local-Ports omitted (and spoofed header stripped).
	mcpReq1, _ := http.NewRequest(http.MethodPost, "http://"+protocol.GatewayVirtualHost+"/mcp", strings.NewReader(`{}`))
	mcpReq1.Header.Set(protocol.HeaderHasLocalPorts, "1")
	r1, err := tunClient.Do(mcpReq1)
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()

	// 2. Push localPorts=[8987] -> triggers PUT /internal/tunnels/:id/local-ports(true) and sets X-AGBR-Has-Local-Ports: 1.
	putReq1, _ := http.NewRequest(http.MethodPut, "http://"+protocol.GatewayVirtualHost+"/v1/vpn-rules",
		strings.NewReader(`{"vpnDomains":[],"vpnCidrs":[],"localPorts":[8987],"loopbackTls":true}`))
	pr1, err := tunClient.Do(putReq1)
	if err != nil || pr1.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/vpn-rules enable failed: resp=%v err=%v", pr1, err)
	}
	_ = pr1.Body.Close()

	mcpReq2, _ := http.NewRequest(http.MethodPost, "http://"+protocol.GatewayVirtualHost+"/mcp", strings.NewReader(`{}`))
	r2, err := tunClient.Do(mcpReq2)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()

	// 3. Clear localPorts=[] -> triggers PUT /internal/tunnels/:id/local-ports(false) and omits header again.
	putReq2, _ := http.NewRequest(http.MethodPut, "http://"+protocol.GatewayVirtualHost+"/v1/vpn-rules",
		strings.NewReader(`{"vpnDomains":[],"vpnCidrs":[],"localPorts":[],"loopbackTls":false}`))
	pr2, err := tunClient.Do(putReq2)
	if err != nil || pr2.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/vpn-rules disable failed: resp=%v err=%v", pr2, err)
	}
	_ = pr2.Body.Close()

	mcpReq3, _ := http.NewRequest(http.MethodPost, "http://"+protocol.GatewayVirtualHost+"/mcp", strings.NewReader(`{}`))
	r3, err := tunClient.Do(mcpReq3)
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(seenHasLocal) != 3 || seenHasLocal[0] != "" || seenHasLocal[1] != "1" || seenHasLocal[2] != "" {
		t.Fatalf("unexpected X-AGBR-Has-Local-Ports header sequence: %#v", seenHasLocal)
	}
	if len(localPortEvents) != 2 || !localPortEvents[0] || localPortEvents[1] {
		t.Fatalf("unexpected /internal/tunnels/:id/local-ports events: %#v", localPortEvents)
	}
}

func TestGatewaySyncLoopbackCASerializedAndSinglePush(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	if _, _, err := auth.Add(keyPath, "client-ca", "dev"); err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var totalCalls atomic.Int32

	udsSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/internal/loopback-ca" {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				totalCalls.Add(1)
				time.Sleep(80 * time.Millisecond)
				inFlight.Add(-1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true,"changed":true}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer udsSrv.Close()

	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{LoopbackCA: loopbackCA}),
		LoopbackCA:      loopbackCA,
		BrowserSockPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := gw.SyncLoopbackCA(context.Background()); err != nil {
				t.Errorf("SyncLoopbackCA: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxInFlight.Load() != 1 {
		t.Fatalf("expected serialized POST /internal/loopback-ca (maxInFlight=1), got %d", maxInFlight.Load())
	}
	if totalCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 POST /internal/loopback-ca push, got %d", totalCalls.Load())
	}
}

func TestGatewayVPNRulesLocalPortsErrorRetryAndCleanupOrdering(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	rawKey, _, err := auth.Add(keyPath, "client-lp", "dev")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var (
		mu         sync.Mutex
		failNextLP = true
		events     []string
	)
	udsSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/local-ports"):
				var body protocol.TunnelLocalPortsRequest
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				shouldFail := failNextLP
				failNextLP = false
				events = append(events, fmt.Sprintf("put:%v:fail=%v", body.HasLocalPorts, shouldFail))
				mu.Unlock()
				if shouldFail {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/tunnels/"):
				mu.Lock()
				events = append(events, "delete")
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}),
	}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer udsSrv.Close()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      sp,
		BrowserSockPath: sockPath,
		YamuxLogOutput:  io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	gwTS := httptest.NewServer(gw)
	defer gwTS.Close()

	sess, _, cleanup := dialTestTunnel(t, strings.TrimPrefix(gwTS.URL, "http://"), rawKey)
	tunClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return sess.Open() },
		},
		Timeout: 5 * time.Second,
	}

	// First PUT fails on UDS 500 -> returns 502 and leaves lastNotifiedHasLocal unsynced.
	req1, _ := http.NewRequest(http.MethodPut, "http://"+protocol.GatewayVirtualHost+"/v1/vpn-rules",
		strings.NewReader(`{"vpnDomains":[],"vpnCidrs":[],"localPorts":[8987],"loopbackTls":true}`))
	resp1, err := tunClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when UDS local-ports sync fails, got %d", resp1.StatusCode)
	}

	// Retry with identical payload MUST re-notify UDS and succeed with 200.
	req2, _ := http.NewRequest(http.MethodPut, "http://"+protocol.GatewayVirtualHost+"/v1/vpn-rules",
		strings.NewReader(`{"vpnDomains":[],"vpnCidrs":[],"localPorts":[8987],"loopbackTls":true}`))
	resp2, err := tunClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on local-ports sync retry, got %d", resp2.StatusCode)
	}

	// Closing tunnel emits DELETE after all PUTs.
	cleanup()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(events) >= 3 && events[len(events)-1] == "delete"
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"put:true:fail=true", "put:true:fail=false", "delete"}
	if len(events) != len(want) {
		t.Fatalf("unexpected event log: got=%v want=%v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("event[%d]=%q, want %q (all=%v)", i, events[i], want[i], events)
		}
	}
}

func TestGatewayLiveHeartbeatSyncsDirectSessionLastSeenScopedToOwner(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "keys.json")
	aliceKey, _, err := auth.Add(keyPath, "client-alice", "alice")
	if err != nil {
		t.Fatal(err)
	}
	bobKey, _, err := auth.Add(keyPath, "client-bob", "bob")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	var nextSeq atomic.Int32
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/mcp":
				sid := r.Header.Get(protocol.HeaderMcpSessionID)
				if sid == "" {
					sid = fmt.Sprintf("direct-sess-%d", nextSeq.Add(1))
				}
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/api/live/heartbeat":
				var req protocol.LiveHeartbeatRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				clientID := r.Header.Get(protocol.HeaderClientID)
				// Simulate agbr-browser returning only Alice's valid session in extended.
				ext := []string{}
				exp := []string{}
				for _, id := range req.SessionIDs {
					if clientID == "client-alice" && id == "direct-sess-1" {
						ext = append(ext, id)
					} else {
						exp = append(exp, id)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(protocol.LiveHeartbeatResponse{OK: true, Extended: ext, Expired: exp})
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/tunnels/"):
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:         ks,
		SplitProxy:       proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath:  sockPath,
		DirectSessionTTL: 450 * time.Millisecond,
		YamuxLogOutput:   io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	gwTS := httptest.NewServer(gw)
	defer gwTS.Close()

	initDirect := func(key string) string {
		req, _ := http.NewRequest(http.MethodPost, gwTS.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("direct init status=%d", resp.StatusCode)
		}
		return resp.Header.Get(protocol.HeaderMcpSessionID)
	}

	aliceSID := initDirect(aliceKey)
	bobSID := initDirect(bobKey)
	if aliceSID != "direct-sess-1" || bobSID != "direct-sess-2" {
		t.Fatalf("unexpected direct SIDs: alice=%q bob=%q", aliceSID, bobSID)
	}

	// Open Alice's yamux Live View tunnel and heartbeat both Alice's and Bob's SIDs past DirectSessionTTL.
	sess, _, cleanup := dialTestTunnel(t, strings.TrimPrefix(gwTS.URL, "http://"), aliceKey)
	defer cleanup()
	tunClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return sess.Open() },
		},
		Timeout: 5 * time.Second,
	}

	for i := 0; i < 4; i++ {
		time.Sleep(160 * time.Millisecond)
		body := fmt.Sprintf(`{"sessionIds":[%q,%q]}`, aliceSID, bobSID)
		req, _ := http.NewRequest(http.MethodPost, "http://"+protocol.GatewayVirtualHost+"/api/live/heartbeat", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := tunClient.Do(req)
		if err != nil {
			t.Fatalf("heartbeat %d failed: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("heartbeat %d status=%d cc=%q", i, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
		_ = resp.Body.Close()
	}

	// After ~640ms (> 450ms DirectSessionTTL), Alice's heartbeated Direct session MUST stay alive while Bob's un-heartbeated session was reaped!
	if got := gw.ActiveDirectSessionCount(); got != 1 {
		t.Fatalf("expected 1 surviving Direct session (Alice only), got %d", got)
	}
	checkAlice, _ := http.NewRequest(http.MethodPost, gwTS.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	checkAlice.Header.Set("Authorization", "Bearer "+aliceKey)
	checkAlice.Header.Set(protocol.HeaderMcpSessionID, aliceSID)
	respAlice, err := http.DefaultClient.Do(checkAlice)
	if err != nil {
		t.Fatal(err)
	}
	_ = respAlice.Body.Close()
	if respAlice.StatusCode != http.StatusOK {
		t.Fatalf("expected Alice's heartbeated Direct session to stay alive (200), got %d", respAlice.StatusCode)
	}

	// Verify GET /api/live/takeover-wait/:id is proxied cleanly over yamux while POST is rejected (404).
	waitGetReq, _ := http.NewRequest(http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/takeover-wait/"+aliceSID+"?timeoutMs=1000", nil)
	waitGetResp, err := tunClient.Do(waitGetReq)
	if err != nil {
		t.Fatalf("takeover-wait GET failed: %v", err)
	}
	_ = waitGetResp.Body.Close()
	if waitGetResp.StatusCode == http.StatusNotFound && waitGetResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected gateway to proxy GET /api/live/takeover-wait/:id to UDS, got %d", waitGetResp.StatusCode)
	}
	waitPostReq, _ := http.NewRequest(http.MethodPost, "http://"+protocol.GatewayVirtualHost+"/api/live/takeover-wait/"+aliceSID, nil)
	waitPostResp, err := tunClient.Do(waitPostReq)
	if err != nil {
		t.Fatalf("takeover-wait POST failed: %v", err)
	}
	_ = waitPostResp.Body.Close()
	if waitPostResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected gateway to reject POST /api/live/takeover-wait/:id with 404, got %d", waitPostResp.StatusCode)
	}
}
