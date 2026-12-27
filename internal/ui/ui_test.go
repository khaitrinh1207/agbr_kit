// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUINonceCookieAndOriginGuards(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/live/sessions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
		case "/api/live/takeover/s1":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"active":true,"expiresAt":"2026-12-08T10:05:00Z"}`))
		case "/api/live/heartbeat":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"extended":["s1"],"expired":[]}`))
		case "/api/live/rename/s1":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"id":"s1","sessionName":"checkout-qa"}`))
		case "/api/live/stream/s1":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nPING")
			_ = rw.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	srv, err := NewServer(ServerOptions{
		Transport:    http.DefaultTransport,
		UpstreamHost: upstreamHost,
		Port:         0,
		NonceTTL:     30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	noRedirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Without cookie or nonce -> 401.
	resp, err := noRedirectClient.Get(srv.BaseURL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without nonce/cookie, got %d", resp.StatusCode)
	}

	// 2. First use of ?nonce= -> 302 Found + HttpOnly SameSite=Strict cookie.
	nonceURL := srv.URL()
	resp, err = noRedirectClient.Get(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 redirect to /, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != SessionCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected UI cookie: %+v", cookies)
	}
	authCookie := cookies[0]

	// 3. Second use of the SAME ?nonce= must fail (single-use).
	resp, err = noRedirectClient.Get(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused nonce, got %d", resp.StatusCode)
	}

	// 4. GET / with cookie serves embedded live.html containing hidden <textarea id="ime-proxy">.
	req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/", nil)
	req.AddCookie(authCookie)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `id="ime-proxy"`) {
		t.Fatalf("expected 200 live.html with ime-proxy, got %d", resp.StatusCode)
	}
	csp1 := resp.Header.Get("Content-Security-Policy")
	if strings.Contains(csp1, "script-src 'unsafe-inline'") || !strings.Contains(csp1, "script-src 'nonce-") || !strings.Contains(csp1, "worker-src 'self' blob:") {
		t.Fatalf("unexpected hardened CSP header: %q", csp1)
	}
	if strings.Contains(string(body), cspNoncePlaceholder) {
		t.Fatal("rendered live.html still contains raw __AGBR_CSP_NONCE__ placeholder")
	}

	// 4b. Second GET / must mint a distinct per-response CSP script nonce.
	req2, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/", nil)
	req2.AddCookie(authCookie)
	resp2, err := noRedirectClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.Header.Get("Content-Security-Policy") == csp1 {
		t.Fatalf("expected distinct per-response CSP nonce, got identical %q", csp1)
	}

	// 4c. Brand mark assets (/assets/logo.png and /favicon.ico) serve image/png.
	for _, assetPath := range []string{"/assets/logo.png", "/favicon.ico"} {
		aResp, err := noRedirectClient.Get(srv.BaseURL() + assetPath)
		if err != nil {
			t.Fatal(err)
		}
		aBytes, _ := io.ReadAll(aResp.Body)
		_ = aResp.Body.Close()
		if aResp.StatusCode != http.StatusOK || aResp.Header.Get("Content-Type") != "image/png" || len(aBytes) < 100 {
			t.Fatalf("unexpected asset %s: status=%d ct=%q len=%d", assetPath, aResp.StatusCode, aResp.Header.Get("Content-Type"), len(aBytes))
		}
	}

	// 4d. Agent logos serve with their own type; anything else under the prefix is 404.
	for assetPath, want := range map[string]string{
		"/assets/agents/claude.svg":       "image/svg+xml",
		"/assets/agents/cursor.png":       "image/png",
		"/assets/agents/":                 "",
		"/assets/agents/missing.svg":      "",
		"/assets/agents/%2e%2e/live.html": "",
	} {
		aResp, err := noRedirectClient.Get(srv.BaseURL() + assetPath)
		if err != nil {
			t.Fatal(err)
		}
		aBytes, _ := io.ReadAll(aResp.Body)
		_ = aResp.Body.Close()
		if want == "" {
			if aResp.StatusCode == http.StatusOK {
				t.Fatalf("%s must not be served, got 200 (%d bytes)", assetPath, len(aBytes))
			}
			continue
		}
		if aResp.StatusCode != http.StatusOK || aResp.Header.Get("Content-Type") != want ||
			aResp.Header.Get("X-Content-Type-Options") != "nosniff" || len(aBytes) < 100 {
			t.Fatalf("unexpected agent logo %s: status=%d ct=%q len=%d", assetPath, aResp.StatusCode, aResp.Header.Get("Content-Type"), len(aBytes))
		}
	}

	// 5. GET /api/live/sessions requires Sec-Fetch-Site: same-origin.
	reqBadFetch, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/live/sessions", nil)
	reqBadFetch.AddCookie(authCookie)
	reqBadFetch.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = noRedirectClient.Do(reqBadFetch)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site GET, got %d", resp.StatusCode)
	}

	reqGoodFetch, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/live/sessions", nil)
	reqGoodFetch.AddCookie(authCookie)
	reqGoodFetch.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err = noRedirectClient.Do(reqGoodFetch)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for same-origin GET /api/live/sessions, got %d", resp.StatusCode)
	}

	// 6. POST /api/live/takeover/s1 enforces exact Origin.
	reqEvilOrigin, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/live/takeover/s1", strings.NewReader(`{"active":true}`))
	reqEvilOrigin.AddCookie(authCookie)
	reqEvilOrigin.Header.Set("Origin", "https://evil.example")
	resp, err = noRedirectClient.Do(reqEvilOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin POST, got %d", resp.StatusCode)
	}

	reqGoodOrigin, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/live/takeover/s1", strings.NewReader(`{"active":true}`))
	reqGoodOrigin.AddCookie(authCookie)
	reqGoodOrigin.Header.Set("Origin", srv.BaseURL())
	resp, err = noRedirectClient.Do(reqGoodOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for exact Origin POST, got %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api/live/*, got %q", cc)
	}

	// 6a. POST /api/live/heartbeat and POST /api/live/rename/s1 enforce exact Origin + no-store; GET -> 405.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/live/heartbeat", `{"sessionIds":["s1"]}`},
		{"/api/live/rename/s1", `{"sessionName":"checkout-qa"}`},
	} {
		reqPost, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+tc.path, strings.NewReader(tc.body))
		reqPost.AddCookie(authCookie)
		reqPost.Header.Set("Origin", srv.BaseURL())
		resp, err = noRedirectClient.Do(reqPost)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("expected 200 + no-store for POST %s, got %d cc=%q", tc.path, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}

		reqWrongMethod, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+tc.path, nil)
		reqWrongMethod.AddCookie(authCookie)
		reqWrongMethod.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err = noRedirectClient.Do(reqWrongMethod)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for GET %s, got %d", tc.path, resp.StatusCode)
		}
	}

	// 6b. Traversal (/api/live/../../mcp) and unsupported HTTP methods (PATCH) must be blocked.
	reqTraversal, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/live/../../mcp", nil)
	reqTraversal.URL.Path = "/api/live/../../mcp"
	reqTraversal.AddCookie(authCookie)
	reqTraversal.Header.Set("Origin", srv.BaseURL())
	resp, err = noRedirectClient.Do(reqTraversal)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for UI path traversal, got %d", resp.StatusCode)
	}

	reqPatch, _ := http.NewRequest(http.MethodPatch, srv.BaseURL()+"/api/live/sessions", nil)
	reqPatch.AddCookie(authCookie)
	reqPatch.Header.Set("Origin", srv.BaseURL())
	resp, err = noRedirectClient.Do(reqPatch)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for unsupported PATCH method, got %d", resp.StatusCode)
	}

	// 7. WebSocket upgrade proxies natively through httputil.ReverseProxy with exact Origin + cookie.
	wsConn, err := net.Dial("tcp", strings.TrimPrefix(srv.BaseURL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_, _ = io.WriteString(wsConn,
		"GET /api/live/stream/s1 HTTP/1.1\r\n"+
			"Host: "+strings.TrimPrefix(srv.BaseURL(), "http://")+"\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Origin: "+srv.BaseURL()+"\r\n"+
			"Cookie: "+SessionCookieName+"="+authCookie.Value+"\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Sec-WebSocket-Version: 13\r\n\r\n",
	)
	br := bufio.NewReader(wsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 WebSocket proxy upgrade, got %q err=%v", statusLine, err)
	}

	// 8. RefreshNonce mints a fresh single-use URL with #session= hash while preserving existing cookie.
	refreshed, err := srv.RefreshNonce("sess-abc")
	if err != nil {
		t.Fatalf("RefreshNonce: %v", err)
	}
	if !strings.HasSuffix(refreshed, "#session=sess-abc") {
		t.Fatalf("expected #session=sess-abc fragment, got %q", refreshed)
	}
	refreshNoHash := strings.SplitN(refreshed, "#", 2)[0]
	resp, err = noRedirectClient.Get(refreshNoHash)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 for refreshed nonce, got %d", resp.StatusCode)
	}
}

func TestParseNonceTTL(t *testing.T) {
	if got := ParseNonceTTL("600"); got != 600*time.Second {
		t.Fatalf("ParseNonceTTL(600) = %v, want 600s", got)
	}
	if got := ParseNonceTTL("10"); got != 10*time.Second {
		t.Fatalf("ParseNonceTTL(10) = %v, want 10s", got)
	}
	if got := ParseNonceTTL("3600"); got != 3600*time.Second {
		t.Fatalf("ParseNonceTTL(3600) = %v, want 3600s", got)
	}
	for _, invalid := range []string{"", " ", "5", "3601", "abc", "-1"} {
		if got := ParseNonceTTL(invalid); got != 0 {
			t.Fatalf("ParseNonceTTL(%q) = %v, want 0", invalid, got)
		}
	}
}

func TestSharedRegistryAndInternalNonceGuards(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var healthErr error
	srv, err := NewServer(ServerOptions{
		Transport:    http.DefaultTransport,
		UpstreamHost: strings.TrimPrefix(upstream.URL, "http://"),
		Port:         0,
		NonceTTL:     30 * time.Second,
		HealthCheck:  func() error { return healthErr },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	noRedirect := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Rejects missing or wrong Bearer token, browser Origin / Sec-Fetch-Site, and GET method.
	reqNoAuth, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+InternalNoncePath, strings.NewReader(`{"sessionId":"s1"}`))
	resp, err := noRedirect.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", resp.StatusCode)
	}

	reqBrowserOrigin, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+InternalNoncePath, strings.NewReader(`{"sessionId":"s1"}`))
	reqBrowserOrigin.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	reqBrowserOrigin.Header.Set("Origin", srv.BaseURL())
	resp, err = noRedirect.Do(reqBrowserOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Origin header present, got %d", resp.StatusCode)
	}

	reqBrowserFetch, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+InternalNoncePath, strings.NewReader(`{"sessionId":"s1"}`))
	reqBrowserFetch.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	reqBrowserFetch.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err = noRedirect.Do(reqBrowserFetch)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when Sec-Fetch-Site header present, got %d", resp.StatusCode)
	}

	reqGet, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+InternalNoncePath, nil)
	reqGet.Header.Set("Authorization", "Bearer "+srv.ControlToken())
	resp, err = noRedirect.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET %s, got %d", InternalNoncePath, resp.StatusCode)
	}

	// 2. Registry write/read + concurrent multi-nonce reuse (both nonce1 & nonce2 stay valid once each!).
	reg, err := NewRegistry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h1 := ComputeTargetHash(TargetFingerprint{SSHHost: "user@vps", GatewayPort: 9300, ConnectKey: "agbr_v1_k1_secretA"})
	h2 := ComputeTargetHash(TargetFingerprint{SSHHost: "user@vps", GatewayPort: 9300, ConnectKey: "agbr_v1_k2_secretB"})
	if h1 == h2 {
		t.Fatalf("different connect keys must produce distinct target hashes (%s == %s)", h1, h2)
	}
	entry := RegistryEntry{
		TargetHash:   h1,
		PID:          99999,
		Port:         srv.Port(),
		ControlToken: srv.ControlToken(),
	}
	if err := reg.Write(entry); err != nil {
		t.Fatal(err)
	}
	loaded, err := reg.Read(h1)
	if err != nil || loaded == nil || loaded.Port != srv.Port() {
		t.Fatalf("unexpected loaded entry: %+v err=%v", loaded, err)
	}

	url1, port1, err := RequestSharedNonce(context.Background(), loaded, "sess-1")
	if err != nil || port1 != srv.Port() || !strings.HasSuffix(url1, "#session=sess-1") {
		t.Fatalf("RequestSharedNonce #1 failed: url=%q port=%d err=%v", url1, port1, err)
	}
	url2, port2, err := RequestSharedNonce(context.Background(), loaded, "sess-2")
	if err != nil || port2 != srv.Port() || !strings.HasSuffix(url2, "#session=sess-2") {
		t.Fatalf("RequestSharedNonce #2 failed: url=%q port=%d err=%v", url2, port2, err)
	}
	if url1 == url2 {
		t.Fatal("expected distinct nonces for concurrent sessions")
	}

	// Both pending nonces must succeed once each (multi-agent nonces do not clobber each other!)
	// and fail on replay.
	for i, rawURL := range []string{url1, url2} {
		clean := strings.SplitN(rawURL, "#", 2)[0]
		r1, err := noRedirect.Get(clean)
		if err != nil {
			t.Fatal(err)
		}
		_ = r1.Body.Close()
		if r1.StatusCode != http.StatusFound {
			t.Fatalf("nonce #%d first use: expected 302, got %d", i+1, r1.StatusCode)
		}
		r2, err := noRedirect.Get(clean)
		if err != nil {
			t.Fatal(err)
		}
		_ = r2.Body.Close()
		if r2.StatusCode != http.StatusUnauthorized {
			t.Fatalf("nonce #%d replay: expected 401, got %d", i+1, r2.StatusCode)
		}
	}

	// 3. Unhealthy upstream returns 503 so sibling processes can promote a fresh server.
	healthErr = context.Canceled
	if _, _, err := RequestSharedNonce(context.Background(), loaded, "sess-3"); err == nil {
		t.Fatal("expected RequestSharedNonce to fail when HealthCheck returns error")
	}

	// 4. DeleteIfOwned only removes matching PID+Port.
	reg.DeleteIfOwned(h1, 11111, srv.Port())
	if still, _ := reg.Read(h1); still == nil {
		t.Fatal("DeleteIfOwned must not delete entry owned by another PID")
	}
	reg.DeleteIfOwned(h1, 99999, srv.Port())
	if gone, _ := reg.Read(h1); gone != nil {
		t.Fatalf("expected entry deleted after matching DeleteIfOwned, got %+v", gone)
	}
}

func TestParseIdleTimeout(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", DefaultIdleTimeout},
		{"0", 0},
		{"0s", 0},
		{"off", 0},
		{"FALSE", 0},
		{"disabled", 0},
		{"none", 0},
		{"300", 5 * time.Minute},
		{"5m", 5 * time.Minute},
		{"90s", 90 * time.Second},
		{"1", 10 * time.Second},         // min floor
		{"48h", 24 * time.Hour},         // max cap
		{"not-a-dur", DefaultIdleTimeout},
	}
	for _, tc := range cases {
		if got := ParseIdleTimeout(tc.raw, DefaultIdleTimeout); got != tc.want {
			t.Errorf("ParseIdleTimeout(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestServerIdleAutoShutdownGraceAndActiveSessionsKeepAlive(t *testing.T) {
	var hasSession sync.Mutex
	active := true

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/live/sessions" {
			hasSession.Lock()
			isAct := active
			hasSession.Unlock()
			if isAct {
				_, _ = w.Write([]byte(`{"sessions":[{"id":"s1"}],"health":{"ok":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	startingCh := make(chan struct{}, 1)
	idleCh := make(chan struct{}, 1)
	srv, err := NewServer(ServerOptions{
		Transport:        upstream.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstream.URL, "http://"),
		Port:             0,
		IdleTimeout:      120 * time.Millisecond,
		IdlePollInterval: 20 * time.Millisecond,
		IdleGracePeriod:  150 * time.Millisecond,
		OnIdleStarting:   func() { startingCh <- struct{}{} },
		OnIdle:           func() { idleCh <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// Bootstrap session cookie via ?nonce=
	noRedirect := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedirect.Get(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookie := resp.Cookies()[0]

	poll := func() (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/live/sessions", nil)
		req.AddCookie(cookie)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		r, err := noRedirect.Do(req)
		if err != nil {
			t.Fatalf("poll failed: %v", err)
		}
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return r, string(body)
	}

	// 1. While upstream reports 1 active session, repeated polls keep server alive well past IdleTimeout (120ms).
	for i := 0; i < 6; i++ {
		r, body := poll()
		if r.StatusCode != http.StatusOK || !strings.Contains(body, `"id":"s1"`) {
			t.Fatalf("unexpected active poll: status=%d body=%s", r.StatusCode, body)
		}
		time.Sleep(35 * time.Millisecond)
	}
	select {
	case <-startingCh:
		t.Fatal("server must NOT enter idle shutdown while active sessions are reported")
	default:
	}

	// 2. Drop upstream sessions to [] -> idle watcher enters idleClosing and emits idleClosed=true during grace window.
	hasSession.Lock()
	active = false
	hasSession.Unlock()

	select {
	case <-startingCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnIdleStarting after sessions became empty")
	}

	// During the 150ms grace window, GET /api/live/sessions returns 200 JSON with idleClosed:true,
	// GET / returns 410 Gone, and POST /_internal/nonce returns 503 so siblings promote a fresh server.
	rIdle, idleBody := poll()
	if rIdle.StatusCode != http.StatusOK || !strings.Contains(idleBody, `"idleClosed":true`) {
		t.Fatalf("expected 200 idleClosed JSON during grace window, got %d: %s", rIdle.StatusCode, idleBody)
	}
	rootResp, err := http.Get(srv.BaseURL() + "/")
	if err != nil {
		t.Fatalf("GET / during grace window failed: %v", err)
	}
	_ = rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusGone {
		t.Fatalf("expected GET / to return 410 Gone while idle-closing, got %d", rootResp.StatusCode)
	}
	if _, _, err := RequestSharedNonce(context.Background(), &RegistryEntry{Port: srv.Port(), ControlToken: srv.ControlToken()}, "s2"); err == nil {
		t.Fatal("expected POST /_internal/nonce to fail with 503 while server is idle-closing")
	}

	select {
	case <-idleCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnIdle after grace window")
	}
}

func TestServerIdleSkipsGraceWhenNoViewerPolled(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	idleCh := make(chan struct{}, 1)
	srv, err := NewServer(ServerOptions{
		Transport:        upstream.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstream.URL, "http://"),
		Port:             0,
		IdleTimeout:      60 * time.Millisecond,
		IdlePollInterval: 15 * time.Millisecond,
		IdleGracePeriod:  3 * time.Second, // must be skipped because no viewer ever polled!
		OnIdle:           func() { idleCh <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	select {
	case <-idleCh:
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("expected idle shutdown to skip 3s grace window with no viewer, took %v", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for immediate idle shutdown with no viewer")
	}
}

func TestServerRejectedWSUpgradeDoesNotResetIdleAnd101KeepsAlive(t *testing.T) {
	// Part 1 (P2-1): Repeated 404 WebSocket upgrade attempts must NOT reset lastActivity and block idle shutdown.
	upstream404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/live/stream/") {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sessions":[]}`))
	}))
	defer upstream404.Close()

	idleCh := make(chan struct{}, 1)
	srv, err := NewServer(ServerOptions{
		Transport:        upstream404.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstream404.URL, "http://"),
		Port:             0,
		IdleTimeout:      120 * time.Millisecond,
		IdlePollInterval: 20 * time.Millisecond,
		IdleGracePeriod:  10 * time.Millisecond,
		OnIdle:           func() { idleCh <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedirect.Get(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookie := resp.Cookies()[0]

	stopHammer := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopHammer:
				return
			default:
			}
			req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/live/stream/dead-sess", nil)
			req.AddCookie(cookie)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Origin", srv.BaseURL())
			r, doErr := noRedirect.Do(req)
			if doErr == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	select {
	case <-idleCh:
	case <-time.After(1500 * time.Millisecond):
		close(stopHammer)
		wg.Wait()
		t.Fatal("rejected 404 WebSocket upgrades prevented idle auto-shutdown")
	}
	close(stopHammer)
	wg.Wait()

	// Part 2 (P2-1 & P2-7): Real 101 Switching Protocols WebSocket keeps server alive past IdleTimeout,
	// and closing it allows idle shutdown afterwards; post-idleClosing WS attempts get 410 Gone atomically.
	wsReleaseCh := make(chan struct{})
	wsConnectedCh := make(chan struct{}, 1)
	upstream101 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/live/stream/") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, hjErr := hj.Hijack()
			if hjErr != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = rw.Flush()
			wsConnectedCh <- struct{}{}
			<-wsReleaseCh
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream101.Close()

	idle2Ch := make(chan struct{}, 1)
	starting2Ch := make(chan struct{}, 1)
	srv2, err := NewServer(ServerOptions{
		Transport:        upstream101.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstream101.URL, "http://"),
		Port:             0,
		IdleTimeout:      100 * time.Millisecond,
		IdlePollInterval: 15 * time.Millisecond,
		IdleGracePeriod:  100 * time.Millisecond,
		OnIdleStarting:   func() { starting2Ch <- struct{}{} },
		OnIdle:           func() { idle2Ch <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Close(context.Background()) }()

	resp2, err := noRedirect.Get(srv2.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	cookie2 := resp2.Cookies()[0]

	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", srv2.Port()), 2*time.Second)
	if err != nil {
		t.Fatalf("dial srv2: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_, err = fmt.Fprintf(rawConn,
		"GET /api/live/stream/live-sess HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: %s\r\nCookie: %s=%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		srv2.Port(), srv2.BaseURL(), cookie2.Name, cookie2.Value,
	)
	if err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	select {
	case <-wsConnectedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upstream 101 WebSocket upgrade")
	}

	// Stay well past IdleTimeout (100ms) -> active 101 WS must prevent idle shutdown.
	time.Sleep(240 * time.Millisecond)
	select {
	case <-starting2Ch:
		t.Fatal("active 101 WebSocket stream must keep server alive")
	default:
	}

	// Close the WebSocket -> idle shutdown must now trigger cleanly.
	close(wsReleaseCh)
	_ = rawConn.Close()

	select {
	case <-starting2Ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnIdleStarting after active WS closed")
	}

	// While idleClosing, new WS upgrade must be rejected atomically with 410 Gone.
	reqGone, _ := http.NewRequest(http.MethodGet, srv2.BaseURL()+"/api/live/stream/late-sess", nil)
	reqGone.AddCookie(cookie2)
	reqGone.Header.Set("Connection", "Upgrade")
	reqGone.Header.Set("Upgrade", "websocket")
	reqGone.Header.Set("Origin", srv2.BaseURL())
	rGone, err := noRedirect.Do(reqGone)
	if err != nil {
		t.Fatalf("post-idle WS request failed: %v", err)
	}
	_ = rGone.Body.Close()
	if rGone.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone for WS upgrade after idleClosing, got %d", rGone.StatusCode)
	}

	select {
	case <-idle2Ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnIdle after active WS closed")
	}

	// Part 3: Abrupt upstream EOF (ReverseProxy ErrorHandler 502 path) must decrement pendingWS and NOT block idle shutdown.
	upstreamEOF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hjErr := hj.Hijack(); hjErr == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer upstreamEOF.Close()

	idle3Ch := make(chan struct{}, 1)
	srv3, err := NewServer(ServerOptions{
		Transport:        upstreamEOF.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstreamEOF.URL, "http://"),
		Port:             0,
		IdleTimeout:      120 * time.Millisecond,
		IdlePollInterval: 15 * time.Millisecond,
		IdleGracePeriod:  15 * time.Millisecond,
		OnIdle:           func() { idle3Ch <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv3.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv3.Close(context.Background()) }()

	resp3, err := noRedirect.Get(srv3.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	cookie3 := resp3.Cookies()[0]

	req502, _ := http.NewRequest(http.MethodGet, srv3.BaseURL()+"/api/live/stream/eof-sess", nil)
	req502.AddCookie(cookie3)
	req502.Header.Set("Connection", "Upgrade")
	req502.Header.Set("Upgrade", "websocket")
	req502.Header.Set("Origin", srv3.BaseURL())
	r502, err := noRedirect.Do(req502)
	if err != nil {
		t.Fatalf("502 WS request failed: %v", err)
	}
	_ = r502.Body.Close()
	if r502.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on abrupt upstream EOF, got %d", r502.StatusCode)
	}

	select {
	case <-idle3Ch:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("abrupt upstream EOF during WS upgrade leaked pendingWS and blocked idle shutdown")
	}
}

func TestParsePort(t *testing.T) {
	validCases := []struct {
		raw        string
		defaultVal int
		want       int
	}{
		{"", DefaultPort, DefaultPort},
		{"   ", DefaultPort, DefaultPort},
		{"0", DefaultPort, 0},
		{"auto", DefaultPort, 0},
		{"EPHEMERAL", DefaultPort, 0},
		{"9333", 0, 9333},
		{" 9401 ", DefaultPort, 9401},
		{"65535", DefaultPort, 65535},
	}
	for _, tc := range validCases {
		got, err := ParsePort(tc.raw, tc.defaultVal)
		if err != nil {
			t.Fatalf("ParsePort(%q, %d) unexpected error: %v", tc.raw, tc.defaultVal, err)
		}
		if got != tc.want {
			t.Fatalf("ParsePort(%q, %d) = %d, want %d", tc.raw, tc.defaultVal, got, tc.want)
		}
	}

	for _, bad := range []string{"-1", "65536", "abc", "9333a"} {
		if _, err := ParsePort(bad, DefaultPort); err == nil {
			t.Fatalf("ParsePort(%q) expected error, got nil", bad)
		}
	}
}

func TestServerPreferredPortAndFallbackEphemeral(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy socket: %v", err)
	}
	busyPort := busyLn.Addr().(*net.TCPAddr).Port
	defer busyLn.Close()

	// 1. Strict bind (FallbackEphemeral=false) fails when requested port is occupied.
	strictSrv, err := NewServer(ServerOptions{
		Transport:         upstream.Client().Transport,
		UpstreamHost:      upstreamHost,
		Port:              busyPort,
		FallbackEphemeral: false,
	})
	if err != nil {
		t.Fatalf("NewServer strict: %v", err)
	}
	if err := strictSrv.Start(); err == nil {
		_ = strictSrv.Close(context.Background())
		t.Fatalf("expected strict Start on busy port %d to fail", busyPort)
	}

	// 2. FallbackEphemeral=true falls back to an OS-assigned port and invokes OnPortFallback.
	var fbRequested, fbActual int
	var fbCause error
	fbSrv, err := NewServer(ServerOptions{
		Transport:         upstream.Client().Transport,
		UpstreamHost:      upstreamHost,
		Port:              busyPort,
		FallbackEphemeral: true,
		OnPortFallback: func(requested, actual int, cause error) {
			fbRequested = requested
			fbActual = actual
			fbCause = cause
		},
	})
	if err != nil {
		t.Fatalf("NewServer fallback: %v", err)
	}
	if err := fbSrv.Start(); err != nil {
		t.Fatalf("Start with fallback failed: %v", err)
	}
	defer func() { _ = fbSrv.Close(context.Background()) }()

	if fbSrv.Port() == 0 || fbSrv.Port() == busyPort {
		t.Fatalf("expected ephemeral fallback port != %d, got %d", busyPort, fbSrv.Port())
	}
	if fbRequested != busyPort || fbActual != fbSrv.Port() || fbCause == nil {
		t.Fatalf("unexpected OnPortFallback args: req=%d actual=%d cause=%v", fbRequested, fbActual, fbCause)
	}

	// 3. Once the preferred port is freed, a new server binds it directly without fallback.
	_ = busyLn.Close()
	calledFallback := false
	fixedSrv, err := NewServer(ServerOptions{
		Transport:         upstream.Client().Transport,
		UpstreamHost:      upstreamHost,
		Port:              busyPort,
		FallbackEphemeral: true,
		OnPortFallback: func(_, _ int, _ error) {
			calledFallback = true
		},
	})
	if err != nil {
		t.Fatalf("NewServer fixed: %v", err)
	}
	if err := fixedSrv.Start(); err != nil {
		t.Fatalf("Start fixed port %d failed: %v", busyPort, err)
	}
	defer func() { _ = fixedSrv.Close(context.Background()) }()

	if fixedSrv.Port() != busyPort {
		t.Fatalf("expected preferred port %d, got %d", busyPort, fixedSrv.Port())
	}
	if calledFallback {
		t.Fatal("OnPortFallback must not be called when preferred port binds directly")
	}
}

func TestReusedNonceRedirectsWithValidCookieAndUpstream502JSON(t *testing.T) {
	failTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New("upstream ssh tunnel dropped")
	})
	srv, err := NewServer(ServerOptions{
		Transport:    failTransport,
		UpstreamHost: "agbr-gateway.internal",
		Port:         0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	nonceURL := srv.URL()
	firstResp, err := noRedirect.Get(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusFound || len(firstResp.Cookies()) != 1 {
		t.Fatalf("expected initial 302 with cookie, got %d", firstResp.StatusCode)
	}
	cookie := firstResp.Cookies()[0]

	// Reusing the SAME ?nonce= WITH a valid agbr_ui cookie redirects cleanly to / instead of 401.
	reqWithCookie, _ := http.NewRequest(http.MethodGet, nonceURL, nil)
	reqWithCookie.AddCookie(cookie)
	reuseWithCookie, err := noRedirect.Do(reqWithCookie)
	if err != nil {
		t.Fatal(err)
	}
	_ = reuseWithCookie.Body.Close()
	if reuseWithCookie.StatusCode != http.StatusFound || reuseWithCookie.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 -> / when reusing nonce with valid cookie, got %d Location=%q", reuseWithCookie.StatusCode, reuseWithCookie.Header.Get("Location"))
	}

	// Reusing WITHOUT cookie still fails with 401.
	reuseNoCookie, err := noRedirect.Get(nonceURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = reuseNoCookie.Body.Close()
	if reuseNoCookie.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when reusing nonce without cookie, got %d", reuseNoCookie.StatusCode)
	}

	// Upstream tunnel error produces clean 502 JSON with Cache-Control: no-store.
	apiReq, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/live/sessions", nil)
	apiReq.AddCookie(cookie)
	apiReq.Header.Set("Sec-Fetch-Site", "same-origin")
	apiResp, err := noRedirect.Do(apiReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(apiResp.Body)
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "upstream_unreachable") {
		t.Fatalf("expected 502 upstream_unreachable JSON, got %d body=%s", apiResp.StatusCode, string(body))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLiveCloseAndUploadRoutesCSRFAndSizeLimit(t *testing.T) {
	var seenPaths []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	srv, err := NewServer(ServerOptions{
		Transport:    upstream.Client().Transport,
		UpstreamHost: strings.TrimPrefix(upstream.URL, "http://"),
		Port:         0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedirect.Get(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookie := resp.Cookies()[0]

	// Cross-origin POST /api/live/close/s1 rejected with 403
	badReq, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/live/close/s1", strings.NewReader("{}"))
	badReq.AddCookie(cookie)
	badReq.Header.Set("Origin", "http://evil.example")
	badResp, err := noRedirect.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin close, got %d", badResp.StatusCode)
	}

	// Same-origin POST /api/live/close/s1 & /api/live/upload/s1 succeed
	for _, route := range []string{"/api/live/close/s1", "/api/live/upload/s1"} {
		req, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+route, strings.NewReader("hello"))
		req.AddCookie(cookie)
		req.Header.Set("Origin", srv.BaseURL())
		req.Header.Set("X-AGBR-Filename", "note.txt")
		r, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", route, r.StatusCode)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenPaths) != 2 {
		t.Fatalf("expected 2 upstream requests, got %v", seenPaths)
	}
}

func TestPersistentCookieSecretSurvivesServerRestartAndCanonicalizesLocalhost(t *testing.T) {
	if DefaultNonceTTL != 30*time.Minute {
		t.Fatalf("DefaultNonceTTL = %v, want 30m", DefaultNonceTTL)
	}

	reg, err := NewRegistry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	targetHash := ComputeTargetHash(TargetFingerprint{SSHHost: "vps.example", GatewayPort: 9300, ConnectKey: "agbr_v1_kid_sec"})
	secret1, err := reg.LoadOrCreateCookieSecret(targetHash)
	if err != nil || len(secret1) < 32 {
		t.Fatalf("LoadOrCreateCookieSecret #1: secret=%q err=%v", secret1, err)
	}
	secret2, err := reg.LoadOrCreateCookieSecret(targetHash)
	if err != nil || secret2 != secret1 {
		t.Fatalf("LoadOrCreateCookieSecret #2 must return identical secret: got %q want %q err=%v", secret2, secret1, err)
	}

	// Concurrent first-time creation across goroutines must converge to one identical secret.
	raceHash := ComputeTargetHash(TargetFingerprint{SSHHost: "race.example", GatewayPort: 9300, ConnectKey: "agbr_v1_kid_race"})
	const workers = 16
	raceResults := make([]string, workers)
	var raceWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		raceWG.Add(1)
		go func(idx int) {
			defer raceWG.Done()
			sec, secErr := reg.LoadOrCreateCookieSecret(raceHash)
			if secErr != nil {
				t.Errorf("concurrent LoadOrCreateCookieSecret[%d]: %v", idx, secErr)
				return
			}
			raceResults[idx] = sec
		}(i)
	}
	raceWG.Wait()
	for i := 1; i < workers; i++ {
		if raceResults[i] == "" || raceResults[i] != raceResults[0] {
			t.Fatalf("concurrent LoadOrCreateCookieSecret diverged: [0]=%q [%d]=%q", raceResults[0], i, raceResults[i])
		}
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sessions":[]}`))
	}))
	defer upstream.Close()

	srv1, err := NewServer(ServerOptions{
		Transport:     upstream.Client().Transport,
		UpstreamHost:  strings.TrimPrefix(upstream.URL, "http://"),
		Port:          0,
		SessionCookie: secret1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatal(err)
	}

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// Pair once via ?nonce= -> sets persistent MaxAge HttpOnly SameSite=Strict cookie.
	pairResp, err := noRedirect.Get(srv1.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = pairResp.Body.Close()
	if pairResp.StatusCode != http.StatusFound || len(pairResp.Cookies()) != 1 {
		t.Fatalf("expected 302 + 1 cookie on initial pair, got status=%d cookies=%d", pairResp.StatusCode, len(pairResp.Cookies()))
	}
	cookie := pairResp.Cookies()[0]
	if cookie.MaxAge <= 0 || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected persistent HttpOnly SameSite=Strict cookie, got %+v", cookie)
	}

	// Shut down srv1 and start a fresh srv2 with the persisted cookie secret.
	_ = srv1.Close(context.Background())

	srv2, err := NewServer(ServerOptions{
		Transport:     upstream.Client().Transport,
		UpstreamHost:  strings.TrimPrefix(upstream.URL, "http://"),
		Port:          0,
		SessionCookie: secret2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Close(context.Background()) }()

	// Existing browser cookie works directly on GET / without a new ?nonce=!
	reqDirect, _ := http.NewRequest(http.MethodGet, srv2.BaseURL()+"/", nil)
	reqDirect.AddCookie(cookie)
	directResp, err := noRedirect.Do(reqDirect)
	if err != nil {
		t.Fatal(err)
	}
	_ = directResp.Body.Close()
	if directResp.StatusCode != http.StatusOK {
		t.Fatalf("expected persisted cookie to authenticate after restart with 200, got %d", directResp.StatusCode)
	}

	// Visiting http://localhost:<port>/ redirects cleanly to canonical http://127.0.0.1:<port>/ (and preserves ?nonce=).
	reqLocalhost, _ := http.NewRequest(http.MethodGet, srv2.BaseURL()+"/", nil)
	reqLocalhost.Host = fmt.Sprintf("localhost:%d", srv2.Port())
	lhResp, err := noRedirect.Do(reqLocalhost)
	if err != nil {
		t.Fatal(err)
	}
	_ = lhResp.Body.Close()
	if lhResp.StatusCode != http.StatusFound || lhResp.Header.Get("Location") != srv2.BaseURL()+"/" {
		t.Fatalf("expected localhost redirect to %s/, got status=%d Location=%q", srv2.BaseURL(), lhResp.StatusCode, lhResp.Header.Get("Location"))
	}

	reqLocalhostNonce, _ := http.NewRequest(http.MethodGet, srv2.BaseURL()+"/?nonce=abc123", nil)
	reqLocalhostNonce.Host = fmt.Sprintf("localhost:%d", srv2.Port())
	lhNonceResp, err := noRedirect.Do(reqLocalhostNonce)
	if err != nil {
		t.Fatal(err)
	}
	_ = lhNonceResp.Body.Close()
	if lhNonceResp.StatusCode != http.StatusFound || lhNonceResp.Header.Get("Location") != srv2.BaseURL()+"/?nonce=abc123" {
		t.Fatalf("expected localhost ?nonce= redirect preserving query, got status=%d Location=%q", lhNonceResp.StatusCode, lhNonceResp.Header.Get("Location"))
	}

	// Unauthenticated direct hit on 127.0.0.1 STILL returns 401.
	unauthResp, err := noRedirect.Get(srv2.BaseURL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated 127.0.0.1 request, got %d", unauthResp.StatusCode)
	}

	// ProbeSharedServer must NOT mint or evict pending pairing nonces even after > maxPendingNonces probes.
	pendingURL, err := srv2.RefreshNonceForSession("s-pending", "checkout")
	if err != nil || !strings.Contains(pendingURL, "#session=s-pending&name=checkout") {
		t.Fatalf("RefreshNonceForSession: url=%q err=%v", pendingURL, err)
	}
	entry := &RegistryEntry{Port: srv2.Port(), ControlToken: srv2.ControlToken()}
	for i := 0; i < maxPendingNonces+5; i++ {
		if port, probeErr := ProbeSharedServer(context.Background(), entry); probeErr != nil || port != srv2.Port() {
			t.Fatalf("ProbeSharedServer[%d]: port=%d err=%v", i, port, probeErr)
		}
	}
	pendingResp, err := noRedirect.Get(pendingURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = pendingResp.Body.Close()
	if pendingResp.StatusCode != http.StatusFound {
		t.Fatalf("pending pairing nonce must survive repeated ProbeSharedServer calls, got %d", pendingResp.StatusCode)
	}
}

func TestServerIdleProbeKeepsAliveWithActiveSessionsAndNoViewer(t *testing.T) {
	var mu sync.Mutex
	active := true
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/live/sessions" {
			mu.Lock()
			isAct := active
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if isAct {
				_, _ = w.Write([]byte(`{"sessions":[{"id":"s-agent"}],"health":{"ok":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	idleCh := make(chan struct{}, 1)
	srv, err := NewServer(ServerOptions{
		Transport:        upstream.Client().Transport,
		UpstreamHost:     strings.TrimPrefix(upstream.URL, "http://"),
		Port:             0,
		IdleTimeout:      90 * time.Millisecond,
		IdlePollInterval: 20 * time.Millisecond,
		IdleGracePeriod:  10 * time.Millisecond,
		OnIdle:           func() { idleCh <- struct{}{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// With NO browser tab ever opened, server must stay alive past IdleTimeout while upstream reports active sessions.
	select {
	case <-idleCh:
		t.Fatal("Live View must NOT idle-close while active agent sessions exist even with no viewer open")
	case <-time.After(260 * time.Millisecond):
	}

	// Once active sessions end, server idle-closes cleanly.
	mu.Lock()
	active = false
	mu.Unlock()
	select {
	case <-idleCh:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("expected idle shutdown once upstream reports zero active sessions")
	}
}
