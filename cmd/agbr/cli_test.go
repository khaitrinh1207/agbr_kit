// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
	"github.com/khaitrinh1207/agbr_kit/internal/ui"
)

func TestInitRejectsRawKeyFlagAndSavesProfile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"init", "--ssh", "local", "--key", "agbr_v1_secret"}, cliIO{
		stdin:  strings.NewReader(""),
		stdout: &stdout,
		stderr: &stderr,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage (2) for raw --key flag, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "forbidden") {
		t.Fatalf("expected clear security message for --key, got %q", stderr.String())
	}

	tmp := t.TempDir()
	profilesPath := filepath.Join(tmp, "profiles.json")
	rawKey, _, err := auth.GenerateKey("", "test")
	if err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"init", "--ssh", "local", "--profile", "dev", "--key-stdin", "--skip-check",
		"--client", "codex", "--profiles-file", profilesPath,
	}, cliIO{
		stdin:  strings.NewReader(rawKey + "\n"),
		stdout: &stdout,
		stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("expected exitOK for init --key-stdin, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `[mcp_servers.agbr-kit]`) {
		t.Fatalf("expected Codex TOML snippet, got:\n%s", stdout.String())
	}

	pf, err := client.LoadProfiles(profilesPath)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if pf.Profiles["dev"].ConnectKey != rawKey || pf.Profiles["dev"].Transport != "local" {
		t.Fatalf("unexpected saved profile: %+v", pf.Profiles["dev"])
	}

	// Re-init on an existing profile MUST preserve workstation localPorts and local TLS overrides.
	pf.Profiles["dev"] = client.Profile{
		Transport:             "local",
		RemotePort:            9300,
		ConnectKey:            rawKey,
		VPNDomains:            []string{"app.internal.corp"},
		VPNCIDRs:              []string{"10.10.0.0/16"},
		AllowPorts:            []int{80, 443},
		LocalPorts:            []int{3000, 8443},
		LocalCA:               []string{"/tmp/local-ca.pem"},
		LocalTLSSPKI:          []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		LocalTLSInsecurePorts: []int{8444},
	}
	if err := client.SaveProfiles(profilesPath, pf); err != nil {
		t.Fatal(err)
	}
	rotatedKey, _, err := auth.GenerateKey("", "rotated")
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"init", "--ssh", "local", "--profile", "dev", "--key-stdin", "--skip-check",
		"--profiles-file", profilesPath,
	}, cliIO{
		stdin:  strings.NewReader(rotatedKey + "\n"),
		stdout: &stdout,
		stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("re-init failed (%d): %s", code, stderr.String())
	}
	reloaded, err := client.LoadProfiles(profilesPath)
	if err != nil {
		t.Fatal(err)
	}
	devProf := reloaded.Profiles["dev"]
	if devProf.ConnectKey != rotatedKey {
		t.Fatalf("expected rotated connect key, got %q", devProf.ConnectKey)
	}
	if len(devProf.LocalPorts) != 2 || len(devProf.LocalCA) != 1 || devProf.LocalCA[0] != "/tmp/local-ca.pem" ||
		len(devProf.LocalTLSSPKI) != 1 || len(devProf.LocalTLSInsecurePorts) != 1 || devProf.LocalTLSInsecurePorts[0] != 8444 {
		t.Fatalf("re-init wiped localPorts/local TLS overrides: %+v", devProf)
	}
}

func TestVPNAddListRemove(t *testing.T) {
	tmp := t.TempDir()
	profilesPath := filepath.Join(tmp, "profiles.json")
	rawKey, _, err := auth.GenerateKey("", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SaveProfiles(profilesPath, &client.ProfilesFile{
		Version:        client.ProfilesVersion,
		DefaultProfile: "local",
		Profiles: map[string]client.Profile{
			"local": {
				Transport:  "local",
				RemotePort: 9300,
				ConnectKey: rawKey,
				AllowPorts: []int{80, 443},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	projDir := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"vpn", "add", "staging.internal.corp", "--dir", projDir}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("vpn add domain failed (%d): %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"vpn", "add", "10.20.0.0/16", "--dir", projDir}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("vpn add CIDR failed (%d): %s", code, stderr.String())
	}

	// Reject TLD wildcard.
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"vpn", "add", "*.com", "--dir", projDir}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for *.com wildcard, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"vpn", "list", "--profiles-file", profilesPath, "--dir", projDir}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK || !strings.Contains(stdout.String(), "staging.internal.corp") || !strings.Contains(stdout.String(), "10.20.0.0/16") ||
		!strings.Contains(stdout.String(), "localCa") || !strings.Contains(stdout.String(), "localTlsSpki") || !strings.Contains(stdout.String(), "localTlsInsecurePorts") {
		t.Fatalf("vpn list output unexpected (%d): %s %s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"vpn", "remove", "staging.internal.corp", "--dir", projDir}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("vpn remove failed (%d): %s", code, stderr.String())
	}
}

func TestDoctorAndVersionExitCodes(t *testing.T) {
	tmp := t.TempDir()
	keysFile := filepath.Join(tmp, "keys.json")
	rawKey, _, err := auth.Add(keysFile, "", "doc")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	// Use a short temp directory so the UDS path stays under the 104-byte macOS/108-byte Windows limit.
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
	udsSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/health" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(protocol.HealthResponse{
					BrowserReadiness:  &protocol.BrowserReadiness{State: "ready"},
					OK:                true,
					PlaywrightVersion: "1.66.0",
					Workers:           protocol.HealthWorkers{Warm: 1, Active: 2, Max: 6},
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer udsSrv.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()
	port := ts.Listener.Addr().(*net.TCPAddr).Port

	profilesPath := filepath.Join(tmp, "profiles.json")
	if err := client.SaveProfiles(profilesPath, &client.ProfilesFile{
		Version:        client.ProfilesVersion,
		DefaultProfile: "local",
		Profiles: map[string]client.Profile{
			"local": {
				Transport:  "local",
				RemotePort: port,
				ConnectKey: rawKey,
				AllowPorts: []int{80, 443},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"doctor", "--profiles-file", profilesPath, "--dir", tmp}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("doctor failed (%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "playwright=1.66.0") || !strings.Contains(stdout.String(), "workers=2/6") ||
		!strings.Contains(stdout.String(), "port="+strconv.Itoa(port)) ||
		!strings.Contains(stdout.String(), "localCa=0") || !strings.Contains(stdout.String(), "localTlsSpki=0") || !strings.Contains(stdout.String(), "localTlsInsecurePorts=[]") {
		t.Fatalf("unexpected doctor output:\n%s", stdout.String())
	}

	// Doctor with --env-file loads AGBR_* without mutating os.Environ and falls back to env-file dir for .agbr.json.
	subRepo := filepath.Join(tmp, "child-repo")
	if err := os.MkdirAll(filepath.Join(subRepo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, client.ProjectConfigFilename), []byte(`{"vpnDomains":["corp.example"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(tmp, ".env.agents")
	envBody := fmt.Sprintf("UNRELATED_TOKEN=ignored\nAGBR_SSH=local\nAGBR_PORT=%d\nAGBR_KEY=%s\n", port, rawKey)
	if err := os.WriteFile(envPath, []byte(envBody), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"doctor", "--env-file", envPath, "--dir", subRepo}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("doctor --env-file failed (%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "vpnDomains=1") || !strings.Contains(stdout.String(), "playwright=1.66.0") {
		t.Fatalf("unexpected doctor --env-file output:\n%s", stdout.String())
	}

	// Unknown command -> exitUsage (2).
	stdout.Reset()
	stderr.Reset()
	if code := runCLI(context.Background(), []string{"nonexistent"}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	}); code != exitUsage {
		t.Fatalf("expected exitUsage (2) for unknown subcommand, got %d", code)
	}
}

func TestMCPConfigAndInlineRawKeyRejection(t *testing.T) {
	// 1. --key must be rejected across mcp, ui, doctor, and mcp-config.
	for _, sub := range []string{"mcp", "ui", "doctor", "mcp-config"} {
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), []string{sub, "--key", "agbr_v1_leak"}, cliIO{
			stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		})
		if code != exitUsage {
			t.Fatalf("%s --key expected exitUsage (2), got %d", sub, code)
		}
	}

	// 2. mcp-config npx emits @agbr-kit/mcp with stdio-safe npm env vars.
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"mcp-config", "--client", "claude", "--transport", "npx", "--ssh", "vps-1", "--local-ports", "3000,5173",
	}, cliIO{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
	if code != exitOK {
		t.Fatalf("mcp-config claude npx failed (%d): %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, `"@agbr-kit/mcp"`) || !strings.Contains(out, `"AGBR_LOCAL_PORTS": "3000,5173"`) {
		t.Fatalf("unexpected npx mcp-config output:\n%s", out)
	}

	// 3. mcp-config antigravity http uses "serverUrl" (never "url") and keeps default hint path.
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"mcp-config", "--client", "antigravity", "--transport", "http", "--url", "https://bb.example/mcp",
	}, cliIO{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
	if code != exitOK {
		t.Fatalf("mcp-config antigravity http failed (%d): %s", code, stderr.String())
	}
	out = stdout.String()
	if !strings.Contains(out, `"serverUrl": "https://bb.example/mcp"`) || strings.Contains(out, `"url":`) {
		t.Fatalf("antigravity http must use serverUrl only:\n%s", out)
	}
	if !strings.Contains(out, "~/.gemini/antigravity/mcp_config.json") {
		t.Fatalf("expected existing Antigravity config path preserved:\n%s", out)
	}
	if !strings.Contains(out, "~/.gemini/config/mcp_config.json") {
		t.Fatalf("expected Antigravity CLI/ACP config note:\n%s", out)
	}

	// 4. mcp-config codex http outputs TOML bearer_token_env_var.
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"mcp-config", "--client", "codex", "--transport", "http", "--url", "https://bb.example/mcp",
	}, cliIO{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
	if code != exitOK {
		t.Fatalf("mcp-config codex http failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `bearer_token_env_var = "AGBR_KEY"`) {
		t.Fatalf("unexpected codex http TOML:\n%s", stdout.String())
	}

	// 5. Live View manager strips VPN, localPorts, and local TLS overrides (least privilege).
	eff := &client.EffectiveProfile{
		Name:                  "inline",
		VPNDomains:            []string{"internal.corp"},
		LocalPorts:            []int{8987},
		LocalCA:               []string{"/tmp/ca.pem"},
		LocalTLSSPKI:          []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		LocalTLSInsecurePorts: []int{8988},
		Profile: client.Profile{
			LocalPorts:            []int{8987},
			LocalCA:               []string{"/tmp/ca.pem"},
			LocalTLSSPKI:          []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
			LocalTLSInsecurePorts: []int{8988},
		},
	}
	lv := newLiveViewManager(eff, "", nil, &stderr)
	if len(lv.profile.LocalPorts) != 0 || len(lv.profile.LocalCA) != 0 || len(lv.profile.LocalTLSSPKI) != 0 || len(lv.profile.LocalTLSInsecurePorts) != 0 {
		t.Fatalf("expected Live View profile to strip localPorts and local TLS overrides: %+v", lv.profile)
	}
	if len(lv.profile.Profile.LocalCA) != 0 || len(lv.profile.Profile.LocalTLSSPKI) != 0 || len(lv.profile.Profile.LocalTLSInsecurePorts) != 0 {
		t.Fatalf("expected nested Live View profile to strip local TLS overrides: %+v", lv.profile.Profile)
	}

	// 6. mcp-config --env-file omits raw keys & placeholder --ssh from JSON.
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"mcp-config", "--client", "claude", "--transport", "npx", "--env-file", "/workspace/.env.agents",
	}, cliIO{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
	if code != exitOK {
		t.Fatalf("mcp-config --env-file failed (%d): %s", code, stderr.String())
	}
	out = stdout.String()
	if !strings.Contains(out, `"--env-file"`) || !strings.Contains(out, `"/workspace/.env.agents"`) {
		t.Fatalf("expected --env-file in mcp-config output:\n%s", out)
	}
	if strings.Contains(out, `"AGBR_KEY"`) || strings.Contains(out, `"--ssh"`) {
		t.Fatalf("mcp-config --env-file should omit AGBR_KEY and placeholder --ssh:\n%s", out)
	}
}

func TestReconnectingTunnelTransportRetriesNoBodyGETAndCancelsDialOnClose(t *testing.T) {
	// Spin up an in-process mock agbr-gateway + agbr-browser using the exact local TCP tunnel path.
	ksDir := t.TempDir()
	ksPath := filepath.Join(ksDir, "keys.json")
	rawKey, _, err := auth.Add(ksPath, "", "reconn-client")
	if err != nil {
		t.Fatalf("auth.Add: %v", err)
	}
	ks, err := auth.LoadKeystore(ksPath)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}

	sockDir, err := os.MkdirTemp("", "bbreconn")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen uds: %v", err)
	}
	defer udsLn.Close()
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/internal/health":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true,"protocolVersion":1,"serverVersion":"1.0.0"}`))
			case "/api/live/sessions":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: udsPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()

	gwPort := ts.Listener.Addr().(*net.TCPAddr).Port
	eff := &client.EffectiveProfile{
		Name: "reconn",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: gwPort,
			ConnectKey: rawKey,
		},
	}

	initTun, err := client.DialTunnel(context.Background(), client.DialOptions{Profile: eff})
	if err != nil {
		t.Fatalf("initial DialTunnel: %v", err)
	}

	var stderr bytes.Buffer
	var dialCount atomic.Int32
	rt := newReconnectingTunnelTransportWithDial(context.Background(), initTun, eff, "", nil, &stderr, func(ctx context.Context, opts client.DialOptions) (*client.Tunnel, error) {
		dialCount.Add(1)
		return client.DialTunnel(ctx, opts)
	})

	// Kill the initial tunnel abruptly, then fire concurrent GET requests with http.NoBody
	// (matching httputil.ReverseProxy's exact GET/WS request shape).
	_ = initTun.Session.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
			if reqErr != nil {
				errCh <- reqErr
				return
			}
			resp, rtErr := rt.RoundTrip(req)
			if rtErr != nil {
				errCh <- rtErr
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent RoundTrip across tunnel drop failed: %v", e)
	}
	if dialCount.Load() < 1 {
		t.Fatalf("expected reconnectingTunnelTransport to re-dial after tunnel drop")
	}
	rt.Close()

	// Verify Close() immediately cancels a slow in-flight RoundTrip dial without blocking 20s.
	dialStarted := make(chan struct{})
	rt2 := newReconnectingTunnelTransportWithDial(context.Background(), nil, eff, "", nil, &stderr, func(ctx context.Context, _ client.DialOptions) (*client.Tunnel, error) {
		select {
		case <-dialStarted:
		default:
			close(dialStarted)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})

	reqDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
		_, rtErr := rt2.RoundTrip(req)
		reqDone <- rtErr
	}()
	select {
	case <-dialStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for dialFn to start")
	}

	closeStart := time.Now()
	rt2.Close()
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("rt2.Close() blocked %s waiting on in-flight dial", elapsed)
	}
	select {
	case rtErr := <-reqDone:
		if !errors.Is(rtErr, context.Canceled) {
			t.Fatalf("expected context.Canceled from aborted dial, got %v", rtErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("RoundTrip did not unblock after rt2.Close()")
	}

	// Verify permanent auth error (key_revoked) fails fast after 1 attempt without retrying forever!
	var revokedDials atomic.Int32
	rtPerm := newTunnelManager(context.Background(), tunnelManagerOptions{
		Label:          "ui",
		Profile:        eff,
		StripForUI:     true,
		Stderr:         &stderr,
		AutoMonitor:    true,
		RetryGetOnDrop: true,
		Backoff:        []time.Duration{2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 16 * time.Millisecond},
		DialFn: func(_ context.Context, _ client.DialOptions) (*client.Tunnel, error) {
			revokedDials.Add(1)
			return nil, protocol.NewError(protocol.ErrorParams{
				Layer:   protocol.LayerAuth,
				Code:    protocol.CodeKeyRevoked,
				Message: "connect key revoked",
			})
		},
	})
	defer rtPerm.Close()

	select {
	case <-rtPerm.done:
	case <-time.After(2 * time.Second):
		t.Fatalf("monitorLoop did not exit on permanent key_revoked error (attempts=%d)", revokedDials.Load())
	}
	if revokedDials.Load() != 1 {
		t.Fatalf("expected exactly 1 dial attempt on permanent key_revoked error, got %d", revokedDials.Load())
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
	if _, err := rtPerm.RoundTrip(req); !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("expected cached CodeKeyRevoked on RoundTrip without re-dialing, got %v", err)
	}
	if revokedDials.Load() != 1 {
		t.Fatalf("RoundTrip must not re-dial after permanent error, got %d attempts", revokedDials.Load())
	}
}

func TestEnvFileNonceTTLWiring(t *testing.T) {
	tmp := t.TempDir()
	envPath := filepath.Join(tmp, ".env.ui")
	if err := os.WriteFile(envPath, []byte("AGBR_UI_NONCE_TTL_SEC=600\nAGBR_TIMEZONE=Asia/Ho_Chi_Minh\nAGBR_LOCALE=vi-VN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("test-env", flag.ContinueOnError)
	inline := registerInlineClientFlags(fs, "port")
	if err := fs.Parse([]string{"--env-file", envPath}); err != nil {
		t.Fatal(err)
	}
	if _, err := inline.ensureEnvLoaded(); err != nil {
		t.Fatal(err)
	}
	if got := inline.envLookup("AGBR_UI_NONCE_TTL_SEC"); got != "600" {
		t.Fatalf("expected AGBR_UI_NONCE_TTL_SEC=600 from --env-file, got %q", got)
	}
	if got := inline.envLookup(client.EnvTimezone); got != "Asia/Ho_Chi_Minh" {
		t.Fatalf("expected AGBR_TIMEZONE from --env-file, got %q", got)
	}
	if got := inline.envLookup(client.EnvLocale); got != "vi-VN" {
		t.Fatalf("expected AGBR_LOCALE from --env-file, got %q", got)
	}
}

func TestLiveViewManagerReusesRunningConsoleAndPromotesOnOwnerExit(t *testing.T) {
	ksDir := t.TempDir()
	ksPath := filepath.Join(ksDir, "keys.json")
	rawKey, _, err := auth.Add(ksPath, "", "lv-reuse")
	if err != nil {
		t.Fatalf("auth.Add: %v", err)
	}
	ks, err := auth.LoadKeystore(ksPath)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}
	sockDir, err := os.MkdirTemp("", "bblvreuse")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen uds: %v", err)
	}
	defer udsLn.Close()
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: udsPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()

	gwPort := ts.Listener.Addr().(*net.TCPAddr).Port
	eff := &client.EffectiveProfile{
		Name: "shared-local",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: gwPort,
			ConnectKey: rawKey,
		},
	}

	regDir := t.TempDir()
	var dials atomic.Int32
	countingDial := func(ctx context.Context, opts client.DialOptions) (*client.Tunnel, error) {
		dials.Add(1)
		return client.DialTunnel(ctx, opts)
	}

	var stderr1, stderr2 bytes.Buffer
	pinnedPort := reserveFreeLoopbackPort(t)
	lv1 := newLiveViewManager(eff, "", nil, &stderr1)
	lv1.uiPort = pinnedPort
	lv1.registryDir = regDir
	lv1.dialFn = countingDial
	defer lv1.Close()

	lv2 := newLiveViewManager(eff, "", nil, &stderr2)
	lv2.uiPort = pinnedPort
	lv2.registryDir = regDir
	lv2.dialFn = countingDial
	defer lv2.Close()

	// 1. First session starts the Live View server on the preferred fixed port (1 tunnel dial, 1 local port).
	url1, err := lv1.StartOrRefresh(context.Background(), "sess-agent-1", false)
	if err != nil {
		t.Fatalf("lv1.StartOrRefresh: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial after lv1 start, got %d", dials.Load())
	}
	u1, err := url.Parse(url1)
	if err != nil || u1.Host != fmt.Sprintf("127.0.0.1:%d", pinnedPort) || u1.Fragment != "session=sess-agent-1" {
		t.Fatalf("unexpected url1 (want fixed port %d): %q err=%v", pinnedPort, url1, err)
	}

	// 2. Second sibling session detects running Live View and reuses exact same host:port with 0 extra dials!
	url2, err := lv2.StartOrRefresh(context.Background(), "sess-agent-2", false)
	if err != nil {
		t.Fatalf("lv2.StartOrRefresh: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("sibling session must reuse active Live View without dialing a 2nd tunnel, got %d dials", dials.Load())
	}
	u2, err := url.Parse(url2)
	if err != nil || u2.Host != u1.Host || u2.Fragment != "session=sess-agent-2" {
		t.Fatalf("expected sibling URL on same host %q with #session=sess-agent-2, got %q", u1.Host, url2)
	}
	if lv2.uiSrv != nil {
		t.Fatal("sibling manager must not bind its own HTTP server when reusing")
	}

	// Verify both single-use URLs authenticate cleanly on the shared server.
	noRedirect := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, raw := range []string{url1, url2} {
		clean := strings.SplitN(raw, "#", 2)[0]
		resp, err := noRedirect.Get(clean)
		if err != nil {
			t.Fatalf("GET %s: %v", clean, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 for shared nonce %s, got %d", clean, resp.StatusCode)
		}
	}

	// 3. When first owner exits, sibling automatically promotes itself and re-binds the same fixed port.
	lv1.Close()
	url3, err := lv2.StartOrRefresh(context.Background(), "sess-agent-2", false)
	if err != nil {
		t.Fatalf("lv2 failover StartOrRefresh: %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected failover to dial fresh tunnel (2 total), got %d", dials.Load())
	}
	if lv2.uiSrv == nil {
		t.Fatal("expected lv2 to own a fresh Live View server after lv1 closed")
	}
	u3, err := url.Parse(url3)
	if err != nil || u3.Host != u1.Host {
		t.Fatalf("expected failover to preserve fixed port %q, got %q", u1.Host, url3)
	}
	resp3, err := noRedirect.Get(strings.SplitN(url3, "#", 2)[0])
	if err != nil {
		t.Fatalf("GET failover url3: %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 for failover nonce, got %d", resp3.StatusCode)
	}
}

func TestLiveViewManagerIdleAutoShutdownAndTransparentRestart(t *testing.T) {
	ksDir := t.TempDir()
	ksPath := filepath.Join(ksDir, "keys.json")
	rawKey, _, err := auth.Add(ksPath, "", "idle-client")
	if err != nil {
		t.Fatalf("auth.Add: %v", err)
	}
	ks, err := auth.LoadKeystore(ksPath)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}

	sockDir, err := os.MkdirTemp("", "bbidle")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen uds: %v", err)
	}
	defer udsLn.Close()
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/internal/health":
				_, _ = w.Write([]byte(`{"ok":true,"protocolVersion":1,"serverVersion":"1.0.0"}`))
			case "/api/live/sessions":
				_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: udsPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()

	gwPort := ts.Listener.Addr().(*net.TCPAddr).Port
	eff := &client.EffectiveProfile{
		Name: "idle-local",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: gwPort,
			ConnectKey: rawKey,
		},
	}

	regDir := t.TempDir()
	var dials atomic.Int32
	countingDial := func(ctx context.Context, opts client.DialOptions) (*client.Tunnel, error) {
		dials.Add(1)
		return client.DialTunnel(ctx, opts)
	}

	var stderr bytes.Buffer
	pinnedPort := reserveFreeLoopbackPort(t)
	lv := newLiveViewManager(eff, "", nil, &stderr)
	lv.uiPort = pinnedPort
	lv.registryDir = regDir
	lv.dialFn = countingDial
	lv.idleTimeout = 80 * time.Millisecond
	lv.idlePollInterval = 15 * time.Millisecond
	lv.idleGracePeriod = 20 * time.Millisecond
	defer lv.Close()

	// 1. Start Live View on demand -> binds port, registers discovery entry, dials 1 tunnel.
	url1, err := lv.StartOrRefresh(context.Background(), "s1", false)
	if err != nil {
		t.Fatalf("StartOrRefresh #1: %v", err)
	}
	u1, err := url.Parse(url1)
	if err != nil {
		t.Fatalf("parse url1: %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dials.Load())
	}

	// 2. Wait for idle auto-shutdown -> closes HTTP port, deletes registry entry, tears down secondary tunnel.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		lv.mu.Lock()
		closed := lv.uiSrv == nil && lv.uiMgr == nil
		lv.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	lv.mu.Lock()
	stillOpen := lv.uiSrv != nil || lv.uiMgr != nil
	lv.mu.Unlock()
	if stillOpen {
		t.Fatal("expected liveViewManager to auto-close uiSrv and uiMgr after idle timeout")
	}

	reg, err := ui.NewRegistry(regDir)
	if err != nil {
		t.Fatal(err)
	}
	hash := ui.ComputeTargetHash(targetFingerprintForUI(lv.profile, "", nil))
	if entry, _ := reg.Read(hash); entry != nil {
		t.Fatalf("expected registry entry removed on idle close, still found %+v", entry)
	}
	if conn, err := net.DialTimeout("tcp", u1.Host, 150*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("expected old port %s to be closed after idle shutdown", u1.Host)
	}

	// 3. Subsequent browser_live_view transparently re-dials and re-binds the same fixed console port.
	url2, err := lv.StartOrRefresh(context.Background(), "s2", false)
	if err != nil {
		t.Fatalf("StartOrRefresh #2 after idle close: %v", err)
	}
	u2, err := url.Parse(url2)
	if err != nil || u2.Host != u1.Host {
		t.Fatalf("expected transparent reopen to preserve fixed port %q, got %q", u1.Host, url2)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 total dials after reopen, got %d", dials.Load())
	}
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestLiveViewManagerFixedPortFallbackWhenBusy(t *testing.T) {
	ksDir := t.TempDir()
	ksPath := filepath.Join(ksDir, "keys.json")
	rawKey, _, err := auth.Add(ksPath, "", "fallback-client")
	if err != nil {
		t.Fatalf("auth.Add: %v", err)
	}
	ks, err := auth.LoadKeystore(ksPath)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}
	sockDir, err := os.MkdirTemp("", "bbfallback")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen uds: %v", err)
	}
	defer udsLn.Close()
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: udsPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()

	eff := &client.EffectiveProfile{
		Name: "fallback-local",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: ts.Listener.Addr().(*net.TCPAddr).Port,
			ConnectKey: rawKey,
		},
	}

	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy port: %v", err)
	}
	busyPort := busyLn.Addr().(*net.TCPAddr).Port
	defer busyLn.Close()

	var stderr bytes.Buffer
	lv := newLiveViewManager(eff, "", nil, &stderr)
	lv.uiPort = busyPort
	lv.registryDir = t.TempDir()
	defer lv.Close()

	// 1. Busy preferred port automatically falls back to an ephemeral port with a stderr warning.
	url1, err := lv.StartOrRefresh(context.Background(), "s-busy", false)
	if err != nil {
		t.Fatalf("StartOrRefresh on busy port: %v", err)
	}
	u1, err := url.Parse(url1)
	if err != nil {
		t.Fatalf("parse url1: %v", err)
	}
	busyHost := fmt.Sprintf("127.0.0.1:%d", busyPort)
	if u1.Host == busyHost {
		t.Fatalf("expected fallback port != %s, got %s", busyHost, u1.Host)
	}
	if !strings.Contains(stderr.String(), fmt.Sprintf("127.0.0.1:%d unavailable", busyPort)) || !strings.Contains(stderr.String(), "falling back to "+u1.Host) {
		t.Fatalf("expected fallback warning on stderr, got: %q", stderr.String())
	}

	// 2. Once the busy listener closes and Live View restarts, it binds the preferred fixed port directly.
	lv.Close()
	_ = busyLn.Close()
	stderr.Reset()
	url2, err := lv.StartOrRefresh(context.Background(), "s-free", false)
	if err != nil {
		t.Fatalf("StartOrRefresh after busy port freed: %v", err)
	}
	u2, err := url.Parse(url2)
	if err != nil || u2.Host != busyHost {
		t.Fatalf("expected fixed port %s after release, got %q", busyHost, url2)
	}
	if strings.Contains(stderr.String(), "falling back") {
		t.Fatalf("unexpected fallback warning when fixed port succeeded: %q", stderr.String())
	}
}

func TestResolveUIPortAndEnvFilePrecedence(t *testing.T) {
	if got, err := resolveUIPort(ui.DefaultPort, false, ""); err != nil || got != ui.DefaultPort {
		t.Fatalf("default resolveUIPort = (%d, %v), want (%d, nil)", got, err, ui.DefaultPort)
	}
	if got, err := resolveUIPort(ui.DefaultPort, false, "9455"); err != nil || got != 9455 {
		t.Fatalf("env resolveUIPort = (%d, %v), want (9455, nil)", got, err)
	}
	if got, err := resolveUIPort(ui.DefaultPort, false, "auto"); err != nil || got != 0 {
		t.Fatalf("auto resolveUIPort = (%d, %v), want (0, nil)", got, err)
	}
	if got, err := resolveUIPort(0, true, "9455"); err != nil || got != 0 {
		t.Fatalf("explicit --ui-port 0 must override env, got (%d, %v)", got, err)
	}
	if got, err := resolveUIPort(9466, true, "9455"); err != nil || got != 9466 {
		t.Fatalf("explicit --ui-port 9466 must override env, got (%d, %v)", got, err)
	}
	if _, err := resolveUIPort(70000, true, ""); err == nil {
		t.Fatal("expected error for out-of-range --ui-port")
	}

	// Verify CLI startup fails fast with exitUsage on invalid --ui-port or invalid AGBR_UI_PORT in --env-file.
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"mcp", "--ssh", "local", "--ui-port", "70000"}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for invalid --ui-port, got %d (stderr=%q)", code, stderr.String())
	}

	envPath := filepath.Join(t.TempDir(), ".env.uiport")
	if err := os.WriteFile(envPath, []byte("AGBR_UI_PORT=notaport\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	code = runCLI(context.Background(), []string{"mcp", "--ssh", "local", "--env-file", envPath}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for invalid AGBR_UI_PORT in --env-file, got %d (stderr=%q)", code, stderr.String())
	}

	stderr.Reset()
	code = runCLI(context.Background(), []string{"ui", "--ssh", "local", "--env-file", envPath}, cliIO{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for ui with invalid AGBR_UI_PORT, got %d (stderr=%q)", code, stderr.String())
	}
}

func TestReconnectingTunnelBlackholeRecovery(t *testing.T) {
	// Start a real gateway + mock browser UDS server.
	ksDir := t.TempDir()
	keyPath := filepath.Join(ksDir, "keys.json")
	rawKey, _, err := auth.Add(keyPath, "", "blackhole-test")
	if err != nil {
		t.Fatalf("auth.Add: %v", err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}

	sockDir, err := os.MkdirTemp("", "bbhole")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	browserSock := filepath.Join(sockDir, "s")
	browserLn, err := net.Listen("unix", browserSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer browserLn.Close()
	browserSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/live/sessions" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = browserSrv.Serve(browserLn) }()
	defer browserSrv.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: browserSock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()
	gwAddr := ts.Listener.Addr().String()

	// TCP pass-through proxy that can silently blackhole (freeze) a specific connection without closing TCP.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp proxy: %v", err)
	}
	defer proxyLn.Close()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	var blackholeFirst atomic.Bool
	unblockCh := make(chan struct{})
	defer close(unblockCh)
	var connSeq atomic.Int32

	go func() {
		for {
			cli, accErr := proxyLn.Accept()
			if accErr != nil {
				return
			}
			seq := connSeq.Add(1)
			go func(c net.Conn, id int32) {
				defer c.Close()
				up, dErr := net.Dial("tcp", gwAddr)
				if dErr != nil {
					return
				}
				defer up.Close()
				pipe := func(dst, src net.Conn) {
					buf := make([]byte, 4096)
					for {
						n, rErr := src.Read(buf)
						if n > 0 {
							if id == 1 && blackholeFirst.Load() {
								<-unblockCh
								return
							}
							if _, wErr := dst.Write(buf[:n]); wErr != nil {
								return
							}
						}
						if rErr != nil {
							return
						}
					}
				}
				done := make(chan struct{}, 2)
				go func() { pipe(up, c); done <- struct{}{} }()
				go func() { pipe(c, up); done <- struct{}{} }()
				<-done
			}(cli, seq)
		}
	}()

	eff := &client.EffectiveProfile{
		Name: "blackhole",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: proxyPort,
			ConnectKey: rawKey,
		},
	}

	initTun, err := client.DialTunnel(context.Background(), client.DialOptions{Profile: eff})
	if err != nil {
		t.Fatalf("initial DialTunnel: %v", err)
	}

	var stderr bytes.Buffer
	var dialCount atomic.Int32
	rt := newReconnectingTunnelTransportWithDial(context.Background(), initTun, eff, "", nil, &stderr, func(ctx context.Context, opts client.DialOptions) (*client.Tunnel, error) {
		dialCount.Add(1)
		return client.DialTunnel(ctx, opts)
	})
	rt.probeTimeout = 200 * time.Millisecond
	defer rt.Close()

	// 1. Sanity: initial GET succeeds over tunnel #1.
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
	resp1, err := rt.RoundTrip(req1)
	if err != nil {
		t.Fatalf("initial RoundTrip failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("initial status = %d, want 200", resp1.StatusCode)
	}

	// 2. Silently blackhole tunnel #1 without closing TCP (Session.IsClosed() remains false!).
	blackholeFirst.Store(true)
	if initTun.Session.IsClosed() {
		t.Fatalf("expected blackholed yamux session to still appear open before probe")
	}

	// 3. Simulate live.html's AbortController timing out a hung poll while tunnel is blackholed.
	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelTimeout()
	reqHung, _ := http.NewRequestWithContext(timeoutCtx, http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
	if _, err := rt.RoundTrip(reqHung); err == nil {
		t.Fatalf("expected timeout error on blackholed tunnel")
	}

	// 4. Async stalled-tunnel probe detects yamux Ping failure within probeTimeout (~200ms) and drops tunnel #1.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if initTun.Session.IsClosed() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !initTun.Session.IsClosed() {
		t.Fatalf("expected probeStalledTunnelAsync to close blackholed yamux session after client timeout")
	}

	// 5. Subsequent GET automatically reconnects over tunnel #2 and returns 200 OK!
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/api/live/sessions", http.NoBody)
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("recovery RoundTrip after blackhole failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("recovery status = %d, want 200", resp2.StatusCode)
	}
	if dialCount.Load() < 1 {
		t.Fatalf("expected reconnect dial after blackhole recovery, got dialCount=%d", dialCount.Load())
	}
}

func TestLiveViewManagerPersistsCookieAcrossIdleRestartAndAutoStarts(t *testing.T) {
	ksPath := filepath.Join(t.TempDir(), "keys.json")
	rawKey, _, err := auth.Add(ksPath, "", "persist-client")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(ksPath)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "bbpers")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()
	mockBrowser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/internal/health":
				_, _ = w.Write([]byte(`{"ok":true,"protocolVersion":1,"serverVersion":"1.0.0"}`))
			case "/api/live/sessions":
				_, _ = w.Write([]byte(`{"sessions":[],"health":{"ok":true}}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}),
	}
	go func() { _ = mockBrowser.Serve(udsLn) }()
	defer mockBrowser.Close()

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: udsPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	ts := httptest.NewServer(gw)
	defer ts.Close()

	gwPort := ts.Listener.Addr().(*net.TCPAddr).Port
	eff := &client.EffectiveProfile{
		Name: "persist-local",
		Profile: client.Profile{
			Transport:  client.TransportLocal,
			RemotePort: gwPort,
			ConnectKey: rawKey,
		},
	}

	var stderr bytes.Buffer
	pinnedPort := reserveFreeLoopbackPort(t)
	lv := newLiveViewManager(eff, "", nil, &stderr)
	lv.uiPort = pinnedPort
	lv.registryDir = t.TempDir()
	lv.idleTimeout = 100 * time.Millisecond
	lv.idlePollInterval = 20 * time.Millisecond
	lv.idleGracePeriod = 20 * time.Millisecond
	defer lv.Close()

	// 1. Background auto-start on browser activity binds pinnedPort without needing browser_live_view first.
	lv.EnsureStartedAsync(context.Background())
	deadline := time.Now().Add(3 * time.Second)
	var liveURL string
	for time.Now().Before(deadline) {
		lv.mu.Lock()
		srv := lv.uiSrv
		lv.mu.Unlock()
		if srv != nil {
			liveURL = srv.URL()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if liveURL == "" {
		t.Fatalf("expected EnsureStartedAsync to bring up Live View on 127.0.0.1:%d", pinnedPort)
	}

	// 2. Pair browser once via ?nonce= to obtain persistent agbr_ui cookie.
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	pairResp, err := noRedirect.Get(liveURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = pairResp.Body.Close()
	if pairResp.StatusCode != http.StatusFound || len(pairResp.Cookies()) != 1 {
		t.Fatalf("pair failed: status=%d cookies=%d", pairResp.StatusCode, len(pairResp.Cookies()))
	}
	cookie := pairResp.Cookies()[0]

	// 3. Wait for idle auto-shutdown.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		lv.mu.Lock()
		closed := lv.uiSrv == nil && lv.uiMgr == nil
		lv.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 4. Restart via EnsureStartedAsync -> same cookie authenticates directly at http://127.0.0.1:<pinnedPort>/ without a new nonce!
	lv.EnsureStartedAsync(context.Background())
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lv.mu.Lock()
		srv := lv.uiSrv
		lv.mu.Unlock()
		if srv != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	reqDirect, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", pinnedPort), nil)
	reqDirect.AddCookie(cookie)
	respDirect, err := noRedirect.Do(reqDirect)
	if err != nil {
		t.Fatalf("direct GET after idle restart failed: %v", err)
	}
	_ = respDirect.Body.Close()
	if respDirect.StatusCode != http.StatusOK {
		t.Fatalf("expected persisted cookie to authenticate after idle restart with 200, got %d", respDirect.StatusCode)
	}

	// 5. Close() must cancel an in-flight slow EnsureStartedAsync dial immediately without blocking on mu.
	dialEntered := make(chan struct{}, 1)
	slowLV := newLiveViewManager(eff, "", nil, &stderr)
	slowLV.registryDir = t.TempDir()
	slowLV.dialFn = func(ctx context.Context, _ client.DialOptions) (*client.Tunnel, error) {
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	slowLV.EnsureStartedAsync(context.Background())
	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow auto-start dial to enter")
	}
	closeDone := make(chan struct{})
	go func() {
		slowLV.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("liveViewManager.Close() blocked on slow EnsureStartedAsync dial")
	}
}

func TestWave4CLICommandsProfileVPNTestKeysMCPConfigAndCompletion(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	profilesPath := filepath.Join(tmpDir, "profiles.json")

	// 1. Seed two profiles via agbr init (--ssh and --url).
	rawKey, _, err := auth.Add(filepath.Join(tmpDir, "keys.json"), "dev", "dev")
	if err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runCLI(ctx, []string{"init", "--ssh", "vps-a", "--profile", "prod", "--key-stdin", "--skip-check", "--profiles-file", profilesPath}, cliIO{
		stdin: strings.NewReader(rawKey + "\n"), stdout: &out, stderr: &errBuf,
	})
	if code != exitOK {
		t.Fatalf("init prod failed (%d): %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"init", "--url", "wss://browser.example.com/v1/tunnel-ws", "--profile", "wss", "--key-stdin", "--skip-check", "--profiles-file", profilesPath}, cliIO{
		stdin: strings.NewReader(rawKey + "\n"), stdout: &out, stderr: &errBuf,
	})
	if code != exitOK {
		t.Fatalf("init wss failed (%d): %s", code, errBuf.String())
	}

	// 2. profile list / use / show / rename / remove (and verify connectKey is ALWAYS masked).
	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"profile", "show", "wss", "--profiles-file", profilesPath, "--json"}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK {
		t.Fatalf("profile show failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), rawKey) || !strings.Contains(out.String(), "_***") {
		t.Fatalf("profile show must mask connectKey, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "wss://browser.example.com/v1/tunnel-ws") {
		t.Fatalf("profile show missing endpointUrl:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"profile", "use", "wss", "--profiles-file", profilesPath}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK {
		t.Fatalf("profile use failed (%d): %s", code, errBuf.String())
	}
	if code := runCLI(ctx, []string{"profile", "rename", "prod", "staging", "--profiles-file", profilesPath}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK {
		t.Fatalf("profile rename failed (%d): %s", code, errBuf.String())
	}
	if code := runCLI(ctx, []string{"profile", "remove", "staging", "--profiles-file", profilesPath}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK {
		t.Fatalf("profile remove failed (%d): %s", code, errBuf.String())
	}

	// 3. vpn test <url> evaluates loopback, mode_b, direct, and blocked routes.
	pf, err := client.LoadProfiles(profilesPath)
	if err != nil {
		t.Fatal(err)
	}
	p := pf.Profiles["wss"]
	p.VPNDomains = []string{"*.corp.internal"}
	p.LocalPorts = []int{3000}
	pf.Profiles["wss"] = p
	if err := client.SaveProfiles(profilesPath, pf); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		target string
		want   string
	}{
		{"http://localhost:3000/app", `"route": "loopback"`},
		{"http://localhost:9999/app", `"route": "blocked"`},
		{"https://jira.corp.internal/browse/1", `"route": "mode_b"`},
		{"http://jira.corp.internal:8080/", `"route": "blocked"`},
		{"https://example.com/", `"route": "direct"`},
		{"http://169.254.169.254/latest", `"route": "blocked"`},
	}
	for _, tc := range cases {
		out.Reset()
		errBuf.Reset()
		code := runCLI(ctx, []string{"vpn", "test", tc.target, "--profiles-file", profilesPath, "--profile", "wss", "--json"}, cliIO{stdout: &out, stderr: &errBuf})
		if code != exitOK || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("vpn test %s: code=%d want=%s got=%s err=%s", tc.target, code, tc.want, out.String(), errBuf.String())
		}
	}

	// 4. keys create (--expires, scopes, --json), keys rotate (--grace, --json), keys list (--json).
	stateDir := filepath.Join(tmpDir, "srv")
	if err := os.MkdirAll(filepath.Join(stateDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"keys", "create", "--state-dir", stateDir, "--label", "ci", "--expires", "30d", "--no-direct-http", "--max-tunnels", "2", "--json"}, cliIO{stdout: &out, stderr: &errBuf})
	if code != exitOK {
		t.Fatalf("keys create failed (%d): %s", code, errBuf.String())
	}
	var created struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(out.Bytes(), &created); err != nil || created.Kid == "" {
		t.Fatalf("decode keys create JSON: err=%v raw=%s", err, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"keys", "rotate", created.Kid, "--state-dir", stateDir, "--grace", "24h", "--json"}, cliIO{stdout: &out, stderr: &errBuf})
	if code != exitOK || !strings.Contains(out.String(), `"gracePeriod": "24h0m0s"`) {
		t.Fatalf("keys rotate --grace failed (%d): out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"keys", "list", "--state-dir", stateDir, "--json"}, cliIO{stdout: &out, stderr: &errBuf})
	if code != exitOK || !strings.Contains(out.String(), `"graceUntil"`) || strings.Contains(out.String(), "sha256") {
		t.Fatalf("keys list --json unexpected (%d): out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 5. mcp-config new clients (vscode, windsurf, zed, opencode, claude-desktop) + --write merge + --key-file + --url.
	for _, clientName := range []string{"vscode", "windsurf", "zed", "opencode", "claude-desktop"} {
		out.Reset()
		errBuf.Reset()
		cfgFile := filepath.Join(tmpDir, clientName+".json")
		if err := os.WriteFile(cfgFile, []byte(`{"existingKey":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code := runCLI(ctx, []string{"mcp-config", "--client", clientName, "--url", "wss://browser.example.com/v1/tunnel-ws", "--key-file", "~/.agbr/key", "--write", "--config-path", cfgFile}, cliIO{stdout: &out, stderr: &errBuf})
		if code != exitOK {
			t.Fatalf("mcp-config --client %s --write failed (%d): %s", clientName, code, errBuf.String())
		}
		written, err := os.ReadFile(cfgFile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(written), `"existingKey": true`) || !strings.Contains(string(written), `"agbr-kit"`) || !strings.Contains(string(written), "--key-file") {
			t.Fatalf("mcp-config --write for %s malformed:\n%s", clientName, string(written))
		}
	}

	// 6. completion scripts and version --json.
	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI(ctx, []string{"completion", sh}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK || out.Len() == 0 {
			t.Fatalf("completion %s failed: code=%d err=%s", sh, code, errBuf.String())
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"version", "--json"}, cliIO{stdout: &out, stderr: &errBuf}); code != exitOK || !strings.Contains(out.String(), `"protocolVersion"`) {
		t.Fatalf("version --json failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
