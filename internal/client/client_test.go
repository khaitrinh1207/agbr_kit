// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

func TestResolveEffectiveProfileAndSecurityMerge(t *testing.T) {
	tmp := t.TempDir()
	profilesPath := filepath.Join(tmp, "profiles.json")
	pf := &ProfilesFile{
		Version:        ProfilesVersion,
		DefaultProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				Transport:  "ssh",
				SSHTarget:  "vps-prod",
				RemotePort: 9300,
				ConnectKey: "agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				VPNDomains: []string{"app.internal.corp"},
				VPNCIDRs:   []string{"10.10.0.0/16"},
				AllowPorts: []int{80, 443},
			},
		},
	}
	if err := SaveProfiles(profilesPath, pf); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	repoRoot := filepath.Join(tmp, "repo")
	nested := filepath.Join(repoRoot, "apps", "web")
	if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	projPath := filepath.Join(repoRoot, ProjectConfigFilename)
	if err := SaveProjectConfig(projPath, &ProjectConfig{
		VPNDomains: []string{"*.staging.internal.corp"},
		VPNCIDRs:   []string{"10.20.0.0/16"},
	}); err != nil {
		t.Fatalf("SaveProjectConfig: %v", err)
	}

	eff, err := ResolveEffectiveProfile(ResolveOptions{
		ProfilesPath: profilesPath,
		WorkDir:      nested,
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveProfile: %v", err)
	}
	if len(eff.VPNDomains) != 2 || len(eff.VPNCIDRs) != 2 {
		t.Fatalf("expected merged 2 domains & 2 CIDRs, got %+v", eff)
	}

	// Project config attempting to widen allowPorts must be rejected.
	if err := os.WriteFile(projPath, []byte(`{"allowPorts":[80,443,22]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEffectiveProfile(ResolveOptions{ProfilesPath: profilesPath, WorkDir: nested}); err == nil {
		t.Fatal("expected error when .agbr.json attempts to widen allowPorts")
	}

	// Project config with invalid wildcard must be rejected.
	if err := os.WriteFile(projPath, []byte(`{"vpnDomains":["*.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEffectiveProfile(ResolveOptions{ProfilesPath: profilesPath, WorkDir: nested}); err == nil {
		t.Fatal("expected error when .agbr.json contains TLD wildcard")
	}
}

func TestClassifySSHError(t *testing.T) {
	cases := []struct {
		stderr   string
		wantCode protocol.Code
	}{
		{"Enter passphrase for key '/home/u/.ssh/id_ed25519':", protocol.CodeSSHPassphraseLocked},
		{"sign_and_send_pubkey: signing failed for ED25519", protocol.CodeSSHPassphraseLocked},
		{"Host key verification failed.", protocol.CodeSSHHostKeyUnknown},
		{"REMOTE HOST IDENTIFICATION HAS CHANGED!", protocol.CodeSSHHostKeyUnknown},
		{"Permission denied (publickey).", protocol.CodeSSHAuthDenied},
		{"ssh: connect to host example.com port 22: Connection refused", protocol.CodeSSHConnectFailed},
	}
	for _, tc := range cases {
		se := ClassifySSHError(tc.stderr, nil)
		if se.Layer != protocol.LayerTransport || se.Code != tc.wantCode {
			t.Errorf("ClassifySSHError(%q) = %s:%s, want transport:%s", tc.stderr, se.Layer, se.Code, tc.wantCode)
		}
	}
}

func TestClassifySSHErrorNamesTheFixThatApplies(t *testing.T) {
	cases := []struct {
		name, stderr, want string
	}{
		{"hint printed by the ProxyCommand tool", "error: not signed in\n  try: boxctl login\nConnection closed by UNKNOWN port 65535", "`boxctl login`"},
		{"hint wins over the generic auth advice", "try: boxctl login\nPermission denied (publickey).", "`boxctl login`"},
		{"name lookup inside a ProxyCommand", "dial tcp: lookup auth.example.com: no such host\nConnection closed by UNKNOWN port 65535", "DNS"},
		{"name lookup by ssh", "ssh: Could not resolve hostname box: nodename nor servname provided, or not known", "DNS"},
		{"mismatched key pair", "identity_sign: private key /k/id contents do not match public key\nbox: Permission denied (publickey).", "do not belong together"},
		{"no hint", "ssh: connect to host example.com port 22: Connection refused", "ssh <target>"},
		{"missing sandbox", "channel 0: open failed: administratively prohibited: sandbox not found", "SSH target"},
		{"mixed case", "Sandbox Not Found", "SSH target"},
		{"provider hint wins", "sandbox not found\ntry: boxctl status", "boxctl status"},
		{"unrelated file", "file not found", "ssh <target>"},
		{"an empty hint is ignored", "try:\nConnection closed", "ssh <target>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			se := ClassifySSHError(tc.stderr, nil)
			if tc.want == "SSH target" && (se.Code != protocol.CodeSSHConnectFailed || strings.Contains(se.Remediation, "9300")) {
				t.Errorf("wrong missing sandbox error: %v", se)
			}
			if got := se.Remediation; !strings.Contains(got, tc.want) {
				t.Errorf("remediation %q does not mention %q", got, tc.want)
			}
		})
	}
	long := ClassifySSHError("try: "+strings.Repeat("x", 5000), nil).Remediation
	if len(long) > 400 {
		t.Errorf("a hint from a remote tool must stay short, got %d bytes", len(long))
	}
}

func TestDialTunnelLocalAndWatchRules(t *testing.T) {
	tmp := t.TempDir()
	keysFile := filepath.Join(tmp, "keys.json")
	rawKey, _, err := auth.Add(keysFile, "", "client-test")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	// Mock agbr-browser UDS server using a short path under macOS/Windows sockaddr_un limits.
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
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer udsSrv.Close()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        ks,
		SplitProxy:      sp,
		BrowserSockPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	ts := httptest.NewServer(gw)
	defer ts.Close()
	tcpAddr := ts.Listener.Addr().(*net.TCPAddr)

	eff := &EffectiveProfile{
		Name: "local",
		Profile: Profile{
			Transport:  "local",
			RemotePort: tcpAddr.Port,
			ConnectKey: rawKey,
			AllowPorts: []int{80, 443},
		},
		VPNDomains:     []string{"staging.internal.corp"},
		VPNCIDRs:       []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		VPNCIDRStrings: []string{"10.20.0.0/16"},
		AllowPorts:     []int{80, 443},
	}

	tun, err := DialTunnel(context.Background(), DialOptions{Profile: eff})
	if err != nil {
		t.Fatalf("DialTunnel local failed: %v", err)
	}
	defer tun.Close()

	health, err := tun.FetchHealth(context.Background())
	if err != nil {
		t.Fatalf("FetchHealth over tunnel failed: %v", err)
	}
	if !health.OK || health.ProtocolVersion != 1 || health.PlaywrightVersion != "1.66.0" {
		t.Fatalf("unexpected health: %+v", health)
	}

	// Verify invalid key fails with auth: key_invalid.
	badEff := *eff
	badEff.Profile.ConnectKey = "agbr_v1_abcd2345_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	_, err = DialTunnel(context.Background(), DialOptions{Profile: &badEff})
	var se *protocol.StructuredError
	if !errors.As(err, &se) || se.Layer != protocol.LayerAuth || se.Code != protocol.CodeKeyInvalid {
		t.Fatalf("expected auth:key_invalid, got %v", err)
	}

	// Verify WatchRules detects .agbr.json edits.
	profilesPath := filepath.Join(tmp, "profiles.json")
	if err := SaveProfiles(profilesPath, &ProfilesFile{
		Version:        ProfilesVersion,
		DefaultProfile: "local",
		Profiles:       map[string]Profile{"local": eff.Profile},
	}); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	projFile := filepath.Join(workDir, ProjectConfigFilename)
	if err := SaveProjectConfig(projFile, &ProjectConfig{VPNDomains: []string{"a.internal.corp"}}); err != nil {
		t.Fatal(err)
	}

	watchCtx, cancelWatch := context.WithCancel(context.Background())
	defer cancelWatch()
	var changed atomic.Int32
	go WatchRules(watchCtx, WatchRulesOptions{
		Resolve:  ResolveOptions{ProfilesPath: profilesPath, WorkDir: workDir},
		Interval: 50 * time.Millisecond,
		OnChange: func(rules VPNRuleSet) {
			if strings.Contains(strings.Join(rules.Domains, ","), "b.internal.corp") {
				changed.Add(1)
			}
		},
	})
	time.Sleep(80 * time.Millisecond)
	if err := SaveProjectConfig(projFile, &ProjectConfig{VPNDomains: []string{"a.internal.corp", "b.internal.corp"}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for changed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(30 * time.Millisecond)
	}
	if changed.Load() == 0 {
		t.Fatal("WatchRules did not detect updated .agbr.json")
	}
}

func TestResolveInlineProfileLocalPortsAndScrubEnv(t *testing.T) {
	tmp := t.TempDir()
	keyFile := filepath.Join(tmp, "connect.key")
	validKey := "agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := os.WriteFile(keyFile, []byte(validKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	projFile := filepath.Join(repoDir, ProjectConfigFilename)
	if err := os.WriteFile(projFile, []byte(`{"vpnDomains":["api.internal.corp"],"localPorts":[3000]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Inline zero-init resolution skips profiles.json completely and enforces localPorts subset.
	eff, err := ResolveEffectiveProfile(ResolveOptions{
		WorkDir:          repoDir,
		InlineSSH:        "my-vps",
		InlinePort:       9400,
		InlineKeyFile:    keyFile,
		InlineLocalPorts: []int{3000, 5173},
	})
	if err != nil {
		t.Fatalf("inline ResolveEffectiveProfile: %v", err)
	}
	if eff.Profile.Transport != TransportSSH || eff.Profile.SSHTarget != "my-vps" || eff.Profile.RemotePort != 9400 {
		t.Fatalf("unexpected inline profile: %+v", eff.Profile)
	}
	if len(eff.LocalPorts) != 1 || eff.LocalPorts[0] != 3000 {
		t.Fatalf("expected project narrowed localPorts=[3000], got %v", eff.LocalPorts)
	}

	// Project config attempting to widen localPorts beyond inline ceiling must fail.
	if err := os.WriteFile(projFile, []byte(`{"localPorts":[3000,5432]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEffectiveProfile(ResolveOptions{
		WorkDir:          repoDir,
		InlineSSH:        "local",
		InlineKey:        validKey,
		InlineLocalPorts: []int{3000},
	}); err == nil {
		t.Fatal("expected error when .agbr.json widens localPorts")
	}

	// ScrubSensitiveEnv removes connect key env vars case-insensitively (Windows safety).
	scrubbed := ScrubSensitiveEnv([]string{
		"PATH=/usr/bin",
		EnvKey + "=" + validKey,
		"agbr_key=" + validKey,
		"AGBR_Key_File=" + keyFile,
		EnvKeyFile + "=" + keyFile,
		"HOME=/tmp",
	})
	joined := strings.Join(scrubbed, "\n")
	if strings.Contains(joined, validKey) || strings.Contains(strings.ToLower(joined), "agbr_key") {
		t.Fatalf("expected connect key vars stripped case-insensitively, got %v", scrubbed)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "HOME=/tmp") {
		t.Fatalf("expected normal env vars preserved, got %v", scrubbed)
	}

	// ExpandHomePath expands ~/ and ~\ prefixes.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		want := filepath.Join(home, ".agbr", "vps.key")
		if got := ExpandHomePath("~/.agbr/vps.key"); got != want {
			t.Fatalf("ExpandHomePath(~/) = %q, want %q", got, want)
		}
	}

	// SaveProjectConfig preserves localPorts.
	savedProj := filepath.Join(t.TempDir(), ProjectConfigFilename)
	if err := SaveProjectConfig(savedProj, &ProjectConfig{
		VPNDomains: []string{"staging.internal.corp"},
		LocalPorts: []int{3000, 5173},
	}); err != nil {
		t.Fatalf("SaveProjectConfig failed: %v", err)
	}
	reloadedProj, err := LoadProjectConfig(savedProj)
	if err != nil {
		t.Fatalf("LoadProjectConfig failed: %v", err)
	}
	if len(reloadedProj.LocalPorts) != 2 || reloadedProj.LocalPorts[0] != 3000 || reloadedProj.LocalPorts[1] != 5173 {
		t.Fatalf("SaveProjectConfig dropped localPorts: %+v", reloadedProj.LocalPorts)
	}
}

func TestProjectConfigRejectsLocalTLSOverrides(t *testing.T) {
	t.Parallel()

	validKey, _, err := auth.GenerateKey("client-tls", "test")
	if err != nil {
		t.Fatal(err)
	}

	forbiddenPayloads := []string{
		`{"localCa":["/tmp/evil-ca.pem"]}`,
		`{"localTlsSpki":["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}`,
		`{"localTlsInsecurePorts":[8987]}`,
	}
	for _, payload := range forbiddenPayloads {
		repoDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(repoDir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ProjectConfigFilename), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveEffectiveProfile(ResolveOptions{
			WorkDir:          repoDir,
			InlineSSH:        "local",
			InlineKey:        validKey,
			InlineLocalPorts: []int{8987},
		}); err == nil {
			t.Fatalf("expected .agbr.json with %s to be rejected", payload)
		}
	}

	// Workstation-only inline flags accept valid localCa, localTlsSpki, and localTlsInsecurePorts.
	cleanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(cleanDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	eff, err := ResolveEffectiveProfile(ResolveOptions{
		WorkDir:                     cleanDir,
		InlineSSH:                   "local",
		InlineKey:                   validKey,
		InlineLocalPorts:            []int{8987},
		InlineLocalCA:               []string{"~/.agbr/local-ca.pem"},
		InlineLocalTLSSPKI:          []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		InlineLocalTLSInsecurePorts: []int{8988},
	})
	if err != nil {
		t.Fatalf("valid workstation local TLS options failed: %v", err)
	}
	if len(eff.LocalCA) != 1 || strings.HasPrefix(eff.LocalCA[0], "~") {
		t.Fatalf("expected expanded LocalCA path, got %v", eff.LocalCA)
	}
	if len(eff.LocalTLSSPKI) != 1 || len(eff.LocalTLSInsecurePorts) != 1 || eff.LocalTLSInsecurePorts[0] != 8988 {
		t.Fatalf("unexpected local TLS config: spki=%v insecure=%v", eff.LocalTLSSPKI, eff.LocalTLSInsecurePorts)
	}
}

func TestConfigFixtureProfilesParity(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "fixtures", "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var doc struct {
		KeysFile      json.RawMessage `json:"keysFile"`
		ProfilesFile  ProfilesFile    `json:"profilesFile"`
		ProjectConfig ProjectConfig   `json:"projectConfig"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("strict decode config.json: %v", err)
	}
	if doc.ProfilesFile.Version != ProfilesVersion {
		t.Fatalf("profilesFile.version=%d, want %d", doc.ProfilesFile.Version, ProfilesVersion)
	}
	localProf, ok := doc.ProfilesFile.Profiles["local"]
	if !ok {
		t.Fatal("missing local profile in config.json fixture")
	}
	if len(localProf.LocalPorts) != 2 || len(localProf.LocalCA) != 1 || len(localProf.LocalTLSSPKI) != 1 || len(localProf.LocalTLSInsecurePorts) != 1 {
		t.Fatalf("expected optional localPorts and local TLS fields in config.json local profile: %+v", localProf)
	}
	if _, err := proxy.ParseSPKIPin(localProf.LocalTLSSPKI[0]); err != nil {
		t.Fatalf("invalid localTlsSpki in config.json fixture: %v", err)
	}
}

func TestProjectConfigPreservesSessionName(t *testing.T) {
	tmp := t.TempDir()
	profilesPath := filepath.Join(tmp, "profiles.json")
	if err := SaveProfiles(profilesPath, &ProfilesFile{
		Version:        ProfilesVersion,
		DefaultProfile: "local",
		Profiles: map[string]Profile{
			"local": {
				Transport:  "local",
				RemotePort: 9300,
				ConnectKey: "agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				AllowPorts: []int{80, 443},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	projDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(projDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	projFile := filepath.Join(projDir, ProjectConfigFilename)
	if err := SaveProjectConfig(projFile, &ProjectConfig{
		Profile:     "local",
		SessionName: "checkout-qa",
		VPNDomains:  []string{"staging.internal.corp"},
	}); err != nil {
		t.Fatalf("SaveProjectConfig: %v", err)
	}

	reloaded, err := LoadProjectConfig(projFile)
	if err != nil {
		t.Fatalf("LoadProjectConfig: %v", err)
	}
	if reloaded.SessionName != "checkout-qa" {
		t.Fatalf("SaveProjectConfig dropped sessionName: got %q, want %q", reloaded.SessionName, "checkout-qa")
	}

	eff, err := ResolveEffectiveProfile(ResolveOptions{
		ProfilesPath: profilesPath,
		WorkDir:      projDir,
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveProfile: %v", err)
	}
	if eff.SessionName != "checkout-qa" {
		t.Fatalf("EffectiveProfile.SessionName=%q, want %q", eff.SessionName, "checkout-qa")
	}

	// #7 SaveProjectConfig must also preserve timezone and locale alongside sessionName.
	if err := SaveProjectConfig(projFile, &ProjectConfig{
		Profile:     "local",
		SessionName: "checkout-qa",
		Timezone:    "Asia/Ho_Chi_Minh",
		Locale:      "vi-VN",
		VPNDomains:  []string{"staging.internal.corp"},
	}); err != nil {
		t.Fatalf("SaveProjectConfig with timezone/locale: %v", err)
	}
	reloadedTZ, err := LoadProjectConfig(projFile)
	if err != nil {
		t.Fatalf("LoadProjectConfig timezone/locale: %v", err)
	}
	if reloadedTZ.Timezone != "Asia/Ho_Chi_Minh" || reloadedTZ.Locale != "vi-VN" || reloadedTZ.SessionName != "checkout-qa" {
		t.Fatalf("SaveProjectConfig dropped timezone/locale/sessionName: %+v", reloadedTZ)
	}
	effTZ, err := ResolveEffectiveProfile(ResolveOptions{
		ProfilesPath: profilesPath,
		WorkDir:      projDir,
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveProfile timezone/locale: %v", err)
	}
	if effTZ.Timezone != "Asia/Ho_Chi_Minh" || effTZ.Locale != "vi-VN" {
		t.Fatalf("EffectiveProfile timezone/locale mismatch: tz=%q locale=%q", effTZ.Timezone, effTZ.Locale)
	}
}

func TestDialTunnelSSHImmediate401NotTruncatedByWaitRace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake ssh script skipped on Windows")
	}
	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh.sh")
	body := `{"layer":"auth","code":"key_revoked","message":"Connect key revoked","remediation":"Rotate key"}`
	script := "#!/bin/sh\n" +
		"while IFS= read -r line; do\n" +
		"  [ \"$line\" = \"\" ] || [ \"$line\" = \"$(printf '\\r')\" ] && break\n" +
		"done\n" +
		"printf 'HTTP/1.1 401 Unauthorized\\r\\nContent-Type: application/json\\r\\nContent-Length: " +
		strings.TrimSpace(string(bytes.TrimSpace([]byte(jsonNumberLen(len(body)))))) +
		"\\r\\nConnection: close\\r\\n\\r\\n" + body + "'\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	// #nosec G302 -- test fixture executable script in t.TempDir()
	if err := os.Chmod(fakeSSH, 0o700); err != nil {
		t.Fatal(err)
	}

	prof := &EffectiveProfile{
		Profile: Profile{
			Transport:  TransportSSH,
			SSHTarget:  "vps-test",
			RemotePort: 9300,
			ConnectKey: "agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			AllowPorts: []int{80, 443},
		},
		AllowPorts: []int{80, 443},
	}

	// Repeat 20x under -race: explicit os.Pipe() must never let cmd.Wait() truncate an immediate 401 JSON body.
	for i := 0; i < 20; i++ {
		_, err := DialTunnel(context.Background(), DialOptions{
			Profile:   prof,
			SSHBinary: fakeSSH,
		})
		if !protocol.IsCode(err, protocol.CodeKeyRevoked) {
			t.Fatalf("iteration %d: expected permanent CodeKeyRevoked, got %v", i, err)
		}
	}
}

func jsonNumberLen(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
