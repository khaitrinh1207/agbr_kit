// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
)

func TestComputeAutoSizing(t *testing.T) {
	if _, err := ComputeAutoSizing(2048); err == nil {
		t.Fatal("expected error for insufficient browser and host memory")
	}

	smallHostSizing, err := ComputeAutoSizing(4096)
	if err != nil {
		t.Fatalf("4 GiB sizing failed: %v", err)
	}
	if smallHostSizing.BrowserMemLimitMiB != 3072 || smallHostSizing.BrowserShmSizeMiB != 768 || smallHostSizing.WarmWorkers != 1 || smallHostSizing.MaxWorkers != 3 {
		t.Fatalf("unexpected 4 GiB sizing: %+v", smallHostSizing)
	}

	mediumHostSizing, err := ComputeAutoSizing(8192)
	if err != nil {
		t.Fatalf("8 GiB sizing failed: %v", err)
	}
	if mediumHostSizing.BrowserMemLimitMiB != 7168 || mediumHostSizing.BrowserShmSizeMiB != 1536 || mediumHostSizing.WarmWorkers != 1 || mediumHostSizing.MaxWorkers != 7 || mediumHostSizing.TargetSessionsPerWorker != 4 {
		t.Fatalf("unexpected 8 GiB sizing: %+v", mediumHostSizing)
	}

	largeHostSizing, err := ComputeAutoSizing(32768)
	if err != nil {
		t.Fatalf("32 GiB sizing failed: %v", err)
	}
	if largeHostSizing.BrowserShmSizeMiB != MaxShmMiB || largeHostSizing.WarmWorkers != 2 || largeHostSizing.MaxWorkers != 12 {
		t.Fatalf("expected clamped upper bounds on 32 GiB host, got %+v", largeHostSizing)
	}
}

func TestComputeAutoSizingHostReserveBoundaries(t *testing.T) {
	for _, tc := range []struct {
		host    int64
		browser int
	}{
		{3584, 2560}, {3585, 2561}, {4095, 3071}, {4096, 3072}, {4097, 3073},
		// 1024 MiB up to 8 GiB, then the browser holds until the reserve reaches 1536 MiB.
		{8191, 7167}, {8192, 7168}, {8193, 7168}, {8448, 7168}, {8703, 7168}, {8704, 7168}, {8705, 7169},
		// 1536 MiB up to 16 GiB, then the browser holds until the reserve reaches 2048 MiB.
		{16383, 14847}, {16384, 14848}, {16385, 14848}, {16640, 14848}, {16895, 14848}, {16896, 14848}, {16897, 14849},
		{32768, 30720}, {32769, 30721}, {65536, 63488}, {98304, 96256}, {262144, 260096},
	} {
		sizing, err := ComputeAutoSizing(tc.host)
		if err != nil {
			t.Fatalf("host %d: %v", tc.host, err)
		}
		if sizing.BrowserMemLimitMiB != tc.browser {
			t.Errorf("host %d: got browser budget %d, want %d", tc.host, sizing.BrowserMemLimitMiB, tc.browser)
		}
	}
	if _, err := ComputeAutoSizing(3583); err == nil {
		t.Error("expected host 3583 MiB to be below the minimum")
	}
}

func TestComputeAutoSizingBudgetNeverShrinks(t *testing.T) {
	previous := int64(MinBrowserMemMiB)
	for host := int64(MinHostRAMMiB); host <= 40000; host++ {
		sizing, err := ComputeAutoSizing(host)
		if err != nil {
			t.Fatalf("host %d: %v", host, err)
		}
		browser := int64(sizing.BrowserMemLimitMiB)
		if step := browser - previous; step < 0 || step > 1 {
			t.Fatalf("host %d: browser budget moved by %d MiB", host, step)
		}
		if reserve := host - browser; reserve < HostReserveRAMMiB || reserve > 2048 {
			t.Fatalf("host %d: host reserve %d MiB is outside 1024..2048", host, reserve)
		}
		previous = browser
	}
}

func TestSetupManualRAMCeilingOnLargeHosts(t *testing.T) {
	for _, tc := range []struct {
		host    int64
		ceiling int
		wantErr string
	}{
		{98304, 2559, "below minimum 2560 MiB"},
		{98304, 2560, ""},
		{98304, 4096, ""},
		{98304, 97280, ""},
		{98304, 97281, "exceeds maximum 97280 MiB"},
		{262144, 261120, ""},
		{262144, 261121, "exceeds maximum 261120 MiB"},
	} {
		resolved, err := resolveSetupConfig(tc.host, SetupOptions{Auto: true, RAMCeilingMiB: tc.ceiling}, prompter{})
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("host %d ceiling %d: got error %v, want %q", tc.host, tc.ceiling, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("host %d ceiling %d: %v", tc.host, tc.ceiling, err)
			continue
		}
		if resolved.Sizing.BrowserMemLimitMiB != tc.ceiling {
			t.Errorf("host %d: got browser budget %d, want manual %d", tc.host, resolved.Sizing.BrowserMemLimitMiB, tc.ceiling)
		}
	}
}

func TestSetupLargeHostAutoSizingIsIdempotent(t *testing.T) {
	for _, tc := range []struct {
		host int64
		want string
	}{
		{8192, "BROWSER_MEM_LIMIT=7168m\n"},
		{8704, "BROWSER_MEM_LIMIT=7168m\n"},
		{16384, "BROWSER_MEM_LIMIT=14848m\n"},
		{16896, "BROWSER_MEM_LIMIT=14848m\n"},
		{98304, "BROWSER_MEM_LIMIT=96256m\n"},
		{262144, "BROWSER_MEM_LIMIT=260096m\n"},
	} {
		stateDir := t.TempDir()
		var first []byte
		for run := 1; run <= 2; run++ {
			if _, err := RunSetup(context.Background(), SetupOptions{
				Auto: true, StateDir: stateDir, HostRAMOverride: tc.host,
				FreeDiskOverride: 20480, SkipDockerCheck: true, SkipComposeUp: true,
				Stdout: io.Discard, Stderr: io.Discard,
			}); err != nil {
				t.Fatalf("host %d run %d: %v", tc.host, run, err)
			}
			env, err := os.ReadFile(filepath.Join(stateDir, ".env"))
			if err != nil {
				t.Fatalf("host %d run %d: %v", tc.host, run, err)
			}
			if !strings.Contains(string(env), tc.want) {
				t.Errorf("host %d run %d: rendered env missing %q", tc.host, run, tc.want)
			}
			if run == 1 {
				first = env
			} else if !bytes.Equal(first, env) {
				t.Errorf("host %d: repeat setup changed the rendered env", tc.host)
			}
		}
	}
}

// rerunSetup runs setup against a temporary state dir that already holds a browser ceiling.
func rerunSetup(t *testing.T, stored string, opts SetupOptions) (*SetupResult, string, error) {
	t.Helper()
	opts.StateDir = t.TempDir()
	envPath := filepath.Join(opts.StateDir, ".env")
	seeded := "BROWSER_MEM_LIMIT=" + stored + "\nMEMORY_ADMISSION_PCT=80\n"
	if err := os.WriteFile(envPath, []byte(seeded), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.FreeDiskOverride, opts.SkipDockerCheck, opts.SkipComposeUp = 20480, true, true
	opts.Stdout, opts.Stderr = io.Discard, io.Discard
	result, runErr := RunSetup(context.Background(), opts)
	env, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		if string(env) != seeded {
			t.Errorf("stored %q: failed setup rewrote the env file", stored)
		}
		for _, name := range []string{"docker-compose.yml", "chrome-seccomp.json", "keys"} {
			if _, err := os.Stat(filepath.Join(opts.StateDir, name)); !os.IsNotExist(err) {
				t.Errorf("stored %q: failed setup wrote %s", stored, name)
			}
		}
	}
	return result, string(env), runErr
}

func TestSetupRerunKeepsStoredRAMCeiling(t *testing.T) {
	for _, stored := range []string{
		"4096m", "4096M", "4096mb", "4096MB", "4g", "4G", "4gb", "4GB",
		"4194304k", "4194304KB", "4294967296", "4294967296b", "4294967296B",
	} {
		result, env, err := rerunSetup(t, stored, SetupOptions{Auto: true, HostRAMOverride: 16384})
		if err != nil {
			t.Errorf("stored %q: %v", stored, err)
			continue
		}
		if result.Sizing.BrowserMemLimitMiB != 4096 {
			t.Errorf("stored %q: got browser budget %d, want 4096", stored, result.Sizing.BrowserMemLimitMiB)
		}
		for _, want := range []string{"BROWSER_MEM_LIMIT=4096m\n", "MEMORY_ADMISSION_PCT=80\n"} {
			if !strings.Contains(env, want) {
				t.Errorf("stored %q: env missing %q", stored, want)
			}
		}
	}
}

func TestSetupRerunOnResizedHost(t *testing.T) {
	result, _, err := rerunSetup(t, "6144m", SetupOptions{Auto: true, HostRAMOverride: 98304})
	if err != nil || result.Sizing.BrowserMemLimitMiB != 6144 {
		t.Errorf("larger host: did not keep the stored 6144 MiB ceiling, err %v", err)
	}
	_, _, err = rerunSetup(t, "6144m", SetupOptions{Auto: true, HostRAMOverride: 4096})
	if err == nil || !strings.Contains(err.Error(), "BROWSER_MEM_LIMIT exceeds maximum 3072 MiB") {
		t.Errorf("smaller host: got error %v", err)
	}
}

func TestSetupRerunExplicitRAMCeilingWins(t *testing.T) {
	for _, stored := range []string{"4096m", "not-a-size"} {
		result, env, err := rerunSetup(t, stored, SetupOptions{Auto: true, HostRAMOverride: 16384, RAMCeilingMiB: 8000})
		if err != nil {
			t.Errorf("stored %q: %v", stored, err)
			continue
		}
		if result.Sizing.BrowserMemLimitMiB != 8000 || !strings.Contains(env, "BROWSER_MEM_LIMIT=8000m\n") {
			t.Errorf("stored %q: got browser budget %d, want explicit 8000", stored, result.Sizing.BrowserMemLimitMiB)
		}
	}
}

func TestSetupRerunEmptyStoredRAMCeilingUsesAuto(t *testing.T) {
	result, _, err := rerunSetup(t, "", SetupOptions{Auto: true, HostRAMOverride: 16384})
	if err != nil || result.Sizing.BrowserMemLimitMiB != 14848 {
		t.Fatalf("did not use the auto 14848 MiB ceiling, err %v", err)
	}
}

func TestSetupRerunRejectsBadStoredRAMCeiling(t *testing.T) {
	const invalid = "BROWSER_MEM_LIMIT is not a whole byte size"
	for _, tc := range []struct{ stored, want string }{
		{"not-a-size", invalid},
		{"-4096m", invalid},
		{"+4096m", invalid},
		{"3.5g", invalid},
		{"4096mm", invalid},
		{"99999999999999999999g", invalid},
		{"9223372036854775807k", invalid},
		{"1024m", "BROWSER_MEM_LIMIT is below minimum 2560 MiB"},
		{"2684354559", "BROWSER_MEM_LIMIT is below minimum 2560 MiB"},
		{"1048576m", "BROWSER_MEM_LIMIT exceeds maximum 15360 MiB"},
		{"4294971392m", "BROWSER_MEM_LIMIT exceeds maximum 15360 MiB"},
		{"4294967297", "BROWSER_MEM_LIMIT is not a whole number of MiB"},
		{"4194305k", "BROWSER_MEM_LIMIT is not a whole number of MiB"},
		{"2684354561b", "BROWSER_MEM_LIMIT is not a whole number of MiB"},
	} {
		for _, auto := range []bool{true, false} {
			_, _, err := rerunSetup(t, tc.stored, SetupOptions{Auto: auto, HostRAMOverride: 16384, Stdin: strings.NewReader("")})
			switch {
			case err == nil:
				t.Errorf("stored %q auto=%v: expected an error", tc.stored, auto)
			case !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "--ram-mib"):
				t.Errorf("stored %q auto=%v: got error %v, want %q", tc.stored, auto, err, tc.want)
			case strings.Contains(err.Error(), tc.stored):
				t.Errorf("stored %q auto=%v: error echoes the stored value", tc.stored, auto)
			}
		}
	}
}

func TestSetupInteractiveRerunRAMCeiling(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{
		{"\n\n\n\n", 4096},
		{"8192\n\n\n\n", 8192},
	} {
		result, _, err := rerunSetup(t, "4g", SetupOptions{HostRAMOverride: 16384, Stdin: strings.NewReader(tc.input)})
		if err != nil {
			t.Errorf("input %q: %v", tc.input, err)
			continue
		}
		if result.Sizing.BrowserMemLimitMiB != tc.want {
			t.Errorf("input %q: got browser budget %d, want %d", tc.input, result.Sizing.BrowserMemLimitMiB, tc.want)
		}
	}
}

func TestSetupMemoryBudget(t *testing.T) {
	if _, err := resolveSetupConfig(3945, SetupOptions{Auto: true, RAMCeilingMiB: 2922}, prompter{}); err == nil || !strings.Contains(err.Error(), "2921 MiB") {
		t.Fatalf("expected override to preserve the host reserve, got %v", err)
	}
	for _, tc := range []struct{ host, browser int64 }{
		{3583, 0}, {3584, 2560}, {3945, 2921}, {4096, 3072}, {8192, 7168},
	} {
		opts := SetupOptions{Auto: true, StateDir: t.TempDir(), HostRAMOverride: tc.host,
			FreeDiskOverride: 20480, SkipDockerCheck: true, SkipComposeUp: true,
			Stdout: io.Discard, Stderr: io.Discard}
		result, err := RunSetup(context.Background(), opts)
		if tc.browser == 0 {
			if err == nil || !strings.Contains(err.Error(), "3584 MiB") {
				t.Fatalf("host %d: unexpected preflight error %v", tc.host, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("host %d: %v", tc.host, err)
		}
		if got := int64(result.Sizing.BrowserMemLimitMiB); got != tc.browser || tc.host-got < HostReserveRAMMiB {
			t.Fatalf("host %d: got browser budget %d, want %d", tc.host, got, tc.browser)
		}
	}
}

func TestRenderStateDirAndSetupIdempotency(t *testing.T) {
	stateDir := t.TempDir()
	var out, errOut bytes.Buffer

	initialResult, err := RunSetup(context.Background(), SetupOptions{
		Auto:             true,
		StateDir:         stateDir,
		HostRAMOverride:  8192,
		FreeDiskOverride: 20480,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		Stdout:           &out,
		Stderr:           &errOut,
	})
	if err != nil {
		t.Fatalf("RunSetup first run failed: %v", err)
	}
	if initialResult.ConnectKey == "" || initialResult.ReusedKey {
		t.Fatalf("expected newly generated connect key, got %+v", initialResult)
	}

	if strings.Count(out.String(), initialResult.ConnectKey) != 1 || strings.Contains(out.String(), "mcpServers") || strings.Contains(out.String(), "mcp-config") {
		t.Fatal("setup should show the new key once and omit client configuration")
	}

	composeBytes, err := os.ReadFile(filepath.Join(stateDir, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	composeStr := string(composeBytes)
	if strings.Contains(composeStr, "__AGBR_GATEWAY_IMAGE__") || strings.Contains(composeStr, "__AGBR_BROWSER_IMAGE__") {
		t.Fatal("unreplaced image placeholder in rendered docker-compose.yml")
	}
	if strings.Contains(composeStr, "DIRECT_ALLOW_CIDRS") {
		t.Fatal("production Compose template must omit test-only DIRECT_ALLOW_CIDRS")
	}
	if !strings.Contains(composeStr, "internal: true") || !strings.Contains(composeStr, "seccomp=./chrome-seccomp.json") {
		t.Fatal("rendered Compose missing agbr-internal or chrome-seccomp.json")
	}

	seccompBytes, err := os.ReadFile(filepath.Join(stateDir, "chrome-seccomp.json"))
	if err != nil {
		t.Fatalf("read chrome-seccomp.json: %v", err)
	}
	var parsedSeccomp map[string]any
	if err := json.Unmarshal(seccompBytes, &parsedSeccomp); err != nil {
		t.Fatalf("invalid chrome-seccomp.json: %v", err)
	}

	out.Reset()
	reusedResult, err := RunSetup(context.Background(), SetupOptions{
		Auto:             true,
		StateDir:         stateDir,
		HostRAMOverride:  8192,
		FreeDiskOverride: 20480,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		Stdout:           &out,
		Stderr:           &errOut,
	})
	if err != nil {
		t.Fatalf("RunSetup second run failed: %v", err)
	}
	if !reusedResult.ReusedKey || reusedResult.KeyID != initialResult.KeyID || reusedResult.ConnectKey != "" {
		t.Fatalf("expected idempotent key reuse, got %+v", reusedResult)
	}

	if strings.Contains(out.String(), "Connect key") || strings.Contains(out.String(), initialResult.ConnectKey) {
		t.Fatal("repeat setup should end after the server summary")
	}
	out.Reset()
	rotatedResult, err := RunSetup(context.Background(), SetupOptions{
		Auto:             true,
		RotateKey:        true,
		StateDir:         stateDir,
		HostRAMOverride:  8192,
		FreeDiskOverride: 20480,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		Stdout:           &out,
		Stderr:           &errOut,
	})
	if err != nil {
		t.Fatalf("RunSetup rotate run failed: %v", err)
	}
	if rotatedResult.ReusedKey || rotatedResult.KeyID == initialResult.KeyID || rotatedResult.ConnectKey == "" {
		t.Fatalf("expected rotated key, got %+v", rotatedResult)
	}

	ks, err := auth.LoadKeystore(KeysPath(stateDir))
	if err != nil {
		t.Fatalf("reload keystore: %v", err)
	}
	if _, err := ks.Validate(initialResult.ConnectKey); err == nil {
		t.Fatal("expected old key to be revoked after --rotate-key")
	}
	if _, err := ks.Validate(rotatedResult.ConnectKey); err != nil {
		t.Fatalf("expected rotated key to validate: %v", err)
	}
}

func TestKeysLifecycleCommands(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	var out bytes.Buffer
	lcOpts := LifecycleOptions{StateDir: stateDir, Stdout: &out}

	_, aliceRecord, err := KeysCreate(ctx, KeysCreateOptions{StateDir: stateDir, Label: "alice", Stdout: &out})
	if err != nil {
		t.Fatalf("KeysCreate alice failed: %v", err)
	}
	bobRawKey, bobRecord, err := KeysCreate(ctx, KeysCreateOptions{StateDir: stateDir, Label: "bob", Stdout: &out})
	if err != nil {
		t.Fatalf("KeysCreate bob failed: %v", err)
	}

	list, err := KeysList(ctx, lcOpts)
	if err != nil || len(list) != 2 {
		t.Fatalf("KeysList expected 2 records, got %d err=%v", len(list), err)
	}

	rotatedRawKey, rotatedRecord, err := KeysRotate(ctx, lcOpts, aliceRecord.Kid)
	if err != nil {
		t.Fatalf("KeysRotate failed: %v", err)
	}
	if rotatedRecord.ClientID != aliceRecord.ClientID {
		t.Fatalf("rotated key changed clientId: %s != %s", rotatedRecord.ClientID, aliceRecord.ClientID)
	}

	if err := KeysRevoke(ctx, lcOpts, bobRecord.Kid); err != nil {
		t.Fatalf("KeysRevoke bob failed: %v", err)
	}

	ks, err := auth.LoadKeystore(KeysPath(stateDir))
	if err != nil {
		t.Fatalf("LoadKeystore failed: %v", err)
	}
	if _, err := ks.Validate(bobRawKey); err == nil {
		t.Fatal("expected bob key to be revoked")
	}
	if _, err := ks.Validate(rotatedRawKey); err != nil {
		t.Fatalf("expected rotated key to remain active: %v", err)
	}

	// KeysList must still work even after revoking the final active key.
	if err := KeysRevoke(ctx, lcOpts, rotatedRecord.Kid); err != nil {
		t.Fatalf("KeysRevoke rotated failed: %v", err)
	}
	allRecords, err := KeysList(ctx, lcOpts)
	if err != nil || len(allRecords) != 3 {
		t.Fatalf("KeysList with 0 active keys failed: len=%d err=%v", len(allRecords), err)
	}
}

func TestRunSetupPreservesCustomEnvOnRerun(t *testing.T) {
	stateDir := t.TempDir()
	var out, errBuf bytes.Buffer

	if _, err := RunSetup(context.Background(), SetupOptions{
		StateDir:         stateDir,
		Auto:             true,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		HostRAMOverride:  8192,
		FreeDiskOverride: 32768,
		Stdout:           &out,
		Stderr:           &errBuf,
	}); err != nil {
		t.Fatalf("initial RunSetup failed: %v", err)
	}

	envPath := filepath.Join(stateDir, ".env")
	origEnv, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	custom := string(origEnv) + "GATEWAY_ALLOWED_HOSTS=browser.example.com\nMCP_ALLOW_MODE_OVERRIDE=false\nCHROMIUM_NO_SANDBOX=true\nDEFAULT_TIMEZONE=Asia/Ho_Chi_Minh\n"
	custom = strings.Replace(custom, "MCP_TOOL_MODE=code", "MCP_TOOL_MODE=classic", 1)
	if err := os.WriteFile(envPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := RunSetup(context.Background(), SetupOptions{
		StateDir:         stateDir,
		Auto:             true,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		HostRAMOverride:  8192,
		FreeDiskOverride: 32768,
		Stdout:           &out,
		Stderr:           &errBuf,
	}); err != nil {
		t.Fatalf("second RunSetup failed: %v", err)
	}

	afterEnvBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	afterEnv := string(afterEnvBytes)
	for _, want := range []string{
		"MCP_TOOL_MODE=classic",
		"MCP_ALLOW_MODE_OVERRIDE=false",
		"GATEWAY_ALLOWED_HOSTS=browser.example.com",
		"CHROMIUM_NO_SANDBOX=true",
		"DEFAULT_TIMEZONE=Asia/Ho_Chi_Minh",
	} {
		if !strings.Contains(afterEnv, want) {
			t.Fatalf("expected re-run setup to preserve %q, got:\n%s", want, afterEnv)
		}
	}
}

func TestConfigBackupRestoreAndSupportBundle(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	var out, errBuf bytes.Buffer
	if _, err := RunSetup(ctx, SetupOptions{
		StateDir:         stateDir,
		Auto:             true,
		SkipDockerCheck:  true,
		SkipComposeUp:    true,
		HostRAMOverride:  8192,
		FreeDiskOverride: 32768,
		Stdout:           &out,
		Stderr:           &errBuf,
	}); err != nil {
		t.Fatalf("RunSetup: %v", err)
	}

	lc := LifecycleOptions{StateDir: stateDir, Stdout: &out, Stderr: &errBuf}
	if err := ConfigSet(ctx, lc, "EGRESS_PROXY_URL", "http://corpuser:supersecret@proxy.corp:8080"); err != nil {
		t.Fatalf("ConfigSet EGRESS_PROXY_URL: %v", err)
	}
	if err := ConfigSet(ctx, lc, "DIRECT_ALLOW_CIDRS", "10.0.0.0/8"); err == nil {
		t.Fatal("expected ConfigSet to refuse test-only DIRECT_ALLOW_CIDRS")
	}
	gotVal, found, err := ConfigGet(ctx, lc, "EGRESS_PROXY_URL")
	if err != nil || !found || gotVal != "http://corpuser:supersecret@proxy.corp:8080" {
		t.Fatalf("ConfigGet mismatch: val=%q found=%v err=%v", gotVal, found, err)
	}

	// Backup and Restore into a fresh target directory.
	backupFile := filepath.Join(t.TempDir(), "state.tar.gz")
	if _, err := Backup(ctx, BackupOptions{LifecycleOptions: lc, OutputPath: backupFile}); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restoreDir := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(ctx, RestoreOptions{
		LifecycleOptions: LifecycleOptions{StateDir: restoreDir, Stdout: &out, Stderr: &errBuf},
		ArchivePath:      backupFile,
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if _, err := os.Stat(KeysPath(restoreDir)); err != nil {
		t.Fatalf("restored keys.json missing: %v", err)
	}
	restoredVal, found, err := ConfigGet(ctx, LifecycleOptions{StateDir: restoreDir}, "EGRESS_PROXY_URL")
	if err != nil || !found || restoredVal != gotVal {
		t.Fatalf("restored .env mismatch: val=%q found=%v err=%v", restoredVal, found, err)
	}

	// Path traversal in malicious tar archive MUST be rejected.
	badArchive := filepath.Join(t.TempDir(), "evil.tar.gz")
	var badBuf bytes.Buffer
	gzw := gzip.NewWriter(&badBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("bad"))
	_ = tw.Close()
	_ = gzw.Close()
	if err := os.WriteFile(badArchive, badBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, RestoreOptions{
		LifecycleOptions: LifecycleOptions{StateDir: t.TempDir()},
		ArchivePath:      badArchive,
	}); err == nil {
		t.Fatal("expected Restore to reject path-traversal archive entry")
	}

	// Support bundle MUST redact secrets/proxy passwords and omit sha256 hashes from keys.meta.json.
	bundleFile := filepath.Join(t.TempDir(), "support.tar.gz")
	if _, err := SupportBundle(ctx, SupportBundleOptions{LifecycleOptions: lc, OutputPath: bundleFile, LogTail: 10}); err != nil {
		t.Fatalf("SupportBundle: %v", err)
	}
	bf, err := os.Open(bundleFile)
	if err != nil {
		t.Fatal(err)
	}
	defer bf.Close()
	gzr, err := gzip.NewReader(bf)
	if err != nil {
		t.Fatal(err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	bundleFiles := map[string]string{}
	for {
		h, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		b, _ := io.ReadAll(tr)
		bundleFiles[h.Name] = string(b)
	}
	if strings.Contains(bundleFiles["env.redacted.txt"], "supersecret") {
		t.Fatalf("support bundle leaked proxy password:\n%s", bundleFiles["env.redacted.txt"])
	}
	if !strings.Contains(bundleFiles["env.redacted.txt"], "REDACTED") {
		t.Fatalf("expected REDACTED marker in env.redacted.txt:\n%s", bundleFiles["env.redacted.txt"])
	}
	if strings.Contains(bundleFiles["keys.meta.json"], "sha256") {
		t.Fatalf("support bundle keys.meta.json must not include sha256 hashes:\n%s", bundleFiles["keys.meta.json"])
	}
}
