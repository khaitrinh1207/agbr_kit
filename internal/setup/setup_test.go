// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
)

func TestComputeAutoSizing(t *testing.T) {
	if _, err := ComputeAutoSizing(2048); err == nil {
		t.Fatal("expected error for < 4096 MiB RAM")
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
	if mediumHostSizing.BrowserMemLimitMiB != 6144 || mediumHostSizing.BrowserShmSizeMiB != 1536 || mediumHostSizing.WarmWorkers != 1 || mediumHostSizing.MaxWorkers != 6 || mediumHostSizing.TargetSessionsPerWorker != 4 {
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
	custom := string(origEnv) + "GATEWAY_ALLOWED_HOSTS=browser.example.com\nMCP_ALLOW_MODE_OVERRIDE=false\n"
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
	} {
		if !strings.Contains(afterEnv, want) {
			t.Fatalf("expected re-run setup to preserve %q, got:\n%s", want, afterEnv)
		}
	}
}
