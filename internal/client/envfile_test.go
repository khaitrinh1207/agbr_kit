// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvFilesFilteringPrecedenceAndQuoting(t *testing.T) {
	tmp := t.TempDir()
	firstPath := filepath.Join(tmp, "first.env")
	secondPath := filepath.Join(tmp, "second.env")

	firstBody := strings.Join([]string{
		"# Shared workspace env file",
		"UNRELATED_SECRET=\"unterminated-ignored-by-agbr",
		"OTHER_TOKEN=should-not-be-loaded",
		"AGBR_SSH=first@vps-host # inline comment",
		"export AGBR_KEY='agbr_v1_first_secretvalue'",
		`AGBR_LOCAL_PORTS="3000,5173" # dev servers`,
		"AGBR_MODE=code#not-a-comment",
	}, "\n") + "\n"
	if err := os.WriteFile(firstPath, []byte(firstBody), 0o600); err != nil {
		t.Fatal(err)
	}

	secondBody := "AGBR_SSH=second@vps-host\nAGBR_PORT=9400\n"
	if err := os.WriteFile(secondPath, []byte(secondBody), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := LoadEnvFiles([]string{firstPath, secondPath})
	if err != nil {
		t.Fatalf("LoadEnvFiles failed: %v", err)
	}

	if _, leaked := res.Values["OTHER_TOKEN"]; leaked {
		t.Fatal("non-AGBR_* variable must never be loaded")
	}
	if _, leaked := res.Values["UNRELATED_SECRET"]; leaked {
		t.Fatal("malformed non-AGBR_* variable must be skipped")
	}
	if got := res.Lookup(EnvSSH); got != "second@vps-host" {
		t.Fatalf("later env file should override earlier: got %q", got)
	}
	if got := res.Lookup(EnvKey); got != "agbr_v1_first_secretvalue" {
		t.Fatalf("unexpected key lookup: got %q", got)
	}
	if got := res.Lookup(EnvLocalPorts); got != "3000,5173" {
		t.Fatalf("unexpected local ports: got %q", got)
	}
	if got := res.Lookup(EnvPort); got != "9400" {
		t.Fatalf("unexpected port: got %q", got)
	}
	if got := res.Lookup(EnvMode); got != "code#not-a-comment" {
		t.Fatalf("hash without preceding space must be preserved: got %q", got)
	}
	if os.Getenv(EnvKey) != "" {
		t.Fatal("LoadEnvFiles must not mutate process os.Environ")
	}

	// Process environment variable takes precedence over --env-file.
	t.Setenv(EnvSSH, "override@from-env")
	if got := res.Lookup(EnvSSH); got != "override@from-env" {
		t.Fatalf("process env must take precedence over env file: got %q", got)
	}
	if len(res.FallbackDirs) != 1 || res.FallbackDirs[0] != tmp {
		t.Fatalf("unexpected FallbackDirs: %+v", res.FallbackDirs)
	}
}

func TestLoadEnvFilesErrorsNeverLeakValues(t *testing.T) {
	tmp := t.TempDir()
	badPath := filepath.Join(tmp, "bad.env")
	sentinel := "SUPER_SECRET_NEVER_PRINT_12345"
	if err := os.WriteFile(badPath, []byte("AGBR_KEY=\""+sentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadEnvFiles([]string{badPath})
	if err == nil {
		t.Fatal("expected parse error for unterminated double quote")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("parse error leaked secret value: %v", err)
	}
}

func TestResolveEffectiveProfileFallsBackToEnvFileDirProjectConfig(t *testing.T) {
	wsRoot := t.TempDir()
	subRepo := filepath.Join(wsRoot, "child-repo")
	if err := os.MkdirAll(filepath.Join(subRepo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(wsRoot, ProjectConfigFilename),
		[]byte(`{"vpnDomains":["internal.example"],"vpnCidrs":["10.20.0.0/16"]}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	eff, err := ResolveEffectiveProfile(ResolveOptions{
		WorkDir:          subRepo,
		FallbackWorkDirs: []string{wsRoot},
		InlineSSH:        "local",
		InlineKey:        "agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveProfile failed: %v", err)
	}
	if len(eff.VPNDomains) != 1 || eff.VPNDomains[0] != "internal.example" {
		t.Fatalf("expected fallback .agbr.json vpnDomains, got %+v", eff.VPNDomains)
	}
	if len(eff.VPNCIDRStrings) != 1 || eff.VPNCIDRStrings[0] != "10.20.0.0/16" {
		t.Fatalf("expected fallback .agbr.json vpnCidrs, got %+v", eff.VPNCIDRStrings)
	}
}
