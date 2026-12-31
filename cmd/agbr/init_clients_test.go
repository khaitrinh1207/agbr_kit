// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeArgs runs init --write with a supplied key, so no SSH or prompt is involved.
func writeArgs(t *testing.T, stdin string, extra ...string) (int, string, string) {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(testKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"--ssh", "ubuntu@vps", "--key-file", keyFile, "--skip-check", "--write",
		"--profiles-file", filepath.Join(t.TempDir(), "profiles.json")}, extra...)
	return runInitCLI(t, stdin, args...)
}

// serverEntry returns the agbr-kit entry of a written JSON config.
func serverEntry(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("config not written: %v", err)
	}
	var parsed struct {
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Servers["agbr-kit"] == nil {
		t.Fatalf("agbr-kit entry missing: %v\n%s", err, raw)
	}
	return parsed.Servers["agbr-kit"]
}

func TestInitWritesEachNewClientInItsOwnFormat(t *testing.T) {
	flat := func(t *testing.T, entry map[string]any) {
		if entry["command"] == nil || entry["args"] == nil {
			t.Errorf("expected command and args: %v", entry)
		}
	}
	cases := []struct {
		client, rel string
		check       func(*testing.T, map[string]any)
	}{
		{"gemini", ".gemini/settings.json", flat},
		{"kiro", ".kiro/settings/mcp.json", flat},
		{"pi", ".pi/agent/mcp.json", flat},
		// Claude Code shares .mcp.json with Copilot and skips entries of type "local".
		{"copilot", ".copilot/mcp-config.json", func(t *testing.T, entry map[string]any) {
			flat(t, entry)
			if entry["type"] != "stdio" || entry["tools"] == nil {
				t.Errorf("expected type stdio with tools: %v", entry)
			}
		}},
		{"cline", ".cline/data/settings/cline_mcp_settings.json", func(t *testing.T, entry map[string]any) {
			transport, ok := entry["transport"].(map[string]any)
			if !ok || transport["type"] != "stdio" || transport["command"] == nil {
				t.Errorf("expected a stdio transport object: %v", entry)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.client, func(t *testing.T) {
			home := initEnv(t)

			code, _, stderr := writeArgs(t, "", "--client", tc.client)

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			tc.check(t, serverEntry(t, filepath.Join(home, filepath.FromSlash(tc.rel))))
		})
	}
}

func TestInitFollowsTheAgentsConfigDirectoryVariables(t *testing.T) {
	cases := []struct {
		client, variable, rel string
	}{
		{"codex", "CODEX_HOME", "config.toml"},
		{"copilot", "COPILOT_HOME", "mcp-config.json"},
		{"pi", "PI_CODING_AGENT_DIR", "mcp.json"},
		{"cline", "CLINE_DATA_DIR", "settings/cline_mcp_settings.json"},
		{"cline", "CLINE_DIR", "data/settings/cline_mcp_settings.json"},
		{"cline", "CLINE_MCP_SETTINGS_PATH", ""},
	}
	for _, tc := range cases {
		t.Run(tc.variable, func(t *testing.T) {
			initEnv(t)
			dir := t.TempDir()
			want := filepath.Join(dir, filepath.FromSlash(tc.rel))
			if tc.rel == "" {
				want = filepath.Join(dir, "custom.json")
				t.Setenv(tc.variable, want)
			} else {
				t.Setenv(tc.variable, dir)
			}

			code, _, stderr := writeArgs(t, "", "--client", tc.client)

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if _, err := os.Stat(want); err != nil {
				t.Errorf("not written to %s: %v", want, err)
			}
		})
	}
}

func TestMCPConfigHTTPShapePerClient(t *testing.T) {
	cases := map[string][]string{
		"gemini":  {`"type": "http"`, `"url"`},
		"copilot": {`"type": "http"`, `"tools"`},
		"cline":   {`"transport"`, `"type": "streamableHttp"`},
		"kiro":    {`"url"`},
		"pi":      {`"url"`},
	}
	for clientKind, wants := range cases {
		t.Run(clientKind, func(t *testing.T) {
			initEnv(t)
			var out, errBuf bytes.Buffer

			code := runCLI(context.Background(), []string{"mcp-config", "--client", clientKind, "--transport", "http", "--url", "https://bb.example/mcp"},
				cliIO{stdin: strings.NewReader(""), stdout: &out, stderr: &errBuf})

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, errBuf.String())
			}
			for _, want := range wants {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %s:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestInitWritesOpenCodeInTheInstalledMajorsLayout(t *testing.T) {
	cases := []struct {
		name, version string
		nested        bool
	}{
		{"1.x", "1.19.6", false},
		{"2.x", "opencode v2.7.0", true},
		{"version unreadable", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := initEnv(t)
			fakeAgents(t, false)
			bin := os.Getenv("PATH")
			script := "#!/bin/sh\necho '" + tc.version + "'\n"
			if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte(script), 0o700); err != nil { //nolint:gosec // the stand-in must be executable
				t.Fatal(err)
			}
			config := filepath.Join(home, ".config", "opencode", "opencode.json")
			existing := `{"mcp":{"mine":{"type":"local","command":["x"]}}}`
			if tc.nested {
				existing = `{"mcp":{"agbr-kit":{"type":"local"},"servers":{"mine":{"type":"local","command":["x"]}}}}`
			}
			if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(config, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}

			code, _, stderr := writeArgs(t, "", "--client", "opencode")

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			raw, err := os.ReadFile(config)
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				MCP map[string]map[string]any `json:"mcp"`
			}
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
			servers := parsed.MCP
			if tc.nested {
				if _, stale := parsed.MCP["agbr-kit"]; stale {
					t.Errorf("1.x entry left behind:\n%s", raw)
				}
				servers = map[string]map[string]any{}
				for name, entry := range parsed.MCP["servers"] {
					servers[name], _ = entry.(map[string]any)
				}
			}
			if servers["agbr-kit"]["command"] == nil || servers["mine"]["command"] == nil {
				t.Errorf("expected agbr-kit beside the user's server:\n%s", raw)
			}
		})
	}
}

// fakeAgents puts stand-in agent binaries alone on PATH and marks stdin as a terminal.
func fakeAgents(t *testing.T, interactive bool, binaries ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("stand-in binaries are POSIX scripts")
	}
	dir := t.TempDir()
	for _, name := range binaries {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // the stand-in must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	previous := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return interactive }
	t.Cleanup(func() { stdinIsTerminal = previous })
}

// configured reports which of the global configs exist.
func configured(home string) string {
	var found []string
	for _, c := range []struct{ name, rel string }{
		{"claude", ".claude.json"}, {"codex", ".codex/config.toml"}, {"gemini", ".gemini/settings.json"},
		{"cline", ".cline/data/settings/cline_mcp_settings.json"},
	} {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(c.rel))); err == nil {
			found = append(found, c.name)
		}
	}
	return strings.Join(found, ",")
}

func TestInitChoosesAgents(t *testing.T) {
	all := []string{"claude", "codex", "gemini"}
	cases := []struct {
		name        string
		interactive bool
		installed   []string
		stdin       string
		extra       []string
		wantCode    int
		want        string
		wantStderr  string
	}{
		{name: "picks by number", interactive: true, installed: all, stdin: "1,3\n", want: "claude,gemini"},
		{name: "picks all", interactive: true, installed: all, stdin: "all\n", want: "claude,codex,gemini"},
		{name: "only one installed", interactive: true, installed: []string{"codex"}, want: "codex"},
		{name: "none installed", interactive: true, want: "claude"},
		{name: "empty answer", interactive: true, installed: all, stdin: "\n", wantCode: exitUsage, wantStderr: "no agent selected"},
		{name: "number out of range", interactive: true, installed: all, stdin: "9\n", wantCode: exitUsage, wantStderr: "no agent selected"},
		{name: "closing the prompt cancels", interactive: true, installed: all, wantCode: exitUsage, wantStderr: "no agent selected"},
		{name: "not a terminal keeps the default", installed: all, want: "claude", wantStderr: "codex, gemini"},
		{name: "list flag", installed: all, extra: []string{"--client", "codex,gemini"}, want: "codex,gemini"},
		{name: "all flag", installed: all, extra: []string{"--client", "all"}, want: "claude,codex,gemini"},
		{name: "all with nothing installed", extra: []string{"--client", "all"}, wantCode: exitUsage, wantStderr: "no agent"},
		{name: "unknown name in list", extra: []string{"--client", "codex,nope"}, wantCode: exitUsage, wantStderr: "nope"},
		{name: "one config path for two agents", extra: []string{"--client", "codex,gemini", "--config-path", "x.json"}, wantCode: exitUsage, wantStderr: "--config-path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := initEnv(t)
			fakeAgents(t, tc.interactive, tc.installed...)

			code, _, stderr := writeArgs(t, tc.stdin, tc.extra...)

			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d: %s", code, tc.wantCode, stderr)
			}
			if got := configured(home); got != tc.want {
				t.Errorf("configured %q, want %q", got, tc.want)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr misses %q: %s", tc.wantStderr, stderr)
			}
		})
	}
}

func TestInitAllInAWorkspaceSkipsAgentsWithoutProjectConfig(t *testing.T) {
	initEnv(t)
	fakeAgents(t, false, "claude", "cline")
	project := t.TempDir()
	t.Chdir(project)

	code, stdout, stderr := writeArgs(t, "", "--client", "all", "--scope", "workspace")

	if code != exitOK || !strings.Contains(stderr, "skipping cline") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	serverEntry(t, filepath.Join(project, ".mcp.json"))
	if strings.Count(stdout, "doctor --profile") != 1 {
		t.Errorf("doctor line should appear once:\n%s", stdout)
	}
}
