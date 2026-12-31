// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// claudeConfig seeds the global Claude config of an isolated home and returns its path.
func claudeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(initEnv(t), ".claude.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWritingKeepsKeyOrderAndLargeNumbers(t *testing.T) {
	path := claudeConfig(t, `{"zeta":1,"permission":{"npm *":"allow","* --force":"deny"},"big":9007199254740993,"mcpServers":{"zed-server":{},"a-server":{}}}`)

	code, _, stderr := writeArgs(t, "", "--client", "claude")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	got := readFile(t, path)
	last := -1
	for _, part := range []string{`"zeta"`, `"permission"`, `"npm *"`, `"* --force"`, `9007199254740993`, `"mcpServers"`, `"zed-server"`, `"a-server"`, `"agbr-kit"`} {
		at := strings.Index(got, part)
		if at <= last {
			t.Fatalf("%s moved or changed:\n%s", part, got)
		}
		last = at
	}
}

func TestWritingRefusesAFileItCannotMergeInto(t *testing.T) {
	cases := map[string]string{
		"null":                   `null`,
		"not an object":          `[1]`,
		"servers not an object":  `{"mcpServers":["mine"]}`,
		"comments":               "{\n  // mine\n}",
		"trailing second object": `{} {}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := claudeConfig(t, content)

			code, _, _ := writeArgs(t, "", "--client", "claude")

			if code == exitOK {
				t.Errorf("expected a failure:\n%s", readFile(t, path))
			}
			if got := readFile(t, path); got != content {
				t.Errorf("file changed to %s", got)
			}
		})
	}
}

func TestWritingNeverReplacesAnUnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks")
	}
	path := filepath.Join(initEnv(t), ".claude.json")
	// A symlink loop fails to read with something other than "not exist", even for root.
	if err := os.Symlink(path, path); err != nil {
		t.Fatal(err)
	}

	code, _, _ := writeArgs(t, "", "--client", "claude")

	if info, err := os.Lstat(path); code == exitOK || err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("unreadable config was replaced (exit %d)", code)
	}
}

func TestWritingThroughASymlinkKeepsTheLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks")
	}
	link := filepath.Join(initEnv(t), ".claude.json")
	dotfile := filepath.Join(t.TempDir(), "claude.json")
	if err := os.WriteFile(dotfile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dotfile, link); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := writeArgs(t, "", "--client", "claude")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("link replaced by a regular file")
	}
	if !strings.Contains(readFile(t, dotfile), "agbr-kit") {
		t.Errorf("linked file not updated")
	}
}

func TestUpsertCodexBlockReadsCommentedAndQuotedHeaders(t *testing.T) {
	block := "[mcp_servers.agbr-kit]\ncommand = \"npx\"\n"
	for name, header := range map[string]string{
		"comment": "[mcp_servers.agbr-kit] # browser",
		"quoted":  `[mcp_servers."agbr-kit"]`,
	} {
		t.Run(name, func(t *testing.T) {
			existing := header + "\ncommand = \"old\"\n\n[mcp_servers.mine] # my [server]\ncommand = \"x\"\n"

			got := upsertCodexTOMLBlock(existing, block)

			if strings.Contains(got, `"old"`) || strings.Count(got, "command = \"npx\"") != 1 {
				t.Errorf("old table not replaced:\n%s", got)
			}
			if !strings.Contains(got, "[mcp_servers.mine] # my [server]\ncommand = \"x\"") {
				t.Errorf("user's table lost:\n%s", got)
			}
		})
	}
}

func TestInitSkipsAnUnmergeableFileOnlyForAgentsItChose(t *testing.T) {
	cases := []struct {
		client   string
		wantCode int
		wantNote string
		codex    bool
	}{
		{client: "all", wantCode: exitOK, wantNote: "skipping gemini", codex: true},
		{client: "codex,gemini", wantCode: exitUsage, wantNote: "settings.json"},
	}
	for _, tc := range cases {
		t.Run(tc.client, func(t *testing.T) {
			home := initEnv(t)
			fakeAgents(t, false, "codex", "gemini")
			settings := filepath.Join(home, ".gemini", "settings.json")
			if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(settings, []byte("{ // mine\n}"), 0o600); err != nil {
				t.Fatal(err)
			}

			code, _, stderr := writeArgs(t, "", "--client", tc.client)

			if code != tc.wantCode || !strings.Contains(stderr, tc.wantNote) {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if _, err := os.Stat(filepath.Join(home, ".codex", "config.toml")); (err == nil) != tc.codex {
				t.Errorf("codex written = %v, want %v", err == nil, tc.codex)
			}
		})
	}
}

func TestInitWithAConfigPathKeepsTheClaudeDefault(t *testing.T) {
	initEnv(t)
	fakeAgents(t, true, "codex")
	path := filepath.Join(t.TempDir(), "x.json")

	code, _, stderr := writeArgs(t, "", "--config-path", path)

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	serverEntry(t, path)
}

func TestDevNullIsNotATerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if stdinIsTerminal(null) {
		t.Errorf("%s reported as a terminal", os.DevNull)
	}
}

func TestInitTeammateCommandUsesTheSameRoute(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"url":         {[]string{"--url", "wss://bb.example/v1/tunnel-ws"}, "init --url wss://bb.example/v1/tunnel-ws --client"},
		"custom port": {[]string{"--ssh", "ubuntu@vps", "--port", "9400"}, "init --ssh <user@host> --port 9400 --client"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			initEnv(t)
			t.Chdir(t.TempDir())
			args := append([]string{"--key-stdin", "--skip-check", "--scope", "workspace",
				"--profiles-file", filepath.Join(t.TempDir(), "p.json")}, tc.args...)

			code, stdout, stderr := runInitCLI(t, testKey(t)+"\n", args...)

			if code != exitOK || !strings.Contains(stdout, tc.want) {
				t.Fatalf("exit %d, missing %q:\n%s%s", code, tc.want, stdout, stderr)
			}
		})
	}
}
