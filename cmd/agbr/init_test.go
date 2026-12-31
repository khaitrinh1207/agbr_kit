// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// initEnv isolates HOME and the key sources so a test never touches the developer's own config.
func initEnv(t *testing.T) (home string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "PI_CODING_AGENT_DIR", "CLINE_MCP_SETTINGS_PATH", "CLINE_DATA_DIR", "CLINE_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(name, "")
	}
	t.Setenv(client.EnvKey, "")
	t.Setenv(client.EnvSSHBin, "")
	return home
}

func testKey(t *testing.T) string {
	t.Helper()
	raw, _, err := auth.GenerateKey("dev", "dev")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fakeSSH installs a stand-in ssh binary that logs its arguments and runs body.
func fakeSSH(t *testing.T, body string) (argLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("stand-in ssh is a POSIX shell script")
	}
	dir := t.TempDir()
	argLog = filepath.Join(dir, "args.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + argLog + "'\n" + body + "\n"
	bin := filepath.Join(dir, "ssh")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // the stand-in must be executable
		t.Fatal(err)
	}
	t.Setenv(client.EnvSSHBin, bin)
	return argLog
}

func runInitCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), append([]string{"init"}, args...), cliIO{
		stdin: strings.NewReader(stdin), stdout: &out, stderr: &errBuf,
	})
	return code, out.String(), errBuf.String()
}

func savedProfile(t *testing.T, path, name string) client.Profile {
	t.Helper()
	pf, err := client.LoadProfiles(path)
	if err != nil {
		t.Fatalf("load profiles: %v", err)
	}
	prof, ok := pf.Profiles[name]
	if !ok {
		t.Fatalf("profile %q not saved", name)
	}
	return prof
}

func TestInitFetchesConnectKeyOverSSHWithoutPrintingIt(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	argLog := fakeSSH(t, `echo '{"connectKey":"`+key+`"}'`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")

	code, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got := savedProfile(t, profiles, "prod").ConnectKey; got != key {
		t.Fatalf("profile does not hold the fetched key")
	}
	if strings.Contains(stdout+stderr, key) {
		t.Fatalf("connect key was printed")
	}
	logged, err := os.ReadFile(argLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BatchMode=yes", "-- ubuntu@vps", "agbr keys create --json --label init-"} {
		if !strings.Contains(string(logged), want) {
			t.Errorf("ssh args miss %q: %s", want, logged)
		}
	}
}

func TestInitAsksForTheKeyWhenSSHCannotCreateOne(t *testing.T) {
	cases := map[string]string{
		"remote command fails": `echo 'agbr: command not found' >&2; exit 127`,
		"reply is not JSON":    `echo 'hello'`,
		"reply has no key":     `echo '{}'`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			initEnv(t)
			fakeSSH(t, body)
			key := testKey(t)
			profiles := filepath.Join(t.TempDir(), "profiles.json")

			code, _, stderr := runInitCLI(t, key+"\n", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if !strings.Contains(stderr, "could not create a key over SSH") {
				t.Errorf("reason not reported: %s", stderr)
			}
			if savedProfile(t, profiles, "prod").ConnectKey != key {
				t.Errorf("typed key not saved")
			}
		})
	}
}

func TestInitReusesTheSavedKeyForTheSameTargetUnlessNewKeyIsAsked(t *testing.T) {
	initEnv(t)
	argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	sshCalls := func() int {
		raw, err := os.ReadFile(argLog)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(raw), "keys create")
	}
	run := func(extra ...string) {
		args := append([]string{"--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles}, extra...)
		if code, _, stderr := runInitCLI(t, "", args...); code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
	}

	run()
	run("--client", "codex")
	if got := sshCalls(); got != 1 {
		t.Fatalf("second run minted another key: %d ssh calls", got)
	}
	run("--new-key")
	if got := sshCalls(); got != 2 {
		t.Fatalf("--new-key did not mint: %d ssh calls", got)
	}
}

func TestInitWorkspaceScopeWritesProjectConfigWithoutSecrets(t *testing.T) {
	cases := map[string]string{
		"claude":      ".mcp.json",
		"cursor":      ".cursor/mcp.json",
		"codex":       ".codex/config.toml",
		"agy":         ".agents/mcp_config.json",
		"antigravity": ".agents/mcp_config.json",
		"opencode":    "opencode.json",
		"vscode":      ".vscode/mcp.json",
		"gemini":      ".gemini/settings.json",
		"copilot":     ".mcp.json",
		"kiro":        ".kiro/settings/mcp.json",
		"pi":          ".pi/mcp.json",
	}
	for clientKind, rel := range cases {
		t.Run(clientKind, func(t *testing.T) {
			initEnv(t)
			key := testKey(t)
			project := filepath.Join(t.TempDir(), "my-project")
			if err := os.MkdirAll(project, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Chdir(project)
			profiles := filepath.Join(t.TempDir(), "profiles.json")

			code, _, stderr := runInitCLI(t, key+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
				"--profiles-file", profiles, "--client", clientKind, "--scope", "workspace", "--write")

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			raw, err := os.ReadFile(filepath.Join(project, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("project config: %v", err)
			}
			for _, want := range []string{"@agbr-kit/mcp", "my-project"} {
				if !strings.Contains(string(raw), want) {
					t.Errorf("%s misses %q:\n%s", rel, want, raw)
				}
			}
			if strings.Contains(string(raw), key) {
				t.Errorf("connect key leaked into the project file")
			}
			if savedProfile(t, profiles, "my-project").ConnectKey != key {
				t.Errorf("workspace profile does not hold the key")
			}
		})
	}
}

func TestInitRejectsUnsupportedScope(t *testing.T) {
	cases := [][]string{
		{"--scope", "team"},
		{"--client", "windsurf", "--scope", "workspace"},
		{"--client", "cline", "--scope", "workspace"},
		{"--client", "claude-desktop", "--scope", "workspace"},
		{"--client", "vscode", "--scope", "global"},
	}
	for _, extra := range cases {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			initEnv(t)
			profiles := filepath.Join(t.TempDir(), "profiles.json")
			args := append([]string{"--ssh", "ubuntu@vps", "--key-stdin", "--skip-check", "--profiles-file", profiles}, extra...)

			code, _, stderr := runInitCLI(t, testKey(t)+"\n", args...)

			if code != exitUsage || !strings.Contains(stderr, "scope") {
				t.Fatalf("expected a scope usage error, got %d: %s", code, stderr)
			}
			if _, err := os.Stat(profiles); !os.IsNotExist(err) {
				t.Errorf("rejected run saved a profile")
			}
		})
	}
}

func TestInitGlobalScopeWritesWhereTheAgentReads(t *testing.T) {
	cases := []struct {
		name, client string
		claudeDir    bool
		rel          string
	}{
		{name: "claude default", client: "claude", rel: ".claude.json"},
		{name: "claude with CLAUDE_CONFIG_DIR", client: "claude", claudeDir: true, rel: ".claude.json"},
		{name: "agy", client: "agy", rel: ".gemini/config/mcp_config.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := initEnv(t)
			if tc.claudeDir {
				base = t.TempDir()
				t.Setenv("CLAUDE_CONFIG_DIR", base)
			}
			profiles := filepath.Join(t.TempDir(), "profiles.json")

			code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
				"--profiles-file", profiles, "--client", tc.client, "--scope", "global", "--write")

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			raw, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(tc.rel)))
			if err != nil {
				t.Fatalf("config not written: %v", err)
			}
			var parsed struct {
				Servers map[string]any `json:"mcpServers"`
			}
			if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Servers["agbr-kit"] == nil {
				t.Fatalf("agbr-kit entry missing: %v\n%s", err, raw)
			}
		})
	}
}

func TestStdioLauncherAvoidsTheEphemeralNpxCache(t *testing.T) {
	cached := "/home/u/.npm/_npx/abc123/node_modules/@agbr-kit/linux-x64/bin/agbr"
	installed := "/home/u/.local/bin/agbr"
	cases := []struct {
		name, exe, scope, goos, wantCmd string
		wantArgs                        []string
	}{
		{"npx cache", cached, "global", "linux", "npx", []string{"-y", "-q", "@agbr-kit/mcp", "mcp"}},
		{"npx cache on windows", `C:\Users\u\AppData\Local\npm-cache\_npx\abc\agbr.exe`, "global", "windows", "cmd", []string{"/c", "npx", "-y", "-q", "@agbr-kit/mcp", "mcp"}},
		{"installed binary", installed, "global", "linux", installed, []string{"mcp"}},
		{"workspace file stays portable", installed, "workspace", "linux", "npx", []string{"-y", "-q", "@agbr-kit/mcp", "mcp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd, args, _ := stdioLauncher(tc.exe, tc.scope, tc.goos)
			if cmd != tc.wantCmd || !slices.Equal(args, tc.wantArgs) {
				t.Errorf("got %s %v, want %s %v", cmd, args, tc.wantCmd, tc.wantArgs)
			}
		})
	}
}

func TestUpsertCodexBlockReplacesOnlyItsOwnAndEnvTables(t *testing.T) {
	main := "[mcp_servers.agbr-kit]\ncommand = \"npx\"\n"
	env := "[mcp_servers.agbr-kit.env]\nNPM_CONFIG_LOGLEVEL = \"error\"\n"
	tool := "[mcp_servers.agbr-kit.tools.browser_execute]\napproval_mode = \"approve\"\n"
	other := "[mcp_servers.other]\ncommand = \"x\"\n"
	profile := "[profiles.p]\nmodel = \"m\"\n"
	cases := map[string]string{
		"env right after":   other + "\n" + main + "\n" + env + "\n" + profile,
		"tools before env":  main + "\n" + tool + "\n" + env + "\n" + other + "\n" + profile,
		"env before header": env + "\n" + other + "\n" + main + "\n" + tool + "\n" + profile,
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			got := upsertCodexTOMLBlock(existing, main+"\n"+env)

			want := []string{"[mcp_servers.agbr-kit]", "[mcp_servers.agbr-kit.env]", "[mcp_servers.other]", "[profiles.p]"}
			if strings.Contains(existing, tool) {
				want = append(want, "approval_mode = \"approve\"")
			}
			for _, part := range want {
				if n := strings.Count(got, part); n != 1 {
					t.Errorf("%s appears %d times:\n%s", part, n, got)
				}
			}
		})
	}
}

func TestWaitForNewKeyRetriesUntilTheGatewayHasLoadedIt(t *testing.T) {
	unknownKey := protocol.NewError(protocol.ErrorParams{Code: protocol.CodeKeyInvalid, Message: "unknown key"})
	calls := 0
	err := waitForNewKey(context.Background(), func() error {
		calls++
		if calls < 3 {
			return fmt.Errorf("connection check failed: %w", unknownKey)
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("got err=%v after %d calls", err, calls)
	}

	calls = 0
	other := errors.New("connection refused")
	if err := waitForNewKey(context.Background(), func() error { calls++; return other }); !errors.Is(err, other) || calls != 1 {
		t.Fatalf("other errors must not retry: err=%v calls=%d", err, calls)
	}
}

func TestInitStopsInsteadOfAskingWhenSSHItselfFails(t *testing.T) {
	initEnv(t)
	fakeSSH(t, `echo 'Permission denied (publickey).' >&2; exit 255`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	if code != exitRuntime || strings.Contains(stderr, "Enter agbr-kit connect key") {
		t.Fatalf("expected a stop without a prompt, got %d: %s", code, stderr)
	}
	for _, want := range []string{"Permission denied", "ssh ubuntu@vps"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("missing %q: %s", want, stderr)
		}
	}
}

func TestInitReadsTheReplyAfterShellStartupOutput(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	fakeSSH(t, `printf 'Welcome to vps\n{"connectKey":"`+key+`"}\n'`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")

	code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	if code != exitOK || savedProfile(t, profiles, "prod").ConnectKey != key {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestInitPassesSSHOptionsFromTheEnvironment(t *testing.T) {
	initEnv(t)
	t.Setenv(client.EnvSSHOpts, "ProxyJump=bastion")
	argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)

	code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", filepath.Join(t.TempDir(), "p.json"))

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	logged, err := os.ReadFile(argLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "-o ProxyJump=bastion") {
		t.Errorf("AGBR_SSH_OPTS not passed: %s", logged)
	}
}

func TestInitMintsNothingWhenProfilesCannotBeRead(t *testing.T) {
	initEnv(t)
	argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	if err := os.WriteFile(profiles, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	if code != exitRuntime {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if _, err := os.Stat(argLog); !os.IsNotExist(err) {
		t.Errorf("a key was requested before the profiles file was checked")
	}
}

func TestInitWorkspaceDoesNotTakeOverASameNamedProfile(t *testing.T) {
	initEnv(t)
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	runIn := func(target string, extra ...string) (int, string) {
		project := filepath.Join(t.TempDir(), "api")
		if err := os.MkdirAll(project, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(project)
		args := append([]string{"--ssh", target, "--key-stdin", "--skip-check", "--profiles-file", profiles, "--scope", "workspace"}, extra...)
		code, _, stderr := runInitCLI(t, testKey(t)+"\n", args...)
		return code, stderr
	}

	if code, stderr := runIn("ubuntu@first"); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	code, stderr := runIn("ubuntu@second")
	if code != exitUsage || !strings.Contains(stderr, "--profile") {
		t.Fatalf("expected a request for --profile, got %d: %s", code, stderr)
	}
	if got := savedProfile(t, profiles, "api").SSHTarget; got != "ubuntu@first" {
		t.Errorf("first profile now points at %s", got)
	}
	if code, stderr := runIn("ubuntu@second", "--profile", "api-two"); code != exitOK {
		t.Fatalf("explicit profile failed (%d): %s", code, stderr)
	}
}

func TestInitRejectsNewKeyWhenNoKeyWouldBeCreated(t *testing.T) {
	cases := [][]string{
		{"--ssh", "local"},
		{"--url", "wss://browser.example.com/v1/tunnel-ws"},
		{"--ssh", "ubuntu@vps", "--key-stdin"},
	}
	for _, extra := range cases {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			initEnv(t)
			args := append([]string{"--new-key", "--skip-check", "--profiles-file", filepath.Join(t.TempDir(), "p.json")}, extra...)

			code, _, stderr := runInitCLI(t, testKey(t)+"\n", args...)

			if code != exitUsage || !strings.Contains(stderr, "--new-key") {
				t.Fatalf("got %d: %s", code, stderr)
			}
		})
	}
}

func TestInitSaysHowToCheckTheProfileAndHowTeammatesJoin(t *testing.T) {
	initEnv(t)
	project := filepath.Join(t.TempDir(), "shop")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)

	code, stdout, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
		"--profiles-file", filepath.Join(t.TempDir(), "p.json"), "--scope", "workspace", "--write")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"doctor --profile shop", "--scope workspace --profile shop"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q:\n%s", want, stdout)
		}
	}
}
