// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
)

// enterProject changes into a fresh project directory with the given name.
func enterProject(t *testing.T, name string) string {
	t.Helper()
	project := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)
	return project
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func sshWasNotCalled(t *testing.T, argLog string) {
	t.Helper()
	if raw, err := os.ReadFile(argLog); err == nil {
		t.Errorf("a key was requested before the input was rejected: %s", raw)
	}
}

func TestInitRefusesAProfilesFileThatIsAlsoAnMCPConfig(t *testing.T) {
	initEnv(t)
	argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)
	enterProject(t, "app")

	code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check",
		"--client", "claude", "--scope", "workspace", "--write", "--profiles-file", ".mcp.json")

	if code != exitUsage {
		t.Fatalf("exit %d, want usage error: %s", code, stderr)
	}
	sshWasNotCalled(t, argLog)
}

func TestInitDoesNotEchoAKeyFoundInSSHErrors(t *testing.T) {
	for name, exit := range map[string]string{"ssh failed": "255", "remote failed": "1"} {
		t.Run(name, func(t *testing.T) {
			initEnv(t)
			key := testKey(t)
			fakeSSH(t, `echo 'trace: `+key+` done' >&2; exit `+exit)

			_, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check",
				"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

			if strings.Contains(stdout+stderr, key) {
				t.Fatalf("connect key was echoed from ssh stderr")
			}
			if !strings.Contains(stderr, "trace:") {
				t.Errorf("the ssh message was dropped: %s", stderr)
			}
		})
	}
}

func TestOpenCodeVersionProbeGetsNoConnectKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in opencode is a POSIX shell script")
	}
	initEnv(t)
	dir := t.TempDir()
	seen := filepath.Join(dir, "seen")
	script := "#!/bin/sh\nprintf '%s' \"$AGBR_KEY\" > '" + seen + "'\necho 2.1.0\n"
	if err := os.WriteFile(filepath.Join(dir, "opencode"), []byte(script), 0o700); err != nil { //nolint:gosec // the stand-in must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(client.EnvKey, testKey(t))

	if !openCodeNestsServers() {
		t.Fatal("version 2 not detected")
	}
	if got := readFile(t, seen); got != "" {
		t.Fatal("the version probe received the connect key")
	}
}

func TestWorkspaceWriteStaysInsideTheProject(t *testing.T) {
	const outsideContent = "model = \"mine\"\n"
	cases := map[string]func(t *testing.T, outside string){
		"linked file": func(t *testing.T, outside string) {
			symlink(t, outside, filepath.Join(".codex", "config.toml"))
		},
		"linked directory": func(t *testing.T, outside string) {
			symlink(t, filepath.Dir(outside), ".codex")
		},
	}
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			initEnv(t)
			argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)
			outside := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(outside, []byte(outsideContent), 0o600); err != nil {
				t.Fatal(err)
			}
			enterProject(t, "app")
			plant(t, outside)

			code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check",
				"--client", "codex", "--scope", "workspace", "--write",
				"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

			if code == exitOK {
				t.Fatalf("wrote through a link leaving the project: %s", stderr)
			}
			if got := readFile(t, outside); got != outsideContent {
				t.Fatalf("outside file changed:\n%s", got)
			}
			sshWasNotCalled(t, argLog)
		})
	}
}

func TestWritingRefusesADanglingSymlink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "config.json")
	symlink(t, filepath.Join(t.TempDir(), "missing", "real.json"), link)

	err := writeMergedConfig("claude", link, `{"mcpServers":{"agbr-kit":{}}}`)

	if err == nil {
		t.Fatal("expected an error")
	}
	if info, statErr := os.Lstat(link); statErr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file")
	}
}

func TestUpsertCodexKeepsLookalikeTablesAndStrings(t *testing.T) {
	const block = "[mcp_servers.agbr-kit]\ncommand = \"new\"\n"
	cases := map[string]string{
		"a server whose quoted name looks like our env table": "[mcp_servers.\"agbr-kit.env\"]\ncommand = \"other\"\n",
		"our header inside a multiline string": "[profiles.a]\nnote = \"\"\"\n[mcp_servers.agbr-kit]\n" +
			"keep me\n\"\"\"\nafter = 1\n",
		"our header inside a literal multiline string": "[profiles.a]\nnote = '''\n[mcp_servers.agbr-kit]\nkeep me\n'''\n",
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			got := upsertCodexTOMLBlock(existing, block)
			if !strings.HasPrefix(got, strings.TrimRight(existing, "\n")) {
				t.Fatalf("existing content changed:\n%s", got)
			}
			if !strings.HasSuffix(got, block) {
				t.Fatalf("block not appended:\n%s", got)
			}
		})
	}
}

func TestUpsertCodexReplacesOurTableHoldingAMultilineArray(t *testing.T) {
	existing := "[mcp_servers.agbr-kit]\nargs = [\n  [\"a\"],\n  [\"b\"]\n]\n\n[other]\nx = 1\n"

	got := upsertCodexTOMLBlock(existing, "[mcp_servers.agbr-kit]\ncommand = \"new\"\n")

	if want := "[mcp_servers.agbr-kit]\ncommand = \"new\"\n\n[other]\nx = 1\n"; got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestCodexMergeRefusesDefinitionsItCannotReplace(t *testing.T) {
	cases := map[string]string{
		"dotted key at the top":   "mcp_servers.agbr-kit.command = \"x\"\n",
		"dotted key in the table": "[mcp_servers]\nagbr-kit = { command = \"x\" }\n",
		"inline table":            "mcp_servers = { agbr-kit = { command = \"x\" } }\n",
		"unterminated string":     "note = \"\"\"\nopen\n",
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writeMergedConfig("codex", path, "[mcp_servers.agbr-kit]\ncommand = \"new\"\n"); err == nil {
				t.Fatalf("merged into:\n%s", readFile(t, path))
			}
			if got := readFile(t, path); got != existing {
				t.Fatalf("file changed:\n%s", got)
			}
		})
	}
}

func TestInitPrintsCommandsThatAreSafeToPaste(t *testing.T) {
	t.Run("directory name becomes a plain profile name", func(t *testing.T) {
		initEnv(t)
		enterProject(t, "dự án & thử")
		profiles := filepath.Join(t.TempDir(), "profiles.json")

		code, stdout, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
			"--profiles-file", profiles, "--scope", "workspace")

		if code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		savedProfile(t, profiles, "dự-án-thử")
		if !strings.Contains(stdout, "--profile dự-án-thử") {
			t.Errorf("unexpected commands:\n%s", stdout)
		}
	})
	t.Run("a chosen profile name is quoted", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX quoting")
		}
		initEnv(t)

		code, stdout, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
			"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"), "--profile", "a b;c")

		if code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if !strings.Contains(stdout, "--profile 'a b;c'") {
			t.Errorf("profile not quoted:\n%s", stdout)
		}
	})
}

func TestInitFindsTheKeyAfterBracesPrintedByTheShell(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	fakeSSH(t, `echo '{}'; echo 'motd {'; echo '{"connectKey":"`+key+`"}'`)
	profiles := filepath.Join(t.TempDir(), "profiles.json")

	code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	if code != exitOK || savedProfile(t, profiles, "prod").ConnectKey != key {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestInitSaysHowToRevokeAKeyItCouldNotSave(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	// The destination turns into a directory while the key is being created, so saving fails.
	fakeSSH(t, `mkdir '`+profiles+`'; echo '{"connectKey":"`+key+`"}'`)

	code, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--profiles-file", profiles)

	kid := strings.Split(key, "_")[2]
	if code == exitOK || !strings.Contains(stderr, "agbr keys revoke "+kid) {
		t.Fatalf("exit %d, no revoke hint: %s", code, stderr)
	}
	if strings.Contains(stdout+stderr, key) {
		t.Fatalf("connect key was printed")
	}
}

func TestInitRejectsABadPortBeforeCreatingAKey(t *testing.T) {
	for _, port := range []string{"65536", "-1"} {
		initEnv(t)
		argLog := fakeSSH(t, `echo '{"connectKey":"`+testKey(t)+`"}'`)
		profiles := filepath.Join(t.TempDir(), "profiles.json")

		code, _, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--port", port, "--profiles-file", profiles)

		if code != exitUsage {
			t.Fatalf("port %s: exit %d: %s", port, code, stderr)
		}
		sshWasNotCalled(t, argLog)
		if _, err := os.Stat(profiles); err == nil {
			t.Errorf("port %s: profile was saved", port)
		}
	}
}

func TestInitNamesAProjectOnlyAgentProfileAfterTheDirectory(t *testing.T) {
	initEnv(t)
	enterProject(t, "shop")
	profiles := filepath.Join(t.TempDir(), "profiles.json")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
		"--profiles-file", profiles, "--client", "vscode", "--write")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	savedProfile(t, profiles, "shop")
}

func TestInitPointsTheAgentAtACustomProfilesFile(t *testing.T) {
	home := initEnv(t)
	profiles := filepath.Join(t.TempDir(), "mine.json")

	code, stdout, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
		"--profiles-file", profiles, "--client", "claude", "--write")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	args, _ := serverEntry(t, filepath.Join(home, ".claude.json"))["args"].([]any)
	at := slices.Index(args, any("--profiles-file"))
	if at < 0 || at+1 >= len(args) || args[at+1] != profiles {
		t.Errorf("MCP entry does not use the custom file: %v", args)
	}
	if !strings.Contains(stdout, "--profiles-file ") {
		t.Errorf("doctor command does not use the custom file:\n%s", stdout)
	}
}

func TestInitKeepsAPersonalProfilesPathOutOfProjectFiles(t *testing.T) {
	initEnv(t)
	project := enterProject(t, "app")
	profiles := filepath.Join(t.TempDir(), "mine.json")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
		"--profiles-file", profiles, "--client", "claude", "--scope", "workspace", "--write")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(readFile(t, filepath.Join(project, ".mcp.json")), profiles) {
		t.Error("the project file holds a personal path")
	}
	if !strings.Contains(stderr, client.EnvProfilesFile) {
		t.Errorf("no note about %s: %s", client.EnvProfilesFile, stderr)
	}
}

func TestInitExpandsTheProfilesPathOnce(t *testing.T) {
	home := initEnv(t)
	project := enterProject(t, "app")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
		"--profiles-file", "~/.profiles/demo.json")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	savedProfile(t, filepath.Join(home, ".profiles", "demo.json"), "prod")
	if _, err := os.Stat(filepath.Join(project, "~")); err == nil {
		t.Error("the key was saved under a directory named ~ in the project")
	}
}

func TestProfilesFileVariableExpandsHomeLikeTheFlag(t *testing.T) {
	home := initEnv(t)
	project := enterProject(t, "app")
	t.Setenv(client.EnvProfilesFile, "~/.profiles/team.json")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check")

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	savedProfile(t, filepath.Join(home, ".profiles", "team.json"), "prod")
	if _, err := os.Stat(filepath.Join(project, "~")); err == nil {
		t.Error("the key was saved under a directory named ~ in the project")
	}
}

func TestInitDoesNotEchoAKeyFromTheTunnelErrors(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	// The second ssh call is the tunnel; its stderr repeats the key.
	fakeSSH(t, `case "$*" in *"keys create"*) echo '{"connectKey":"`+key+`"}';; *) echo 'trace Bearer `+key+`' >&2; exit 255;; esac`)

	code, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps",
		"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

	if code == exitOK {
		t.Fatalf("expected a failed check")
	}
	if strings.Contains(stdout+stderr, key) {
		t.Fatalf("connect key was echoed")
	}
}

func TestInitNamesAKeyCreatedBeforeSSHFailed(t *testing.T) {
	initEnv(t)
	key := testKey(t)
	fakeSSH(t, `echo '{"connectKey":"`+key+`"}'; exit 255`)

	code, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check",
		"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

	if code == exitOK || !strings.Contains(stderr, "agbr keys revoke "+strings.Split(key, "_")[2]) {
		t.Fatalf("exit %d, no revoke hint: %s", code, stderr)
	}
	if !strings.Contains(stderr, ".local/bin") {
		t.Errorf("the hint would not find agbr on the server: %s", stderr)
	}
	if strings.Contains(stdout+stderr, key) {
		t.Fatalf("connect key was printed")
	}
}

func TestRelativeConfigPathsCannotLeaveTheWorkingDirectory(t *testing.T) {
	const outsideContent = "{}"
	plant := func(t *testing.T, link string) string {
		t.Helper()
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, []byte(outsideContent), 0o600); err != nil {
			t.Fatal(err)
		}
		enterProject(t, "app")
		symlink(t, outside, link)
		return outside
	}
	t.Run("init --config-path", func(t *testing.T) {
		initEnv(t)
		outside := plant(t, ".mcp.json")

		code, _, _ := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
			"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"), "--config-path", ".mcp.json", "--write")

		if code == exitOK || readFile(t, outside) != outsideContent {
			t.Fatalf("wrote outside the project (exit %d)", code)
		}
	})
	t.Run("mcp-config vscode", func(t *testing.T) {
		initEnv(t)
		outside := plant(t, filepath.Join(".vscode", "mcp.json"))

		err := writeMergedConfig("vscode", filepath.Join(".vscode", "mcp.json"), `{"servers":{"agbr-kit":{}}}`)

		if err == nil || readFile(t, outside) != outsideContent {
			t.Fatalf("wrote outside the project: %v", err)
		}
	})
	t.Run("a link planted while the key is created", func(t *testing.T) {
		initEnv(t)
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, []byte(outsideContent), 0o600); err != nil {
			t.Fatal(err)
		}
		enterProject(t, "app")
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need extra privileges on Windows")
		}
		fakeSSH(t, `ln -s '`+outside+`' .mcp.json; echo '{"connectKey":"`+testKey(t)+`"}'`)

		code, _, _ := runInitCLI(t, "", "--ssh", "ubuntu@vps", "--skip-check", "--scope", "workspace", "--write",
			"--client", "claude", "--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

		if code == exitOK || readFile(t, outside) != outsideContent {
			t.Fatalf("wrote outside the project (exit %d)", code)
		}
	})
}

func TestUpsertCodexReadsEscapedKeys(t *testing.T) {
	const block = "[mcp_servers.agbr-kit]\ncommand = \"new\"\n"
	for _, header := range []string{
		`[mcp_servers."agbr\u002Dkit"]`,
		`["mcp\u005Fservers".agbr-kit]`,
	} {
		got := upsertCodexTOMLBlock(header+"\ncommand = \"old\"\n", block)
		if got != block {
			t.Errorf("%s: table not replaced:\n%s", header, got)
		}
	}
	if err := codexConflict("mcp_servers.\"agbr\\u002Dkit\".command = \"x\"\n"); err == nil {
		t.Error("escaped dotted key not detected")
	}
}

func TestCodexAcceptsMultilineStringsEndingInExtraQuotes(t *testing.T) {
	for _, existing := range []string{
		"notify = [\"\"\"toast\"\"\"\"]\n",
		"notify = ['''toast''''']\n",
		"note = \"\"\"a \"b\"\"\"\"\"\n",
	} {
		if err := codexConflict(existing); err != nil {
			t.Errorf("%q: %v", existing, err)
		}
	}
}

func TestInitQuotesBackslashesAndSSHTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX quoting")
	}
	if got, want := shellArg(`my\profile`), `'my\profile'`; got != want {
		t.Errorf("got %s", got)
	}
	initEnv(t)
	fakeSSH(t, `exit 255`)

	_, _, stderr := runInitCLI(t, "", "--ssh", "a b", "--skip-check",
		"--profiles-file", filepath.Join(t.TempDir(), "profiles.json"))

	if !strings.Contains(stderr, "`ssh 'a b'`") {
		t.Errorf("target not quoted: %s", stderr)
	}
}

func TestInitAsksForOneProfileWhenScopesAreMixed(t *testing.T) {
	initEnv(t)
	enterProject(t, "shop")
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	args := []string{"--ssh", "ubuntu@vps", "--key-stdin", "--skip-check", "--profiles-file", profiles,
		"--client", "vscode,claude", "--write"}

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", args...)

	if code != exitUsage || !strings.Contains(stderr, "--profile") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if code, _, stderr := runInitCLI(t, testKey(t)+"\n", append(args, "--profile", "team")...); code != exitOK {
		t.Fatalf("exit %d with --profile: %s", code, stderr)
	}
}

func TestDefaultConfigPathsFollowCurrentAgents(t *testing.T) {
	initEnv(t)
	if got, want := defaultClientConfigHint("antigravity"), "~/.gemini/config/mcp_config.json"; got != want {
		t.Errorf("antigravity: %s", got)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got, want := defaultClientConfigHint("opencode"), filepath.Join(xdg, "opencode", "opencode.json"); got != want {
		t.Errorf("opencode: %s", got)
	}
}
