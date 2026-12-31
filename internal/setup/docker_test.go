// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func resetSetupTestHooks(t *testing.T) {
	t.Helper()
	origDocker := defaultDocker
	origIsRoot := checkIsRoot
	origUID := getCurrentUID
	origLegacy := legacyRootStateDir
	origHome := userHomeDir
	origAccess := checkStateDirAccess
	origOwner := lookupFileOwnerUID
	t.Cleanup(func() {
		defaultDocker = origDocker
		checkIsRoot = origIsRoot
		getCurrentUID = origUID
		legacyRootStateDir = origLegacy
		userHomeDir = origHome
		checkStateDirAccess = origAccess
		lookupFileOwnerUID = origOwner
	})
}

func TestPosixShellQuoteAndBuildSGDockerCommand(t *testing.T) {
	cases := []struct {
		name    string
		arg     string
		want    string
		wantErr bool
	}{
		{name: "simple", arg: "info", want: "'info'"},
		{name: "empty", arg: "", want: "''"},
		{name: "spaces", arg: "/my path/docker-compose.yml", want: "'/my path/docker-compose.yml'"},
		{name: "single quote", arg: "it's", want: `'it'\''s'`},
		{name: "command substitution", arg: "$(rm -rf /)", want: "'$(rm -rf /)'"},
		{name: "backticks and dollar", arg: "`id` $USER; ls", want: "'`id` $USER; ls'"},
		{name: "compose template", arg: `{{index .Config.Labels "com.docker.compose.project.working_dir"}}`, want: `'{{index .Config.Labels "com.docker.compose.project.working_dir"}}'`},
		{name: "newline", arg: "a\nb", want: "'a\nb'"},
		{name: "nul byte rejected", arg: "foo\x00bar", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := posixShellQuote(tc.arg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.arg, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("posixShellQuote(%q) = %q, want %q", tc.arg, got, tc.want)
			}
		})
	}

	cmd, err := buildSGDockerCommand([]string{"compose", "-f", "/tmp/my dir/docker-compose.yml", "up", "-d"})
	if err != nil {
		t.Fatalf("buildSGDockerCommand failed: %v", err)
	}
	wantCmd := "exec 'docker' 'compose' '-f' '/tmp/my dir/docker-compose.yml' 'up' '-d'"
	if cmd != wantCmd {
		t.Fatalf("buildSGDockerCommand = %q, want %q", cmd, wantCmd)
	}

	if _, err := buildSGDockerCommand([]string{"info", "bad\x00arg"}); err == nil {
		t.Fatal("expected buildSGDockerCommand to reject NUL byte")
	}
}

func TestIsUserInDockerGroup(t *testing.T) {
	sample := strings.Join([]string{
		"# comment line",
		"root:x:0:",
		"docker2:x:997:alice",
		"docker:x:998:bob, alice ,carol",
		"staff:x:20:dave",
		"malformed:line",
	}, "\n")

	if !isUserInDockerGroup(sample, "alice", "1000") {
		t.Fatal("expected alice to match docker group")
	}
	if !isUserInDockerGroup(sample, "bob", "1000") {
		t.Fatal("expected bob to match docker group")
	}
	if !isUserInDockerGroup(sample, "carol", "1000") {
		t.Fatal("expected carol to match docker group")
	}
	if isUserInDockerGroup(sample, "al", "1000") {
		t.Fatal("substring 'al' must not match 'alice'")
	}
	if isUserInDockerGroup(sample, "dave", "20") {
		t.Fatal("dave should not be in docker group")
	}
	if !isUserInDockerGroup(sample, "primarymember", "998") {
		t.Fatal("primary GID 998 should match docker group")
	}
	if isUserInDockerGroup("docker:x:998:\n", "alice", "1000") {
		t.Fatal("empty member list must not match alice")
	}
	if isUserInDockerGroup(sample, "", "") {
		t.Fatal("empty user and primaryGID must return false")
	}
}

func TestParseRootlessSecurityOptions(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{raw: `["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]`, want: true},
		{raw: `["name=rootless,extra=1"]`, want: true},
		{raw: `["name=seccomp,profile=builtin","name=cgroupns"]`, want: false},
		{raw: `["name=notrootless"]`, want: false},
		{raw: `null`, want: false},
		{raw: ``, want: false},
		{raw: `not-json`, want: false},
	}
	for _, tc := range cases {
		if got := parseRootlessSecurityOptions(tc.raw); got != tc.want {
			t.Errorf("parseRootlessSecurityOptions(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestDockerRunnerDirectAndSGFallback(t *testing.T) {
	t.Run("direct docker succeeds without sg", func(t *testing.T) {
		var calls []string
		r := newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				return []byte("ok\n"), nil, nil
			},
			execStream: func(_ context.Context, spec dockerCmdSpec) error {
				calls = append(calls, "stream:"+spec.Name+" "+strings.Join(spec.Args, " "))
				return nil
			},
		})
		out, err := r.output(context.Background(), "ps", "-a")
		if err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("direct output failed: out=%q err=%v", out, err)
		}
		if err := r.stream(context.Background(), dockerStreamOptions{
			Dir:    "/tmp",
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
			Args:   []string{"compose", "ps"},
		}); err != nil {
			t.Fatalf("direct stream failed: %v", err)
		}
		// Only one initial `docker info` probe should have happened.
		if len(calls) != 3 || calls[0] != "docker info" || calls[1] != "docker ps -a" || calls[2] != "stream:docker compose ps" {
			t.Fatalf("unexpected calls: %#v", calls)
		}
	})

	t.Run("linux sg docker fallback used when user in /etc/group", func(t *testing.T) {
		var calls []string
		var streamedSpec dockerCmdSpec
		r := newDockerRunner(dockerDeps{
			goos:        "linux",
			isRoot:      func() bool { return false },
			currentUser: func() (string, string, error) { return "alice", "1000", nil },
			readGroup:   func() ([]byte, error) { return []byte("docker:x:998:alice\n"), nil },
			lookPath:    func(file string) (string, error) { return "/usr/bin/" + file, nil },
			execOutput: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if name == "docker" && len(args) > 0 && args[0] == "info" {
					return nil, []byte("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock"), errors.New("exit status 1")
				}
				if name == "sg" {
					return []byte("sg-ok\n"), nil, nil
				}
				return nil, nil, errors.New("unexpected command")
			},
			execStream: func(_ context.Context, spec dockerCmdSpec) error {
				streamedSpec = spec
				return nil
			},
		})

		out, err := r.output(context.Background(), "inspect", "--format", `{{index .Config.Labels "com.docker.compose.project.working_dir"}}`, "agbr-gateway")
		if err != nil || strings.TrimSpace(string(out)) != "sg-ok" {
			t.Fatalf("sg output failed: out=%q err=%v", out, err)
		}
		if err := r.stream(context.Background(), dockerStreamOptions{
			Dir:    "/home/alice/.agbr/server",
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
			Args:   []string{"compose", "-f", "/home/alice/.agbr/server/docker-compose.yml", "up", "-d"},
		}); err != nil {
			t.Fatalf("sg stream failed: %v", err)
		}
		if len(calls) != 3 {
			t.Fatalf("expected 3 output calls (direct probe, sg probe, sg inspect), got %#v", calls)
		}
		if calls[1] != "sg docker -c exec 'docker' 'info'" {
			t.Fatalf("unexpected sg probe call: %q", calls[1])
		}
		if streamedSpec.Name != "sg" || len(streamedSpec.Args) != 3 || streamedSpec.Args[0] != "docker" || streamedSpec.Args[1] != "-c" {
			t.Fatalf("unexpected streamed spec: %+v", streamedSpec)
		}
		wantShell := "exec 'docker' 'compose' '-f' '/home/alice/.agbr/server/docker-compose.yml' 'up' '-d'"
		if streamedSpec.Args[2] != wantShell {
			t.Fatalf("streamed sg command = %q, want %q", streamedSpec.Args[2], wantShell)
		}
	})

	t.Run("non-linux never invokes sg and returns actionable permission error", func(t *testing.T) {
		sgCalled := false
		r := newDockerRunner(dockerDeps{
			goos:        "darwin",
			isRoot:      func() bool { return false },
			currentUser: func() (string, string, error) { return "alice", "20", nil },
			readGroup:   func() ([]byte, error) { return []byte("docker:x:998:alice\n"), nil },
			lookPath:    func(file string) (string, error) { return "/usr/bin/" + file, nil },
			execOutput: func(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
				if name == "sg" {
					sgCalled = true
				}
				return nil, []byte("Got permission denied while trying to connect to the Docker daemon socket"), errors.New("exit status 1")
			},
		})
		_, err := r.output(context.Background(), "ps")
		if sgCalled {
			t.Fatal("sg must not be invoked on darwin")
		}
		if !errors.Is(err, errDockerPermissionDenied) {
			t.Fatalf("expected errDockerPermissionDenied, got %v", err)
		}
		if !strings.Contains(err.Error(), "usermod -aG docker") || !strings.Contains(err.Error(), "Rootless Docker") {
			t.Fatalf("expected actionable remediation in error, got: %v", err)
		}
	})

	t.Run("linux user not in docker group returns actionable error then works after resetMode", func(t *testing.T) {
		groupContent := "docker:x:998:bob\n"
		r := newDockerRunner(dockerDeps{
			goos:        "linux",
			isRoot:      func() bool { return false },
			currentUser: func() (string, string, error) { return "alice", "1000", nil },
			readGroup:   func() ([]byte, error) { return []byte(groupContent), nil },
			lookPath:    func(file string) (string, error) { return "/usr/bin/" + file, nil },
			execOutput: func(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
				if name == "docker" {
					return nil, []byte("connect: permission denied"), errors.New("exit status 1")
				}
				return []byte("ok\n"), nil, nil
			},
		})
		if err := r.checkComposeReady(context.Background()); !errors.Is(err, errDockerPermissionDenied) {
			t.Fatalf("expected errDockerPermissionDenied before group add, got %v", err)
		}

		// Simulate install-vps.sh adding alice to /etc/group and resetting runner cache.
		groupContent = "docker:x:998:bob,alice\n"
		r.resetMode()
		if err := r.checkComposeReady(context.Background()); err != nil {
			t.Fatalf("expected checkComposeReady to succeed via sg docker after resetMode, got %v", err)
		}
	})

	t.Run("fork/exec permission error is not misclassified as daemon socket permission", func(t *testing.T) {
		if isDockerPermissionDenied("permission denied", errors.New("fork/exec /usr/bin/docker: permission denied")) {
			t.Fatal("fork/exec permission error should not match daemon socket permission denied")
		}
	})

	t.Run("sg invalid password failure falls through to errDockerPermissionDenied", func(t *testing.T) {
		r := newDockerRunner(dockerDeps{
			goos:        "linux",
			isRoot:      func() bool { return false },
			currentUser: func() (string, string, error) { return "alice", "1000", nil },
			readGroup:   func() ([]byte, error) { return []byte("docker:x:998:alice\n"), nil },
			lookPath:    func(file string) (string, error) { return "/usr/bin/" + file, nil },
			execOutput: func(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
				if name == "docker" {
					return []byte("Client:\n Version: 29.7.2\n Plugins:\n  noise\n"),
						[]byte("permission denied while trying to connect to the docker API at unix:///var/run/docker.sock\n"),
						errors.New("exit status 1")
				}
				return nil, []byte("Password: Invalid password.\n"), errors.New("exit status 1")
			},
		})
		_, err := r.output(context.Background(), "ps")
		if !errors.Is(err, errDockerPermissionDenied) {
			t.Fatalf("expected errDockerPermissionDenied when sg rejects password, got %v", err)
		}
		if strings.Contains(err.Error(), "Plugins:") {
			t.Fatalf("stderr detail should not include verbose docker info stdout dump, got:\n%v", err)
		}
		if !strings.Contains(err.Error(), "docker API at unix:///var/run/docker.sock") {
			t.Fatalf("expected concise stderr permission detail, got:\n%v", err)
		}
	})

	t.Run("non-linux ensureDockerReady fails fast without running Linux install-vps.sh", func(t *testing.T) {
		resetSetupTestHooks(t)
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "darwin",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return nil, []byte("Cannot connect to the Docker daemon"), errors.New("exit status 1")
			},
		})
		var out, errOut bytes.Buffer
		err := ensureDockerReady(context.Background(), dockerReadyOptions{
			NoInstall: false,
			Stdout:    &out,
			Stderr:    &errOut,
		})
		if err == nil || !strings.Contains(err.Error(), "Docker Desktop") {
			t.Fatalf("expected non-Linux guidance without install-vps.sh, got err=%v out=%q", err, out.String())
		}
		if strings.Contains(out.String(), "install-vps.sh") {
			t.Fatalf("must not invoke Linux install-vps.sh on darwin, stdout=%q", out.String())
		}
	})

	t.Run("ensureDockerReady surfaces actionable permission error when --no-install-docker set", func(t *testing.T) {
		resetSetupTestHooks(t)
		defaultDocker = newDockerRunner(dockerDeps{
			goos:        "linux",
			isRoot:      func() bool { return false },
			currentUser: func() (string, string, error) { return "alice", "1000", nil },
			readGroup:   func() ([]byte, error) { return []byte("docker:x:998:\n"), nil },
			lookPath:    func(file string) (string, error) { return "/usr/bin/" + file, nil },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return nil, []byte("permission denied while trying to connect to the Docker daemon socket"), errors.New("exit status 1")
			},
		})
		err := ensureDockerReady(context.Background(), dockerReadyOptions{
			NoInstall: true,
			Stdout:    &bytes.Buffer{},
			Stderr:    &bytes.Buffer{},
		})
		if !errors.Is(err, errDockerPermissionDenied) {
			t.Fatalf("expected errDockerPermissionDenied with --no-install-docker, got %v", err)
		}
	})
}

func TestRenderStateDirGatewayUIDZeroRootlessAndDefault(t *testing.T) {
	sizing, err := ComputeAutoSizing(8192)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy zero-value GatewayUID (GatewayUIDSet: false) must still default to 1001.
	legacyDir := t.TempDir()
	if err := RenderStateDir(RenderOptions{
		StateDir:    legacyDir,
		GatewayPort: DefaultGatewayPort,
		Sizing:      sizing,
	}); err != nil {
		t.Fatalf("RenderStateDir legacy default failed: %v", err)
	}
	legacyEnv := readEnvFile(filepath.Join(legacyDir, ".env"))
	if legacyEnv["AGBR_GATEWAY_UID"] != "1001" {
		t.Fatalf("expected AGBR_GATEWAY_UID=1001 for zero-value RenderOptions, got %q", legacyEnv["AGBR_GATEWAY_UID"])
	}

	// Explicit GatewayUID: 0 with GatewayUIDSet: true (Rootless Docker) must render AGBR_GATEWAY_UID=0.
	rootlessDir := t.TempDir()
	if err := RenderStateDir(RenderOptions{
		StateDir:      rootlessDir,
		GatewayUID:    0,
		GatewayUIDSet: true,
		GatewayPort:   DefaultGatewayPort,
		Sizing:        sizing,
	}); err != nil {
		t.Fatalf("RenderStateDir rootless failed: %v", err)
	}
	rootlessEnv := readEnvFile(filepath.Join(rootlessDir, ".env"))
	if rootlessEnv["AGBR_GATEWAY_UID"] != "0" {
		t.Fatalf("expected AGBR_GATEWAY_UID=0 for Rootless Docker, got %q", rootlessEnv["AGBR_GATEWAY_UID"])
	}

	// Negative UID must be rejected.
	if err := RenderStateDir(RenderOptions{
		StateDir:      t.TempDir(),
		GatewayUID:    -1,
		GatewayUIDSet: true,
		GatewayPort:   DefaultGatewayPort,
		Sizing:        sizing,
	}); err == nil {
		t.Fatal("expected error for negative GatewayUID")
	}
}

func TestRunSetupRootlessRootSudoNoteAndCollisionGuard(t *testing.T) {
	t.Run("rootless docker sets AGBR_GATEWAY_UID=0", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case name == "docker" && joined == "info":
					return []byte("ok\n"), nil, nil
				case name == "docker" && joined == "compose version":
					return []byte("Docker Compose version v2.35.1\n"), nil, nil
				case name == "docker" && strings.HasPrefix(joined, "ps -a"):
					return []byte(""), nil, nil
				case name == "docker" && strings.HasPrefix(joined, "inspect"):
					return nil, []byte("Error: No such object: agbr-gateway"), errors.New("exit status 1")
				case name == "docker" && joined == "info --format {{json .SecurityOptions}}":
					return []byte(`["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]` + "\n"), nil, nil
				default:
					return nil, nil, errors.New("unexpected docker call: " + joined)
				}
			},
		})

		stateDir := t.TempDir()
		var out, errOut bytes.Buffer
		res, err := RunSetup(context.Background(), SetupOptions{
			Auto:             true,
			StateDir:         stateDir,
			HostRAMOverride:  8192,
			FreeDiskOverride: 20480,
			SkipDockerCheck:  false,
			SkipComposeUp:    true,
			Stdout:           &out,
			Stderr:           &errOut,
		})
		if err != nil {
			t.Fatalf("RunSetup rootless failed: %v", err)
		}
		if res.GatewayUID != 0 {
			t.Fatalf("expected res.GatewayUID=0 for rootless Docker, got %d", res.GatewayUID)
		}
		envMap := readEnvFile(filepath.Join(stateDir, ".env"))
		if envMap["AGBR_GATEWAY_UID"] != "0" {
			t.Fatalf("expected AGBR_GATEWAY_UID=0 in .env, got %q", envMap["AGBR_GATEWAY_UID"])
		}
		if !strings.Contains(out.String(), "Rootless Docker detected") {
			t.Fatalf("expected rootless notice in stdout, got:\n%s", out.String())
		}
	})

	t.Run("root with SUDO_USER keeps UID 1001 and prints non-blocking note", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return true }
		getCurrentUID = func() int { return 0 }
		t.Setenv("SUDO_USER", "alice")

		stateDir := t.TempDir()
		var out, errOut bytes.Buffer
		res, err := RunSetup(context.Background(), SetupOptions{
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
			t.Fatalf("RunSetup root failed: %v", err)
		}
		if res.GatewayUID != DefaultGatewayUID {
			t.Fatalf("expected DefaultGatewayUID (%d) for root, got %d", DefaultGatewayUID, res.GatewayUID)
		}
		if !strings.Contains(errOut.String(), "sudo is no longer required") {
			t.Fatalf("expected non-blocking sudo note on stderr, got: %q", errOut.String())
		}
	})

	t.Run("existing agbr-gateway from different dir fails fast before modifying target stateDir", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		legacyDir := filepath.Join(t.TempDir(), "legacy-root-state")
		legacyRootStateDir = legacyDir
		checkStateDirAccess = func(_ string, _ stateDirAccessMode) stateDirAccessStatus { return stateDirInaccessible }
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case joined == "info":
					return []byte("ok\n"), nil, nil
				case joined == "compose version":
					return []byte("v2\n"), nil, nil
				case strings.HasPrefix(joined, "ps -a"):
					return []byte(""), nil, nil
				case strings.HasPrefix(joined, "inspect"):
					return []byte(legacyDir + "\n"), nil, nil
				default:
					return nil, nil, errors.New("unexpected call: " + joined)
				}
			},
		})

		targetDir := filepath.Join(t.TempDir(), "user-server")
		var out, errOut bytes.Buffer
		_, err := RunSetup(context.Background(), SetupOptions{
			Auto:             true,
			StateDir:         targetDir,
			HostRAMOverride:  8192,
			FreeDiskOverride: 20480,
			SkipDockerCheck:  false,
			SkipComposeUp:    true,
			Stdout:           &out,
			Stderr:           &errOut,
		})
		if err == nil {
			t.Fatal("expected RunSetup to fail fast on existing agbr-gateway from different dir")
		}
		if !strings.Contains(err.Error(), "Option 2") || !strings.Contains(err.Error(), "keys.json") {
			t.Fatalf("expected migration guidance in collision error, got:\n%v", err)
		}
		if _, statErr := os.Stat(targetDir); !os.IsNotExist(statErr) {
			t.Fatalf("targetDir %s must not be created when failing fast on collision", targetDir)
		}
	})

	t.Run("root collision guard catches non-root UID 1001 stack", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return true }
		getCurrentUID = func() int { return 0 }
		userDir := filepath.Join(t.TempDir(), "deploy-server")
		lookupFileOwnerUID = func(path string) (int, bool) {
			if path == userDir {
				return DefaultGatewayUID, true
			}
			return 0, false
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return true },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(userDir + "\n"), nil, nil
			},
		})
		err := checkExistingGatewayCollision(context.Background(), filepath.Join(t.TempDir(), "root-server"))
		if err == nil || !strings.Contains(err.Error(), "without `sudo`") {
			t.Fatalf("expected non-root guidance for UID 1001 stack, got: %v", err)
		}
	})

	t.Run("non-root collision against deleted user dir does not falsely claim sudo install", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-legacy")
		deletedDir := filepath.Join(t.TempDir(), "deleted-user-stack")
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(deletedDir + "\n"), nil, nil
			},
		})
		err := checkExistingGatewayCollision(context.Background(), filepath.Join(t.TempDir(), "target"))
		if err == nil {
			t.Fatal("expected collision error")
		}
		if strings.Contains(err.Error(), "likely installed with `sudo`") {
			t.Fatalf("deleted user dir must not falsely claim sudo install, got:\n%v", err)
		}
		if !strings.Contains(err.Error(), "docker rm -f agbr-gateway agbr-browser") {
			t.Fatalf("deleted user dir must instruct docker rm -f instead of no-op destroy, got:\n%v", err)
		}
		if strings.Contains(err.Error(), "agbr destroy --state-dir") {
			t.Fatalf("deleted user dir must not suggest no-op agbr destroy, got:\n%v", err)
		}
	})

	t.Run("non-root collision against live custom dir with spaces quotes --state-dir path", func(t *testing.T) {
		resetSetupTestHooks(t)
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		lookupFileOwnerUID = func(_ string) (int, bool) { return 1000, true }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-legacy")

		spacedDir := filepath.Join(t.TempDir(), "my stack dir")
		if err := os.MkdirAll(spacedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(spacedDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(spacedDir + "\n"), nil, nil
			},
		})
		err := checkExistingGatewayCollision(context.Background(), filepath.Join(t.TempDir(), "target"))
		if err == nil {
			t.Fatal("expected collision error")
		}
		wantQuoted := "agbr destroy --state-dir '" + spacedDir + "'"
		if !strings.Contains(err.Error(), wantQuoted) {
			t.Fatalf("expected shell-quoted destroy command %q, got:\n%v", wantQuoted, err)
		}
	})
}

func TestResolveExistingStateDirPrecedenceAndDiscovery(t *testing.T) {
	ctx := context.Background()

	t.Run("explicit flag beats AGBR_STATE_DIR and default", func(t *testing.T) {
		resetSetupTestHooks(t)
		envDir := filepath.Join(t.TempDir(), "env-state")
		explicitDir := filepath.Join(t.TempDir(), "explicit-state")
		t.Setenv("AGBR_STATE_DIR", envDir)
		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Explicit: explicitDir,
			Mode:     accessReadCompose,
			Stderr:   &bytes.Buffer{},
		})
		if err != nil || got != explicitDir {
			t.Fatalf("got (%q, %v), want %q", got, err, explicitDir)
		}
	})

	t.Run("AGBR_STATE_DIR used strictly when explicit flag omitted", func(t *testing.T) {
		resetSetupTestHooks(t)
		envDir := filepath.Join(t.TempDir(), "env-state")
		t.Setenv("AGBR_STATE_DIR", envDir)
		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessReadCompose,
			Stderr: &bytes.Buffer{},
		})
		if err != nil || got != envDir {
			t.Fatalf("got (%q, %v), want %q", got, err, envDir)
		}
	})

	t.Run("relative --state-dir normalizes to absolute path for compose", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Explicit: filepath.Join(".", "rel-state"),
			Mode:     accessReadCompose,
			Stderr:   &bytes.Buffer{},
		})
		if err != nil {
			t.Fatalf("resolveExistingStateDir relative failed: %v", err)
		}
		if !filepath.IsAbs(got) || !strings.HasSuffix(got, string(filepath.Separator)+"rel-state") {
			t.Fatalf("expected absolute path ending in rel-state, got %q", got)
		}

		var captured dockerCmdSpec
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return []byte("ok\n"), nil, nil
			},
			execStream: func(_ context.Context, spec dockerCmdSpec) error {
				captured = spec
				return nil
			},
		})
		if err := runCompose(ctx, LifecycleOptions{
			StateDir: filepath.Join(".", "rel-state"),
			Stdout:   &bytes.Buffer{},
			Stderr:   &bytes.Buffer{},
		}, "ps"); err != nil {
			t.Fatalf("runCompose failed: %v", err)
		}
		if !filepath.IsAbs(captured.Dir) || len(captured.Args) < 3 || !filepath.IsAbs(captured.Args[2]) {
			t.Fatalf("runCompose must pass absolute dir and compose file, got dir=%q args=%#v", captured.Dir, captured.Args)
		}
	})

	t.Run("default dir used immediately without calling docker when compose exists", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		defaultDir := filepath.Join(home, ".agbr", "server")
		if err := os.MkdirAll(defaultDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dockerCalled := false
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				dockerCalled = true
				return nil, nil, errors.New("should not be called")
			},
		})

		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessReadCompose,
			Stderr: &bytes.Buffer{},
		})
		if err != nil || got != defaultDir {
			t.Fatalf("got (%q, %v), want %q", got, err, defaultDir)
		}
		if dockerCalled {
			t.Fatal("docker should not be queried when default dir already exists")
		}
	})

	t.Run("auto-discovers accessible custom stack dir via agbr-gateway label and logs to stderr", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		customDir := filepath.Join(t.TempDir(), "custom-stack")
		if err := os.MkdirAll(filepath.Join(customDir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, ".env"), []byte("GATEWAY_PORT=9300\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(customDir + "\n"), nil, nil
			},
		})
		checkStateDirAccess = func(dir string, _ stateDirAccessMode) stateDirAccessStatus {
			if dir == customDir {
				return stateDirAccessible
			}
			return stateDirInaccessible
		}

		var stderr bytes.Buffer
		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessReadCompose,
			Stderr: &stderr,
		})
		if err != nil || got != customDir {
			t.Fatalf("got (%q, %v), want %q", got, err, customDir)
		}
		if !strings.Contains(stderr.String(), "[agbr] using stack at "+customDir) {
			t.Fatalf("expected stderr notice for discovered stack, got %q", stderr.String())
		}
	})

	t.Run("detects inaccessible legacy root install when container stopped and returns migration guidance", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }

		fakeLegacy := filepath.Join(t.TempDir(), "var-lib-agbr")
		if err := os.MkdirAll(fakeLegacy, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeLegacy, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		legacyRootStateDir = fakeLegacy
		checkStateDirAccess = func(_ string, _ stateDirAccessMode) stateDirAccessStatus { return stateDirInaccessible }
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return nil, []byte("no such container"), errors.New("exit status 1")
			},
		})

		for _, mode := range []stateDirAccessMode{accessReadCompose, accessWriteState, accessKeysRead, accessKeysCreate} {
			_, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
				Mode:   mode,
				Stderr: &bytes.Buffer{},
			})
			if err == nil {
				t.Fatalf("mode %d: expected legacy root install error, got nil", mode)
			}
			msg := err.Error()
			if !strings.Contains(msg, "sudo") || !strings.Contains(msg, "Option 1") || !strings.Contains(msg, "Option 2") || !strings.Contains(msg, "keys.json") {
				t.Fatalf("mode %d: expected both sudo and migration options in error, got:\n%s", mode, msg)
			}
		}
	})

	t.Run("nothing found fails lifecycle commands cleanly but allows keys create bootstrap", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		legacyRootStateDir = filepath.Join(t.TempDir(), "does-not-exist")
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return nil, nil, errors.New("docker unavailable")
			},
		})

		_, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessReadCompose,
			Stderr: &bytes.Buffer{},
		})
		if err == nil || !strings.Contains(err.Error(), "agbr setup -a") {
			t.Fatalf("expected 'not set up yet; run agbr setup -a' error, got %v", err)
		}

		_, err = resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysRead,
			Stderr: &bytes.Buffer{},
		})
		if err == nil || !strings.Contains(err.Error(), "agbr setup -a") {
			t.Fatalf("expected 'not set up yet' for keys list, got %v", err)
		}

		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysCreate,
			Stderr: &bytes.Buffer{},
		})
		wantDefault := filepath.Join(home, ".agbr", "server")
		if err != nil || got != wantDefault {
			t.Fatalf("expected keys create bootstrap in %q, got (%q, %v)", wantDefault, got, err)
		}
	})

	t.Run("root refuses auto-discovered non-root stack including UID 1001 to prevent ownership corruption", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		checkIsRoot = func() bool { return true }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		userStack := filepath.Join(t.TempDir(), "deploy-server")
		if err := os.MkdirAll(userStack, 0o755); err != nil {
			t.Fatal(err)
		}
		lookupFileOwnerUID = func(path string) (int, bool) {
			if path == userStack {
				return DefaultGatewayUID, true
			}
			return 0, false
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return true },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(userStack + "\n"), nil, nil
			},
		})

		_, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysWrite,
			Stderr: &bytes.Buffer{},
		})
		if err == nil || !strings.Contains(err.Error(), "without `sudo`") {
			t.Fatalf("expected root safety error pointing to non-sudo run, got %v", err)
		}
	})

	t.Run("user-owned discovered dir missing keys.json reports incomplete instead of false sudo error", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		repoDir := filepath.Join(t.TempDir(), "repo-checkout")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "docker-compose.yml"), []byte("name: agbr-kit-dev\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		lookupFileOwnerUID = func(_ string) (int, bool) { return 1000, true }
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(repoDir + "\n"), nil, nil
			},
		})

		_, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysRead,
			Stderr: &bytes.Buffer{},
		})
		if err == nil {
			t.Fatal("expected missing keys.json error")
		}
		if strings.Contains(err.Error(), "owned by another user") || strings.Contains(err.Error(), "Option 1") {
			t.Fatalf("user-owned dir missing keys.json must not claim legacy root ownership, got:\n%v", err)
		}
		if !strings.Contains(err.Error(), "keys/keys.json") {
			t.Fatalf("expected keys/keys.json message, got:\n%v", err)
		}

		// Same check for root running keys list against a root-owned dir missing keys.json.
		checkIsRoot = func() bool { return true }
		lookupFileOwnerUID = func(_ string) (int, bool) { return 0, true }
		_, rootErr := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysRead,
			Stderr: &bytes.Buffer{},
		})
		if rootErr == nil || strings.Contains(rootErr.Error(), "Option 1") || !strings.Contains(rootErr.Error(), "keys/keys.json") {
			t.Fatalf("root missing keys.json should report incomplete state dir, got:\n%v", rootErr)
		}
	})

	t.Run("default dir with keys only serves keys and destroy --purge but guides lifecycle to setup", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		defaultDir := filepath.Join(home, ".agbr", "server")
		if err := os.MkdirAll(filepath.Join(defaultDir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(KeysPath(defaultDir), []byte(`{"version":1,"keys":[]}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		got, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessKeysRead,
			Stderr: &bytes.Buffer{},
		})
		if err != nil || got != defaultDir {
			t.Fatalf("expected keys read to resolve defaultDir %q, got (%q, %v)", defaultDir, got, err)
		}

		got, err = resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessPurgeState,
			Stderr: &bytes.Buffer{},
		})
		if err != nil || got != defaultDir {
			t.Fatalf("expected destroy --purge to resolve keys-only defaultDir %q, got (%q, %v)", defaultDir, got, err)
		}

		_, err = resolveExistingStateDir(ctx, stateDirResolveRequest{
			Mode:   accessReadCompose,
			Stderr: &bytes.Buffer{},
		})
		if err == nil || !strings.Contains(err.Error(), "missing docker-compose.yml") {
			t.Fatalf("expected missing docker-compose.yml guidance, got %v", err)
		}
	})
}

func TestDefaultCheckStateDirAccessUnixPermissions(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("Unix non-root permission test skipped on Windows or root")
	}
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	composePath := filepath.Join(dir, "docker-compose.yml")
	envPath := filepath.Join(dir, ".env")
	keysPath := KeysPath(dir)
	if err := os.WriteFile(composePath, []byte("name: agbr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("GATEWAY_PORT=9300\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keysPath, []byte(`{"version":1,"keys":[]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if defaultCheckStateDirAccess(dir, accessReadCompose) != stateDirAccessible ||
		defaultCheckStateDirAccess(dir, accessKeysWrite) != stateDirAccessible {
		t.Fatal("expected user-owned dir to be accessible")
	}

	// Simulate root-owned 0600 .env (unreadable by non-root) even while docker-compose.yml is 0644.
	if err := os.Chmod(envPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(envPath, 0o600) })
	if defaultCheckStateDirAccess(dir, accessReadCompose) != stateDirInaccessible {
		t.Fatal("expected dir with unreadable .env to be classified as inaccessible")
	}
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate root/1001-owned 0700 keys/ dir (unreadable by non-root).
	if err := os.Chmod(keysDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keysDir, 0o700) })
	if defaultCheckStateDirAccess(dir, accessReadCompose) != stateDirInaccessible ||
		defaultCheckStateDirAccess(dir, accessKeysRead) != stateDirInaccessible {
		t.Fatal("expected dir with unreadable keys/ to be classified as inaccessible")
	}
	if err := os.Chmod(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Missing directory must be classified as incomplete, not inaccessible.
	if st := defaultCheckStateDirAccess(filepath.Join(t.TempDir(), "does-not-exist"), accessReadCompose); st != stateDirIncomplete {
		t.Fatalf("expected stateDirIncomplete for non-existent dir, got %d", st)
	}
}

func TestDestroyPurgeSafetyAndDiscovery(t *testing.T) {
	ctx := context.Background()

	t.Run("auto-discovered dir refused for --purge without deleting files while non-purge and explicit --state-dir --purge succeed", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		lookupFileOwnerUID = func(_ string) (int, bool) { return 1000, true }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		customDir := filepath.Join(t.TempDir(), "custom-stack")
		if err := os.MkdirAll(customDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(customDir, "keep.txt")
		if err := os.WriteFile(sentinel, []byte("precious\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var composeCalls []dockerCmdSpec
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(customDir + "\n"), nil, nil
			},
			execStream: func(_ context.Context, spec dockerCmdSpec) error {
				composeCalls = append(composeCalls, spec)
				return nil
			},
		})

		// 1. Auto-discovered Destroy --purge MUST refuse and delete nothing.
		err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		})
		if err == nil {
			t.Fatal("expected Destroy --purge to refuse auto-discovered directory")
		}
		if !strings.Contains(err.Error(), "--state-dir") || !strings.Contains(err.Error(), "--purge") || !strings.Contains(err.Error(), customDir) {
			t.Fatalf("expected explicit --state-dir <dir> --purge guidance, got:\n%v", err)
		}
		if len(composeCalls) != 0 {
			t.Fatalf("expected no docker compose invocation on refused purge, got %#v", composeCalls)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("sentinel file must remain intact after refused purge: %v", statErr)
		}

		// 2. Auto-discovered Destroy WITHOUT --purge MUST succeed and preserve files.
		if err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            false,
		}); err != nil {
			t.Fatalf("Destroy without --purge on auto-discovered dir failed: %v", err)
		}
		if len(composeCalls) != 1 || !strings.Contains(strings.Join(composeCalls[0].Args, " "), "down -v") {
			t.Fatalf("expected single compose down -v call, got %#v", composeCalls)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("sentinel file must remain intact after non-purge destroy: %v", statErr)
		}

		// 3. Explicit --state-dir <customDir> --purge MUST succeed and delete customDir.
		if err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{StateDir: customDir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		}); err != nil {
			t.Fatalf("Destroy with explicit --state-dir --purge failed: %v", err)
		}
		if len(composeCalls) != 2 {
			t.Fatalf("expected second compose down -v call, got %#v", composeCalls)
		}
		if _, statErr := os.Stat(customDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected explicit --state-dir --purge to remove %s, stat err=%v", customDir, statErr)
		}
	})

	t.Run("auto-discovered inaccessible legacy root and incomplete dirs keep distinct errors on --purge", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }

		legacyDir := filepath.Join(t.TempDir(), "legacy-root")
		if err := os.MkdirAll(legacyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		legacyRootStateDir = legacyDir
		lookupFileOwnerUID = func(p string) (int, bool) {
			if p == legacyDir {
				return 0, true
			}
			return 1000, true
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(legacyDir + "\n"), nil, nil
			},
		})
		err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		})
		if err == nil || !strings.Contains(err.Error(), "Option 1") || !strings.Contains(err.Error(), "Option 2") {
			t.Fatalf("expected legacyRootInstallError for root-owned dir on --purge, got:\n%v", err)
		}

		missingDir := filepath.Join(t.TempDir(), "deleted-stack")
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(missingDir + "\n"), nil, nil
			},
		})
		err = Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		})
		if err == nil || !strings.Contains(err.Error(), "docker rm -f agbr-gateway agbr-browser") {
			t.Fatalf("expected incompleteDiscoveredStateDirError for missing dir on --purge, got:\n%v", err)
		}

		// Existing user-owned directory lacking both docker-compose.yml and keys/keys.json
		// must also report incompleteDiscoveredStateDirError rather than prompting --purge.
		emptyDir := filepath.Join(t.TempDir(), "stale-empty-dir")
		if err := os.MkdirAll(emptyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(emptyDir + "\n"), nil, nil
			},
		})
		err = Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		})
		if err == nil || !strings.Contains(err.Error(), "docker rm -f agbr-gateway agbr-browser") {
			t.Fatalf("expected incompleteDiscoveredStateDirError for empty discovered dir on --purge, got:\n%v", err)
		}
		if strings.Contains(err.Error(), "refusing to --purge auto-discovered") {
			t.Fatalf("empty discovered dir must not suggest explicit --purge confirmation, got:\n%v", err)
		}
	})

	t.Run("default state dir allows Destroy --purge without --state-dir", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }

		defaultDir := filepath.Join(home, ".agbr", "server")
		if err := os.MkdirAll(defaultDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		composeCalled := false
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return []byte("ok\n"), nil, nil
			},
			execStream: func(_ context.Context, _ dockerCmdSpec) error {
				composeCalled = true
				return nil
			},
		})

		if err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		}); err != nil {
			t.Fatalf("Destroy --purge on default state dir failed: %v", err)
		}
		if !composeCalled {
			t.Fatal("expected docker compose down -v to run for default state dir")
		}
		if _, statErr := os.Stat(defaultDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected default state dir %s to be deleted, stat err=%v", defaultDir, statErr)
		}
		if _, statErr := os.Stat(home); statErr != nil {
			t.Fatalf("user home dir must remain intact: %v", statErr)
		}
	})

	t.Run("explicit --state-dir --purge refuses HOME, HOME ancestor, filesystem root, and .git directories or files", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")

		baseDir := t.TempDir()
		fakeHome := filepath.Join(baseDir, "home-user")
		if err := os.MkdirAll(fakeHome, 0o755); err != nil {
			t.Fatal(err)
		}
		homeSentinel := filepath.Join(fakeHome, "profile.txt")
		if err := os.WriteFile(homeSentinel, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeHome, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		userHomeDir = func() (string, error) { return fakeHome, nil }

		gitRepoDir := filepath.Join(t.TempDir(), "git-repo")
		if err := os.MkdirAll(filepath.Join(gitRepoDir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitRepoDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repoSentinel := filepath.Join(gitRepoDir, "README.md")
		if err := os.WriteFile(repoSentinel, []byte("repo\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		gitWorktreeDir := filepath.Join(t.TempDir(), "git-worktree")
		if err := os.MkdirAll(gitWorktreeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitWorktreeDir, ".git"), []byte("gitdir: /tmp/main/.git/worktrees/wt\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitWorktreeDir, "docker-compose.yml"), []byte("name: agbr\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wtSentinel := filepath.Join(gitWorktreeDir, "main.go")
		if err := os.WriteFile(wtSentinel, []byte("package main\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		fsRoot := string(filepath.Separator)
		if runtime.GOOS == "windows" {
			if vol := filepath.VolumeName(baseDir); vol != "" {
				fsRoot = vol + string(filepath.Separator)
			}
		}

		composeCalled := false
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
				return []byte("ok\n"), nil, nil
			},
			execStream: func(_ context.Context, _ dockerCmdSpec) error {
				composeCalled = true
				return nil
			},
		})

		cases := []struct {
			name        string
			dir         string
			wantContain string
			sentinel    string
		}{
			{name: "home dir", dir: fakeHome, wantContain: "home directory", sentinel: homeSentinel},
			{name: "home ancestor", dir: baseDir, wantContain: "home directory", sentinel: homeSentinel},
			{name: "filesystem root", dir: fsRoot, wantContain: "filesystem root"},
			{name: "git repo dir", dir: gitRepoDir, wantContain: ".git", sentinel: repoSentinel},
			{name: "git worktree file", dir: gitWorktreeDir, wantContain: ".git", sentinel: wtSentinel},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				composeCalled = false
				err := Destroy(ctx, DestroyOptions{
					LifecycleOptions: LifecycleOptions{StateDir: tc.dir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
					Purge:            true,
				})
				if err == nil {
					t.Fatalf("expected Destroy --state-dir %q --purge to be refused", tc.dir)
				}
				if !strings.Contains(err.Error(), tc.wantContain) {
					t.Fatalf("expected error containing %q, got:\n%v", tc.wantContain, err)
				}
				if composeCalled {
					t.Fatalf("docker compose must not run when --purge target %q is refused", tc.dir)
				}
				if tc.sentinel != "" {
					if _, statErr := os.Stat(tc.sentinel); statErr != nil {
						t.Fatalf("sentinel %s was modified or deleted: %v", tc.sentinel, statErr)
					}
				}
			})
		}

		// AGBR_STATE_DIR pointing to HOME must also be refused on --purge.
		t.Setenv("AGBR_STATE_DIR", fakeHome)
		composeCalled = false
		if err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            true,
		}); err == nil || !strings.Contains(err.Error(), "home directory") {
			t.Fatalf("expected AGBR_STATE_DIR=$HOME --purge to be refused, got: %v", err)
		}
		if composeCalled {
			t.Fatal("docker compose must not run when AGBR_STATE_DIR=$HOME --purge is refused")
		}
		t.Setenv("AGBR_STATE_DIR", "")

		// Symlink to a git repo and parent of a symlinked $HOME must also be refused on --purge (Unix).
		if runtime.GOOS != "windows" {
			repoLink := filepath.Join(t.TempDir(), "link-to-repo")
			if err := os.Symlink(gitRepoDir, repoLink); err != nil {
				t.Fatal(err)
			}
			composeCalled = false
			if err := Destroy(ctx, DestroyOptions{
				LifecycleOptions: LifecycleOptions{StateDir: repoLink, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
				Purge:            true,
			}); err == nil || !strings.Contains(err.Error(), ".git") {
				t.Fatalf("expected symlink to git repo --purge to be refused, got: %v", err)
			}
			if _, statErr := os.Stat(repoSentinel); statErr != nil {
				t.Fatalf("linked repo sentinel must remain intact: %v", statErr)
			}

			// Symlinked $HOME (/homes/alice -> /data/alice): purging /homes or a symlink to /homes must be refused.
			symRoot := t.TempDir()
			homesParent := filepath.Join(symRoot, "homes")
			realHomeTarget := filepath.Join(symRoot, "data", "alice")
			if err := os.MkdirAll(homesParent, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(realHomeTarget, 0o755); err != nil {
				t.Fatal(err)
			}
			symlinkedHome := filepath.Join(homesParent, "alice")
			if err := os.Symlink(realHomeTarget, symlinkedHome); err != nil {
				t.Fatal(err)
			}
			siblingSentinel := filepath.Join(homesParent, "keep-other-user.txt")
			if err := os.WriteFile(siblingSentinel, []byte("keep\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			homesLink := filepath.Join(t.TempDir(), "link-to-homes")
			if err := os.Symlink(homesParent, homesLink); err != nil {
				t.Fatal(err)
			}

			prevHomeFn := userHomeDir
			userHomeDir = func() (string, error) { return symlinkedHome, nil }
			for _, candidate := range []string{homesParent, canonicalizePath(homesParent), homesLink} {
				composeCalled = false
				if err := Destroy(ctx, DestroyOptions{
					LifecycleOptions: LifecycleOptions{StateDir: candidate, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
					Purge:            true,
				}); err == nil || !strings.Contains(err.Error(), "ancestor of user home directory") {
					t.Fatalf("expected parent %q of symlinked $HOME --purge to be refused, got: %v", candidate, err)
				}
				if composeCalled {
					t.Fatalf("docker compose must not run when parent %q of symlinked $HOME is refused", candidate)
				}
			}
			if _, statErr := os.Stat(siblingSentinel); statErr != nil {
				t.Fatalf("sibling file in symlinked $HOME parent must remain intact: %v", statErr)
			}
			userHomeDir = prevHomeFn
		}

		// Destroy WITHOUT --purge on a .git repo MUST still succeed (stops containers only).
		composeCalled = false
		if err := Destroy(ctx, DestroyOptions{
			LifecycleOptions: LifecycleOptions{StateDir: gitRepoDir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
			Purge:            false,
		}); err != nil {
			t.Fatalf("Destroy without --purge on git repo should succeed, got: %v", err)
		}
		if !composeCalled {
			t.Fatal("expected compose down -v on non-purge Destroy of git repo")
		}
		if _, statErr := os.Stat(repoSentinel); statErr != nil {
			t.Fatalf("git repo files must remain intact on non-purge Destroy: %v", statErr)
		}
	})
}

func TestKeysCreateAutoDiscoveredDirRequiresKeysDir(t *testing.T) {
	ctx := context.Background()

	t.Run("refuses auto-discovered dev checkout lacking keys/ without creating orphaned keystore", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		lookupFileOwnerUID = func(_ string) (int, bool) { return 1000, true }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		repoDir := filepath.Join(t.TempDir(), "dev-checkout")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "docker-compose.yml"), []byte("name: agbr-kit-dev\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(repoDir + "\n"), nil, nil
			},
		})

		_, _, err := KeysCreate(ctx, KeysCreateOptions{
			Label:  "dev",
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
		})
		if err == nil {
			t.Fatal("expected KeysCreate to refuse auto-discovered directory without keys/")
		}
		if !strings.Contains(err.Error(), "keys/keys.json") || !strings.Contains(err.Error(), "--state-dir") {
			t.Fatalf("expected incompleteDiscoveredStateDirError, got:\n%v", err)
		}
		if strings.Contains(err.Error(), "Option 1") || strings.Contains(err.Error(), "owned by another user") {
			t.Fatalf("must not misclassify user-owned checkout as legacy root install, got:\n%v", err)
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, "keys")); !os.IsNotExist(statErr) {
			t.Fatalf("must not create orphaned keys/ dir in %s, stat err=%v", repoDir, statErr)
		}
		if _, statErr := os.Stat(KeysPath(repoDir)); !os.IsNotExist(statErr) {
			t.Fatalf("must not create orphaned keys/keys.json in %s, stat err=%v", repoDir, statErr)
		}
	})

	t.Run("allows auto-discovered dir when keys/ already exists and allows explicit --state-dir bootstrap", func(t *testing.T) {
		resetSetupTestHooks(t)
		t.Setenv("AGBR_STATE_DIR", "")
		home := t.TempDir()
		userHomeDir = func() (string, error) { return home, nil }
		checkIsRoot = func() bool { return false }
		getCurrentUID = func() int { return 1000 }
		lookupFileOwnerUID = func(_ string) (int, bool) { return 1000, true }
		legacyRootStateDir = filepath.Join(t.TempDir(), "absent-root")

		customStack := filepath.Join(t.TempDir(), "custom-stack")
		if err := os.MkdirAll(filepath.Join(customStack, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		defaultDocker = newDockerRunner(dockerDeps{
			goos:   "linux",
			isRoot: func() bool { return false },
			execOutput: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
				if len(args) > 0 && args[0] == "info" {
					return []byte("ok\n"), nil, nil
				}
				return []byte(customStack + "\n"), nil, nil
			},
		})

		var stderr bytes.Buffer
		rawKey, _, err := KeysCreate(ctx, KeysCreateOptions{
			Label:  "auto",
			Stdout: &bytes.Buffer{},
			Stderr: &stderr,
		})
		if err != nil || rawKey == "" {
			t.Fatalf("expected KeysCreate to succeed when keys/ exists in auto-discovered stack, got key=%q err=%v", rawKey, err)
		}
		if _, statErr := os.Stat(KeysPath(customStack)); statErr != nil {
			t.Fatalf("expected keys/keys.json in %s: %v", customStack, statErr)
		}

		// Explicit --state-dir on a fresh dir without keys/ must still bootstrap keys/keys.json.
		explicitRunDir := filepath.Join(t.TempDir(), "run-dir")
		rawKey, _, err = KeysCreate(ctx, KeysCreateOptions{
			StateDir: explicitRunDir,
			Label:    "explicit",
			Stdout:   &bytes.Buffer{},
			Stderr:   &bytes.Buffer{},
		})
		if err != nil || rawKey == "" {
			t.Fatalf("expected explicit --state-dir KeysCreate to bootstrap, got key=%q err=%v", rawKey, err)
		}
		if _, statErr := os.Stat(KeysPath(explicitRunDir)); statErr != nil {
			t.Fatalf("expected bootstrapped keys/keys.json in %s: %v", explicitRunDir, statErr)
		}
	})
}

func writeExecutableStub(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestInstallScriptNonRootAndShadowWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX install.sh test skipped on Windows")
	}
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}

	// Build fake curl (writes a tiny stub script + matching SHA256SUMS.txt) and a tripwire sudo.
	stubBody := "#!/bin/sh\necho \"agbr test-stub\"\n"
	stubSum := sha256.Sum256([]byte(stubBody))
	stubHex := hex.EncodeToString(stubSum[:])
	fakeBin := t.TempDir()
	fakeCurl := fmt.Sprintf(`#!/bin/sh
set -eu
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  *SHA256SUMS.txt)
    if [ "${FAKE_EMPTY_SUMS:-0}" = "1" ]; then
      : > "$out"
    elif [ "${FAKE_BAD_SUMS:-0}" = "1" ]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  agbr-kit-linux-amd64\n0000000000000000000000000000000000000000000000000000000000000000  agbr-kit-linux-arm64\n0000000000000000000000000000000000000000000000000000000000000000  agbr-kit-darwin-amd64\n0000000000000000000000000000000000000000000000000000000000000000  agbr-kit-darwin-arm64\n' > "$out"
    elif [ "${FAKE_CRLF_SUMS:-0}" = "1" ]; then
      pfx="${FAKE_SUMS_PREFIX:-}"
      printf '%s  %%sagbr-kit-linux-amd64\r\n%s  %%sagbr-kit-linux-arm64\r\n%s  %%sagbr-kit-darwin-amd64\r\n%s  %%sagbr-kit-darwin-arm64\r\n' \
        "$pfx" "$pfx" "$pfx" "$pfx" > "$out"
    else
      printf '%s  agbr-kit-linux-amd64\n%s  agbr-kit-linux-arm64\n%s  agbr-kit-darwin-amd64\n%s  agbr-kit-darwin-arm64\n' > "$out"
    fi
    ;;
  *)
    printf '#!/bin/sh\necho "agbr test-stub"\n' > "$out"
    ;;
esac
`, strings.ToUpper(stubHex), strings.ToUpper(stubHex), strings.ToUpper(stubHex), strings.ToUpper(stubHex), stubHex, stubHex, stubHex, stubHex)
	writeExecutableStub(t, filepath.Join(fakeBin, "curl"), fakeCurl)
	sudoTrapScript := "#!/bin/sh\necho 'BUG: sudo was invoked unexpectedly' >&2\nexit 99\n" //nolint:gosec // test stub script, not a credential
	writeExecutableStub(t, filepath.Join(fakeBin, "sudo"), sudoTrapScript)

	t.Run("explicit writable INSTALL_DIR succeeds without sudo and warns on PATH shadow", func(t *testing.T) {
		shadowDir := t.TempDir()
		writeExecutableStub(t, filepath.Join(shadowDir, "agbr"), "#!/bin/sh\necho old\n")
		targetDir := filepath.Join(t.TempDir(), "bin")

		cmd := exec.Command("sh", scriptPath)
		cmd.Env = []string{
			"HOME=" + t.TempDir(),
			"INSTALL_DIR=" + targetDir,
			"PATH=" + fakeBin + ":" + shadowDir + ":/usr/bin:/bin",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh failed: %v\noutput:\n%s", err, string(out))
		}
		if _, statErr := os.Stat(filepath.Join(targetDir, "agbr")); statErr != nil {
			t.Fatalf("expected installed binary in %s: %v", targetDir, statErr)
		}
		outputStr := string(out)
		if !strings.Contains(outputStr, "shadows") {
			t.Fatalf("expected PATH shadowing warning, got:\n%s", outputStr)
		}
		if strings.Contains(outputStr, "BUG: sudo was invoked") {
			t.Fatalf("sudo must never be called by install.sh:\n%s", outputStr)
		}
	})

	t.Run("explicit read-only INSTALL_DIR fails cleanly without invoking sudo", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses read-only directory checks")
		}
		roDir := t.TempDir()
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

		cmd := exec.Command("sh", scriptPath)
		cmd.Env = []string{
			"HOME=" + t.TempDir(),
			"INSTALL_DIR=" + roDir,
			"PATH=" + fakeBin + ":/usr/bin:/bin",
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected install.sh to fail for read-only INSTALL_DIR, output:\n%s", string(out))
		}
		outputStr := string(out)
		if strings.Contains(outputStr, "BUG: sudo was invoked") {
			t.Fatalf("install.sh invoked sudo on unwritable INSTALL_DIR:\n%s", outputStr)
		}
		if !strings.Contains(outputStr, "Hint:") {
			t.Fatalf("expected actionable Hint on unwritable INSTALL_DIR, got:\n%s", outputStr)
		}
	})

	t.Run("default INSTALL_DIR falls back to HOME/.local/bin when /usr/local/bin is not writable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root installs to /usr/local/bin by design")
		}
		if exec.Command("sh", "-c", "[ -w /usr/local/bin ]").Run() == nil {
			t.Skip("/usr/local/bin is writable on this host; skipping to avoid modifying host /usr/local/bin")
		}
		fakeHome := t.TempDir()
		cmd := exec.Command("sh", scriptPath)
		cmd.Env = []string{
			"HOME=" + fakeHome,
			"PATH=" + fakeBin + ":/usr/bin:/bin",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh default non-root failed: %v\noutput:\n%s", err, string(out))
		}
		installed := filepath.Join(fakeHome, ".local", "bin", "agbr")
		if _, statErr := os.Stat(installed); statErr != nil {
			t.Fatalf("expected default non-root install at %s: %v\noutput:\n%s", installed, statErr, string(out))
		}
		if strings.Contains(string(out), "BUG: sudo was invoked") {
			t.Fatalf("sudo must never be called by install.sh:\n%s", string(out))
		}
	})

	t.Run("multiple trailing slashes and symlinked PATH entry avoid false PATH note", func(t *testing.T) {
		realDir := filepath.Join(t.TempDir(), "real-bin")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(t.TempDir(), "link-bin")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", scriptPath)
		cmd.Env = []string{
			"HOME=" + t.TempDir(),
			"INSTALL_DIR=" + linkDir + "///",
			"PATH=" + fakeBin + ":" + realDir + ":/usr/bin:/bin",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh failed: %v\noutput:\n%s", err, string(out))
		}
		outputStr := string(out)
		if strings.Contains(outputStr, "add ") {
			t.Fatalf("expected no bogus PATH note when symlink resolves to installed bin:\n%s", outputStr)
		}
		if strings.Contains(outputStr, "shadows") {
			t.Fatalf("expected no false shadow warning when symlink resolves to installed bin:\n%s", outputStr)
		}
		if strings.Contains(outputStr, "///agbr") {
			t.Fatalf("expected normalized target path without trailing slashes:\n%s", outputStr)
		}
	})

	t.Run("fail-closed SHA-256 refuses empty or mismatched checksums", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			envVar string
			want   string
		}{
			{name: "empty SHA256SUMS", envVar: "FAKE_EMPTY_SUMS=1", want: "refusing unverified install"},
			{name: "mismatched SHA256", envVar: "FAKE_BAD_SUMS=1", want: "SHA-256 checksum mismatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				targetDir := filepath.Join(t.TempDir(), "bin")
				cmd := exec.Command("sh", scriptPath)
				cmd.Env = []string{
					"HOME=" + t.TempDir(),
					"INSTALL_DIR=" + targetDir,
					tc.envVar,
					"PATH=" + fakeBin + ":/usr/bin:/bin",
				}
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected install.sh to reject %s, output:\n%s", tc.name, string(out))
				}
				if !strings.Contains(string(out), tc.want) {
					t.Fatalf("expected %q in error output, got:\n%s", tc.want, string(out))
				}
				if _, statErr := os.Stat(filepath.Join(targetDir, "agbr")); statErr == nil {
					t.Fatalf("binary must not be installed when SHA-256 check fails")
				}
			})
		}
	})

	t.Run("CRLF uppercase SHA256SUMS.txt verifies and installs cleanly", func(t *testing.T) {
		for _, prefix := range []string{"", "*", "./", "*./"} {
			t.Run("prefix="+prefix, func(t *testing.T) {
				targetDir := filepath.Join(t.TempDir(), "bin")
				cmd := exec.Command("sh", scriptPath)
				cmd.Env = []string{
					"HOME=" + t.TempDir(),
					"INSTALL_DIR=" + targetDir,
					"FAKE_CRLF_SUMS=1",
					"FAKE_SUMS_PREFIX=" + prefix,
					"PATH=" + fakeBin + ":/usr/bin:/bin",
				}
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("install.sh failed on CRLF SHA256SUMS.txt (prefix %q): %v\noutput:\n%s", prefix, err, string(out))
				}
				if !strings.Contains(string(out), "Verified SHA-256: "+stubHex) {
					t.Fatalf("expected verified SHA-256 output for CRLF sums (prefix %q), got:\n%s", prefix, string(out))
				}
				if _, statErr := os.Stat(filepath.Join(targetDir, "agbr")); statErr != nil {
					t.Fatalf("expected installed binary in %s: %v", targetDir, statErr)
				}
			})
		}
	})

	// PATH setup for ~/.local/bin. INSTALL_DIR is explicit so hosts with a writable /usr/local/bin stay untouched.
	unameDir := t.TempDir()
	writeExecutableStub(t, filepath.Join(unameDir, "uname"), `#!/bin/sh
case "${1:-}" in
  -m) echo x86_64 ;;
  *) echo "${FAKE_OS:-Linux}" ;;
esac
`)
	const rcLine = `export PATH="$HOME/.local/bin:$PATH"`
	install := func(t *testing.T, home string, env ...string) string {
		t.Helper()
		cmd := exec.Command("sh", scriptPath)
		cmd.Env = append([]string{
			"HOME=" + home,
			"INSTALL_DIR=" + filepath.Join(home, ".local", "bin"),
			"PATH=" + fakeBin + ":" + unameDir + ":/usr/bin:/bin",
		}, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh failed: %v\noutput:\n%s", err, string(out))
		}
		return string(out)
	}
	currentShellCommand := func(home string) string {
		return fmt.Sprintf(`export PATH="%s/.local/bin:$PATH"`, home)
	}

	for _, tc := range []struct {
		name     string
		env      []string
		existing string
		want     string
	}{
		{name: "bash on Linux", env: []string{"SHELL=/bin/bash"}, want: ".bashrc"},
		{name: "bash on macOS", env: []string{"SHELL=/bin/bash", "FAKE_OS=Darwin"}, want: ".profile"},
		{name: "bash on macOS with bash_profile", env: []string{"SHELL=/bin/bash", "FAKE_OS=Darwin"}, existing: ".bash_profile", want: ".bash_profile"},
		{name: "zsh", env: []string{"SHELL=/usr/bin/zsh"}, want: ".zshrc"},
	} {
		t.Run("adds PATH once for "+tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.existing != "" {
				// No trailing newline: the added line must not be glued to the user's last line.
				if err := os.WriteFile(filepath.Join(home, tc.existing), []byte("alias a=b"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			first := install(t, home, tc.env...)
			second := install(t, home, tc.env...)

			rc := filepath.Join(home, tc.want)
			content, err := os.ReadFile(rc)
			if err != nil {
				t.Fatalf("expected %s to be written: %v\noutput:\n%s", rc, err, first)
			}
			count := 0
			for _, line := range strings.Split(string(content), "\n") {
				if line == rcLine {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("expected exactly one PATH line in %s, got %d:\n%s", rc, count, content)
			}
			if tc.existing != "" && !strings.HasPrefix(string(content), "alias a=b\n") {
				t.Fatalf("existing content was altered:\n%s", content)
			}
			for _, out := range []string{first, second} {
				if !strings.Contains(out, currentShellCommand(home)) || !strings.Contains(out, rc) {
					t.Fatalf("expected rc path and current-shell command, got:\n%s", out)
				}
			}
		})
	}

	t.Run("zsh honors ZDOTDIR", func(t *testing.T) {
		home, zdotdir := t.TempDir(), t.TempDir()
		install(t, home, "SHELL=/bin/zsh", "ZDOTDIR="+zdotdir)
		content, err := os.ReadFile(filepath.Join(zdotdir, ".zshrc"))
		if err != nil || !strings.Contains(string(content), rcLine) {
			t.Fatalf("expected PATH line in ZDOTDIR/.zshrc: %v\n%s", err, content)
		}
	})

	for _, tc := range []struct {
		name string
		env  []string
	}{
		{name: "opt-out", env: []string{"SHELL=/bin/bash", "AGBR_NO_MODIFY_PATH=1"}},
		{name: "unsupported shell", env: []string{"SHELL=/usr/bin/fish"}},
		{name: "empty SHELL", env: []string{"SHELL="}},
	} {
		t.Run("leaves shell config alone on "+tc.name, func(t *testing.T) {
			home := t.TempDir()
			out := install(t, home, tc.env...)
			entries, err := os.ReadDir(home)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != ".local" {
				t.Fatalf("expected only .local in HOME, got %v\noutput:\n%s", entries, out)
			}
			if !strings.Contains(out, currentShellCommand(home)) {
				t.Fatalf("expected current-shell command, got:\n%s", out)
			}
		})
	}

	t.Run("leaves shell config alone for a custom INSTALL_DIR", func(t *testing.T) {
		home, target := t.TempDir(), filepath.Join(t.TempDir(), "bin")
		out := install(t, home, "SHELL=/bin/bash", "INSTALL_DIR="+target)
		if _, err := os.Stat(filepath.Join(home, ".bashrc")); !os.IsNotExist(err) {
			t.Fatalf("expected no .bashrc: %v\noutput:\n%s", err, out)
		}
		if !strings.Contains(out, fmt.Sprintf(`export PATH="%s:$PATH"`, target)) {
			t.Fatalf("expected current-shell command, got:\n%s", out)
		}
	})

	t.Run("install still succeeds when the shell config cannot be written", func(t *testing.T) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".bashrc"), 0o700); err != nil {
			t.Fatal(err)
		}
		out := install(t, home, "SHELL=/bin/bash")
		if !strings.Contains(out, "could not update") || !strings.Contains(out, currentShellCommand(home)) {
			t.Fatalf("expected a manual PATH note, got:\n%s", out)
		}
	})

	t.Run("leaves shell config alone when already in PATH", func(t *testing.T) {
		home := t.TempDir()
		out := install(t, home, "SHELL=/bin/bash", "PATH="+fakeBin+":"+filepath.Join(home, ".local", "bin")+":/usr/bin:/bin")
		if _, err := os.Stat(filepath.Join(home, ".bashrc")); !os.IsNotExist(err) {
			t.Fatalf("expected no .bashrc: %v\noutput:\n%s", err, out)
		}
		if strings.Contains(out, "export PATH") {
			t.Fatalf("expected no PATH instructions, got:\n%s", out)
		}
	})
}
