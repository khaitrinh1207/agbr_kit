// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dockerGroupName      = "docker"
	dockerProbeTimeout   = 5 * time.Second
	etcGroupPath         = "/etc/group"
	rootlessDockerDocURL = "https://docs.docker.com/engine/security/rootless/"
)

var errDockerPermissionDenied = errors.New("Docker daemon socket permission denied")

type dockerExecMode int

const (
	dockerModeUnknown dockerExecMode = iota
	dockerModeDirect
	dockerModeSG
)

type dockerCmdSpec struct {
	Name   string
	Args   []string
	Dir    string
	Stdout io.Writer
	Stderr io.Writer
}

type dockerStreamOptions struct {
	Dir    string
	Stdout io.Writer
	Stderr io.Writer
	Args   []string
}

type dockerDeps struct {
	goos        string
	isRoot      func() bool
	currentUser func() (username string, primaryGID string, err error)
	readGroup   func() ([]byte, error)
	lookPath    func(file string) (string, error)
	execOutput  func(ctx context.Context, name string, args ...string) (stdout []byte, stderr []byte, err error)
	execStream  func(ctx context.Context, spec dockerCmdSpec) error
}

type dockerRunner struct {
	deps dockerDeps

	mu   sync.Mutex
	mode dockerExecMode
}

func newDefaultDockerRunner() *dockerRunner {
	return newDockerRunner(defaultDockerDeps())
}

func newDockerRunner(deps dockerDeps) *dockerRunner {
	return &dockerRunner{deps: deps}
}

func defaultDockerDeps() dockerDeps {
	return dockerDeps{
		goos:        runtime.GOOS,
		isRoot:      func() bool { return checkIsRoot() },
		currentUser: lookupCurrentUser,
		readGroup:   func() ([]byte, error) { return os.ReadFile(etcGroupPath) },
		lookPath:    exec.LookPath,
		execOutput:  runCommandOutput,
		execStream:  runCommandStream,
	}
}

func lookupCurrentUser() (string, string, error) {
	if uid := os.Getuid(); uid >= 0 {
		if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u != nil && u.Username != "" {
			return u.Username, u.Gid, nil
		}
	}
	u, err := user.Current()
	if err != nil {
		return "", "", err
	}
	return u.Username, u.Gid, nil
}

func runCommandOutput(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // name is restricted to "docker" or "sg" with POSIX-quoted args
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func runCommandStream(ctx context.Context, spec dockerCmdSpec) error {
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...) //nolint:gosec // spec.Name is restricted to "docker" or "sg" with POSIX-quoted args
	cmd.Dir = spec.Dir
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr
	return cmd.Run()
}

// resetMode clears any cached Docker execution mode (e.g. after install-vps.sh updates /etc/group).
func (r *dockerRunner) resetMode() {
	r.mu.Lock()
	r.mode = dockerModeUnknown
	r.mu.Unlock()
}

func (r *dockerRunner) resolveMode(ctx context.Context) (dockerExecMode, error) {
	r.mu.Lock()
	cached := r.mode
	r.mu.Unlock()
	if cached != dockerModeUnknown {
		return cached, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, dockerProbeTimeout)
	defer cancel()

	stdout, stderr, err := r.deps.execOutput(probeCtx, "docker", "info")
	if err == nil {
		r.mu.Lock()
		r.mode = dockerModeDirect
		r.mu.Unlock()
		return dockerModeDirect, nil
	}

	combinedOut := combineOutput(stderr, stdout)
	detailOut := errorDetail(stderr, stdout)
	if !isDockerPermissionDenied(combinedOut, err) {
		return dockerModeUnknown, formatExecError("docker info", detailOut, err)
	}

	// On Linux, retry via `sg docker` when /etc/group already lists the user in `docker`
	// (e.g. immediately after `usermod -aG docker` without forcing a shell re-login).
	if r.deps.goos == "linux" && !r.deps.isRoot() && r.canUseSGDocker() {
		shellCmd, qErr := buildSGDockerCommand([]string{"info"})
		if qErr != nil {
			return dockerModeUnknown, qErr
		}
		sgOut, sgErrOut, sgErr := r.deps.execOutput(probeCtx, "sg", dockerGroupName, "-c", shellCmd)
		if sgErr == nil {
			r.mu.Lock()
			r.mode = dockerModeSG
			r.mu.Unlock()
			return dockerModeSG, nil
		}
		sgCombined := combineOutput(sgErrOut, sgOut)
		sgDetail := errorDetail(sgErrOut, sgOut)
		if !isDockerPermissionDenied(sgCombined, sgErr) && !isSGGroupSwitchFailure(sgCombined, sgErr) {
			return dockerModeUnknown, formatExecError("sg docker info", sgDetail, sgErr)
		}
	}

	return dockerModeUnknown, wrapDockerPermissionError(detailOut, err)
}

func (r *dockerRunner) canUseSGDocker() bool {
	if _, err := r.deps.lookPath("sg"); err != nil {
		return false
	}
	username, primaryGID, err := r.deps.currentUser()
	if err != nil || strings.TrimSpace(username) == "" {
		return false
	}
	groupBytes, err := r.deps.readGroup()
	if err != nil {
		return false
	}
	return isUserInDockerGroup(string(groupBytes), username, primaryGID)
}

func (r *dockerRunner) buildExec(mode dockerExecMode, dockerArgs []string) (string, []string, error) {
	if mode == dockerModeSG {
		shellCmd, err := buildSGDockerCommand(dockerArgs)
		if err != nil {
			return "", nil, err
		}
		return "sg", []string{dockerGroupName, "-c", shellCmd}, nil
	}
	return "docker", dockerArgs, nil
}

func (r *dockerRunner) checkComposeReady(ctx context.Context) error {
	mode, err := r.resolveMode(ctx)
	if err != nil {
		return err
	}
	name, args, err := r.buildExec(mode, []string{"compose", "version"})
	if err != nil {
		return err
	}
	probeCtx, cancel := context.WithTimeout(ctx, dockerProbeTimeout)
	defer cancel()
	stdout, stderr, err := r.deps.execOutput(probeCtx, name, args...)
	if err != nil {
		return formatExecError("docker compose version", errorDetail(stderr, stdout), err)
	}
	return nil
}

func (r *dockerRunner) output(ctx context.Context, dockerArgs ...string) ([]byte, error) {
	mode, err := r.resolveMode(ctx)
	if err != nil {
		return nil, err
	}
	name, args, err := r.buildExec(mode, dockerArgs)
	if err != nil {
		return nil, err
	}
	stdout, stderr, err := r.deps.execOutput(ctx, name, args...)
	if err != nil {
		combined := combineOutput(stderr, stdout)
		detail := errorDetail(stderr, stdout)
		if isDockerPermissionDenied(combined, err) {
			return nil, wrapDockerPermissionError(detail, err)
		}
		return nil, formatExecError("docker "+strings.Join(dockerArgs, " "), detail, err)
	}
	return stdout, nil
}

func (r *dockerRunner) stream(ctx context.Context, opts dockerStreamOptions) error {
	mode, err := r.resolveMode(ctx)
	if err != nil {
		return err
	}
	name, args, err := r.buildExec(mode, opts.Args)
	if err != nil {
		return err
	}
	return r.deps.execStream(ctx, dockerCmdSpec{
		Name:   name,
		Args:   args,
		Dir:    opts.Dir,
		Stdout: opts.Stdout,
		Stderr: opts.Stderr,
	})
}

// isRootless reports whether the active Docker daemon runs in rootless mode.
func (r *dockerRunner) isRootless(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, dockerProbeTimeout)
	defer cancel()
	out, err := r.output(probeCtx, "info", "--format", "{{json .SecurityOptions}}")
	if err != nil {
		return false
	}
	return parseRootlessSecurityOptions(string(out))
}

func (r *dockerRunner) inspectComposeWorkingDir(ctx context.Context, containerName string) (string, error) {
	out, err := r.output(ctx, "inspect", "--format", `{{index .Config.Labels "com.docker.compose.project.working_dir"}}`, containerName)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" || dir == "<no value>" {
		return "", nil
	}
	return filepath.Clean(dir), nil
}

func isRootlessDocker(ctx context.Context) bool {
	return defaultDocker.isRootless(ctx)
}

func posixShellQuote(arg string) (string, error) {
	if strings.IndexByte(arg, 0) >= 0 {
		return "", errors.New("docker argument contains NUL byte")
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'", nil
}

func buildSGDockerCommand(args []string) (string, error) {
	parts := make([]string, 0, len(args)+2)
	parts = append(parts, "exec", "'docker'")
	for _, arg := range args {
		quoted, err := posixShellQuote(arg)
		if err != nil {
			return "", err
		}
		parts = append(parts, quoted)
	}
	return strings.Join(parts, " "), nil
}

func isUserInDockerGroup(groupContent, username, primaryGID string) bool {
	username = strings.TrimSpace(username)
	primaryGID = strings.TrimSpace(primaryGID)
	if username == "" && primaryGID == "" {
		return false
	}
	for _, rawLine := range strings.Split(groupContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[0] != dockerGroupName {
			continue
		}
		if primaryGID != "" && strings.TrimSpace(fields[2]) == primaryGID {
			return true
		}
		for _, member := range strings.Split(fields[3], ",") {
			if strings.TrimSpace(member) == username && username != "" {
				return true
			}
		}
	}
	return false
}

func parseRootlessSecurityOptions(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var opts []string
	if err := json.Unmarshal([]byte(trimmed), &opts); err != nil {
		return false
	}
	for _, entry := range opts {
		for _, part := range strings.Split(entry, ",") {
			if strings.TrimSpace(part) == "name=rootless" {
				return true
			}
		}
	}
	return false
}

func isDockerPermissionDenied(output string, err error) bool {
	if err == nil {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), "fork/exec") {
		return false
	}
	lower := strings.ToLower(output)
	if !strings.Contains(lower, "permission denied") && !strings.Contains(lower, "eacces") {
		return false
	}
	return strings.Contains(lower, "socket") ||
		strings.Contains(lower, "daemon") ||
		strings.Contains(lower, "docker api") ||
		strings.Contains(lower, "docker.sock") ||
		strings.Contains(lower, "unix://") ||
		strings.Contains(lower, "connect:")
}

func isSGGroupSwitchFailure(output string, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	lower := strings.ToLower(output)
	return strings.Contains(lower, "invalid password") ||
		strings.Contains(lower, "password:") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "setgid") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "not allowed")
}

func errorDetail(stderr, stdout []byte) string {
	if s := strings.TrimSpace(string(stderr)); s != "" {
		return s
	}
	return strings.TrimSpace(string(stdout))
}

func wrapDockerPermissionError(output string, cause error) error {
	detail := strings.TrimSpace(output)
	if detail == "" && cause != nil {
		detail = cause.Error()
	}
	return fmt.Errorf(
		"%w (%s); add your user to the 'docker' group (`sudo usermod -aG docker \"$USER\" && newgrp docker`), or install Rootless Docker (%s)",
		errDockerPermissionDenied,
		detail,
		rootlessDockerDocURL,
	)
}

func formatExecError(label, output string, err error) error {
	detail := strings.TrimSpace(output)
	if detail == "" {
		return fmt.Errorf("%s: %w", label, err)
	}
	return fmt.Errorf("%s: %s: %w", label, detail, err)
}

func combineOutput(primary, secondary []byte) string {
	p := strings.TrimSpace(string(primary))
	s := strings.TrimSpace(string(secondary))
	if p != "" && s != "" {
		return p + "\n" + s
	}
	if p != "" {
		return p
	}
	return s
}
