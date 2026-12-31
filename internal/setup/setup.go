// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/scripts"
)

const (
	RootStateDir            = "/var/lib/agbr"
	HealthPollTimeout       = 60 * time.Second
	HealthPollInterval      = 1 * time.Second
	stateDirDiscoverTimeout = 2 * time.Second
)

var (
	defaultDocker       = newDefaultDockerRunner()
	checkIsRoot         = IsRoot
	getCurrentUID       = CurrentUID
	legacyRootStateDir  = RootStateDir
	userHomeDir         = os.UserHomeDir
	checkStateDirAccess = defaultCheckStateDirAccess
	lookupFileOwnerUID  = fileOwnerUID
)

// SetupOptions controls agbr setup execution.
type SetupOptions struct {
	Auto             bool
	NoInstallDocker  bool
	RotateKey        bool
	StateDir         string
	GatewayPort      int
	RAMCeilingMiB    int
	SessionTTLMin    int
	KeyLabel         string
	HostRAMOverride  int64 // Non-zero in tests to bypass /proc/meminfo
	FreeDiskOverride int64 // Non-zero in tests to bypass statfs
	SkipDockerCheck  bool
	SkipComposeUp    bool
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
}

// SetupResult summarizes a completed setup run.
type SetupResult struct {
	StateDir    string
	GatewayPort int
	GatewayUID  int
	Sizing      SizingConfig
	ConnectKey  string // Populated only when a new or rotated key is minted
	KeyID       string
	ReusedKey   bool
	Warnings    []string
}

type resolvedSetupConfig struct {
	Port     int
	Sizing   SizingConfig
	TTLMin   int
	KeyLabel string
}

type dockerReadyOptions struct {
	NoInstall bool
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

type prompter struct {
	in  *bufio.Reader
	out io.Writer
}

type intPrompt struct {
	Label   string
	Default int
	Min     int
	Max     int
}

// DefaultStateDir returns /var/lib/agbr for root or ~/.agbr/server for non-root users.
func DefaultStateDir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("AGBR_STATE_DIR")); envDir != "" {
		return normalizeStateDirPath(envDir)
	}
	return defaultHomeOrRootStateDir()
}

func defaultHomeOrRootStateDir() (string, error) {
	if checkIsRoot() {
		return legacyRootStateDir, nil
	}
	home, err := userHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".agbr", "server"), nil
}

// KeysPath returns <stateDir>/keys/keys.json.
func KeysPath(stateDir string) string {
	return filepath.Join(stateDir, "keys", "keys.json")
}

// RunSetup performs preflight checks, Docker install (if needed), sizing, config rendering,
// idempotent keystore setup, and starts the two-container Compose stack.
func RunSetup(ctx context.Context, opts SetupOptions) (*SetupResult, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}

	stateDir, err := resolveStateDir(opts.StateDir)
	if err != nil {
		return nil, err
	}

	if checkIsRoot() && strings.TrimSpace(os.Getenv("SUDO_USER")) != "" {
		fmt.Fprintf(stderr, "[setup] note: sudo is no longer required for agbr-kit (using root state dir %s; non-root users can run `agbr setup -a` without sudo using ~/.agbr/server).\n", stateDir)
	}

	hostRAM, warnings, err := runPreflight(ctx, stateDir, opts)
	if err != nil {
		return nil, err
	}

	gatewayUID := getCurrentUID()
	if checkIsRoot() {
		gatewayUID = DefaultGatewayUID
	} else if !opts.SkipDockerCheck && isRootlessDocker(ctx) {
		gatewayUID = 0
		fmt.Fprintln(stdout, "[setup] Rootless Docker detected; configuring agbr-gateway with AGBR_GATEWAY_UID=0 (mapped to your unprivileged host user).")
	}

	existingEnv := readEnvFile(filepath.Join(stateDir, ".env"))
	// A re-run keeps the stored browser ceiling unless --ram-mib replaces it.
	if opts.RAMCeilingMiB == 0 {
		if opts.RAMCeilingMiB, err = storedRAMCeilingMiB(existingEnv["BROWSER_MEM_LIMIT"], hostRAM); err != nil {
			return nil, err
		}
	}

	resolved, err := resolveSetupConfig(hostRAM, opts, prompter{in: bufio.NewReader(stdin), out: stdout})
	if err != nil {
		return nil, err
	}

	if !opts.SkipComposeUp {
		if err := checkPortAvailableOrSelf(resolved.Port); err != nil {
			return nil, err
		}
	}

	if err := RenderStateDir(RenderOptions{
		StateDir:              stateDir,
		GatewayUID:            gatewayUID,
		GatewayUIDSet:         true,
		GatewayPort:           resolved.Port,
		Sizing:                resolved.Sizing,
		SessionTTLMs:          resolved.TTLMin * 60 * 1000,
		DirectAllowPorts:      existingEnv["DIRECT_ALLOW_PORTS"],
		MCPToolMode:           existingEnv["MCP_TOOL_MODE"],
		MCPAllowModeOverride:  existingEnv["MCP_ALLOW_MODE_OVERRIDE"],
		GatewayAllowedHosts:   existingEnv["GATEWAY_ALLOWED_HOSTS"],
		GatewayAllowedOrigins: existingEnv["GATEWAY_ALLOWED_ORIGINS"],
		ExtraEnv:              existingEnv,
	}); err != nil {
		return nil, err
	}

	connectKey, kid, reused, err := initOrReuseKeystore(stateDir, resolved.KeyLabel, opts.RotateKey)
	if err != nil {
		return nil, err
	}

	if !opts.SkipComposeUp {
		fmt.Fprintf(stdout, "[setup] Starting agbr-kit stack in %s...\n", stateDir)
		composeOpts := LifecycleOptions{StateDir: stateDir, Stdout: stdout, Stderr: stderr}
		if err := runCompose(ctx, composeOpts, "up", "-d"); err != nil {
			return nil, fmt.Errorf("docker compose up -d: %w", err)
		}
		if err := WaitForHealth(ctx, resolved.Port, HealthPollTimeout); err != nil {
			return nil, fmt.Errorf("stack started but health check failed: %w", err)
		}
	}

	res := &SetupResult{
		StateDir:    stateDir,
		GatewayPort: resolved.Port,
		GatewayUID:  gatewayUID,
		Sizing:      resolved.Sizing,
		ConnectKey:  connectKey,
		KeyID:       kid,
		ReusedKey:   reused,
		Warnings:    warnings,
	}
	printSetupSummary(stdout, res)
	return res, nil
}

func runPreflight(ctx context.Context, stateDir string, opts SetupOptions) (int64, []string, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	hostRAM := opts.HostRAMOverride
	if hostRAM <= 0 {
		var err error
		hostRAM, err = HostTotalRAMMiB()
		if err != nil {
			return 0, nil, err
		}
	}
	if hostRAM < MinHostRAMMiB {
		return 0, nil, fmt.Errorf("preflight failed: host has %d MiB RAM; agbr-kit requires at least %d MiB (%d MiB for the browser plus %d MiB for the host)", hostRAM, MinHostRAMMiB, MinBrowserMemMiB, HostReserveRAMMiB)
	}

	freeDisk := opts.FreeDiskOverride
	if freeDisk <= 0 {
		var err error
		freeDisk, err = FreeDiskMiB(stateDir)
		if err != nil {
			return 0, nil, err
		}
	}
	if freeDisk < MinFreeDiskMiB {
		return 0, nil, fmt.Errorf("preflight failed: %d MiB free disk at %s; agbr-kit requires at least %d MiB (12 GiB)", freeDisk, stateDir, MinFreeDiskMiB)
	}

	warnings := CheckHostWarnings()
	for _, w := range warnings {
		fmt.Fprintf(stderr, "[setup] warning: %s\n", w)
	}

	if !opts.SkipDockerCheck {
		if err := ensureDockerReady(ctx, dockerReadyOptions{
			NoInstall: opts.NoInstallDocker,
			Stdin:     stdin,
			Stdout:    stdout,
			Stderr:    stderr,
		}); err != nil {
			return 0, warnings, err
		}
		if legacy, err := DetectLegacyContainers(ctx); err == nil && len(legacy) > 0 {
			return 0, warnings, fmt.Errorf(
				"legacy containers detected (%s); stop and remove them first (e.g. `docker rm -f %s`) before running agbr setup",
				strings.Join(legacy, ", "),
				strings.Join(legacy, " "),
			)
		}
		if err := checkExistingGatewayCollision(ctx, stateDir); err != nil {
			return 0, warnings, err
		}
	}
	return hostRAM, warnings, nil
}

func resolveSetupConfig(hostRAM int64, opts SetupOptions, p prompter) (resolvedSetupConfig, error) {
	autoSizing, err := ComputeAutoSizing(hostRAM)
	if err != nil {
		return resolvedSetupConfig{}, err
	}

	port := opts.GatewayPort
	if port == 0 {
		port = DefaultGatewayPort
	}
	ramCeiling := opts.RAMCeilingMiB
	if ramCeiling == 0 {
		ramCeiling = autoSizing.BrowserMemLimitMiB
	}
	ttlMin := opts.SessionTTLMin
	if ttlMin == 0 {
		ttlMin = DefaultSessionTTLMinutes
	}
	keyLabel := strings.TrimSpace(opts.KeyLabel)
	if keyLabel == "" {
		keyLabel = "default"
	}

	maxBrowserMiB := int(hostRAM - HostReserveRAMMiB)
	if ramCeiling > maxBrowserMiB {
		return resolvedSetupConfig{}, fmt.Errorf("browser RAM ceiling %d MiB exceeds maximum %d MiB after reserving %d MiB for the host", ramCeiling, maxBrowserMiB, HostReserveRAMMiB)
	}
	if !opts.Auto {
		ramCeiling = p.askInt(intPrompt{Label: "Browser RAM ceiling (MiB)", Default: ramCeiling, Min: MinBrowserMemMiB, Max: maxBrowserMiB})
		port = p.askInt(intPrompt{Label: "Gateway loopback port", Default: port, Min: 1024, Max: 65535})
		ttlMin = p.askInt(intPrompt{Label: "Idle session TTL (minutes)", Default: ttlMin, Min: 1, Max: 1440})
		keyLabel = p.askString("Initial connect key label", keyLabel)
	}

	sizing, err := ComputeSizingFromBrowserMem(ramCeiling)
	if err != nil {
		return resolvedSetupConfig{}, err
	}
	return resolvedSetupConfig{Port: port, Sizing: sizing, TTLMin: ttlMin, KeyLabel: keyLabel}, nil
}

// storedRAMCeilingMiB validates a previously rendered BROWSER_MEM_LIMIT. An unset value returns 0
// so that auto sizing applies. Errors never include the stored value.
func storedRAMCeilingMiB(raw string, hostRAM int64) (int, error) {
	if raw == "" {
		return 0, nil
	}
	size, ok := parseByteSize(raw)
	maxMiB := int(hostRAM - HostReserveRAMMiB)
	const hint = "pass --ram-mib to replace it"
	wholeMiB := size >> 20
	if wholeMiB > math.MaxInt {
		return 0, fmt.Errorf("stored BROWSER_MEM_LIMIT exceeds maximum %d MiB after reserving %d MiB for the host; %s", maxMiB, HostReserveRAMMiB, hint)
	}
	mib := int(wholeMiB)
	switch {
	case !ok:
		return 0, fmt.Errorf("stored BROWSER_MEM_LIMIT is not a whole byte size such as 4096m or 4g; %s", hint)
	case mib >= MinBrowserMemMiB && size%(1<<20) != 0:
		return 0, fmt.Errorf("stored BROWSER_MEM_LIMIT is not a whole number of MiB; %s", hint)
	case mib < MinBrowserMemMiB:
		return 0, fmt.Errorf("stored BROWSER_MEM_LIMIT is below minimum %d MiB; %s", MinBrowserMemMiB, hint)
	case mib > maxMiB:
		return 0, fmt.Errorf("stored BROWSER_MEM_LIMIT exceeds maximum %d MiB after reserving %d MiB for the host; %s", maxMiB, HostReserveRAMMiB, hint)
	}
	return mib, nil
}

// parseByteSize converts an integer Docker byte size (bytes, k, m or g with an optional b) to bytes.
func parseByteSize(raw string) (uint64, bool) {
	digits := strings.TrimSuffix(strings.ToLower(raw), "b")
	shift := 0
	for suffix, bits := range map[string]int{"k": 10, "m": 20, "g": 30} {
		if rest, found := strings.CutSuffix(digits, suffix); found {
			digits, shift = rest, bits
			break
		}
	}
	n, err := strconv.ParseUint(digits, 10, 63)
	if err != nil || n > math.MaxInt64>>shift {
		return 0, false
	}
	return n << shift, true
}

// DetectLegacyContainers returns running or stopped legacy cb-gateway / cb-vpn-* container names.
func DetectLegacyContainers(ctx context.Context) ([]string, error) {
	out, err := defaultDocker.output(ctx, "ps", "-a", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(line)
		if name == "cb-gateway" || strings.HasPrefix(name, "cb-vpn-") {
			found = append(found, name)
		}
	}
	return found, nil
}

func checkExistingGatewayCollision(ctx context.Context, targetStateDir string) error {
	probeCtx, cancel := context.WithTimeout(ctx, dockerProbeTimeout)
	defer cancel()
	existingDir, err := defaultDocker.inspectComposeWorkingDir(probeCtx, "agbr-gateway")
	if err != nil || existingDir == "" || samePath(existingDir, targetStateDir) {
		return nil
	}
	if !checkIsRoot() && (samePath(existingDir, legacyRootStateDir) || checkStateDirAccess(existingDir, accessWriteState) == stateDirInaccessible) {
		return fmt.Errorf(
			"existing agbr-gateway container is already managed from %s (likely installed with `sudo`), which conflicts with %s.\n%s",
			existingDir,
			targetStateDir,
			formatLegacyMigrationGuidance(existingDir, targetStateDir),
		)
	}
	if checkIsRoot() {
		if ownerUID, ok := lookupFileOwnerUID(existingDir); ok && ownerUID != 0 {
			return fmt.Errorf(
				"existing non-root agbr-kit stack is already configured at %s (owned by UID %d); re-run `agbr setup -a` without `sudo`, or stop it first before setting up %s",
				existingDir,
				ownerUID,
				targetStateDir,
			)
		}
	}
	if !pathExistsOrPermissionDenied(filepath.Join(existingDir, "docker-compose.yml")) {
		return fmt.Errorf(
			"existing agbr-gateway container references %s, but docker-compose.yml was not found there (target: %s); remove the stale container first with `docker rm -f agbr-gateway agbr-browser`",
			existingDir,
			targetStateDir,
		)
	}
	quotedExisting := formatShellPath(existingDir)
	return fmt.Errorf(
		"existing agbr-gateway container is already configured at %s (target: %s); re-run `agbr setup --state-dir %s` or remove the existing stack first with `agbr destroy --state-dir %s`",
		existingDir,
		targetStateDir,
		quotedExisting,
		quotedExisting,
	)
}

func ensureDockerReady(ctx context.Context, opts dockerReadyOptions) error {
	readyErr := defaultDocker.checkComposeReady(ctx)
	if readyErr == nil {
		return nil
	}
	if opts.NoInstall {
		if errors.Is(readyErr, errDockerPermissionDenied) {
			return readyErr
		}
		return fmt.Errorf("Docker Engine or Docker Compose v2 is missing (--no-install-docker set): %w. Install Docker manually: https://docs.docker.com/engine/install/", readyErr)
	}
	if defaultDocker.deps.goos != "linux" {
		if errors.Is(readyErr, errDockerPermissionDenied) {
			return readyErr
		}
		return fmt.Errorf("Docker is not ready on %s (%w); start Docker Desktop / OrbStack / Colima (or install Docker) and re-run `agbr setup -a`", defaultDocker.deps.goos, readyErr)
	}
	if errors.Is(readyErr, errDockerPermissionDenied) {
		fmt.Fprintln(opts.Stdout, "[setup] Docker daemon socket is not accessible to current user; running embedded scripts/install-vps.sh to configure 'docker' group membership...")
	} else {
		fmt.Fprintln(opts.Stdout, "[setup] Docker Engine or Compose v2 not found; running embedded scripts/install-vps.sh...")
	}

	// Execute from a temp file so stdin stays attached to the operator's TTY for interactive sudo.
	tmpScript, err := os.CreateTemp("", "agbr-install-vps-*.sh")
	if err != nil {
		return fmt.Errorf("create temp install script: %w", err)
	}
	tmpPath := tmpScript.Name()
	defer os.Remove(tmpPath)

	if err := tmpScript.Chmod(0o700); err != nil {
		_ = tmpScript.Close()
		return fmt.Errorf("chmod temp install script: %w", err)
	}
	if _, err := tmpScript.WriteString(scripts.InstallVpsScript); err != nil {
		_ = tmpScript.Close()
		return fmt.Errorf("write temp install script: %w", err)
	}
	if err := tmpScript.Close(); err != nil {
		return fmt.Errorf("close temp install script: %w", err)
	}

	cmd := exec.CommandContext(ctx, "bash", tmpPath)
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("embedded Docker installation failed: %w", err)
	}

	defaultDocker.resetMode()
	if err := defaultDocker.checkComposeReady(ctx); err != nil {
		if errors.Is(err, errDockerPermissionDenied) {
			return err
		}
		return fmt.Errorf("Docker installed, but current shell cannot reach Docker daemon yet: %w", err)
	}
	return nil
}

func newLoopbackHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
}

func checkPortAvailableOrSelf(port int) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		_ = ln.Close()
		return nil
	}
	// Idempotent re-run: allow only if our own agbr-gateway is responding on /health.
	client := newLoopbackHTTPClient(2 * time.Second)
	resp, httpErr := client.Get(fmt.Sprintf("http://%s/health", addr))
	if httpErr == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable {
			var health protocol.HealthResponse
			if decErr := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&health); decErr == nil &&
				health.ProtocolVersion > 0 && strings.TrimSpace(health.ServerVersion) != "" {
				return nil
			}
		}
	}
	return fmt.Errorf("port %s is already in use by another process: %w", addr, err)
}

func keystoreOwner() auth.KeystoreWriteOwner {
	if checkIsRoot() {
		return auth.KeystoreWriteOwner{UID: DefaultGatewayUID, GID: DefaultGatewayGID}
	}
	return auth.DefaultKeystoreOwner
}

func initOrReuseKeystore(stateDir, label string, rotate bool) (string, string, bool, error) {
	keysDir := filepath.Join(stateDir, "keys")
	keysFile := KeysPath(stateDir)

	if err := ensureKeysDirOwnership(keysDir); err != nil {
		return "", "", false, err
	}

	if _, err := os.Stat(keysFile); err == nil {
		ks, loadErr := auth.LoadKeystore(keysFile)
		if loadErr == nil {
			active := activeKeyRecords(ks.List())
			if len(active) > 0 && !rotate {
				return "", active[0].Kid, true, nil
			}
			if len(active) > 0 && rotate {
				rawKey, rec, err := auth.RotateOwned(keysFile, active[0].Kid, keystoreOwner())
				if err != nil {
					return "", "", false, fmt.Errorf("rotate existing key: %w", err)
				}
				return rawKey, rec.Kid, false, nil
			}
		}
	}

	rawKey, rec, err := auth.AddOwned(keysFile, auth.AddKeyOptions{
		Label: label,
		Owner: keystoreOwner(),
	})
	if err != nil {
		return "", "", false, fmt.Errorf("initialize keystore: %w", err)
	}
	return rawKey, rec.Kid, false, nil
}

func ensureKeysDirOwnership(keysDir string) error {
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", keysDir, err)
	}
	if err := os.Chmod(keysDir, 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", keysDir, err)
	}
	if err := ChownIfRoot(keysDir, DefaultGatewayUID, DefaultGatewayGID); err != nil {
		return fmt.Errorf("chown %s: %w", keysDir, err)
	}
	return nil
}

func activeKeyRecords(records []auth.KeyRecord) []auth.KeyRecord {
	var out []auth.KeyRecord
	for _, r := range records {
		if r.RevokedAt == nil {
			out = append(out, r)
		}
	}
	return out
}

// WaitForHealth requires verified renderer readiness.
func WaitForHealth(ctx context.Context, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := newLoopbackHTTPClient(3 * time.Second)
	targetURL := fmt.Sprintf("http://127.0.0.1:%d/health", port)

	lastState := "not_tested"
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			var health protocol.HealthResponse
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&health)
			_ = resp.Body.Close()
			if decErr == nil && health.BrowserReadiness != nil {
				lastState = health.BrowserReadiness.State
				if lastState == "blocked" {
					return fmt.Errorf("sandboxed renderer preflight blocked (%s); inspect browser logs before retrying", health.BrowserReadiness.Reason)
				}
			}
			if decErr == nil && resp.StatusCode == http.StatusOK && health.RendererReady() {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for sandboxed renderer readiness at %s (last state: %s)", timeout, targetURL, lastState)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(HealthPollInterval):
		}
	}
}

func printSetupSummary(out io.Writer, res *SetupResult) {
	fmt.Fprintf(out, "\nagbr-kit server is configured (%s)\n", res.StateDir)
	fmt.Fprintf(out, "  Gateway loopback port : 127.0.0.1:%d\n", res.GatewayPort)
	fmt.Fprintf(out, "  Browser memory limit  : %d MiB (shm %d MiB)\n", res.Sizing.BrowserMemLimitMiB, res.Sizing.BrowserShmSizeMiB)
	fmt.Fprintf(out, "  Workers               : warm=%d max=%d sessions/worker=%d\n", res.Sizing.WarmWorkers, res.Sizing.MaxWorkers, res.Sizing.TargetSessionsPerWorker)
	printNextStep(out, res)
}

// printNextStep tells the operator how to connect. The key stays outside the copy-paste block so
// that it does not end up in an agent's chat history.
func printNextStep(out io.Writer, res *SetupResult) {
	portFlag := ""
	if res.GatewayPort != DefaultGatewayPort {
		portFlag = fmt.Sprintf(" --port %d", res.GatewayPort)
	}
	target, guessed := sshTargetHint(os.Getenv("USER"), os.Getenv("SSH_CONNECTION"))
	connect := fmt.Sprintf("npx -y @agbr-kit/mcp init --ssh %s --write%s", target, portFlag)

	fmt.Fprintf(out, "\nNext step: run this on YOUR computer, not on this server:\n\n  %s\n\n", connect)
	if !guessed {
		fmt.Fprintf(out, "Replace %s with how you SSH to this server (use --ssh local if Docker runs on your own computer).\n", target)
	}
	fmt.Fprintln(out, "It gets its own connect key over SSH and asks which of your agents to set up.")
	fmt.Fprintln(out, "For this project only, add: --scope workspace")
	fmt.Fprintf(out, "\nOr paste this to your coding agent:\n\n  Connect me to my agbr-kit server. Run `%s --client <your agent name>`, then run the doctor command it prints.\n", connect)

	fmt.Fprintln(out, "\nOnly if your computer cannot SSH to this server:")
	fmt.Fprintf(out, "  Forward port %d to your computer, then run: npx -y @agbr-kit/mcp init --ssh local --write%s\n", res.GatewayPort, portFlag)
	if !res.ReusedKey && res.ConnectKey != "" {
		fmt.Fprintf(out, "  Connect key, the password for this server (shown once):\n  %s\n", res.ConnectKey)
		return
	}
	fmt.Fprintln(out, "  Get a connect key (the password for this server) with: agbr keys create")
}

var plainUserName = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

// sshTargetHint guesses user@address from the SSH session running setup. It gives up on a private
// address or another SSH port, which the operator's own computer may not reach that way.
func sshTargetHint(user, sshConnection string) (target string, guessed bool) {
	// The hint is pasted into a shell, so an unusual name is left for the operator to fill in.
	if !plainUserName.MatchString(user) {
		user = "user"
	}
	// SSH_CONNECTION is "client-ip client-port server-ip server-port".
	if fields := strings.Fields(sshConnection); len(fields) == 4 && fields[3] == "22" {
		ip := net.ParseIP(fields[2])
		if ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			return user + "@" + ip.String(), true
		}
	}
	return user + "@your-server", false
}

func formatNPXMCPConfigSnippet(gatewayPort int, rawKey string) string {
	return fmt.Sprintf(`{
  "mcpServers": {
    "agbr-kit": {
      "command": "npx",
      "args": ["-y", "-q", "@agbr-kit/mcp", "--ssh", "<user@vps-host>"%s],
      "env": {
        "AGBR_KEY": "%s",
        "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "NPM_CONFIG_LOGLEVEL": "error"
      }
    }
  }
}
`, formatOptionalPortArg(gatewayPort), rawKey)
}

func formatOptionalPortArg(port int) string {
	if port <= 0 || port == DefaultGatewayPort {
		return ""
	}
	return fmt.Sprintf(`, "--port", "%d"`, port)
}

func (p prompter) askInt(spec intPrompt) int {
	fmt.Fprintf(p.out, "%s [%d]: ", spec.Label, spec.Default)
	line, err := p.in.ReadString('\n')
	if err != nil && len(line) == 0 {
		return spec.Default
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return spec.Default
	}
	n, convErr := strconv.Atoi(trimmed)
	if convErr != nil || n < spec.Min || n > spec.Max {
		fmt.Fprintf(p.out, "  invalid value %q; using default %d\n", trimmed, spec.Default)
		return spec.Default
	}
	return n
}

func (p prompter) askString(label, def string) string {
	fmt.Fprintf(p.out, "%s [%s]: ", label, def)
	line, err := p.in.ReadString('\n')
	if err != nil && len(line) == 0 {
		return def
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return def
	}
	return trimmed
}
