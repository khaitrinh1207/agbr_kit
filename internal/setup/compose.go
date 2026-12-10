// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/deploy"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
)

const (
	DefaultGatewayUID        = 1001
	DefaultGatewayGID        = 10000
	DefaultGatewayPort       = 9300
	DefaultSessionTTLMinutes = 30
	MinHostRAMMiB            = 4096
	MinFreeDiskMiB           = 12288
	MinBrowserMemMiB         = 2560
	HostReserveRAMMiB        = 1024
	MinShmMiB                = 512
	MaxShmMiB                = 1536
	DefaultSessionsPerWorker = 4
	DefaultDirectAllowPorts  = "80,443"
	DefaultMCPToolMode       = "code"
	DefaultGatewayImageRepo  = "ghcr.io/khaitrinh1207/agbr-kit-gateway"
	DefaultBrowserImageRepo  = "ghcr.io/khaitrinh1207/agbr-kit-browser"
	DefaultGatewayImageTag   = "v1"
	DefaultBrowserImageTag   = "v1"
)

// Image references optionally injected via -ldflags during release builds.
var (
	GatewayImageRepo   = DefaultGatewayImageRepo
	BrowserImageRepo   = DefaultBrowserImageRepo
	GatewayImageTag    = DefaultGatewayImageTag
	BrowserImageTag    = DefaultBrowserImageTag
	GatewayImageDigest = ""
	BrowserImageDigest = ""
)

// GatewayImageRef returns the pinned digest image reference when available, otherwise repo:tag.
func GatewayImageRef(overrideTag string) string {
	if tag := strings.TrimSpace(overrideTag); tag != "" {
		return formatImageRef(GatewayImageRepo, tag, "")
	}
	return formatImageRef(GatewayImageRepo, GatewayImageTag, GatewayImageDigest)
}

// BrowserImageRef returns the pinned digest image reference when available, otherwise repo:tag.
func BrowserImageRef(overrideTag string) string {
	if tag := strings.TrimSpace(overrideTag); tag != "" {
		return formatImageRef(BrowserImageRepo, tag, "")
	}
	return formatImageRef(BrowserImageRepo, BrowserImageTag, BrowserImageDigest)
}

func formatImageRef(repo, tag, digest string) string {
	if d := strings.TrimSpace(digest); d != "" {
		if strings.HasPrefix(d, "sha256:") {
			return repo + "@" + d
		}
		return repo + "@sha256:" + d
	}
	if strings.HasPrefix(tag, "sha256:") {
		return repo + "@" + tag
	}
	if tag == "" {
		tag = "v1"
	}
	return repo + ":" + tag
}

// SizingConfig holds deterministic container memory, /dev/shm, and worker sizing.
type SizingConfig struct {
	BrowserMemLimitMiB      int
	BrowserShmSizeMiB       int
	WarmWorkers             int
	MaxWorkers              int
	TargetSessionsPerWorker int
}

// ComputeAutoSizing calculates container memory and worker limits from host physical RAM.
func ComputeAutoSizing(hostRAMMiB int64) (SizingConfig, error) {
	if hostRAMMiB < MinHostRAMMiB {
		return SizingConfig{}, fmt.Errorf("host RAM %d MiB is below minimum required %d MiB (4 GiB)", hostRAMMiB, MinHostRAMMiB)
	}
	seventyFivePct := (hostRAMMiB * 3) / 4
	leavingHostReserve := hostRAMMiB - HostReserveRAMMiB
	browserMem := seventyFivePct
	if leavingHostReserve < browserMem {
		browserMem = leavingHostReserve
	}
	if browserMem < MinBrowserMemMiB {
		browserMem = MinBrowserMemMiB
	}
	return ComputeSizingFromBrowserMem(int(browserMem))
}

// ComputeSizingFromBrowserMem computes /dev/shm and worker counts from an explicit browser RAM ceiling.
func ComputeSizingFromBrowserMem(browserMemMiB int) (SizingConfig, error) {
	if browserMemMiB < MinBrowserMemMiB {
		return SizingConfig{}, fmt.Errorf("browser RAM ceiling %d MiB is below minimum %d MiB", browserMemMiB, MinBrowserMemMiB)
	}
	shm := clampInt(browserMemMiB/4, MinShmMiB, MaxShmMiB)
	warm := clampInt(browserMemMiB/4096, 1, 2)
	maxW := clampInt(browserMemMiB/1024, 2, 12)
	return SizingConfig{
		BrowserMemLimitMiB:      browserMemMiB,
		BrowserShmSizeMiB:       shm,
		WarmWorkers:             warm,
		MaxWorkers:              maxW,
		TargetSessionsPerWorker: DefaultSessionsPerWorker,
	}, nil
}

// RenderOptions configures rendering of Compose, seccomp, and .env files into StateDir.
type RenderOptions struct {
	StateDir              string
	GatewayUID            int
	GatewayUIDSet         bool // When true, preserves explicit GatewayUID: 0 (Rootless Docker) instead of defaulting to DefaultGatewayUID.
	GatewayPort           int
	Sizing                SizingConfig
	SessionTTLMs          int
	GatewayImage          string
	BrowserImage          string
	DirectAllowPorts      string
	MCPToolMode           string
	MCPAllowModeOverride  string
	GatewayAllowedHosts   string
	GatewayAllowedOrigins string
}

// RenderStateDir writes docker-compose.yml, chrome-seccomp.json, and .env into opts.StateDir.
func RenderStateDir(opts RenderOptions) error {
	if strings.TrimSpace(opts.StateDir) == "" {
		return fmt.Errorf("state directory is required")
	}
	if absDir, err := normalizeStateDirPath(opts.StateDir); err == nil {
		opts.StateDir = absDir
	}
	if opts.GatewayPort <= 0 || opts.GatewayPort > 65535 {
		return fmt.Errorf("invalid gateway port %d", opts.GatewayPort)
	}
	if !opts.GatewayUIDSet && opts.GatewayUID <= 0 {
		opts.GatewayUID = DefaultGatewayUID
	}
	if opts.GatewayUID < 0 {
		return fmt.Errorf("invalid gateway UID %d", opts.GatewayUID)
	}
	if opts.SessionTTLMs <= 0 {
		opts.SessionTTLMs = DefaultSessionTTLMinutes * 60 * 1000
	}
	gwImage := strings.TrimSpace(opts.GatewayImage)
	if gwImage == "" {
		gwImage = GatewayImageRef("")
	}
	brImage := strings.TrimSpace(opts.BrowserImage)
	if brImage == "" {
		brImage = BrowserImageRef("")
	}
	directPorts := strings.TrimSpace(opts.DirectAllowPorts)
	if directPorts == "" {
		directPorts = DefaultDirectAllowPorts
	}
	toolMode := strings.TrimSpace(opts.MCPToolMode)
	if toolMode == "" {
		toolMode = DefaultMCPToolMode
	}

	if err := os.MkdirAll(opts.StateDir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	keysDir := filepath.Join(opts.StateDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return fmt.Errorf("create keys dir: %w", err)
	}
	if err := os.Chmod(keysDir, 0o700); err != nil {
		return fmt.Errorf("chmod keys dir: %w", err)
	}

	renderedCompose := strings.ReplaceAll(deploy.ComposeTemplate, "__AGBR_GATEWAY_IMAGE__", gwImage)
	renderedCompose = strings.ReplaceAll(renderedCompose, "__AGBR_BROWSER_IMAGE__", brImage)

	composePath := filepath.Join(opts.StateDir, "docker-compose.yml")
	if err := fileutil.WriteAtomic(composePath, []byte(renderedCompose), fileutil.AtomicWriteOptions{
		Perm:     0o644,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write docker-compose.yml: %w", err)
	}

	seccompPath := filepath.Join(opts.StateDir, "chrome-seccomp.json")
	if err := fileutil.WriteAtomic(seccompPath, deploy.ChromeSeccompJSON, fileutil.AtomicWriteOptions{
		Perm:     0o644,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write chrome-seccomp.json: %w", err)
	}

	opts.GatewayImage = gwImage
	opts.BrowserImage = brImage
	opts.DirectAllowPorts = directPorts
	opts.MCPToolMode = toolMode
	envContent := buildEnvFile(opts)
	envPath := filepath.Join(opts.StateDir, ".env")
	if err := fileutil.WriteAtomic(envPath, []byte(envContent), fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write .env: %w", err)
	}
	return nil
}

func buildEnvFile(opts RenderOptions) string {
	var b strings.Builder
	fmt.Fprintf(&b, "AGBR_STATE_DIR=%s\n", opts.StateDir)
	fmt.Fprintf(&b, "AGBR_GATEWAY_UID=%d\n", opts.GatewayUID)
	fmt.Fprintf(&b, "GATEWAY_PORT=%d\n", opts.GatewayPort)
	fmt.Fprintf(&b, "AGBR_GATEWAY_IMAGE=%s\n", opts.GatewayImage)
	fmt.Fprintf(&b, "AGBR_BROWSER_IMAGE=%s\n", opts.BrowserImage)
	fmt.Fprintf(&b, "BROWSER_MEM_LIMIT=%dm\n", opts.Sizing.BrowserMemLimitMiB)
	fmt.Fprintf(&b, "BROWSER_SHM_SIZE=%dm\n", opts.Sizing.BrowserShmSizeMiB)
	fmt.Fprintf(&b, "WARM_WORKERS=%d\n", opts.Sizing.WarmWorkers)
	fmt.Fprintf(&b, "MAX_WORKERS=%d\n", opts.Sizing.MaxWorkers)
	fmt.Fprintf(&b, "TARGET_SESSIONS_PER_WORKER=%d\n", opts.Sizing.TargetSessionsPerWorker)
	fmt.Fprintf(&b, "SESSION_TTL_MS=%d\n", opts.SessionTTLMs)
	fmt.Fprintf(&b, "DIRECT_ALLOW_PORTS=%s\n", opts.DirectAllowPorts)
	fmt.Fprintf(&b, "MCP_TOOL_MODE=%s\n", opts.MCPToolMode)
	if override := strings.TrimSpace(opts.MCPAllowModeOverride); override != "" {
		fmt.Fprintf(&b, "MCP_ALLOW_MODE_OVERRIDE=%s\n", override)
	}
	if hosts := strings.TrimSpace(opts.GatewayAllowedHosts); hosts != "" {
		fmt.Fprintf(&b, "GATEWAY_ALLOWED_HOSTS=%s\n", hosts)
	}
	if origins := strings.TrimSpace(opts.GatewayAllowedOrigins); origins != "" {
		fmt.Fprintf(&b, "GATEWAY_ALLOWED_ORIGINS=%s\n", origins)
	}
	return b.String()
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
