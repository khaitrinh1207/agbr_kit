// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/deploy"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
)

const (
	DefaultGatewayUID        = 1001
	DefaultGatewayGID        = 10000
	DefaultGatewayPort       = 9300
	DefaultSessionTTLMinutes = 30
	MinHostRAMMiB            = MinBrowserMemMiB + HostReserveRAMMiB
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

	// Auto sizing reserves more for the host above these sizes (HostReserveRAMMiB below them).
	mediumHostRAMMiB     = 8192
	mediumHostReserveMiB = 1536
	largeHostRAMMiB      = 16384
	largeHostReserveMiB  = 2048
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
		return SizingConfig{}, fmt.Errorf("host RAM %d MiB is below minimum required %d MiB", hostRAMMiB, MinHostRAMMiB)
	}
	// Above each breakpoint the reserve grows only with the memory beyond it, so a larger
	// host never gets a smaller browser budget.
	reserve := int64(HostReserveRAMMiB)
	switch {
	case hostRAMMiB > largeHostRAMMiB:
		reserve = min(largeHostReserveMiB, mediumHostReserveMiB+hostRAMMiB-largeHostRAMMiB)
	case hostRAMMiB > mediumHostRAMMiB:
		reserve = min(mediumHostReserveMiB, HostReserveRAMMiB+hostRAMMiB-mediumHostRAMMiB)
	}
	return ComputeSizingFromBrowserMem(int(hostRAMMiB - reserve))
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
	// ExtraEnv carries forward operator-customized .env keys (e.g. CHROMIUM_NO_SANDBOX, DEFAULT_TIMEZONE)
	// across setup re-runs without overwriting managed fields above.
	ExtraEnv map[string]string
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

	if err := renderComposeAndSeccomp(opts.StateDir, gwImage, brImage); err != nil {
		return err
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

func renderComposeAndSeccomp(stateDir, gwImage, brImage string) error {
	renderedCompose := strings.ReplaceAll(deploy.ComposeTemplate, "__AGBR_GATEWAY_IMAGE__", gwImage)
	renderedCompose = strings.ReplaceAll(renderedCompose, "__AGBR_BROWSER_IMAGE__", brImage)

	composePath := filepath.Join(stateDir, "docker-compose.yml")
	if err := fileutil.WriteAtomic(composePath, []byte(renderedCompose), fileutil.AtomicWriteOptions{
		Perm:     0o644,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write docker-compose.yml: %w", err)
	}

	seccompPath := filepath.Join(stateDir, "chrome-seccomp.json")
	if err := fileutil.WriteAtomic(seccompPath, deploy.ChromeSeccompJSON, fileutil.AtomicWriteOptions{
		Perm:     0o644,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write chrome-seccomp.json: %w", err)
	}
	return nil
}

func buildEnvFile(opts RenderOptions) string {
	var b strings.Builder
	managed := make(map[string]struct{}, 16)
	writeKV := func(k, v string) {
		managed[k] = struct{}{}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	writeKV("AGBR_STATE_DIR", opts.StateDir)
	writeKV("AGBR_GATEWAY_UID", fmt.Sprintf("%d", opts.GatewayUID))
	writeKV("GATEWAY_PORT", fmt.Sprintf("%d", opts.GatewayPort))
	writeKV("AGBR_GATEWAY_IMAGE", opts.GatewayImage)
	writeKV("AGBR_BROWSER_IMAGE", opts.BrowserImage)
	writeKV("BROWSER_MEM_LIMIT", fmt.Sprintf("%dm", opts.Sizing.BrowserMemLimitMiB))
	writeKV("BROWSER_SHM_SIZE", fmt.Sprintf("%dm", opts.Sizing.BrowserShmSizeMiB))
	writeKV("WARM_WORKERS", fmt.Sprintf("%d", opts.Sizing.WarmWorkers))
	writeKV("MAX_WORKERS", fmt.Sprintf("%d", opts.Sizing.MaxWorkers))
	writeKV("TARGET_SESSIONS_PER_WORKER", fmt.Sprintf("%d", opts.Sizing.TargetSessionsPerWorker))
	writeKV("SESSION_TTL_MS", fmt.Sprintf("%d", opts.SessionTTLMs))
	writeKV("DIRECT_ALLOW_PORTS", opts.DirectAllowPorts)
	writeKV("MCP_TOOL_MODE", opts.MCPToolMode)
	if override := strings.TrimSpace(opts.MCPAllowModeOverride); override != "" {
		writeKV("MCP_ALLOW_MODE_OVERRIDE", override)
	} else {
		managed["MCP_ALLOW_MODE_OVERRIDE"] = struct{}{}
	}
	if hosts := strings.TrimSpace(opts.GatewayAllowedHosts); hosts != "" {
		writeKV("GATEWAY_ALLOWED_HOSTS", hosts)
	} else {
		managed["GATEWAY_ALLOWED_HOSTS"] = struct{}{}
	}
	if origins := strings.TrimSpace(opts.GatewayAllowedOrigins); origins != "" {
		writeKV("GATEWAY_ALLOWED_ORIGINS", origins)
	} else {
		managed["GATEWAY_ALLOWED_ORIGINS"] = struct{}{}
	}

	if len(opts.ExtraEnv) > 0 {
		extraKeys := make([]string, 0, len(opts.ExtraEnv))
		for k, v := range opts.ExtraEnv {
			cleanKey := strings.TrimSpace(k)
			if cleanKey == "" || strings.ContainsAny(cleanKey, "=\r\n \t") {
				continue
			}
			if _, isManaged := managed[cleanKey]; isManaged {
				continue
			}
			if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\r\n") {
				continue
			}
			extraKeys = append(extraKeys, cleanKey)
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			fmt.Fprintf(&b, "%s=%s\n", k, strings.TrimSpace(opts.ExtraEnv[k]))
		}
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
