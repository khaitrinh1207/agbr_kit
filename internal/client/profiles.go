// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

const (
	ProfilesVersion          = 1
	DefaultRemotePort        = 9300
	ProjectConfigFilename    = ".agbr.json"
	EnvProfilesFile          = "AGBR_PROFILES_FILE"
	EnvSSH                   = "AGBR_SSH"
	EnvURL                   = "AGBR_URL"
	EnvPort                  = "AGBR_PORT"
	EnvTLSCA                 = "AGBR_TLS_CA"
	EnvTLSClientCert         = "AGBR_TLS_CLIENT_CERT"
	EnvTLSClientKey          = "AGBR_TLS_CLIENT_KEY"
	EnvKey                   = "AGBR_KEY"
	EnvKeyFile               = "AGBR_KEY_FILE"
	EnvMode                  = "AGBR_MODE"
	EnvSessionName           = "AGBR_SESSION_NAME"
	EnvTimezone              = "AGBR_TIMEZONE"
	EnvLocale                = "AGBR_LOCALE"
	EnvVPNDomains            = "AGBR_VPN_DOMAINS"
	EnvVPNCIDRs              = "AGBR_VPN_CIDRS"
	EnvAllowPorts            = "AGBR_ALLOW_PORTS"
	EnvLocalPorts            = "AGBR_LOCAL_PORTS"
	EnvLocalCA               = "AGBR_LOCAL_CA"
	EnvLocalTLSSPKI          = "AGBR_LOCAL_TLS_SPKI"
	EnvLocalTLSInsecurePorts = "AGBR_LOCAL_TLS_INSECURE_PORTS"
	EnvUploadDir             = "AGBR_UPLOAD_DIR"
	EnvDownloadDir           = "AGBR_DOWNLOAD_DIR"
	EnvMaxContexts           = "AGBR_MAX_CONTEXTS"
	EnvSSHBin                = "AGBR_SSH_BIN"
	DefaultWatchInterval     = 2 * time.Second

	TransportSSH   = "ssh"
	TransportLocal = "local"
	TransportHTTPS = "https"
)

// VPNRuleSet bundles merged Mode B domains, CIDRs, port allowlists, and FE dev localPorts.
type VPNRuleSet struct {
	Domains     []string
	CIDRs       []netip.Prefix
	CIDRStrings []string
	AllowPorts  []int
	LocalPorts  []int
}

// WatchRulesOptions configures polling of profiles.json and .agbr.json.
type WatchRulesOptions struct {
	Resolve  ResolveOptions
	Interval time.Duration
	OnChange func(rules VPNRuleSet)
}

// ProfilesFile represents ~/.agbr/profiles.json (mode 0600).
type ProfilesFile struct {
	Version        int                `json:"version"`
	DefaultProfile string             `json:"defaultProfile"`
	Profiles       map[string]Profile `json:"profiles"`
}

// Profile holds connection settings for a remote VPS (ssh), TLS/WebSocket endpoint (https), or local Docker host (local).
type Profile struct {
	Transport             string   `json:"transport"` // "ssh", "local", or "https"
	SSHTarget             string   `json:"sshTarget"`
	EndpointURL           string   `json:"endpointUrl,omitempty"` // https://... or wss://... when transport == "https"
	TLSCAFile             string   `json:"tlsCaFile,omitempty"`
	TLSClientCert         string   `json:"tlsClientCert,omitempty"`
	TLSClientKey          string   `json:"tlsClientKey,omitempty"`
	RemotePort            int      `json:"remotePort"`
	ConnectKey            string   `json:"connectKey"`
	VPNDomains            []string `json:"vpnDomains"`
	VPNCIDRs              []string `json:"vpnCidrs"`
	AllowPorts            []int    `json:"allowPorts"`
	LocalPorts            []int    `json:"localPorts,omitempty"`
	LocalCA               []string `json:"localCa,omitempty"`
	LocalTLSSPKI          []string `json:"localTlsSpki,omitempty"`
	LocalTLSInsecurePorts []int    `json:"localTlsInsecurePorts,omitempty"`
}

// ProjectConfig represents a project-local .agbr.json file.
type ProjectConfig struct {
	Profile     string   `json:"profile,omitempty"`
	SessionName string   `json:"sessionName,omitempty"`
	Timezone    string   `json:"timezone,omitempty"`
	Locale      string   `json:"locale,omitempty"`
	VPNDomains  []string `json:"vpnDomains,omitempty"`
	VPNCIDRs    []string `json:"vpnCidrs,omitempty"`
	// AllowPorts, LocalPorts, and LocalTLS fields are parsed strictly to detect and reject unauthorized overrides.
	AllowPorts            []int    `json:"allowPorts,omitempty"`
	LocalPorts            []int    `json:"localPorts,omitempty"`
	LocalCA               []string `json:"localCa,omitempty"`
	LocalTLSSPKI          []string `json:"localTlsSpki,omitempty"`
	LocalTLSInsecurePorts []int    `json:"localTlsInsecurePorts,omitempty"`
}

// EffectiveProfile is the merged, validated configuration for one client invocation.
type EffectiveProfile struct {
	Name                  string
	SessionName           string
	Timezone              string
	Locale                string
	Profile               Profile
	ProfilesPath          string
	ProjectConfigPath     string
	VPNDomains            []string
	VPNCIDRs              []netip.Prefix
	VPNCIDRStrings        []string
	AllowPorts            []int
	LocalPorts            []int
	LocalCA               []string
	LocalTLSSPKI          []string
	LocalTLSInsecurePorts []int
}

// ResolveOptions controls profile, inline zero-init, and project config discovery.
type ResolveOptions struct {
	Profiles                    *ProfilesFile // used instead of reading ProfilesPath, to check profiles before saving them
	ProfilesPath                string
	ProfileName                 string
	WorkDir                     string
	FallbackWorkDirs            []string
	InlineSSH                   string
	InlineURL                   string
	InlineTLSCAFile             string
	InlineTLSClientCert         string
	InlineTLSClientKey          string
	InlinePort                  int
	InlineKey                   string
	InlineKeyFile               string
	InlineVPNDomains            []string
	InlineVPNCIDRs              []string
	InlineAllowPorts            []int
	InlineLocalPorts            []int
	InlineLocalCA               []string
	InlineLocalTLSSPKI          []string
	InlineLocalTLSInsecurePorts []int
}

// DefaultProfilesPath returns ~/.agbr/profiles.json (or AGBR_PROFILES_FILE override).
func DefaultProfilesPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvProfilesFile)); env != "" {
		// An env file or agent config passes "~" through without a shell to expand it.
		return filepath.Clean(ExpandHomePath(env)), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".agbr", "profiles.json"), nil
}

// LoadProfiles reads and validates profiles.json.
func LoadProfiles(path string) (*ProfilesFile, error) {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultProfilesPath()
		if err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profiles %s: %w", path, err)
	}
	var pf ProfilesFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("parse profiles %s: %w", path, err)
	}
	if pf.Version != ProfilesVersion {
		return nil, fmt.Errorf("unsupported profiles.json version %d (want %d)", pf.Version, ProfilesVersion)
	}
	if pf.Profiles == nil {
		pf.Profiles = make(map[string]Profile)
	}
	return &pf, nil
}

// SaveProfiles atomically persists profiles.json with 0700 parent dir and 0600 file permissions.
func SaveProfiles(path string, pf *ProfilesFile) error {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultProfilesPath()
		if err != nil {
			return err
		}
	}
	if pf.Version == 0 {
		pf.Version = ProfilesVersion
	}
	if pf.Profiles == nil {
		pf.Profiles = make(map[string]Profile)
	}
	data, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profiles: %w", err)
	}
	data = append(data, '\n')
	return fileutil.WriteAtomic(path, data, fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o700,
		ChownUID: -1,
		ChownGID: -1,
	})
}

// LoadProjectConfig reads a .agbr.json file.
func LoadProjectConfig(path string) (*ProjectConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var cfg ProjectConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &cfg, nil
}

// SaveProjectConfig atomically persists a .agbr.json file (never writing AllowPorts).
func SaveProjectConfig(path string, cfg *ProjectConfig) error {
	clean := struct {
		Profile     string   `json:"profile,omitempty"`
		SessionName string   `json:"sessionName,omitempty"`
		Timezone    string   `json:"timezone,omitempty"`
		Locale      string   `json:"locale,omitempty"`
		VPNDomains  []string `json:"vpnDomains,omitempty"`
		VPNCIDRs    []string `json:"vpnCidrs,omitempty"`
		LocalPorts  []int    `json:"localPorts,omitempty"`
	}{
		Profile:     strings.TrimSpace(cfg.Profile),
		SessionName: strings.TrimSpace(cfg.SessionName),
		Timezone:    strings.TrimSpace(cfg.Timezone),
		Locale:      strings.TrimSpace(cfg.Locale),
		VPNDomains:  cfg.VPNDomains,
		VPNCIDRs:    cfg.VPNCIDRs,
		LocalPorts:  cfg.LocalPorts,
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	data = append(data, '\n')
	return fileutil.WriteAtomic(path, data, fileutil.AtomicWriteOptions{
		Perm:     0o644,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	})
}

// FindProjectConfig walks upward from cwd looking for .agbr.json,
// stopping at the repository git root (.git), $HOME, or filesystem root.
func FindProjectConfig(cwd string) (string, *ProjectConfig, error) {
	if strings.TrimSpace(cwd) == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return "", nil, err
		}
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", nil, err
	}
	homeDir, _ := os.UserHomeDir()
	absHome := ""
	if homeDir != "" {
		absHome, _ = filepath.Abs(homeDir)
	}

	cur := absCwd
	for {
		candidate := filepath.Join(cur, ProjectConfigFilename)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			cfg, loadErr := LoadProjectConfig(candidate)
			if loadErr != nil {
				return candidate, nil, loadErr
			}
			return candidate, cfg, nil
		}

		// Stop walking if we reached git root or $HOME.
		if _, gitErr := os.Stat(filepath.Join(cur, ".git")); gitErr == nil {
			return "", nil, nil
		}
		if absHome != "" && fileutil.SameCleanPath(cur, absHome) {
			return "", nil, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil, nil
		}
		cur = parent
	}
}

// ResolveEffectiveProfile loads profiles.json (or builds an inline zero-init profile when
// InlineSSH is set), merges optional .agbr.json, and enforces fail-closed security rules.
func ResolveEffectiveProfile(opts ResolveOptions) (*EffectiveProfile, error) {
	projPath, projCfg, err := FindProjectConfig(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	if projCfg == nil {
		for _, fallbackDir := range opts.FallbackWorkDirs {
			if strings.TrimSpace(fallbackDir) == "" {
				continue
			}
			projPath, projCfg, err = FindProjectConfig(fallbackDir)
			if err != nil {
				return nil, err
			}
			if projCfg != nil {
				break
			}
		}
	}

	var (
		name         string
		prof         Profile
		profilesPath string
	)
	if strings.TrimSpace(opts.InlineSSH) != "" || strings.TrimSpace(opts.InlineURL) != "" {
		name, prof, err = buildInlineProfile(opts)
		if err != nil {
			return nil, err
		}
	} else {
		name, prof, profilesPath, err = loadProfileFromFile(opts, projCfg)
		if err != nil {
			return nil, err
		}
		if opts.InlinePort > 0 {
			prof.RemotePort = opts.InlinePort
		}
		if len(opts.InlineAllowPorts) > 0 {
			prof.AllowPorts = append([]int(nil), opts.InlineAllowPorts...)
		}
		if len(opts.InlineVPNDomains) > 0 {
			prof.VPNDomains = append(append([]string(nil), prof.VPNDomains...), opts.InlineVPNDomains...)
		}
		if len(opts.InlineVPNCIDRs) > 0 {
			prof.VPNCIDRs = append(append([]string(nil), prof.VPNCIDRs...), opts.InlineVPNCIDRs...)
		}
	}

	if prof.RemotePort <= 0 {
		prof.RemotePort = DefaultRemotePort
	}
	if prof.RemotePort > 65535 {
		return nil, fmt.Errorf("profile %q has invalid remotePort %d", name, prof.RemotePort)
	}
	if prof.Transport == "" {
		if strings.TrimSpace(prof.EndpointURL) != "" {
			prof.Transport = TransportHTTPS
		} else {
			prof.Transport = TransportSSH
		}
	}
	if prof.Transport != TransportSSH && prof.Transport != TransportLocal && prof.Transport != TransportHTTPS {
		return nil, fmt.Errorf("profile %q has invalid transport %q (want ssh, local, or https)", name, prof.Transport)
	}
	if prof.Transport == TransportSSH && strings.TrimSpace(prof.SSHTarget) == "" {
		return nil, fmt.Errorf("profile %q uses ssh transport but sshTarget is empty", name)
	}
	if prof.Transport == TransportHTTPS && strings.TrimSpace(prof.EndpointURL) == "" {
		return nil, fmt.Errorf("profile %q uses https transport but endpointUrl is empty", name)
	}
	if _, err := auth.ParseConnectKey(prof.ConnectKey); err != nil {
		return nil, fmt.Errorf("profile %q has invalid connectKey: %w", name, err)
	}

	allowPorts := normalizePorts(prof.AllowPorts)
	localPorts := normalizeOptionalPorts(prof.LocalPorts)
	if strings.TrimSpace(opts.InlineSSH) == "" && strings.TrimSpace(opts.InlineURL) == "" && len(opts.InlineLocalPorts) > 0 {
		localPorts = normalizeOptionalPorts(opts.InlineLocalPorts)
	}

	// Security merge rules: project .agbr.json must NEVER widen allowPorts, localPorts,
	// or configure workstation local TLS trust overrides (localCa / localTlsSpki / localTlsInsecurePorts).
	if projCfg != nil && (len(projCfg.LocalCA) > 0 || len(projCfg.LocalTLSSPKI) > 0 || len(projCfg.LocalTLSInsecurePorts) > 0) {
		return nil, fmt.Errorf(
			"%s cannot configure localCa, localTlsSpki, or localTlsInsecurePorts (workstation-only CLI/env/profile settings)",
			projPath,
		)
	}
	if projCfg != nil && len(projCfg.AllowPorts) > 0 {
		if badPort, widened := findWidenedPort(allowPorts, projCfg.AllowPorts); widened {
			return nil, fmt.Errorf(
				"%s attempts to widen allowPorts with port %d (not permitted by profile %q allowPorts %v)",
				projPath, badPort, name, allowPorts,
			)
		}
		allowPorts = normalizePorts(projCfg.AllowPorts)
	}
	if projCfg != nil && len(projCfg.LocalPorts) > 0 {
		if badPort, widened := findWidenedPort(localPorts, projCfg.LocalPorts); widened {
			return nil, fmt.Errorf(
				"%s attempts to widen localPorts with port %d (not permitted by profile %q localPorts %v)",
				projPath, badPort, name, localPorts,
			)
		}
		localPorts = normalizeOptionalPorts(projCfg.LocalPorts)
	}

	rawLocalCA := append([]string(nil), prof.LocalCA...)
	rawLocalSPKI := append([]string(nil), prof.LocalTLSSPKI...)
	rawInsecurePorts := append([]int(nil), prof.LocalTLSInsecurePorts...)
	if strings.TrimSpace(opts.InlineSSH) == "" && strings.TrimSpace(opts.InlineURL) == "" {
		rawLocalCA = append(rawLocalCA, opts.InlineLocalCA...)
		rawLocalSPKI = append(rawLocalSPKI, opts.InlineLocalTLSSPKI...)
		rawInsecurePorts = append(rawInsecurePorts, opts.InlineLocalTLSInsecurePorts...)
	}
	mergedLocalCA := normalizeLocalCAPaths(rawLocalCA)
	mergedLocalSPKI, err := normalizeAndValidateSPKIs(rawLocalSPKI)
	if err != nil {
		return nil, fmt.Errorf("validate localTlsSpki: %w", err)
	}
	mergedInsecurePorts := normalizeOptionalPorts(rawInsecurePorts)

	rawDomains := append([]string(nil), prof.VPNDomains...)
	rawCIDRs := append([]string(nil), prof.VPNCIDRs...)
	if projCfg != nil {
		rawDomains = append(rawDomains, projCfg.VPNDomains...)
		rawCIDRs = append(rawCIDRs, projCfg.VPNCIDRs...)
	}

	mergedDomains, err := normalizeAndDedupDomains(rawDomains)
	if err != nil {
		return nil, fmt.Errorf("validate vpnDomains: %w", err)
	}
	mergedCIDRs, mergedCIDRStrings, err := normalizeAndDedupCIDRs(rawCIDRs)
	if err != nil {
		return nil, fmt.Errorf("validate vpnCidrs: %w", err)
	}

	sessionName := ""
	timezone := ""
	locale := ""
	if projCfg != nil {
		sessionName = strings.TrimSpace(projCfg.SessionName)
		timezone = strings.TrimSpace(projCfg.Timezone)
		locale = strings.TrimSpace(projCfg.Locale)
	}

	return &EffectiveProfile{
		Name:                  name,
		SessionName:           sessionName,
		Timezone:              timezone,
		Locale:                locale,
		Profile:               prof,
		ProfilesPath:          profilesPath,
		ProjectConfigPath:     projPath,
		VPNDomains:            mergedDomains,
		VPNCIDRs:              mergedCIDRs,
		VPNCIDRStrings:        mergedCIDRStrings,
		AllowPorts:            allowPorts,
		LocalPorts:            localPorts,
		LocalCA:               mergedLocalCA,
		LocalTLSSPKI:          mergedLocalSPKI,
		LocalTLSInsecurePorts: mergedInsecurePorts,
	}, nil
}

func loadProfileFromFile(opts ResolveOptions, projCfg *ProjectConfig) (string, Profile, string, error) {
	profilesPath := strings.TrimSpace(opts.ProfilesPath)
	if profilesPath == "" {
		var err error
		profilesPath, err = DefaultProfilesPath()
		if err != nil {
			return "", Profile{}, "", err
		}
	}
	pf := opts.Profiles
	if pf == nil {
		var err error
		if pf, err = LoadProfiles(profilesPath); err != nil {
			return "", Profile{}, "", err
		}
	}
	name := strings.TrimSpace(opts.ProfileName)
	if name == "" && projCfg != nil {
		name = strings.TrimSpace(projCfg.Profile)
	}
	if name == "" {
		name = strings.TrimSpace(pf.DefaultProfile)
	}
	if name == "" {
		return "", Profile{}, "", errors.New("no profile selected and defaultProfile is empty; pass --ssh or run agbr init")
	}
	prof, ok := pf.Profiles[name]
	if !ok {
		return "", Profile{}, "", fmt.Errorf("profile %q not found in %s", name, profilesPath)
	}
	return name, prof, profilesPath, nil
}

func buildInlineProfile(opts ResolveOptions) (string, Profile, error) {
	rawURL := strings.TrimSpace(opts.InlineURL)
	target := strings.TrimSpace(opts.InlineSSH)
	transport := TransportSSH
	sshTarget := target
	if rawURL != "" {
		transport = TransportHTTPS
		sshTarget = ""
	} else if strings.EqualFold(target, TransportLocal) {
		transport = TransportLocal
		sshTarget = ""
	}
	port := opts.InlinePort
	if port <= 0 {
		port = DefaultRemotePort
	}
	rawKey, err := resolveInlineKey(opts.InlineKey, opts.InlineKeyFile)
	if err != nil {
		return "", Profile{}, err
	}
	return "inline", Profile{
		Transport:             transport,
		SSHTarget:             sshTarget,
		EndpointURL:           rawURL,
		TLSCAFile:             strings.TrimSpace(opts.InlineTLSCAFile),
		TLSClientCert:         strings.TrimSpace(opts.InlineTLSClientCert),
		TLSClientKey:          strings.TrimSpace(opts.InlineTLSClientKey),
		RemotePort:            port,
		ConnectKey:            rawKey,
		VPNDomains:            append([]string(nil), opts.InlineVPNDomains...),
		VPNCIDRs:              append([]string(nil), opts.InlineVPNCIDRs...),
		AllowPorts:            append([]int(nil), opts.InlineAllowPorts...),
		LocalPorts:            append([]int(nil), opts.InlineLocalPorts...),
		LocalCA:               append([]string(nil), opts.InlineLocalCA...),
		LocalTLSSPKI:          append([]string(nil), opts.InlineLocalTLSSPKI...),
		LocalTLSInsecurePorts: append([]int(nil), opts.InlineLocalTLSInsecurePorts...),
	}, nil
}

// ExpandHomePath expands a leading ~/ or ~\ prefix to the current user's home directory.
func ExpandHomePath(raw string) string {
	return fileutil.ExpandHomePath(raw)
}

func resolveInlineKey(inlineKey, keyFile string) (string, error) {
	if trimmedFile := ExpandHomePath(keyFile); trimmedFile != "" {
		raw, err := os.ReadFile(trimmedFile)
		if err != nil {
			return "", fmt.Errorf("read connect key file %s: %w", trimmedFile, err)
		}
		key := strings.TrimSpace(string(raw))
		if key == "" {
			return "", fmt.Errorf("connect key file %s is empty", trimmedFile)
		}
		return key, nil
	}
	if key := strings.TrimSpace(inlineKey); key != "" {
		return key, nil
	}
	return "", errors.New("inline --ssh mode requires AGBR_KEY env var or --key-file <path>")
}

func findWidenedPort(ceiling, requested []int) (int, bool) {
	allowed := make(map[int]struct{}, len(ceiling))
	for _, p := range ceiling {
		allowed[p] = struct{}{}
	}
	for _, p := range requested {
		if _, ok := allowed[p]; !ok {
			return p, true
		}
	}
	return 0, false
}

// ParseCSVList splits a comma-separated string into trimmed non-empty items.
func ParseCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ParsePortCSV parses a comma-separated list of TCP ports (1..65535).
func ParsePortCSV(raw string) ([]int, error) {
	items := ParseCSVList(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]int, 0, len(items))
	for _, item := range items {
		p, err := strconv.Atoi(item)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid TCP port %q (expected 1..65535)", item)
		}
		out = append(out, p)
	}
	return normalizeOptionalPorts(out), nil
}

// WatchRules polls profiles.json and .agbr.json every interval (default 2 s) and
// calls opts.OnChange whenever the merged (vpnDomains, vpnCidrs) set changes.
func WatchRules(ctx context.Context, opts WatchRulesOptions) {
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	lastDigest := ""
	if cur, err := ResolveEffectiveProfile(opts.Resolve); err == nil {
		lastDigest = rulesDigest(cur.VPNDomains, cur.VPNCIDRStrings, cur.AllowPorts, cur.LocalPorts)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next, err := ResolveEffectiveProfile(opts.Resolve)
			if err != nil {
				continue
			}
			digest := rulesDigest(next.VPNDomains, next.VPNCIDRStrings, next.AllowPorts, next.LocalPorts)
			if digest == lastDigest {
				continue
			}
			lastDigest = digest
			if opts.OnChange != nil {
				opts.OnChange(VPNRuleSet{
					Domains:     next.VPNDomains,
					CIDRs:       next.VPNCIDRs,
					CIDRStrings: next.VPNCIDRStrings,
					AllowPorts:  next.AllowPorts,
					LocalPorts:  next.LocalPorts,
				})
			}
		}
	}
}

func rulesDigest(domains, cidrs []string, allowPorts, localPorts []int) string {
	allowStrs := make([]string, len(allowPorts))
	for i, p := range allowPorts {
		allowStrs[i] = strconv.Itoa(p)
	}
	localStrs := make([]string, len(localPorts))
	for i, p := range localPorts {
		localStrs[i] = strconv.Itoa(p)
	}
	return strings.Join(domains, ",") + "|" + strings.Join(cidrs, ",") + "|" + strings.Join(allowStrs, ",") + "|" + strings.Join(localStrs, ",")
}

func normalizeOptionalPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func normalizePorts(ports []int) []int {
	if len(ports) == 0 {
		return []int{80, 443}
	}
	seen := make(map[int]struct{}, len(ports))
	var out []int
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Ints(out)
	if len(out) == 0 {
		return []int{80, 443}
	}
	return out
}

func normalizeAndDedupDomains(raw []string) ([]string, error) {
	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, d := range raw {
		if strings.TrimSpace(d) == "" {
			continue
		}
		norm, err := proxy.ValidateDomainPattern(d)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeAndDedupCIDRs(raw []string) ([]netip.Prefix, []string, error) {
	prefixes, err := proxy.ParseCIDRList(raw)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]struct{}, len(prefixes))
	var outPrefixes []netip.Prefix
	var outStrings []string
	for _, p := range prefixes {
		s := p.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			outPrefixes = append(outPrefixes, p)
			outStrings = append(outStrings, s)
		}
	}
	sort.Strings(outStrings)
	sort.Slice(outPrefixes, func(i, j int) bool {
		return outPrefixes[i].String() < outPrefixes[j].String()
	})
	return outPrefixes, outStrings, nil
}

func normalizeLocalCAPaths(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		expanded := ExpandHomePath(p)
		if expanded == "" {
			continue
		}
		cleaned := filepath.Clean(expanded)
		if _, dup := seen[cleaned]; !dup {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeAndValidateSPKIs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, err := proxy.ParseSPKIPin(trimmed); err != nil {
			return nil, err
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
