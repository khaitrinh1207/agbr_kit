// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/mcpbridge"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/ui"
)

const (
	defaultNPXPackage = "@agbr-kit/mcp"
	toolModeCode      = "code"
	toolModeClassic   = "classic"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed != "" {
		*s = append(*s, trimmed)
	}
	return nil
}

func rejectRawKeyFlag(args []string, stderr io.Writer) bool {
	for _, a := range args {
		if a == "--key" || strings.HasPrefix(a, "--key=") || a == "-key" || strings.HasPrefix(a, "-key=") {
			fmt.Fprintln(stderr, "error: passing raw secrets via --key is forbidden (leaks in process list and shell history).")
			fmt.Fprintln(stderr, "Use AGBR_KEY, --key-file <path>, or an interactive prompt.")
			return true
		}
	}
	return false
}

type inlineClientFlags struct {
	profileName           *string
	profilesPath          *string
	sshTarget             *string
	endpointURL           *string
	tlsCA                 *string
	tlsClientCert         *string
	tlsClientKey          *string
	remotePort            *int
	keyFile               *string
	localPorts            *string
	localCA               *string
	localTLSSPKI          *string
	localTLSInsecurePorts *string
	sshOpts               stringSliceFlag
	envFiles              stringSliceFlag
	loadedEnv             *client.EnvFileResult
}

func registerInlineClientFlags(fs *flag.FlagSet, gatewayPortFlag string) *inlineClientFlags {
	f := &inlineClientFlags{
		profileName:           fs.String("profile", "", "Profile name from profiles.json"),
		profilesPath:          fs.String("profiles-file", "", "Override profiles.json path"),
		sshTarget:             fs.String("ssh", "", "Inline zero-init SSH target alias/user@host or 'local' (env: AGBR_SSH)"),
		endpointURL:           fs.String("url", "", "Inline HTTPS/WSS tunnel endpoint URL (e.g. wss://browser.example.com/v1/tunnel-ws, env: AGBR_URL)"),
		tlsCA:                 fs.String("tls-ca", "", "Custom PEM CA bundle path for --url TLS verification (env: AGBR_TLS_CA)"),
		tlsClientCert:         fs.String("tls-client-cert", "", "Client certificate PEM path for mTLS --url connections (env: AGBR_TLS_CLIENT_CERT)"),
		tlsClientKey:          fs.String("tls-client-key", "", "Client private key PEM path for mTLS --url connections (env: AGBR_TLS_CLIENT_KEY)"),
		remotePort:            fs.Int(gatewayPortFlag, 0, "Remote agbr-gateway loopback port (default: 9300, env: AGBR_PORT)"),
		keyFile:               fs.String("key-file", "", "Connect key file path for inline --ssh/--url mode (env: AGBR_KEY_FILE)"),
		localPorts:            fs.String("local-ports", "", "Comma-separated workstation localhost ports exposed to remote browser (env: AGBR_LOCAL_PORTS)"),
		localCA:               fs.String("local-ca", "", "Comma-separated workstation PEM CA bundle paths for local HTTPS/WSS services (env: AGBR_LOCAL_CA)"),
		localTLSSPKI:          fs.String("local-tls-spki", "", "Comma-separated leaf certificate SPKI SHA-256 pins for local HTTPS/WSS services (env: AGBR_LOCAL_TLS_SPKI)"),
		localTLSInsecurePorts: fs.String("local-tls-insecure-ports", "", "Comma-separated opt-in loopback ports skipping TLS verification (env: AGBR_LOCAL_TLS_INSECURE_PORTS)"),
	}
	fs.Var(&f.sshOpts, "ssh-opt", "Extra OpenSSH -o option (repeatable, e.g. --ssh-opt ProxyJump=bastion)")
	fs.Var(&f.envFiles, "env-file", "Load AGBR_* variables from a .env file (repeatable; process env and CLI flags take precedence)")
	return f
}

func (f *inlineClientFlags) ensureEnvLoaded() (*client.EnvFileResult, error) {
	if f.loadedEnv != nil {
		return f.loadedEnv, nil
	}
	res, err := client.LoadEnvFiles(f.envFiles)
	if err != nil {
		return nil, err
	}
	f.loadedEnv = res
	return res, nil
}

func (f *inlineClientFlags) envLookup(key string) string {
	if f.loadedEnv != nil {
		return f.loadedEnv.Lookup(key)
	}
	return strings.TrimSpace(os.Getenv(key))
}

func (f *inlineClientFlags) resolveOptions(workDir string) (client.ResolveOptions, error) {
	envRes, err := f.ensureEnvLoaded()
	if err != nil {
		return client.ResolveOptions{}, err
	}

	opts := client.ResolveOptions{
		ProfilesPath:     strings.TrimSpace(*f.profilesPath),
		ProfileName:      strings.TrimSpace(*f.profileName),
		WorkDir:          strings.TrimSpace(workDir),
		FallbackWorkDirs: envRes.FallbackDirs,
	}

	localPortsRaw := strings.TrimSpace(*f.localPorts)
	if localPortsRaw == "" {
		localPortsRaw = envRes.Lookup(client.EnvLocalPorts)
	}
	localPorts, err := client.ParsePortCSV(localPortsRaw)
	if err != nil {
		return client.ResolveOptions{}, fmt.Errorf("parse local ports: %w", err)
	}
	opts.InlineLocalPorts = localPorts

	localCARaw := strings.TrimSpace(*f.localCA)
	if localCARaw == "" {
		localCARaw = envRes.Lookup(client.EnvLocalCA)
	}
	opts.InlineLocalCA = client.ParseCSVList(localCARaw)

	localSPKIRaw := strings.TrimSpace(*f.localTLSSPKI)
	if localSPKIRaw == "" {
		localSPKIRaw = envRes.Lookup(client.EnvLocalTLSSPKI)
	}
	opts.InlineLocalTLSSPKI = client.ParseCSVList(localSPKIRaw)

	localInsecureRaw := strings.TrimSpace(*f.localTLSInsecurePorts)
	if localInsecureRaw == "" {
		localInsecureRaw = envRes.Lookup(client.EnvLocalTLSInsecurePorts)
	}
	localInsecurePorts, err := client.ParsePortCSV(localInsecureRaw)
	if err != nil {
		return client.ResolveOptions{}, fmt.Errorf("parse local TLS insecure ports: %w", err)
	}
	opts.InlineLocalTLSInsecurePorts = localInsecurePorts

	allowPorts, err := client.ParsePortCSV(envRes.Lookup(client.EnvAllowPorts))
	if err != nil {
		return client.ResolveOptions{}, fmt.Errorf("parse %s: %w", client.EnvAllowPorts, err)
	}
	opts.InlineAllowPorts = allowPorts
	opts.InlineVPNDomains = client.ParseCSVList(envRes.Lookup(client.EnvVPNDomains))
	opts.InlineVPNCIDRs = client.ParseCSVList(envRes.Lookup(client.EnvVPNCIDRs))

	port := *f.remotePort
	if port < 0 || port > 65535 {
		return client.ResolveOptions{}, fmt.Errorf("invalid port %d (expected 1..65535)", port)
	}
	if port == 0 {
		if envPort := envRes.Lookup(client.EnvPort); envPort != "" {
			parsed, err := strconv.Atoi(envPort)
			if err != nil || parsed < 1 || parsed > 65535 {
				return client.ResolveOptions{}, fmt.Errorf("invalid %s %q", client.EnvPort, envPort)
			}
			port = parsed
		}
	}
	opts.InlinePort = port

	endpointURL := strings.TrimSpace(*f.endpointURL)
	if endpointURL == "" && opts.ProfileName == "" && opts.ProfilesPath == "" {
		endpointURL = envRes.Lookup(client.EnvURL)
	}
	sshTarget := strings.TrimSpace(*f.sshTarget)
	if sshTarget == "" && endpointURL == "" && opts.ProfileName == "" && opts.ProfilesPath == "" {
		sshTarget = envRes.Lookup(client.EnvSSH)
	}
	if sshTarget == "" && endpointURL == "" {
		if opts.ProfilesPath == "" {
			if envProfiles := envRes.Lookup(client.EnvProfilesFile); envProfiles != "" {
				opts.ProfilesPath = envProfiles
			}
		}
		return opts, nil
	}

	if opts.InlinePort == 0 {
		opts.InlinePort = client.DefaultRemotePort
	}

	keyFile := strings.TrimSpace(*f.keyFile)
	if keyFile == "" {
		keyFile = envRes.Lookup(client.EnvKeyFile)
	}
	tlsCA := strings.TrimSpace(*f.tlsCA)
	if tlsCA == "" {
		tlsCA = envRes.Lookup(client.EnvTLSCA)
	}
	tlsCert := strings.TrimSpace(*f.tlsClientCert)
	if tlsCert == "" {
		tlsCert = envRes.Lookup(client.EnvTLSClientCert)
	}
	tlsKey := strings.TrimSpace(*f.tlsClientKey)
	if tlsKey == "" {
		tlsKey = envRes.Lookup(client.EnvTLSClientKey)
	}

	opts.InlineSSH = sshTarget
	opts.InlineURL = endpointURL
	opts.InlineTLSCAFile = client.ExpandHomePath(tlsCA)
	opts.InlineTLSClientCert = client.ExpandHomePath(tlsCert)
	opts.InlineTLSClientKey = client.ExpandHomePath(tlsKey)
	opts.InlineKey = envRes.Lookup(client.EnvKey)
	opts.InlineKeyFile = keyFile
	return opts, nil
}

func (f *inlineClientFlags) sshDialArgs() (string, []string) {
	sshBin := f.envLookup(client.EnvSSHBin)
	var extra []string
	for _, opt := range client.ParseCSVList(f.envLookup(client.EnvSSHOpts)) {
		extra = append(extra, "-o", opt)
	}
	for _, opt := range f.sshOpts {
		extra = append(extra, "-o", opt)
	}
	return sshBin, extra
}

const defaultSSHRetryPause = 15 * time.Second

var defaultTunnelBackoff = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
}

func stripProfileForUI(eff *client.EffectiveProfile) *client.EffectiveProfile {
	if eff == nil {
		return nil
	}
	// Strip Mode B, localPorts, and local TLS overrides from UI/Live View tunnels (least privilege).
	uiProfile := *eff
	uiProfile.VPNDomains = nil
	uiProfile.VPNCIDRs = nil
	uiProfile.VPNCIDRStrings = nil
	uiProfile.LocalPorts = nil
	uiProfile.LocalCA = nil
	uiProfile.LocalTLSSPKI = nil
	uiProfile.LocalTLSInsecurePorts = nil
	uiProfile.Profile.VPNDomains = nil
	uiProfile.Profile.VPNCIDRs = nil
	uiProfile.Profile.LocalPorts = nil
	uiProfile.Profile.LocalCA = nil
	uiProfile.Profile.LocalTLSSPKI = nil
	uiProfile.Profile.LocalTLSInsecurePorts = nil
	return &uiProfile
}

type liveViewManager struct {
	parentCtx        context.Context
	profile          *client.EffectiveProfile
	resolveOpts      *client.ResolveOptions
	sshBin           string
	sshExtraArgs     []string
	uiPort           int
	nonceTTL         time.Duration
	idleTimeout      time.Duration
	idlePollInterval time.Duration
	idleGracePeriod  time.Duration
	registryDir      string
	dialFn           func(context.Context, client.DialOptions) (*client.Tunnel, error)
	stderr           io.Writer

	// bgMu guards background auto-start lifecycle independently of mu so Close() can cancel
	// bgCtx immediately even while StartOrRefresh holds mu across a slow dial or registry lock.
	bgMu            sync.Mutex
	closed          bool
	autoStarting    bool
	lastAutoAttempt time.Time
	bgCtx           context.Context
	bgCancel        context.CancelFunc
	bgWG            sync.WaitGroup

	mu             sync.Mutex
	uiMgr          *reconnectingTunnelTransport
	uiSrv          *ui.Server
	reg            *ui.Registry
	targetHash     string
	registeredPort int
}

type liveViewConfig struct {
	ParentCtx   context.Context
	ResolveOpts *client.ResolveOptions
	UIPort      int
	NonceTTL    time.Duration
	IdleTimeout time.Duration
}

func resolveUIPort(flagVal int, flagSet bool, rawEnv string) (int, error) {
	if flagSet {
		if flagVal < 0 || flagVal > 65535 {
			return 0, fmt.Errorf("invalid UI port %d (expected 0 or 1..65535)", flagVal)
		}
		return flagVal, nil
	}
	return ui.ParsePort(rawEnv, ui.DefaultPort)
}

func newLiveViewManager(eff *client.EffectiveProfile, sshBin string, sshExtraArgs []string, stderr io.Writer) *liveViewManager {
	if stderr == nil {
		stderr = io.Discard
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &liveViewManager{
		parentCtx:    context.Background(),
		bgCtx:        bgCtx,
		bgCancel:     bgCancel,
		profile:      stripProfileForUI(eff),
		sshBin:       sshBin,
		sshExtraArgs: append([]string(nil), sshExtraArgs...),
		uiPort:       ui.DefaultPort,
		idleTimeout:  ui.DefaultIdleTimeout,
		stderr:       stderr,
	}
}

func targetFingerprintForUI(eff *client.EffectiveProfile, sshBin string, sshExtraArgs []string) ui.TargetFingerprint {
	if eff == nil {
		return ui.TargetFingerprint{}
	}
	host := strings.TrimSpace(eff.Profile.SSHTarget)
	if strings.EqualFold(strings.TrimSpace(eff.Profile.Transport), client.TransportHTTPS) {
		host = strings.TrimSpace(eff.Profile.EndpointURL)
	} else if strings.EqualFold(strings.TrimSpace(eff.Profile.Transport), client.TransportLocal) || host == "" {
		host = "local"
	}
	return ui.TargetFingerprint{
		SSHHost:      host,
		GatewayPort:  eff.Profile.RemotePort,
		SSHBinary:    sshBin,
		SSHExtraArgs: sshExtraArgs,
		ConnectKey:   eff.Profile.ConnectKey,
	}
}

func (m *liveViewManager) configure(cfg liveViewConfig) {
	m.mu.Lock()
	if cfg.ParentCtx != nil {
		m.parentCtx = cfg.ParentCtx
	}
	if cfg.ResolveOpts != nil {
		cp := *cfg.ResolveOpts
		m.resolveOpts = &cp
	}
	m.uiPort = cfg.UIPort
	m.nonceTTL = cfg.NonceTTL
	m.idleTimeout = cfg.IdleTimeout
	parent := m.parentCtx
	m.mu.Unlock()

	if cfg.ParentCtx != nil {
		m.bgMu.Lock()
		if m.bgCancel != nil {
			m.bgCancel()
		}
		m.bgCtx, m.bgCancel = context.WithCancel(parent)
		m.bgMu.Unlock()
	}
}

// EnsureStartedAsync brings up (or verifies) the local Live View server in the background on
// browser activity so operators can open http://localhost:9333 directly without calling browser_live_view.
func (m *liveViewManager) EnsureStartedAsync(_ context.Context) {
	m.bgMu.Lock()
	if m.closed || m.autoStarting {
		m.bgMu.Unlock()
		return
	}
	if !m.lastAutoAttempt.IsZero() && time.Since(m.lastAutoAttempt) < 30*time.Second {
		m.bgMu.Unlock()
		return
	}
	m.mu.Lock()
	alreadyUp := m.uiSrv != nil && !m.uiSrv.IsIdleClosing() && (m.uiMgr == nil || m.uiMgr.PermanentError() == nil)
	m.mu.Unlock()
	if alreadyUp {
		m.bgMu.Unlock()
		return
	}
	m.autoStarting = true
	bgCtx := m.bgCtx
	m.bgWG.Add(1)
	m.bgMu.Unlock()

	go func() {
		defer m.bgWG.Done()
		_, err := m.startOrRefresh(bgCtx, "", false, true)
		m.mu.Lock()
		hasLocalSrv := m.uiSrv != nil && !m.uiSrv.IsIdleClosing()
		m.mu.Unlock()
		m.bgMu.Lock()
		m.autoStarting = false
		if err != nil || !hasLocalSrv {
			m.lastAutoAttempt = time.Now()
		}
		m.bgMu.Unlock()
	}()
}

func (m *liveViewManager) StartOrRefresh(ctx context.Context, sessionID string, openBrowser bool) (string, error) {
	return m.startOrRefresh(ctx, sessionID, openBrowser, false)
}

func (m *liveViewManager) startOrRefresh(ctx context.Context, sessionID string, openBrowser, probeOnly bool) (string, error) {
	sessionName := mcpbridge.LiveViewSessionNameFromContext(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.uiSrv != nil {
		if m.uiSrv.IsIdleClosing() || (m.uiMgr != nil && m.uiMgr.PermanentError() != nil) {
			m.closeLocked()
		} else if probeOnly {
			return m.uiSrv.BaseURL(), nil
		} else if liveURL, err := m.uiSrv.RefreshNonceForSession(sessionID, sessionName); err == nil {
			if openBrowser {
				if err := ui.OpenBrowser(liveURL); err != nil {
					fmt.Fprintf(m.stderr, "[agbr mcp] could not open OS browser automatically: %v\n", err)
				}
			}
			return liveURL, nil
		} else if m.uiSrv.IsIdleClosing() {
			m.closeLocked()
		} else {
			return "", err
		}
	}

	if m.uiSrv == nil {
		dialProfile := m.profile
		if m.resolveOpts != nil {
			if fresh, err := client.ResolveEffectiveProfile(*m.resolveOpts); err == nil {
				dialProfile = stripProfileForUI(fresh)
				m.profile = dialProfile
			}
		}

		targetHash := ui.ComputeTargetHash(targetFingerprintForUI(dialProfile, m.sshBin, m.sshExtraArgs))
		reg, regErr := ui.NewRegistry(m.registryDir)
		var sharedURL string
		var sharedPort int

		startOwnServer := func() error {
			dialFn := m.dialFn
			if dialFn == nil {
				dialFn = client.DialTunnel
			}
			tun, err := dialFn(ctx, client.DialOptions{
				Profile:        dialProfile,
				SSHBinary:      m.sshBin,
				SSHExtraArgs:   m.sshExtraArgs,
				YamuxLogOutput: m.stderr,
			})
			if err != nil {
				return fmt.Errorf("dial live view tunnel: %w", err)
			}
			mgr := newTunnelManager(m.parentCtx, tunnelManagerOptions{
				Label:          "live-view",
				InitialTunnel:  tun,
				Profile:        dialProfile,
				ResolveOpts:    m.resolveOpts,
				StripForUI:     true,
				SSHBinary:      m.sshBin,
				SSHExtraArgs:   m.sshExtraArgs,
				Stderr:         m.stderr,
				DialFn:         dialFn,
				AutoMonitor:    true,
				RetryGetOnDrop: true,
			})
			var cookieSecret string
			if reg != nil {
				if sec, secErr := reg.LoadOrCreateCookieSecret(targetHash); secErr == nil {
					cookieSecret = sec
				} else {
					fmt.Fprintf(m.stderr, "[agbr mcp] warning: could not persist Live View cookie secret: %v\n", secErr)
				}
			}
			var srv *ui.Server
			srv, err = ui.NewServer(ui.ServerOptions{
				Transport:         mgr,
				UpstreamHost:      protocol.GatewayVirtualHost,
				Port:              m.uiPort,
				FallbackEphemeral: m.uiPort > 0,
				OnPortFallback: func(requested, actual int, cause error) {
					fmt.Fprintf(m.stderr, "[agbr mcp] warning: Live View port 127.0.0.1:%d unavailable (%v); falling back to 127.0.0.1:%d\n", requested, cause, actual)
				},
				NonceTTL:         m.nonceTTL,
				IdleTimeout:      m.idleTimeout,
				IdlePollInterval: m.idlePollInterval,
				IdleGracePeriod:  m.idleGracePeriod,
				OnIdleStarting:   func() { m.unregisterIfSame(srv) },
				OnIdle:           func() { m.closeIdleIfSame(srv) },
				SessionCookie:    cookieSecret,
				HealthCheck:      mgr.PermanentError,
			})
			if err != nil {
				mgr.Close()
				return fmt.Errorf("init live view server: %w", err)
			}
			if err := srv.Start(); err != nil {
				mgr.Close()
				return fmt.Errorf("start live view server: %w", err)
			}
			m.uiMgr = mgr
			m.uiSrv = srv
			if reg != nil {
				entry := ui.RegistryEntry{
					TargetHash:   targetHash,
					PID:          os.Getpid(),
					Port:         srv.Port(),
					ControlToken: srv.ControlToken(),
				}
				if err := reg.Write(entry); err != nil {
					fmt.Fprintf(m.stderr, "[agbr mcp] warning: could not persist shared live-view registry: %v\n", err)
				} else {
					m.reg = reg
					m.targetHash = targetHash
					m.registeredPort = srv.Port()
				}
			}
			return nil
		}

		if regErr == nil && reg != nil {
			lockErr := reg.WithLock(ctx, targetHash, func() error {
				if entry, _ := reg.Read(targetHash); entry != nil {
					if probeOnly {
						if port, err := ui.ProbeSharedServer(ctx, entry); err == nil {
							sharedPort = port
							return nil
						}
					} else if reusedURL, port, err := ui.RequestSharedNonceForSession(ctx, entry, sessionID, sessionName); err == nil {
						sharedURL = reusedURL
						sharedPort = port
						return nil
					}
					reg.DeleteIfOwned(targetHash, entry.PID, entry.Port)
				}
				return startOwnServer()
			})
			if lockErr != nil {
				return "", lockErr
			}
		} else {
			if err := startOwnServer(); err != nil {
				return "", err
			}
		}

		if probeOnly {
			if m.uiSrv != nil {
				return m.uiSrv.BaseURL(), nil
			}
			return fmt.Sprintf("http://127.0.0.1:%d", sharedPort), nil
		}

		if sharedURL != "" {
			fmt.Fprintf(m.stderr, "[agbr mcp] reusing active Live View console on 127.0.0.1:%d\n", sharedPort)
			if openBrowser {
				if err := ui.OpenBrowser(sharedURL); err != nil {
					fmt.Fprintf(m.stderr, "[agbr mcp] could not open OS browser automatically: %v\n", err)
				}
			}
			return sharedURL, nil
		}
	}

	liveURL, err := m.uiSrv.RefreshNonceForSession(sessionID, sessionName)
	if err != nil {
		return "", err
	}
	if openBrowser {
		if err := ui.OpenBrowser(liveURL); err != nil {
			fmt.Fprintf(m.stderr, "[agbr mcp] could not open OS browser automatically: %v\n", err)
		}
	}
	return liveURL, nil
}

func (m *liveViewManager) Close() {
	// Cancel any in-flight background auto-start BEFORE locking m.mu so Close() never stalls
	// waiting on a slow SSH/TCP dial or registry lock held inside StartOrRefresh.
	m.bgMu.Lock()
	m.closed = true
	cancel := m.bgCancel
	m.bgCancel = nil
	m.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.bgWG.Wait()

	m.mu.Lock()
	m.closeLocked()
	parent := m.parentCtx
	m.mu.Unlock()

	if parent == nil {
		parent = context.Background()
	}
	m.bgMu.Lock()
	m.closed = false
	m.lastAutoAttempt = time.Time{}
	m.bgCtx, m.bgCancel = context.WithCancel(parent)
	m.bgMu.Unlock()
}

func (m *liveViewManager) unregisterIfSame(target *ui.Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uiSrv != target {
		return
	}
	if m.reg != nil && m.targetHash != "" && m.registeredPort > 0 {
		m.reg.DeleteIfOwned(m.targetHash, os.Getpid(), m.registeredPort)
		m.reg = nil
		m.targetHash = ""
		m.registeredPort = 0
	}
}

func (m *liveViewManager) closeIdleIfSame(target *ui.Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uiSrv != target {
		return
	}
	port := target.Port()
	idleFor := m.idleTimeout
	m.closeLocked()
	fmt.Fprintf(m.stderr, "[agbr mcp] Live View idle for %s with no active sessions — closed 127.0.0.1:%d (call browser_live_view to reopen)\n", idleFor, port)
}

func (m *liveViewManager) closeLocked() {
	if m.reg != nil && m.targetHash != "" && m.registeredPort > 0 {
		m.reg.DeleteIfOwned(m.targetHash, os.Getpid(), m.registeredPort)
		m.reg = nil
		m.targetHash = ""
		m.registeredPort = 0
	}
	if m.uiSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = m.uiSrv.Close(shutCtx)
		cancel()
		m.uiSrv = nil
	}
	if m.uiMgr != nil {
		m.uiMgr.Close()
		m.uiMgr = nil
	}
}

type tunnelManagerOptions struct {
	Label          string
	InitialTunnel  *client.Tunnel
	Profile        *client.EffectiveProfile
	ResolveOpts    *client.ResolveOptions
	StripForUI     bool
	SSHBinary      string
	SSHExtraArgs   []string
	Stderr         io.Writer
	DialFn         func(context.Context, client.DialOptions) (*client.Tunnel, error)
	AutoMonitor    bool
	RetryGetOnDrop bool
	Backoff        []time.Duration
	SSHRetryPause  time.Duration
}

// reconnectingTunnelTransport is the unified tunnel lifecycle manager shared across
// `agbr mcp`, `agbr ui`, and the embedded Live View server (`liveViewManager`).
// It fails fast on permanent auth/SSH/protocol errors, applies bounded exponential backoff
// on transient drops, and re-resolves latest VPN/profile rules on every redial.
type reconnectingTunnelTransport struct {
	ctx            context.Context
	cancel         context.CancelFunc
	label          string
	resolveOpts    *client.ResolveOptions
	stripForUI     bool
	sshBin         string
	sshExtraArgs   []string
	stderr         io.Writer
	dialFn         func(context.Context, client.DialOptions) (*client.Tunnel, error)
	autoMonitor    bool
	retryGetOnDrop bool
	backoff        []time.Duration

	mu              sync.RWMutex
	profile         *client.EffectiveProfile
	closed          bool
	tun             *client.Tunnel
	lastTunnelID    string
	lastResumeToken string
	permErr         error
	probingTun      *client.Tunnel

	// The last SSH refusal is repeated without dialing until sshRetryAt, so an agent that keeps calling
	// does not hammer the SSH server while someone repairs the key.
	sshErr        error
	sshRetryAt    time.Time
	sshRetryPause time.Duration

	probeTimeout time.Duration
	probeWG      sync.WaitGroup
	dialMu       sync.Mutex
	wakeCh       chan struct{}
	done         chan struct{}
}

func newTunnelManager(parentCtx context.Context, opts tunnelManagerOptions) *reconnectingTunnelTransport {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	dialFn := opts.DialFn
	if dialFn == nil {
		dialFn = client.DialTunnel
	}
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		label = "ui"
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	backoff := defaultTunnelBackoff
	if len(opts.Backoff) > 0 {
		backoff = append([]time.Duration(nil), opts.Backoff...)
	}
	sshRetryPause := opts.SSHRetryPause
	if sshRetryPause <= 0 {
		sshRetryPause = defaultSSHRetryPause
	}
	var resolveCopy *client.ResolveOptions
	if opts.ResolveOpts != nil {
		cp := *opts.ResolveOpts
		resolveCopy = &cp
	}
	prof := opts.Profile
	if opts.StripForUI && prof != nil {
		prof = stripProfileForUI(prof)
	}

	var initTunnelID, initResumeToken string
	if opts.InitialTunnel != nil {
		initTunnelID = opts.InitialTunnel.TunnelID
		initResumeToken = opts.InitialTunnel.ResumeToken
	}

	rt := &reconnectingTunnelTransport{
		ctx:             ctx,
		cancel:          cancel,
		label:           label,
		profile:         prof,
		resolveOpts:     resolveCopy,
		stripForUI:      opts.StripForUI,
		sshBin:          opts.SSHBinary,
		sshExtraArgs:    append([]string(nil), opts.SSHExtraArgs...),
		stderr:          stderr,
		dialFn:          dialFn,
		autoMonitor:     opts.AutoMonitor,
		retryGetOnDrop:  opts.RetryGetOnDrop,
		backoff:         backoff,
		tun:             opts.InitialTunnel,
		lastTunnelID:    initTunnelID,
		lastResumeToken: initResumeToken,
		probeTimeout:    3 * time.Second,
		sshRetryPause:   sshRetryPause,
		wakeCh:          make(chan struct{}, 1),
		done:            make(chan struct{}),
	}
	if opts.AutoMonitor {
		go rt.monitorLoop()
	} else {
		close(rt.done)
	}
	return rt
}

func newReconnectingTunnelTransportWithDial(
	parentCtx context.Context,
	initialTun *client.Tunnel,
	profile *client.EffectiveProfile,
	sshBin string,
	sshExtraArgs []string,
	stderr io.Writer,
	dialFn func(context.Context, client.DialOptions) (*client.Tunnel, error),
) *reconnectingTunnelTransport {
	return newTunnelManager(parentCtx, tunnelManagerOptions{
		Label:          "ui",
		InitialTunnel:  initialTun,
		Profile:        profile,
		StripForUI:     true,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		Stderr:         stderr,
		DialFn:         dialFn,
		AutoMonitor:    true,
		RetryGetOnDrop: true,
	})
}

func (rt *reconnectingTunnelTransport) signalWake() {
	select {
	case rt.wakeCh <- struct{}{}:
	default:
	}
}

func (rt *reconnectingTunnelTransport) resolveLatestProfile() *client.EffectiveProfile {
	rt.mu.RLock()
	fallback := rt.profile
	rt.mu.RUnlock()
	if rt.resolveOpts == nil {
		return fallback
	}
	fresh, err := client.ResolveEffectiveProfile(*rt.resolveOpts)
	if err != nil {
		fmt.Fprintf(rt.stderr, "[agbr %s] warning: failed re-resolving profile before reconnect (using cached rules): %v\n", rt.label, err)
		return fallback
	}
	if rt.stripForUI {
		fresh = stripProfileForUI(fresh)
	}
	rt.mu.Lock()
	rt.profile = fresh
	rt.mu.Unlock()
	return fresh
}

func (rt *reconnectingTunnelTransport) PermanentError() error {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.closed {
		return errors.New("tunnel closed")
	}
	return rt.permErr
}

func (rt *reconnectingTunnelTransport) monitorLoop() {
	defer close(rt.done)
	attempt := 0
	for {
		rt.mu.RLock()
		cur := rt.tun
		closed := rt.closed
		perm := rt.permErr
		rt.mu.RUnlock()
		if closed || perm != nil || rt.ctx.Err() != nil {
			return
		}
		if cur != nil {
			attempt = 0
			select {
			case <-rt.ctx.Done():
				return
			case <-cur.Done():
				fmt.Fprintf(rt.stderr, "[agbr %s] tunnel disconnected; reconnecting...\n", rt.label)
				rt.dropTunnel(cur)
			}
		}

		if attempt >= len(rt.backoff) {
			fmt.Fprintf(rt.stderr, "[agbr %s] reconnect backoff exhausted (%d attempts); waiting for next request\n", rt.label, len(rt.backoff))
			select {
			case <-rt.ctx.Done():
				return
			case <-rt.wakeCh:
				attempt = 0
				continue
			}
		}

		delay := rt.backoff[attempt]
		timer := time.NewTimer(delay)
		select {
		case <-rt.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if _, err := rt.ensureTunnel(rt.ctx); err != nil {
			if rt.ctx.Err() != nil {
				return
			}
			if protocol.IsSSHSetupError(err) {
				fmt.Fprintf(rt.stderr, "[agbr %s] SSH refused the connection; trying again on the next request: %v\n", rt.label, err)
				attempt = len(rt.backoff)
				continue
			}
			if protocol.IsPermanentTunnelError(err) {
				fmt.Fprintf(rt.stderr, "[agbr %s] permanent tunnel error (not retrying): %v\n", rt.label, err)
				return
			}
			attempt++
			fmt.Fprintf(rt.stderr, "[agbr %s] reconnect attempt %d/%d failed: %v\n", rt.label, attempt, len(rt.backoff), err)
			continue
		}
		fmt.Fprintf(rt.stderr, "[agbr %s] tunnel reconnected\n", rt.label)
		attempt = 0
	}
}

func (rt *reconnectingTunnelTransport) dropTunnel(target *client.Tunnel) {
	rt.mu.Lock()
	if target == nil || rt.tun == target {
		target = rt.tun
		rt.tun = nil
	}
	rt.mu.Unlock()
	if target != nil {
		_ = target.Close()
	}
}

func (rt *reconnectingTunnelTransport) dialFreshLocked(ctx context.Context) (*client.Tunnel, error) {
	rt.mu.RLock()
	closed := rt.closed
	perm := rt.permErr
	resumeID := rt.lastTunnelID
	resumeTok := rt.lastResumeToken
	sshErr := rt.sshErr
	sshRetryAt := rt.sshRetryAt
	rt.mu.RUnlock()
	if closed {
		return nil, context.Canceled
	}
	if perm != nil {
		return nil, perm
	}
	if sshErr != nil && time.Now().Before(sshRetryAt) {
		return nil, sshErr
	}

	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	stopCancel := context.AfterFunc(rt.ctx, cancel)
	defer func() {
		stopCancel()
		cancel()
	}()

	prof := rt.resolveLatestProfile()
	nextTun, err := rt.dialFn(dialCtx, client.DialOptions{
		Profile:        prof,
		SSHBinary:      rt.sshBin,
		SSHExtraArgs:   rt.sshExtraArgs,
		ResumeTunnelID: resumeID,
		ResumeToken:    resumeTok,
		YamuxLogOutput: rt.stderr,
	})
	if err != nil {
		rt.mu.Lock()
		switch {
		case protocol.IsSSHSetupError(err):
			rt.sshErr = err
			rt.sshRetryAt = time.Now().Add(rt.sshRetryPause)
		case protocol.IsPermanentTunnelError(err):
			rt.permErr = err
		}
		rt.mu.Unlock()
		return nil, err
	}

	rt.mu.Lock()
	rt.sshErr = nil
	if rt.closed {
		rt.mu.Unlock()
		_ = nextTun.Close()
		return nil, context.Canceled
	}
	old := rt.tun
	rt.tun = nextTun
	rt.lastTunnelID = nextTun.TunnelID
	rt.lastResumeToken = nextTun.ResumeToken
	rt.mu.Unlock()
	if old != nil && old != nextTun {
		_ = old.Close()
	}
	rt.signalWake()
	return nextTun, nil
}

func (rt *reconnectingTunnelTransport) ensureTunnel(ctx context.Context) (*client.Tunnel, error) {
	rt.mu.RLock()
	cur := rt.tun
	closed := rt.closed
	perm := rt.permErr
	rt.mu.RUnlock()
	if closed {
		return nil, context.Canceled
	}
	if perm != nil {
		return nil, perm
	}
	if cur != nil && cur.Session != nil && !cur.Session.IsClosed() {
		return cur, nil
	}

	rt.dialMu.Lock()
	defer rt.dialMu.Unlock()

	rt.mu.RLock()
	cur = rt.tun
	closed = rt.closed
	perm = rt.permErr
	rt.mu.RUnlock()
	if closed {
		return nil, context.Canceled
	}
	if perm != nil {
		return nil, perm
	}
	if cur != nil && cur.Session != nil && !cur.Session.IsClosed() {
		return cur, nil
	}
	return rt.dialFreshLocked(ctx)
}

// ReconnectOnce drops the broken tunnel and dials a single fresh tunnel with re-resolved rules.
// Used by mcpbridge.Bridge as its TunnelReconnector so Bridge coordinates backoff and session replay.
func (rt *reconnectingTunnelTransport) ReconnectOnce(ctx context.Context) error {
	rt.dialMu.Lock()
	defer rt.dialMu.Unlock()

	rt.mu.RLock()
	closed := rt.closed
	perm := rt.permErr
	old := rt.tun
	rt.mu.RUnlock()
	if closed {
		return context.Canceled
	}
	if perm != nil {
		return perm
	}
	if old != nil {
		rt.dropTunnel(old)
	}
	_, err := rt.dialFreshLocked(ctx)
	return err
}

// State returns the ID of the latest tunnel and its drop signal (nil when no tunnel is open).
func (rt *reconnectingTunnelTransport) State() (string, <-chan struct{}) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.tun == nil {
		return rt.lastTunnelID, nil
	}
	return rt.lastTunnelID, rt.tun.Done()
}

// UpdateVPNRules pushes updated Mode B / localPorts rules over the currently active tunnel.
func (rt *reconnectingTunnelTransport) UpdateVPNRules(ctx context.Context, rules client.VPNRuleSet) error {
	rt.mu.RLock()
	cur := rt.tun
	rt.mu.RUnlock()
	if cur == nil || cur.Session == nil || cur.Session.IsClosed() {
		// Next reconnect will automatically re-resolve and push the latest VPNRuleSet.
		return nil
	}
	return cur.UpdateVPNRules(ctx, rules)
}

func (rt *reconnectingTunnelTransport) pingSession(ctx context.Context, tun *client.Tunnel) bool {
	if tun == nil || tun.Session == nil || tun.Session.IsClosed() {
		return false
	}
	timeout := rt.probeTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	pingCh := make(chan error, 1)
	go func() {
		_, err := tun.Session.Ping()
		pingCh <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-pingCh:
		return err == nil
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	case <-rt.ctx.Done():
		return false
	}
}

func (rt *reconnectingTunnelTransport) probeStalledTunnelAsync(tun *client.Tunnel) {
	if tun == nil || tun.Session == nil {
		return
	}
	rt.mu.Lock()
	if rt.closed || rt.tun != tun || rt.probingTun == tun {
		rt.mu.Unlock()
		return
	}
	rt.probingTun = tun
	rt.probeWG.Add(1)
	rt.mu.Unlock()

	go func() {
		defer rt.probeWG.Done()
		alive := rt.pingSession(rt.ctx, tun)
		rt.mu.Lock()
		if rt.probingTun == tun {
			rt.probingTun = nil
		}
		closed := rt.closed
		rt.mu.Unlock()
		if !alive && !closed && rt.ctx.Err() == nil {
			rt.dropTunnel(tun)
			rt.signalWake()
		}
	}()
}

func (rt *reconnectingTunnelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !rt.retryGetOnDrop {
		rt.mu.RLock()
		cur := rt.tun
		closed := rt.closed
		perm := rt.permErr
		rt.mu.RUnlock()
		if closed {
			return nil, context.Canceled
		}
		if perm != nil {
			return nil, perm
		}
		if cur == nil || cur.Session == nil || cur.Session.IsClosed() {
			return nil, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeTunnelClosed,
				Message:     "Tunnel session is closed",
				Remediation: "Verify tunnel connectivity via agbr doctor",
			})
		}
		return cur.Transport.RoundTrip(req)
	}

	tun, err := rt.ensureTunnel(req.Context())
	if err != nil {
		if !protocol.IsPermanentTunnelError(err) && !errors.Is(err, context.Canceled) {
			rt.signalWake()
		}
		return nil, err
	}
	resp, err := tun.Transport.RoundTrip(req)
	if err != nil {
		if req.Context().Err() != nil {
			if tun.Session == nil || tun.Session.IsClosed() {
				rt.dropTunnel(tun)
				rt.signalWake()
			} else {
				rt.probeStalledTunnelAsync(tun)
			}
			return resp, err
		}
		sessionDead := !rt.pingSession(req.Context(), tun)
		if sessionDead {
			rt.dropTunnel(tun)
			rt.signalWake()
			retryableBody := req.Body == nil || req.Body == http.NoBody
			if req.Method == http.MethodGet && retryableBody && req.Context().Err() == nil {
				if nextTun, dialErr := rt.ensureTunnel(req.Context()); dialErr == nil {
					retryReq := req.Clone(req.Context())
					return nextTun.Transport.RoundTrip(retryReq)
				}
			}
		}
	}
	return resp, err
}

func (rt *reconnectingTunnelTransport) Close() {
	rt.cancel()
	rt.mu.Lock()
	rt.closed = true
	cur := rt.tun
	rt.tun = nil
	probing := rt.probingTun
	rt.probingTun = nil
	rt.mu.Unlock()
	if cur != nil {
		_ = cur.Close()
	}
	if probing != nil && probing != cur {
		_ = probing.Close()
	}
	<-rt.done
	rt.probeWG.Wait()
}

type mcpConfigRenderSpec struct {
	Client      string
	Transport   string
	SSHTarget   string
	SSHExplicit bool
	EnvFile     string
	KeyFile     string
	RemotePort  int
	HTTPURL     string
	OS          string
	Mode        string
	LocalPorts  string
	ConnectKey  string
	NPXPackage  string
}

func isSupportedMCPClient(c string) bool {
	switch c {
	case "claude", "cursor", "antigravity", "codex", "vscode", "windsurf", "zed", "opencode", "claude-desktop":
		return true
	default:
		return false
	}
}

func runMCPConfigCmd(args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}

	fs := flag.NewFlagSet("mcp-config", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	aiClient := fs.String("client", "claude", "Target MCP client: claude | cursor | antigravity | codex | vscode | windsurf | zed | opencode | claude-desktop")
	transport := fs.String("transport", "npx", "MCP launch mode: npx | http | binary")
	sshTarget := fs.String("ssh", "<user@vps-host>", "SSH host alias/user@host or 'local' (for npx/binary)")
	envFile := fs.String("env-file", "", "Optional .env file path passed via --env-file (keeps secrets & SSH target out of MCP config)")
	keyFile := fs.String("key-file", "", "Optional connect key file path passed via --key-file (keeps raw AGBR_KEY out of MCP config)")
	port := fs.Int("port", client.DefaultRemotePort, "Gateway loopback port on target host")
	httpURL := fs.String("url", "", "Direct Streamable HTTP URL (with --transport http) or HTTPS/WSS tunnel URL (with npx/binary)")
	targetOS := fs.String("os", "unix", "Target workstation OS: unix | windows")
	mode := fs.String("mode", "", "Optional MCP tool mode override: code | classic")
	localPorts := fs.String("local-ports", "", "Optional comma-separated FE dev localhost ports (e.g. 3000,5173)")
	npxPkg := fs.String("npx-package", defaultNPXPackage, "npm package name for npx transport")
	writeCfg := fs.Bool("write", false, "Merge and write the generated entry directly into the target client's config file")
	configPath := fs.String("config-path", "", "Override target config file path when --write is set")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sshExplicit := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "ssh" {
			sshExplicit = true
		}
	})

	keyVal := strings.TrimSpace(os.Getenv(client.EnvKey))
	if keyVal == "" {
		keyVal = "<your-agbr_v1-connect-key>"
	}

	spec := mcpConfigRenderSpec{
		Client:      strings.ToLower(strings.TrimSpace(*aiClient)),
		Transport:   strings.ToLower(strings.TrimSpace(*transport)),
		SSHTarget:   strings.TrimSpace(*sshTarget),
		SSHExplicit: sshExplicit,
		EnvFile:     strings.TrimSpace(*envFile),
		KeyFile:     strings.TrimSpace(*keyFile),
		RemotePort:  *port,
		HTTPURL:     strings.TrimSpace(*httpURL),
		OS:          strings.ToLower(strings.TrimSpace(*targetOS)),
		Mode:        strings.ToLower(strings.TrimSpace(*mode)),
		LocalPorts:  strings.TrimSpace(*localPorts),
		ConnectKey:  keyVal,
		NPXPackage:  strings.TrimSpace(*npxPkg),
	}
	snippet, cfgPath, err := renderZeroInitMCPConfig(spec)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}

	if *writeCfg {
		dst := strings.TrimSpace(*configPath)
		if dst == "" {
			dst = client.ExpandHomePath(cfgPath)
		} else {
			dst = client.ExpandHomePath(dst)
		}
		if err := writeZeroInitMCPConfig(spec, dst, snippet); err != nil {
			fmt.Fprintf(ioCfg.stderr, "failed writing MCP config to %s: %v\n", dst, err)
			return exitRuntime
		}
		fmt.Fprintf(ioCfg.stdout, "Updated MCP client config (%s): %s\n", spec.Client, dst)
		return exitOK
	}

	fmt.Fprintf(ioCfg.stdout, "# Target user config: %s\n", cfgPath)
	if strings.EqualFold(strings.TrimSpace(*aiClient), "antigravity") {
		fmt.Fprintln(ioCfg.stdout, "# Note: Antigravity CLI / headless ACP workers read ~/.gemini/config/mcp_config.json (prefer user-global config over workspace plugin MCP config for headless workers).")
	}
	fmt.Fprintf(ioCfg.stdout, "# Security: paste raw keys only in user-level config (never commit keys to repo .mcp.json).\n\n%s\n", snippet)
	return exitOK
}

func renderZeroInitMCPConfig(spec mcpConfigRenderSpec) (string, string, error) {
	if !isSupportedMCPClient(spec.Client) {
		return "", "", fmt.Errorf("unsupported --client %q (expected claude, cursor, antigravity, codex, vscode, windsurf, zed, opencode, or claude-desktop)", spec.Client)
	}
	if spec.Transport != "npx" && spec.Transport != "http" && spec.Transport != "binary" {
		return "", "", fmt.Errorf("unsupported --transport %q (expected npx, http, or binary)", spec.Transport)
	}
	if spec.OS != "" && spec.OS != "unix" && spec.OS != "windows" {
		return "", "", fmt.Errorf("unsupported --os %q (expected unix or windows)", spec.OS)
	}
	if spec.Mode != "" && spec.Mode != toolModeCode && spec.Mode != toolModeClassic {
		return "", "", fmt.Errorf("unsupported --mode %q (expected code or classic)", spec.Mode)
	}
	if spec.RemotePort < 0 || spec.RemotePort > 65535 {
		return "", "", fmt.Errorf("invalid --port %d (expected 1..65535)", spec.RemotePort)
	}
	if spec.EnvFile != "" && spec.Transport == "http" {
		return "", "", fmt.Errorf("--env-file is only supported with npx or binary transport")
	}
	if spec.KeyFile != "" && spec.Transport == "http" {
		return "", "", fmt.Errorf("--key-file is only supported with npx or binary transport")
	}
	if spec.LocalPorts != "" {
		if spec.Transport == "http" {
			return "", "", fmt.Errorf("--local-ports is not supported with --transport http (use npx or binary transport for localhost forwarding)")
		}
		parsedPorts, err := client.ParsePortCSV(spec.LocalPorts)
		if err != nil {
			return "", "", fmt.Errorf("invalid --local-ports: %w", err)
		}
		parts := make([]string, len(parsedPorts))
		for i, p := range parsedPorts {
			parts[i] = strconv.Itoa(p)
		}
		spec.LocalPorts = strings.Join(parts, ",")
	}
	if spec.NPXPackage == "" {
		spec.NPXPackage = defaultNPXPackage
	}
	if spec.RemotePort == 0 {
		spec.RemotePort = client.DefaultRemotePort
	}
	if spec.SSHTarget == "" && spec.EnvFile == "" && spec.HTTPURL == "" {
		spec.SSHTarget = "<user@vps-host>"
	}

	defaultPath := defaultClientConfigHint(spec.Client)

	if spec.Transport == "http" {
		targetURL := spec.HTTPURL
		if targetURL == "" {
			targetURL = fmt.Sprintf("http://127.0.0.1:%d/mcp", spec.RemotePort)
		}
		if spec.Mode != "" && !strings.Contains(targetURL, "mode=") {
			sep := "?"
			if strings.Contains(targetURL, "?") {
				sep = "&"
			}
			targetURL += sep + "mode=" + spec.Mode
		}
		return renderHTTPMCPConfig(spec.Client, targetURL, spec.ConnectKey), defaultPath, nil
	}

	cmd, cmdArgs, envMap := buildStdioMCPCommand(spec)
	if spec.Client == "codex" {
		return renderCodexStdioTOML(cmd, cmdArgs, envMap), defaultPath, nil
	}

	topKey, serverCfg := buildClientStdioEntry(spec.Client, cmd, cmdArgs, envMap)
	entry := map[string]any{
		topKey: map[string]any{
			"agbr-kit": serverCfg,
		},
	}
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return "", "", err
	}
	return string(raw), defaultPath, nil
}

func buildClientStdioEntry(clientKind, cmd string, cmdArgs []string, envMap map[string]string) (string, map[string]any) {
	switch clientKind {
	case "vscode":
		cfg := map[string]any{
			"type":    "stdio",
			"command": cmd,
			"args":    cmdArgs,
		}
		if len(envMap) > 0 {
			cfg["env"] = envMap
		}
		return "servers", cfg
	case "zed":
		cfg := map[string]any{
			"source":  "custom",
			"command": cmd,
			"args":    cmdArgs,
		}
		if len(envMap) > 0 {
			cfg["env"] = envMap
		}
		return "context_servers", cfg
	case "opencode":
		fullCmd := append([]string{cmd}, cmdArgs...)
		cfg := map[string]any{
			"type":    "local",
			"command": fullCmd,
			"enabled": true,
		}
		if len(envMap) > 0 {
			cfg["environment"] = envMap
		}
		return "mcp", cfg
	default:
		cfg := map[string]any{
			"command": cmd,
			"args":    cmdArgs,
		}
		if len(envMap) > 0 {
			cfg["env"] = envMap
		}
		return "mcpServers", cfg
	}
}

func buildStdioMCPCommand(spec mcpConfigRenderSpec) (string, []string, map[string]string) {
	var cmd string
	var cmdArgs []string
	envMap := map[string]string{}
	if spec.EnvFile == "" && spec.KeyFile == "" {
		envMap[client.EnvKey] = spec.ConnectKey
	}
	if spec.LocalPorts != "" {
		envMap[client.EnvLocalPorts] = spec.LocalPorts
	}

	switch spec.Transport {
	case "npx":
		if spec.OS == "windows" {
			cmd = "cmd"
			cmdArgs = []string{"/c", "npx", "-y", "-q", spec.NPXPackage}
		} else {
			cmd = "npx"
			cmdArgs = []string{"-y", "-q", spec.NPXPackage}
		}
		envMap["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
		envMap["NPM_CONFIG_LOGLEVEL"] = "error"
	default:
		cmd = "agbr"
		cmdArgs = []string{"mcp"}
	}
	if spec.EnvFile != "" {
		cmdArgs = append(cmdArgs, "--env-file", spec.EnvFile)
		if spec.SSHExplicit && spec.SSHTarget != "" {
			cmdArgs = append(cmdArgs, "--ssh", spec.SSHTarget)
		} else if spec.HTTPURL != "" {
			cmdArgs = append(cmdArgs, "--url", spec.HTTPURL)
		}
	} else if spec.HTTPURL != "" {
		cmdArgs = append(cmdArgs, "--url", spec.HTTPURL)
	} else {
		cmdArgs = append(cmdArgs, "--ssh", spec.SSHTarget)
	}
	if spec.KeyFile != "" {
		cmdArgs = append(cmdArgs, "--key-file", spec.KeyFile)
	}
	if spec.RemotePort != client.DefaultRemotePort && spec.HTTPURL == "" {
		cmdArgs = append(cmdArgs, "--port", strconv.Itoa(spec.RemotePort))
	}
	if spec.Mode != "" {
		cmdArgs = append(cmdArgs, "--mode", spec.Mode)
	}
	return cmd, cmdArgs, envMap
}

func renderHTTPMCPConfig(clientKind, targetURL, connectKey string) string {
	if clientKind == "codex" {
		return fmt.Sprintf("[mcp_servers.agbr-kit]\nurl = %q\nbearer_token_env_var = %q\n", targetURL, client.EnvKey)
	}
	topKey := "mcpServers"
	serverObj := map[string]any{
		"headers": map[string]string{
			"Authorization": "Bearer " + connectKey,
		},
	}
	switch clientKind {
	case "antigravity":
		serverObj["serverUrl"] = targetURL
	case "claude":
		serverObj["type"] = "http"
		serverObj["url"] = targetURL
	case "vscode":
		topKey = "servers"
		serverObj["type"] = "http"
		serverObj["url"] = targetURL
	case "zed":
		topKey = "context_servers"
		serverObj["url"] = targetURL
	case "opencode":
		topKey = "mcp"
		serverObj["type"] = "remote"
		serverObj["url"] = targetURL
		serverObj["enabled"] = true
	default:
		serverObj["url"] = targetURL
	}
	raw, _ := json.MarshalIndent(map[string]any{
		topKey: map[string]any{
			"agbr-kit": serverObj,
		},
	}, "", "  ")
	return string(raw)
}

func writeZeroInitMCPConfig(spec mcpConfigRenderSpec, dst, snippet string) error {
	writeOpts := fileutil.AtomicWriteOptions{Perm: 0o600, DirPerm: 0o700, ChownUID: -1, ChownGID: -1}
	if spec.Client == "codex" {
		existing, err := os.ReadFile(dst)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		updated := upsertCodexTOMLBlock(string(existing), strings.TrimRight(snippet, "\n")+"\n")
		return fileutil.WriteAtomic(dst, []byte(updated), writeOpts)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(snippet), &parsed); err != nil {
		return err
	}
	root := make(map[string]any)
	if existing, err := os.ReadFile(dst); err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &root); err != nil {
			return fmt.Errorf("parse existing %s: %w", dst, err)
		}
	}
	for topKey, val := range parsed {
		incMap, ok := val.(map[string]any)
		if !ok {
			root[topKey] = val
			continue
		}
		destMap, ok := root[topKey].(map[string]any)
		if !ok {
			destMap = make(map[string]any)
		}
		for k, v := range incMap {
			destMap[k] = v
		}
		root[topKey] = destMap
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fileutil.WriteAtomic(dst, data, writeOpts)
}

func renderCodexStdioTOML(cmd string, cmdArgs []string, envMap map[string]string) string {
	quotedArgs := make([]string, len(cmdArgs))
	for i, a := range cmdArgs {
		quotedArgs[i] = strconv.Quote(a)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[mcp_servers.agbr-kit]\ncommand = %q\nargs = [%s]\n", cmd, strings.Join(quotedArgs, ", "))
	if len(envMap) > 0 {
		fmt.Fprintf(&b, "\n[mcp_servers.agbr-kit.env]\n")
		keys := []string{client.EnvKey, client.EnvLocalPorts, "NPM_CONFIG_UPDATE_NOTIFIER", "NPM_CONFIG_LOGLEVEL"}
		for _, k := range keys {
			if v, ok := envMap[k]; ok {
				fmt.Fprintf(&b, "%s = %q\n", k, v)
			}
		}
	}
	return b.String()
}

func defaultClientConfigHint(clientKind string) string {
	switch clientKind {
	case "cursor":
		return "~/.cursor/mcp.json"
	case "antigravity":
		return "~/.gemini/antigravity/mcp_config.json"
	case "codex":
		return "~/.codex/config.toml"
	case "vscode":
		return ".vscode/mcp.json"
	case "windsurf":
		return "~/.codeium/windsurf/mcp_config.json"
	case "zed":
		return "~/.config/zed/settings.json"
	case "opencode":
		return "~/.config/opencode/opencode.json"
	case "claude-desktop":
		switch runtime.GOOS {
		case "darwin":
			return "~/Library/Application Support/Claude/claude_desktop_config.json"
		case "windows":
			if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
				return filepath.Join(appData, "Claude", "claude_desktop_config.json")
			}
			return `~/AppData/Roaming/Claude/claude_desktop_config.json`
		default:
			return "~/.config/Claude/claude_desktop_config.json"
		}
	default:
		return "~/.claude.json"
	}
}
