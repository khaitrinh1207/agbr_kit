// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

const (
	DefaultUpgradeTimeout = 15 * time.Second
	DefaultRulesTimeout   = 10 * time.Second
	maxSSHStderrBytes     = 8192
)

// DialOptions configures opening a yamux tunnel over ssh -W, https/wss, or local TCP.
type DialOptions struct {
	Profile        *EffectiveProfile
	ModeBDialer    *proxy.ModeBDialer
	SSHBinary      string
	SSHExtraArgs   []string
	YamuxLogOutput io.Writer
	UpgradeTimeout time.Duration
	ResumeTunnelID string
	ResumeToken    string
}

// Tunnel represents an authenticated, multiplexed yamux connection to agbr-gateway.
type Tunnel struct {
	TunnelID    string
	ResumeToken string
	Client      *http.Client
	Transport   *http.Transport
	Session     *yamux.Session
	ModeBDialer *proxy.ModeBDialer

	ctx      context.Context
	cancel   context.CancelFunc
	rawConn  net.Conn
	sshCmd   *exec.Cmd
	sshDone  <-chan struct{}
	done     chan struct{}
	doneOnce sync.Once
	closeMu  sync.Once
}

// DialTunnel opens a direct TCP or ssh -W connection, upgrades GET /v1/tunnel to yamux,
// starts the Mode B reverse-dial accept loop, and pushes initial VPN rules.
func DialTunnel(ctx context.Context, opts DialOptions) (*Tunnel, error) {
	if opts.Profile == nil {
		return nil, errors.New("DialTunnel requires a non-nil Profile")
	}
	prof := opts.Profile
	logOutput := opts.YamuxLogOutput
	if logOutput != nil {
		logOutput = &syncWriter{w: logOutput}
	}
	modeBDialer := opts.ModeBDialer
	if modeBDialer == nil {
		var err error
		modeBDialer, err = proxy.NewModeBDialer(proxy.ModeBDialerConfig{
			Policy: proxy.ModeBPolicy{
				VPNDomains: prof.VPNDomains,
				VPNCIDRs:   prof.VPNCIDRs,
				AllowPorts: prof.AllowPorts,
				LocalPorts: prof.LocalPorts,
			},
			LocalTLS: proxy.LocalTLSConfig{
				CACertFiles:   prof.LocalCA,
				PinnedSPKIs:   prof.LocalTLSSPKI,
				InsecurePorts: prof.LocalTLSInsecurePorts,
				LogOutput:     logOutput,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("init Mode B dialer: %w", err)
		}
	}

	upgradeTimeout := opts.UpgradeTimeout
	if upgradeTimeout <= 0 {
		upgradeTimeout = DefaultUpgradeTimeout
	}

	rawConn, sshCmd, sshDone, stderrBuf, epSpec, err := openRawTransport(ctx, opts)
	if err != nil {
		return nil, err
	}

	cleanupOnErr := func() {
		_ = rawConn.Close()
		terminateSSH(sshCmd, sshDone)
	}

	tunnelID, resumeToken, bufferedReader, err := performTunnelUpgrade(ctx, tunnelUpgradeParams{
		Conn:           rawConn,
		Profile:        prof,
		Endpoint:       epSpec,
		ResumeTunnelID: opts.ResumeTunnelID,
		ResumeToken:    opts.ResumeToken,
		Timeout:        upgradeTimeout,
		StderrBuf:      stderrBuf,
	})
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	var streamConn net.Conn = protocol.NewBufferedConn(rawConn, bufferedReader)
	if epSpec.useWS {
		streamConn = protocol.NewWSConn(streamConn, true)
	}
	yamuxSess, err := yamux.Client(streamConn, protocol.NewYamuxConfig(logOutput))
	if err != nil {
		cleanupOnErr()
		return nil, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeTunnelClosed,
			Message:     fmt.Sprintf("Initialize yamux client: %v", err),
			Remediation: "Verify server connectivity via agbr doctor",
		})
	}

	tunCtx, tunCancel := context.WithCancel(context.Background())
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return yamuxSess.Open()
		},
		ResponseHeaderTimeout: 0, // Allow admission queue and 60s run-code calls.
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
	}

	tun := &Tunnel{
		TunnelID:    tunnelID,
		ResumeToken: resumeToken,
		Client:      &http.Client{Transport: transport},
		Transport:   transport,
		Session:     yamuxSess,
		ModeBDialer: modeBDialer,
		ctx:         tunCtx,
		cancel:      tunCancel,
		rawConn:     streamConn,
		sshCmd:      sshCmd,
		sshDone:     sshDone,
		done:        make(chan struct{}),
	}

	go tun.acceptModeBStreams()
	if sshDone != nil {
		go func() {
			select {
			case <-sshDone:
				_ = tun.Close()
			case <-tun.ctx.Done():
			}
		}()
	}

	if err := tun.pushVPNRules(ctx, VPNRuleSet{
		Domains:     prof.VPNDomains,
		CIDRStrings: prof.VPNCIDRStrings,
		LocalPorts:  prof.LocalPorts,
	}); err != nil {
		_ = tun.Close()
		return nil, err
	}
	return tun, nil
}

// UpdateVPNRules atomically updates both the local ModeBDialer policy and agbr-gateway's SplitProxy.
func (t *Tunnel) UpdateVPNRules(ctx context.Context, rules VPNRuleSet) error {
	if err := t.ModeBDialer.UpdatePolicy(proxy.ModeBPolicy{
		VPNDomains: rules.Domains,
		VPNCIDRs:   rules.CIDRs,
		AllowPorts: rules.AllowPorts,
		LocalPorts: rules.LocalPorts,
	}); err != nil {
		return err
	}
	return t.pushVPNRules(ctx, rules)
}

func (t *Tunnel) pushVPNRules(ctx context.Context, rules VPNRuleSet) error {
	reqCtx, cancel := context.WithTimeout(ctx, DefaultRulesTimeout)
	defer cancel()

	body, err := json.Marshal(protocol.VPNRulesRequest{
		VPNDomains:  nonNilSlice(rules.Domains),
		VPNCIDRs:    nonNilSlice(rules.CIDRStrings),
		LocalPorts:  rules.LocalPorts,
		LoopbackTLS: len(rules.LocalPorts) > 0,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, "http://"+protocol.GatewayVirtualHost+"/v1/vpn-rules", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.Client.Do(req)
	if err != nil {
		return fmt.Errorf("PUT /v1/vpn-rules: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return decodeRemoteError(resp)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// FetchHealth calls GET /health through the authenticated yamux tunnel.
func (t *Tunnel) FetchHealth(ctx context.Context) (*protocol.HealthResponse, error) {
	reqCtx, cancel := context.WithTimeout(ctx, DefaultRulesTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+protocol.GatewayVirtualHost+"/health", nil)
	if err != nil {
		return nil, err
	}
	resp, err := t.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var health protocol.HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&health); err != nil {
		return nil, fmt.Errorf("decode /health: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return &health, fmt.Errorf("gateway /health returned HTTP %d", resp.StatusCode)
	}
	return &health, nil
}

// Done returns a channel that is closed as soon as the tunnel EOFs, ssh exits, or Close() is called.
func (t *Tunnel) Done() <-chan struct{} {
	return t.done
}

func (t *Tunnel) markDone() {
	t.doneOnce.Do(func() {
		close(t.done)
	})
}

// Close shuts down the yamux session, underlying transport, and child ssh process if any.
func (t *Tunnel) Close() error {
	var closeErr error
	t.closeMu.Do(func() {
		t.markDone()
		t.cancel()
		t.Transport.CloseIdleConnections()
		sessErr := t.Session.Close()
		rawErr := t.rawConn.Close()
		terminateSSH(t.sshCmd, t.sshDone)
		closeErr = errors.Join(sessErr, rawErr)
	})
	return closeErr
}

func (t *Tunnel) acceptModeBStreams() {
	for {
		stream, err := t.Session.Accept()
		if err != nil {
			t.markDone()
			go func() { _ = t.Close() }()
			return
		}
		go t.ModeBDialer.HandleStream(t.ctx, stream)
	}
}

type endpointSpec struct {
	hostHeader string
	path       string
	useWS      bool
}

func parseHTTPSEndpoint(rawURL string) (dialAddr, serverName string, useTLS bool, spec endpointSpec, err error) {
	u, parseErr := url.Parse(strings.TrimSpace(rawURL))
	if parseErr != nil {
		return "", "", false, endpointSpec{}, fmt.Errorf("invalid endpoint URL %q: %w", rawURL, parseErr)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return "", "", false, endpointSpec{}, fmt.Errorf("endpoint URL %q missing host", rawURL)
	}
	switch scheme {
	case "https", "wss":
		useTLS = true
	case "http", "ws":
		if !proxy.IsLoopbackHost(host) {
			return "", "", false, endpointSpec{}, fmt.Errorf("plaintext %s:// is only allowed for loopback hosts (use https:// or wss://)", scheme)
		}
	default:
		return "", "", false, endpointSpec{}, fmt.Errorf("unsupported endpoint scheme %q (expected https:// or wss://)", u.Scheme)
	}
	useWS := scheme == "wss" || scheme == "ws"
	port := u.Port()
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	prefix := strings.TrimRight(u.Path, "/")
	defaultSuffix := protocol.TunnelUpgradePath
	if useWS {
		defaultSuffix = protocol.TunnelWSUpgradePath
	}
	reqPath := prefix
	if !strings.HasSuffix(prefix, protocol.TunnelUpgradePath) && !strings.HasSuffix(prefix, protocol.TunnelWSUpgradePath) {
		reqPath = prefix + defaultSuffix
	}
	hostHeader := u.Host
	if hostHeader == "" {
		hostHeader = net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(host, port), host, useTLS, endpointSpec{
		hostHeader: hostHeader,
		path:       reqPath,
		useWS:      useWS,
	}, nil
}

func buildClientTLSConfig(serverName, caFile, certFile, keyFile string) (*tls.Config, error) {
	cfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"}, // Required for HTTP/1.1 Upgrade (agbr-yamux/1 and WebSocket).
	}
	if strings.TrimSpace(caFile) != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read TLS CA file %s: %w", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid CA certificates in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	if strings.TrimSpace(certFile) != "" || strings.TrimSpace(keyFile) != "" {
		if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
			return nil, errors.New("both tlsClientCert and tlsClientKey must be configured for mTLS")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client mTLS keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func openRawTransport(ctx context.Context, opts DialOptions) (net.Conn, *exec.Cmd, <-chan struct{}, *boundedBuffer, endpointSpec, error) {
	prof := opts.Profile.Profile
	port := prof.RemotePort
	if port <= 0 {
		port = DefaultRemotePort
	}

	if prof.Transport == TransportHTTPS {
		dialAddr, serverName, useTLS, spec, err := parseHTTPSEndpoint(prof.EndpointURL)
		if err != nil {
			return nil, nil, nil, nil, endpointSpec{}, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeTunnelClosed,
				Message:     err.Error(),
				Remediation: "Pass a valid https:// or wss:// gateway URL",
			})
		}
		d := &net.Dialer{Timeout: 10 * time.Second}
		var conn net.Conn
		if useTLS {
			tlsCfg, tlsErr := buildClientTLSConfig(serverName, prof.TLSCAFile, prof.TLSClientCert, prof.TLSClientKey)
			if tlsErr != nil {
				return nil, nil, nil, nil, endpointSpec{}, protocol.NewError(protocol.ErrorParams{
					Layer:       protocol.LayerTransport,
					Code:        protocol.CodeTunnelClosed,
					Message:     tlsErr.Error(),
					Remediation: "Verify TLS CA / client certificate paths",
				})
			}
			tlsDialer := &tls.Dialer{NetDialer: d, Config: tlsCfg}
			conn, err = tlsDialer.DialContext(ctx, "tcp", dialAddr)
		} else {
			conn, err = d.DialContext(ctx, "tcp", dialAddr)
		}
		if err != nil {
			return nil, nil, nil, nil, endpointSpec{}, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeTunnelClosed,
				Message:     fmt.Sprintf("Failed to connect to %s: %v", prof.EndpointURL, err),
				Remediation: "Verify gateway reachability, DNS, TLS certificate, and GATEWAY_ALLOWED_HOSTS",
			})
		}
		return conn, nil, nil, nil, spec, nil
	}

	if prof.Transport == TransportLocal {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		d := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, nil, nil, endpointSpec{}, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeLocalConnectFailed,
				Message:     fmt.Sprintf("Failed to connect to local agbr-gateway at %s: %v", addr, err),
				Remediation: "Start the local stack with `agbr start` or `docker compose up -d`",
			})
		}
		return conn, nil, nil, nil, endpointSpec{hostHeader: fmt.Sprintf("127.0.0.1:%d", port), path: protocol.TunnelUpgradePath}, nil
	}

	sshBin := strings.TrimSpace(opts.SSHBinary)
	if sshBin == "" {
		sshBin = "ssh"
	}
	args := []string{
		"-W", fmt.Sprintf("127.0.0.1:%d", port),
	}
	// Place caller-supplied --ssh-opt / AGBR_SSH_OPTS before defaults so OpenSSH's
	// first-match-wins option resolution honors user overrides (e.g. ConnectTimeout, ServerAliveInterval).
	args = append(args, opts.SSHExtraArgs...)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "Compression=no",
		"-o", "IPQoS=throughput",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=10",
		"--", prof.SSHTarget,
	)

	// Do not bind cmd lifecycle to dial ctx because the ssh tunnel outlives the handshake context.
	cmd := exec.Command(sshBin, args...)
	// Strip connect key env vars so ssh and any user ProxyCommand scripts never see credentials.
	cmd.Env = ScrubSensitiveEnv(os.Environ())
	// Use explicit os.Pipe pairs instead of cmd.StdinPipe/StdoutPipe so cmd.Wait()
	// can reap the child PID asynchronously without closing stdoutR while performTunnelUpgrade
	// is still draining an immediate error response (e.g. 401 key_revoked).
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, nil, endpointSpec{}, fmt.Errorf("ssh stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, nil, nil, nil, endpointSpec{}, fmt.Errorf("ssh stdout pipe: %w", err)
	}
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	stderrBuf := newBoundedBuffer(maxSSHStderrBytes)
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, nil, nil, nil, endpointSpec{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeSSHConnectFailed,
			Message:     fmt.Sprintf("Failed to spawn %s: %v", sshBin, err),
			Remediation: "Ensure OpenSSH client (`ssh`) is installed and on PATH",
		})
	}
	// Close child-owned pipe ends in the parent immediately so child exit delivers clean EOF on stdoutR.
	_ = stdinR.Close()
	_ = stdoutW.Close()

	// Reap child ssh asynchronously as soon as it exits so dead tunnels never leave <defunct> zombies.
	sshDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(sshDone)
	}()
	return protocol.NewStdioConn(stdoutR, stdinW, prof.SSHTarget), cmd, sshDone, stderrBuf, endpointSpec{
		hostHeader: fmt.Sprintf("127.0.0.1:%d", port),
		path:       protocol.TunnelUpgradePath,
	}, nil
}

type tunnelUpgradeParams struct {
	Conn           net.Conn
	Profile        *EffectiveProfile
	Endpoint       endpointSpec
	ResumeTunnelID string
	ResumeToken    string
	Timeout        time.Duration
	StderrBuf      *boundedBuffer
}

func performTunnelUpgrade(ctx context.Context, params tunnelUpgradeParams) (string, string, *bufio.Reader, error) {
	prof := params.Profile
	rawConn := params.Conn
	port := prof.Profile.RemotePort
	if port <= 0 {
		port = DefaultRemotePort
	}
	hostHeader := params.Endpoint.hostHeader
	if hostHeader == "" {
		hostHeader = fmt.Sprintf("127.0.0.1:%d", port)
	}
	reqPath := params.Endpoint.path
	if reqPath == "" {
		reqPath = protocol.TunnelUpgradePath
	}

	var reqBuf strings.Builder
	wsKey := ""
	if params.Endpoint.useWS {
		var keyErr error
		wsKey, keyErr = protocol.GenerateWebSocketKey()
		if keyErr != nil {
			return "", "", nil, fmt.Errorf("generate websocket key: %w", keyErr)
		}
		fmt.Fprintf(&reqBuf,
			"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n%s: %d\r\n",
			reqPath, hostHeader, wsKey, prof.Profile.ConnectKey, protocol.HeaderProtocolVersion, protocol.ProtocolVersion,
		)
	} else {
		fmt.Fprintf(&reqBuf,
			"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\nAuthorization: Bearer %s\r\n%s: %d\r\nContent-Length: 0\r\n",
			reqPath, hostHeader, protocol.TunnelUpgradeHeader, prof.Profile.ConnectKey, protocol.HeaderProtocolVersion, protocol.ProtocolVersion,
		)
	}
	fmt.Fprintf(&reqBuf, "%s: 1\r\n", protocol.HeaderKeepsSessions)
	if strings.TrimSpace(params.ResumeTunnelID) != "" && strings.TrimSpace(params.ResumeToken) != "" {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n%s: %s\r\n",
			protocol.HeaderTunnelID, strings.TrimSpace(params.ResumeTunnelID),
			protocol.HeaderResumeToken, strings.TrimSpace(params.ResumeToken),
		)
	}
	reqBuf.WriteString("\r\n")
	upgradeReq := reqBuf.String()

	type upgradeResult struct {
		tunnelID    string
		resumeToken string
		reader      *bufio.Reader
		err         error
	}
	resCh := make(chan upgradeResult, 1)

	go func() {
		_, writeErr := io.WriteString(rawConn, upgradeReq)
		br := bufio.NewReader(rawConn)
		dummyReq, _ := http.NewRequest(http.MethodGet, "http://"+hostHeader+reqPath, nil)
		resp, readErr := http.ReadResponse(br, dummyReq)
		if readErr != nil {
			if writeErr != nil {
				resCh <- upgradeResult{err: wrapTransportErr(prof.Profile.Transport, params.StderrBuf, writeErr)}
			} else {
				resCh <- upgradeResult{err: wrapTransportErr(prof.Profile.Transport, params.StderrBuf, readErr)}
			}
			return
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			defer resp.Body.Close()
			resCh <- upgradeResult{err: decodeRemoteError(resp)}
			return
		}
		if writeErr != nil {
			_ = resp.Body.Close()
			resCh <- upgradeResult{err: wrapTransportErr(prof.Profile.Transport, params.StderrBuf, writeErr)}
			return
		}
		if params.Endpoint.useWS {
			if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") ||
				strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != protocol.ComputeWebSocketAccept(wsKey) {
				resCh <- upgradeResult{err: protocol.NewError(protocol.ErrorParams{
					Layer:       protocol.LayerTransport,
					Code:        protocol.CodeProtocolMismatch,
					Message:     "Invalid RFC 6455 WebSocket upgrade response from gateway",
					Remediation: "Ensure both client and server run matching agbr-kit versions and reverse proxy forwards WebSocket upgrades",
				})}
				return
			}
		} else if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), protocol.TunnelUpgradeHeader) {
			resCh <- upgradeResult{err: protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeProtocolMismatch,
				Message:     fmt.Sprintf("Unexpected Upgrade header %q", resp.Header.Get("Upgrade")),
				Remediation: "Ensure both client and server run matching agbr-kit versions",
			})}
			return
		}
		tunnelID := strings.TrimSpace(resp.Header.Get(protocol.HeaderTunnelID))
		if tunnelID == "" {
			resCh <- upgradeResult{err: protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeProtocolMismatch,
				Message:     "Server omitted X-AGBR-Tunnel-Id on 101 Switching Protocols",
				Remediation: "Upgrade agbr-gateway to a matching agbr-kit version",
			})}
			return
		}
		resCh <- upgradeResult{
			tunnelID:    tunnelID,
			resumeToken: strings.TrimSpace(resp.Header.Get(protocol.HeaderResumeToken)),
			reader:      br,
		}
	}()

	timer := time.NewTimer(params.Timeout)
	defer timer.Stop()

	select {
	case res := <-resCh:
		return res.tunnelID, res.resumeToken, res.reader, res.err
	case <-ctx.Done():
		_ = rawConn.Close()
		return "", "", nil, ctx.Err()
	case <-timer.C:
		_ = rawConn.Close()
		return "", "", nil, wrapTransportErr(prof.Profile.Transport, params.StderrBuf, fmt.Errorf("tunnel upgrade timed out after %s", params.Timeout))
	}
}

const maxSSHHintBytes = 200

// sshHintPattern matches the "try: <command>" line that tools behind an SSH ProxyCommand print.
var sshHintPattern = regexp.MustCompile(`(?im)^[ \t]*try:[ \t]+(\S.*)$`)

// specificSSHRemediation returns the advice stderr itself points at, or "" when it names no cause.
func specificSSHRemediation(stderrText string) string {
	if m := sshHintPattern.FindStringSubmatch(stderrText); m != nil {
		hint := strings.Trim(strings.TrimSpace(m[1]), "`")
		if len(hint) > maxSSHHintBytes {
			hint = strings.ToValidUTF8(hint[:maxSSHHintBytes], "") + "..."
		}
		// stderr can carry a remote banner, so quote the hint for a person to judge instead of ordering it.
		return fmt.Sprintf("The SSH connection printed this hint: `%s`. If you recognise that command, run it on this computer, then retry", hint)
	}
	lower := strings.ToLower(stderrText)
	for _, sign := range []string{"no such host", "could not resolve hostname", "name or service not known", "temporary failure in name resolution"} {
		if strings.Contains(lower, sign) {
			return "DNS lookup failed on this computer: check its network, VPN and DNS settings, then retry"
		}
	}
	if strings.Contains(lower, "contents do not match public key") {
		return "The private and public key files named above do not belong together: restore or regenerate that key pair with the tool that created it, then retry"
	}
	if strings.Contains(lower, "sandbox not found") {
		return "Check that the sandbox still exists and that the configured SSH target points to the active sandbox after a move. Retry once the target is reachable."
	}
	return ""
}

// ClassifySSHError inspects OpenSSH stderr output and maps common failures to canonical transport error codes.
func ClassifySSHError(stderrText string, cause error) *protocol.StructuredError {
	se := classifySSHFailure(stderrText, cause)
	if advice := specificSSHRemediation(stderrText); advice != "" {
		se.Remediation = advice
	}
	return se
}

func classifySSHFailure(stderrText string, cause error) *protocol.StructuredError {
	lower := strings.ToLower(stderrText)
	trimmed := strings.TrimSpace(stderrText)
	detail := trimmed
	if detail == "" && cause != nil {
		detail = cause.Error()
	}

	switch {
	case strings.Contains(lower, "enter passphrase") || strings.Contains(lower, "sign_and_send_pubkey"):
		return protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeSSHPassphraseLocked,
			Message:     fmt.Sprintf("SSH key requires passphrase or hardware touch: %s", detail),
			Remediation: "Unlock your key with `ssh-add` or configure `ControlMaster auto` in ~/.ssh/config",
		})
	case strings.Contains(lower, "host key verification failed") || strings.Contains(lower, "remote host identification has changed"):
		return protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeSSHHostKeyUnknown,
			Message:     fmt.Sprintf("SSH host key check failed: %s", detail),
			Remediation: "Verify the VPS host key via `ssh <target>` once before using agbr",
		})
	case strings.Contains(lower, "permission denied"):
		return protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeSSHAuthDenied,
			Message:     fmt.Sprintf("SSH authentication denied: %s", detail),
			Remediation: "Check your SSH username, authorized_keys, and IdentityFile in ~/.ssh/config",
		})
	default:
		return protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeSSHConnectFailed,
			Message:     fmt.Sprintf("SSH tunnel failed: %s", detail),
			Remediation: "Verify SSH reachability (`ssh <target>`) and ensure agbr-gateway is listening on 127.0.0.1:9300",
		})
	}
}

func wrapTransportErr(transport string, stderrBuf *boundedBuffer, err error) error {
	if transport == TransportSSH {
		// Wait briefly so OpenSSH can flush stderr before process exit.
		time.Sleep(50 * time.Millisecond)
		stderrText := ""
		if stderrBuf != nil {
			stderrText = stderrBuf.String()
		}
		return ClassifySSHError(stderrText, err)
	}
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerTransport,
		Code:        protocol.CodeLocalConnectFailed,
		Message:     fmt.Sprintf("Local tunnel handshake failed: %v", err),
		Remediation: "Verify agbr-gateway is running and healthy on 127.0.0.1",
	})
}

func decodeRemoteError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var se protocol.StructuredError
	if json.Unmarshal(raw, &se) == nil && se.Code != "" {
		return &se
	}
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerTransport,
		Code:        protocol.CodeTunnelClosed,
		Message:     fmt.Sprintf("Gateway rejected request with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))),
		Remediation: "Run `agbr doctor` to inspect connectivity and credentials",
	})
}

func terminateSSH(cmd *exec.Cmd, sshDone <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	if sshDone != nil {
		select {
		case <-sshDone:
		case <-time.After(3 * time.Second):
		}
		return
	}
	_ = cmd.Wait()
}

// ScrubSensitiveEnv removes agbr-kit connect key env vars case-insensitively from child environments.
func ScrubSensitiveEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, hasEq := strings.Cut(entry, "=")
		if hasEq && (strings.EqualFold(key, EnvKey) || strings.EqualFold(key, EnvKeyFile)) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

type boundedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newBoundedBuffer(max int) *boundedBuffer {
	return &boundedBuffer{max: max}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}
