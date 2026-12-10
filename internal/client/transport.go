// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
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

// DialOptions configures opening a yamux tunnel over ssh -W or local TCP.
type DialOptions struct {
	Profile        *EffectiveProfile
	ModeBDialer    *proxy.ModeBDialer
	SSHBinary      string
	SSHExtraArgs   []string
	YamuxLogOutput io.Writer
	UpgradeTimeout time.Duration
}

// Tunnel represents an authenticated, multiplexed yamux connection to agbr-gateway.
type Tunnel struct {
	TunnelID    string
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

	rawConn, sshCmd, sshDone, stderrBuf, err := openRawTransport(ctx, opts)
	if err != nil {
		return nil, err
	}

	cleanupOnErr := func() {
		_ = rawConn.Close()
		terminateSSH(sshCmd, sshDone)
	}

	tunnelID, bufferedReader, err := performTunnelUpgrade(ctx, tunnelUpgradeParams{
		Conn:      rawConn,
		Profile:   prof,
		Timeout:   upgradeTimeout,
		StderrBuf: stderrBuf,
	})
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	bufConn := protocol.NewBufferedConn(rawConn, bufferedReader)
	yamuxSess, err := yamux.Client(bufConn, protocol.NewYamuxConfig(logOutput))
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
		Client:      &http.Client{Transport: transport},
		Transport:   transport,
		Session:     yamuxSess,
		ModeBDialer: modeBDialer,
		ctx:         tunCtx,
		cancel:      tunCancel,
		rawConn:     rawConn,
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

func openRawTransport(ctx context.Context, opts DialOptions) (net.Conn, *exec.Cmd, <-chan struct{}, *boundedBuffer, error) {
	prof := opts.Profile.Profile
	port := prof.RemotePort
	if port <= 0 {
		port = DefaultRemotePort
	}

	if prof.Transport == TransportLocal {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		d := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, nil, nil, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeLocalConnectFailed,
				Message:     fmt.Sprintf("Failed to connect to local agbr-gateway at %s: %v", addr, err),
				Remediation: "Start the local stack with `agbr start` or `docker compose up -d`",
			})
		}
		return conn, nil, nil, nil, nil
	}

	sshBin := strings.TrimSpace(opts.SSHBinary)
	if sshBin == "" {
		sshBin = "ssh"
	}
	args := []string{
		"-W", fmt.Sprintf("127.0.0.1:%d", port),
		"-o", "BatchMode=yes",
		"-o", "Compression=no",
		"-o", "IPQoS=throughput",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=10",
	}
	args = append(args, opts.SSHExtraArgs...)
	args = append(args, "--", prof.SSHTarget)

	// Do not bind cmd lifecycle to dial ctx because the ssh tunnel outlives the handshake context.
	cmd := exec.Command(sshBin, args...)
	// Strip connect key env vars so ssh and any user ProxyCommand scripts never see credentials.
	cmd.Env = ScrubSensitiveEnv(os.Environ())
	// Use explicit os.Pipe pairs instead of cmd.StdinPipe/StdoutPipe so cmd.Wait()
	// can reap the child PID asynchronously without closing stdoutR while performTunnelUpgrade
	// is still draining an immediate error response (e.g. 401 key_revoked).
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ssh stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, nil, nil, nil, fmt.Errorf("ssh stdout pipe: %w", err)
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
		return nil, nil, nil, nil, protocol.NewError(protocol.ErrorParams{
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
	return protocol.NewStdioConn(stdoutR, stdinW, prof.SSHTarget), cmd, sshDone, stderrBuf, nil
}

type tunnelUpgradeParams struct {
	Conn      net.Conn
	Profile   *EffectiveProfile
	Timeout   time.Duration
	StderrBuf *boundedBuffer
}

func performTunnelUpgrade(ctx context.Context, params tunnelUpgradeParams) (string, *bufio.Reader, error) {
	prof := params.Profile
	rawConn := params.Conn
	port := prof.Profile.RemotePort
	if port <= 0 {
		port = DefaultRemotePort
	}
	upgradeReq := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: Upgrade\r\nUpgrade: %s\r\nAuthorization: Bearer %s\r\n%s: %d\r\nContent-Length: 0\r\n\r\n",
		protocol.TunnelUpgradePath,
		port,
		protocol.TunnelUpgradeHeader,
		prof.Profile.ConnectKey,
		protocol.HeaderProtocolVersion,
		protocol.ProtocolVersion,
	)

	type upgradeResult struct {
		tunnelID string
		reader   *bufio.Reader
		err      error
	}
	resCh := make(chan upgradeResult, 1)

	go func() {
		_, writeErr := io.WriteString(rawConn, upgradeReq)
		br := bufio.NewReader(rawConn)
		dummyReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1"+protocol.TunnelUpgradePath, nil)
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
		if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), protocol.TunnelUpgradeHeader) {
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
		resCh <- upgradeResult{tunnelID: tunnelID, reader: br}
	}()

	timer := time.NewTimer(params.Timeout)
	defer timer.Stop()

	select {
	case res := <-resCh:
		return res.tunnelID, res.reader, res.err
	case <-ctx.Done():
		_ = rawConn.Close()
		return "", nil, ctx.Err()
	case <-timer.C:
		_ = rawConn.Close()
		return "", nil, wrapTransportErr(prof.Profile.Transport, params.StderrBuf, fmt.Errorf("tunnel upgrade timed out after %s", params.Timeout))
	}
}

// ClassifySSHError inspects OpenSSH stderr output and maps common failures to canonical transport error codes.
func ClassifySSHError(stderrText string, cause error) *protocol.StructuredError {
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
