// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	defaultLoopbackPeekTimeout = 5 * time.Second
	defaultModeBRetryDelay     = 250 * time.Millisecond
	maxRecentProxyErrors       = 8
)

// StreamOpener opens a new server-initiated stream to a connected client (satisfied by *yamux.Session).
type StreamOpener interface {
	Open() (net.Conn, error)
}

// TunnelPolicy holds per-tunnel Proxy-Authorization credentials, Mode B rules, and opt-in localPorts.
type TunnelPolicy struct {
	TunnelID     string
	TunnelSecret string
	Opener       StreamOpener
	VPNDomains   []string
	VPNCIDRs     []netip.Prefix
	LocalPorts   []int
	LoopbackTLS  bool
}

// TunnelRulesUpdate carries an atomic rule replacement for an active tunnel.
type TunnelRulesUpdate struct {
	Domains     []string
	CIDRs       []netip.Prefix
	LocalPorts  []int
	LoopbackTLS bool
}

// SplitProxyConfig configures the fixed agbr-internal:3128 HTTP/CONNECT split-horizon proxy.
type SplitProxyConfig struct {
	DirectDialer          *PinnedDialer
	DirectAllowCIDRs      []netip.Prefix
	DirectAllowPorts      []int
	DirectAllowDomains    []string
	DirectDenyDomains     []string
	EgressProxy           *EgressProxy
	ModeBHandshakeTimeout time.Duration
	ModeBRetryDelay       time.Duration
	LoopbackCA            *LoopbackCA
	LoopbackPeekTimeout   time.Duration
}

type recentProxyError struct {
	host string
	port int
	err  *protocol.StructuredError
	at   time.Time
}

// ProxyMetricsSnapshot summarizes SplitProxy request and block counters for /metrics.
type ProxyMetricsSnapshot struct {
	DirectRequests   uint64
	ModeBRequests    uint64
	LoopbackRequests uint64
	SSRFBlocked      uint64
	AuthFailures     uint64
}

// SplitProxy authenticates every request per tunnelId via Proxy-Authorization
// and routes allowlisted targets over that tunnel's Mode B stream while
// sending all other traffic through the SSRF-guarded Direct dialer.
type SplitProxy struct {
	directDialer          *PinnedDialer
	modeBHandshakeTimeout time.Duration
	modeBRetryDelay       time.Duration
	loopbackCA            *LoopbackCA
	loopbackPeekTimeout   time.Duration

	mu      sync.RWMutex
	tunnels map[string]*TunnelPolicy

	errMu        sync.Mutex
	recentErrors map[string][]recentProxyError

	directRequests   atomic.Uint64
	modeBRequests    atomic.Uint64
	loopbackRequests atomic.Uint64
	ssrfBlocked      atomic.Uint64
	authFailures     atomic.Uint64
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// NewSplitProxy creates a SplitProxy with fail-closed SSRF defaults.
func NewSplitProxy(cfg SplitProxyConfig) *SplitProxy {
	direct := cfg.DirectDialer
	if direct == nil {
		direct = NewPinnedDialer(PinnedDialerConfig{
			Policy:       NewDirectSSRFPolicy(cfg.DirectAllowCIDRs),
			AllowPorts:   defaultAllowPorts(cfg.DirectAllowPorts),
			AllowDomains: cfg.DirectAllowDomains,
			DenyDomains:  cfg.DirectDenyDomains,
			EgressProxy:  cfg.EgressProxy,
			PortDenyCode: protocol.CodeDirectPortDenied,
		})
	}
	handshakeTimeout := cfg.ModeBHandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultDialTimeout
	}
	peekTimeout := cfg.LoopbackPeekTimeout
	if peekTimeout <= 0 {
		peekTimeout = defaultLoopbackPeekTimeout
	}
	retryDelay := cfg.ModeBRetryDelay
	if retryDelay <= 0 {
		retryDelay = defaultModeBRetryDelay
	}
	return &SplitProxy{
		directDialer:          direct,
		modeBHandshakeTimeout: handshakeTimeout,
		modeBRetryDelay:       retryDelay,
		loopbackCA:            cfg.LoopbackCA,
		loopbackPeekTimeout:   peekTimeout,
		tunnels:               make(map[string]*TunnelPolicy),
		recentErrors:          make(map[string][]recentProxyError),
	}
}

// RegisterTunnel registers an active tunnel's proxy credentials and initial routing rules.
func (sp *SplitProxy) RegisterTunnel(policy TunnelPolicy) error {
	if strings.TrimSpace(policy.TunnelID) == "" || strings.TrimSpace(policy.TunnelSecret) == "" {
		return errors.New("tunnelId and tunnelSecret are required")
	}
	if policy.Opener == nil {
		return errors.New("tunnel stream opener is required")
	}
	normalizedDomains, err := normalizeDomains(policy.VPNDomains)
	if err != nil {
		return err
	}
	stored := &TunnelPolicy{
		TunnelID:     policy.TunnelID,
		TunnelSecret: policy.TunnelSecret,
		Opener:       policy.Opener,
		VPNDomains:   normalizedDomains,
		VPNCIDRs:     append([]netip.Prefix(nil), policy.VPNCIDRs...),
		LocalPorts:   normalizeOptionalPorts(policy.LocalPorts),
		LoopbackTLS:  policy.LoopbackTLS,
	}
	sp.mu.Lock()
	sp.tunnels[policy.TunnelID] = stored
	sp.mu.Unlock()
	return nil
}

// RegisterDirectTunnel registers proxy credentials for a Direct Streamable HTTP /mcp session
// (direct SSRF-guarded egress only; Mode B and localPorts reverse dialing are disabled).
func (sp *SplitProxy) RegisterDirectTunnel(tunnelID, tunnelSecret string) error {
	if strings.TrimSpace(tunnelID) == "" || strings.TrimSpace(tunnelSecret) == "" {
		return errors.New("tunnelId and tunnelSecret are required")
	}
	sp.mu.Lock()
	sp.tunnels[tunnelID] = &TunnelPolicy{
		TunnelID:     tunnelID,
		TunnelSecret: tunnelSecret,
	}
	sp.mu.Unlock()
	return nil
}

// SnapshotRules returns a copy of the active tunnel's current routing rules for rollback.
func (sp *SplitProxy) SnapshotRules(tunnelID string) (TunnelRulesUpdate, bool) {
	sp.mu.RLock()
	defer sp.mu.RUnlock()
	cur, ok := sp.tunnels[tunnelID]
	if !ok {
		return TunnelRulesUpdate{}, false
	}
	var ports []int
	for p := range cur.LocalPorts {
		ports = append(ports, p)
	}
	return TunnelRulesUpdate{
		Domains:     append([]string(nil), cur.VPNDomains...),
		CIDRs:       append([]netip.Prefix(nil), cur.VPNCIDRs...),
		LocalPorts:  ports,
		LoopbackTLS: cur.LoopbackTLS,
	}, true
}

// UpdateRules atomically replaces Mode B vpnDomains, vpnCidrs, and localPorts for an active tunnel.
func (sp *SplitProxy) UpdateRules(tunnelID string, rules TunnelRulesUpdate) error {
	normalizedDomains, err := normalizeDomains(rules.Domains)
	if err != nil {
		return err
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	cur, ok := sp.tunnels[tunnelID]
	if !ok {
		return fmt.Errorf("tunnel %q not registered", tunnelID)
	}
	updated := *cur
	updated.VPNDomains = normalizedDomains
	updated.VPNCIDRs = append([]netip.Prefix(nil), rules.CIDRs...)
	updated.LocalPorts = normalizeOptionalPorts(rules.LocalPorts)
	updated.LoopbackTLS = rules.LoopbackTLS
	sp.tunnels[tunnelID] = &updated
	return nil
}

// HasLocalPorts reports whether the given active tunnel currently exposes any loopback localPorts.
func (sp *SplitProxy) HasLocalPorts(tunnelID string) bool {
	sp.mu.RLock()
	p := sp.tunnels[tunnelID]
	sp.mu.RUnlock()
	return p != nil && len(p.LocalPorts) > 0
}

// RebindTunnelOpener atomically replaces the StreamOpener of an existing tunnel during Tunnel Resume.
func (sp *SplitProxy) RebindTunnelOpener(tunnelID string, opener StreamOpener) bool {
	if strings.TrimSpace(tunnelID) == "" || opener == nil {
		return false
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	cur, ok := sp.tunnels[tunnelID]
	if !ok {
		return false
	}
	updated := *cur
	updated.Opener = opener
	sp.tunnels[tunnelID] = &updated
	return true
}

// MetricsSnapshot returns a point-in-time copy of SplitProxy counters.
func (sp *SplitProxy) MetricsSnapshot() ProxyMetricsSnapshot {
	return ProxyMetricsSnapshot{
		DirectRequests:   sp.directRequests.Load(),
		ModeBRequests:    sp.modeBRequests.Load(),
		LoopbackRequests: sp.loopbackRequests.Load(),
		SSRFBlocked:      sp.ssrfBlocked.Load(),
		AuthFailures:     sp.authFailures.Load(),
	}
}

// UnregisterTunnel removes a closed or revoked tunnel from the proxy table.
func (sp *SplitProxy) UnregisterTunnel(tunnelID string) {
	sp.mu.Lock()
	delete(sp.tunnels, tunnelID)
	sp.mu.Unlock()
	sp.errMu.Lock()
	delete(sp.recentErrors, tunnelID)
	sp.errMu.Unlock()
}

func (sp *SplitProxy) recordProxyError(tunnelID, host string, port int, err error) {
	if strings.TrimSpace(tunnelID) == "" || err == nil {
		return
	}
	se := toStructuredProxyError(err)
	now := time.Now()
	normHost := NormalizeHost(host)

	// Hold sp.mu.RLock across the existence check + errMu insert so a concurrent
	// UnregisterTunnel (which removes sp.tunnels[tunnelID] under sp.mu.Lock before
	// deleting sp.recentErrors[tunnelID]) can never leave a resurrected entry behind.
	sp.mu.RLock()
	defer sp.mu.RUnlock()
	if _, active := sp.tunnels[tunnelID]; !active {
		return
	}

	sp.errMu.Lock()
	defer sp.errMu.Unlock()
	list := sp.recentErrors[tunnelID]
	list = append(list, recentProxyError{
		host: normHost,
		port: port,
		err:  se,
		at:   now,
	})
	if len(list) > maxRecentProxyErrors {
		list = list[len(list)-maxRecentProxyErrors:]
	}
	sp.recentErrors[tunnelID] = list
}

// HasRecentError reports whether tunnelID recorded any proxy dial/policy error within maxAge.
func (sp *SplitProxy) HasRecentError(tunnelID string, maxAge time.Duration) bool {
	if strings.TrimSpace(tunnelID) == "" {
		return false
	}
	cutoff := time.Now().Add(-maxAge)
	sp.errMu.Lock()
	defer sp.errMu.Unlock()
	list := sp.recentErrors[tunnelID]
	for i := len(list) - 1; i >= 0; i-- {
		if !list[i].at.Before(cutoff) {
			return true
		}
	}
	return false
}

// RecentErrorForTarget returns the most recent proxy StructuredError recorded for tunnelID within maxAge,
// preferring an exact normalized host match and falling back to the tunnel's newest error when host is empty.
func (sp *SplitProxy) RecentErrorForTarget(tunnelID, host string, maxAge time.Duration) *protocol.StructuredError {
	if strings.TrimSpace(tunnelID) == "" {
		return nil
	}
	cutoff := time.Now().Add(-maxAge)
	normHost := NormalizeHost(host)

	sp.errMu.Lock()
	defer sp.errMu.Unlock()
	list := sp.recentErrors[tunnelID]
	var fallback *protocol.StructuredError
	for i := len(list) - 1; i >= 0; i-- {
		rec := list[i]
		if rec.at.Before(cutoff) {
			continue
		}
		if normHost != "" && rec.host == normHost {
			cp := *rec.err
			return &cp
		}
		if fallback == nil {
			cp := *rec.err
			fallback = &cp
		}
	}
	if normHost == "" {
		return fallback
	}
	return nil
}

func toStructuredProxyError(err error) *protocol.StructuredError {
	var se *protocol.StructuredError
	if errors.As(err, &se) {
		cp := *se
		return &cp
	}
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeModeBDialFailed,
		Message:     err.Error(),
		Remediation: "Verify target reachability and routing allowlist",
	})
}

// ServeHTTP handles both HTTP CONNECT and plain HTTP proxy requests on agbr-internal:3128.
func (sp *SplitProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy, ok := sp.authenticateProxy(r)
	if !ok {
		sp.authFailures.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="agbr-kit"`)
		protocol.WriteHTTPError(w, http.StatusProxyAuthRequired, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     "Missing or invalid Proxy-Authorization credentials",
			Remediation: "Ensure browser context proxy credentials match an active tunnel",
		}))
		return
	}

	host, port, err := extractProxyTarget(r)
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusBadRequest, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     err.Error(),
			Remediation: "Provide a valid host and port in the proxy request",
		}))
		return
	}

	target := proxyTarget{policy: policy, host: host, port: port}
	if r.Method == http.MethodConnect {
		sp.handleConnect(w, r, target)
		return
	}
	sp.handleHTTP(w, r, target)
}

type proxyTarget struct {
	policy *TunnelPolicy
	host   string
	port   int
}

func (sp *SplitProxy) authenticateProxy(r *http.Request) (*TunnelPolicy, bool) {
	header := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if !strings.HasPrefix(header, "Basic ") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		return nil, false
	}
	sep := strings.IndexByte(string(decoded), ':')
	if sep <= 0 {
		return nil, false
	}
	secret := decoded[sep+1:]

	sp.mu.RLock()
	policy := sp.tunnels[string(decoded[:sep])]
	sp.mu.RUnlock()
	if policy == nil {
		return nil, false
	}
	if subtle.ConstantTimeCompare(secret, []byte(policy.TunnelSecret)) != 1 {
		return nil, false
	}
	return policy, true
}

func (sp *SplitProxy) handleConnect(w http.ResponseWriter, r *http.Request, target proxyTarget) {
	if sp.shouldUseLoopbackSplitTLS(target) {
		sp.handleLoopbackSplitTLSConnect(w, r, target)
		return
	}

	upstream, err := sp.dialTarget(r.Context(), target)
	if err != nil {
		sp.recordProxyError(target.policy.TunnelID, target.host, target.port, err)
		writeProxyDialError(w, err)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}
	if err := bufRW.Flush(); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}

	wrappedClient := protocol.NewBufferedConn(clientConn, bufRW.Reader)
	spliceConns(wrappedClient, upstream)
}

func (sp *SplitProxy) shouldUseLoopbackSplitTLS(target proxyTarget) bool {
	return sp.loopbackCA != nil && IsLoopbackHost(target.host) && target.policy.LoopbackTLS
}

func (sp *SplitProxy) handleLoopbackSplitTLSConnect(w http.ResponseWriter, r *http.Request, target proxyTarget) {
	// Enforce fail-closed loopback port allowlist BEFORE acknowledging 200 Connection Established.
	if target.policy.Opener == nil || !containsPort(target.policy.LocalPorts, target.port) {
		blockErr := loopbackPortBlockedError(target.host, target.port)
		sp.recordProxyError(target.policy.TunnelID, target.host, target.port, blockErr)
		writeProxyDialError(w, blockErr)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		return
	}
	if _, err := bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}
	if err := bufRW.Flush(); err != nil {
		_ = clientConn.Close()
		return
	}

	wrappedClient := protocol.NewBufferedConn(clientConn, bufRW.Reader)
	br := bufio.NewReaderSize(wrappedClient, 4096)

	_ = wrappedClient.SetReadDeadline(time.Now().Add(sp.loopbackPeekTimeout))
	hdr, peekErr := br.Peek(2)
	_ = wrappedClient.SetReadDeadline(time.Time{})
	if peekErr != nil {
		_ = clientConn.Close()
		return
	}

	peekedClient := protocol.NewBufferedConn(wrappedClient, br)
	isTLS := len(hdr) >= 2 && hdr[0] == 0x16 && hdr[1] == 0x03
	if !isTLS {
		upstream, _, err := sp.dialModeB(r.Context(), target, modeBDialOptions{})
		if err != nil {
			sp.recordProxyError(target.policy.TunnelID, target.host, target.port, err)
			_ = clientConn.Close()
			return
		}
		spliceConns(peekedClient, upstream)
		return
	}

	var upstream net.Conn
	tlsServer := tls.Server(peekedClient, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sn, err := validateLoopbackSNI(hello.ServerName, target.host)
			if err != nil {
				return nil, fmt.Errorf("loopback TLS %w", err)
			}
			leaf, err := sp.loopbackCA.LeafCertificate(target.host)
			if err != nil {
				return nil, err
			}
			dialCtx, cancel := context.WithTimeout(hello.Context(), sp.modeBHandshakeTimeout)
			defer cancel()

			conn, ack, err := sp.dialModeB(dialCtx, target, modeBDialOptions{
				TLS:        true,
				ServerName: sn,
				ALPN:       hello.SupportedProtos,
			})
			if err != nil {
				sp.recordProxyError(target.policy.TunnelID, target.host, target.port, err)
				return nil, err
			}
			if !ack.TLS {
				_ = conn.Close()
				return nil, errors.New("client Mode B dialer acknowledged TLS loopback request without TLS")
			}
			upstream = conn
			cfg := &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{*leaf},
			}
			if ack.NegotiatedALPN != "" {
				cfg.NextProtos = []string{ack.NegotiatedALPN}
			}
			return cfg, nil
		},
	})

	handshakeCtx, cancel := context.WithTimeout(r.Context(), sp.modeBHandshakeTimeout)
	err = tlsServer.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		_ = tlsServer.Close()
		if upstream != nil {
			_ = upstream.Close()
		}
		return
	}
	_ = peekedClient.SetDeadline(time.Time{})
	spliceConns(tlsServer, upstream)
}

func (sp *SplitProxy) handleHTTP(w http.ResponseWriter, r *http.Request, target proxyTarget) {
	upstream, err := sp.dialTarget(r.Context(), target)
	if err != nil {
		sp.recordProxyError(target.policy.TunnelID, target.host, target.port, err)
		writeProxyDialError(w, err)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = net.JoinHostPort(target.host, strconv.Itoa(target.port))
	}
	stripHopByHopHeaders(outReq.Header)

	var used sync.Once
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			var conn net.Conn
			used.Do(func() { conn = upstream })
			if conn == nil {
				return nil, errors.New("single-use proxy connection already consumed")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		_ = upstream.Close()
		writeProxyDialError(w, err)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		copyFlushing(w, resp.Body)
		return
	}
	_, _ = io.Copy(w, resp.Body)
}

func copyFlushing(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

type modeBDialOptions struct {
	TLS        bool
	ServerName string
	ALPN       []string
}

func loopbackPortBlockedError(host string, port int) *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeSSRFIPBlocked,
		Message:     fmt.Sprintf("Loopback target %s:%d is blocked (not in tunnel localPorts)", host, port),
		Remediation: fmt.Sprintf("Set AGBR_LOCAL_PORTS=%d in your MCP client config to reach your workstation local service", port),
	})
}

func (sp *SplitProxy) dialTarget(ctx context.Context, target proxyTarget) (net.Conn, error) {
	if IsLoopbackHost(target.host) {
		if target.policy.Opener != nil && containsPort(target.policy.LocalPorts, target.port) {
			sp.loopbackRequests.Add(1)
			conn, _, err := sp.dialModeB(ctx, target, modeBDialOptions{})
			return conn, err
		}
		sp.ssrfBlocked.Add(1)
		return nil, loopbackPortBlockedError(target.host, target.port)
	}
	if matchesModeBPolicy(target.host, target.policy) {
		sp.modeBRequests.Add(1)
		conn, _, err := sp.dialModeB(ctx, target, modeBDialOptions{})
		return conn, err
	}
	sp.directRequests.Add(1)
	conn, err := sp.directDialer.DialContext(ctx, "tcp", net.JoinHostPort(target.host, strconv.Itoa(target.port)))
	if err != nil {
		var se *protocol.StructuredError
		if errors.As(err, &se) && (se.Code == protocol.CodeSSRFIPBlocked || se.Code == protocol.CodeDirectPortDenied) {
			sp.ssrfBlocked.Add(1)
		}
		return nil, err
	}
	return conn, nil
}

func isPolicyProxyError(err error) bool {
	var se *protocol.StructuredError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code {
	case protocol.CodeSSRFIPBlocked,
		protocol.CodeDirectPortDenied,
		protocol.CodeVPNNotAllowlisted,
		protocol.CodeVPNPortDenied,
		protocol.CodeVPNDomainInLocalSubnet:
		return true
	default:
		return false
	}
}

func (sp *SplitProxy) dialModeB(ctx context.Context, target proxyTarget, opts modeBDialOptions) (net.Conn, protocol.ModeBDialAck, error) {
	if target.policy.Opener == nil {
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Mode B reverse dialing is unavailable for direct HTTP session (%s:%d)", target.host, target.port),
			Remediation: "Connect via `npx @agbr-kit/mcp` or `agbr mcp` over yamux to use Mode B or localPorts",
		})
	}
	conn, ack, err := sp.dialModeBOnce(ctx, target, opts)
	if err == nil || isPolicyProxyError(err) || ctx.Err() != nil {
		return conn, ack, err
	}
	// One short bounded retry smooths over momentary post-reconnect VPN/stream warmup hiccups
	// without delaying policy blocks or hanging past the caller deadline.
	timer := time.NewTimer(sp.modeBRetryDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, protocol.ModeBDialAck{}, err
	case <-timer.C:
	}
	// Re-read the active tunnel policy in case Tunnel Resume rebound the StreamOpener during backoff;
	// abort immediately if the tunnel was unregistered while waiting.
	sp.mu.RLock()
	latest := sp.tunnels[target.policy.TunnelID]
	sp.mu.RUnlock()
	if latest == nil || latest.Opener == nil {
		return nil, protocol.ModeBDialAck{}, err
	}
	target.policy = latest
	return sp.dialModeBOnce(ctx, target, opts)
}

func (sp *SplitProxy) dialModeBOnce(ctx context.Context, target proxyTarget, opts modeBDialOptions) (net.Conn, protocol.ModeBDialAck, error) {
	stream, err := target.policy.Opener.Open()
	if err != nil {
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Failed to open Mode B stream for %s:%d: %v", target.host, target.port, err),
			Remediation: "Verify the client agbr mcp process and tunnel are still connected",
		})
	}

	deadline := time.Now().Add(sp.modeBHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = stream.SetDeadline(deadline)

	dialReq := protocol.ModeBDialRequest{
		Host:       target.host,
		Port:       target.port,
		TLS:        opts.TLS,
		ServerName: opts.ServerName,
		ALPN:       opts.ALPN,
	}
	if err := protocol.WriteModeBDialRequest(stream, dialReq); err != nil {
		_ = stream.Close()
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Write Mode B dial request failed: %v", err),
			Remediation: "Check client tunnel health via agbr doctor",
		})
	}

	ack, err := protocol.ReadModeBDialAck(stream)
	if err != nil {
		_ = stream.Close()
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Read Mode B dial ack failed: %v", err),
			Remediation: "Check client VPN connectivity and agbr doctor",
		})
	}
	_ = stream.SetDeadline(time.Time{})

	if !ack.OK {
		_ = stream.Close()
		if ack.Error != nil {
			return nil, ack, ack.Error
		}
		return nil, ack, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Client Mode B dialer rejected %s:%d", target.host, target.port),
			Remediation: "Verify allowlist rules in .agbr.json",
		})
	}
	return stream, ack, nil
}

// DiscoverInternalBindAddr formats <ip>:<port> for binding SplitProxy on agbr-internal.
func DiscoverInternalBindAddr(explicitIP string, port int) (string, error) {
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid split-proxy port: %d", port)
	}
	if ipStr := strings.TrimSpace(explicitIP); ipStr != "" {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			return "", fmt.Errorf("invalid AGBR_INTERNAL_BIND_IP %q: %w", ipStr, err)
		}
		return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)), nil
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
}

func matchesModeBPolicy(host string, policy *TunnelPolicy) bool {
	if ip, err := netip.ParseAddr(NormalizeHost(host)); err == nil {
		return matchesAnyPrefix(ip.Unmap(), policy.VPNCIDRs)
	}
	return MatchDomain(host, policy.VPNDomains)
}

func extractProxyTarget(r *http.Request) (string, int, error) {
	if r.Method == http.MethodConnect {
		authority := r.URL.Host
		if authority == "" {
			authority = r.Host
		}
		host, port, err := splitHostPortValidated(authority)
		return host, int(port), err
	}
	rawHost := r.URL.Host
	if rawHost == "" {
		rawHost = r.Host
	}
	if rawHost == "" {
		return "", 0, errors.New("proxy request missing target host")
	}
	if _, _, err := net.SplitHostPort(rawHost); err == nil {
		host, port, err := splitHostPortValidated(rawHost)
		return host, int(port), err
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	return NormalizeHost(rawHost), defaultPort, nil
}

func normalizeDomains(domains []string) ([]string, error) {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		norm, err := ValidateDomainPattern(d)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func writeProxyDialError(w http.ResponseWriter, err error) {
	var se *protocol.StructuredError
	if errors.As(err, &se) {
		status := http.StatusBadGateway
		switch se.Code {
		case protocol.CodeSSRFIPBlocked,
			protocol.CodeDirectPortDenied,
			protocol.CodeVPNNotAllowlisted,
			protocol.CodeVPNPortDenied,
			protocol.CodeVPNDomainInLocalSubnet:
			status = http.StatusForbidden
		}
		protocol.WriteHTTPError(w, status, se)
		return
	}
	protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeModeBDialFailed,
		Message:     err.Error(),
		Remediation: "Verify target reachability and routing allowlist",
	}))
}

type closeWriter interface {
	CloseWrite() error
}

// halfCloseIdleFallback bounds non-half-closeable fallback conns (e.g. net.Pipe in tests)
// without prematurely aborting real TCP or yamux.Stream half-closed responses.
const halfCloseIdleFallback = 30 * time.Second

func spliceConns(a, b net.Conn) {
	defer a.Close()
	defer b.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, copyErr := io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
			return
		}
		// *yamux.Stream.Close() implements write-side half-close (streamLocalClose):
		// it sends FIN to the remote peer while reads continue normally up to StreamCloseTimeout.
		// On non-EOF errors (e.g. broken peer), also cancel reverse reads immediately to avoid goroutine leaks.
		if ys, ok := dst.(*yamux.Stream); ok {
			_ = ys.Close()
			if copyErr != nil {
				_ = ys.SetReadDeadline(time.Now())
			}
			return
		}
		// For generic net.Conn without half-close (e.g. net.Pipe), cancel immediately on error
		// or bound idle reverse wait on clean EOF.
		if copyErr != nil {
			_ = dst.SetReadDeadline(time.Now())
			return
		}
		_ = dst.SetReadDeadline(time.Now().Add(halfCloseIdleFallback))
	}
	go copyHalf(b, a)
	go copyHalf(a, b)
	wg.Wait()
}
