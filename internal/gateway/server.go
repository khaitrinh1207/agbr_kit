// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

const (
	DefaultServerVersion   = "1.0.0"
	DefaultProxyPort       = 3128
	DefaultHealthTimeout   = 3 * time.Second
	DefaultTeardownTimeout = 5 * time.Second
	DefaultCASyncTimeout   = 20 * time.Second

	supersededCloseTimeout = 5 * time.Second
)

// ServerConfig configures agbr-gateway's HTTP/yamux server and UDS upstream.
type ServerConfig struct {
	Keystore           *auth.Keystore
	SplitProxy         *proxy.SplitProxy
	LoopbackCA         *proxy.LoopbackCA
	BrowserSockPath    string
	ProxyAdvertise     string // host:port reachable by agbr-browser on agbr-internal (e.g. agbr-gateway:3128)
	ServerVersion      string
	YamuxLogOutput     io.Writer
	AllowedHosts       []string      // Exact Host header allowlist for /mcp and /v1/tunnel (never widens /health).
	AllowedOrigins     []string      // Exact Origin header allowlist for direct /mcp (default empty = deny all).
	DirectSessionTTL   time.Duration // Idle reaper TTL for Direct Streamable HTTP /mcp sessions.
	TunnelResumeGrace  time.Duration // Grace window that keeps open browser sessions across short tunnel drops (0 = off).
	AuditOutput        io.Writer     // Optional JSON-lines audit log sink (never logs secrets).
	AuthMaxFailsPerMin int           // Optional per-IP failed auth rate limit per minute (0 = disabled).
	RequireClientCert  bool          // Require verified mTLS client cert on /v1/tunnel, /v1/tunnel-ws, and direct /mcp and file routes (loopback /health remains accessible).
}

type activeTunnel struct {
	tunnelID     string
	tunnelSecret string
	resumeToken  string
	kid          string
	clientID     string
	openedAt     time.Time

	// session, cancel and ended belong to the current connection and are replaced on every resume;
	// guarded by Server.mu.
	session *yamux.Session
	cancel  context.CancelFunc
	// ended is closed once this connection has been parked or finalized.
	ended chan struct{}

	// mcpSessions holds the browser sessions opened through this tunnel. A tunnel without any is not
	// worth parking: it would only hold a maxTunnels slot for the grace period.
	mcpSessionsMu sync.Mutex
	mcpSessions   map[string]struct{}

	rulesMu              sync.Mutex
	rulesClosed          bool
	lastNotifiedHasLocal bool
}

func (t *activeTunnel) trackMCPSession(resp *http.Response) {
	if resp.Request == nil || resp.Request.URL.Path != "/mcp" {
		return
	}
	t.mcpSessionsMu.Lock()
	defer t.mcpSessionsMu.Unlock()
	switch {
	case resp.Request.Method == http.MethodDelete:
		delete(t.mcpSessions, resp.Request.Header.Get(protocol.HeaderMcpSessionID))
	case resp.Request.Method == http.MethodPost && resp.StatusCode < http.StatusMultipleChoices:
		if sid := resp.Header.Get(protocol.HeaderMcpSessionID); sid != "" {
			if t.mcpSessions == nil {
				t.mcpSessions = make(map[string]struct{})
			}
			t.mcpSessions[sid] = struct{}{}
		}
	case resp.Request.Method == http.MethodPost && resp.StatusCode == http.StatusNotFound:
		delete(t.mcpSessions, resp.Request.Header.Get(protocol.HeaderMcpSessionID))
	}
}

func (t *activeTunnel) hasMCPSessions() bool {
	t.mcpSessionsMu.Lock()
	defer t.mcpSessionsMu.Unlock()
	return len(t.mcpSessions) > 0
}

// tunnelConnection is one connection of a tunnel, copied under Server.mu so it can be closed without it.
type tunnelConnection struct {
	tun     *activeTunnel
	session *yamux.Session
	cancel  context.CancelFunc
	ended   <-chan struct{}
}

func (t *activeTunnel) connectionLocked() tunnelConnection {
	return tunnelConnection{tun: t, session: t.session, cancel: t.cancel, ended: t.ended}
}

func (c tunnelConnection) close() {
	c.cancel()
	_ = c.session.Close()
}

type dormantTunnel struct {
	tun      *activeTunnel
	proxyURL string
	timer    *time.Timer
}

// Server terminates GET /v1/tunnel and /v1/tunnel-ws upgrades, serves Direct Streamable HTTP /mcp, runs net/http
// over each yamux.Session, and reverse-proxies routes to agbr-browser over UDS.
type Server struct {
	keystore          *auth.Keystore
	splitProxy        *proxy.SplitProxy
	loopbackCA        *proxy.LoopbackCA
	proxyAdvertise    string
	serverVersion     string
	yamuxLogOutput    io.Writer
	udsClient         *http.Client
	udsTransport      *http.Transport
	allowedHosts      map[string]struct{}
	allowedOrigins    map[string]struct{}
	directSessionTTL  time.Duration
	tunnelResumeGrace time.Duration
	audit             *auditLogger
	authLimiter       *authRateLimiter
	requireClientCert bool
	metrics           gatewayMetrics
	reaperCancel      context.CancelFunc
	reaperDone        chan struct{}
	caSyncMu          sync.Mutex
	caSynced          bool
	caSyncDone        chan struct{}

	mu             sync.RWMutex
	closed         bool
	revokedKids    map[string]struct{}
	tunnels        map[string]*activeTunnel
	dormantTunnels map[string]*dormantTunnel
	directSessions map[string]*directMCPSession
	pendingDirect  map[string]int
	pendingTunnels map[string]int
	cleanupWg      sync.WaitGroup
}

// NewServer constructs an agbr-gateway Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Keystore == nil {
		return nil, errors.New("gateway requires a non-nil Keystore")
	}
	if cfg.SplitProxy == nil {
		return nil, errors.New("gateway requires a non-nil SplitProxy")
	}
	sockPath := cfg.BrowserSockPath
	if sockPath == "" {
		sockPath = "/run/agbr-ipc/browser.sock"
	}
	advertise := cfg.ProxyAdvertise
	if advertise == "" {
		advertise = fmt.Sprintf("agbr-gateway:%d", DefaultProxyPort)
	}
	version := cfg.ServerVersion
	if version == "" {
		version = DefaultServerVersion
	}

	dialUDS := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath)
	}
	udsTransport := &http.Transport{
		DialContext:           dialUDS,
		ResponseHeaderTimeout: 0, // Admission queue waits must not hit proxy header timeouts.
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
	}
	directTTL := cfg.DirectSessionTTL
	if directTTL <= 0 {
		directTTL = DefaultDirectSessionTTL
	}
	reaperCtx, reaperCancel := context.WithCancel(context.Background())

	srv := &Server{
		keystore:          cfg.Keystore,
		splitProxy:        cfg.SplitProxy,
		loopbackCA:        cfg.LoopbackCA,
		proxyAdvertise:    advertise,
		serverVersion:     version,
		yamuxLogOutput:    cfg.YamuxLogOutput,
		udsTransport:      udsTransport,
		allowedHosts:      normalizeExactHostSet(cfg.AllowedHosts),
		allowedOrigins:    normalizeExactStringSet(cfg.AllowedOrigins),
		directSessionTTL:  directTTL,
		tunnelResumeGrace: cfg.TunnelResumeGrace,
		audit:             newAuditLogger(cfg.AuditOutput),
		authLimiter:       newAuthRateLimiter(cfg.AuthMaxFailsPerMin),
		requireClientCert: cfg.RequireClientCert,
		reaperCancel:      reaperCancel,
		reaperDone:        make(chan struct{}),
		udsClient: &http.Client{
			Transport: udsTransport,
		},
		revokedKids:    make(map[string]struct{}),
		tunnels:        make(map[string]*activeTunnel),
		dormantTunnels: make(map[string]*dormantTunnel),
		directSessions: make(map[string]*directMCPSession),
	}
	go srv.runDirectSessionReaper(reaperCtx)
	if cfg.LoopbackCA != nil {
		srv.caSyncDone = make(chan struct{})
		go srv.runLoopbackCASync(reaperCtx)
	}
	return srv, nil
}

// SyncLoopbackCA pushes the gateway's public Name-Constrained Loopback CA PEM to agbr-browser over UDS.
func (s *Server) SyncLoopbackCA(ctx context.Context) error {
	if s.loopbackCA == nil {
		return nil
	}
	s.caSyncMu.Lock()
	defer s.caSyncMu.Unlock()
	if s.caSynced {
		return nil
	}
	payload, err := json.Marshal(protocol.LoopbackCARequest{
		CertPEM: string(s.loopbackCA.CertPEM()),
	})
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, DefaultCASyncTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://"+protocol.BrowserVirtualHost+"/internal/loopback-ca", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.udsClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("POST /internal/loopback-ca returned HTTP %d", resp.StatusCode)
	}
	s.caSynced = true
	return nil
}

func (s *Server) runLoopbackCASync(ctx context.Context) {
	defer close(s.caSyncDone)
	backoff := 100 * time.Millisecond
	for {
		if err := s.SyncLoopbackCA(ctx); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 2*time.Second {
				backoff *= 2
			}
		}
	}
}

// ServeHTTP serves /health (strictly loopback Host), /v1/tunnel, and Direct Streamable HTTP /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if hasUnsafePathTraversal(r.URL) {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     "Rejected request path containing traversal segments",
			Remediation: "Use canonical route paths without '..' or encoded slashes",
		}))
		return
	}

	switch r.URL.Path {
	case "/health":
		if !isAllowedLoopbackHost(r.Host) {
			protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerAuth,
				Code:        protocol.CodeSessionForbidden,
				Message:     fmt.Sprintf("Rejected non-loopback Host header %q on /health", r.Host),
				Remediation: "Query /health using 127.0.0.1 or localhost only",
			}))
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.handleHealth(w, r)
	case "/metrics":
		if !isAllowedLoopbackHost(r.Host) {
			s.metrics.hostBlocked.Add(1)
			s.audit.Log(AuditEvent{Event: "host_blocked", RemoteAddr: r.RemoteAddr, Detail: "/metrics " + r.Host})
			protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerAuth,
				Code:        protocol.CodeSessionForbidden,
				Message:     fmt.Sprintf("Rejected non-loopback Host header %q on /metrics", r.Host),
				Remediation: "Query /metrics using 127.0.0.1 or localhost only",
			}))
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.handleMetrics(w, r)
	case protocol.TunnelUpgradePath:
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r)
			return
		}
		if !s.checkClientCert(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.handleTunnelUpgrade(w, r, false)
	case protocol.TunnelWSUpgradePath:
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r)
			return
		}
		if !s.checkClientCert(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.handleTunnelUpgrade(w, r, true)
	case "/mcp":
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r)
			return
		}
		if !s.checkClientCert(w, r) {
			return
		}
		s.handleDirectMCP(w, r)
	default:
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r)
			return
		}
		if sid, isUpload, isDownload := isDirectSessionFilesRoute(r.URL.Path); isUpload || isDownload {
			if !s.checkClientCert(w, r) {
				return
			}
			s.handleDirectFiles(w, r, sid, isUpload, isDownload)
			return
		}
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeTunnelClosed,
			Message:     fmt.Sprintf("Route %s is only reachable over %s yamux tunnel", r.URL.Path, protocol.TunnelUpgradePath),
			Remediation: "Connect via npx @agbr-kit/mcp, agbr mcp, or POST /mcp",
		}))
	}
}

func (s *Server) writeHostForbidden(w http.ResponseWriter, r *http.Request) {
	s.metrics.hostBlocked.Add(1)
	s.audit.Log(AuditEvent{Event: "host_blocked", RemoteAddr: r.RemoteAddr, Detail: r.Host})
	protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerAuth,
		Code:        protocol.CodeSessionForbidden,
		Message:     fmt.Sprintf("Rejected disallowed Host header %q", r.Host),
		Remediation: "Connect via 127.0.0.1/localhost or add your exact hostname to GATEWAY_ALLOWED_HOSTS",
	}))
}

// RevokeKids immediately terminates every open or dormant tunnel and direct HTTP session authenticated with any revoked kid.
func (s *Server) RevokeKids(kids []string) {
	if len(kids) == 0 {
		return
	}
	revokedSet := make(map[string]struct{}, len(kids))
	for _, k := range kids {
		revokedSet[k] = struct{}{}
	}

	var toClose []tunnelConnection
	var dormantToClose []*dormantTunnel
	var directToReap []*directMCPSession
	s.mu.Lock()
	for k := range revokedSet {
		s.revokedKids[k] = struct{}{}
	}
	for _, tun := range s.tunnels {
		if _, hit := revokedSet[tun.kid]; hit {
			toClose = append(toClose, tun.connectionLocked())
		}
	}
	for tid, dt := range s.dormantTunnels {
		if _, hit := revokedSet[dt.tun.kid]; hit {
			dormantToClose = append(dormantToClose, dt)
			delete(s.dormantTunnels, tid)
		}
	}
	for sid, sess := range s.directSessions {
		if _, hit := revokedSet[sess.kid]; hit {
			directToReap = append(directToReap, sess)
			delete(s.directSessions, sid)
		}
	}
	s.mu.Unlock()

	for _, conn := range toClose {
		s.audit.Log(AuditEvent{Event: "tunnel_revoked", Kid: conn.tun.kid, ClientID: conn.tun.clientID, TunnelID: conn.tun.tunnelID})
		conn.close()
	}
	for _, dt := range dormantToClose {
		if dt.timer != nil {
			dt.timer.Stop()
		}
		s.finalizeDormantTunnel(dt.tun)
	}
	s.teardownDirectSessions(directToReap)
}

// ActiveTunnelCount returns the number of currently active yamux tunnels.
func (s *Server) ActiveTunnelCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.tunnels)
}

// Close closes all active tunnels and Direct HTTP sessions, waits for UDS teardown, and closes idle UDS connections.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	list := make([]tunnelConnection, 0, len(s.tunnels))
	for _, tun := range s.tunnels {
		list = append(list, tun.connectionLocked())
	}
	dormantList := make([]*dormantTunnel, 0, len(s.dormantTunnels))
	for tid, dt := range s.dormantTunnels {
		dormantList = append(dormantList, dt)
		delete(s.dormantTunnels, tid)
	}
	directList := make([]*directMCPSession, 0, len(s.directSessions))
	for sid, sess := range s.directSessions {
		directList = append(directList, sess)
		delete(s.directSessions, sid)
	}
	s.mu.Unlock()

	if s.reaperCancel != nil {
		s.reaperCancel()
	}
	if s.reaperDone != nil {
		<-s.reaperDone
	}
	if s.caSyncDone != nil {
		<-s.caSyncDone
	}

	for _, conn := range list {
		conn.close()
	}
	for _, dt := range dormantList {
		if dt.timer != nil {
			dt.timer.Stop()
		}
		s.finalizeDormantTunnel(dt.tun)
	}
	var directWg sync.WaitGroup
	for _, sess := range directList {
		s.splitProxy.UnregisterTunnel(sess.tunnelID)
		directWg.Add(1)
		go func(tid string) {
			defer directWg.Done()
			s.notifyBrowserTunnelClosed(tid)
		}(sess.tunnelID)
	}
	directWg.Wait()
	s.cleanupWg.Wait()
	s.udsTransport.CloseIdleConnections()
}

func (s *Server) checkClientCert(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireClientCert {
		return true
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		return true
	}
	s.metrics.authFailure.Add(1)
	s.audit.Log(AuditEvent{Event: "mtls_cert_missing", RemoteAddr: r.RemoteAddr, Detail: r.URL.Path})
	protocol.WriteHTTPError(w, http.StatusUnauthorized, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerAuth,
		Code:        protocol.CodeKeyInvalid,
		Message:     "Verified mTLS client certificate is required",
		Remediation: "Pass --tls-client-cert and --tls-client-key (or set AGBR_TLS_CLIENT_CERT / AGBR_TLS_CLIENT_KEY)",
	}))
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), DefaultHealthTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+protocol.BrowserVirtualHost+"/internal/health", nil)
	if err != nil {
		writeUnhealthy(w, s.serverVersion)
		return
	}
	resp, err := s.udsClient.Do(req)
	if err != nil {
		writeUnhealthy(w, s.serverVersion)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		writeUnhealthy(w, s.serverVersion)
		return
	}

	var health protocol.HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&health); err != nil {
		writeUnhealthy(w, s.serverVersion)
		return
	}
	health.ProtocolVersion = protocol.ProtocolVersion
	health.ServerVersion = s.serverVersion

	w.Header().Set("Content-Type", "application/json")
	if health.BrowserReadiness == nil {
		health.BrowserReadiness = &protocol.BrowserReadiness{State: "not_tested"}
	}
	if resp.StatusCode != http.StatusOK || !health.RendererReady() {
		health.OK = false
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(health)
}

func (s *Server) validateTunnelUpgrade(r *http.Request, isWS bool) (auth.KeyRecord, int, *protocol.StructuredError) {
	ipKey := clientIPKey(r)
	if s.authLimiter.IsLimited(ipKey) {
		s.metrics.authRateLimited.Add(1)
		s.audit.Log(AuditEvent{Event: "auth_rate_limited", RemoteAddr: r.RemoteAddr})
		return auth.KeyRecord{}, http.StatusTooManyRequests, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     "Too many failed authentication attempts from this address",
			Remediation: "Wait 60 seconds and verify your connect key before retrying",
		})
	}

	protoVer := strings.TrimSpace(r.Header.Get(protocol.HeaderProtocolVersion))
	if protoVer != strconv.Itoa(protocol.ProtocolVersion) {
		return auth.KeyRecord{}, http.StatusUpgradeRequired, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeProtocolMismatch,
			Message:     fmt.Sprintf("Unsupported protocol version %q (server requires %d)", protoVer, protocol.ProtocolVersion),
			Remediation: "Update agbr CLI and server to matching versions",
		})
	}

	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	keyRec, err := s.keystore.Validate(rawToken)
	if err != nil {
		s.metrics.authFailure.Add(1)
		s.authLimiter.RecordFailure(ipKey)
		s.audit.Log(AuditEvent{Event: "auth_failure", RemoteAddr: r.RemoteAddr, Detail: r.URL.Path})
		return auth.KeyRecord{}, http.StatusUnauthorized, keyRejectedError(err)
	}

	if isWS {
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
			!headerHasToken(r.Header.Get("Connection"), "upgrade") ||
			strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
			return auth.KeyRecord{}, http.StatusUpgradeRequired, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeProtocolMismatch,
				Message:     "Expected RFC 6455 Upgrade: websocket and Sec-WebSocket-Key headers",
				Remediation: "Connect using a matching agbr client over wss://",
			})
		}
	} else {
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), protocol.TunnelUpgradeHeader) ||
			!headerHasToken(r.Header.Get("Connection"), "upgrade") {
			return auth.KeyRecord{}, http.StatusUpgradeRequired, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeProtocolMismatch,
				Message:     fmt.Sprintf("Expected Upgrade: %s header", protocol.TunnelUpgradeHeader),
				Remediation: "Connect using a matching agbr client",
			})
		}
	}
	s.metrics.authSuccess.Add(1)
	return keyRec, 0, nil
}

func keyRejectedError(err error) *protocol.StructuredError {
	var se *protocol.StructuredError
	if errors.As(err, &se) {
		return se
	}
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerAuth,
		Code:        protocol.CodeKeyInvalid,
		Message:     err.Error(),
		Remediation: "Verify connect key in ~/.agbr/profiles.json",
	})
}

func (s *Server) handleTunnelUpgrade(w http.ResponseWriter, r *http.Request, isWS bool) {
	keyRec, errStatus, se := s.validateTunnelUpgrade(r, isWS)
	if se != nil {
		protocol.WriteHTTPError(w, errStatus, se)
		return
	}

	wantResumeID := strings.TrimSpace(r.Header.Get(protocol.HeaderTunnelID))
	wantResumeTok := strings.TrimSpace(r.Header.Get(protocol.HeaderResumeToken))

	if wantResumeID != "" && wantResumeTok != "" && s.tunnelResumeGrace > 0 {
		s.endSupersededConnection(wantResumeID, wantResumeTok, keyRec)
	}

	var resumed *dormantTunnel
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		protocol.WriteHTTPError(w, http.StatusServiceUnavailable, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeTunnelClosed,
			Message:     "Gateway is shutting down",
			Remediation: "Retry after gateway restart completes",
		}))
		return
	}
	// Clear a stale revocation latch only for a key that is valid now: it may have been revoked while the
	// superseded connection was closing. The keystore reloads before RevokeKids latches, so checking
	// under s.mu leaves no gap.
	keyRec, err := s.keystore.Validate(extractBearerToken(r.Header.Get("Authorization")))
	if err != nil {
		s.mu.Unlock()
		s.metrics.authFailure.Add(1)
		s.audit.Log(AuditEvent{Event: "auth_failure", RemoteAddr: r.RemoteAddr, Detail: r.URL.Path})
		protocol.WriteHTTPError(w, http.StatusUnauthorized, keyRejectedError(err))
		return
	}
	delete(s.revokedKids, keyRec.Kid)

	if wantResumeID != "" && wantResumeTok != "" && s.tunnelResumeGrace > 0 {
		if dt, ok := s.dormantTunnels[wantResumeID]; ok && dt.tun.canResume(wantResumeTok, keyRec) {
			delete(s.dormantTunnels, wantResumeID)
			if dt.timer != nil {
				dt.timer.Stop()
			}
			resumed = dt
		}
	}

	if resumed == nil && !s.reserveTunnelLocked(keyRec) {
		s.mu.Unlock()
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "tunnel_quota_exceeded", Kid: keyRec.Kid, ClientID: keyRec.ClientID, RemoteAddr: r.RemoteAddr})
		protocol.WriteHTTPError(w, http.StatusTooManyRequests, protocol.NewError(protocol.ErrorParams{
			Layer: protocol.LayerAuth, Code: protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s reached max concurrent tunnels limit (%d)", keyRec.Kid, keyRec.MaxTunnelsLimit()),
			Remediation: "Close an existing agbr client tunnel or raise scopes.maxTunnels in keys.json",
		}))
		return
	}
	if resumed != nil {
		s.addTunnelReservationLocked(keyRec.Kid)
	}
	s.mu.Unlock()
	pending := true
	defer func() {
		if pending {
			s.mu.Lock()
			s.releaseTunnelReservationLocked(keyRec.Kid)
			s.mu.Unlock()
		}
	}()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		if resumed != nil {
			s.finalizeDormantTunnel(resumed.tun)
		}
		protocol.WriteHTTPError(w, http.StatusInternalServerError, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerTransport,
			Code:    protocol.CodeTunnelClosed,
			Message: "HTTP hijacking unsupported",
		}))
		return
	}
	rawConn, rw, err := hijacker.Hijack()
	if err != nil {
		if resumed != nil {
			s.finalizeDormantTunnel(resumed.tun)
		}
		return
	}

	var tunnelID, tunnelSecret, resumeToken, proxyURL string
	if resumed != nil {
		tunnelID = resumed.tun.tunnelID
		tunnelSecret = resumed.tun.tunnelSecret
		resumeToken = resumed.tun.resumeToken
		proxyURL = resumed.proxyURL
	} else {
		tunnelID, err = newUUIDv4()
		if err != nil {
			_ = rawConn.Close()
			return
		}
		tunnelSecret, err = randomHex(32)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		// An older client would resume the tunnel and still open new browsers, leaving the old ones unused.
		if s.tunnelResumeGrace > 0 && r.Header.Get(protocol.HeaderKeepsSessions) != "" {
			resumeToken, _ = randomHex(32)
		}
		proxyURL = fmt.Sprintf("http://%s:%s@%s", tunnelID, tunnelSecret, s.proxyAdvertise)
	}

	var hdrBuf bytes.Buffer
	if isWS {
		accept := protocol.ComputeWebSocketAccept(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")))
		fmt.Fprintf(&hdrBuf,
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s: %d\r\n%s: %s\r\n",
			accept,
			protocol.HeaderProtocolVersion,
			protocol.ProtocolVersion,
			protocol.HeaderTunnelID,
			tunnelID,
		)
	} else {
		fmt.Fprintf(&hdrBuf,
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %d\r\n%s: %s\r\n",
			protocol.TunnelUpgradeHeader,
			protocol.HeaderProtocolVersion,
			protocol.ProtocolVersion,
			protocol.HeaderTunnelID,
			tunnelID,
		)
	}
	if resumeToken != "" {
		fmt.Fprintf(&hdrBuf, "%s: %s\r\n", protocol.HeaderResumeToken, resumeToken)
	}
	hdrBuf.WriteString("\r\n")

	if _, writeErr := rw.Write(hdrBuf.Bytes()); writeErr != nil || rw.Flush() != nil {
		_ = rawConn.Close()
		if resumed != nil {
			s.finalizeDormantTunnel(resumed.tun)
		}
		return
	}

	var streamConn net.Conn = protocol.NewBufferedConn(rawConn, rw.Reader)
	if isWS {
		streamConn = protocol.NewWSConn(streamConn, false)
	}
	yamuxSession, err := yamux.Server(streamConn, protocol.NewYamuxConfig(s.yamuxLogOutput))
	if err != nil {
		_ = streamConn.Close()
		if resumed != nil {
			s.finalizeDormantTunnel(resumed.tun)
		}
		return
	}

	if resumed != nil {
		if !s.splitProxy.RebindTunnelOpener(tunnelID, yamuxSession) {
			_ = yamuxSession.Close()
			_ = streamConn.Close()
			s.finalizeDormantTunnel(resumed.tun)
			return
		}
	} else if err := s.splitProxy.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     tunnelID,
		TunnelSecret: tunnelSecret,
		Opener:       yamuxSession,
	}); err != nil {
		_ = yamuxSession.Close()
		_ = streamConn.Close()
		return
	}

	tunCtx, tunCancel := context.WithCancel(context.Background())
	var tun *activeTunnel
	if resumed != nil {
		tun = resumed.tun
		tun.rulesMu.Lock()
		tun.rulesClosed = false
		tun.rulesMu.Unlock()
		s.metrics.tunnelsResumed.Add(1)
		s.audit.Log(AuditEvent{Event: "tunnel_resumed", Kid: keyRec.Kid, ClientID: keyRec.ClientID, TunnelID: tunnelID, RemoteAddr: r.RemoteAddr})
	} else {
		tun = &activeTunnel{
			tunnelID:     tunnelID,
			tunnelSecret: tunnelSecret,
			resumeToken:  resumeToken,
			kid:          keyRec.Kid,
			clientID:     keyRec.ClientID,
			openedAt:     time.Now(),
		}
		s.metrics.tunnelsOpened.Add(1)
		s.audit.Log(AuditEvent{Event: "tunnel_opened", Kid: keyRec.Kid, ClientID: keyRec.ClientID, TunnelID: tunnelID, RemoteAddr: r.RemoteAddr})
	}

	s.mu.Lock()
	if s.closed || s.isKidRevokedLocked(keyRec.Kid) {
		s.mu.Unlock()
		tunCancel()
		s.splitProxy.UnregisterTunnel(tunnelID)
		_ = yamuxSession.Close()
		_ = streamConn.Close()
		if resumed != nil {
			s.notifyBrowserTunnelClosed(tunnelID)
		}
		return
	}
	s.releaseTunnelReservationLocked(keyRec.Kid)
	pending = false
	ended := make(chan struct{})
	tun.session, tun.cancel, tun.ended = yamuxSession, tunCancel, ended
	conn := tun.connectionLocked()
	s.tunnels[tunnelID] = tun
	s.cleanupWg.Add(1)
	s.mu.Unlock()

	tunServer := &http.Server{
		Handler:           s.newTunnelHandler(tun, keyRec, proxyURL),
		ReadHeaderTimeout: 30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return tunCtx },
	}

	defer func() {
		// A resume may replace tun.ended as soon as the tunnel is parked, so close this connection's own.
		s.handleTunnelEnded(conn, proxyURL)
		close(ended)
		s.cleanupWg.Done()
	}()
	// Serve standard net/http directly over yamux.Session (implements net.Listener).
	_ = tunServer.Serve(yamuxSession)
}

func (t *activeTunnel) canResume(token string, keyRec auth.KeyRecord) bool {
	return t.resumeToken != "" && t.clientID == keyRec.ClientID && t.kid == keyRec.Kid &&
		subtle.ConstantTimeCompare([]byte(t.resumeToken), []byte(token)) == 1
}

// endSupersededConnection closes the old connection of a tunnel its owner is resuming. After a lost
// network path the client reconnects before the gateway's keepalive notices, and without this the
// resume would find no parked tunnel and start with an empty browser.
func (s *Server) endSupersededConnection(tunnelID, token string, keyRec auth.KeyRecord) {
	s.mu.Lock()
	tun, ok := s.tunnels[tunnelID]
	if !ok || !tun.canResume(token, keyRec) {
		s.mu.Unlock()
		return
	}
	conn := tun.connectionLocked()
	s.mu.Unlock()

	conn.close()
	select {
	case <-conn.ended:
	case <-time.After(supersededCloseTimeout):
	}
}

func (s *Server) isKidRevokedLocked(kid string) bool {
	_, revoked := s.revokedKids[kid]
	return revoked
}

func (s *Server) handleTunnelEnded(conn tunnelConnection, proxyURL string) {
	conn.close()

	tun := conn.tun
	s.mu.Lock()
	delete(s.tunnels, tun.tunnelID)
	canPark := s.tunnelResumeGrace > 0 &&
		tun.resumeToken != "" &&
		tun.hasMCPSessions() &&
		!s.closed &&
		!s.isKidRevokedLocked(tun.kid)
	if canPark {
		dt := &dormantTunnel{tun: tun, proxyURL: proxyURL}
		dt.timer = time.AfterFunc(s.tunnelResumeGrace, func() {
			s.mu.Lock()
			cur, ok := s.dormantTunnels[tun.tunnelID]
			if !ok || cur != dt {
				s.mu.Unlock()
				return
			}
			delete(s.dormantTunnels, tun.tunnelID)
			s.mu.Unlock()
			s.finalizeDormantTunnel(tun)
		})
		s.dormantTunnels[tun.tunnelID] = dt
		s.mu.Unlock()
		s.audit.Log(AuditEvent{Event: "tunnel_dormant", Kid: tun.kid, ClientID: tun.clientID, TunnelID: tun.tunnelID})
		return
	}
	s.mu.Unlock()

	s.finalizeDormantTunnel(tun)
}

func (s *Server) finalizeDormantTunnel(tun *activeTunnel) {
	s.splitProxy.UnregisterTunnel(tun.tunnelID)
	tun.rulesMu.Lock()
	tun.rulesClosed = true
	tun.rulesMu.Unlock()
	s.notifyBrowserTunnelClosed(tun.tunnelID)
	s.metrics.tunnelsClosed.Add(1)
	s.audit.Log(AuditEvent{
		Event:      "tunnel_closed",
		Kid:        tun.kid,
		ClientID:   tun.clientID,
		TunnelID:   tun.tunnelID,
		DurationMs: time.Since(tun.openedAt).Milliseconds(),
	})
}

// newTunnelHandler serves one connection of a tunnel with the key scopes that connection was opened with.
func (s *Server) newTunnelHandler(tun *activeTunnel, keyRec auth.KeyRecord, proxyURL string) http.Handler {
	upstreamURL := &url.URL{Scheme: "http", Host: protocol.BrowserVirtualHost}
	revProxy := &httputil.ReverseProxy{
		Transport:     s.udsTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			corrID := sanitizeOrMintCorrelationID(pr.In.Header.Get(protocol.HeaderCorrelationID))
			pr.SetURL(upstreamURL)
			pr.Out.Host = upstreamURL.Host
			stripUntrustedAGBRHeaders(pr.Out.Header)
			pr.Out.Header.Set(protocol.HeaderClientID, tun.clientID)
			pr.Out.Header.Set(protocol.HeaderTunnelID, tun.tunnelID)
			pr.Out.Header.Set(protocol.HeaderProxyURL, proxyURL)
			pr.Out.Header.Set(protocol.HeaderAllowedModes, allowedModesHeader(keyRec))
			pr.Out.Header.Set(protocol.HeaderCorrelationID, corrID)
			if s.splitProxy.HasLocalPorts(tun.tunnelID) {
				pr.Out.Header.Set(protocol.HeaderHasLocalPorts, "1")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			tun.trackMCPSession(resp)
			if resp.StatusCode != http.StatusSwitchingProtocols && resp.Request != nil && strings.HasPrefix(resp.Request.URL.Path, "/api/live/") {
				resp.Header.Set("Cache-Control", "no-store")
			}
			if resp.StatusCode == http.StatusOK && resp.Request != nil &&
				resp.Request.Method == http.MethodPost &&
				strings.HasPrefix(resp.Request.URL.Path, "/api/live/takeover/") {
				rawSID := strings.TrimPrefix(resp.Request.URL.Path, "/api/live/takeover/")
				if sid, err := url.PathUnescape(rawSID); err == nil && sid != "" {
					s.touchDirectSessionLastSeen(tun.clientID, []string{sid})
				}
			}
			return s.enrichProxyErrorResponse(resp, tun.tunnelID)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeUploadTooLarge(w)
				return
			}
			protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerBrowser,
				Code:        protocol.CodeContextClosed,
				Message:     fmt.Sprintf("agbr-browser UDS upstream error: %v", err),
				Remediation: "Check agbr-browser container status via agbr logs",
			}))
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafePathTraversal(r.URL) {
			protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerAuth,
				Code:        protocol.CodeSessionForbidden,
				Message:     "Rejected request path containing traversal segments",
				Remediation: "Use canonical route paths without '..' or encoded slashes",
			}))
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			s.handleHealth(w, r)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/vpn-rules":
			s.handleUpdateVPNRules(w, r, tun, keyRec)
		case r.Method == http.MethodPost && r.URL.Path == "/api/live/heartbeat":
			s.handleLiveHeartbeat(w, r, tun, proxyURL)
		case isAllowedBrowserProxyRoute(r.Method, r.URL.Path):
			if r.URL.Path == "/mcp" {
				if mode := strings.TrimSpace(r.URL.Query().Get("mode")); mode != "" && !keyRec.ModeAllowed(mode) {
					s.metrics.scopeDenied.Add(1)
					s.audit.Log(AuditEvent{Event: "scope_denied", Kid: tun.kid, ClientID: tun.clientID, TunnelID: tun.tunnelID, Detail: "mode=" + mode})
					protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
						Layer:       protocol.LayerAuth,
						Code:        protocol.CodeSessionForbidden,
						Message:     fmt.Sprintf("Key %s is not permitted to use MCP mode %q", tun.kid, mode),
						Remediation: "Use an allowed mode or update scopes.allowedModes in keys.json",
					}))
					return
				}
			}
			if r.Method == http.MethodPost && isSessionUploadPath(r.URL.Path) {
				if r.ContentLength > protocol.MaxUploadFileBytes {
					writeUploadTooLarge(w)
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxUploadFileBytes)
			}
			revProxy.ServeHTTP(w, r)
		default:
			protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerTransport,
				Code:        protocol.CodeTunnelClosed,
				Message:     fmt.Sprintf("Unknown tunnel route: %s %s", r.Method, r.URL.Path),
				Remediation: "Verify client and server versions via agbr doctor",
			}))
		}
	})
}

func (s *Server) handleLiveHeartbeat(w http.ResponseWriter, r *http.Request, tun *activeTunnel, proxyURL string) {
	const maxHeartbeatBodyBytes = 64 * 1024
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxHeartbeatBodyBytes+1))
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusBadRequest, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerPlaywrightMCP,
			Code:    protocol.CodeToolExecutionFailed,
			Message: fmt.Sprintf("Failed reading heartbeat body: %v", err),
		}))
		return
	}
	if len(reqBody) > maxHeartbeatBodyBytes {
		protocol.WriteHTTPError(w, http.StatusRequestEntityTooLarge, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerPlaywrightMCP,
			Code:    protocol.CodeResponseTooLarge,
			Message: "Heartbeat body exceeds 64 KiB limit",
		}))
		return
	}
	// Restore r.Body for clean middleware/inspector semantics, then forward to agbr-browser over UDS.
	r.Body = io.NopCloser(bytes.NewReader(reqBody))

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://"+protocol.BrowserVirtualHost+"/api/live/heartbeat", bytes.NewReader(reqBody))
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusInternalServerError, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerBrowser,
			Code:    protocol.CodeContextClosed,
			Message: fmt.Sprintf("Build upstream heartbeat request: %v", err),
		}))
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set(protocol.HeaderClientID, tun.clientID)
	upReq.Header.Set(protocol.HeaderTunnelID, tun.tunnelID)
	upReq.Header.Set(protocol.HeaderProxyURL, proxyURL)

	resp, err := s.udsClient.Do(upReq)
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerBrowser,
			Code:        protocol.CodeContextClosed,
			Message:     fmt.Sprintf("agbr-browser UDS upstream error: %v", err),
			Remediation: "Check agbr-browser container status via agbr logs",
		}))
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerBrowser,
			Code:    protocol.CodeContextClosed,
			Message: fmt.Sprintf("Read heartbeat upstream response: %v", err),
		}))
		return
	}

	if resp.StatusCode == http.StatusOK {
		var hbResp protocol.LiveHeartbeatResponse
		if json.Unmarshal(respBody, &hbResp) == nil && len(hbResp.Extended) > 0 {
			s.touchDirectSessionLastSeen(tun.clientID, hbResp.Extended)
		}
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (s *Server) touchDirectSessionLastSeen(clientID string, sessionIDs []string) {
	if clientID == "" || len(sessionIDs) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	for _, sid := range sessionIDs {
		if sess := s.directSessions[sid]; sess != nil && sess.clientID == clientID {
			sess.lastSeen = now
		}
	}
	s.mu.Unlock()
}

func writeUploadTooLarge(w http.ResponseWriter) {
	protocol.WriteHTTPError(w, http.StatusRequestEntityTooLarge, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerSandbox,
		Code:        protocol.CodeFileTooLarge,
		Message:     fmt.Sprintf("Upload exceeds %d byte limit", protocol.MaxUploadFileBytes),
		Remediation: "Upload files of 50 MiB or smaller",
	}))
}

func (s *Server) handleUpdateVPNRules(w http.ResponseWriter, r *http.Request, tun *activeTunnel, keyRec auth.KeyRecord) {
	var body protocol.VPNRulesRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&body); err != nil {
		protocol.WriteHTTPError(w, http.StatusBadRequest, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNNotAllowlisted,
			Message:     fmt.Sprintf("Invalid vpn-rules JSON: %v", err),
			Remediation: "Check .agbr.json syntax",
		}))
		return
	}
	if (len(body.VPNDomains) > 0 || len(body.VPNCIDRs) > 0) && !keyRec.ModeBAllowed() {
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "scope_denied", Kid: tun.kid, ClientID: tun.clientID, TunnelID: tun.tunnelID, Detail: "modeB"})
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s is not permitted to configure Mode B corporate VPN routing", tun.kid),
			Remediation: "Remove vpnDomains/vpnCidrs or set scopes.allowModeB=true in keys.json",
		}))
		return
	}
	if len(body.LocalPorts) > 0 && !keyRec.LocalPortsAllowed() {
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "scope_denied", Kid: tun.kid, ClientID: tun.clientID, TunnelID: tun.tunnelID, Detail: "localPorts"})
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s is not permitted to configure --local-ports loopback forwarding", tun.kid),
			Remediation: "Remove localPorts or set scopes.allowLocalPorts=true in keys.json",
		}))
		return
	}

	cidrs, err := proxy.ParseCIDRList(body.VPNCIDRs)
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusBadRequest, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNNotAllowlisted,
			Message:     err.Error(),
			Remediation: "Use canonical CIDR notation (e.g. 10.20.0.0/16)",
		}))
		return
	}

	tun.rulesMu.Lock()
	defer tun.rulesMu.Unlock()
	if tun.rulesClosed {
		protocol.WriteHTTPError(w, http.StatusServiceUnavailable, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeTunnelClosed,
			Message:     "Tunnel is closing; cannot update VPN rules",
			Remediation: "Reconnect the agbr tunnel and retry",
		}))
		return
	}

	priorRules, hasPrior := s.splitProxy.SnapshotRules(tun.tunnelID)
	if err := s.splitProxy.UpdateRules(tun.tunnelID, proxy.TunnelRulesUpdate{
		Domains:     body.VPNDomains,
		CIDRs:       cidrs,
		LocalPorts:  body.LocalPorts,
		LoopbackTLS: body.LoopbackTLS,
	}); err != nil {
		protocol.WriteHTTPError(w, http.StatusBadRequest, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNNotAllowlisted,
			Message:     err.Error(),
			Remediation: "Verify vpnDomains patterns in .agbr.json",
		}))
		return
	}
	nextHasLocal := s.splitProxy.HasLocalPorts(tun.tunnelID)
	if nextHasLocal != tun.lastNotifiedHasLocal {
		if err := s.notifyBrowserTunnelLocalPorts(r.Context(), tun.tunnelID, nextHasLocal); err != nil {
			if hasPrior {
				_ = s.splitProxy.UpdateRules(tun.tunnelID, priorRules)
			}
			protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerBrowser,
				Code:        protocol.CodeContextClosed,
				Message:     fmt.Sprintf("Failed to sync tunnel localPorts state to agbr-browser: %v", err),
				Remediation: "Check agbr-browser container health via agbr logs and retry",
			}))
			return
		}
		tun.lastNotifiedHasLocal = nextHasLocal
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(protocol.VPNRulesResponse{OK: true})
}

func (s *Server) notifyBrowserTunnelLocalPorts(ctx context.Context, tunnelID string, hasLocalPorts bool) error {
	payload, err := json.Marshal(protocol.TunnelLocalPortsRequest{HasLocalPorts: hasLocalPorts})
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, DefaultTeardownTimeout)
	defer cancel()
	target := fmt.Sprintf("http://%s/internal/tunnels/%s/local-ports", protocol.BrowserVirtualHost, url.PathEscape(tunnelID))
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, target, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.udsClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PUT /internal/tunnels/%s/local-ports returned HTTP %d", tunnelID, resp.StatusCode)
	}
	return nil
}

// DiscoverInternalProxyIP resolves agbr-gateway's interface IP on agbr-internal by checking
// explicitIP first, then matching any local interface subnet containing peerHost (agbr-browser).
func DiscoverInternalProxyIP(explicitIP, peerHost string) (string, error) {
	if ipStr := strings.TrimSpace(explicitIP); ipStr != "" {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			return "", fmt.Errorf("invalid AGBR_INTERNAL_BIND_IP %q: %w", ipStr, err)
		}
		return ip.Unmap().String(), nil
	}
	peer := strings.TrimSpace(peerHost)
	if peer == "" {
		return "127.0.0.1", nil
	}

	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		peerIPs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", peer)
		cancel()
		if err == nil {
			for _, candidate := range peerIPs {
				if localIP, ok := findInterfaceInSameSubnet(candidate.Unmap()); ok {
					return localIP.String(), nil
				}
			}
			lastErr = fmt.Errorf("no local interface shares a subnet with %s (%v)", peer, peerIPs)
		} else {
			lastErr = err
		}
		time.Sleep(300 * time.Millisecond)
	}
	return "", fmt.Errorf("discover agbr-internal interface for peer %q: %w", peer, lastErr)
}

func findInterfaceInSameSubnet(peerIP netip.Addr) (netip.Addr, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		unmapped, prefix, hasPrefix := proxy.IPNetToPrefix(ipNet)
		if hasPrefix && prefix.Contains(peerIP) {
			return unmapped, true
		}
	}
	return netip.Addr{}, false
}

func isAllowedLoopbackHost(rawHost string) bool {
	host := extractNormalizedHost(rawHost)
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func hasUnsafePathTraversal(u *url.URL) bool {
	if u == nil {
		return true
	}
	p := u.Path
	if p == "" || p[0] != '/' || strings.Contains(p, "\\") || path.Clean(p) != p {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return true
		}
	}
	rawLower := strings.ToLower(u.RawPath)
	if rawLower != "" && (strings.Contains(rawLower, "%2e") || strings.Contains(rawLower, "%2f") || strings.Contains(rawLower, "%5c")) {
		return true
	}
	return false
}

func isSingleNonEmptySegment(seg string) bool {
	return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, "/\\")
}

func isSessionUploadPath(p string) bool {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) == 3 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files" {
		return true
	}
	return len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && parts[2] == "upload" && isSingleNonEmptySegment(parts[3])
}

func isAllowedBrowserProxyRoute(method, p string) bool {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case p == "/mcp":
		return method == http.MethodPost || method == http.MethodDelete
	case len(parts) == 3 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files":
		return method == http.MethodPost
	case len(parts) == 4 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files" && isSingleNonEmptySegment(parts[3]):
		return method == http.MethodGet
	case p == "/api/live/sessions":
		return method == http.MethodGet
	case p == "/api/live/heartbeat":
		return method == http.MethodPost
	case len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && parts[2] == "stream" && isSingleNonEmptySegment(parts[3]):
		return method == http.MethodGet
	case len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && parts[2] == "takeover-wait" && isSingleNonEmptySegment(parts[3]):
		return method == http.MethodGet
	case len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && (parts[2] == "takeover" || parts[2] == "rename" || parts[2] == "close" || parts[2] == "upload" || parts[2] == "journal" || parts[2] == "journal-access") && isSingleNonEmptySegment(parts[3]):
		return method == http.MethodPost
	case p == "/api/live/journal-approve":
		return method == http.MethodPost
	default:
		return false
	}
}

func stripUntrustedAGBRHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-agbr-") && !strings.EqualFold(k, protocol.HeaderFilename) {
			h.Del(k)
		}
	}
}

func extractBearerToken(authHeader string) string {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[7:])
}

func headerHasToken(headerVal, want string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func writeUnhealthy(w http.ResponseWriter, serverVersion string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(protocol.HealthResponse{
		OK:              false,
		ProtocolVersion: protocol.ProtocolVersion,
		ServerVersion:   serverVersion,
	})
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

const (
	proxyErrorWindow          = 30 * time.Second
	maxProxyErrorInspectBytes = 64 * 1024
)

type readCloserWrap struct {
	io.Reader
	io.Closer
}

// enrichProxyErrorResponse augments Chromium's opaque ERR_TUNNEL_CONNECTION_FAILED / ERR_PROXY_CONNECTION_FAILED
// tool error with the exact SplitProxy StructuredError (code, message, remediation) recorded for the same tunnel.
func (s *Server) enrichProxyErrorResponse(resp *http.Response, tunnelID string) error {
	if s.splitProxy == nil || resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	if resp.Request == nil || resp.Request.Method != http.MethodPost || resp.Request.URL == nil || resp.Request.URL.Path != "/mcp" {
		return nil
	}
	if strings.TrimSpace(resp.Header.Get("Content-Encoding")) != "" {
		return nil
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return nil
	}
	if !s.splitProxy.HasRecentError(tunnelID, proxyErrorWindow) {
		return nil
	}
	if resp.ContentLength > maxProxyErrorInspectBytes {
		return nil
	}

	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyErrorInspectBytes+1))
	if err != nil {
		return err
	}
	if len(buf) > maxProxyErrorInspectBytes {
		resp.Body = readCloserWrap{Reader: io.MultiReader(bytes.NewReader(buf), resp.Body), Closer: resp.Body}
		return nil
	}
	_ = resp.Body.Close()

	out := buf
	if bytes.Contains(buf, []byte("ERR_TUNNEL_CONNECTION_FAILED")) || bytes.Contains(buf, []byte("ERR_PROXY_CONNECTION_FAILED")) {
		if enriched, ok := s.rewriteProxyErrorJSONRPC(buf, tunnelID); ok {
			out = enriched
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Transfer-Encoding")
	return nil
}

func (s *Server) rewriteProxyErrorJSONRPC(raw []byte, tunnelID string) ([]byte, bool) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, false
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(envelope["result"], &result); err != nil || result == nil {
		return nil, false
	}
	var isError bool
	if err := json.Unmarshal(result["isError"], &isError); err != nil || !isError {
		return nil, false
	}
	var content []map[string]any
	if err := json.Unmarshal(result["content"], &content); err != nil || len(content) == 0 {
		return nil, false
	}

	changed := false
	for i := range content {
		text, ok := content[i]["text"].(string)
		if !ok || (!strings.Contains(text, "ERR_TUNNEL_CONNECTION_FAILED") && !strings.Contains(text, "ERR_PROXY_CONNECTION_FAILED")) {
			continue
		}
		targetHost := extractURLHostFromToolText(text)
		proxyErr := s.splitProxy.RecentErrorForTarget(tunnelID, targetHost, proxyErrorWindow)
		if proxyErr == nil {
			continue
		}
		updated, didUpdate := mergeProxyErrorIntoToolText(text, proxyErr)
		if didUpdate {
			content[i]["text"] = updated
			changed = true
		}
	}
	if !changed {
		return nil, false
	}

	newContent, err := json.Marshal(content)
	if err != nil {
		return nil, false
	}
	result["content"] = newContent
	newResult, err := json.Marshal(result)
	if err != nil {
		return nil, false
	}
	envelope["result"] = newResult
	out, err := json.Marshal(envelope)
	if err != nil {
		return nil, false
	}
	return out, true
}

func mergeProxyErrorIntoToolText(text string, proxyErr *protocol.StructuredError) (string, bool) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			if msg, ok := parsed["message"].(string); ok {
				detail := fmt.Sprintf("[proxy %s: %s]", proxyErr.Code, proxyErr.Message)
				if !strings.Contains(msg, string(proxyErr.Code)) {
					parsed["message"] = msg + " " + detail
				}
				if strings.TrimSpace(proxyErr.Remediation) != "" {
					parsed["remediation"] = proxyErr.Remediation
				}
				if encoded, mErr := json.Marshal(parsed); mErr == nil {
					return string(encoded), true
				}
			}
		}
	}
	if strings.Contains(text, string(proxyErr.Code)) {
		return text, false
	}
	suffix := fmt.Sprintf("\nProxy detail (%s): %s", proxyErr.Code, proxyErr.Message)
	if strings.TrimSpace(proxyErr.Remediation) != "" {
		suffix += " — Remediation: " + proxyErr.Remediation
	}
	return text + suffix, true
}

func extractURLHostFromToolText(text string) string {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		var parsed struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil && parsed.Message != "" {
			return extractURLHostFromErrorText(parsed.Message)
		}
	}
	return extractURLHostFromErrorText(text)
}

func extractURLHostFromErrorText(text string) string {
	for _, scheme := range []string{"https://", "http://"} {
		idx := strings.Index(text, scheme)
		if idx < 0 {
			continue
		}
		rest := text[idx:]
		scanStart := len(scheme)
		if strings.HasPrefix(rest[scanStart:], "[") {
			if closeIdx := strings.IndexByte(rest[scanStart:], ']'); closeIdx > 0 {
				scanStart += closeIdx + 1
			}
		}
		if end := strings.IndexAny(rest[scanStart:], " \t\r\n\"'<>)}],;\\"); end >= 0 {
			rest = rest[:scanStart+end]
		}
		if u, err := url.Parse(rest); err == nil && u.Hostname() != "" {
			return proxy.NormalizeHost(u.Hostname())
		}
	}
	return ""
}
