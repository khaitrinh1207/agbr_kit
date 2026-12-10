// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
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
)

// ServerConfig configures agbr-gateway's HTTP/yamux server and UDS upstream.
type ServerConfig struct {
	Keystore         *auth.Keystore
	SplitProxy       *proxy.SplitProxy
	LoopbackCA       *proxy.LoopbackCA
	BrowserSockPath  string
	ProxyAdvertise   string // host:port reachable by agbr-browser on agbr-internal (e.g. agbr-gateway:3128)
	ServerVersion    string
	YamuxLogOutput   io.Writer
	AllowedHosts     []string      // Exact Host header allowlist for /mcp and /v1/tunnel (never widens /health).
	AllowedOrigins   []string      // Exact Origin header allowlist for direct /mcp (default empty = deny all).
	DirectSessionTTL time.Duration // Idle reaper TTL for Direct Streamable HTTP /mcp sessions.
}

type activeTunnel struct {
	tunnelID string
	kid      string
	clientID string
	session  *yamux.Session
	cancel   context.CancelFunc

	rulesMu              sync.Mutex
	rulesClosed          bool
	lastNotifiedHasLocal bool
}

// Server terminates GET /v1/tunnel upgrades, serves Direct Streamable HTTP /mcp, runs net/http
// over each yamux.Session, and reverse-proxies routes to agbr-browser over UDS.
type Server struct {
	keystore         *auth.Keystore
	splitProxy       *proxy.SplitProxy
	loopbackCA       *proxy.LoopbackCA
	proxyAdvertise   string
	serverVersion    string
	yamuxLogOutput   io.Writer
	udsClient        *http.Client
	udsTransport     *http.Transport
	allowedHosts     map[string]struct{}
	allowedOrigins   map[string]struct{}
	directSessionTTL time.Duration
	reaperCancel     context.CancelFunc
	reaperDone       chan struct{}
	caSyncMu         sync.Mutex
	caSynced         bool
	caSyncDone       chan struct{}

	mu             sync.RWMutex
	closed         bool
	revokedKids    map[string]struct{}
	tunnels        map[string]*activeTunnel
	directSessions map[string]*directMCPSession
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
		keystore:         cfg.Keystore,
		splitProxy:       cfg.SplitProxy,
		loopbackCA:       cfg.LoopbackCA,
		proxyAdvertise:   advertise,
		serverVersion:    version,
		yamuxLogOutput:   cfg.YamuxLogOutput,
		udsTransport:     udsTransport,
		allowedHosts:     normalizeExactHostSet(cfg.AllowedHosts),
		allowedOrigins:   normalizeExactStringSet(cfg.AllowedOrigins),
		directSessionTTL: directTTL,
		reaperCancel:     reaperCancel,
		reaperDone:       make(chan struct{}),
		udsClient: &http.Client{
			Transport: udsTransport,
		},
		revokedKids:    make(map[string]struct{}),
		tunnels:        make(map[string]*activeTunnel),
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
	case protocol.TunnelUpgradePath:
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r.Host)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.handleTunnelUpgrade(w, r)
	case "/mcp":
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r.Host)
			return
		}
		s.handleDirectMCP(w, r)
	default:
		if !s.isAllowedRequestHost(r.Host) {
			s.writeHostForbidden(w, r.Host)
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

func (s *Server) writeHostForbidden(w http.ResponseWriter, host string) {
	protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerAuth,
		Code:        protocol.CodeSessionForbidden,
		Message:     fmt.Sprintf("Rejected disallowed Host header %q", host),
		Remediation: "Connect via 127.0.0.1/localhost or add your exact hostname to GATEWAY_ALLOWED_HOSTS",
	}))
}

// RevokeKids immediately terminates every open tunnel and direct HTTP session authenticated with any revoked kid.
func (s *Server) RevokeKids(kids []string) {
	if len(kids) == 0 {
		return
	}
	revokedSet := make(map[string]struct{}, len(kids))
	for _, k := range kids {
		revokedSet[k] = struct{}{}
	}

	var toClose []*activeTunnel
	var directToReap []*directMCPSession
	s.mu.Lock()
	for k := range revokedSet {
		s.revokedKids[k] = struct{}{}
	}
	for _, tun := range s.tunnels {
		if _, hit := revokedSet[tun.kid]; hit {
			toClose = append(toClose, tun)
		}
	}
	for sid, sess := range s.directSessions {
		if _, hit := revokedSet[sess.kid]; hit {
			directToReap = append(directToReap, sess)
			delete(s.directSessions, sid)
		}
	}
	s.mu.Unlock()

	for _, tun := range toClose {
		tun.cancel()
		_ = tun.session.Close()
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
	list := make([]*activeTunnel, 0, len(s.tunnels))
	for _, tun := range s.tunnels {
		list = append(list, tun)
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

	for _, tun := range list {
		tun.cancel()
		_ = tun.session.Close()
	}
	for _, sess := range directList {
		s.splitProxy.UnregisterTunnel(sess.tunnelID)
		s.notifyBrowserTunnelClosed(sess.tunnelID)
	}
	s.cleanupWg.Wait()
	s.udsTransport.CloseIdleConnections()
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

	if resp.StatusCode != http.StatusOK {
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
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(health)
}

func (s *Server) validateTunnelUpgrade(r *http.Request) (auth.KeyRecord, int, *protocol.StructuredError) {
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
		var se *protocol.StructuredError
		if errors.As(err, &se) {
			return auth.KeyRecord{}, http.StatusUnauthorized, se
		}
		return auth.KeyRecord{}, http.StatusUnauthorized, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     err.Error(),
			Remediation: "Verify connect key in ~/.agbr/profiles.json",
		})
	}

	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), protocol.TunnelUpgradeHeader) ||
		!headerHasToken(r.Header.Get("Connection"), "upgrade") {
		return auth.KeyRecord{}, http.StatusUpgradeRequired, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerTransport,
			Code:        protocol.CodeProtocolMismatch,
			Message:     fmt.Sprintf("Expected Upgrade: %s header", protocol.TunnelUpgradeHeader),
			Remediation: "Connect using a matching agbr client",
		})
	}
	return keyRec, 0, nil
}

func (s *Server) handleTunnelUpgrade(w http.ResponseWriter, r *http.Request) {
	keyRec, errStatus, se := s.validateTunnelUpgrade(r)
	if se != nil {
		protocol.WriteHTTPError(w, errStatus, se)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP hijacking unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}

	tunnelID, err := newUUIDv4()
	if err != nil {
		_ = rawConn.Close()
		return
	}
	tunnelSecret, err := randomHex(32)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	_, writeErr := fmt.Fprintf(
		rw,
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %d\r\n%s: %s\r\n\r\n",
		protocol.TunnelUpgradeHeader,
		protocol.HeaderProtocolVersion,
		protocol.ProtocolVersion,
		protocol.HeaderTunnelID,
		tunnelID,
	)
	if writeErr != nil || rw.Flush() != nil {
		_ = rawConn.Close()
		return
	}

	bufConn := protocol.NewBufferedConn(rawConn, rw.Reader)
	yamuxSession, err := yamux.Server(bufConn, protocol.NewYamuxConfig(s.yamuxLogOutput))
	if err != nil {
		_ = rawConn.Close()
		return
	}

	if err := s.splitProxy.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     tunnelID,
		TunnelSecret: tunnelSecret,
		Opener:       yamuxSession,
	}); err != nil {
		_ = yamuxSession.Close()
		_ = rawConn.Close()
		return
	}

	tunCtx, tunCancel := context.WithCancel(context.Background())
	tun := &activeTunnel{
		tunnelID: tunnelID,
		kid:      keyRec.Kid,
		clientID: keyRec.ClientID,
		session:  yamuxSession,
		cancel:   tunCancel,
	}
	s.mu.Lock()
	if s.closed || s.isKidRevokedLocked(keyRec.Kid) {
		s.mu.Unlock()
		tunCancel()
		s.splitProxy.UnregisterTunnel(tunnelID)
		_ = yamuxSession.Close()
		_ = rawConn.Close()
		return
	}
	s.tunnels[tunnelID] = tun
	s.cleanupWg.Add(1)
	s.mu.Unlock()

	proxyURL := fmt.Sprintf("http://%s:%s@%s", tunnelID, tunnelSecret, s.proxyAdvertise)
	tunServer := &http.Server{
		Handler:           s.newTunnelHandler(tun, proxyURL),
		ReadHeaderTimeout: 30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return tunCtx },
	}

	defer func() {
		s.cleanupTunnel(tun)
		s.cleanupWg.Done()
	}()
	// Serve standard net/http directly over yamux.Session (implements net.Listener).
	_ = tunServer.Serve(yamuxSession)
}

func (s *Server) isKidRevokedLocked(kid string) bool {
	_, revoked := s.revokedKids[kid]
	return revoked
}

func (s *Server) cleanupTunnel(tun *activeTunnel) {
	tun.cancel()
	s.mu.Lock()
	delete(s.tunnels, tun.tunnelID)
	s.mu.Unlock()

	s.splitProxy.UnregisterTunnel(tun.tunnelID)
	_ = tun.session.Close()

	tun.rulesMu.Lock()
	tun.rulesClosed = true
	tun.rulesMu.Unlock()

	s.notifyBrowserTunnelClosed(tun.tunnelID)
}

func (s *Server) newTunnelHandler(tun *activeTunnel, proxyURL string) http.Handler {
	upstreamURL := &url.URL{Scheme: "http", Host: protocol.BrowserVirtualHost}
	revProxy := &httputil.ReverseProxy{
		Transport:     s.udsTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstreamURL)
			pr.Out.Host = upstreamURL.Host
			stripUntrustedAGBRHeaders(pr.Out.Header)
			pr.Out.Header.Set(protocol.HeaderClientID, tun.clientID)
			pr.Out.Header.Set(protocol.HeaderTunnelID, tun.tunnelID)
			pr.Out.Header.Set(protocol.HeaderProxyURL, proxyURL)
			if s.splitProxy.HasLocalPorts(tun.tunnelID) {
				pr.Out.Header.Set(protocol.HeaderHasLocalPorts, "1")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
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
			return nil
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
			s.handleUpdateVPNRules(w, r, tun)
		case r.Method == http.MethodPost && r.URL.Path == "/api/live/heartbeat":
			s.handleLiveHeartbeat(w, r, tun, proxyURL)
		case isAllowedBrowserProxyRoute(r.Method, r.URL.Path):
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

func (s *Server) handleUpdateVPNRules(w http.ResponseWriter, r *http.Request, tun *activeTunnel) {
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
	return len(parts) == 3 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files"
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
	case len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && (parts[2] == "takeover" || parts[2] == "rename") && isSingleNonEmptySegment(parts[3]):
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
