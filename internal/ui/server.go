// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

//go:embed assets/live.html
var liveHTML []byte

//go:embed assets/logo-mark.png
var logoMarkPNG []byte

//go:embed assets/agents/*.png assets/agents/*.svg
var agentLogos embed.FS

const (
	SessionCookieName       = "agbr_ui"
	DefaultPort             = 9333
	DefaultNonceTTL         = 30 * time.Minute
	DefaultIdleTimeout      = 5 * time.Minute
	cookieMaxAgeSec         = 30 * 24 * 60 * 60
	EnvPort                 = "AGBR_UI_PORT"
	EnvNonceTTLSec          = "AGBR_UI_NONCE_TTL_SEC"
	EnvIdleTimeout          = "AGBR_UI_IDLE_TIMEOUT"
	cspNoncePlaceholder     = "__AGBR_CSP_NONCE__"
	maxPendingNonces        = 32
	minIdleTimeoutEnv       = 10 * time.Second
	maxIdleTimeoutEnv       = 24 * time.Hour
	defaultIdleGracePeriod  = 4 * time.Second
	idleProbeTimeout        = 2 * time.Second
	recentViewerPollWindow  = 10 * time.Second
	maxSessionsInspectBytes = 2 * 1024 * 1024
)

// ServerOptions configures the local client-hosted Live View HTTP/WS server.
type ServerOptions struct {
	Transport         http.RoundTripper
	UpstreamHost      string
	Port              int
	FallbackEphemeral bool
	OnPortFallback    func(requestedPort, actualPort int, cause error)
	NonceTTL          time.Duration
	IdleTimeout       time.Duration
	IdlePollInterval  time.Duration
	IdleGracePeriod   time.Duration
	OnIdleStarting    func()
	OnIdle            func()
	ControlToken      string
	SessionCookie     string
	HealthCheck       func() error
}

type wsUpgradeCtxKey struct{}

type wsUpgradeState struct {
	promoted bool
}

// Server serves embedded live.html and proxies /api/live/* over an independent yamux tunnel.
type Server struct {
	port              int
	fallbackEphemeral bool
	onPortFallback    func(requestedPort, actualPort int, cause error)
	nonceTTL          time.Duration
	idleTimeout       time.Duration
	idlePollInterval  time.Duration
	idleGracePeriod   time.Duration
	onIdleStarting    func()
	onIdle            func()
	controlToken      string
	healthCheck       func() error
	transport         http.RoundTripper
	upstreamHost      string

	mu               sync.Mutex
	pendingWS        int
	upgradedWS       int
	latestNonce      string
	nonces           map[string]time.Time
	sessionCookie    string
	lastActivity     time.Time
	lastSessionsPoll time.Time
	idleClosing      bool
	closed           bool
	stopIdleOnce     sync.Once
	stopIdleCh       chan struct{}

	httpServer *http.Server
	actualPort int
	revProxy   *httputil.ReverseProxy
}

// ParsePort parses AGBR_UI_PORT ("9333", "0"/"auto"/"ephemeral" for an OS-assigned port,
// or empty for defaultPort).
func ParsePort(raw string, defaultPort int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultPort, nil
	}
	switch strings.ToLower(trimmed) {
	case "0", "auto", "ephemeral":
		return 0, nil
	}
	port, err := strconv.Atoi(trimmed)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid %s %q (expected 0, auto, or 1..65535)", EnvPort, raw)
	}
	return port, nil
}

// ParseNonceTTL parses a seconds string (10..3600) into a NonceTTL duration, returning 0 if empty or out of range.
func ParseNonceTTL(rawSec string) time.Duration {
	if trimmed := strings.TrimSpace(rawSec); trimmed != "" {
		if sec, err := strconv.Atoi(trimmed); err == nil && sec >= 10 && sec <= 3600 {
			return time.Duration(sec) * time.Second
		}
	}
	return 0
}

// ParseIdleTimeout parses AGBR_UI_IDLE_TIMEOUT (duration like "5m"/"300s", plain seconds like "300",
// or "0"/"off"/"false" to disable). Empty or invalid strings fall back to defaultDur.
func ParseIdleTimeout(raw string, defaultDur time.Duration) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultDur
	}
	switch strings.ToLower(trimmed) {
	case "0", "0s", "0m", "off", "false", "disabled", "none":
		return 0
	}
	var dur time.Duration
	if sec, err := strconv.Atoi(trimmed); err == nil {
		if sec <= 0 {
			return 0
		}
		dur = time.Duration(sec) * time.Second
	} else if parsed, err := time.ParseDuration(trimmed); err == nil {
		if parsed <= 0 {
			return 0
		}
		dur = parsed
	} else {
		return defaultDur
	}
	if dur < minIdleTimeoutEnv {
		return minIdleTimeoutEnv
	}
	if dur > maxIdleTimeoutEnv {
		return maxIdleTimeoutEnv
	}
	return dur
}

// NewServer constructs a Live View UI server ready to Start.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Transport == nil {
		return nil, errors.New("ui.NewServer requires a non-nil Transport")
	}
	upstream := strings.TrimSpace(opts.UpstreamHost)
	if upstream == "" {
		upstream = protocol.GatewayVirtualHost
	}
	nonceTTL := opts.NonceTTL
	if nonceTTL <= 0 {
		nonceTTL = ParseNonceTTL(os.Getenv(EnvNonceTTLSec))
	}
	if nonceTTL <= 0 {
		nonceTTL = DefaultNonceTTL
	}
	nonce, err := randomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate ui nonce: %w", err)
	}
	cookieVal := strings.TrimSpace(opts.SessionCookie)
	if cookieVal == "" {
		cookieVal, err = randomToken(32)
		if err != nil {
			return nil, fmt.Errorf("generate ui session cookie: %w", err)
		}
	}
	ctrlToken := strings.TrimSpace(opts.ControlToken)
	if ctrlToken == "" {
		ctrlToken, err = randomToken(32)
		if err != nil {
			return nil, fmt.Errorf("generate ui control token: %w", err)
		}
	}

	idleGrace := opts.IdleGracePeriod
	if idleGrace <= 0 {
		idleGrace = defaultIdleGracePeriod
	}
	now := time.Now()
	srv := &Server{
		port:              opts.Port,
		fallbackEphemeral: opts.FallbackEphemeral,
		onPortFallback:    opts.OnPortFallback,
		nonceTTL:          nonceTTL,
		idleTimeout:       opts.IdleTimeout,
		idlePollInterval:  opts.IdlePollInterval,
		idleGracePeriod:   idleGrace,
		onIdleStarting:    opts.OnIdleStarting,
		onIdle:            opts.OnIdle,
		controlToken:      ctrlToken,
		healthCheck:       opts.HealthCheck,
		transport:         opts.Transport,
		upstreamHost:      upstream,
		latestNonce:       nonce,
		nonces:            map[string]time.Time{nonce: now.Add(nonceTTL)},
		sessionCookie:     cookieVal,
		lastActivity:      now,
		stopIdleCh:        make(chan struct{}),
	}

	targetURL := &url.URL{Scheme: "http", Host: upstream}
	srv.revProxy = &httputil.ReverseProxy{
		Transport:     opts.Transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = targetURL.Host
			pr.Out.Header.Del("Cookie")
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if resp.Request != nil {
					if wsState, ok := resp.Request.Context().Value(wsUpgradeCtxKey{}).(*wsUpgradeState); ok {
						srv.promoteWS(wsState)
					}
				}
			} else {
				resp.Header.Set("Cache-Control", "no-store")
				resp.Header.Set("X-Content-Type-Options", "nosniff")
			}
			return srv.inspectSessionsResponse(resp)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "upstream_unreachable",
				"message": fmt.Sprintf("Live View upstream tunnel error: %v", err),
			})
		},
	}

	return srv, nil
}

// Start binds 127.0.0.1:<port> (falling back to 127.0.0.1:0 when FallbackEphemeral is enabled)
// and starts serving requests in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port))
	var fallbackCause error
	if err != nil {
		if !s.fallbackEphemeral || s.port == 0 {
			return fmt.Errorf("listen ui server on 127.0.0.1:%d: %w", s.port, err)
		}
		fallbackLn, fbErr := net.Listen("tcp", "127.0.0.1:0")
		if fbErr != nil {
			return fmt.Errorf("listen ui server on 127.0.0.1:%d (%v) and fallback 127.0.0.1:0: %w", s.port, err, fbErr)
		}
		ln = fallbackLn
		fallbackCause = err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return errors.New("unexpected listener address type")
	}
	s.actualPort = tcpAddr.Port
	if fallbackCause != nil && s.onPortFallback != nil {
		s.onPortFallback(s.port, s.actualPort, fallbackCause)
	}
	s.touchActivity()
	s.httpServer = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	if s.idleTimeout > 0 {
		go s.runIdleWatcher()
	}
	return nil
}

// URL returns the latest one-time bootstrap URL containing a single-use ?nonce= token.
func (s *Server) URL() string {
	s.mu.Lock()
	nonce := s.latestNonce
	s.mu.Unlock()
	return fmt.Sprintf("http://127.0.0.1:%d/?nonce=%s", s.actualPort, url.QueryEscape(nonce))
}

// ControlToken returns the local bearer secret authorizing sibling agbr processes
// to mint nonces on this server via POST /_internal/nonce. Never expose it in URLs or logs.
func (s *Server) ControlToken() string {
	return s.controlToken
}

// RefreshNonce mints an additional single-use ?nonce= URL without invalidating existing
// agbr_ui cookies or still-unexpired pending nonces issued for concurrent agent sessions.
// When sessionID is non-empty, appends #session=<id> so live.html auto-selects the calling session.
func (s *Server) RefreshNonce(sessionID string) (string, error) {
	return s.RefreshNonceForSession(sessionID, "")
}

// RefreshNonceForSession mints a single-use ?nonce= URL with optional #session=<id>&name=<name> fragment.
func (s *Server) RefreshNonceForSession(sessionID, sessionName string) (string, error) {
	nonce, err := randomToken(32)
	if err != nil {
		return "", fmt.Errorf("refresh ui nonce: %w", err)
	}
	now := time.Now()
	s.mu.Lock()
	if s.idleClosing || s.closed {
		s.mu.Unlock()
		return "", errors.New("live view server is closing")
	}
	s.pruneExpiredNoncesLocked(now)
	if len(s.nonces) >= maxPendingNonces {
		s.evictOldestNonceLocked()
	}
	s.nonces[nonce] = now.Add(s.nonceTTL)
	s.latestNonce = nonce
	s.lastActivity = now
	s.mu.Unlock()

	target := fmt.Sprintf("http://127.0.0.1:%d/?nonce=%s", s.actualPort, url.QueryEscape(nonce))
	if trimmed := strings.TrimSpace(sessionID); trimmed != "" {
		target += "#session=" + url.QueryEscape(trimmed)
		if trimmedName := strings.TrimSpace(sessionName); trimmedName != "" {
			target += "&name=" + url.QueryEscape(trimmedName)
		}
	}
	return target, nil
}

func (s *Server) pruneExpiredNoncesLocked(now time.Time) {
	for tok, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, tok)
		}
	}
}

func (s *Server) evictOldestNonceLocked() {
	var oldestTok string
	var oldestExp time.Time
	first := true
	for tok, exp := range s.nonces {
		if first || exp.Before(oldestExp) {
			oldestTok = tok
			oldestExp = exp
			first = false
		}
	}
	if !first {
		delete(s.nonces, oldestTok)
	}
}

// BaseURL returns http://127.0.0.1:<actualPort>.
func (s *Server) BaseURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", s.actualPort)
}

// Port returns the bound loopback TCP port.
func (s *Server) Port() int {
	return s.actualPort
}

// IsIdleClosing reports whether this server has entered idle auto-shutdown or closed.
func (s *Server) IsIdleClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.idleClosing || s.closed
}

// Close gracefully shuts down the local UI server.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopIdleOnce.Do(func() { close(s.stopIdleCh) })
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) touchActivity() {
	s.mu.Lock()
	s.lastActivity = time.Now()
	s.mu.Unlock()
}

func (s *Server) recordSessionsPoll() {
	s.mu.Lock()
	s.lastSessionsPoll = time.Now()
	s.mu.Unlock()
}

type readCloserWrap struct {
	io.Reader
	io.Closer
}

func (s *Server) inspectSessionsResponse(resp *http.Response) error {
	if s.idleTimeout <= 0 || resp == nil || resp.Body == nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK || resp.Request == nil || resp.Request.Method != http.MethodGet || resp.Request.URL == nil {
		return nil
	}
	if resp.Request.URL.Path != "/api/live/sessions" || strings.TrimSpace(resp.Header.Get("Content-Encoding")) != "" {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxSessionsInspectBytes+1))
	if err != nil {
		return err
	}
	if len(buf) > maxSessionsInspectBytes {
		resp.Body = readCloserWrap{Reader: io.MultiReader(bytes.NewReader(buf), resp.Body), Closer: resp.Body}
		s.touchActivity()
		return nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(buf))
	resp.ContentLength = int64(len(buf))
	resp.Header.Set("Content-Length", strconv.Itoa(len(buf)))
	resp.Header.Del("Transfer-Encoding")

	var snap struct {
		Sessions []json.RawMessage `json:"sessions"`
	}
	if json.Unmarshal(buf, &snap) == nil && len(snap.Sessions) > 0 {
		s.touchActivity()
	}
	return nil
}

func (s *Server) tryEnterWS() (*wsUpgradeState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.idleClosing {
		return nil, false
	}
	s.pendingWS++
	return &wsUpgradeState{}, true
}

func (s *Server) promoteWS(st *wsUpgradeState) {
	if st == nil {
		return
	}
	s.mu.Lock()
	if !st.promoted {
		st.promoted = true
		if s.pendingWS > 0 {
			s.pendingWS--
		}
		s.upgradedWS++
		s.lastActivity = time.Now()
	}
	s.mu.Unlock()
}

func (s *Server) leaveWS(st *wsUpgradeState) {
	if st == nil {
		return
	}
	s.mu.Lock()
	if st.promoted {
		if s.upgradedWS > 0 {
			s.upgradedWS--
		}
		s.lastActivity = time.Now()
	} else if s.pendingWS > 0 {
		s.pendingWS--
	}
	s.mu.Unlock()
}

func (s *Server) runIdleWatcher() {
	poll := s.idlePollInterval
	if poll <= 0 {
		poll = s.idleTimeout / 4
		if poll > 5*time.Second {
			poll = 5 * time.Second
		}
		if poll < 10*time.Millisecond {
			poll = 10 * time.Millisecond
		}
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopIdleCh:
			return
		case <-ticker.C:
			now := time.Now()
			s.mu.Lock()
			if s.closed || s.idleClosing {
				s.mu.Unlock()
				return
			}
			if s.upgradedWS > 0 {
				s.lastActivity = now
				s.mu.Unlock()
				continue
			}
			if s.pendingWS > 0 || now.Sub(s.lastActivity) < s.idleTimeout {
				s.mu.Unlock()
				continue
			}
			s.mu.Unlock()

			// Before shutting down, check upstream once so Live View never closes while an agent's
			// browser session is still active (even if no browser tab has been opened yet).
			if s.probeUpstreamHasActiveSessions() {
				s.touchActivity()
				continue
			}

			now = time.Now()
			s.mu.Lock()
			if s.closed || s.idleClosing {
				s.mu.Unlock()
				return
			}
			if s.upgradedWS > 0 || s.pendingWS > 0 || now.Sub(s.lastActivity) < s.idleTimeout {
				s.mu.Unlock()
				continue
			}
			s.idleClosing = true
			recentlyPolled := !s.lastSessionsPoll.IsZero() && now.Sub(s.lastSessionsPoll) <= recentViewerPollWindow
			s.mu.Unlock()

			if s.onIdleStarting != nil {
				s.onIdleStarting()
			}
			if recentlyPolled && s.idleGracePeriod > 0 {
				grace := time.NewTimer(s.idleGracePeriod)
				select {
				case <-s.stopIdleCh:
					grace.Stop()
					return
				case <-grace.C:
				}
			}
			if s.onIdle != nil {
				s.onIdle()
			}
			return
		}
	}
}

func (s *Server) probeUpstreamHasActiveSessions() bool {
	if s.transport == nil || s.upstreamHost == "" {
		return false
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), idleProbeTimeout)
	defer cancel()
	go func() {
		select {
		case <-s.stopIdleCh:
			cancel()
		case <-probeCtx.Done():
		}
	}()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://"+s.upstreamHost+"/api/live/sessions", nil)
	if err != nil {
		return false
	}
	resp, err := s.transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxSessionsInspectBytes))
	if err != nil {
		return false
	}
	var snap struct {
		Sessions []json.RawMessage `json:"sessions"`
	}
	return json.Unmarshal(buf, &snap) == nil && len(snap.Sessions) > 0
}

func (s *Server) writeIdleClosedJSON(w http.ResponseWriter, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	secs := int(s.idleTimeout.Seconds())
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sessions":       []any{},
		"idleClosed":     true,
		"reason":         "idle_timeout",
		"idleTimeoutSec": secs,
		"message":        fmt.Sprintf("Live View closed after %s with no active agent sessions. Call browser_live_view to open a new console.", formatIdleDuration(s.idleTimeout)),
	})
}

func formatIdleDuration(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	if d < time.Second {
		return d.String()
	}
	return d.Round(time.Second).String()
}

// ServeHTTP enforces loopback Host, single-use nonce->cookie auth, path traversal blocking,
// Origin/Sec-Fetch-Site CSRF guards, serves live.html, and proxies exact /api/live/* routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.isAllowedHost(r.Host) {
		http.Error(w, "Forbidden Host header", http.StatusForbidden)
		return
	}
	if hasUnsafePath(r.URL) {
		http.Error(w, "Forbidden path", http.StatusForbidden)
		return
	}

	if r.URL.Path == "/" {
		s.handleRoot(w, r)
		return
	}
	if r.URL.Path == InternalNoncePath {
		s.handleInternalNonce(w, r)
		return
	}
	if r.URL.Path == "/assets/logo.png" || r.URL.Path == "/favicon.ico" {
		serveStaticImage(w, r, "image/png", logoMarkPNG)
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/assets/agents/"); ok {
		logo, err := agentLogos.ReadFile("assets/agents/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		contentType := "image/png"
		if path.Ext(name) == ".svg" {
			contentType = "image/svg+xml"
		}
		serveStaticImage(w, r, contentType, logo)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/live/") {
		s.handleLiveAPI(w, r)
		return
	}
	http.NotFound(w, r)
}

func serveStaticImage(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.IsIdleClosing() {
		http.Error(w, "Live View closed due to inactivity. Call browser_live_view to open a new console.", http.StatusGone)
		return
	}

	// Canonicalize localhost:<port> -> 127.0.0.1:<port> so the browser keeps one persistent agbr_ui
	// cookie regardless of whether the operator opens http://localhost:9333 or http://127.0.0.1:9333.
	if isLocalhostHost(r.Host) {
		target := fmt.Sprintf("http://127.0.0.1:%d/", s.actualPort)
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	if nonceParam := r.URL.Query().Get("nonce"); nonceParam != "" {
		if !s.consumeNonce(nonceParam) {
			// If this browser already holds a valid session cookie, cleanly strip the stale ?nonce=
			// via redirect instead of breaking an authenticated tab with 401.
			if s.hasValidCookie(r) {
				s.touchActivity()
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			http.Error(w, "Invalid, expired, or already-used UI nonce. Run `agbr ui` or call `browser_live_view` once to pair this browser.", http.StatusUnauthorized)
			return
		}
		s.touchActivity()
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookieName,
			Value:    s.sessionCookie,
			Path:     "/",
			MaxAge:   cookieMaxAgeSec,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	if !s.hasValidCookie(r) {
		http.Error(w, "Unauthorized: pair this browser once by opening a link from `agbr ui` or `browser_live_view`. Afterwards you can open http://127.0.0.1:"+strconv.Itoa(s.actualPort)+" directly.", http.StatusUnauthorized)
		return
	}
	s.touchActivity()

	cspNonce, err := randomToken(18)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	rendered := bytes.ReplaceAll(liveHTML, []byte(cspNoncePlaceholder), []byte(cspNonce))
	csp := fmt.Sprintf(
		"default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-%s'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://%s",
		cspNonce,
		strings.TrimSpace(r.Host),
	)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rendered)
}

func (s *Server) handleLiveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !s.hasValidCookie(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if !isAllowedLiveRoute(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if !isLiveGetRoute(r.URL.Path) {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if isWebSocketUpgrade(r) {
			if !s.isExactOrigin(r) {
				http.Error(w, "Forbidden Origin", http.StatusForbidden)
				return
			}
		} else if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin") {
			http.Error(w, "Forbidden cross-origin GET", http.StatusForbidden)
			return
		}
	case http.MethodPost:
		if !isLivePostRoute(r.URL.Path) {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.isExactOrigin(r) {
			http.Error(w, "Forbidden Origin", http.StatusForbidden)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Method == http.MethodGet && r.URL.Path == "/api/live/sessions" {
		s.recordSessionsPoll()
		if s.IsIdleClosing() {
			s.writeIdleClosedJSON(w, http.StatusOK)
			return
		}
	} else if r.Method == http.MethodPost {
		s.mu.Lock()
		closing := s.closed || s.idleClosing
		// The page refetches the journal on its own, so a read does not show that someone is there.
		if !closing && !strings.HasPrefix(r.URL.Path, "/api/live/journal/") {
			s.lastActivity = time.Now()
		}
		s.mu.Unlock()
		if closing {
			s.writeIdleClosedJSON(w, http.StatusGone)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/live/upload/") {
			if r.ContentLength > protocol.MaxUploadFileBytes {
				http.Error(w, "Uploaded file exceeds 50 MiB limit", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxUploadFileBytes)
		}
	} else if isWebSocketUpgrade(r) {
		wsState, ok := s.tryEnterWS()
		if !ok {
			s.writeIdleClosedJSON(w, http.StatusGone)
			return
		}
		defer s.leaveWS(wsState)
		r = r.WithContext(context.WithValue(r.Context(), wsUpgradeCtxKey{}, wsState))
	}

	s.revProxy.ServeHTTP(w, r)
}

func (s *Server) handleInternalNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	// Reject browser-originated requests even on loopback; only local non-browser CLI processes call this.
	if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const bearerPrefix = "Bearer "
	if s.controlToken == "" || !strings.HasPrefix(authHdr, bearerPrefix) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	cand := strings.TrimPrefix(authHdr, bearerPrefix)
	if subtle.ConstantTimeCompare([]byte(cand), []byte(s.controlToken)) != 1 {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if s.IsIdleClosing() {
		http.Error(w, "Live View server closing due to inactivity", http.StatusServiceUnavailable)
		return
	}
	if s.healthCheck != nil {
		if err := s.healthCheck(); err != nil {
			http.Error(w, "Live View upstream unhealthy", http.StatusServiceUnavailable)
			return
		}
	}

	var req internalNonceRequest
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, &req); err != nil {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
	}

	if req.ProbeOnly {
		s.touchActivity()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(internalNonceResponse{
			OK:   true,
			Port: s.actualPort,
		})
		return
	}

	liveURL, err := s.RefreshNonceForSession(req.SessionID, req.SessionName)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(internalNonceResponse{
		OK:   true,
		URL:  liveURL,
		Port: s.actualPort,
	})
}

func (s *Server) consumeNonce(candidate string) bool {
	if candidate == "" {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredNoncesLocked(now)
	var matched string
	for tok := range s.nonces {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(tok)) == 1 {
			matched = tok
		}
	}
	if matched == "" {
		return false
	}
	delete(s.nonces, matched)
	return true
}

func (s *Server) hasValidCookie(r *http.Request) bool {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.sessionCookie)) == 1
}

func isLocalhostHost(rawHost string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(rawHost))
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.Trim(host, "[]"), "localhost")
}

func (s *Server) isAllowedHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(h)
	if err != nil {
		return false
	}
	if s.actualPort > 0 && portStr != strconv.Itoa(s.actualPort) {
		return false
	}
	lh := strings.ToLower(strings.Trim(host, "[]"))
	return lh == "127.0.0.1" || lh == "localhost"
}

func (s *Server) isExactOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	expected := "http://" + r.Host
	return subtle.ConstantTimeCompare([]byte(origin), []byte(expected)) == 1
}

func hasUnsafePath(u *url.URL) bool {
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
	return rawLower != "" && (strings.Contains(rawLower, "%2e") || strings.Contains(rawLower, "%2f") || strings.Contains(rawLower, "%5c"))
}

func isLiveGetRoute(p string) bool {
	if p == "/api/live/sessions" {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && parts[2] == "stream" {
		seg := parts[3]
		return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, "/\\")
	}
	return false
}

func isLivePostRoute(p string) bool {
	if p == "/api/live/heartbeat" {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	// journal-approve is deliberately absent: only the session creator's own `agbr mcp` sends it.
	if len(parts) == 4 && parts[0] == "api" && parts[1] == "live" && (parts[2] == "takeover" || parts[2] == "rename" || parts[2] == "close" || parts[2] == "upload" || parts[2] == "journal" || parts[2] == "journal-access") {
		seg := parts[3]
		return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, "/\\")
	}
	return false
}

func isAllowedLiveRoute(p string) bool {
	return isLiveGetRoute(p) || isLivePostRoute(p)
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// OpenBrowser opens targetURL in the workstation's default OS web browser with secrets stripped from env.
func OpenBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	cmd.Env = scrubBrowserEnv(os.Environ())
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func scrubBrowserEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, hasEq := strings.Cut(entry, "=")
		if hasEq && (strings.EqualFold(key, "AGBR_KEY") || strings.EqualFold(key, "AGBR_KEY_FILE")) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func randomToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
