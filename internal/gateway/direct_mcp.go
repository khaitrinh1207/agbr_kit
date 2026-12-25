// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	DefaultDirectSessionTTL = 31 * time.Minute
	maxDirectReaperInterval = 60 * time.Second
	minDirectReaperInterval = 100 * time.Millisecond
)

type directMCPSession struct {
	sessionID string
	tunnelID  string
	kid       string
	clientID  string
	proxyURL  string
	lastSeen  time.Time
}

func (s *Server) isAllowedRequestHost(rawHost string) bool {
	if isAllowedLoopbackHost(rawHost) {
		return true
	}
	if len(s.allowedHosts) == 0 {
		return false
	}
	host := extractNormalizedHost(rawHost)
	_, ok := s.allowedHosts[host]
	return ok
}

func (s *Server) isAllowedOrigin(origin string) bool {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return true
	}
	_, ok := s.allowedOrigins[trimmed]
	return ok
}

func (s *Server) applyDirectCORS(w http.ResponseWriter, r *http.Request) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return
	}
	if _, ok := s.allowedOrigins[origin]; !ok {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-AGBR-Filename")
	h.Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version, X-AGBR-Downloads")
}

func (s *Server) authenticateBearer(r *http.Request) (auth.KeyRecord, int, *protocol.StructuredError) {
	ipKey := clientIPKey(r)
	if s.authLimiter.IsLimited(ipKey) {
		s.metrics.authRateLimited.Add(1)
		s.audit.Log(AuditEvent{Event: "auth_rate_limited", RemoteAddr: r.RemoteAddr, Detail: r.URL.Path})
		return auth.KeyRecord{}, http.StatusTooManyRequests, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     "Too many failed authentication attempts from this address",
			Remediation: "Wait 60 seconds and verify your connect key before retrying",
		})
	}
	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	keyRec, err := s.keystore.Validate(rawToken)
	if err != nil {
		s.metrics.authFailure.Add(1)
		s.authLimiter.RecordFailure(ipKey)
		s.audit.Log(AuditEvent{Event: "auth_failure", RemoteAddr: r.RemoteAddr, Detail: r.URL.Path})
		var se *protocol.StructuredError
		if errors.As(err, &se) {
			return auth.KeyRecord{}, http.StatusUnauthorized, se
		}
		return auth.KeyRecord{}, http.StatusUnauthorized, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     err.Error(),
			Remediation: "Provide a valid Authorization: Bearer agbr_v1_... header",
		})
	}
	s.metrics.authSuccess.Add(1)
	// If this kid was previously revoked and later re-enabled in keys.json, clear the stale revocation latch.
	s.mu.Lock()
	delete(s.revokedKids, keyRec.Kid)
	s.mu.Unlock()
	return keyRec, 0, nil
}

func (s *Server) handleDirectMCP(w http.ResponseWriter, r *http.Request) {
	if !s.isAllowedOrigin(r.Header.Get("Origin")) {
		s.metrics.originBlocked.Add(1)
		s.audit.Log(AuditEvent{Event: "origin_blocked", RemoteAddr: r.RemoteAddr, Detail: r.Header.Get("Origin")})
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Rejected cross-origin Origin header %q on /mcp", r.Header.Get("Origin")),
			Remediation: "Direct /mcp rejects browser Origin headers by default to prevent CSRF/DNS-rebinding",
		}))
		return
	}
	s.applyDirectCORS(w, r)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	keyRec, authStatus, authErr := s.authenticateBearer(r)
	if authErr != nil {
		protocol.WriteHTTPError(w, authStatus, authErr)
		return
	}
	if !keyRec.DirectHTTPAllowed() {
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "scope_denied", Kid: keyRec.Kid, ClientID: keyRec.ClientID, RemoteAddr: r.RemoteAddr, Detail: "directHttp"})
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s is not permitted to use Direct Streamable HTTP /mcp", keyRec.Kid),
			Remediation: "Connect via yamux tunnel (`agbr mcp`) or enable scopes.allowDirectHttp in keys.json",
		}))
		return
	}
	if mode := strings.TrimSpace(r.URL.Query().Get("mode")); mode != "" && !keyRec.ModeAllowed(mode) {
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "scope_denied", Kid: keyRec.Kid, ClientID: keyRec.ClientID, RemoteAddr: r.RemoteAddr, Detail: "mode=" + mode})
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s is not permitted to use MCP mode %q", keyRec.Kid, mode),
			Remediation: "Use an allowed mode or update scopes.allowedModes in keys.json",
		}))
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
	case http.MethodPost:
		s.handleDirectMCPPost(w, r, keyRec)
	case http.MethodDelete:
		s.handleDirectMCPDelete(w, r, keyRec)
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func isDirectSessionFilesRoute(p string) (sessionID string, isUpload bool, isDownload bool) {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) == 3 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files" {
		return parts[1], true, false
	}
	if len(parts) == 4 && parts[0] == "sessions" && isSingleNonEmptySegment(parts[1]) && parts[2] == "files" && isSingleNonEmptySegment(parts[3]) {
		return parts[1], false, true
	}
	return "", false, false
}

func (s *Server) handleDirectFiles(w http.ResponseWriter, r *http.Request, sessionID string, isUpload, isDownload bool) {
	if !s.isAllowedOrigin(r.Header.Get("Origin")) {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Rejected cross-origin Origin header %q on %s", r.Header.Get("Origin"), r.URL.Path),
			Remediation: "Direct file transfer rejects browser Origin headers unless listed in GATEWAY_ALLOWED_ORIGINS",
		}))
		return
	}
	s.applyDirectCORS(w, r)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	keyRec, authStatus, authErr := s.authenticateBearer(r)
	if authErr != nil {
		protocol.WriteHTTPError(w, authStatus, authErr)
		return
	}
	if !keyRec.DirectHTTPAllowed() {
		s.metrics.scopeDenied.Add(1)
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s is not permitted to use Direct Streamable HTTP /mcp", keyRec.Kid),
			Remediation: "Connect via yamux tunnel (`agbr mcp`) or enable scopes.allowDirectHttp in keys.json",
		}))
		return
	}

	if isUpload && r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if isDownload && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	entry := s.directSessions[sessionID]
	if entry != nil && entry.clientID == keyRec.ClientID {
		entry.lastSeen = time.Now()
	}
	s.mu.Unlock()

	if entry == nil {
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     fmt.Sprintf("Direct MCP session %q not found", sessionID),
			Remediation: "Initialize a Direct MCP session via POST /mcp before uploading or downloading files",
		}))
		return
	}
	if entry.clientID != keyRec.ClientID {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     "Session belongs to a different clientId",
			Remediation: "Use the same connect key that initialized this MCP session",
		}))
		return
	}

	if isUpload {
		if r.ContentLength > protocol.MaxUploadFileBytes {
			writeUploadTooLarge(w)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxUploadFileBytes)
	}

	revProxy := s.newDirectMCPProxy(directProxySpec{
		clientID:     entry.clientID,
		tunnelID:     entry.tunnelID,
		proxyURL:     entry.proxyURL,
		allowedModes: allowedModesHeader(keyRec),
		onResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusNotFound && isUpload {
				s.dropDirectSession(sessionID, entry.tunnelID)
			} else {
				s.touchDirectSession(sessionID)
			}
			return nil
		},
	})
	revProxy.ServeHTTP(w, r)
}

func (s *Server) handleDirectMCPPost(w http.ResponseWriter, r *http.Request, keyRec auth.KeyRecord) {
	sid := strings.TrimSpace(r.Header.Get(protocol.HeaderMcpSessionID))
	if sid == "" {
		s.handleDirectMCPInitialize(w, r, keyRec)
		return
	}

	s.mu.Lock()
	entry := s.directSessions[sid]
	if entry != nil && entry.clientID == keyRec.ClientID {
		entry.lastSeen = time.Now()
	}
	s.mu.Unlock()

	if entry == nil {
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     fmt.Sprintf("Direct MCP session %q not found", sid),
			Remediation: "Re-initialize the MCP session with POST /mcp without Mcp-Session-Id",
		}))
		return
	}
	if entry.clientID != keyRec.ClientID {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     "Session belongs to a different clientId",
			Remediation: "Use the same connect key that initialized this MCP session",
		}))
		return
	}

	revProxy := s.newDirectMCPProxy(directProxySpec{
		clientID:     entry.clientID,
		tunnelID:     entry.tunnelID,
		proxyURL:     entry.proxyURL,
		allowedModes: allowedModesHeader(keyRec),
		onResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusNotFound {
				s.dropDirectSession(sid, entry.tunnelID)
				return nil
			}
			s.touchDirectSession(sid)
			return s.enrichProxyErrorResponse(resp, entry.tunnelID)
		},
	})
	revProxy.ServeHTTP(w, r)
}

var errDirectInitRevoked = errors.New("direct session revoked during initialize")

func (s *Server) handleDirectMCPInitialize(w http.ResponseWriter, r *http.Request, keyRec auth.KeyRecord) {
	s.mu.Lock()
	if s.closed || s.isKidRevokedLocked(keyRec.Kid) {
		s.mu.Unlock()
		protocol.WriteHTTPError(w, http.StatusServiceUnavailable, protocol.NewError(protocol.ErrorParams{
			Layer: protocol.LayerTransport, Code: protocol.CodeTunnelClosed, Message: "Gateway unavailable for session initialization",
		}))
		return
	}
	if !s.reserveDirectLocked(keyRec) {
		s.mu.Unlock()
		s.metrics.scopeDenied.Add(1)
		s.audit.Log(AuditEvent{Event: "direct_session_quota_exceeded", Kid: keyRec.Kid, ClientID: keyRec.ClientID, RemoteAddr: r.RemoteAddr})
		protocol.WriteHTTPError(w, http.StatusTooManyRequests, protocol.NewError(protocol.ErrorParams{
			Layer: protocol.LayerAuth, Code: protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Key %s reached max concurrent direct sessions limit (%d)", keyRec.Kid, keyRec.MaxDirectSessionsLimit()),
			Remediation: "Close an existing Direct /mcp session with DELETE /mcp or raise scopes.maxDirectSessions in keys.json",
		}))
		return
	}
	s.mu.Unlock()
	pending := true
	defer func() {
		if pending {
			s.mu.Lock()
			s.releaseDirectReservationLocked(keyRec.Kid)
			s.mu.Unlock()
		}
	}()
	tunnelID, err := newUUIDv4()
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusInternalServerError, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerTransport,
			Code:    protocol.CodeToolExecutionFailed,
			Message: "Failed allocating direct session id",
		}))
		return
	}
	tunnelSecret, err := randomHex(32)
	if err != nil {
		protocol.WriteHTTPError(w, http.StatusInternalServerError, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerTransport,
			Code:    protocol.CodeToolExecutionFailed,
			Message: "Failed allocating direct session secret",
		}))
		return
	}
	if err := s.splitProxy.RegisterDirectTunnel(tunnelID, tunnelSecret); err != nil {
		protocol.WriteHTTPError(w, http.StatusInternalServerError, protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerTransport,
			Code:    protocol.CodeToolExecutionFailed,
			Message: "Failed registering direct proxy credentials",
		}))
		return
	}

	var committedSID string
	delivered := false
	defer func() {
		if committedSID == "" || (delivered && r.Context().Err() == nil) {
			return
		}
		s.mu.Lock()
		entry := s.directSessions[committedSID]
		if entry != nil && entry.tunnelID == tunnelID {
			delete(s.directSessions, committedSID)
		}
		s.mu.Unlock()
		s.splitProxy.UnregisterTunnel(tunnelID)
		s.scheduleTunnelTeardown(tunnelID)
	}()
	proxyURL := fmt.Sprintf("http://%s:%s@%s", tunnelID, tunnelSecret, s.proxyAdvertise)
	revProxy := s.newDirectMCPProxy(directProxySpec{
		clientID:     keyRec.ClientID,
		tunnelID:     tunnelID,
		proxyURL:     proxyURL,
		allowedModes: allowedModesHeader(keyRec),
		onResponse: func(resp *http.Response) error {
			newSID := strings.TrimSpace(resp.Header.Get(protocol.HeaderMcpSessionID))
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || newSID == "" {
				resp.Header.Del(protocol.HeaderMcpSessionID)
				s.splitProxy.UnregisterTunnel(tunnelID)
				s.scheduleTunnelTeardown(tunnelID)
				return nil
			}
			s.mu.Lock()
			if s.closed || s.isKidRevokedLocked(keyRec.Kid) {
				s.mu.Unlock()
				s.splitProxy.UnregisterTunnel(tunnelID)
				s.scheduleTunnelTeardown(tunnelID)
				return errDirectInitRevoked
			}
			if _, exists := s.directSessions[newSID]; exists {
				s.mu.Unlock()
				s.splitProxy.UnregisterTunnel(tunnelID)
				s.scheduleTunnelTeardown(tunnelID)
				return errors.New("duplicate upstream session id")
			}
			s.releaseDirectReservationLocked(keyRec.Kid)
			pending = false
			committedSID = newSID
			s.directSessions[newSID] = &directMCPSession{
				sessionID: newSID,
				tunnelID:  tunnelID,
				kid:       keyRec.Kid,
				clientID:  keyRec.ClientID,
				proxyURL:  proxyURL,
				lastSeen:  time.Now(),
			}
			s.mu.Unlock()
			s.metrics.directSessionsOpened.Add(1)
			s.audit.Log(AuditEvent{Event: "direct_session_opened", Kid: keyRec.Kid, ClientID: keyRec.ClientID, SessionID: newSID, TunnelID: tunnelID})
			return nil
		},
		onError: func() {
			s.splitProxy.UnregisterTunnel(tunnelID)
			s.scheduleTunnelTeardown(tunnelID)
		},
	})
	revProxy.ServeHTTP(w, r)
	delivered = true
}

func (s *Server) handleDirectMCPDelete(w http.ResponseWriter, r *http.Request, keyRec auth.KeyRecord) {
	sid := strings.TrimSpace(r.Header.Get(protocol.HeaderMcpSessionID))
	if sid == "" {
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     "Missing Mcp-Session-Id header on DELETE /mcp",
			Remediation: "Provide Mcp-Session-Id header when closing a session",
		}))
		return
	}

	s.mu.RLock()
	entry := s.directSessions[sid]
	s.mu.RUnlock()
	if entry == nil {
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     fmt.Sprintf("Direct MCP session %q not found", sid),
			Remediation: "Session may already have expired or been closed",
		}))
		return
	}
	if entry.clientID != keyRec.ClientID {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     "Session belongs to a different clientId",
			Remediation: "Use the same connect key that initialized this MCP session",
		}))
		return
	}

	revProxy := s.newDirectMCPProxy(directProxySpec{
		clientID:     entry.clientID,
		tunnelID:     entry.tunnelID,
		proxyURL:     entry.proxyURL,
		allowedModes: allowedModesHeader(keyRec),
		onResponse: func(_ *http.Response) error {
			s.dropDirectSession(sid, entry.tunnelID)
			return nil
		},
		onError: func() {
			s.dropDirectSession(sid, entry.tunnelID)
			s.scheduleTunnelTeardown(entry.tunnelID)
		},
	})
	revProxy.ServeHTTP(w, r)
}

type directProxySpec struct {
	allowedModes string
	clientID     string
	tunnelID     string
	proxyURL     string
	onResponse   func(*http.Response) error
	onError      func()
}

func (s *Server) newDirectMCPProxy(spec directProxySpec) *httputil.ReverseProxy {
	upstreamURL := &url.URL{Scheme: "http", Host: protocol.BrowserVirtualHost}
	return &httputil.ReverseProxy{
		Transport:     s.udsTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			corrID := sanitizeOrMintCorrelationID(pr.In.Header.Get(protocol.HeaderCorrelationID))
			pr.SetURL(upstreamURL)
			pr.Out.Host = upstreamURL.Host
			stripUntrustedAGBRHeaders(pr.Out.Header)
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set(protocol.HeaderClientID, spec.clientID)
			pr.Out.Header.Set(protocol.HeaderTunnelID, spec.tunnelID)
			pr.Out.Header.Set(protocol.HeaderProxyURL, spec.proxyURL)
			pr.Out.Header.Set(protocol.HeaderAllowedModes, spec.allowedModes)
			pr.Out.Header.Set(protocol.HeaderCorrelationID, corrID)
		},
		ModifyResponse: func(resp *http.Response) error {
			if spec.onResponse != nil {
				return spec.onResponse(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, errDirectInitRevoked) {
				protocol.WriteHTTPError(w, http.StatusUnauthorized, protocol.NewError(protocol.ErrorParams{
					Layer:       protocol.LayerAuth,
					Code:        protocol.CodeKeyRevoked,
					Message:     "Connect key was revoked during MCP session initialization",
					Remediation: "Create a new key via agbr keys create",
				}))
				return
			}
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeUploadTooLarge(w)
				return
			}
			if spec.onError != nil {
				spec.onError()
			}
			protocol.WriteHTTPError(w, http.StatusBadGateway, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerBrowser,
				Code:        protocol.CodeContextClosed,
				Message:     fmt.Sprintf("agbr-browser UDS upstream error: %v", err),
				Remediation: "Check agbr-browser container status via agbr logs",
			}))
		},
	}
}

func (s *Server) touchDirectSession(sessionID string) {
	s.mu.Lock()
	if entry := s.directSessions[sessionID]; entry != nil {
		entry.lastSeen = time.Now()
	}
	s.mu.Unlock()
}

func (s *Server) dropDirectSession(sessionID, tunnelID string) {
	s.mu.Lock()
	delete(s.directSessions, sessionID)
	s.mu.Unlock()
	s.splitProxy.UnregisterTunnel(tunnelID)
}

func (s *Server) teardownDirectSessions(sessions []*directMCPSession) {
	for _, sess := range sessions {
		s.splitProxy.UnregisterTunnel(sess.tunnelID)
		s.scheduleTunnelTeardown(sess.tunnelID)
	}
}

func (s *Server) scheduleTunnelTeardown(tunnelID string) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		s.notifyBrowserTunnelClosed(tunnelID)
		return
	}
	s.cleanupWg.Add(1)
	s.mu.RUnlock()
	go func() {
		defer s.cleanupWg.Done()
		s.notifyBrowserTunnelClosed(tunnelID)
	}()
}

func (s *Server) runDirectSessionReaper(ctx context.Context) {
	defer close(s.reaperDone)
	interval := s.directSessionTTL / 4
	if interval > maxDirectReaperInterval {
		interval = maxDirectReaperInterval
	}
	if interval < minDirectReaperInterval {
		interval = minDirectReaperInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var expired []*directMCPSession
			s.mu.Lock()
			if !s.closed {
				for sid, sess := range s.directSessions {
					if now.Sub(sess.lastSeen) >= s.directSessionTTL {
						expired = append(expired, sess)
						delete(s.directSessions, sid)
					}
				}
			}
			s.mu.Unlock()
			s.teardownDirectSessions(expired)
		}
	}
}

func (s *Server) notifyBrowserTunnelClosed(tunnelID string) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTeardownTimeout)
	defer cancel()
	target := fmt.Sprintf("http://%s/internal/tunnels/%s", protocol.BrowserVirtualHost, url.PathEscape(tunnelID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return
	}
	resp, err := s.udsClient.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// ActiveDirectSessionCount returns the number of currently tracked Direct Streamable HTTP sessions.
func (s *Server) ActiveDirectSessionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.directSessions)
}

func normalizeExactHostSet(raw []string) map[string]struct{} {
	out := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		h := extractNormalizedHost(item)
		if h == "" || strings.Contains(h, "*") {
			continue
		}
		out[h] = struct{}{}
	}
	return out
}

func normalizeExactStringSet(raw []string) map[string]struct{} {
	out := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" && trimmed != "*" {
			out[trimmed] = struct{}{}
		}
	}
	return out
}

func extractNormalizedHost(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" || strings.ContainsAny(h, "/\\ \t\r\n") {
		return ""
	}
	host := h
	if strings.Contains(h, ":") {
		if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			unbracketed := h[1 : len(h)-1]
			if _, err := netip.ParseAddr(unbracketed); err != nil {
				return ""
			}
			return strings.ToLower(unbracketed)
		}
		if strings.Count(h, ":") >= 2 && !strings.HasPrefix(h, "[") {
			if _, err := netip.ParseAddr(h); err != nil {
				return ""
			}
			return strings.ToLower(h)
		}
		parsedHost, portStr, err := net.SplitHostPort(h)
		if err != nil {
			return ""
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return ""
		}
		host = parsedHost
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "]"), "[")
	if host == "" {
		return ""
	}
	return host
}
