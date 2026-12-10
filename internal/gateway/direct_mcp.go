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

func (s *Server) authenticateBearer(r *http.Request) (auth.KeyRecord, *protocol.StructuredError) {
	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	keyRec, err := s.keystore.Validate(rawToken)
	if err != nil {
		var se *protocol.StructuredError
		if errors.As(err, &se) {
			return auth.KeyRecord{}, se
		}
		return auth.KeyRecord{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     err.Error(),
			Remediation: "Provide a valid Authorization: Bearer agbr_v1_... header",
		})
	}
	return keyRec, nil
}

func (s *Server) handleDirectMCP(w http.ResponseWriter, r *http.Request) {
	if !s.isAllowedOrigin(r.Header.Get("Origin")) {
		protocol.WriteHTTPError(w, http.StatusForbidden, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeSessionForbidden,
			Message:     fmt.Sprintf("Rejected cross-origin Origin header %q on /mcp", r.Header.Get("Origin")),
			Remediation: "Direct /mcp rejects browser Origin headers by default to prevent CSRF/DNS-rebinding",
		}))
		return
	}

	keyRec, authErr := s.authenticateBearer(r)
	if authErr != nil {
		protocol.WriteHTTPError(w, http.StatusUnauthorized, authErr)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	case http.MethodPost:
		s.handleDirectMCPPost(w, r, keyRec)
	case http.MethodDelete:
		s.handleDirectMCPDelete(w, r, keyRec)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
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
		clientID: entry.clientID,
		tunnelID: entry.tunnelID,
		proxyURL: entry.proxyURL,
		onResponse: func(resp *http.Response) {
			if resp.StatusCode == http.StatusNotFound {
				s.dropDirectSession(sid, entry.tunnelID)
			}
		},
	})
	revProxy.ServeHTTP(w, r)
}

func (s *Server) handleDirectMCPInitialize(w http.ResponseWriter, r *http.Request, keyRec auth.KeyRecord) {
	tunnelID, err := newUUIDv4()
	if err != nil {
		http.Error(w, "failed allocating direct session id", http.StatusInternalServerError)
		return
	}
	tunnelSecret, err := randomHex(32)
	if err != nil {
		http.Error(w, "failed allocating direct session secret", http.StatusInternalServerError)
		return
	}
	if err := s.splitProxy.RegisterDirectTunnel(tunnelID, tunnelSecret); err != nil {
		http.Error(w, "failed registering direct proxy credentials", http.StatusInternalServerError)
		return
	}

	proxyURL := fmt.Sprintf("http://%s:%s@%s", tunnelID, tunnelSecret, s.proxyAdvertise)
	revProxy := s.newDirectMCPProxy(directProxySpec{
		clientID: keyRec.ClientID,
		tunnelID: tunnelID,
		proxyURL: proxyURL,
		onResponse: func(resp *http.Response) {
			newSID := strings.TrimSpace(resp.Header.Get(protocol.HeaderMcpSessionID))
			if resp.StatusCode >= 400 || newSID == "" {
				s.splitProxy.UnregisterTunnel(tunnelID)
				return
			}
			s.mu.Lock()
			if s.closed || s.isKidRevokedLocked(keyRec.Kid) {
				s.mu.Unlock()
				s.splitProxy.UnregisterTunnel(tunnelID)
				s.scheduleTunnelTeardown(tunnelID)
				return
			}
			s.directSessions[newSID] = &directMCPSession{
				sessionID: newSID,
				tunnelID:  tunnelID,
				kid:       keyRec.Kid,
				clientID:  keyRec.ClientID,
				proxyURL:  proxyURL,
				lastSeen:  time.Now(),
			}
			s.mu.Unlock()
		},
		onError: func() {
			s.splitProxy.UnregisterTunnel(tunnelID)
			s.scheduleTunnelTeardown(tunnelID)
		},
	})
	revProxy.ServeHTTP(w, r)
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
		clientID: entry.clientID,
		tunnelID: entry.tunnelID,
		proxyURL: entry.proxyURL,
		onResponse: func(_ *http.Response) {
			s.dropDirectSession(sid, entry.tunnelID)
		},
		onError: func() {
			s.dropDirectSession(sid, entry.tunnelID)
		},
	})
	revProxy.ServeHTTP(w, r)
}

type directProxySpec struct {
	clientID   string
	tunnelID   string
	proxyURL   string
	onResponse func(*http.Response)
	onError    func()
}

func (s *Server) newDirectMCPProxy(spec directProxySpec) *httputil.ReverseProxy {
	upstreamURL := &url.URL{Scheme: "http", Host: protocol.BrowserVirtualHost}
	return &httputil.ReverseProxy{
		Transport:     s.udsTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstreamURL)
			pr.Out.Host = upstreamURL.Host
			stripUntrustedAGBRHeaders(pr.Out.Header)
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set(protocol.HeaderClientID, spec.clientID)
			pr.Out.Header.Set(protocol.HeaderTunnelID, spec.tunnelID)
			pr.Out.Header.Set(protocol.HeaderProxyURL, spec.proxyURL)
		},
		ModifyResponse: func(resp *http.Response) error {
			if spec.onResponse != nil {
				spec.onResponse(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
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
