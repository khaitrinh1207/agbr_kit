// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AuditEvent is a structured security/lifecycle log record emitted as JSON lines.
// Raw connect keys, Authorization headers, and cookies must NEVER be placed in any field.
type AuditEvent struct {
	TS            string `json:"ts"`
	Event         string `json:"event"`
	Kid           string `json:"kid,omitempty"`
	ClientID      string `json:"clientId,omitempty"`
	TunnelID      string `json:"tunnelId,omitempty"`
	SessionID     string `json:"sessionId,omitempty"`
	RemoteAddr    string `json:"remoteAddr,omitempty"`
	CorrelationID string `json:"correlationId,omitempty"`
	Code          string `json:"code,omitempty"`
	Detail        string `json:"detail,omitempty"`
	DurationMs    int64  `json:"durationMs,omitempty"`
}

type auditLogger struct {
	mu  sync.Mutex
	out io.Writer
}

func newAuditLogger(w io.Writer) *auditLogger {
	return &auditLogger{out: w}
}

func (a *auditLogger) Log(ev AuditEvent) {
	if a == nil || a.out == nil {
		return
	}
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')
	a.mu.Lock()
	_, _ = a.out.Write(line)
	a.mu.Unlock()
}

type authFailBucket struct {
	windowStart time.Time
	count       int
}

type authRateLimiter struct {
	limit int
	mu    sync.Mutex
	byIP  map[string]*authFailBucket
}

func newAuthRateLimiter(maxPerMin int) *authRateLimiter {
	if maxPerMin <= 0 {
		return nil
	}
	return &authRateLimiter{
		limit: maxPerMin,
		byIP:  make(map[string]*authFailBucket),
	}
}

func clientIPKey(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if addr := strings.TrimSpace(r.RemoteAddr); addr != "" {
		return addr
	}
	return "unknown"
}

func (l *authRateLimiter) IsLimited(ip string) bool {
	if l == nil || l.limit <= 0 {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.byIP[ip]
	if b == nil {
		return false
	}
	if now.Sub(b.windowStart) >= time.Minute {
		delete(l.byIP, ip)
		return false
	}
	return b.count >= l.limit
}

func (l *authRateLimiter) RecordFailure(ip string) {
	if l == nil || l.limit <= 0 {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.byIP) > 4096 {
		for k, v := range l.byIP {
			if now.Sub(v.windowStart) >= time.Minute {
				delete(l.byIP, k)
			}
		}
	}
	b := l.byIP[ip]
	if b == nil || now.Sub(b.windowStart) >= time.Minute {
		l.byIP[ip] = &authFailBucket{windowStart: now, count: 1}
		return
	}
	b.count++
}

type gatewayMetrics struct {
	authSuccess          atomic.Uint64
	authFailure          atomic.Uint64
	authRateLimited      atomic.Uint64
	hostBlocked          atomic.Uint64
	originBlocked        atomic.Uint64
	scopeDenied          atomic.Uint64
	tunnelsOpened        atomic.Uint64
	tunnelsResumed       atomic.Uint64
	tunnelsClosed        atomic.Uint64
	directSessionsOpened atomic.Uint64
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	activeTunnels := len(s.tunnels)
	dormantTunnels := len(s.dormantTunnels)
	activeDirect := len(s.directSessions)
	s.mu.RUnlock()

	pm := s.splitProxy.MetricsSnapshot()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	var b strings.Builder
	fmt.Fprintf(&b, "# HELP agbr_gateway_active_tunnels Currently connected yamux tunnels.\n")
	fmt.Fprintf(&b, "# TYPE agbr_gateway_active_tunnels gauge\n")
	fmt.Fprintf(&b, "agbr_gateway_active_tunnels %d\n", activeTunnels)
	fmt.Fprintf(&b, "# HELP agbr_gateway_dormant_tunnels Tunnels awaiting resume within grace period.\n")
	fmt.Fprintf(&b, "# TYPE agbr_gateway_dormant_tunnels gauge\n")
	fmt.Fprintf(&b, "agbr_gateway_dormant_tunnels %d\n", dormantTunnels)
	fmt.Fprintf(&b, "# HELP agbr_gateway_active_direct_sessions Currently active Direct HTTP /mcp sessions.\n")
	fmt.Fprintf(&b, "# TYPE agbr_gateway_active_direct_sessions gauge\n")
	fmt.Fprintf(&b, "agbr_gateway_active_direct_sessions %d\n", activeDirect)
	fmt.Fprintf(&b, "# TYPE agbr_gateway_auth_total counter\n")
	fmt.Fprintf(&b, "agbr_gateway_auth_total{outcome=\"success\"} %d\n", s.metrics.authSuccess.Load())
	fmt.Fprintf(&b, "agbr_gateway_auth_total{outcome=\"failure\"} %d\n", s.metrics.authFailure.Load())
	fmt.Fprintf(&b, "agbr_gateway_auth_total{outcome=\"rate_limited\"} %d\n", s.metrics.authRateLimited.Load())
	fmt.Fprintf(&b, "# TYPE agbr_gateway_security_blocks_total counter\n")
	fmt.Fprintf(&b, "agbr_gateway_security_blocks_total{kind=\"host\"} %d\n", s.metrics.hostBlocked.Load())
	fmt.Fprintf(&b, "agbr_gateway_security_blocks_total{kind=\"origin\"} %d\n", s.metrics.originBlocked.Load())
	fmt.Fprintf(&b, "agbr_gateway_security_blocks_total{kind=\"scope\"} %d\n", s.metrics.scopeDenied.Load())
	fmt.Fprintf(&b, "# TYPE agbr_gateway_tunnels_total counter\n")
	fmt.Fprintf(&b, "agbr_gateway_tunnels_total{event=\"opened\"} %d\n", s.metrics.tunnelsOpened.Load())
	fmt.Fprintf(&b, "agbr_gateway_tunnels_total{event=\"resumed\"} %d\n", s.metrics.tunnelsResumed.Load())
	fmt.Fprintf(&b, "agbr_gateway_tunnels_total{event=\"closed\"} %d\n", s.metrics.tunnelsClosed.Load())
	fmt.Fprintf(&b, "# TYPE agbr_gateway_direct_sessions_opened_total counter\n")
	fmt.Fprintf(&b, "agbr_gateway_direct_sessions_opened_total %d\n", s.metrics.directSessionsOpened.Load())
	fmt.Fprintf(&b, "# TYPE agbr_proxy_requests_total counter\n")
	fmt.Fprintf(&b, "agbr_proxy_requests_total{route=\"direct\"} %d\n", pm.DirectRequests)
	fmt.Fprintf(&b, "agbr_proxy_requests_total{route=\"mode_b\"} %d\n", pm.ModeBRequests)
	fmt.Fprintf(&b, "agbr_proxy_requests_total{route=\"loopback\"} %d\n", pm.LoopbackRequests)
	fmt.Fprintf(&b, "# TYPE agbr_proxy_blocks_total counter\n")
	fmt.Fprintf(&b, "agbr_proxy_blocks_total{kind=\"ssrf\"} %d\n", pm.SSRFBlocked)
	fmt.Fprintf(&b, "agbr_proxy_blocks_total{kind=\"auth\"} %d\n", pm.AuthFailures)
	_, _ = io.WriteString(w, b.String())
}

func sanitizeOrMintCorrelationID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 0 && len(trimmed) <= 64 {
		valid := true
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
				valid = false
				break
			}
		}
		if valid {
			return trimmed
		}
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("agbr-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
