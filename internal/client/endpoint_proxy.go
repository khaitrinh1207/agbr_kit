// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const endpointConnectTimeout = 10 * time.Second
const maxProxyResponseHeaderBytes = 64 << 10

// endpointDialOptions is private: deterministic fixtures can inject only the
// network boundary and proxy trust roots; production uses net/http's standard
// environment selection, the OS dialer, and system trust for HTTPS proxies.
type endpointDialOptions struct {
	resolver func(*http.Request) (*url.URL, error)
	dial     func(context.Context, string, string) (net.Conn, error)
	roots    *x509.CertPool
	timeout  time.Duration
}

func dialHTTPTunnelEndpoint(ctx context.Context, spec endpointSpec, targetAddr string, targetTLS *tls.Config, options *endpointDialOptions) (net.Conn, error) {
	opts := endpointDialOptions{}
	if options != nil {
		opts = *options
	}
	if opts.timeout <= 0 {
		opts.timeout = endpointConnectTimeout
	}
	if opts.dial == nil {
		d := &net.Dialer{Timeout: opts.timeout}
		opts.dial = d.DialContext
	}
	// net/http selects HTTPS_PROXY for an HTTPS URL, not a wss:// URL.
	// Normalize only the proxy lookup; preserve original upgrade path/host.
	scheme := "http"
	if targetTLS != nil {
		scheme = "https"
	}
	if opts.resolver == nil {
		// Go's standard selector discards malformed proxy-environment parse
		// errors and can otherwise return nil (direct). Validate the exact
		// selected nonempty value before delegating its NO_PROXY decision.
		if err := validateProxyEnvironment(scheme); err != nil {
			return nil, err
		}
		opts.resolver = http.ProxyFromEnvironment
	}
	proxyURL, err := opts.resolver(&http.Request{URL: &url.URL{Scheme: scheme, Host: spec.hostHeader}})
	if err != nil {
		// Proxy environment parse errors can echo userinfo. Never return them.
		return nil, errors.New("Invalid HTTP(S) proxy configuration")
	}

	dialCtx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	if proxyURL == nil {
		// Honor NO_PROXY, including the standard loopback exception. When a
		// proxy is selected below, there is intentionally no direct fallback.
		raw, err := opts.dial(dialCtx, "tcp", targetAddr)
		if err != nil {
			return nil, err
		}
		if targetTLS == nil {
			return raw, nil
		}
		conn := tls.Client(raw, targetTLS)
		if err := conn.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	// Plaintext endpoints are local-only. Do not send a gateway bearer
	// through any proxy without end-to-end target TLS.
	if targetTLS == nil {
		return nil, errors.New("A proxy requires HTTPS or WSS target TLS")
	}
	return dialCONNECT(dialCtx, proxyURL, targetAddr, targetTLS, opts)
}

// Match the standard library's first-nonempty uppercase/lowercase
// selection. This check deliberately precedes NO_PROXY: when the assigned
// proxy configuration is malformed or unsupported, do not infer permission
// to dial directly. Keep every error independent of raw environment text.
func validateProxyEnvironment(scheme string) error {
	name := "HTTP_PROXY"
	if scheme == "https" {
		name = "HTTPS_PROXY"
	}
	value := os.Getenv(name)
	if value == "" {
		value = os.Getenv(strings.ToLower(name))
	}
	if value == "" {
		return nil
	}
	invalid := errors.New("Invalid HTTP(S) proxy configuration")
	// net/http also accepts a bare host[:port] or userinfo@host[:port].
	// Do not reinterpret a malformed explicit URL as a different address.
	candidate := value
	if !strings.Contains(value, "://") {
		candidate = "http://" + value
	}
	p, err := url.Parse(candidate)
	if err != nil || p.Hostname() == "" || p.Opaque != "" {
		return invalid
	}
	if !strings.EqualFold(p.Scheme, "http") && !strings.EqualFold(p.Scheme, "https") {
		return errors.New("Unsupported proxy scheme (expected HTTP or HTTPS)")
	}
	// url.Parse can accept bracketed names or improperly unbracketed
	// colon-containing authorities; the URL syntax requires IPv6 brackets.
	if strings.HasPrefix(p.Host, "[") || strings.Contains(p.Hostname(), ":") {
		addr, err := netip.ParseAddr(p.Hostname())
		if err != nil || !addr.Is6() || !strings.HasPrefix(p.Host, "[") {
			return invalid
		}
	}
	if strings.HasSuffix(p.Host, ":") {
		return invalid
	}
	if port := p.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return invalid
		}
	}
	return nil
}

// Proxy-origin errors must not echo proxy URL, userinfo, HTTP status text,
// response bodies, or raw parser errors. Preserve cancellation/deadline
// classification without leaking proxy-controlled strings.
func proxyFailure(ctx context.Context, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return errors.New(message)
}

func dialCONNECT(ctx context.Context, proxyURL *url.URL, targetAddr string, targetTLS *tls.Config, opts endpointDialOptions) (net.Conn, error) {
	proxyScheme := strings.ToLower(proxyURL.Scheme)
	if proxyScheme != "http" && proxyScheme != "https" {
		return nil, errors.New("Unsupported proxy scheme (expected HTTP or HTTPS)")
	}
	host := proxyURL.Hostname()
	if host == "" {
		return nil, errors.New("Invalid HTTP(S) proxy host")
	}
	port := proxyURL.Port()
	if port == "" {
		port = "80"
		if proxyScheme == "https" {
			port = "443"
		}
	}
	raw, err := opts.dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, proxyFailure(ctx, "Unable to connect to configured HTTP(S) proxy")
	}
	// Own the socket until everything, including target TLS verification,
	// succeeds. Cancel wakes a blocked CONNECT read as well as TLS I/O.
	ok := false
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer func() {
		stop()
		if !ok {
			_ = raw.Close()
		}
	}()
	if deadline, valid := ctx.Deadline(); valid {
		if err := raw.SetDeadline(deadline); err != nil {
			return nil, proxyFailure(ctx, "Unable to set proxy connection deadline")
		}
	}
	var conn net.Conn = raw
	if proxyScheme == "https" {
		// Trust the proxy independently. Never send the target's mTLS
		// certificate or reuse its custom CA bundle for proxy TLS.
		proxyTLS := tls.Client(raw, &tls.Config{
			ServerName: host,
			RootCAs:    opts.roots,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		})
		if err := proxyTLS.HandshakeContext(ctx); err != nil {
			return nil, proxyFailure(ctx, "HTTPS proxy TLS handshake failed")
		}
		conn = proxyTLS
	}
	connect := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		auth := proxyURL.User.Username() + ":" + password
		connect.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	if err := connect.Write(conn); err != nil {
		return nil, proxyFailure(ctx, "Unable to write HTTP CONNECT to proxy")
	}
	// Bound an ill-behaved proxy's response headers while retaining any
	// coalesced bytes. A successful CONNECT has no HTTP response body;
	// never read/close Body (which could consume the tunnel) on success.
	limited := &io.LimitedReader{R: conn, N: maxProxyResponseHeaderBytes}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, connect)
	if err != nil {
		return nil, proxyFailure(ctx, "Invalid or incomplete HTTP CONNECT proxy response")
	}
	if resp.StatusCode != http.StatusOK {
		// Do not follow redirects, perform auth retries, disclose headers or
		// response text, or retry by dialing the target directly.
		return nil, fmt.Errorf("HTTP CONNECT proxy refused tunnel (status %d)", resp.StatusCode)
	}
	limited.N = math.MaxInt64
	tunnel := protocol.NewBufferedConn(conn, reader)
	secured := tls.Client(tunnel, targetTLS)
	if err := secured.HandshakeContext(ctx); err != nil {
		return nil, proxyFailure(ctx, "Gateway TLS handshake through HTTP CONNECT proxy failed")
	}
	// Stop the cancellation callback before transferring socket ownership.
	// The handshake context is scoped only to opening the tunnel.
	if !stop() || ctx.Err() != nil {
		return nil, proxyFailure(ctx, "HTTP CONNECT proxy connection cancelled")
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, proxyFailure(ctx, "Unable to clear proxy connection deadline")
	}
	ok = true
	return secured, nil
}
