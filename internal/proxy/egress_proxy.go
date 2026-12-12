// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// EgressProxy represents a validated upstream HTTP/HTTPS CONNECT or SOCKS5 proxy.
type EgressProxy struct {
	scheme   string // "http", "https", "socks5", "socks5h"
	hostPort string
	host     string
	username string
	password string
	hasAuth  bool
}

// ParseEgressProxyURL validates an optional outbound proxy URL (http://, https://, socks5://, socks5h://).
func ParseEgressProxyURL(raw string) (*EgressProxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid EGRESS_PROXY_URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported EGRESS_PROXY_URL scheme %q (expected http, https, socks5, or socks5h)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("EGRESS_PROXY_URL must specify a hostname")
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "8080"
		}
	}
	ep := &EgressProxy{
		scheme:   scheme,
		host:     host,
		hostPort: net.JoinHostPort(host, port),
	}
	if u.User != nil {
		ep.username = u.User.Username()
		ep.password, _ = u.User.Password()
		ep.hasAuth = true
	}
	return ep, nil
}

// DialTarget establishes a TCP tunnel to targetHost:targetPort through the configured upstream proxy.
func (ep *EgressProxy) DialTarget(ctx context.Context, targetHost string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	d := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if ep.scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: d,
			Config:    &tls.Config{ServerName: ep.host, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", ep.hostPort)
	} else {
		conn, err = d.DialContext(ctx, "tcp", ep.hostPort)
	}
	if err != nil {
		return nil, fmt.Errorf("dial egress proxy %s: %w", ep.hostPort, err)
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	switch ep.scheme {
	case "http", "https":
		wrapped, err := ep.handshakeHTTPConnect(conn, targetHost, targetPort)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return wrapped, nil
	case "socks5", "socks5h":
		if err := ep.handshakeSOCKS5(conn, targetHost, targetPort); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported egress proxy scheme %q", ep.scheme)
	}
}

func (ep *EgressProxy) handshakeHTTPConnect(conn net.Conn, targetHost string, targetPort uint16) (net.Conn, error) {
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if ep.hasAuth {
		cred := base64.StdEncoding.EncodeToString([]byte(ep.username + ":" + ep.password))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, fmt.Errorf("egress proxy CONNECT write: %w", err)
	}
	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodConnect}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("egress proxy CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("egress proxy CONNECT %s rejected with HTTP %d", targetAddr, resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return protocol.NewBufferedConn(conn, br), nil
	}
	return conn, nil
}

func (ep *EgressProxy) handshakeSOCKS5(conn net.Conn, targetHost string, targetPort uint16) error {
	methods := []byte{0x00}
	if ep.hasAuth {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 method reply: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected version 0x%x", resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if !ep.hasAuth {
			return errors.New("socks5 proxy requires authentication")
		}
		if len(ep.username) > 255 || len(ep.password) > 255 {
			return errors.New("socks5 credentials exceed 255 bytes")
		}
		authReq := make([]byte, 0, 3+len(ep.username)+len(ep.password))
		authReq = append(authReq, 0x01, byte(len(ep.username)))
		authReq = append(authReq, ep.username...)
		authReq = append(authReq, byte(len(ep.password)))
		authReq = append(authReq, ep.password...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth reply: %w", err)
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 authentication failed")
		}
	default:
		return fmt.Errorf("socks5 no acceptable auth method (0x%x)", resp[1])
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) > 255 {
			return errors.New("socks5 target hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], targetPort)
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply: %w", err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed (rep=0x%x)", hdr[1])
	}
	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return fmt.Errorf("socks5 bind domain len: %w", err)
		}
		addrLen = int(ln[0])
	default:
		return fmt.Errorf("socks5 unknown bind atyp 0x%x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		return fmt.Errorf("socks5 bind addr drain: %w", err)
	}
	return nil
}
