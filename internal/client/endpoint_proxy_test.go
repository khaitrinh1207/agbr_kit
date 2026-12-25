// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const fixtureTarget = "agbr-target.invalid"
const fixtureProxy = "agbr-proxy.invalid"

// These are invented markers for local fixture assertions, never real keys.
const fixtureBearer = "fixture-bearer-isolated"
const fixtureProxyUser = "fixture-proxy-user"
const fixtureProxyPass = "fixture-proxy-password"

type fixtureCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
	pool *x509.CertPool
}

func testCA(t *testing.T, name string) fixtureCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	templ := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, templ, templ, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return fixtureCA{cert, key, der, pool}
}

func (ca fixtureCA) leaf(t *testing.T, name string, client bool) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	eku := x509.ExtKeyUsageServerAuth
	if client {
		eku = x509.ExtKeyUsageClientAuth
	}
	templ := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
	der, e := x509.CreateCertificate(rand.Reader, templ, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func fixtureProfile(t *testing.T, ca fixtureCA, endpoint string) *EffectiveProfile {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	leaf := ca.leaf(t, "fixture-workstation", true)
	key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &EffectiveProfile{Name: "fixture", Profile: Profile{Transport: TransportHTTPS, EndpointURL: endpoint, ConnectKey: fixtureBearer,
		TLSCAFile:     write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})),
		TLSClientCert: write("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
		TLSClientKey:  write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		AllowPorts:    []int{80, 443}}, AllowPorts: []int{80, 443}}
}

func loopbackListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func fixturePort(l net.Listener) string { _, p, _ := net.SplitHostPort(l.Addr().String()); return p }
func takeRecord[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("fixture server did not observe connection")
		var zero T
		return zero
	}
}

type gatewayRecord struct {
	header      http.Header
	path        string
	host        string
	clientCerts int
	err         error
}

func serveFixtureGateway(t *testing.T, ca fixtureCA, websocket bool) (net.Listener, <-chan gatewayRecord, *atomic.Int32) {
	t.Helper()
	l := loopbackListener(t)
	records := make(chan gatewayRecord, 1)
	var rules atomic.Int32
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, fixtureTarget, false)}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: ca.pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	go func() {
		raw, e := l.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		c := tls.Server(raw, cfg)
		if err := c.Handshake(); err != nil {
			records <- gatewayRecord{err: err}
			return
		}
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			records <- gatewayRecord{err: err}
			return
		}
		records <- gatewayRecord{header: req.Header.Clone(), path: req.URL.Path, host: req.Host, clientCerts: len(c.ConnectionState().PeerCertificates)}
		upgrade := protocol.TunnelUpgradeHeader
		extra := ""
		if websocket {
			upgrade = "websocket"
			extra = "Sec-WebSocket-Accept: " + protocol.ComputeWebSocketAccept(req.Header.Get("Sec-WebSocket-Key")) + "\r\n"
		}
		_, err = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s%s: fixture-tunnel\r\n%s: new-fixture-resume\r\n%s: %d\r\n\r\n",
			upgrade, extra, protocol.HeaderTunnelID, protocol.HeaderResumeToken, protocol.HeaderProtocolVersion, protocol.ProtocolVersion)
		if err != nil {
			return
		}
		_ = raw.SetDeadline(time.Time{})
		var stream net.Conn = protocol.NewBufferedConn(c, br)
		if websocket {
			stream = protocol.NewWSConn(stream, false)
		}
		mux, e := yamux.Server(stream, protocol.NewYamuxConfig(io.Discard))
		if e != nil {
			return
		}
		defer mux.Close()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPut && r.URL.Path == "/v1/vpn-rules":
				rules.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			case r.URL.Path == "/fixture-marker":
				_, _ = io.WriteString(w, "fixture-ok")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		_ = srv.Serve(mux)
	}()
	return l, records, &rules
}

type connectRecord struct {
	requestURI string
	method     string
	header     http.Header
	certs      int
	err        error
}

type proxyBehavior struct {
	response string // nonempty raw response means refusal/malformed; never dial target
	pause    bool
}

// Real TCP (and optionally TLS) proxy fixture. All forwarded connections are
// to the one fixture gateway passed by the test, never the external hostname.
func serveFixtureProxy(t *testing.T, cfg *tls.Config, target string, behavior proxyBehavior) (net.Listener, <-chan connectRecord, <-chan struct{}) {
	t.Helper()
	l := loopbackListener(t)
	records := make(chan connectRecord, 1)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		raw, e := l.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		var c net.Conn = raw
		certs := 0
		if cfg != nil {
			tc := tls.Server(raw, cfg)
			if err := tc.Handshake(); err != nil {
				records <- connectRecord{err: err}
				return
			}
			c = tc
			certs = len(tc.ConnectionState().PeerCertificates)
		}
		br := bufio.NewReader(c)
		q, e := http.ReadRequest(br)
		if e != nil {
			records <- connectRecord{err: e}
			return
		}
		records <- connectRecord{requestURI: q.RequestURI, method: q.Method, header: q.Header.Clone(), certs: certs}
		if behavior.pause {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if behavior.response != "" {
			_, _ = io.WriteString(c, behavior.response)
			_, _ = io.Copy(io.Discard, br)
			return
		}
		up, e := net.Dial("tcp", target)
		if e != nil {
			return
		}
		defer up.Close()
		if _, e = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); e != nil {
			return
		}
		_ = raw.SetDeadline(time.Time{})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
		_ = up.Close()
		_ = raw.Close()
		<-done
	}()
	return l, records, closed
}

func proxyURLFor(l net.Listener, secure bool) *url.URL {
	scheme := "http"
	if secure {
		scheme = "https"
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(fixtureProxy, fixturePort(l)), User: url.UserPassword(fixtureProxyUser, fixtureProxyPass)}
}

type dialTrace struct {
	mu           sync.Mutex
	destinations []string
}

func (d *dialTrace) dialFor(address, local string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d.mu.Lock()
		d.destinations = append(d.destinations, addr)
		d.mu.Unlock()
		if network != "tcp" || addr != address {
			return nil, errors.New("fixture rejected unexpected direct dial")
		}
		return (&net.Dialer{}).DialContext(ctx, network, local)
	}
}
func (d *dialTrace) only(t *testing.T, addr string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.destinations) != 1 || d.destinations[0] != addr {
		t.Fatalf("unexpected dial destinations %v", d.destinations)
	}
}

func TestProxyTunnelRealCONNECT(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		websocket, secureProxy, direct bool
	}{
		{"WSS-over-HTTP", true, false, false}, {"WSS-over-HTTPS", true, true, false},
		{"HTTPS-upgrade-over-HTTP", false, false, false}, {"direct-with-no-proxy", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetCA, proxyCA := testCA(t, "target-ca"), testCA(t, "proxy-ca")
			gate, grecord, rules := serveFixtureGateway(t, targetCA, tc.websocket)
			target := net.JoinHostPort(fixtureTarget, fixturePort(gate))
			scheme := "https"
			upPath := protocol.TunnelUpgradePath
			if tc.websocket {
				scheme = "wss"
				upPath = protocol.TunnelWSUpgradePath
			}
			prof := fixtureProfile(t, targetCA, scheme+"://"+target+"/edge")
			var pURL *url.URL
			var precord <-chan connectRecord
			var closed <-chan struct{}
			trace := &dialTrace{}
			dial := trace.dialFor(target, gate.Addr().String())
			expectedDial := target
			if !tc.direct {
				var cfg *tls.Config
				if tc.secureProxy {
					cfg = &tls.Config{Certificates: []tls.Certificate{proxyCA.leaf(t, fixtureProxy, false)}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
				}
				proxyLn, records, finished := serveFixtureProxy(t, cfg, gate.Addr().String(), proxyBehavior{})
				pURL = proxyURLFor(proxyLn, tc.secureProxy)
				precord = records
				closed = finished
				expectedDial = pURL.Host
				dial = trace.dialFor(expectedDial, proxyLn.Addr().String())
			}
			lookups := 0
			opts := DialOptions{Profile: prof, ResumeTunnelID: "fixture-prior-tunnel", ResumeToken: "fixture-prior-resume", YamuxLogOutput: io.Discard,
				endpointDial: &endpointDialOptions{resolver: func(r *http.Request) (*url.URL, error) {
					lookups++
					if r.URL.Scheme != "https" || r.URL.Host != target {
						t.Fatalf("proxy lookup not normalized: %v", r.URL)
					}
					return pURL, nil
				},
					dial: dial, roots: proxyCA.pool, timeout: 3 * time.Second}}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			tun, err := DialTunnel(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer tun.Close()
			if lookups != 1 {
				t.Fatalf("proxy resolved %d times", lookups)
			}
			trace.only(t, expectedDial)
			g := takeRecord(t, grecord)
			if g.err != nil {
				t.Fatal(g.err)
			}
			if g.path != "/edge"+upPath || g.host != target || g.header.Get("Authorization") != "Bearer "+fixtureBearer ||
				g.header.Get("Proxy-Authorization") != "" || g.clientCerts != 1 ||
				g.header.Get(protocol.HeaderTunnelID) != "fixture-prior-tunnel" || g.header.Get(protocol.HeaderResumeToken) != "fixture-prior-resume" {
				t.Fatal("target upgrade headers, TLS client identity or reconnect path incorrect")
			}
			if !tc.direct {
				p := takeRecord(t, precord)
				if p.err != nil {
					t.Fatal(p.err)
				}
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte(fixtureProxyUser+":"+fixtureProxyPass))
				if p.method != http.MethodConnect || p.requestURI != target || p.header.Get("Authorization") != "" ||
					p.header.Get("Proxy-Authorization") != want || p.header.Get(protocol.HeaderTunnelID) != "" || p.header.Get(protocol.HeaderResumeToken) != "" || p.certs != 0 {
					t.Fatal("CONNECT request transmitted target auth or client identity, or proxy authentication missing")
				}
			}
			if rules.Load() != 1 || tun.TunnelID != "fixture-tunnel" || tun.ResumeToken != "new-fixture-resume" {
				t.Fatalf("yamux initial VPN rules or response identity failed")
			}
			// Opening context must not own the established yamux socket.
			cancel()
			resp, err := tun.Client.Get("http://" + protocol.GatewayVirtualHost + "/fixture-marker")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || string(body) != "fixture-ok" {
				t.Fatal("yamux GET did not reach target")
			}
			_ = tun.Close()
			if closed != nil {
				takeRecord(t, closed)
			}
		})
	}
}

func TestProxyRejectionsDoNotFallbackOrLeak(t *testing.T) {
	const marker = "PRIVATE-PROXY-RESPONSE"
	for _, tc := range []struct {
		name, response, want string
		pause, cancel        bool
	}{
		{"refused", "HTTP/1.1 403 " + marker + "\r\nContent-Length: 0\r\n\r\n", "status 403", false, false},
		{"auth-required", "HTTP/1.1 407 " + marker + "\r\nProxy-Authenticate: Basic realm=" + marker + "\r\n\r\n", "status 407", false, false},
		{"redirect", "HTTP/1.1 302 " + marker + "\r\nLocation: https://" + marker + ".invalid/\r\n\r\n", "status 302", false, false},
		{"malformed", "not-http " + marker + "\r\n\r\n", "Invalid or incomplete", false, false},
		{"oversized", "HTTP/1.1 200 OK\r\nX-Long: " + strings.Repeat("x", maxProxyResponseHeaderBytes+1024) + "\r\n\r\n", "Invalid or incomplete", false, false},
		{"timeout", "", "deadline exceeded", true, false},
		{"target-tls-stalled", "HTTP/1.1 200 Connection established\r\n\r\n", "deadline exceeded", false, false},
		{"cancel", "", "context canceled", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, records, closed := serveFixtureProxy(t, nil, "", proxyBehavior{response: tc.response, pause: tc.pause})
			p := proxyURLFor(l, false)
			trace := &dialTrace{}
			dialOpts := &endpointDialOptions{resolver: func(*http.Request) (*url.URL, error) { return p, nil },
				dial: trace.dialFor(p.Host, l.Addr().String()), timeout: 220 * time.Millisecond}
			if tc.cancel {
				dialOpts.timeout = 3 * time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				c, e := dialHTTPTunnelEndpoint(ctx, endpointSpec{hostHeader: fixtureTarget}, fixtureTarget+":443",
					&tls.Config{ServerName: fixtureTarget, MinVersion: tls.VersionTLS12}, dialOpts)
				if c != nil {
					c.Close()
				}
				done <- e
			}()
			record := takeRecord(t, records)
			if record.err != nil {
				t.Fatal(record.err)
			}
			if record.header.Get("Authorization") != "" {
				t.Fatal("gateway auth before TLS")
			}
			if tc.cancel {
				cancel()
			}
			err := takeRecord(t, done)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s error; got %v", tc.want, err)
			}
			for _, secret := range []string{fixtureProxyPass, fixtureProxyUser, marker, fixtureBearer} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("proxy error leaked private data")
				}
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("proxy deadline/cancel not bounded")
			}
			trace.only(t, p.Host)
			takeRecord(t, closed)
		})
	}
}

func TestProxyTLSVerifiedSeparately(t *testing.T) {
	for _, which := range []string{"proxy-untrusted", "target-untrusted", "target-sni-mismatch"} {
		t.Run(which, func(t *testing.T) {
			targetCA, proxyCA := testCA(t, "target-ca"), testCA(t, "proxy-ca")
			gate, grecord, _ := serveFixtureGateway(t, targetCA, true)
			cfg := &tls.Config{Certificates: []tls.Certificate{proxyCA.leaf(t, fixtureProxy, false)}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
			ln, prec, closed := serveFixtureProxy(t, cfg, gate.Addr().String(), proxyBehavior{})
			p := proxyURLFor(ln, true)
			trace := &dialTrace{}
			targetName := fixtureTarget
			if which == "target-sni-mismatch" {
				targetName = "wrong-target.invalid"
			}
			targetAddr := net.JoinHostPort(targetName, fixturePort(gate))
			targetRoots, proxyRoots := targetCA.pool, proxyCA.pool
			if which == "proxy-untrusted" {
				proxyRoots = targetCA.pool
			}
			if which == "target-untrusted" {
				targetRoots = proxyCA.pool
			}
			leaf := targetCA.leaf(t, "fixture-workstation", true)
			conn, err := dialHTTPTunnelEndpoint(context.Background(), endpointSpec{hostHeader: targetAddr}, targetAddr,
				&tls.Config{ServerName: targetName, RootCAs: targetRoots, Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12},
				&endpointDialOptions{resolver: func(*http.Request) (*url.URL, error) { return p, nil }, dial: trace.dialFor(p.Host, ln.Addr().String()), roots: proxyRoots, timeout: 2 * time.Second})
			if conn != nil {
				conn.Close()
				t.Fatal("unverified TLS succeeded")
			}
			want := "Gateway TLS"
			if which == "proxy-untrusted" {
				want = "HTTPS proxy TLS"
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected %q failure; got %v", want, err)
			}
			trace.only(t, p.Host)
			pr := takeRecord(t, prec)
			if which == "proxy-untrusted" {
				if pr.err == nil {
					t.Fatal("proxy got CONNECT despite failed proxy TLS")
				}
			} else {
				if pr.err != nil || pr.certs != 0 || pr.header.Get("Authorization") != "" {
					t.Fatal("target identity leaked before TLS")
				}
				g := takeRecord(t, grecord)
				if g.err == nil {
					t.Fatal("gateway got HTTP request despite invalid TLS")
				}
			}
			takeRecord(t, closed)
		})
	}
}

func TestProxyResolverErrorAndUnsupportedProxyFailClosed(t *testing.T) {
	for _, p := range []*url.URL{nil, {Scheme: "socks5", Host: "proxy.invalid:1080"}, {Scheme: "https"}} {
		trace := &dialTrace{}
		opts := &endpointDialOptions{
			resolver: func(*http.Request) (*url.URL, error) {
				if p == nil {
					return nil, errors.New(fixtureProxyPass)
				}
				return p, nil
			},
			dial: trace.dialFor("no-dials-expected", "127.0.0.1:1"),
		}
		c, e := dialHTTPTunnelEndpoint(context.Background(), endpointSpec{hostHeader: fixtureTarget}, fixtureTarget+":443", &tls.Config{ServerName: fixtureTarget, MinVersion: tls.VersionTLS12}, opts)
		if c != nil || e == nil || strings.Contains(e.Error(), fixtureProxyPass) || len(trace.destinations) != 0 {
			t.Fatal("resolver failure dialed network or leaked proxy data")
		}
	}
	// A plaintext endpoint must not be sent through a proxy even if a
	// privately injected resolver chooses one; no destination is opened.
	trace := &dialTrace{}
	_, err := dialHTTPTunnelEndpoint(context.Background(), endpointSpec{hostHeader: "localhost:1234"}, "localhost:1234", nil,
		&endpointDialOptions{resolver: func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: "proxy.invalid:80"}, nil },
			dial: trace.dialFor("no-dials", "127.0.0.1:1")})
	if err == nil || len(trace.destinations) != 0 {
		t.Fatal("plaintext proxy allowed")
	}
}

// ProxyFromEnvironment caches the environment per Go process. This helper
// runs in a new child with test-only values and never dials any address.
func TestProxyEnvironmentSelectionHelper(t *testing.T) {
	if os.Getenv("AGBR_FIXTURE_PROXY_SELECTION") != "1" {
		return
	}
	host := os.Getenv("AGBR_FIXTURE_HOST")
	var targetTLS *tls.Config = &tls.Config{ServerName: fixtureTarget, MinVersion: tls.VersionTLS12}
	port := "443"
	if os.Getenv("AGBR_FIXTURE_SCHEME") == "http" {
		targetTLS = nil
		port = "80"
	}
	targetAddr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		targetAddr = net.JoinHostPort(host, port)
	}
	want := os.Getenv("AGBR_FIXTURE_EXPECT")
	if want == "" {
		want = targetAddr
	}
	var dialed []string
	conn, err := dialHTTPTunnelEndpoint(context.Background(), endpointSpec{hostHeader: host, useWS: true}, targetAddr,
		targetTLS, &endpointDialOptions{
			dial: func(_ context.Context, network, address string) (net.Conn, error) {
				dialed = append(dialed, address)
				return nil, errors.New("fixture prevents network dial")
			},
		})
	if want == "REJECT" {
		if conn != nil || err == nil || len(dialed) != 0 {
			t.Fatalf("invalid selected proxy should fail without any dial; observed %v", dialed)
		}
		for _, forbidden := range []string{fixtureProxyPass, fixtureProxyUser, "%zz", "PRIVATE-ENV-URL"} {
			if strings.Contains(err.Error(), forbidden) {
				t.Fatal("proxy environment error leaked configured URL or userinfo")
			}
		}
		if err.Error() != "Invalid HTTP(S) proxy configuration" && err.Error() != "Unsupported proxy scheme (expected HTTP or HTTPS)" {
			t.Fatal("unexpected sanitized proxy error")
		}
		return
	}
	if conn != nil || err == nil || len(dialed) != 1 || dialed[0] != want {
		t.Fatalf("default resolver selected wrong address: %v", dialed)
	}
}

func TestProxyEnvironmentSelection(t *testing.T) {
	const valid = "http://fixture-proxy.invalid:3128"
	const wantProxy = "fixture-proxy.invalid:3128"
	const malformed = "http://%zz"
	for _, tc := range []struct {
		name, host, upper, lower, noProxy, lowerNoProxy, want string
	}{
		{"https-proxy", fixtureTarget, valid, "", "", "", wantProxy},
		{"no-proxy-host", fixtureTarget, valid, "", fixtureTarget, "", ""},
		{"no-proxy-port", fixtureTarget + ":8443", valid, "", fixtureTarget + ":8443", "", ""},
		{"loopback-exempt", "127.0.0.1:443", valid, "", "", "", ""},
		{"bracketed-ipv6-proxy", fixtureTarget, "http://[::1]:3128", "", "", "", "[::1]:3128"},
		{"bare-proxy-host-port", fixtureTarget, "fixture-proxy.invalid:3128", "", "", "", wantProxy},
		{"bare-proxy-host-default-port", fixtureTarget, "fixture-proxy.invalid", "", "", "", "fixture-proxy.invalid:80"},
		{"lowercase-selected", fixtureTarget, "", valid, "", "", wantProxy},
		{"uppercase-preferred", fixtureTarget, valid, malformed, "", "", wantProxy},
		{"lowercase-no-proxy", fixtureTarget, valid, "", "", fixtureTarget, ""},
		{"valid-proxy-no-proxy-all", fixtureTarget, valid, "", "*", "", ""},
		{"malformed-uppercase", fixtureTarget, malformed, "", "", "", "REJECT"},
		{"malformed-lowercase", fixtureTarget, "", malformed, "", "", "REJECT"},
		{"invalid-upper-not-replaced-by-valid-lower", fixtureTarget, malformed, valid, "", "", "REJECT"},
		{"malformed-even-no-proxy-all", fixtureTarget, malformed, "", "*", "", "REJECT"},
		{"unsupported-even-no-proxy-all", fixtureTarget, "socks5://fixture-proxy.invalid:1080", "", "*", "", "REJECT"},
		{"empty-explicit-host", fixtureTarget, "http://", "", "", "", "REJECT"},
		{"invalid-port", fixtureTarget, "http://fixture-proxy.invalid:99999", "", "", "", "REJECT"},
		{"dangling-port", fixtureTarget, "http://fixture-proxy.invalid:", "", "", "", "REJECT"},
		{"invalid-bracketed-host", fixtureTarget, "http://[not-an-ipv6]:3128", "", "*", "", "REJECT"},
		{"unbracketed-ipv6", fixtureTarget, "http://::1", "", "*", "", "REJECT"},
		{"userinfo-redacted", fixtureTarget, "http://" + fixtureProxyUser + ":" + fixtureProxyPass + "@%zz/PRIVATE-ENV-URL", "", "", "", "REJECT"},
		{"not-selected-http-proxy-ignored", fixtureTarget, "", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestProxyEnvironmentSelectionHelper$")
			for _, e := range os.Environ() {
				name := strings.ToUpper(strings.SplitN(e, "=", 2)[0])
				switch name {
				case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUEST_METHOD", "AGBR_FIXTURE_PROXY_SELECTION", "AGBR_FIXTURE_HOST", "AGBR_FIXTURE_EXPECT", "AGBR_FIXTURE_SCHEME":
				default:
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "AGBR_FIXTURE_PROXY_SELECTION=1",
				"HTTPS_PROXY="+tc.upper, "https_proxy="+tc.lower,
				"HTTP_PROXY=http://%zz", "NO_PROXY="+tc.noProxy, "no_proxy="+tc.lowerNoProxy,
				"AGBR_FIXTURE_HOST="+tc.host, "AGBR_FIXTURE_EXPECT="+tc.want)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("env resolver child failed: %v (%s)", err, out)
			}
		})
	}
}

func TestProxyMalformedHTTPEnvFailsClosed(t *testing.T) {
	// ws:// and http:// are local-only, but must not interpret a malformed HTTP
	// proxy as permission for a direct dial. Check the actual default helper.
	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyEnvironmentSelectionHelper$")
	for _, e := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(e, "=", 2)[0])
		switch name {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUEST_METHOD", "AGBR_FIXTURE_PROXY_SELECTION", "AGBR_FIXTURE_HOST", "AGBR_FIXTURE_EXPECT", "AGBR_FIXTURE_SCHEME":
		default:
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "AGBR_FIXTURE_PROXY_SELECTION=1", "AGBR_FIXTURE_SCHEME=http",
		"AGBR_FIXTURE_HOST=127.0.0.1:8080", "AGBR_FIXTURE_EXPECT=REJECT",
		"HTTP_PROXY=http://%zz", "NO_PROXY=*")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("HTTP env resolver child failed: %v (%s)", err, out)
	}
}

func TestProxyOuterTunnelErrorRedacted(t *testing.T) {
	ca := testCA(t, "fixture-ca")
	ln, _, closed := serveFixtureProxy(t, nil, "", proxyBehavior{
		response: "HTTP/1.1 407 hostile fixture-proxy-password fixture-bearer-isolated\r\nContent-Length: 99999\r\n\r\n",
	})
	p := proxyURLFor(ln, false)
	trace := &dialTrace{}
	prof := fixtureProfile(t, ca, "wss://"+fixtureTarget)
	tun, err := DialTunnel(context.Background(), DialOptions{Profile: prof, YamuxLogOutput: io.Discard,
		endpointDial: &endpointDialOptions{resolver: func(*http.Request) (*url.URL, error) { return p, nil },
			dial: trace.dialFor(p.Host, ln.Addr().String()), timeout: time.Second}})
	if tun != nil || err == nil || !strings.Contains(err.Error(), "status 407") {
		t.Fatal("outer tunnel did not report proxy refusal")
	}
	for _, secret := range []string{fixtureProxyPass, fixtureProxyUser, fixtureBearer} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("outer transport error leaked proxy or target authentication")
		}
	}
	trace.only(t, p.Host)
	takeRecord(t, closed)
}
