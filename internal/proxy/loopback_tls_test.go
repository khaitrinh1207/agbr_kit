// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

func TestLoopbackCANameConstraintsAndHostSegregation(t *testing.T) {
	t.Parallel()

	ca, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatalf("NewLoopbackCA: %v", err)
	}
	block, _ := pem.Decode(ca.CertPEM())
	if block == nil {
		t.Fatal("expected valid PEM block from LoopbackCA.CertPEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	if !caCert.IsCA || !caCert.MaxPathLenZero || !caCert.PermittedDNSDomainsCritical {
		t.Fatalf("unexpected CA flags: isCA=%v maxPathLenZero=%v ncCritical=%v",
			caCert.IsCA, caCert.MaxPathLenZero, caCert.PermittedDNSDomainsCritical)
	}
	if len(caCert.PermittedDNSDomains) != 1 || caCert.PermittedDNSDomains[0] != "localhost" {
		t.Fatalf("unexpected PermittedDNSDomains: %v", caCert.PermittedDNSDomains)
	}
	if len(caCert.PermittedIPRanges) != 2 {
		t.Fatalf("expected 2 PermittedIPRanges, got %v", caCert.PermittedIPRanges)
	}

	// Refuse non-loopback hosts unconditionally.
	for _, bad := range []string{"example.com", "1.1.1.1", "10.0.0.1", "evil.localhost.com"} {
		if _, err := ca.LeafCertificate(bad); err == nil {
			t.Fatalf("expected LoopbackCA to refuse non-loopback host %q", bad)
		}
	}

	// Host-segregated SANs prevent HTTP/2 connection coalescing across loopback host classes.
	ip4Leaf, err := ca.LeafCertificate("127.0.0.1")
	if err != nil {
		t.Fatalf("leaf 127.0.0.1: %v", err)
	}
	if len(ip4Leaf.Leaf.DNSNames) != 0 || len(ip4Leaf.Leaf.IPAddresses) != 1 || ip4Leaf.Leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("unexpected 127.0.0.1 SANs: dns=%v ip=%v", ip4Leaf.Leaf.DNSNames, ip4Leaf.Leaf.IPAddresses)
	}

	ip6Leaf, err := ca.LeafCertificate("::1")
	if err != nil {
		t.Fatalf("leaf ::1: %v", err)
	}
	if len(ip6Leaf.Leaf.DNSNames) != 0 || len(ip6Leaf.Leaf.IPAddresses) != 1 || ip6Leaf.Leaf.IPAddresses[0].String() != "::1" {
		t.Fatalf("unexpected ::1 SANs: dns=%v ip=%v", ip6Leaf.Leaf.DNSNames, ip6Leaf.Leaf.IPAddresses)
	}

	localLeaf, err := ca.LeafCertificate("localhost")
	if err != nil {
		t.Fatalf("leaf localhost: %v", err)
	}
	if len(localLeaf.Leaf.IPAddresses) != 0 || len(localLeaf.Leaf.DNSNames) != 1 || localLeaf.Leaf.DNSNames[0] != "localhost" {
		t.Fatalf("unexpected localhost SANs: dns=%v ip=%v", localLeaf.Leaf.DNSNames, localLeaf.Leaf.IPAddresses)
	}

	subLeaf, err := ca.LeafCertificate("app.localhost")
	if err != nil {
		t.Fatalf("leaf app.localhost: %v", err)
	}
	if len(subLeaf.Leaf.IPAddresses) != 0 || len(subLeaf.Leaf.DNSNames) != 1 || subLeaf.Leaf.DNSNames[0] != "*.localhost" {
		t.Fatalf("unexpected single-label *.localhost SANs: dns=%v ip=%v", subLeaf.Leaf.DNSNames, subLeaf.Leaf.IPAddresses)
	}

	// Verify bounded multi-label cache does not error across >32 unique names.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertPEM())
	for i := 0; i < 40; i++ {
		host := fmt.Sprintf("sub%d.deep.localhost", i)
		leaf, err := ca.LeafCertificate(host)
		if err != nil {
			t.Fatalf("multi-label leaf %s: %v", host, err)
		}
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Fatalf("verify multi-label leaf %s: %v", host, err)
		}
		if leaf.Leaf.NotAfter.After(caCert.NotAfter) {
			t.Fatalf("leaf %s NotAfter (%v) exceeded CA NotAfter (%v)", host, leaf.Leaf.NotAfter, caCert.NotAfter)
		}
	}
}

func makeIndependentLocalDaemonCert(t *testing.T, withSAN bool) (caPEM []byte, srvCert tls.Certificate, leafParsed *x509.Certificate) {
	t.Helper()
	if withSAN {
		caKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Test Local Daemon Root CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		caCert, _ := x509.ParseCertificate(caDER)
		caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

		leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  false,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
			DNSNames:              []string{"localhost"},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leafParsed, _ = x509.ParseCertificate(leafDER)
		srvCert = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafParsed}
		return caPEM, srvCert, leafParsed
	}

	// Legacy self-signed CA:FALSE leaf with no SAN.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Legacy Local Daemon"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafParsed, _ = x509.ParseCertificate(leafDER)
	srvCert = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafParsed}
	return nil, srvCert, leafParsed
}

func startLocalHTTPSServer(t *testing.T, cert tls.Certificate, body string) (int, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func startLocalPlainHTTPServer(t *testing.T, body string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func TestSplitProxyLoopbackSplitTLSAndPlainFallback(t *testing.T) {
	t.Parallel()

	// 1. Start three local services: CA-signed HTTPS, legacy no-SAN HTTPS, and plain HTTP/WS.
	caPEM, caSrvCert, _ := makeIndependentLocalDaemonCert(t, true)
	caFile := filepath.Join(t.TempDir(), "local-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPort, stopCA := startLocalHTTPSServer(t, caSrvCert, "LOCAL_TLS_CA_OK")
	defer stopCA()

	_, legacySrvCert, legacyLeaf := makeIndependentLocalDaemonCert(t, false)
	legacyPin := proxy.FormatSPKIPin(legacyLeaf)
	legacyPort, stopLegacy := startLocalHTTPSServer(t, legacySrvCert, "LEGACY_SPKI_OK")
	defer stopLegacy()

	_, insecureSrvCert, _ := makeIndependentLocalDaemonCert(t, false)
	insecurePort, stopInsecure := startLocalHTTPSServer(t, insecureSrvCert, "INSECURE_OPTIN_OK")
	defer stopInsecure()

	plainPort, stopPlain := startLocalPlainHTTPServer(t, "PLAIN_LOOPBACK_OK")
	defer stopPlain()

	// 2. Wire LoopbackCA + SplitProxy + yamux + ModeBDialer.
	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatalf("NewLoopbackCA: %v", err)
	}
	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{
		LoopbackCA: loopbackCA,
	})
	proxyTS := httptest.NewServer(sp)
	defer proxyTS.Close()

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	yamuxClient, err := yamux.Client(cRaw, protocol.NewYamuxConfig(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	defer yamuxClient.Close()
	yamuxServer, err := yamux.Server(sRaw, protocol.NewYamuxConfig(io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	defer yamuxServer.Close()

	var logBuf bytes.Buffer
	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy: proxy.ModeBPolicy{
			LocalPorts: []int{caPort, legacyPort, insecurePort, plainPort},
		},
		LocalTLS: proxy.LocalTLSConfig{
			CACertFiles:   []string{caFile},
			PinnedSPKIs:   []string{legacyPin},
			InsecurePorts: []int{insecurePort},
			LogOutput:     &logBuf,
		},
	})
	if err != nil {
		t.Fatalf("NewModeBDialer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			st, err := yamuxClient.Accept()
			if err != nil {
				return
			}
			go dialer.HandleStream(ctx, st)
		}
	}()

	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-tls",
		TunnelSecret: "sec-tls",
		Opener:       yamuxServer,
		LocalPorts:   []int{caPort, legacyPort, insecurePort, plainPort},
		LoopbackTLS:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if !sp.HasLocalPorts("tun-tls") {
		t.Fatal("expected HasLocalPorts(tun-tls) == true")
	}

	proxyAddr := strings.TrimPrefix(proxyTS.URL, "http://")
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("tun-tls:sec-tls"))
	loopbackRoots := x509.NewCertPool()
	loopbackRoots.AppendCertsFromPEM(loopbackCA.CertPEM())

	connectThroughProxy := func(authority string) (net.Conn, *bufio.Reader, int) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", authority, authority, authHeader)
		if _, err := io.WriteString(conn, reqStr); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return conn, br, resp.StatusCode
	}

	// Case 1: HTTPS via 127.0.0.1 verified by LoopbackCA on browser side + --local-ca on workstation side.
	for _, tc := range []struct {
		name string
		host string
		port int
		want string
	}{
		{"127.0.0.1 with --local-ca", "127.0.0.1", caPort, "LOCAL_TLS_CA_OK"},
		{"localhost with --local-ca", "localhost", caPort, "LOCAL_TLS_CA_OK"},
		{"legacy CA:FALSE no-SAN with --local-tls-spki", "127.0.0.1", legacyPort, "LEGACY_SPKI_OK"},
		{"opt-in --local-tls-insecure-ports", "127.0.0.1", insecurePort, "INSECURE_OPTIN_OK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := fmt.Sprintf("%s:%d", tc.host, tc.port)
			raw, br, status := connectThroughProxy(authority)
			defer raw.Close()
			if status != http.StatusOK {
				t.Fatalf("CONNECT %s status=%d, want 200", authority, status)
			}
			tlsConn := tls.Client(protocol.NewBufferedConn(raw, br), &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    loopbackRoots,
				ServerName: tc.host,
				NextProtos: []string{"http/1.1"},
			})
			if err := tlsConn.Handshake(); err != nil {
				t.Fatalf("browser-side TLS handshake failed for %s: %v", tc.name, err)
			}
			defer tlsConn.Close()
			if _, err := fmt.Fprintf(tlsConn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", authority); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != tc.want {
				t.Fatalf("got body %q, want %q", string(body), tc.want)
			}
		})
	}

	// Case 2: Plain HTTP/ws:// over CONNECT through the exact same Split-TLS proxy replays peeked bytes cleanly.
	t.Run("plain non-TLS fallback over CONNECT", func(t *testing.T) {
		authority := fmt.Sprintf("127.0.0.1:%d", plainPort)
		raw, br, status := connectThroughProxy(authority)
		defer raw.Close()
		if status != http.StatusOK {
			t.Fatalf("CONNECT %s status=%d, want 200", authority, status)
		}
		if _, err := fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", authority); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "PLAIN_LOOPBACK_OK" {
			t.Fatalf("got plain body %q, want PLAIN_LOOPBACK_OK", string(body))
		}
	})

	// Case 3: Unlisted loopback port returns 403 BEFORE 200 Connection Established.
	t.Run("unlisted port fails closed with 403", func(t *testing.T) {
		raw, _, status := connectThroughProxy("127.0.0.1:59999")
		defer raw.Close()
		if status != http.StatusForbidden {
			t.Fatalf("expected 403 for unlisted loopback port, got %d", status)
		}
	})

	// Case 4: ModeBDialer rejects TLS flag on non-loopback host.
	t.Run("non-loopback TLS request rejected by ModeBDialer", func(t *testing.T) {
		cEnd, dEnd := net.Pipe()
		defer cEnd.Close()
		go dialer.HandleStream(ctx, dEnd)
		if err := protocol.WriteModeBDialRequest(cEnd, protocol.ModeBDialRequest{
			Host: "staging.internal.corp",
			Port: 443,
			TLS:  true,
		}); err != nil {
			t.Fatal(err)
		}
		ack, err := protocol.ReadModeBDialAck(cEnd)
		if err != nil {
			t.Fatal(err)
		}
		if ack.OK || ack.Error == nil {
			t.Fatalf("expected non-loopback TLS dial to be rejected, got %+v", ack)
		}
	})

	// Case 5: Untrusted self-signed cert fails verification and logs SPKI remediation pin.
	t.Run("untrusted local cert fails closed with SPKI diagnostic", func(t *testing.T) {
		_, untrustedCert, untrustedLeaf := makeIndependentLocalDaemonCert(t, false)
		untrustedPort, stopUntrusted := startLocalHTTPSServer(t, untrustedCert, "SHOULD_NOT_REACH")
		defer stopUntrusted()

		var errLog bytes.Buffer
		strictDialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
			Policy:   proxy.ModeBPolicy{LocalPorts: []int{untrustedPort}},
			LocalTLS: proxy.LocalTLSConfig{LogOutput: &errLog},
		})
		if err != nil {
			t.Fatal(err)
		}
		cEnd, dEnd := net.Pipe()
		defer cEnd.Close()
		go strictDialer.HandleStream(ctx, dEnd)
		if err := protocol.WriteModeBDialRequest(cEnd, protocol.ModeBDialRequest{
			Host: "127.0.0.1",
			Port: untrustedPort,
			TLS:  true,
		}); err != nil {
			t.Fatal(err)
		}
		ack, err := protocol.ReadModeBDialAck(cEnd)
		if err != nil {
			t.Fatal(err)
		}
		wantPin := proxy.FormatSPKIPin(untrustedLeaf)
		if ack.OK || ack.Error == nil || !strings.Contains(ack.Error.Remediation, wantPin) {
			t.Fatalf("expected TLS rejection citing pin %s, got ack=%+v", wantPin, ack)
		}
		if !strings.Contains(errLog.String(), wantPin) {
			t.Fatalf("expected stderr diagnostic citing pin %s, got %q", wantPin, errLog.String())
		}
	})
}

type fakeAckNoTLSOpener struct {
	t *testing.T
}

func (f fakeAckNoTLSOpener) Open() (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		req, err := protocol.ReadModeBDialRequest(b)
		if err != nil {
			return
		}
		if req.TLS {
			// Deliberately omit TLS:true to verify SplitProxy fails closed.
			_ = protocol.WriteModeBDialAck(b, protocol.ModeBDialAck{OK: true, TLS: false})
		}
	}()
	return a, nil
}

func TestSplitProxyFailsClosedWhenClientAckOmitsTLS(t *testing.T) {
	t.Parallel()

	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}
	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{LoopbackCA: loopbackCA})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-stale",
		TunnelSecret: "sec-stale",
		Opener:       fakeAckNoTLSOpener{t: t},
		LocalPorts:   []int{8443},
		LoopbackTLS:  true,
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(sp)
	defer ts.Close()

	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("tun-stale:sec-stale"))
	_, _ = fmt.Fprintf(conn, "CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nProxy-Authorization: %s\r\n\r\n", authHeader)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%v err=%v", resp, err)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(loopbackCA.CertPEM())
	tlsConn := tls.Client(protocol.NewBufferedConn(conn, br), &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "127.0.0.1",
	})
	if err := tlsConn.Handshake(); err == nil {
		_ = tlsConn.Close()
		t.Fatal("expected TLS handshake to fail closed when client ack omitted tls=true")
	}
}

func TestIsLoopbackHostRejectsMalformedLabels(t *testing.T) {
	t.Parallel()

	ca, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}

	valid := []string{
		"localhost",
		"LOCALHOST.",
		"127.0.0.1",
		"::1",
		"[::1]",
		"app.localhost",
		"sub.app.localhost",
		"my-app1.localhost.",
	}
	for _, host := range valid {
		if !proxy.IsLoopbackHost(host) {
			t.Errorf("expected IsLoopbackHost(%q) == true", host)
		}
		if _, err := ca.LeafCertificate(host); err != nil {
			t.Errorf("expected LeafCertificate(%q) to succeed, got %v", host, err)
		}
	}

	invalid := []string{
		"",
		" localhost",
		"localhost ",
		" 127.0.0.1",
		"localhost\u00a0",
		"[localhost]",
		"[127.0.0.1]",
		"[app.localhost]",
		"[::1",
		"::1]",
		"[::1].",
		"127.0.0.1.",
		"::1.",
		"localhost..",
		"app.localhost..",
		".localhost",
		"*.localhost",
		"a..localhost",
		"-bad.localhost",
		"bad-.localhost",
		"foo\x00.localhost",
		"app.localhost\n",
		"foo_bar.localhost",
		"foo bar.localhost",
		strings.Repeat("a", 64) + ".localhost",
		strings.Repeat("a.", 125) + "localhost", // > 253 chars
		"example.com",
		"localhost.example.com",
	}
	for _, host := range invalid {
		if proxy.IsLoopbackHost(host) {
			t.Errorf("expected IsLoopbackHost(%q) == false", host)
		}
		if _, err := ca.LeafCertificate(host); err == nil {
			t.Errorf("expected LeafCertificate(%q) to fail", host)
		}
	}
}

type countingOpener struct {
	opens atomic.Int32
}

func (c *countingOpener) Open() (net.Conn, error) {
	c.opens.Add(1)
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func TestLoopbackTLSSNIMismatchRejected(t *testing.T) {
	t.Parallel()

	caPEM, caSrvCert, _ := makeIndependentLocalDaemonCert(t, true)
	caFile := filepath.Join(t.TempDir(), "local-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPort, stopCA := startLocalHTTPSServer(t, caSrvCert, "OK")
	defer stopCA()

	// 1. SplitProxy rejects CONNECT authority vs SNI mismatch before ever opening a Mode B stream.
	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}
	opener := &countingOpener{}
	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{LoopbackCA: loopbackCA})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-sni",
		TunnelSecret: "sec-sni",
		Opener:       opener,
		LocalPorts:   []int{caPort},
		LoopbackTLS:  true,
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(sp)
	defer ts.Close()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(loopbackCA.CertPEM())
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("tun-sni:sec-sni"))

	for _, tc := range []struct {
		authority string
		sni       string
	}{
		{fmt.Sprintf("localhost:%d", caPort), "evil.example.com"},
		{fmt.Sprintf("localhost:%d", caPort), "other.localhost"},
		{fmt.Sprintf("127.0.0.1:%d", caPort), "localhost"},
		{fmt.Sprintf("localhost:%d", caPort), "[]"},
		{fmt.Sprintf("localhost:%d", caPort), "[.]"},
		{fmt.Sprintf("localhost:%d", caPort), "[localhost]"},
	} {
		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", tc.authority, tc.authority, authHeader)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			t.Fatalf("CONNECT %s failed: resp=%v err=%v", tc.authority, resp, err)
		}
		tlsConn := tls.Client(protocol.NewBufferedConn(conn, br), &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: tc.sni,
		})
		if err := tlsConn.Handshake(); err == nil {
			_ = tlsConn.Close()
			t.Fatalf("expected SplitProxy to reject SNI %q for CONNECT %s", tc.sni, tc.authority)
		}
		_ = conn.Close()
	}
	if opener.opens.Load() != 0 {
		t.Fatalf("expected 0 Mode B opens on SNI mismatch, got %d", opener.opens.Load())
	}

	// 2. ModeBDialer independently rejects SNI mismatch with CodeModeBDialFailed.
	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy:   proxy.ModeBPolicy{LocalPorts: []int{caPort}},
		LocalTLS: proxy.LocalTLSConfig{CACertFiles: []string{caFile}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, badSNI := range []string{"evil.example.com", "other.localhost", ".", "[]", "[.]", "[localhost]", "localhost.."} {
		cEnd, dEnd := net.Pipe()
		go dialer.HandleStream(context.Background(), dEnd)
		if err := protocol.WriteModeBDialRequest(cEnd, protocol.ModeBDialRequest{
			Host:       "localhost",
			Port:       caPort,
			TLS:        true,
			ServerName: badSNI,
		}); err != nil {
			_ = cEnd.Close()
			t.Fatal(err)
		}
		ack, err := protocol.ReadModeBDialAck(cEnd)
		_ = cEnd.Close()
		if err != nil {
			t.Fatal(err)
		}
		if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeModeBDialFailed {
			t.Fatalf("expected CodeModeBDialFailed for SNI %q, got %+v", badSNI, ack)
		}
	}
}

func TestSplitProxyPeekOneByteEOFFailsClosed(t *testing.T) {
	t.Parallel()

	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}
	opener := &countingOpener{}
	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{
		LoopbackCA:          loopbackCA,
		LoopbackPeekTimeout: 80 * time.Millisecond,
	})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-peek",
		TunnelSecret: "sec-peek",
		Opener:       opener,
		LocalPorts:   []int{8443},
		LoopbackTLS:  true,
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(sp)
	defer ts.Close()

	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("tun-peek:sec-peek"))
	for _, mode := range []string{"eof", "timeout"} {
		t.Run("1-byte-"+mode, func(t *testing.T) {
			rawConn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer rawConn.Close()
			_, _ = fmt.Fprintf(rawConn, "CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nProxy-Authorization: %s\r\n\r\n", authHeader)
			br := bufio.NewReader(rawConn)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
			}
			if _, err := rawConn.Write([]byte{0x16}); err != nil {
				t.Fatal(err)
			}
			if mode == "eof" {
				if tcpConn, ok := rawConn.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				}
			}
			_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var tmp [16]byte
			if n, err := br.Read(tmp[:]); err == nil || n != 0 {
				t.Fatalf("expected proxy to close connection on 1-byte %s, got n=%d err=%v", mode, n, err)
			}
		})
	}
	if opener.opens.Load() != 0 {
		t.Fatalf("expected 0 upstream dials on 1-byte peek failure, got %d", opener.opens.Load())
	}
}

func TestModeBDialerConcurrentTLSFailureLogRace(t *testing.T) {
	t.Parallel()

	_, untrustedCert, _ := makeIndependentLocalDaemonCert(t, false)
	port, stop := startLocalHTTPSServer(t, untrustedCert, "NO")
	defer stop()

	var logBuf bytes.Buffer
	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy:   proxy.ModeBPolicy{LocalPorts: []int{port}},
		LocalTLS: proxy.LocalTLSConfig{LogOutput: &logBuf},
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			cEnd, dEnd := net.Pipe()
			defer cEnd.Close()
			go dialer.HandleStream(context.Background(), dEnd)
			if err := protocol.WriteModeBDialRequest(cEnd, protocol.ModeBDialRequest{
				Host: "127.0.0.1",
				Port: port,
				TLS:  true,
			}); err != nil {
				return
			}
			ack, err := protocol.ReadModeBDialAck(cEnd)
			if err != nil || ack.OK {
				t.Errorf("expected TLS verification rejection, got ack=%+v err=%v", ack, err)
			}
		}()
	}
	wg.Wait()
	if strings.Count(logBuf.String(), "local TLS verification failed") != workers {
		t.Fatalf("expected %d diagnostic log lines, got %d", workers, strings.Count(logBuf.String(), "local TLS verification failed"))
	}
}

func TestParseSPKIPinCaseInsensitivePrefixAndEmptyCACertFiles(t *testing.T) {
	t.Parallel()

	_, untrustedCert, leaf := makeIndependentLocalDaemonCert(t, false)
	canonical := proxy.FormatSPKIPin(leaf)
	b64Part := strings.TrimPrefix(canonical, "sha256/")

	want, err := proxy.ParseSPKIPin(canonical)
	if err != nil {
		t.Fatalf("ParseSPKIPin canonical: %v", err)
	}
	for _, variant := range []string{"SHA256/" + b64Part, "Sha256/" + b64Part} {
		got, err := proxy.ParseSPKIPin(variant)
		if err != nil {
			t.Fatalf("ParseSPKIPin(%q): %v", variant, err)
		}
		if got != want {
			t.Fatalf("ParseSPKIPin(%q) digest mismatch", variant)
		}
	}

	// Blank-only CACertFiles must not install an empty customRootPool.
	port, stop := startLocalHTTPSServer(t, untrustedCert, "NO")
	defer stop()

	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy:   proxy.ModeBPolicy{LocalPorts: []int{port}},
		LocalTLS: proxy.LocalTLSConfig{CACertFiles: []string{"", "   "}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cEnd, dEnd := net.Pipe()
	defer cEnd.Close()
	go dialer.HandleStream(context.Background(), dEnd)
	if err := protocol.WriteModeBDialRequest(cEnd, protocol.ModeBDialRequest{
		Host: "127.0.0.1",
		Port: port,
		TLS:  true,
	}); err != nil {
		t.Fatal(err)
	}
	ack, err := protocol.ReadModeBDialAck(cEnd)
	if err != nil {
		t.Fatal(err)
	}
	if ack.OK || ack.Error == nil {
		t.Fatalf("expected verification error, got %+v", ack)
	}
	if strings.Contains(ack.Error.Message, "custom --local-ca") {
		t.Fatalf("expected nil customRootPool for blank CACertFiles, got error: %s", ack.Error.Message)
	}
}
