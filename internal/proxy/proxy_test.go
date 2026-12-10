// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

type staticResolver struct {
	records map[string][]netip.Addr
}

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ips, ok := r.records[proxy.NormalizeHost(host)]
	if !ok {
		return nil, errors.New("NXDOMAIN")
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out, nil
}

func TestValidateDomainPatternAndMatching(t *testing.T) {
	t.Parallel()

	valid := map[string]string{
		"Staging.Internal.Corp.": "staging.internal.corp",
		"*.Internal.Corp":        "*.internal.corp",
		"api-1.dev.example":      "api-1.dev.example",
	}
	for in, want := range valid {
		got, err := proxy.ValidateDomainPattern(in)
		if err != nil || got != want {
			t.Fatalf("ValidateDomainPattern(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	invalid := []string{
		"",
		"*",
		"*.com",
		"*.local",
		"a.*.corp.example",
		"10.20.0.1",
		"staging.corp:443",
		"https://staging.corp",
		"-bad.corp.example",
	}
	for _, in := range invalid {
		if _, err := proxy.ValidateDomainPattern(in); err == nil {
			t.Errorf("ValidateDomainPattern(%q) succeeded, expected error", in)
		}
	}

	patterns := []string{"staging.internal.corp", "*.apps.corp"}
	if !proxy.MatchDomain("STAGING.internal.corp.", patterns) {
		t.Fatal("expected exact match")
	}
	if !proxy.MatchDomain("a.apps.corp", patterns) || !proxy.MatchDomain("x.y.apps.corp", patterns) {
		t.Fatal("expected wildcard subdomain match")
	}
	if proxy.MatchDomain("apps.corp", patterns) {
		t.Fatal("wildcard *.apps.corp must not match bare apps.corp")
	}
	if proxy.MatchDomain("evilapps.corp", patterns) {
		t.Fatal("wildcard *.apps.corp must not match suffix without dot boundary")
	}
}

func TestDirectSSRFBlocksPrivateMetadataMappedIPv6PortsAndDualStack(t *testing.T) {
	t.Parallel()

	blockedIPs := []string{
		"0.0.0.0",
		"127.0.0.1",
		"10.0.0.5",
		"100.64.1.2",
		"169.254.169.254",
		"172.16.0.1",
		"192.168.1.10",
		"224.0.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
	}

	resolver := staticResolver{
		records: map[string][]netip.Addr{
			"dual-rebind.example": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("10.0.0.1"),
			},
			"public.example": {
				netip.MustParseAddr("93.184.216.34"),
			},
		},
	}

	dialed := false
	dialer := proxy.NewPinnedDialer(proxy.PinnedDialerConfig{
		Resolver:     resolver,
		Policy:       proxy.NewDirectSSRFPolicy(nil),
		AllowPorts:   []int{80, 443},
		PortDenyCode: protocol.CodeDirectPortDenied,
		DialValidated: func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
			dialed = true
			clientConn, serverConn := net.Pipe()
			_ = serverConn.Close()
			return clientConn, nil
		},
	})

	for _, ip := range blockedIPs {
		addr := net.JoinHostPort(ip, "443")
		if _, err := dialer.DialContext(context.Background(), "tcp", addr); !protocol.IsCode(err, protocol.CodeSSRFIPBlocked) {
			t.Errorf("Direct dial %s: err=%v, want CodeSSRFIPBlocked", addr, err)
		}
	}

	// Dual-stack fail-all: one public IP + one RFC1918 IP must block the entire host.
	if _, err := dialer.DialContext(context.Background(), "tcp", "dual-rebind.example:443"); !protocol.IsCode(err, protocol.CodeSSRFIPBlocked) {
		t.Fatalf("dual-stack rebind err=%v, want CodeSSRFIPBlocked", err)
	}

	// Port outside 80,443 blocked.
	if _, err := dialer.DialContext(context.Background(), "tcp", "public.example:25"); !protocol.IsCode(err, protocol.CodeDirectPortDenied) {
		t.Fatalf("port 25 err=%v, want CodeDirectPortDenied", err)
	}

	if dialed {
		t.Fatal("DialValidated should not have been called for any blocked target")
	}

	// Allowed public target succeeds.
	conn, err := dialer.DialContext(context.Background(), "tcp", "public.example:443")
	if err != nil {
		t.Fatalf("public.example:443 failed: %v", err)
	}
	_ = conn.Close()
	if !dialed {
		t.Fatal("expected DialValidated to be called for public.example:443")
	}
}

func TestDirectAllowCIDRsDoesNotBypassMetadata(t *testing.T) {
	t.Parallel()

	allow, err := proxy.ParseCIDRList([]string{"127.0.0.0/8", "169.254.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	policy := proxy.NewDirectSSRFPolicy(allow)
	if err := policy(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("expected test-only 127.0.0.1 allowlist to pass: %v", err)
	}
	if err := policy(netip.MustParseAddr("169.254.169.254")); !protocol.IsCode(err, protocol.CodeSSRFIPBlocked) {
		t.Fatalf("metadata IP must stay blocked even if allowlisted: %v", err)
	}
}

func TestModeBDialerFailClosedSubnetRemediationAndAllowlist(t *testing.T) {
	t.Parallel()

	// Mock client interfaces: corporate VPN TUN interface on 10.20.5.14/16 + home LAN 192.168.1.50/24.
	mockIfaces := func() ([]net.Addr, error) {
		_, vpnNet, _ := net.ParseCIDR("10.20.5.14/16")
		vpnNet.IP = net.ParseIP("10.20.5.14")
		_, lanNet, _ := net.ParseCIDR("192.168.1.50/24")
		lanNet.IP = net.ParseIP("192.168.1.50")
		return []net.Addr{vpnNet, lanNet}, nil
	}
	resolver := staticResolver{
		records: map[string][]netip.Addr{
			"staging.internal.corp": {netip.MustParseAddr("10.20.5.99")},
			"self.internal.corp":    {netip.MustParseAddr("10.20.5.14")},
			"imds.internal.corp":    {netip.MustParseAddr("169.254.169.254")},
			"lan.internal.corp":     {netip.MustParseAddr("192.168.1.1")},
			"remote.internal.corp":  {netip.MustParseAddr("10.30.1.5")},
		},
	}

	// Echo mock upstream.
	dialValidated := func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			_, _ = io.Copy(serverConn, serverConn)
		}()
		return clientConn, nil
	}

	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy:         proxy.ModeBPolicy{}, // Fail-closed empty allowlist.
		Resolver:       resolver,
		InterfaceAddrs: mockIfaces,
		DialValidated:  dialValidated,
	})
	if err != nil {
		t.Fatal(err)
	}

	runDial := func(host string, port int) (protocol.ModeBDialAck, net.Conn) {
		clientEnd, serverEnd := net.Pipe()
		go dialer.HandleStream(context.Background(), serverEnd)
		if err := protocol.WriteModeBDialRequest(clientEnd, protocol.ModeBDialRequest{Host: host, Port: port}); err != nil {
			t.Fatalf("write dial req: %v", err)
		}
		ack, err := protocol.ReadModeBDialAck(clientEnd)
		if err != nil {
			t.Fatalf("read dial ack: %v", err)
		}
		return ack, clientEnd
	}

	// 1. Empty allowlist rejects.
	ack, conn := runDial("remote.internal.corp", 443)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeVPNNotAllowlisted {
		t.Fatalf("empty allowlist ack=%+v, want vpn_not_allowlisted", ack)
	}

	// 2. Allowlist *.internal.corp (without vpnCidrs).
	if err := dialer.UpdatePolicy(proxy.ModeBPolicy{
		VPNDomains: []string{"*.internal.corp"},
		AllowPorts: []int{80, 443},
	}); err != nil {
		t.Fatal(err)
	}

	// Non-allowlisted port denied.
	ack, conn = runDial("remote.internal.corp", 22)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeVPNPortDenied {
		t.Fatalf("port 22 ack=%+v, want vpn_port_denied", ack)
	}

	// IMDS unconditionally blocked.
	ack, conn = runDial("imds.internal.corp", 80)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeSSRFIPBlocked {
		t.Fatalf("IMDS ack=%+v, want ssrf_ip_blocked", ack)
	}

	// Exact host interface IP unconditionally blocked.
	ack, conn = runDial("self.internal.corp", 443)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeSSRFIPBlocked {
		t.Fatalf("host self IP ack=%+v, want ssrf_ip_blocked", ack)
	}

	// Same-subnet VPN target returns actionable vpn_domain_in_local_subnet.
	ack, conn = runDial("staging.internal.corp", 443)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeVPNDomainInLocalSubnet {
		t.Fatalf("same-subnet ack=%+v, want vpn_domain_in_local_subnet", ack)
	}
	if !strings.Contains(ack.Error.Remediation, "agbr vpn add 10.20.0.0/16") {
		t.Fatalf("unexpected remediation: %q", ack.Error.Remediation)
	}

	// Remote VPN subnet outside local interfaces succeeds immediately.
	ack, conn = runDial("remote.internal.corp", 443)
	if !ack.OK {
		t.Fatalf("remote.internal.corp failed: %+v", ack)
	}
	_, _ = conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo failed: buf=%q err=%v", string(buf), err)
	}
	_ = conn.Close()

	// 3. Adding 10.20.0.0/16 to vpnCidrs unblocks staging.internal.corp while LAN 192.168.1.1 stays blocked.
	vpnCIDRs, _ := proxy.ParseCIDRList([]string{"10.20.0.0/16"})
	if err := dialer.UpdatePolicy(proxy.ModeBPolicy{
		VPNDomains: []string{"*.internal.corp"},
		VPNCIDRs:   vpnCIDRs,
		AllowPorts: []int{80, 443},
	}); err != nil {
		t.Fatal(err)
	}

	ack, conn = runDial("staging.internal.corp", 443)
	_ = conn.Close()
	if !ack.OK {
		t.Fatalf("staging.internal.corp should succeed once 10.20.0.0/16 allowlisted: %+v", ack)
	}

	ack, conn = runDial("lan.internal.corp", 443)
	_ = conn.Close()
	if ack.OK || ack.Error == nil || ack.Error.Code != protocol.CodeVPNDomainInLocalSubnet {
		t.Fatalf("LAN target should stay blocked: %+v", ack)
	}
}

func TestSplitProxyAuthIsolationAndEndToEndYamuxModeB(t *testing.T) {
	t.Parallel()

	// Real local mock private HTTP server simulating an internal corporate service.
	privateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked to upstream!")
		}
		_, _ = w.Write([]byte("SECRET_INTERNAL_APP"))
	}))
	defer privateServer.Close()
	privateAddr := netip.MustParseAddrPort(privateServer.Listener.Addr().String())

	// Build two real yamux sessions for Tunnel A (has VPN) and Tunnel B (no VPN).
	makeTunnel := func(t *testing.T, domains []string) (*yamux.Session, *proxy.ModeBDialer, func()) {
		t.Helper()
		cConn, sConn := net.Pipe()
		clientSess, err := yamux.Client(cConn, protocol.NewYamuxConfig(io.Discard))
		if err != nil {
			t.Fatal(err)
		}
		serverSess, err := yamux.Server(sConn, protocol.NewYamuxConfig(io.Discard))
		if err != nil {
			t.Fatal(err)
		}
		dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
			Policy: proxy.ModeBPolicy{
				VPNDomains: domains,
				AllowPorts: []int{80, 443},
			},
			Resolver: staticResolver{
				records: map[string][]netip.Addr{
					"staging.internal.corp": {netip.MustParseAddr("10.30.1.5")},
				},
			},
			InterfaceAddrs: func() ([]net.Addr, error) { return nil, nil },
			// Redirect validated 10.30.1.5 dial to local httptest server after all SSRF checks pass.
			DialValidated: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, privateAddr.String())
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				stream, acceptErr := clientSess.Accept()
				if acceptErr != nil {
					return
				}
				go dialer.HandleStream(context.Background(), stream)
			}
		}()
		cleanup := func() {
			_ = serverSess.Close()
			_ = clientSess.Close()
			_ = sConn.Close()
			_ = cConn.Close()
			wg.Wait()
		}
		return serverSess, dialer, cleanup
	}

	sessA, _, cleanA := makeTunnel(t, []string{"staging.internal.corp"})
	defer cleanA()
	sessB, dialerB, cleanB := makeTunnel(t, nil)
	defer cleanB()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{
		DirectDialer: proxy.NewPinnedDialer(proxy.PinnedDialerConfig{
			Resolver:     staticResolver{records: map[string][]netip.Addr{}}, // VPS has zero internal DNS.
			Policy:       proxy.NewDirectSSRFPolicy(nil),
			AllowPorts:   []int{80, 443},
			PortDenyCode: protocol.CodeDirectPortDenied,
		}),
	})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tunnel-a",
		TunnelSecret: "secret-a",
		Opener:       sessA,
		VPNDomains:   []string{"staging.internal.corp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tunnel-b",
		TunnelSecret: "secret-b",
		Opener:       sessB,
	}); err != nil {
		t.Fatal(err)
	}

	proxyServer := httptest.NewServer(sp)
	defer proxyServer.Close()

	// 1. Missing Proxy-Authorization -> 407.
	resp, err := http.Get(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("missing auth status=%d, want 407", resp.StatusCode)
	}

	// Helper to send plain HTTP through SplitProxy with Basic Proxy-Authorization.
	sendHTTPViaProxy := func(user, pass, targetURL string) (*http.Response, string) {
		pURL, _ := url.Parse(proxyServer.URL)
		pURL.User = url.UserPassword(user, pass)
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
			Timeout:   5 * time.Second,
		}
		r, reqErr := client.Get(targetURL)
		if reqErr != nil {
			t.Fatalf("proxy GET %s failed: %v", targetURL, reqErr)
		}
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return r, string(body)
	}

	// 2. Wrong secret -> 407.
	resp, _ = sendHTTPViaProxy("tunnel-a", "wrong-secret", "http://staging.internal.corp/")
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("wrong secret status=%d, want 407", resp.StatusCode)
	}

	// 3. Tunnel A reaches staging.internal.corp via Mode B yamux (zero VPS DNS!).
	resp, body := sendHTTPViaProxy("tunnel-a", "secret-a", "http://staging.internal.corp/")
	if resp.StatusCode != http.StatusOK || body != "SECRET_INTERNAL_APP" {
		t.Fatalf("Tunnel A got status=%d body=%q, want 200 SECRET_INTERNAL_APP", resp.StatusCode, body)
	}

	// 4. Tunnel B cannot use Tunnel A's VPN; falls back to VPS Direct (NXDOMAIN -> 502).
	resp, _ = sendHTTPViaProxy("tunnel-b", "secret-b", "http://staging.internal.corp/")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("Tunnel B got status=%d, want 502 (isolated from Tunnel A)", resp.StatusCode)
	}

	// 5. Tunnel B hitting 169.254.169.254 via Direct gets 403 ssrf_ip_blocked.
	resp, body = sendHTTPViaProxy("tunnel-b", "secret-b", "http://169.254.169.254/latest/meta-data/")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("IMDS status=%d body=%s, want 403", resp.StatusCode, body)
	}
	var se protocol.StructuredError
	if err := json.Unmarshal([]byte(body), &se); err != nil || se.Code != protocol.CodeSSRFIPBlocked {
		t.Fatalf("expected ssrf_ip_blocked JSON, got %s", body)
	}

	// 6. Live UpdateRules on Tunnel B enables CONNECT over Mode B without restart.
	if err := dialerB.UpdatePolicy(proxy.ModeBPolicy{
		VPNDomains: []string{"staging.internal.corp"},
		AllowPorts: []int{80, 443},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sp.UpdateRules("tunnel-b", proxy.TunnelRulesUpdate{
		Domains: []string{"staging.internal.corp"},
	}); err != nil {
		t.Fatal(err)
	}

	rawConn, err := net.DialTimeout("tcp", proxyServer.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	authHeader := base64.StdEncoding.EncodeToString([]byte("tunnel-b:secret-b"))
	_, _ = io.WriteString(rawConn, "CONNECT staging.internal.corp:80 HTTP/1.1\r\nHost: staging.internal.corp:80\r\nProxy-Authorization: Basic "+authHeader+"\r\n\r\n")
	br := bufio.NewReader(rawConn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || connectResp.StatusCode != http.StatusOK {
		t.Fatalf("Tunnel B CONNECT failed: resp=%v err=%v", connectResp, err)
	}
	_, _ = io.WriteString(rawConn, "GET / HTTP/1.1\r\nHost: staging.internal.corp\r\nConnection: close\r\n\r\n")
	tunResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("HTTP over CONNECT failed: %v", err)
	}
	tunBody, _ := io.ReadAll(tunResp.Body)
	_ = tunResp.Body.Close()
	if string(tunBody) != "SECRET_INTERNAL_APP" {
		t.Fatalf("CONNECT body=%q, want SECRET_INTERNAL_APP", string(tunBody))
	}
}

type pipeOpener struct {
	dialer *proxy.ModeBDialer
}

func (p *pipeOpener) Open() (net.Conn, error) {
	serverSide, clientSide := net.Pipe()
	go p.dialer.HandleStream(context.Background(), clientSide)
	return serverSide, nil
}

func TestSplitProxyLocalPortsAndDNSRebinding(t *testing.T) {
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "FE_DEV_OK")
	}))
	defer devSrv.Close()
	devPort := devSrv.Listener.Addr().(*net.TCPAddr).Port

	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy: proxy.ModeBPolicy{
			VPNDomains: []string{"rebind.internal.corp"},
			AllowPorts: []int{80, 443, devPort},
			LocalPorts: []int{devPort},
		},
		Resolver: staticResolver{
			records: map[string][]netip.Addr{
				"rebind.internal.corp": {netip.MustParseAddr("127.0.0.1")},
			},
		},
		InterfaceAddrs: func() ([]net.Addr, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-fe",
		TunnelSecret: "sec-fe",
		Opener:       &pipeOpener{dialer: dialer},
		VPNDomains:   []string{"rebind.internal.corp"},
		LocalPorts:   []int{devPort},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sp.RegisterDirectTunnel("tun-direct", "sec-direct"); err != nil {
		t.Fatal(err)
	}

	proxySrv := httptest.NewServer(sp)
	defer proxySrv.Close()

	makeClient := func(user, pass string) *http.Client {
		pURL, _ := url.Parse(proxySrv.URL)
		pURL.User = url.UserPassword(user, pass)
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
	}

	feClient := makeClient("tun-fe", "sec-fe")

	// 1. Allowlisted localhost:<devPort> routes through client ModeBDialer to workstation dev server.
	resp, err := feClient.Get(fmt.Sprintf("http://localhost:%d/", devPort))
	if err != nil {
		t.Fatalf("localhost:%d failed: %v", devPort, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "FE_DEV_OK" {
		t.Fatalf("localhost status=%d body=%q, want 200 FE_DEV_OK", resp.StatusCode, string(body))
	}

	// 2. Unlisted loopback port is blocked with 403 ssrf_ip_blocked.
	deniedResp, err := feClient.Get("http://127.0.0.1:5432/")
	if err != nil {
		t.Fatalf("unlisted loopback port request error: %v", err)
	}
	deniedBody, _ := io.ReadAll(deniedResp.Body)
	_ = deniedResp.Body.Close()
	if deniedResp.StatusCode != http.StatusForbidden || !strings.Contains(string(deniedBody), string(protocol.CodeSSRFIPBlocked)) {
		t.Fatalf("expected 403 ssrf_ip_blocked for unlisted port, got %d %s", deniedResp.StatusCode, string(deniedBody))
	}

	// 3. External domain DNS-rebinding to 127.0.0.1:<devPort> is unconditionally blocked.
	rebindResp, err := feClient.Get(fmt.Sprintf("http://rebind.internal.corp:%d/", devPort))
	if err != nil {
		t.Fatalf("rebind request error: %v", err)
	}
	rebindBody, _ := io.ReadAll(rebindResp.Body)
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden || !strings.Contains(string(rebindBody), string(protocol.CodeSSRFIPBlocked)) {
		t.Fatalf("expected 403 ssrf_ip_blocked for DNS rebind, got %d %s", rebindResp.StatusCode, string(rebindBody))
	}

	// 4. Direct HTTP tunnel rejects loopback unconditionally.
	directClient := makeClient("tun-direct", "sec-direct")
	directResp, err := directClient.Get(fmt.Sprintf("http://localhost:%d/", devPort))
	if err != nil {
		t.Fatalf("direct tunnel loopback error: %v", err)
	}
	_ = directResp.Body.Close()
	if directResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for direct tunnel loopback, got %d", directResp.StatusCode)
	}
}

func TestSSRFBlocksNAT64SixToFourTeredoAndCloudIPv6AlibabaIMDS(t *testing.T) {
	t.Parallel()

	allowAll, err := proxy.ParseCIDRList([]string{
		"64:ff9b::/96",
		"fd00:ec2::254/128",
		"100.100.100.200/32",
	})
	if err != nil {
		t.Fatal(err)
	}

	strictDirect := proxy.NewDirectSSRFPolicy(nil)
	for _, rawIP := range []string{
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::10.0.0.1",
		"100::1",
		"2001:0:4136:e378::1",
		"2002:a9fe:a9fe::1",
		"fd00:ec2::254",
		"100.100.100.200",
	} {
		if err := strictDirect(netip.MustParseAddr(rawIP)); !protocol.IsCode(err, protocol.CodeSSRFIPBlocked) {
			t.Errorf("strict Direct policy must block %s, got %v", rawIP, err)
		}
	}

	// Metadata IPs (AWS IPv6 IMDS & Alibaba IMDS) must NEVER be bypassed even when listed in test-only DIRECT_ALLOW_CIDRS.
	permissiveDirect := proxy.NewDirectSSRFPolicy(allowAll)
	for _, metaIP := range []string{"fd00:ec2::254", "100.100.100.200", "169.254.169.254"} {
		if err := permissiveDirect(netip.MustParseAddr(metaIP)); !protocol.IsCode(err, protocol.CodeSSRFIPBlocked) {
			t.Errorf("metadata IP %s must remain unconditionally blocked, got %v", metaIP, err)
		}
	}
}

func TestSplitProxyConnectYamuxHalfCloseSurvivesSlowResponse(t *testing.T) {
	t.Parallel()

	// Slow local dev server that sleeps 2.3s (> old 2s half-close cutoff) AFTER client half-closes its write side.
	slowLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slowLn.Close()
	slowPort := slowLn.Addr().(*net.TCPAddr).Port

	go func() {
		conn, acceptErr := slowLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		reqBytes, _ := io.ReadAll(conn)
		time.Sleep(2300 * time.Millisecond)
		_, _ = fmt.Fprintf(conn, "SLOW_OK:%s", string(reqBytes))
	}()

	// Wire real yamux client/server pair between SplitProxy and ModeBDialer.
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	yCfg := protocol.NewYamuxConfig(io.Discard)
	yServer, err := yamux.Server(serverRaw, yCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer yServer.Close()
	yClient, err := yamux.Client(clientRaw, yCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer yClient.Close()

	dialer, err := proxy.NewModeBDialer(proxy.ModeBDialerConfig{
		Policy: proxy.ModeBPolicy{LocalPorts: []int{slowPort}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			st, accErr := yClient.Accept()
			if accErr != nil {
				return
			}
			go dialer.HandleStream(context.Background(), st)
		}
	}()

	sp := proxy.NewSplitProxy(proxy.SplitProxyConfig{})
	if err := sp.RegisterTunnel(proxy.TunnelPolicy{
		TunnelID:     "tun-slow",
		TunnelSecret: "sec-slow",
		Opener:       yServer,
		LocalPorts:   []int{slowPort},
	}); err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(sp)
	defer proxySrv.Close()

	rawTCP, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawTCP.Close()
	tcpConn := rawTCP.(*net.TCPConn)

	authHdr := base64.StdEncoding.EncodeToString([]byte("tun-slow:sec-slow"))
	connectReq := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Authorization: Basic %s\r\n\r\n", slowPort, slowPort, authHdr)
	if _, err := io.WriteString(tcpConn, connectReq); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tcpConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d, want 200", resp.StatusCode)
	}

	// Send payload and immediately half-close client write side while waiting >2s for server response!
	if _, err := io.WriteString(tcpConn, "PING_SLOW"); err != nil {
		t.Fatal(err)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("reading slow half-closed response failed: %v", err)
	}
	if string(got) != "SLOW_OK:PING_SLOW" {
		t.Fatalf("got %q, want %q (yamux half-close must not kill >2s responses)", string(got), "SLOW_OK:PING_SLOW")
	}
}
