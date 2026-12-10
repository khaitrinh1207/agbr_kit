// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// ModeBPolicy configures client-side fail-closed Mode B allowlisting and opt-in FE dev localPorts.
type ModeBPolicy struct {
	VPNDomains []string
	VPNCIDRs   []netip.Prefix
	AllowPorts []int
	LocalPorts []int
}

// IsLoopbackHost reports whether host is a literal loopback hostname (localhost, *.localhost, 127.0.0.1, ::1).
// External domains resolving to 127.0.0.1 never match, preventing DNS-rebinding bypasses.
func IsLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.IndexFunc(host, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
		return false
	}
	if host == "[::1]" || host == "::1" || host == "127.0.0.1" {
		return true
	}
	if strings.ContainsAny(host, "[]") {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	if !strings.HasSuffix(h, ".localhost") || len(h) > 253 {
		return false
	}
	prefix := strings.TrimSuffix(h, ".localhost")
	if prefix == "" {
		return false
	}
	return validateHostnameLabels(strings.Split(prefix, "."), host) == nil
}

func validateLoopbackSNI(rawSNI, expectedHost string) (string, error) {
	if rawSNI == "" {
		return "", nil
	}
	if strings.IndexFunc(rawSNI, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
		return "", fmt.Errorf("SNI %q contains illegal characters", rawSNI)
	}
	if strings.ContainsAny(rawSNI, "[]") {
		return "", fmt.Errorf("SNI %q contains illegal bracket characters", rawSNI)
	}
	sn := strings.ToLower(strings.TrimSuffix(rawSNI, "."))
	if sn == "" || sn != expectedHost {
		return "", fmt.Errorf("SNI %q does not match target host %q", rawSNI, expectedHost)
	}
	return sn, nil
}

// LocalTLSConfig configures workstation-side TLS verification for loopback Split-TLS bridges.
// All fields are workstation-only and must never be populated from untrusted repository files.
type LocalTLSConfig struct {
	CACertFiles   []string  // Additional PEM CA files (pure-Go verification, bypasses OS sandbox Mach IPC).
	PinnedSPKIs   []string  // Leaf certificate SPKI SHA-256 pins ("sha256/<base64>", "sha256:<hex>", or 64-char hex).
	InsecurePorts []int     // Opt-in loopback ports that skip TLS verification.
	LogOutput     io.Writer // Diagnostic sink for TLS verification errors (defaults to io.Discard).
}

type compiledLocalTLS struct {
	customRootPool *x509.CertPool
	pinnedSPKIs    [][32]byte
	insecurePorts  []int
	logOutput      io.Writer
}

// ModeBDialerConfig configures a client-side Mode B stream handler.
type ModeBDialerConfig struct {
	Policy         ModeBPolicy
	LocalTLS       LocalTLSConfig
	Resolver       Resolver
	InterfaceAddrs func() ([]net.Addr, error)
	DialTimeout    time.Duration
	// DialValidated overrides only the final socket connect after all checks pass (for unit tests).
	DialValidated func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
}

// ModeBDialer handles server-initiated Mode B yamux streams on the client host.
// It independently re-verifies every allowlist, port, SSRF, and connected-subnet rule.
type ModeBDialer struct {
	resolver       Resolver
	interfaceAddrs func() ([]net.Addr, error)
	dialTimeout    time.Duration
	dialValidated  func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
	localTLS       compiledLocalTLS
	logMu          sync.Mutex

	mu     sync.RWMutex
	policy ModeBPolicy
}

type hostInterfaces struct {
	hostIPs map[netip.Addr]struct{}
	subnets []netip.Prefix
}

// NewModeBDialer constructs a ModeBDialer with fail-closed defaults.
func NewModeBDialer(cfg ModeBDialerConfig) (*ModeBDialer, error) {
	normalized, err := normalizeModeBPolicy(cfg.Policy)
	if err != nil {
		return nil, err
	}
	compiledTLS, err := compileLocalTLSConfig(cfg.LocalTLS)
	if err != nil {
		return nil, err
	}
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ifaceFn := cfg.InterfaceAddrs
	if ifaceFn == nil {
		ifaceFn = net.InterfaceAddrs
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	return &ModeBDialer{
		resolver:       res,
		interfaceAddrs: ifaceFn,
		dialTimeout:    timeout,
		dialValidated:  cfg.DialValidated,
		localTLS:       compiledTLS,
		policy:         normalized,
	}, nil
}

// UpdatePolicy atomically replaces the active Mode B allowlist (e.g. after agbr vpn add).
func (d *ModeBDialer) UpdatePolicy(policy ModeBPolicy) error {
	normalized, err := normalizeModeBPolicy(policy)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.policy = normalized
	d.mu.Unlock()
	return nil
}

// HandleStream reads one ModeBDialRequest, enforces client-side fail-closed policy,
// dials the pinned target IP, sends ModeBDialAck, and splices traffic bidirectionally.
func (d *ModeBDialer) HandleStream(ctx context.Context, stream net.Conn) {
	_ = stream.SetDeadline(time.Now().Add(d.dialTimeout))
	req, err := protocol.ReadModeBDialRequest(stream)
	if err != nil {
		_ = protocol.WriteModeBDialAck(stream, protocol.ModeBDialAck{
			OK: false,
			Error: protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerRouting,
				Code:        protocol.CodeModeBDialFailed,
				Message:     fmt.Sprintf("Invalid Mode B dial request: %v", err),
				Remediation: "Verify server and client protocolVersion compatibility",
			}),
		})
		_ = stream.Close()
		return
	}

	upstream, ack, dialErr := d.validateAndDial(ctx, req)
	if dialErr != nil {
		var se *protocol.StructuredError
		if !errors.As(dialErr, &se) {
			se = protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerRouting,
				Code:        protocol.CodeModeBDialFailed,
				Message:     dialErr.Error(),
				Remediation: "Verify your client VPN connection and target reachability",
			})
		}
		_ = protocol.WriteModeBDialAck(stream, protocol.ModeBDialAck{OK: false, Error: se})
		_ = stream.Close()
		return
	}

	if err := protocol.WriteModeBDialAck(stream, ack); err != nil {
		_ = upstream.Close()
		_ = stream.Close()
		return
	}
	_ = stream.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	spliceConns(stream, upstream)
}

func (d *ModeBDialer) validateAndDial(ctx context.Context, req protocol.ModeBDialRequest) (net.Conn, protocol.ModeBDialAck, error) {
	policy := d.snapshotPolicy()
	host := NormalizeHost(req.Host)

	if IsLoopbackHost(req.Host) {
		rawConn, err := d.dialLoopbackLocalPort(ctx, host, req.Port, policy.LocalPorts)
		if err != nil {
			return nil, protocol.ModeBDialAck{}, err
		}
		if !req.TLS {
			return rawConn, protocol.ModeBDialAck{OK: true}, nil
		}
		tlsConn, negotiatedALPN, err := d.handshakeLoopbackTLS(ctx, rawConn, host, req)
		if err != nil {
			_ = rawConn.Close()
			return nil, protocol.ModeBDialAck{}, err
		}
		return tlsConn, protocol.ModeBDialAck{OK: true, TLS: true, NegotiatedALPN: negotiatedALPN}, nil
	}
	if req.TLS {
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Refused Split-TLS dial for non-loopback target %s:%d", host, req.Port),
			Remediation: "Split-TLS is restricted strictly to loopback localPorts targets",
		})
	}

	portSet := buildPortSet(policy.AllowPorts)
	if _, ok := portSet[req.Port]; !ok {
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNPortDenied,
			Message:     fmt.Sprintf("Mode B port %d is not in allowPorts", req.Port),
			Remediation: "Only ports listed in profile allowPorts (default 80, 443) are permitted",
		})
	}

	if len(policy.VPNDomains) == 0 && len(policy.VPNCIDRs) == 0 {
		return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNNotAllowlisted,
			Message:     fmt.Sprintf("Mode B allowlist is empty; refusing %s:%d", host, req.Port),
			Remediation: fmt.Sprintf("Run: agbr vpn add %s", host),
		})
	}

	matchedByDomain := false
	if ip, err := netip.ParseAddr(host); err == nil {
		unmapped := ip.Unmap()
		if !matchesAnyPrefix(unmapped, policy.VPNCIDRs) {
			suffix := "/32"
			if unmapped.Is6() {
				suffix = "/128"
			}
			return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerRouting,
				Code:        protocol.CodeVPNNotAllowlisted,
				Message:     fmt.Sprintf("Target IP %s is not in vpnCidrs", host),
				Remediation: fmt.Sprintf("Run: agbr vpn add %s%s", unmapped.String(), suffix),
			})
		}
	} else {
		if !MatchDomain(host, policy.VPNDomains) {
			return nil, protocol.ModeBDialAck{}, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerRouting,
				Code:        protocol.CodeVPNNotAllowlisted,
				Message:     fmt.Sprintf("Target host %s is not in vpnDomains", host),
				Remediation: fmt.Sprintf("Run: agbr vpn add %s", host),
			})
		}
		matchedByDomain = true
	}

	ifaces, err := collectHostInterfaces(d.interfaceAddrs)
	if err != nil {
		return nil, protocol.ModeBDialAck{}, fmt.Errorf("inspect host interfaces: %w", err)
	}

	dialer := NewPinnedDialer(PinnedDialerConfig{
		Resolver:      d.resolver,
		Timeout:       d.dialTimeout,
		AllowPorts:    policy.AllowPorts,
		PortDenyCode:  protocol.CodeVPNPortDenied,
		DialValidated: d.dialValidated,
		Policy: func(raw netip.Addr) error {
			return validateModeBIP(modeBIPCheck{
				Host:            host,
				RawIP:           raw,
				MatchedByDomain: matchedByDomain,
				AllowCIDRs:      policy.VPNCIDRs,
				Ifaces:          ifaces,
			})
		},
	})
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(req.Port)))
	if err != nil {
		return nil, protocol.ModeBDialAck{}, err
	}
	return conn, protocol.ModeBDialAck{OK: true}, nil
}

func (d *ModeBDialer) snapshotPolicy() ModeBPolicy {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.policy
}

type modeBIPCheck struct {
	Host            string
	RawIP           netip.Addr
	MatchedByDomain bool
	AllowCIDRs      []netip.Prefix
	Ifaces          hostInterfaces
}

func validateModeBIP(check modeBIPCheck) error {
	ip := check.RawIP.Unmap()
	if matchesAnyPrefix(ip, ModeBUnconditionalDenyPrefixes) {
		return blockedIPError(ip, "loopback, link-local/IMDS, or multicast IP is unconditionally blocked in Mode B")
	}
	if _, isSelf := check.Ifaces.hostIPs[ip]; isSelf {
		return blockedIPError(ip, "local host interface IP is unconditionally blocked in Mode B")
	}
	for _, subnet := range check.Ifaces.subnets {
		if subnet.Contains(ip) && !matchesAnyPrefix(ip, check.AllowCIDRs) {
			if check.MatchedByDomain {
				return protocol.NewError(protocol.ErrorParams{
					Layer: protocol.LayerRouting,
					Code:  protocol.CodeVPNDomainInLocalSubnet,
					Message: fmt.Sprintf(
						"Target %s resolved to %s inside connected interface subnet %s (not in vpnCidrs)",
						check.Host, ip.String(), subnet.String(),
					),
					Remediation: fmt.Sprintf("Run: agbr vpn add %s", subnet.String()),
				})
			}
			return blockedIPError(ip, fmt.Sprintf("falls inside connected local subnet %s", subnet.String()))
		}
	}
	return nil
}

func collectHostInterfaces(fn func() ([]net.Addr, error)) (hostInterfaces, error) {
	addrs, err := fn()
	if err != nil {
		return hostInterfaces{}, err
	}
	res := hostInterfaces{
		hostIPs: make(map[netip.Addr]struct{}, len(addrs)),
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		unmapped, prefix, hasPrefix := IPNetToPrefix(ipNet)
		if !unmapped.IsValid() {
			continue
		}
		res.hostIPs[unmapped] = struct{}{}
		if matchesAnyPrefix(unmapped, ModeBUnconditionalDenyPrefixes) || !hasPrefix {
			continue
		}
		res.subnets = append(res.subnets, prefix)
	}
	return res, nil
}

func (d *ModeBDialer) dialLoopbackLocalPort(ctx context.Context, host string, port int, localPorts []int) (net.Conn, error) {
	if !containsPort(localPorts, port) {
		return nil, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeVPNPortDenied,
			Message:     fmt.Sprintf("Loopback port %d for %s is not in localPorts", port, host),
			Remediation: fmt.Sprintf("Add %d to AGBR_LOCAL_PORTS or --local-ports to expose your local dev server", port),
		})
	}

	candidates := loopbackCandidates(host, port)
	var lastErr error
	for _, ap := range candidates {
		conn, err := d.dialLoopbackAddr(ctx, ap)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeModeBDialFailed,
		Message:     fmt.Sprintf("Failed to connect to local dev server %s:%d: %v", host, port, lastErr),
		Remediation: fmt.Sprintf("Verify your local server is listening on loopback port %d", port),
	})
}

func (d *ModeBDialer) dialLoopbackAddr(ctx context.Context, addrPort netip.AddrPort) (net.Conn, error) {
	if d.dialValidated != nil {
		return d.dialValidated(ctx, "tcp", addrPort)
	}
	dialer := &net.Dialer{Timeout: d.dialTimeout}
	return dialer.DialContext(ctx, "tcp", addrPort.String())
}

func loopbackCandidates(host string, port int) []netip.AddrPort {
	p := uint16(port) //nolint:gosec // validated 1..65535 before call
	switch host {
	case "127.0.0.1":
		return []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), p)}
	case "::1":
		return []netip.AddrPort{netip.AddrPortFrom(netip.IPv6Loopback(), p)}
	default:
		// Try IPv4 first, then IPv6 ::1 because Vite/Node dev servers sometimes bind ::1 only.
		return []netip.AddrPort{
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), p),
			netip.AddrPortFrom(netip.IPv6Loopback(), p),
		}
	}
}

func containsPort(ports []int, target int) bool {
	for _, p := range ports {
		if p == target {
			return true
		}
	}
	return false
}

func normalizeOptionalPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func normalizeModeBPolicy(policy ModeBPolicy) (ModeBPolicy, error) {
	domains, err := normalizeDomains(policy.VPNDomains)
	if err != nil {
		return ModeBPolicy{}, err
	}
	return ModeBPolicy{
		VPNDomains: domains,
		VPNCIDRs:   append([]netip.Prefix(nil), policy.VPNCIDRs...),
		AllowPorts: defaultAllowPorts(policy.AllowPorts),
		LocalPorts: normalizeOptionalPorts(policy.LocalPorts),
	}, nil
}

// FormatSPKIPin returns the canonical "sha256/<base64>" SubjectPublicKeyInfo fingerprint of cert.
func FormatSPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// ParseSPKIPin parses a SHA-256 SPKI pin formatted as "sha256/<base64>", "sha256:<hex>", or 64-char hex.
func ParseSPKIPin(raw string) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out, errors.New("empty SPKI pin")
	}
	switch {
	case len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "sha256/"):
		decoded, err := base64.StdEncoding.DecodeString(trimmed[7:])
		if err != nil || len(decoded) != sha256.Size {
			return out, fmt.Errorf("invalid base64 SPKI pin %q (expected sha256/<44-char-base64>)", raw)
		}
		copy(out[:], decoded)
		return out, nil
	case len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "sha256:"):
		hexPart := strings.ReplaceAll(trimmed[7:], ":", "")
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != sha256.Size {
			return out, fmt.Errorf("invalid hex SPKI pin %q (expected 32-byte SHA-256)", raw)
		}
		copy(out[:], decoded)
		return out, nil
	default:
		hexPart := strings.ReplaceAll(trimmed, ":", "")
		if len(hexPart) == sha256.Size*2 {
			decoded, err := hex.DecodeString(hexPart)
			if err == nil && len(decoded) == sha256.Size {
				copy(out[:], decoded)
				return out, nil
			}
		}
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err == nil && len(decoded) == sha256.Size {
			copy(out[:], decoded)
			return out, nil
		}
		return out, fmt.Errorf("invalid SPKI pin %q (use sha256/<base64> or 64-char hex)", raw)
	}
}

func compileLocalTLSConfig(cfg LocalTLSConfig) (compiledLocalTLS, error) {
	logOut := cfg.LogOutput
	if logOut == nil {
		logOut = io.Discard
	}
	out := compiledLocalTLS{
		insecurePorts: normalizeOptionalPorts(cfg.InsecurePorts),
		logOutput:     logOut,
	}

	if len(cfg.CACertFiles) > 0 {
		pool := x509.NewCertPool()
		loadedAny := false
		for _, caPath := range cfg.CACertFiles {
			trimmed := strings.TrimSpace(caPath)
			if trimmed == "" {
				continue
			}
			pemBytes, err := os.ReadFile(trimmed)
			if err != nil {
				return compiledLocalTLS{}, fmt.Errorf("read local CA file %s: %w", trimmed, err)
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return compiledLocalTLS{}, fmt.Errorf("parse local CA file %s: no valid PEM certificates found", trimmed)
			}
			loadedAny = true
		}
		if loadedAny {
			out.customRootPool = pool
		}
	}

	for _, rawPin := range cfg.PinnedSPKIs {
		trimmed := strings.TrimSpace(rawPin)
		if trimmed == "" {
			continue
		}
		pin, err := ParseSPKIPin(trimmed)
		if err != nil {
			return compiledLocalTLS{}, err
		}
		out.pinnedSPKIs = append(out.pinnedSPKIs, pin)
	}

	return out, nil
}

func (d *ModeBDialer) handshakeLoopbackTLS(ctx context.Context, rawConn net.Conn, host string, req protocol.ModeBDialRequest) (*tls.Conn, string, error) {
	if _, err := validateLoopbackSNI(req.ServerName, host); err != nil {
		return nil, "", protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Refused loopback TLS dial: %v", err),
			Remediation: "Ensure TLS SNI matches the requested loopback host",
		})
	}

	// RFC 6066 §3 omits SNI for IP literals; always verify against the normalized loopback host.
	verifyName := host

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: verifyName,
		NextProtos: req.ALPN,
		// Custom VerifyConnection enforces pinned SPKI, --local-ca, native OS trust store,
		// or explicit per-port --local-tls-insecure-ports while emitting SPKI diagnostics on error.
		InsecureSkipVerify: true, //nolint:gosec // verified inside VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			return d.verifyLocalTLSPeer(cs, verifyName, req.Port)
		},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		var se *protocol.StructuredError
		if errors.As(err, &se) {
			return nil, "", se
		}
		return nil, "", protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Local TLS handshake to %s:%d failed: %v", host, req.Port, err),
			Remediation: fmt.Sprintf("Verify the local TLS service on port %d and trust its CA or pass --local-ca / --local-tls-spki", req.Port),
		})
	}
	return tlsConn, tlsConn.ConnectionState().NegotiatedProtocol, nil
}

func (d *ModeBDialer) verifyLocalTLSPeer(cs tls.ConnectionState, verifyName string, port int) error {
	if containsPort(d.localTLS.insecurePorts, port) {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeModeBDialFailed,
			Message:     fmt.Sprintf("Local TLS service %s:%d presented no certificate", verifyName, port),
			Remediation: "Verify the local HTTPS/WSS service certificate configuration",
		})
	}

	leaf := cs.PeerCertificates[0]
	leafSPKI := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, pin := range d.localTLS.pinnedSPKIs {
		if subtle.ConstantTimeCompare(leafSPKI[:], pin[:]) == 1 {
			return nil
		}
	}

	intermediates := x509.NewCertPool()
	for _, ic := range cs.PeerCertificates[1:] {
		intermediates.AddCert(ic)
	}

	var customErr error
	if d.localTLS.customRootPool != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       verifyName,
			Roots:         d.localTLS.customRootPool,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			return nil
		} else {
			customErr = err
		}
	}

	_, osErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       verifyName,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if osErr == nil {
		return nil
	}

	reportErr := osErr
	if customErr != nil {
		reportErr = fmt.Errorf("%v (custom --local-ca: %v)", osErr, customErr)
	}
	pinStr := FormatSPKIPin(leaf)
	remediation := fmt.Sprintf(
		"Trust the service CA in your OS store, pass --local-ca <ca.pem>, or pin --local-tls-spki %s (or --local-tls-insecure-ports %d)",
		pinStr, port,
	)
	d.logMu.Lock()
	_, _ = fmt.Fprintf(
		d.localTLS.logOutput,
		"[agbr] local TLS verification failed for %s:%d (subject=%q, spki=%s): %v\n  remediation: %s\n",
		verifyName, port, leaf.Subject.CommonName, pinStr, reportErr, remediation,
	)
	d.logMu.Unlock()
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeModeBDialFailed,
		Message:     fmt.Sprintf("Local TLS verification failed for %s:%d (spki=%s): %v", verifyName, port, pinStr, reportErr),
		Remediation: remediation,
	})
}
