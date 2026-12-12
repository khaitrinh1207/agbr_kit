// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const DefaultDialTimeout = 10 * time.Second

// DirectDenyPrefixes lists all special-use, loopback, RFC1918, CGNAT, metadata,
// link-local, ULA, NAT64/6to4/Teredo transition, discard, and multicast ranges blocked on server Direct egress.
var DirectDenyPrefixes = mustParsePrefixes(
	"0.0.0.0/8",
	"127.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2002::/16",
	"fe80::/10",
	"fc00::/7",
	"ff00::/8",
)

// ModeBUnconditionalDenyPrefixes lists ranges always denied by the client Mode B dialer.
var ModeBUnconditionalDenyPrefixes = mustParsePrefixes(
	"0.0.0.0/8",
	"127.0.0.0/8",
	"100.100.100.200/32",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fd00:ec2::254/128",
	"fe80::/10",
	"ff00::/8",
)

// MetadataDenyPrefixes are never overridden even by test-only DIRECT_ALLOW_CIDRS.
var MetadataDenyPrefixes = mustParsePrefixes(
	"100.100.100.200/32",
	"169.254.0.0/16",
	"fd00:ec2::254/128",
	"fe80::/10",
)

// Resolver abstracts DNS IP resolution for deterministic testing.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// IPPolicyFunc validates a single unmapped IP address before dialing.
type IPPolicyFunc func(addr netip.Addr) error

// PinnedDialerConfig configures a DNS-rebinding-safe dialer.
type PinnedDialerConfig struct {
	Resolver     Resolver
	Timeout      time.Duration
	Policy       IPPolicyFunc
	AllowPorts   []int
	AllowDomains []string
	DenyDomains  []string
	EgressProxy  *EgressProxy
	PortDenyCode protocol.Code
	// DialValidated overrides only the final TCP connect after IP validation (for unit tests).
	DialValidated func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
}

// PinnedDialer resolves DNS once, validates every A/AAAA record (fail-all),
// and pins the validated IP inside net.Dialer.Control to prevent DNS rebinding.
type PinnedDialer struct {
	resolver      Resolver
	timeout       time.Duration
	policy        IPPolicyFunc
	allowPorts    map[int]struct{}
	enforcePorts  bool
	allowDomains  []string
	denyDomains   []string
	egressProxy   *EgressProxy
	portDenyCode  protocol.Code
	dialValidated func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
}

// NewPinnedDialer creates a PinnedDialer with the provided configuration.
func NewPinnedDialer(cfg PinnedDialerConfig) *PinnedDialer {
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	portCode := cfg.PortDenyCode
	if portCode == "" {
		portCode = protocol.CodeDirectPortDenied
	}
	return &PinnedDialer{
		resolver:      res,
		timeout:       timeout,
		policy:        cfg.Policy,
		allowPorts:    buildPortSet(cfg.AllowPorts),
		enforcePorts:  cfg.AllowPorts != nil,
		allowDomains:  append([]string(nil), cfg.AllowDomains...),
		denyDomains:   append([]string(nil), cfg.DenyDomains...),
		egressProxy:   cfg.EgressProxy,
		portDenyCode:  portCode,
		dialValidated: cfg.DialValidated,
	}
}

// IPNetToPrefix converts a net.IPNet interface address into an unmapped IP and masked CIDR prefix.
func IPNetToPrefix(ipNet *net.IPNet) (netip.Addr, netip.Prefix, bool) {
	if ipNet == nil || ipNet.IP == nil {
		return netip.Addr{}, netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(ipNet.IP)
	if !ok {
		return netip.Addr{}, netip.Prefix{}, false
	}
	unmapped := addr.Unmap()
	ones, totalBits := ipNet.Mask.Size()
	if totalBits == 0 || ones == 0 {
		return unmapped, netip.Prefix{}, false
	}
	if unmapped.Is4() && totalBits == 128 && ones >= 96 {
		ones -= 96
	}
	return unmapped, netip.PrefixFrom(unmapped, ones).Masked(), true
}

// NewDirectSSRFPolicy builds the server Direct egress IP policy.
// allowCIDRs is empty in production and only used by local benchmark/E2E tests.
func NewDirectSSRFPolicy(allowCIDRs []netip.Prefix) IPPolicyFunc {
	return func(raw netip.Addr) error {
		ip := raw.Unmap()
		if matchesAnyPrefix(ip, MetadataDenyPrefixes) {
			return blockedIPError(ip, "link-local / cloud metadata address is unconditionally blocked")
		}
		if matchesAnyPrefix(ip, allowCIDRs) {
			return nil
		}
		if matchesAnyPrefix(ip, DirectDenyPrefixes) {
			return blockedIPError(ip, "private, loopback, or reserved IP is blocked on Direct egress")
		}
		return nil
	}
}

// DialContext resolves address once, validates every returned IP, and connects to the pinned IP.
func (d *PinnedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := splitHostPortValidated(address)
	if err != nil {
		return nil, err
	}
	if d.enforcePorts {
		if _, ok := d.allowPorts[int(port)]; !ok {
			return nil, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerRouting,
				Code:        d.portDenyCode,
				Message:     fmt.Sprintf("Target port %d is not in allowed ports", port),
				Remediation: "Use an allowed port (default: 80, 443) or update port allowlist",
			})
		}
	}
	if len(d.denyDomains) > 0 && MatchDomain(host, d.denyDomains) {
		return nil, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeSSRFIPBlocked,
			Message:     fmt.Sprintf("Target host %q is blocked by DIRECT_DENY_DOMAINS", host),
			Remediation: "Contact your server operator if access to this domain is required",
		})
	}
	if len(d.allowDomains) > 0 && !MatchDomain(host, d.allowDomains) {
		return nil, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerRouting,
			Code:        protocol.CodeSSRFIPBlocked,
			Message:     fmt.Sprintf("Target host %q is not in DIRECT_ALLOW_DOMAINS", host),
			Remediation: "Add this domain to DIRECT_ALLOW_DOMAINS or route it through Mode B vpnDomains",
		})
	}

	if d.egressProxy != nil {
		// Validate literal IPs and (when locally resolvable) DNS records against SSRF policy before forwarding
		// through the upstream egress proxy, preventing metadata/private IP escapes.
		cleanHost := NormalizeHost(host)
		if ip, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
			if d.policy != nil {
				if err := d.policy(ip.Unmap()); err != nil {
					return nil, err
				}
			}
		} else if ips, resErr := d.resolver.LookupNetIP(ctx, "ip", cleanHost); resErr == nil {
			for _, ip := range ips {
				if d.policy != nil {
					if err := d.policy(ip.Unmap()); err != nil {
						return nil, err
					}
				}
			}
		}
		return d.egressProxy.DialTarget(ctx, cleanHost, port, d.timeout)
	}

	ips, err := d.resolveAll(ctx, host)
	if err != nil {
		return nil, err
	}
	// Dual-stack fail-all: reject the entire target if ANY resolved A/AAAA record is blocked.
	for i := range ips {
		ips[i] = ips[i].Unmap()
		if d.policy != nil {
			if err := d.policy(ips[i]); err != nil {
				return nil, err
			}
		}
	}

	var lastErr error
	for _, pinnedIP := range ips {
		addrPort := netip.AddrPortFrom(pinnedIP, port)
		conn, dialErr := d.dialPinned(ctx, network, addrPort)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("no resolved addresses to dial")
	}
	return nil, lastErr
}

func (d *PinnedDialer) resolveAll(ctx context.Context, host string) ([]netip.Addr, error) {
	clean := NormalizeHost(host)
	if ip, err := netip.ParseAddr(clean); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	ips, err := d.resolver.LookupNetIP(ctx, "ip", clean)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", clean, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no IP addresses returned", clean)
	}
	return ips, nil
}

func (d *PinnedDialer) dialPinned(ctx context.Context, network string, target netip.AddrPort) (net.Conn, error) {
	if d.dialValidated != nil {
		return d.dialValidated(ctx, network, target)
	}
	dialer := &net.Dialer{
		Timeout: d.timeout,
		Control: func(_ string, rawAddr string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(rawAddr)
			if err != nil {
				return fmt.Errorf("invalid dial control address %q: %w", rawAddr, err)
			}
			actual := ap.Addr().Unmap()
			if actual != target.Addr() {
				return blockedIPError(actual, "dial target diverged from pinned IP")
			}
			if d.policy != nil {
				return d.policy(actual)
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, network, target.String())
}

// NormalizeHost lowercases a hostname, trims IPv6 brackets, and strips a single trailing dot.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// ValidateDomainPattern validates and normalizes a vpnDomains entry.
// Allows exact hostnames (a.b.c) or single leading wildcards with >= 2 labels (*.b.c).
// Rejects *, TLD-only wildcards (*.com), ports, slashes, whitespace, and IP literals.
func ValidateDomainPattern(raw string) (string, error) {
	pat := NormalizeHost(raw)
	if pat == "" {
		return "", errors.New("domain pattern cannot be empty")
	}
	if strings.ContainsAny(pat, " \t\r\n/:") {
		return "", fmt.Errorf("domain pattern %q contains illegal characters", raw)
	}
	if _, err := netip.ParseAddr(pat); err == nil {
		return "", fmt.Errorf("domain pattern %q is an IP literal; use vpnCidrs instead", raw)
	}

	if strings.HasPrefix(pat, "*.") {
		rest := strings.TrimPrefix(pat, "*.")
		if strings.Contains(rest, "*") {
			return "", fmt.Errorf("domain pattern %q allows only a single leading wildcard", raw)
		}
		labels := strings.Split(rest, ".")
		if len(labels) < 2 {
			return "", fmt.Errorf("wildcard pattern %q must cover at least two labels (e.g. *.internal.corp)", raw)
		}
		if err := validateHostnameLabels(labels, raw); err != nil {
			return "", err
		}
		return "*." + rest, nil
	}

	if strings.Contains(pat, "*") {
		return "", fmt.Errorf("domain pattern %q has unsupported wildcard position", raw)
	}
	labels := strings.Split(pat, ".")
	if err := validateHostnameLabels(labels, raw); err != nil {
		return "", err
	}
	return pat, nil
}

// MatchDomain reports whether host matches any validated vpnDomains pattern.
func MatchDomain(host string, patterns []string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	for _, rawPat := range patterns {
		pat := NormalizeHost(rawPat)
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := strings.TrimPrefix(pat, "*.")
			if strings.HasSuffix(h, "."+suffix) && len(h) > len(suffix)+1 {
				return true
			}
			continue
		}
		if h == pat {
			return true
		}
	}
	return false
}

// ParseCIDRList parses canonical CIDR strings using netip.ParsePrefix.
func ParseCIDRList(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", entry, err)
		}
		addr := prefix.Addr()
		if addr.Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			prefix = netip.PrefixFrom(addr.Unmap(), bits)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func validateHostnameLabels(labels []string, raw string) error {
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("domain pattern %q has invalid label length", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("domain pattern %q label cannot start or end with hyphen", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return fmt.Errorf("domain pattern %q has invalid character %q", raw, c)
			}
		}
	}
	return nil
}

func matchesAnyPrefix(ip netip.Addr, prefixes []netip.Prefix) bool {
	unmapped := ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s).Masked())
	}
	return out
}

func buildPortSet(ports []int) map[int]struct{} {
	if len(ports) == 0 {
		return nil
	}
	set := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = struct{}{}
		}
	}
	return set
}

func defaultAllowPorts(ports []int) []int {
	if len(ports) > 0 {
		return ports
	}
	return []int{80, 443}
}

func splitHostPortValidated(address string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("invalid target port %q", portStr)
	}
	return NormalizeHost(host), uint16(port), nil
}

func blockedIPError(ip netip.Addr, reason string) *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerRouting,
		Code:        protocol.CodeSSRFIPBlocked,
		Message:     fmt.Sprintf("Blocked target IP %s: %s", ip.String(), reason),
		Remediation: "For private Mode B targets, allowlist the domain/CIDR in .agbr.json via agbr vpn add",
	})
}
