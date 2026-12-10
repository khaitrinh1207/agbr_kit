// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	loopbackCAValidity     = 365 * 24 * time.Hour
	loopbackLeafValidity   = 24 * time.Hour
	loopbackLeafRenewSkew  = time.Hour
	maxMultiLabelLeafCache = 32
)

type cachedLeaf struct {
	key       string
	cert      *tls.Certificate
	notAfter  time.Time
	touchedAt time.Time
}

// LoopbackCA is an ephemeral, in-memory ECDSA P-256 CA constrained strictly by
// critical X.509 NameConstraints to 127.0.0.1/32, ::1/128, and DNS localhost.
// The private key never leaves process memory.
type LoopbackCA struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	certPEM []byte

	mu          sync.Mutex
	fixedLeaves map[string]*cachedLeaf
	multiLeaves map[string]*cachedLeaf
}

// NewLoopbackCA generates a fresh Name-Constrained loopback CA in memory.
func NewLoopbackCA() (*LoopbackCA, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate loopback CA key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}

	_, ipv4Loopback, err := net.ParseCIDR("127.0.0.1/32")
	if err != nil {
		return nil, err
	}
	_, ipv6Loopback, err := net.ParseCIDR("::1/128")
	if err != nil {
		return nil, err
	}

	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "agbr_kit Ephemeral Loopback CA",
			Organization: []string{"agbr_kit"},
		},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(loopbackCAValidity),
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"localhost"},
		PermittedIPRanges:           []*net.IPNet{ipv4Loopback, ipv6Loopback},
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign loopback CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parse loopback CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caDER,
	})

	return &LoopbackCA{
		caCert:      caCert,
		caKey:       caKey,
		certPEM:     certPEM,
		fixedLeaves: make(map[string]*cachedLeaf, 4),
		multiLeaves: make(map[string]*cachedLeaf, maxMultiLabelLeafCache),
	}, nil
}

// CertPEM returns a defensive copy of the public CA certificate PEM.
func (ca *LoopbackCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// LeafCertificate returns a host-segregated TLS leaf certificate for a loopback host.
// Non-loopback hosts are unconditionally rejected.
func (ca *LoopbackCA) LeafCertificate(host string) (*tls.Certificate, error) {
	if !IsLoopbackHost(host) {
		return nil, fmt.Errorf("refusing to mint loopback certificate for non-loopback host %q", host)
	}
	norm := NormalizeHost(host)

	cacheKey, isMultiLabel, dnsNames, ips := classifyLoopbackLeaf(norm)
	now := time.Now()

	ca.mu.Lock()
	defer ca.mu.Unlock()

	cache := ca.fixedLeaves
	if isMultiLabel {
		cache = ca.multiLeaves
	}
	if entry, ok := cache[cacheKey]; ok && now.Add(loopbackLeafRenewSkew).Before(entry.notAfter) {
		entry.touchedAt = now
		return entry.cert, nil
	}

	cert, notAfter, err := ca.mintLeafLocked(cacheKey, dnsNames, ips, now)
	if err != nil {
		return nil, err
	}
	if _, exists := ca.multiLeaves[cacheKey]; isMultiLabel && !exists && len(ca.multiLeaves) >= maxMultiLabelLeafCache {
		evictOldestLeaf(ca.multiLeaves)
	}
	cache[cacheKey] = &cachedLeaf{
		key:       cacheKey,
		cert:      cert,
		notAfter:  notAfter,
		touchedAt: now,
	}
	return cert, nil
}

func (ca *LoopbackCA) mintLeafLocked(cn string, dnsNames []string, ips []net.IP, now time.Time) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate loopback leaf key for %s: %w", cn, err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, time.Time{}, err
	}
	notAfter := now.Add(loopbackLeafValidity)
	if notAfter.After(ca.caCert.NotAfter) {
		notAfter = ca.caCert.NotAfter
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca.caCert, &leafKey.PublicKey, ca.caKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign loopback leaf certificate for %s: %w", cn, err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse loopback leaf certificate for %s: %w", cn, err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, notAfter, nil
}

// classifyLoopbackLeaf segregates SANs per host class so Chromium cannot coalesce
// HTTP/2 connections across 127.0.0.1, ::1, localhost, and *.localhost.
func classifyLoopbackLeaf(norm string) (cacheKey string, isMultiLabel bool, dnsNames []string, ips []net.IP) {
	switch norm {
	case "127.0.0.1":
		return "127.0.0.1", false, nil, []net.IP{net.IPv4(127, 0, 0, 1)}
	case "::1":
		return "::1", false, nil, []net.IP{net.IPv6loopback}
	case "localhost":
		return "localhost", false, []string{"localhost"}, nil
	default:
		if strings.Count(norm, ".") == 1 && strings.HasSuffix(norm, ".localhost") {
			return "*.localhost", false, []string{"*.localhost"}, nil
		}
		return norm, true, []string{norm}, nil
	}
}

func evictOldestLeaf(cache map[string]*cachedLeaf) {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, v := range cache {
		if first || v.touchedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.touchedAt
			first = false
		}
	}
	if !first {
		delete(cache, oldestKey)
	}
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	if n.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}
