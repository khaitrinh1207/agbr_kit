// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

var version = "1.0.0"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}
	if err := runServer(); err != nil {
		log.Fatalf("[agbr-gateway] fatal: %v", err)
	}
}

func runHealthcheck() int {
	port := envInt("GATEWAY_LISTEN_PORT", 9300)
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if strings.TrimSpace(os.Getenv("GATEWAY_TLS_CERT")) != "" && strings.TrimSpace(os.Getenv("GATEWAY_TLS_KEY")) != "" {
		scheme = "https"
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // Loopback container healthcheck only.
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
	resp, err := client.Get(fmt.Sprintf("%s://127.0.0.1:%d/health", scheme, port))
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func runServer() error {
	keystorePath := envString("AGBR_KEYSTORE_PATH", "/var/lib/agbr/keys/keys.json")
	sockPath := envString("AGBR_IPC_SOCKET", "/run/agbr-ipc/browser.sock")
	listenHost := envString("GATEWAY_LISTEN_HOST", "0.0.0.0")
	listenPort := envInt("GATEWAY_LISTEN_PORT", 9300)
	proxyPort := envInt("SPLIT_PROXY_PORT", gateway.DefaultProxyPort)
	proxyPeer := envString("AGBR_BROWSER_HOST", "agbr-browser")
	explicitBindIP := envString("AGBR_INTERNAL_BIND_IP", "")
	proxyAdvertise := envString("AGBR_PROXY_ADVERTISE", fmt.Sprintf("agbr-gateway:%d", proxyPort))
	tlsCertFile := envString("GATEWAY_TLS_CERT", "")
	tlsKeyFile := envString("GATEWAY_TLS_KEY", "")
	tlsClientCAFile := envString("GATEWAY_TLS_CLIENT_CA", "")

	allowCIDRs, err := parseCommaCIDRs(os.Getenv("DIRECT_ALLOW_CIDRS"))
	if err != nil {
		return fmt.Errorf("parse DIRECT_ALLOW_CIDRS: %w", err)
	}
	allowPorts := parseCommaPorts(os.Getenv("DIRECT_ALLOW_PORTS"))
	allowDomains := parseCommaStrings(os.Getenv("DIRECT_ALLOW_DOMAINS"))
	denyDomains := parseCommaStrings(os.Getenv("DIRECT_DENY_DOMAINS"))
	egressProxy, err := proxy.ParseEgressProxyURL(os.Getenv("EGRESS_PROXY_URL"))
	if err != nil {
		return fmt.Errorf("parse EGRESS_PROXY_URL: %w", err)
	}
	allowedHosts := parseCommaStrings(os.Getenv("GATEWAY_ALLOWED_HOSTS"))
	allowedOrigins := parseCommaStrings(os.Getenv("GATEWAY_ALLOWED_ORIGINS"))
	sessionTTLMs := envInt("SESSION_TTL_MS", 1800000)
	directSessionTTL := time.Duration(sessionTTLMs)*time.Millisecond + 60*time.Second
	resumeGraceMs := envNonNegInt("TUNNEL_RESUME_GRACE_MS", 30_000)
	authMaxFails := envNonNegInt("GATEWAY_AUTH_MAX_FAILS_PER_MIN", 30)
	var auditOut io.Writer = os.Stderr
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_AUDIT_LOG"))); v == "0" || v == "false" || v == "off" {
		auditOut = nil
	}

	ks, err := auth.LoadKeystore(keystorePath)
	if err != nil {
		return fmt.Errorf("load keystore %s: %w", keystorePath, err)
	}
	ks.SetLogFunc(log.Printf)

	loopbackCA, err := proxy.NewLoopbackCA()
	if err != nil {
		return fmt.Errorf("init loopback CA: %w", err)
	}
	loopbackCAPath := filepath.Join(filepath.Dir(sockPath), "loopback-ca.pem")
	if err := fileutil.WriteAtomic(loopbackCAPath, loopbackCA.CertPEM(), fileutil.AtomicWriteOptions{
		Perm:     0o640,
		DirPerm:  os.ModeSetgid | 0o770,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		log.Printf("[agbr-gateway] warning: could not persist public loopback CA PEM to %s: %v", loopbackCAPath, err)
	}

	splitProxy := proxy.NewSplitProxy(proxy.SplitProxyConfig{
		DirectAllowCIDRs:   allowCIDRs,
		DirectAllowPorts:   allowPorts,
		DirectAllowDomains: allowDomains,
		DirectDenyDomains:  denyDomains,
		EgressProxy:        egressProxy,
		LoopbackCA:         loopbackCA,
	})

	gwServer, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:           ks,
		SplitProxy:         splitProxy,
		LoopbackCA:         loopbackCA,
		BrowserSockPath:    sockPath,
		ProxyAdvertise:     proxyAdvertise,
		ServerVersion:      version,
		YamuxLogOutput:     os.Stderr,
		AllowedHosts:       allowedHosts,
		AllowedOrigins:     allowedOrigins,
		DirectSessionTTL:   directSessionTTL,
		TunnelResumeGrace:  time.Duration(resumeGraceMs) * time.Millisecond,
		AuditOutput:        auditOut,
		AuthMaxFailsPerMin: authMaxFails,
		RequireClientCert:  tlsClientCAFile != "",
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if syncErr := gwServer.SyncLoopbackCA(ctx); syncErr != nil {
		log.Printf("[agbr-gateway] initial loopback CA push deferred (will retry): %v", syncErr)
	}

	internalIP, err := gateway.DiscoverInternalProxyIP(explicitBindIP, proxyPeer)
	if err != nil {
		return err
	}
	proxyBindAddr, err := proxy.DiscoverInternalBindAddr(internalIP, proxyPort)
	if err != nil {
		return err
	}

	go ks.Watch(ctx, auth.DefaultPollInterval, func(revokedKids []string) {
		log.Printf("[agbr-gateway] revoked keys detected (%v); disconnecting matching tunnels", revokedKids)
		gwServer.RevokeKids(revokedKids)
	})

	proxyHTTP := &http.Server{
		Addr:              proxyBindAddr,
		Handler:           splitProxy,
		ReadHeaderTimeout: 30 * time.Second,
	}
	gatewayHTTP := &http.Server{
		Addr:              net.JoinHostPort(listenHost, strconv.Itoa(listenPort)),
		Handler:           gwServer,
		ReadHeaderTimeout: 30 * time.Second,
	}
	var gatewayTLS *tls.Config
	if tlsCertFile != "" || tlsKeyFile != "" {
		if tlsCertFile == "" || tlsKeyFile == "" {
			return errors.New("both GATEWAY_TLS_CERT and GATEWAY_TLS_KEY must be set together")
		}
		cert, certErr := tls.LoadX509KeyPair(tlsCertFile, tlsKeyFile)
		if certErr != nil {
			return fmt.Errorf("load gateway TLS keypair: %w", certErr)
		}
		gatewayTLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"}, // Keep HTTP/1.1 for /v1/tunnel & /v1/tunnel-ws upgrades.
		}
		if tlsClientCAFile != "" {
			caPEM, caErr := os.ReadFile(tlsClientCAFile)
			if caErr != nil {
				return fmt.Errorf("read GATEWAY_TLS_CLIENT_CA %s: %w", tlsClientCAFile, caErr)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return fmt.Errorf("no valid CA certs found in GATEWAY_TLS_CLIENT_CA %s", tlsClientCAFile)
			}
			gatewayTLS.ClientCAs = pool
			// Verify any presented client certificate at TLS handshake; gateway.Server enforces
			// VerifiedChains on /v1/tunnel, /v1/tunnel-ws, and /mcp while keeping loopback /health working.
			gatewayTLS.ClientAuth = tls.VerifyClientCertIfGiven
		}
		gatewayHTTP.TLSConfig = gatewayTLS
	}

	proxyLn, err := net.Listen("tcp", proxyBindAddr)
	if err != nil {
		return fmt.Errorf("listen split-proxy %s: %w", proxyBindAddr, err)
	}
	gwLn, err := net.Listen("tcp", gatewayHTTP.Addr)
	if err != nil {
		_ = proxyLn.Close()
		return fmt.Errorf("listen gateway %s: %w", gatewayHTTP.Addr, err)
	}
	if gatewayTLS != nil {
		gwLn = tls.NewListener(gwLn, gatewayTLS)
	}

	log.Printf("[agbr-gateway] listening gateway=%s tls=%v mtls=%v split-proxy=%s uds=%s", gatewayHTTP.Addr, gatewayTLS != nil, tlsClientCAFile != "", proxyBindAddr, sockPath)

	errCh := make(chan error, 2)
	go func() {
		if serveErr := proxyHTTP.Serve(proxyLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("split-proxy serve: %w", serveErr)
		}
	}()
	go func() {
		if serveErr := gatewayHTTP.Serve(gwLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("gateway serve: %w", serveErr)
		}
	}()

	select {
	case <-ctx.Done():
		// Bound HTTP drain to 4s so long-polling requests cannot consume the entire stop budget
		// before gwServer.Close() tears down tunnels and notifies agbr-browser.
		gwShutdownCtx, gwCancel := context.WithTimeout(context.Background(), 4*time.Second)
		_ = gatewayHTTP.Shutdown(gwShutdownCtx)
		gwCancel()
		gwServer.Close()
		proxyShutdownCtx, proxyCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = proxyHTTP.Shutdown(proxyShutdownCtx)
		proxyCancel()
		return nil
	case serveErr := <-errCh:
		_ = gatewayHTTP.Close()
		_ = proxyHTTP.Close()
		gwServer.Close()
		return serveErr
	}
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Printf("[agbr-gateway] warning: ignoring invalid integer %s=%q (using default %d)", key, raw, fallback)
		return fallback
	}
	return n
}

func envNonNegInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		log.Printf("[agbr-gateway] warning: ignoring invalid non-negative integer %s=%q (using default %d)", key, raw, fallback)
		return fallback
	}
	return n
}

func parseCommaCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	return proxy.ParseCIDRList(strings.Split(raw, ","))
}

func parseCommaStrings(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseCommaPorts(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		n, err := strconv.Atoi(trimmed)
		if err == nil && n >= 1 && n <= 65535 {
			out = append(out, n)
		} else {
			log.Printf("[agbr-gateway] warning: ignoring invalid port %q in DIRECT_ALLOW_PORTS", trimmed)
		}
	}
	return out
}
