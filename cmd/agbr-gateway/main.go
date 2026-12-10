// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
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
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", port))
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
	listenPort := envInt("GATEWAY_LISTEN_PORT", 9300)
	proxyPort := envInt("SPLIT_PROXY_PORT", gateway.DefaultProxyPort)
	proxyPeer := envString("AGBR_BROWSER_HOST", "agbr-browser")
	explicitBindIP := envString("AGBR_INTERNAL_BIND_IP", "")
	proxyAdvertise := envString("AGBR_PROXY_ADVERTISE", fmt.Sprintf("agbr-gateway:%d", proxyPort))

	allowCIDRs, err := parseCommaCIDRs(os.Getenv("DIRECT_ALLOW_CIDRS"))
	if err != nil {
		return fmt.Errorf("parse DIRECT_ALLOW_CIDRS: %w", err)
	}
	allowPorts := parseCommaPorts(os.Getenv("DIRECT_ALLOW_PORTS"))
	allowedHosts := parseCommaStrings(os.Getenv("GATEWAY_ALLOWED_HOSTS"))
	allowedOrigins := parseCommaStrings(os.Getenv("GATEWAY_ALLOWED_ORIGINS"))
	sessionTTLMs := envInt("SESSION_TTL_MS", 1800000)
	directSessionTTL := time.Duration(sessionTTLMs)*time.Millisecond + 60*time.Second

	ks, err := auth.LoadKeystore(keystorePath)
	if err != nil {
		return fmt.Errorf("load keystore %s: %w", keystorePath, err)
	}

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
		DirectAllowCIDRs: allowCIDRs,
		DirectAllowPorts: allowPorts,
		LoopbackCA:       loopbackCA,
	})

	gwServer, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:         ks,
		SplitProxy:       splitProxy,
		LoopbackCA:       loopbackCA,
		BrowserSockPath:  sockPath,
		ProxyAdvertise:   proxyAdvertise,
		ServerVersion:    version,
		YamuxLogOutput:   os.Stderr,
		AllowedHosts:     allowedHosts,
		AllowedOrigins:   allowedOrigins,
		DirectSessionTTL: directSessionTTL,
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
		Addr:              fmt.Sprintf("0.0.0.0:%d", listenPort),
		Handler:           gwServer,
		ReadHeaderTimeout: 30 * time.Second,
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

	log.Printf("[agbr-gateway] listening gateway=%s split-proxy=%s uds=%s", gatewayHTTP.Addr, proxyBindAddr, sockPath)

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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Stop accepting new HTTP requests before tearing down tunnels/sessions and waiting on cleanupWg.
		_ = gatewayHTTP.Shutdown(shutdownCtx)
		gwServer.Close()
		_ = proxyHTTP.Shutdown(shutdownCtx)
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
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n >= 1 && n <= 65535 {
			out = append(out, n)
		}
	}
	return out
}
