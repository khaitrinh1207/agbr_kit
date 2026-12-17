// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// InternalNoncePath is the loopback-only bearer-authenticated endpoint used by sibling
	// agbr processes targeting the same remote server to reuse one Live View host/port.
	InternalNoncePath = "/_internal/nonce"

	// EnvRegistryDir overrides the directory storing shared Live View discovery metadata.
	EnvRegistryDir = "AGBR_UI_REGISTRY_DIR"

	registryLockTimeout  = 15 * time.Second
	registryLockPoll     = 40 * time.Millisecond
	registryStaleLockAge = 30 * time.Second
	sharedProbeTimeout   = 1500 * time.Millisecond
)

// TargetFingerprint identifies the remote agbr-kit gateway targeted by a Live View server.
// Only processes with an identical fingerprint (including hashed connect key) may share one UI port.
type TargetFingerprint struct {
	SSHHost      string
	GatewayPort  int
	SSHBinary    string
	SSHExtraArgs []string
	ConnectKey   string
}

// ComputeTargetHash returns a deterministic, non-reversible 32-hex-char target identifier.
func ComputeTargetHash(fp TargetFingerprint) string {
	keyDigest := sha256.Sum256([]byte(strings.TrimSpace(fp.ConnectKey)))
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	writePart(strings.ToLower(strings.TrimSpace(fp.SSHHost)))
	writePart(fmt.Sprintf("%d", fp.GatewayPort))
	writePart(strings.TrimSpace(fp.SSHBinary))
	for _, arg := range fp.SSHExtraArgs {
		writePart(arg)
	}
	writePart(hex.EncodeToString(keyDigest[:]))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// RegistryEntry describes an active local Live View server on 127.0.0.1.
type RegistryEntry struct {
	TargetHash   string `json:"targetHash"`
	PID          int    `json:"pid"`
	Port         int    `json:"port"`
	ControlToken string `json:"controlToken"`
	StartedAt    string `json:"startedAt"`
}

// Registry persists owner-only (0700/0600) discovery entries so multiple MCP sessions
// targeting the same agbr-kit server reuse one local Live View port and tunnel.
type Registry struct {
	dir string
}

// DefaultRegistryDir returns the owner-only cache directory for shared Live View discovery.
func DefaultRegistryDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv(EnvRegistryDir)); custom != "" {
		return custom, nil
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "agbr", "live-ui"), nil
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("agbr-ui-%d", os.Getuid())), nil
}

// NewRegistry creates a Registry backed by dir (or DefaultRegistryDir when dir is empty).
func NewRegistry(dir string) (*Registry, error) {
	resolved := strings.TrimSpace(dir)
	if resolved == "" {
		var err error
		resolved, err = DefaultRegistryDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(resolved, 0o700); err != nil {
		return nil, fmt.Errorf("create live-ui registry dir: %w", err)
	}
	_ = os.Chmod(resolved, 0o700)
	return &Registry{dir: resolved}, nil
}

func (r *Registry) entryPath(targetHash string) string {
	return filepath.Join(r.dir, sanitizeHash(targetHash)+".json")
}

func (r *Registry) lockPath(targetHash string) string {
	return filepath.Join(r.dir, sanitizeHash(targetHash)+".lock")
}

func (r *Registry) cookiePath(targetHash string) string {
	return filepath.Join(r.dir, sanitizeHash(targetHash)+".cookie")
}

// LoadOrCreateCookieSecret returns the owner-only (0600) persistent agbr_ui session cookie secret
// for targetHash so a browser paired once via ?nonce= stays authenticated across restarts.
// Publication writes to a 0600 temp file first and links it atomically so concurrent callers
// never observe a 0-byte partially written file.
func (r *Registry) LoadOrCreateCookieSecret(targetHash string) (string, error) {
	cp := r.cookiePath(targetHash)
	readValid := func() (string, bool) {
		raw, err := os.ReadFile(cp)
		if err != nil {
			return "", false
		}
		tok := strings.TrimSpace(string(raw))
		if len(tok) < 32 {
			return "", false
		}
		return tok, true
	}
	if tok, ok := readValid(); ok {
		return tok, nil
	}

	tok, err := randomToken(32)
	if err != nil {
		return "", fmt.Errorf("generate persistent ui cookie secret: %w", err)
	}
	tmp, err := os.CreateTemp(r.dir, ".cookie-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp ui cookie secret: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("chmod persistent ui cookie secret: %w", err)
	}
	if _, err := tmp.WriteString(tok + "\n"); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write persistent ui cookie secret: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close persistent ui cookie secret: %w", err)
	}

	for attempt := 0; attempt < 2; attempt++ {
		linkErr := os.Link(tmpPath, cp)
		if linkErr == nil {
			return tok, nil
		}
		if os.IsExist(linkErr) {
			if existing, ok := readValid(); ok {
				return existing, nil
			}
			// Corrupt existing file: replace atomically via rename.
			if err := os.Rename(tmpPath, cp); err == nil {
				return tok, nil
			}
			continue
		}
		// Fallback for filesystems that disallow hard links (e.g. FAT/exFAT).
		if err := os.Rename(tmpPath, cp); err == nil {
			return tok, nil
		}
		return "", fmt.Errorf("publish persistent ui cookie secret: %w", linkErr)
	}
	return "", errors.New("unable to persist ui cookie secret")
}

func sanitizeHash(h string) string {
	var b strings.Builder
	b.Grow(len(h))
	for _, ch := range h {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

// WithLock acquires a per-target file lock so concurrent MCP sessions serialize UI startup.
func (r *Registry) WithLock(ctx context.Context, targetHash string, fn func() error) error {
	lp := r.lockPath(targetHash)
	deadline := time.Now().Add(registryLockTimeout)

	for {
		f, err := os.OpenFile(lp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			defer func() { _ = os.Remove(lp) }()
			return fn()
		}
		if !os.IsExist(err) {
			return fmt.Errorf("acquire live-ui lock: %w", err)
		}
		if fi, statErr := os.Stat(lp); statErr == nil && time.Since(fi.ModTime()) > registryStaleLockAge {
			_ = os.Remove(lp)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for live-ui registry lock")
		}
		timer := time.NewTimer(registryLockPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Read returns the stored entry for targetHash, or (nil, nil) if absent or corrupt.
func (r *Registry) Read(targetHash string) (*RegistryEntry, error) {
	raw, err := os.ReadFile(r.entryPath(targetHash))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var entry RegistryEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, nil
	}
	if entry.Port <= 0 || entry.Port > 65535 || strings.TrimSpace(entry.ControlToken) == "" {
		return nil, nil
	}
	return &entry, nil
}

// Write atomically persists an owner-only (0600) registry entry.
func (r *Registry) Write(entry RegistryEntry) error {
	if entry.TargetHash == "" || entry.Port <= 0 || entry.ControlToken == "" {
		return errors.New("invalid live-ui registry entry")
	}
	if entry.StartedAt == "" {
		entry.StartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.dir, ".reg-*.tmp")
	if err != nil {
		return fmt.Errorf("create registry temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, r.entryPath(entry.TargetHash)); err != nil {
		cleanup()
		return err
	}
	return nil
}

// DeleteIfOwned removes the registry entry only if it still matches pid and port.
func (r *Registry) DeleteIfOwned(targetHash string, pid, port int) {
	cur, err := r.Read(targetHash)
	if err != nil || cur == nil {
		return
	}
	if cur.PID == pid && cur.Port == port {
		_ = os.Remove(r.entryPath(targetHash))
	}
}

type internalNonceRequest struct {
	SessionID   string `json:"sessionId,omitempty"`
	SessionName string `json:"sessionName,omitempty"`
	ProbeOnly   bool   `json:"probeOnly,omitempty"`
}

type internalNonceResponse struct {
	OK   bool   `json:"ok"`
	URL  string `json:"url,omitempty"`
	Port int    `json:"port"`
}

// ProbeSharedServer verifies an already-running local Live View server is healthy and
// refreshes its activity timestamp WITHOUT minting or evicting any pending pairing nonces.
func ProbeSharedServer(ctx context.Context, entry *RegistryEntry) (int, error) {
	_, port, err := callInternalNonce(ctx, entry, internalNonceRequest{ProbeOnly: true})
	return port, err
}

// RequestSharedNonce asks an already-running local Live View server to mint a fresh single-use
// ?nonce=...#session=... URL on its existing port. Uses a direct non-proxied loopback client.
func RequestSharedNonce(ctx context.Context, entry *RegistryEntry, sessionID string) (string, int, error) {
	return RequestSharedNonceForSession(ctx, entry, sessionID, "")
}

// RequestSharedNonceForSession mints a fresh single-use ?nonce=...#session=<id>&name=<name> URL
// on an already-running local Live View server.
func RequestSharedNonceForSession(ctx context.Context, entry *RegistryEntry, sessionID, sessionName string) (string, int, error) {
	return callInternalNonce(ctx, entry, internalNonceRequest{
		SessionID:   strings.TrimSpace(sessionID),
		SessionName: strings.TrimSpace(sessionName),
	})
}

func callInternalNonce(ctx context.Context, entry *RegistryEntry, bodyReq internalNonceRequest) (string, int, error) {
	if entry == nil || entry.Port <= 0 || entry.Port > 65535 || strings.TrimSpace(entry.ControlToken) == "" {
		return "", 0, errors.New("invalid registry entry")
	}
	probeCtx, cancel := context.WithTimeout(ctx, sharedProbeTimeout)
	defer cancel()

	payload, err := json.Marshal(bodyReq)
	if err != nil {
		return "", 0, err
	}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d%s", entry.Port, InternalNoncePath)
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+entry.ControlToken)

	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: sharedProbeTimeout}).DialContext,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   sharedProbeTimeout,
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("shared live-view returned HTTP %d", resp.StatusCode)
	}

	var parsed internalNonceResponse
	if err := json.Unmarshal(body, &parsed); err != nil || !parsed.OK {
		return "", 0, errors.New("malformed shared live-view nonce response")
	}
	if bodyReq.ProbeOnly {
		return "", entry.Port, nil
	}
	if parsed.URL == "" {
		return "", 0, errors.New("malformed shared live-view nonce response")
	}
	expectedPrefix := fmt.Sprintf("http://127.0.0.1:%d/?nonce=", entry.Port)
	if !strings.HasPrefix(parsed.URL, expectedPrefix) {
		return "", 0, errors.New("unexpected shared live-view URL origin")
	}
	return parsed.URL, entry.Port, nil
}
