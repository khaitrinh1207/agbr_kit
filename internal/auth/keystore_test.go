// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func TestGenerateAndParseConnectKey(t *testing.T) {
	t.Parallel()

	raw, rec, err := auth.GenerateKey("", "laptop")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	parsed, err := auth.ParseConnectKey(raw)
	if err != nil {
		t.Fatalf("ParseConnectKey(%q): %v", raw, err)
	}
	if parsed.Kid != rec.Kid {
		t.Fatalf("kid mismatch: parsed=%q record=%q", parsed.Kid, rec.Kid)
	}
	if rec.ClientID != "client-"+rec.Kid {
		t.Fatalf("default clientId=%q, want %q", rec.ClientID, "client-"+rec.Kid)
	}
	if len(rec.SHA256Hex) != 64 {
		t.Fatalf("sha256Hex len=%d, want 64", len(rec.SHA256Hex))
	}

	badKeys := []string{
		"",
		"wrong_prefix",
		"agbr_v1_short_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"agbr_v1_ABCD2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // uppercase kid
		"agbr_v1_abcd0189_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // invalid base32 chars 0,1,8,9
		"agbr_v1_abcd2345_shortsecret",
		"agbr_v1_abcd2345_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // padded base64
	}
	for _, k := range badKeys {
		if _, err := auth.ParseConnectKey(k); err == nil {
			t.Errorf("ParseConnectKey(%q) succeeded, expected error", k)
		}
	}
}

func TestLoadKeystorePermissionsAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")

	// Empty keys list fails closed.
	empty := `{"version":1,"keys":[]}`
	if err := os.WriteFile(path, []byte(empty), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadKeystore(path); err == nil {
		t.Fatal("expected fail-closed error for empty keystore")
	}

	raw, _, err := auth.Add(path, "dev-a", "primary")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	ks, err := auth.LoadKeystore(path)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}
	got, err := ks.Validate(raw)
	if err != nil {
		t.Fatalf("Validate valid key: %v", err)
	}
	if got.ClientID != "dev-a" {
		t.Fatalf("clientId=%q, want dev-a", got.ClientID)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := auth.LoadKeystore(path); err == nil {
			t.Fatal("expected error for 0644 keystore permissions")
		}
		t.Setenv(auth.EnvAllowRelaxedKeystorePerm, "1")
		if _, err := auth.LoadKeystore(path); err != nil {
			t.Fatalf("expected relaxed permission override to pass: %v", err)
		}
	}
}

func TestValidateInvalidMissingAndRevoked(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "keys.json")
	rawA, recA, err := auth.Add(path, "team-alpha", "first")
	if err != nil {
		t.Fatalf("Add first: %v", err)
	}
	rawB, recB, err := auth.Add(path, "team-beta", "second")
	if err != nil {
		t.Fatalf("Add second: %v", err)
	}
	if err := auth.Revoke(path, recA.Kid); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	ks, err := auth.LoadKeystore(path)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}

	if _, err := ks.Validate(""); !protocol.IsCode(err, protocol.CodeKeyMissing) {
		t.Fatalf("empty key err=%v, want CodeKeyMissing", err)
	}
	if _, err := ks.Validate("not-a-key"); !protocol.IsCode(err, protocol.CodeKeyInvalid) {
		t.Fatalf("malformed key err=%v, want CodeKeyInvalid", err)
	}
	otherRaw, _, err := auth.GenerateKey("other", "other")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Validate(otherRaw); !protocol.IsCode(err, protocol.CodeKeyInvalid) {
		t.Fatalf("unknown key err=%v, want CodeKeyInvalid", err)
	}

	_, err = ks.Validate(rawA)
	if !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("revoked key err=%v, want CodeKeyRevoked", err)
	}
	if !strings.Contains(err.Error(), recA.Kid) {
		t.Fatalf("revoked error %q does not mention kid %s", err.Error(), recA.Kid)
	}

	validRec, err := ks.Validate(rawB)
	if err != nil || validRec.Kid != recB.Kid {
		t.Fatalf("active key failed: rec=%+v err=%v", validRec, err)
	}
}

func TestRotatePreservesClientIDAndRevokesOldKey(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "keys.json")
	oldRaw, oldRec, err := auth.Add(path, "dev-owner", "workstation")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	newRaw, newRec, err := auth.Rotate(path, oldRec.Kid)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newRec.ClientID != oldRec.ClientID || newRec.Label != oldRec.Label {
		t.Fatalf("rotated record did not preserve clientId/label: old=%+v new=%+v", oldRec, newRec)
	}
	if newRec.Kid == oldRec.Kid {
		t.Fatal("rotated key reused old kid")
	}

	ks, err := auth.LoadKeystore(path)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}
	if _, err := ks.Validate(oldRaw); !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("old key err=%v, want CodeKeyRevoked", err)
	}
	if _, err := ks.Validate(newRaw); err != nil {
		t.Fatalf("new key failed validation: %v", err)
	}
}

func TestWatchHotReloadRevocationKeepsLastGoodAndRaceSafe(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "keys.json")
	rawA, recA, err := auth.Add(path, "client-a", "a")
	if err != nil {
		t.Fatal(err)
	}
	rawB, _, err := auth.Add(path, "client-b", "b")
	if err != nil {
		t.Fatal(err)
	}

	ks, err := auth.LoadKeystore(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	revokedCh := make(chan []string, 4)
	go ks.Watch(ctx, 20*time.Millisecond, func(kids []string) {
		revokedCh <- kids
	})

	// Concurrent readers during hot reload and malformed write.
	var wg sync.WaitGroup
	stopReaders := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_, _ = ks.Validate(rawA)
					_, _ = ks.Validate(rawB)
					_ = ks.List()
				}
			}
		}()
	}

	// Write malformed JSON — watcher must preserve last-good keystore.
	if err := os.WriteFile(path, []byte("{broken json"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := ks.Validate(rawB); err != nil {
		t.Fatalf("valid key failed after malformed write (did not retain last-good): %v", err)
	}

	// Rewrite valid keystore with recA revoked via atomic write.
	now := time.Now().UTC().Format(time.RFC3339)
	revokedCopy := recA
	revokedCopy.RevokedAt = &now
	var activeB auth.KeyRecord
	for _, r := range ks.List() {
		if r.Kid != recA.Kid {
			activeB = r
		}
	}
	updated := auth.KeystoreFile{Version: auth.KeystoreVersion, Keys: []auth.KeyRecord{revokedCopy, activeB}}
	payload, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := path + ".new"
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		t.Fatal(err)
	}

	select {
	case kids := <-revokedCh:
		if len(kids) != 1 || kids[0] != recA.Kid {
			t.Fatalf("revokedKids=%v, want [%s]", kids, recA.Kid)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for hot-reload revocation callback")
	}

	if _, err := ks.Validate(rawA); !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("expected rawA to be revoked after reload, got %v", err)
	}
	if _, err := ks.Validate(rawB); err != nil {
		t.Fatalf("expected rawB to remain valid after reload, got %v", err)
	}

	close(stopReaders)
	wg.Wait()
}

func TestConfigFixtureKeysFileParity(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "fixtures", "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var doc struct {
		KeysFile auth.KeystoreFile `json:"keysFile"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode keysFile fixture: %v", err)
	}
	if doc.KeysFile.Version != auth.KeystoreVersion || len(doc.KeysFile.Keys) != 1 {
		t.Fatalf("unexpected keysFile fixture: %+v", doc.KeysFile)
	}
}

func TestKeyExpirationGracePeriodScopesAndLastUsed(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "keys.json")
	allowFalse := false
	expSoon := time.Now().UTC().Add(2 * time.Hour)
	rawScoped, recScoped, err := auth.AddOwned(path, auth.AddKeyOptions{
		ClientID:  "scoped-client",
		Label:     "scoped",
		Owner:     auth.DefaultKeystoreOwner,
		ExpiresAt: &expSoon,
		Scopes: &auth.KeyScopes{
			AllowDirectHTTP:   &allowFalse,
			AllowModeB:        &allowFalse,
			AllowLocalPorts:   &allowFalse,
			AllowedModes:      []string{"code"},
			MaxTunnels:        2,
			MaxDirectSessions: 1,
		},
	})
	if err != nil {
		t.Fatalf("AddOwned: %v", err)
	}
	if recScoped.DirectHTTPAllowed() || recScoped.ModeBAllowed() || recScoped.LocalPortsAllowed() {
		t.Fatalf("expected direct/modeB/localPorts scopes to be false: %+v", recScoped.Scopes)
	}
	if !recScoped.ModeAllowed("code") || recScoped.ModeAllowed("classic") {
		t.Fatalf("expected only code mode allowed, got classic=%v", recScoped.ModeAllowed("classic"))
	}
	if recScoped.MaxTunnelsLimit() != 2 || recScoped.MaxDirectSessionsLimit() != 1 {
		t.Fatalf("unexpected limits: tunnels=%d direct=%d", recScoped.MaxTunnelsLimit(), recScoped.MaxDirectSessionsLimit())
	}

	// Expired key is immediately rejected.
	past := time.Now().UTC().Add(-1 * time.Minute)
	rawExpired, _, err := auth.AddOwned(path, auth.AddKeyOptions{
		ClientID:  "expired-client",
		Label:     "expired",
		Owner:     auth.DefaultKeystoreOwner,
		ExpiresAt: &past,
	})
	if err != nil {
		t.Fatalf("AddOwned expired: %v", err)
	}

	ks, err := auth.LoadKeystore(path)
	if err != nil {
		t.Fatalf("LoadKeystore: %v", err)
	}
	if _, err := ks.Validate(rawExpired); !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("expected expired key to return CodeKeyRevoked, got %v", err)
	}
	validatedRec, err := ks.Validate(rawScoped)
	if err != nil {
		t.Fatalf("expected valid scoped key, got %v", err)
	}
	if validatedRec.LastUsedAt == "" {
		t.Fatal("expected LastUsedAt to be populated on validated record")
	}
	foundLastUsed := false
	for _, r := range ks.List() {
		if r.Kid == recScoped.Kid && r.LastUsedAt != "" {
			foundLastUsed = true
		}
	}
	if !foundLastUsed {
		t.Fatal("expected LastUsedAt to be populated in ks.List()")
	}

	// Rotate with short grace period: old key stays valid during grace, then expires and Watch notifies.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	expiredCh := make(chan []string, 4)
	go ks.Watch(ctx, 25*time.Millisecond, func(kids []string) {
		expiredCh <- kids
	})

	newRaw, newRec, err := auth.RotateWithOptions(path, recScoped.Kid, auth.RotateKeyOptions{
		Owner:       auth.DefaultKeystoreOwner,
		GracePeriod: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RotateWithOptions: %v", err)
	}
	if newRec.DirectHTTPAllowed() || newRec.MaxTunnelsLimit() != 2 {
		t.Fatalf("rotated key should inherit scopes: %+v", newRec.Scopes)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := ks.Validate(rawScoped); err != nil {
		t.Fatalf("old key should remain valid during grace window, got %v", err)
	}
	if _, err := ks.Validate(newRaw); err != nil {
		t.Fatalf("new rotated key should be valid immediately, got %v", err)
	}

	deadline := time.After(2 * time.Second)
	for {
		select {
		case kids := <-expiredCh:
			for _, k := range kids {
				if k == recScoped.Kid {
					goto graceExpired
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for grace-period expiration callback for kid %s", recScoped.Kid)
		}
	}
graceExpired:
	if _, err := ks.Validate(rawScoped); !protocol.IsCode(err, protocol.CodeKeyRevoked) {
		t.Fatalf("expected old key to be rejected after grace expiry, got %v", err)
	}
}
