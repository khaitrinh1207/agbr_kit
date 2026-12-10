// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	KeyPrefix           = "agbr_v1_"
	KeystoreVersion     = 1
	kidRandomBytes      = 5
	kidEncodedLen       = 8
	secretRandomBytes   = 32
	secretEncodedLen    = 43
	sha256HexLen        = 64
	DefaultPollInterval = 2 * time.Second

	// EnvAllowRelaxedKeystorePerm disables the 0600 mode check for WSL2/Windows bind mounts.
	EnvAllowRelaxedKeystorePerm = "AGBR_ALLOW_RELAXED_KEYSTORE_PERM"
)

var base32LowerNoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// ParsedKey holds the validated segments of an agbr_v1_<kid>_<secret> connect key.
type ParsedKey struct {
	Raw    string
	Kid    string
	Secret string
}

// KeyRecord is one hashed key entry persisted inside keys.json.
type KeyRecord struct {
	Kid       string  `json:"kid"`
	SHA256Hex string  `json:"sha256Hex"`
	ClientID  string  `json:"clientId"`
	Label     string  `json:"label"`
	CreatedAt string  `json:"createdAt"`
	RevokedAt *string `json:"revokedAt"`
}

// KeystoreFile is the on-disk JSON schema of keys.json.
type KeystoreFile struct {
	Version int         `json:"version"`
	Keys    []KeyRecord `json:"keys"`
}

type fileIdentity struct {
	modTime time.Time
	size    int64
	inode   uint64
}

// Keystore provides concurrency-safe constant-time key validation and hot reload.
type Keystore struct {
	path string

	mu      sync.RWMutex
	records []KeyRecord
	lastID  fileIdentity
}

// GenerateKey mints a new agbr_v1_<kid>_<secret> connect key and its hashed KeyRecord.
func GenerateKey(clientID, label string) (string, KeyRecord, error) {
	var kidBytes [kidRandomBytes]byte
	if _, err := rand.Read(kidBytes[:]); err != nil {
		return "", KeyRecord{}, fmt.Errorf("generate kid randomness: %w", err)
	}
	kid := strings.ToLower(base32LowerNoPad.EncodeToString(kidBytes[:]))

	var secretBytes [secretRandomBytes]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return "", KeyRecord{}, fmt.Errorf("generate secret randomness: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])

	raw := KeyPrefix + kid + "_" + secret
	if strings.TrimSpace(clientID) == "" {
		clientID = "client-" + kid
	}
	if strings.TrimSpace(label) == "" {
		label = "default"
	}

	record := KeyRecord{
		Kid:       kid,
		SHA256Hex: hashConnectKey(raw),
		ClientID:  clientID,
		Label:     label,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		RevokedAt: nil,
	}
	return raw, record, nil
}

// ParseConnectKey validates and splits an agbr_v1_<kid>_<secret> connect key.
func ParseConnectKey(raw string) (ParsedKey, error) {
	if !strings.HasPrefix(raw, KeyPrefix) {
		return ParsedKey{}, errors.New("connect key must start with agbr_v1_")
	}
	rest := strings.TrimPrefix(raw, KeyPrefix)
	sep := strings.IndexByte(rest, '_')
	if sep != kidEncodedLen {
		return ParsedKey{}, errors.New("connect key kid must be 8 base32 characters")
	}
	kid := rest[:sep]
	secret := rest[sep+1:]
	if !isValidKid(kid) {
		return ParsedKey{}, errors.New("connect key kid contains invalid base32 characters")
	}
	if len(secret) != secretEncodedLen {
		return ParsedKey{}, errors.New("connect key secret must be 43 base64url characters")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) != secretRandomBytes {
		return ParsedKey{}, errors.New("connect key secret is not valid 32-byte base64url")
	}
	return ParsedKey{Raw: raw, Kid: kid, Secret: secret}, nil
}

// KeystoreWriteOwner optionally specifies UID/GID applied before atomic rename when running as root.
type KeystoreWriteOwner struct {
	UID int
	GID int
}

// DefaultKeystoreOwner disables chown when writing keys.json.
var DefaultKeystoreOwner = KeystoreWriteOwner{UID: -1, GID: -1}

// LoadKeystore loads and validates keys.json from path, failing closed if zero active keys exist.
func LoadKeystore(path string) (*Keystore, error) {
	records, identity, err := readAndValidateKeystore(path, false)
	if err != nil {
		return nil, err
	}
	return &Keystore{
		path:    path,
		records: records,
		lastID:  identity,
	}, nil
}

// ReadKeystoreRecords reads all records from keys.json even when zero active keys remain (for `keys list`).
func ReadKeystoreRecords(path string) ([]KeyRecord, error) {
	records, _, err := readAndValidateKeystore(path, true)
	return records, err
}

// Validate checks a raw connect key using constant-time SHA-256 hash comparison.
func (ks *Keystore) Validate(raw string) (KeyRecord, error) {
	if strings.TrimSpace(raw) == "" {
		return KeyRecord{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyMissing,
			Message:     "Missing Authorization Bearer connect key",
			Remediation: "Configure a connect key via agbr init",
		})
	}
	if _, err := ParseConnectKey(raw); err != nil {
		return KeyRecord{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     "Malformed or invalid connect key",
			Remediation: "Verify the connect key in ~/.agbr/profiles.json or generate a new one via agbr keys create",
		})
	}

	candidateHash := []byte(hashConnectKey(raw))

	ks.mu.RLock()
	records := ks.records
	ks.mu.RUnlock()

	var matched KeyRecord
	found := false
	// Scan every record so validation latency does not reveal keystore index.
	for _, rec := range records {
		if subtle.ConstantTimeCompare([]byte(rec.SHA256Hex), candidateHash) == 1 {
			matched = rec
			found = true
		}
	}
	if !found {
		return KeyRecord{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyInvalid,
			Message:     "Invalid connect key",
			Remediation: "Verify the connect key or generate a new one via agbr keys create",
		})
	}
	if matched.RevokedAt != nil {
		return KeyRecord{}, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAuth,
			Code:        protocol.CodeKeyRevoked,
			Message:     fmt.Sprintf("Connect key %s has been revoked", matched.Kid),
			Remediation: "Create a new key via agbr keys create and update your profile with agbr init",
		})
	}
	return matched, nil
}

// List returns a copy of all currently loaded key records.
func (ks *Keystore) List() []KeyRecord {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	out := make([]KeyRecord, len(ks.records))
	copy(out, ks.records)
	return out
}

// Watch polls keys.json mtime and inode via os.Stat and hot-reloads on atomic rename.
// On parse or transient I/O errors it retains the last valid keystore. When previously
// active keys are revoked or removed, onRevoked is called with their sorted kid values.
func (ks *Keystore) Watch(ctx context.Context, pollInterval time.Duration, onRevoked func(revokedKids []string)) {
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ks.reloadIfChanged(onRevoked)
		}
	}
}

func (ks *Keystore) reloadIfChanged(onRevoked func(revokedKids []string)) {
	info, err := os.Stat(ks.path)
	if err != nil {
		return
	}
	currentID := buildFileIdentity(info)

	ks.mu.RLock()
	unchanged := currentID == ks.lastID
	ks.mu.RUnlock()
	if unchanged {
		return
	}

	records, freshID, err := readAndValidateKeystore(ks.path, true)
	if err != nil {
		return
	}

	ks.mu.Lock()
	prevRecords := ks.records
	ks.records = records
	ks.lastID = freshID
	ks.mu.Unlock()

	revoked := diffRevokedKids(prevRecords, records)
	if len(revoked) > 0 && onRevoked != nil {
		onRevoked(revoked)
	}
}

// Add appends a newly generated connect key to keys.json (creating the file if absent).
func Add(path, clientID, label string) (string, KeyRecord, error) {
	return AddOwned(path, AddKeyOptions{ClientID: clientID, Label: label, Owner: DefaultKeystoreOwner})
}

// AddKeyOptions configures adding a new connect key with optional pre-rename root ownership.
type AddKeyOptions struct {
	ClientID string
	Label    string
	Owner    KeystoreWriteOwner
}

// AddOwned appends a newly generated connect key and applies Owner before atomic rename.
func AddOwned(path string, opts AddKeyOptions) (string, KeyRecord, error) {
	file, err := loadKeystoreFileForMutation(path, true)
	if err != nil {
		return "", KeyRecord{}, err
	}
	raw, rec, err := GenerateKey(opts.ClientID, opts.Label)
	if err != nil {
		return "", KeyRecord{}, err
	}
	file.Keys = append(file.Keys, rec)
	if err := writeKeystoreAtomic(path, file, opts.Owner); err != nil {
		return "", KeyRecord{}, err
	}
	return raw, rec, nil
}

// Rotate creates a replacement key preserving clientId and label, and immediately revokes kid.
func Rotate(path, kid string) (string, KeyRecord, error) {
	return RotateOwned(path, kid, DefaultKeystoreOwner)
}

// RotateOwned rotates kid and applies owner before atomic rename.
func RotateOwned(path, kid string, owner KeystoreWriteOwner) (string, KeyRecord, error) {
	file, err := loadKeystoreFileForMutation(path, false)
	if err != nil {
		return "", KeyRecord{}, err
	}

	targetIdx := -1
	for i := range file.Keys {
		if file.Keys[i].Kid == kid {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return "", KeyRecord{}, fmt.Errorf("key %q not found", kid)
	}
	if file.Keys[targetIdx].RevokedAt != nil {
		return "", KeyRecord{}, fmt.Errorf("key %q is already revoked", kid)
	}

	oldRec := file.Keys[targetIdx]
	raw, newRec, err := GenerateKey(oldRec.ClientID, oldRec.Label)
	if err != nil {
		return "", KeyRecord{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	file.Keys[targetIdx].RevokedAt = &now
	file.Keys = append(file.Keys, newRec)

	if err := writeKeystoreAtomic(path, file, owner); err != nil {
		return "", KeyRecord{}, err
	}
	return raw, newRec, nil
}

// Revoke marks kid as revoked in keys.json via atomic temp-file rename.
func Revoke(path, kid string) error {
	return RevokeOwned(path, kid, DefaultKeystoreOwner)
}

// RevokeOwned marks kid as revoked and applies owner before atomic rename.
func RevokeOwned(path, kid string, owner KeystoreWriteOwner) error {
	file, err := loadKeystoreFileForMutation(path, false)
	if err != nil {
		return err
	}
	for i := range file.Keys {
		if file.Keys[i].Kid == kid {
			if file.Keys[i].RevokedAt != nil {
				return fmt.Errorf("key %q is already revoked", kid)
			}
			now := time.Now().UTC().Format(time.RFC3339)
			file.Keys[i].RevokedAt = &now
			return writeKeystoreAtomic(path, file, owner)
		}
	}
	return fmt.Errorf("key %q not found", kid)
}

func readAndValidateKeystore(path string, allowZeroActive bool) ([]KeyRecord, fileIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fileIdentity{}, fmt.Errorf("stat keystore %s: %w", path, err)
	}
	if err := checkKeystorePermissions(info); err != nil {
		return nil, fileIdentity{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fileIdentity{}, fmt.Errorf("read keystore %s: %w", path, err)
	}
	var file KeystoreFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fileIdentity{}, fmt.Errorf("parse keystore %s: %w", path, err)
	}
	if err := validateKeystoreFile(file, allowZeroActive); err != nil {
		return nil, fileIdentity{}, err
	}
	return file.Keys, buildFileIdentity(info), nil
}

func loadKeystoreFileForMutation(path string, allowCreate bool) (KeystoreFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if allowCreate && errors.Is(err, os.ErrNotExist) {
			return KeystoreFile{Version: KeystoreVersion, Keys: []KeyRecord{}}, nil
		}
		return KeystoreFile{}, fmt.Errorf("read keystore %s: %w", path, err)
	}
	var file KeystoreFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return KeystoreFile{}, fmt.Errorf("parse keystore %s: %w", path, err)
	}
	if err := validateKeystoreFile(file, true); err != nil {
		return KeystoreFile{}, err
	}
	return file, nil
}

func validateKeystoreFile(file KeystoreFile, allowZeroActive bool) error {
	if file.Version != KeystoreVersion {
		return fmt.Errorf("unsupported keystore version %d (want %d)", file.Version, KeystoreVersion)
	}
	seenKids := make(map[string]struct{}, len(file.Keys))
	activeCount := 0
	for _, rec := range file.Keys {
		if !isValidKid(rec.Kid) {
			return fmt.Errorf("invalid kid %q in keystore", rec.Kid)
		}
		if _, dup := seenKids[rec.Kid]; dup {
			return fmt.Errorf("duplicate kid %q in keystore", rec.Kid)
		}
		seenKids[rec.Kid] = struct{}{}

		if !isValidSHA256Hex(rec.SHA256Hex) {
			return fmt.Errorf("invalid sha256Hex for kid %q", rec.Kid)
		}
		if strings.TrimSpace(rec.ClientID) == "" {
			return fmt.Errorf("empty clientId for kid %q", rec.Kid)
		}
		if rec.RevokedAt == nil {
			activeCount++
		}
	}
	if !allowZeroActive && activeCount == 0 {
		return errors.New("keystore has zero active keys (fail-closed)")
	}
	return nil
}

func checkKeystorePermissions(info os.FileInfo) error {
	if runtime.GOOS == "windows" || os.Getenv(EnvAllowRelaxedKeystorePerm) == "1" {
		return nil
	}
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return fmt.Errorf("keystore permissions %04o are too open (require 0600)", mode)
	}
	return nil
}

func writeKeystoreAtomic(path string, file KeystoreFile, owner KeystoreWriteOwner) error {
	payload, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode keystore: %w", err)
	}
	payload = append(payload, '\n')
	return fileutil.WriteAtomic(path, payload, fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o700,
		ChownUID: owner.UID,
		ChownGID: owner.GID,
	})
}

func diffRevokedKids(prev, next []KeyRecord) []string {
	nextActive := make(map[string]struct{}, len(next))
	for _, rec := range next {
		if rec.RevokedAt == nil {
			nextActive[rec.Kid] = struct{}{}
		}
	}
	var revoked []string
	for _, rec := range prev {
		if rec.RevokedAt != nil {
			continue
		}
		if _, stillActive := nextActive[rec.Kid]; !stillActive {
			revoked = append(revoked, rec.Kid)
		}
	}
	sort.Strings(revoked)
	return revoked
}

func buildFileIdentity(info os.FileInfo) fileIdentity {
	return fileIdentity{
		modTime: info.ModTime(),
		size:    info.Size(),
		inode:   fileInode(info),
	}
}

func hashConnectKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func isValidKid(kid string) bool {
	if len(kid) != kidEncodedLen {
		return false
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func isValidSHA256Hex(v string) bool {
	if len(v) != sha256HexLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isDigit := c >= '0' && c <= '9'
		isHex := c >= 'a' && c <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}
