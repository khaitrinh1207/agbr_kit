// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
)

const maxBackupEntryBytes = 10 * 1024 * 1024

var backupRelativeFiles = []struct {
	rel  string
	perm os.FileMode
}{
	{rel: "docker-compose.yml", perm: 0o644},
	{rel: ".env", perm: 0o600},
	{rel: "chrome-seccomp.json", perm: 0o644},
	{rel: "keys/keys.json", perm: 0o600},
}

// BackupOptions configures agbr backup.
type BackupOptions struct {
	LifecycleOptions
	OutputPath string
}

// RestoreOptions configures agbr restore.
type RestoreOptions struct {
	LifecycleOptions
	ArchivePath string
}

// SupportBundleOptions configures agbr support-bundle.
type SupportBundleOptions struct {
	LifecycleOptions
	OutputPath string
	LogTail    int
}

// Backup writes a 0600 tar.gz archive of the agbr-kit state directory configuration and keystore.
func Backup(ctx context.Context, opts BackupOptions) (string, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return "", err
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		outPath = fmt.Sprintf("agbr-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	}
	outPath = fileutil.ExpandHomePath(outPath)

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	written := 0
	for _, spec := range backupRelativeFiles {
		src := filepath.Join(dir, filepath.FromSlash(spec.rel))
		info, statErr := os.Lstat(src)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("stat %s: %w", src, statErr)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to archive non-regular file %s", src)
		}
		data, readErr := os.ReadFile(src)
		if readErr != nil {
			return "", fmt.Errorf("read %s: %w", src, readErr)
		}
		if err := writeTarBytes(tw, spec.rel, data, spec.perm, info.ModTime()); err != nil {
			return "", err
		}
		written++
	}
	if written == 0 {
		return "", fmt.Errorf("no agbr-kit state files found in %s", dir)
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gzw.Close(); err != nil {
		return "", err
	}

	if err := fileutil.WriteAtomic(outPath, buf.Bytes(), fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return "", fmt.Errorf("write backup archive %s: %w", outPath, err)
	}
	if opts.Stdout != nil {
		fmt.Fprintf(stdout, "Backup written to %s (%d files, mode 0600)\n", outPath, written)
	}
	return outPath, nil
}

// Restore extracts a verified agbr-kit backup archive into StateDir, rejecting path traversal and unknown files.
func Restore(ctx context.Context, opts RestoreOptions) (string, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	archivePath := fileutil.ExpandHomePath(strings.TrimSpace(opts.ArchivePath))
	if archivePath == "" {
		return "", errors.New("backup archive path is required")
	}

	dir, err := resolveStateDir(opts.StateDir)
	if err != nil {
		return "", err
	}

	allowed := make(map[string]os.FileMode, len(backupRelativeFiles))
	for _, spec := range backupRelativeFiles {
		allowed[spec.rel] = spec.perm
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open archive %s: %w", archivePath, err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	staged := make(map[string][]byte, len(backupRelativeFiles))
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return "", fmt.Errorf("read tar entry: %w", nextErr)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return "", fmt.Errorf("refusing non-regular archive entry %q (type %d)", hdr.Name, hdr.Typeflag)
		}
		cleanRel, err := validateBackupEntryName(hdr.Name)
		if err != nil {
			return "", err
		}
		if _, ok := allowed[cleanRel]; !ok {
			return "", fmt.Errorf("refusing unexpected archive entry %q", hdr.Name)
		}
		if hdr.Size < 0 || hdr.Size > maxBackupEntryBytes {
			return "", fmt.Errorf("archive entry %q exceeds max size (%d bytes)", hdr.Name, maxBackupEntryBytes)
		}
		data, readErr := io.ReadAll(io.LimitReader(tr, maxBackupEntryBytes+1))
		if readErr != nil {
			return "", fmt.Errorf("read entry %q: %w", hdr.Name, readErr)
		}
		if len(data) > maxBackupEntryBytes {
			return "", fmt.Errorf("archive entry %q exceeds max size", hdr.Name)
		}
		staged[cleanRel] = data
	}
	if len(staged) == 0 {
		return "", errors.New("backup archive contained no valid agbr-kit files")
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create state dir %s: %w", dir, err)
	}
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return "", fmt.Errorf("create keys dir: %w", err)
	}
	if err := ensureKeysDirOwnership(keysDir); err != nil {
		return "", err
	}

	owner := keystoreOwner()
	restored := 0
	for _, spec := range backupRelativeFiles {
		data, ok := staged[spec.rel]
		if !ok {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(spec.rel))
		wOpts := fileutil.AtomicWriteOptions{
			Perm:     spec.perm,
			DirPerm:  0o755,
			ChownUID: -1,
			ChownGID: -1,
		}
		if spec.rel == "keys/keys.json" {
			wOpts.DirPerm = 0o700
			wOpts.ChownUID = owner.UID
			wOpts.ChownGID = owner.GID
		}
		if err := fileutil.WriteAtomic(dst, data, wOpts); err != nil {
			return "", fmt.Errorf("restore %s: %w", dst, err)
		}
		restored++
	}
	if opts.Stdout != nil {
		fmt.Fprintf(stdout, "Restored %d files into %s (run `agbr start` to bring up the stack)\n", restored, dir)
	}
	_ = stderr
	return dir, nil
}

// SupportBundle collects sanitized server diagnostics (no raw keys, hashes, or secrets) into a .tar.gz archive.
func SupportBundle(ctx context.Context, opts SupportBundleOptions) (string, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return "", err
	}
	tail := opts.LogTail
	if tail <= 0 {
		tail = 200
	}
	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		outPath = fmt.Sprintf("agbr-support-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	}
	outPath = fileutil.ExpandHomePath(outPath)

	now := time.Now().UTC()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	meta := map[string]any{
		"generatedAt": now.Format(time.RFC3339),
		"goos":        runtime.GOOS,
		"goarch":      runtime.GOARCH,
		"stateDir":    dir,
	}
	metaJSON, _ := json.MarshalIndent(meta, "", "  ")
	if err := writeTarBytes(tw, "meta.json", append(metaJSON, '\n'), 0o600, now); err != nil {
		return "", err
	}

	envRedacted := redactEnvMap(readEnvFile(filepath.Join(dir, ".env")))
	if err := writeTarBytes(tw, "env.redacted.txt", []byte(envRedacted), 0o600, now); err != nil {
		return "", err
	}

	if records, kErr := auth.ReadKeystoreRecords(KeysPath(dir)); kErr == nil {
		type safeKeyMeta struct {
			Kid        string          `json:"kid"`
			ClientID   string          `json:"clientId"`
			Label      string          `json:"label"`
			CreatedAt  string          `json:"createdAt"`
			RevokedAt  *string         `json:"revokedAt,omitempty"`
			ExpiresAt  *string         `json:"expiresAt,omitempty"`
			GraceUntil *string         `json:"graceUntil,omitempty"`
			Scopes     *auth.KeyScopes `json:"scopes,omitempty"`
			Status     string          `json:"status"`
		}
		safeList := make([]safeKeyMeta, 0, len(records))
		for _, r := range records {
			safeList = append(safeList, safeKeyMeta{
				Kid:        r.Kid,
				ClientID:   r.ClientID,
				Label:      r.Label,
				CreatedAt:  r.CreatedAt,
				RevokedAt:  r.RevokedAt,
				ExpiresAt:  r.ExpiresAt,
				GraceUntil: r.GraceUntil,
				Scopes:     r.Scopes,
				Status:     describeKeyStatus(r),
			})
		}
		kJSON, _ := json.MarshalIndent(safeList, "", "  ")
		if err := writeTarBytes(tw, "keys.meta.json", append(kJSON, '\n'), 0o600, now); err != nil {
			return "", err
		}
	}

	// Best-effort health check capture.
	port := readEnvPort(dir)
	healthClient := newLoopbackHTTPClient(3 * time.Second)
	if req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/health", port), nil); reqErr == nil {
		if resp, respErr := healthClient.Do(req); respErr == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			_ = writeTarBytes(tw, "health.json", body, 0o600, now)
		} else {
			_ = writeTarBytes(tw, "health.json", []byte(fmt.Sprintf(`{"error":%q}`+"\n", respErr.Error())), 0o600, now)
		}
	}

	// Best-effort compose ps and recent service logs.
	composeFile := filepath.Join(dir, "docker-compose.yml")
	captureCompose := func(name string, args ...string) {
		var outBuf bytes.Buffer
		_ = defaultDocker.stream(ctx, dockerStreamOptions{
			Dir:    dir,
			Stdout: &outBuf,
			Stderr: &outBuf,
			Args:   append([]string{"compose", "-f", composeFile}, args...),
		})
		_ = writeTarBytes(tw, name, outBuf.Bytes(), 0o600, now)
	}
	captureCompose("compose-ps.txt", "ps")
	captureCompose("logs-gateway.txt", "logs", "--no-color", "--tail", fmt.Sprintf("%d", tail), "agbr-gateway")
	captureCompose("logs-browser.txt", "logs", "--no-color", "--tail", fmt.Sprintf("%d", tail), "agbr-browser")

	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gzw.Close(); err != nil {
		return "", err
	}
	if err := fileutil.WriteAtomic(outPath, buf.Bytes(), fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return "", fmt.Errorf("write support bundle %s: %w", outPath, err)
	}
	if opts.Stdout != nil {
		fmt.Fprintf(stdout, "Support bundle written to %s (redacted, mode 0600)\n", outPath)
	}
	return outPath, nil
}

func validateBackupEntryName(name string) (string, error) {
	if strings.Contains(name, "\\") || strings.Contains(name, "\x00") {
		return "", fmt.Errorf("unsafe archive entry path %q", name)
	}
	trimmed := strings.TrimPrefix(name, "./")
	if strings.HasPrefix(trimmed, "/") || trimmed == "" {
		return "", fmt.Errorf("unsafe archive entry path %q", name)
	}
	clean := path.Clean(trimmed)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("path traversal rejected in archive entry %q", name)
	}
	return clean, nil
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, perm os.FileMode, modTime time.Time) error {
	hdr := &tar.Header{
		Name:     name,
		Mode:     int64(perm),
		Size:     int64(len(data)),
		ModTime:  modTime,
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func redactEnvMap(envMap map[string]string) string {
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := envMap[k]
		upper := strings.ToUpper(k)
		switch {
		case strings.Contains(upper, "KEY") || strings.Contains(upper, "SECRET") || strings.Contains(upper, "TOKEN") || strings.Contains(upper, "PASS") || strings.Contains(upper, "AUTH"):
			if v != "" {
				v = "<REDACTED>"
			}
		case strings.Contains(upper, "PROXY_URL") && v != "":
			if u, err := url.Parse(v); err == nil && u.User != nil {
				u.User = url.UserPassword("REDACTED", "REDACTED")
				v = u.String()
			}
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return b.String()
}
