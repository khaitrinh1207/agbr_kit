// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// AtomicWriteOptions controls atomic file persistence and optional root-only ownership.
type AtomicWriteOptions struct {
	Perm     os.FileMode
	DirPerm  os.FileMode
	ChownUID int // Negative disables chown; applied before rename when running as root.
	ChownGID int
}

// WriteAtomic writes data to a temp file in path's parent directory, applies permissions
// and optional ownership before renaming atomically, and fsyncs the parent directory.
func WriteAtomic(path string, data []byte, opts AtomicWriteOptions) error {
	dir := filepath.Dir(path)
	dirPerm := opts.DirPerm
	if dirPerm == 0 {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create parent dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".agbr-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	perm := opts.Perm
	if perm == 0 {
		perm = 0o600
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			cleanup()
			return fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if err := chownTempIfRoot(tmp, opts.ChownUID, opts.ChownGID); err != nil {
		cleanup()
		return fmt.Errorf("chown temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	syncDir(dir)
	return nil
}

// SameCleanPath compares two cleaned filesystem paths using OS-appropriate case sensitivity.
func SameCleanPath(left, right string) bool {
	cleanedLeft := filepath.Clean(left)
	cleanedRight := filepath.Clean(right)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(cleanedLeft, cleanedRight)
	}
	return cleanedLeft == cleanedRight
}

// ExpandHomePath expands a leading ~/ or ~\ prefix (or bare ~) to the current user's home directory.
func ExpandHomePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '~' {
		return trimmed
	}
	if len(trimmed) > 1 && trimmed[1] != '/' && trimmed[1] != '\\' {
		return trimmed
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return trimmed
	}
	if len(trimmed) == 1 {
		return home
	}
	return filepath.Join(home, trimmed[2:])
}
