// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func fileInode(os.FileInfo) uint64 {
	return 0
}

func withKeystoreLock(path string, fn func() error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create keystore dir: %w", err)
	}
	lockPath := path + ".lock"
	deadline := time.Now().Add(5 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			defer func() { _ = os.Remove(lockPath) }()
			return fn()
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("acquire keystore lock %s: %w", lockPath, err)
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out acquiring keystore lock %s", lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
