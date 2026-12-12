// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
)

// ValidateConfigKey enforces uppercase POSIX environment variable names.
func ValidateConfigKey(key string) error {
	if key == "" {
		return errors.New("config key cannot be empty")
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isUpper {
			return fmt.Errorf("invalid config key %q (must start with A-Z)", key)
		}
		if !isUpper && !isDigit && c != '_' {
			return fmt.Errorf("invalid config key %q (allowed characters: A-Z, 0-9, _)", key)
		}
	}
	return nil
}

// ConfigGet reads a single key from <stateDir>/.env.
func ConfigGet(ctx context.Context, opts LifecycleOptions, key string) (string, bool, error) {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	key = strings.TrimSpace(key)
	if err := ValidateConfigKey(key); err != nil {
		return "", false, err
	}
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return "", false, err
	}
	envMap := readEnvFile(filepath.Join(dir, ".env"))
	val, ok := envMap[key]
	return val, ok, nil
}

// ConfigList returns all key-value pairs from <stateDir>/.env.
func ConfigList(ctx context.Context, opts LifecycleOptions, asJSON bool) (map[string]string, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return nil, err
	}
	envMap := readEnvFile(filepath.Join(dir, ".env"))
	if opts.Stdout != nil {
		if asJSON {
			enc, _ := json.MarshalIndent(envMap, "", "  ")
			fmt.Fprintf(stdout, "%s\n", string(enc))
		} else {
			keys := make([]string, 0, len(envMap))
			for k := range envMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(stdout, "%s=%s\n", k, envMap[k])
			}
		}
	}
	return envMap, nil
}

// ConfigSet atomically updates or appends KEY=VALUE in <stateDir>/.env while preserving comments and order.
func ConfigSet(ctx context.Context, opts LifecycleOptions, key, value string) error {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	key = strings.TrimSpace(key)
	if err := ValidateConfigKey(key); err != nil {
		return err
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("config value for %s cannot contain newlines or NUL bytes", key)
	}
	if key == "DIRECT_ALLOW_CIDRS" {
		return errors.New("DIRECT_ALLOW_CIDRS is test-only and cannot be persisted in production .env")
	}

	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessWriteState,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	envPath := filepath.Join(dir, ".env")
	raw, err := os.ReadFile(envPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", envPath, err)
	}

	updated := upsertEnvKey(string(raw), key, value)
	if err := fileutil.WriteAtomic(envPath, []byte(updated), fileutil.AtomicWriteOptions{
		Perm:     0o600,
		DirPerm:  0o755,
		ChownUID: -1,
		ChownGID: -1,
	}); err != nil {
		return fmt.Errorf("write %s: %w", envPath, err)
	}
	if opts.Stdout != nil {
		fmt.Fprintf(stdout, "Updated %s in %s (run `agbr restart` to apply)\n", key, envPath)
	}
	return nil
}

func upsertEnvKey(existing, key, value string) string {
	var out []string
	replaced := false
	prefix := key + "="
	trimmed := strings.TrimRight(existing, "\r\n")
	if trimmed != "" {
		for _, line := range strings.Split(trimmed, "\n") {
			cleanLine := strings.TrimRight(line, "\r")
			check := strings.TrimSpace(cleanLine)
			if strings.HasPrefix(check, prefix) {
				if !replaced {
					out = append(out, prefix+value)
					replaced = true
				}
				continue
			}
			out = append(out, cleanLine)
		}
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return strings.Join(out, "\n") + "\n"
}
