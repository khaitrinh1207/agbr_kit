// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// EnvSSHOpts is an optional comma-separated list of OpenSSH -o Key=Value options.
	EnvSSHOpts = "AGBR_SSH_OPTS"
	envPrefix  = "AGBR_"
)

// EnvFileResult holds AGBR_* values parsed from one or more --env-file paths
// without mutating process environment variables, plus their parent directories for
// fallback .agbr.json discovery.
type EnvFileResult struct {
	Values       map[string]string
	FallbackDirs []string
}

// Lookup returns the process environment value for key if non-empty, falling back to
// values loaded from --env-file.
func (r *EnvFileResult) Lookup(key string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	if r == nil || r.Values == nil {
		return ""
	}
	return strings.TrimSpace(r.Values[key])
}

// LoadEnvFiles reads AGBR_* key/value pairs from the given .env files in order.
// Non-AGBR_* entries are skipped so unrelated secrets in shared workspace .env
// files are never loaded into agbr memory or child processes.
func LoadEnvFiles(paths []string) (*EnvFileResult, error) {
	res := &EnvFileResult{
		Values: make(map[string]string),
	}
	seenDirs := make(map[string]struct{})
	for _, rawPath := range paths {
		expanded := ExpandHomePath(strings.TrimSpace(rawPath))
		if expanded == "" {
			continue
		}
		absPath, err := filepath.Abs(expanded)
		if err != nil {
			return nil, fmt.Errorf("resolve --env-file %q: %w", rawPath, err)
		}
		rawBytes, err := os.ReadFile(absPath)
		if err != nil {
			return nil, fmt.Errorf("read --env-file %q: %w", rawPath, err)
		}
		parsed, err := parseAgbrEnv(string(rawBytes))
		if err != nil {
			return nil, fmt.Errorf("parse --env-file %q: %w", rawPath, err)
		}
		for k, v := range parsed {
			res.Values[k] = v
		}
		dir := filepath.Dir(absPath)
		if _, dup := seenDirs[dir]; !dup {
			seenDirs[dir] = struct{}{}
			res.FallbackDirs = append(res.FallbackDirs, dir)
		}
	}
	return res, nil
}

func parseAgbrEnv(content string) (map[string]string, error) {
	content = strings.TrimPrefix(content, "\uFEFF")
	out := make(map[string]string)
	lines := strings.Split(content, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimSpace(trimmed[len("export"):])
		}
		rawKey, rawVal, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			continue
		}
		key := strings.TrimSpace(rawKey)
		if !strings.HasPrefix(key, envPrefix) {
			continue
		}
		if !isValidEnvKey(key) {
			return nil, fmt.Errorf("line %d: invalid variable name %q", lineNo, key)
		}
		val, err := parseEnvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
		out[key] = val
	}
	return out, nil
}

func isValidEnvKey(key string) bool {
	if len(key) <= len(envPrefix) {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func parseEnvValue(raw string) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", nil
	}
	if val[0] == '\'' {
		end := strings.IndexByte(val[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated single-quoted value")
		}
		rest := strings.TrimSpace(val[end+2:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", fmt.Errorf("unexpected trailing characters after closing single quote")
		}
		return val[1 : end+1], nil
	}
	if val[0] == '"' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(val); i++ {
			c := val[i]
			if escaped {
				switch c {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\':
					b.WriteByte(c)
				default:
					b.WriteByte('\\')
					b.WriteByte(c)
				}
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				rest := strings.TrimSpace(val[i+1:])
				if rest != "" && !strings.HasPrefix(rest, "#") {
					return "", fmt.Errorf("unexpected trailing characters after closing double quote")
				}
				return b.String(), nil
			}
			b.WriteByte(c)
		}
		return "", fmt.Errorf("unterminated double-quoted value")
	}

	// Strip inline comment only when '#' is preceded by whitespace.
	for i := 1; i < len(val); i++ {
		if val[i] == '#' && (val[i-1] == ' ' || val[i-1] == '\t') {
			val = val[:i]
			break
		}
	}
	return strings.TrimSpace(val), nil
}
