// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

func TestChromeSeccompNamespaceChrootCompatibility(t *testing.T) {
	var profile map[string]any
	decoder := json.NewDecoder(bytes.NewReader(ChromeSeccompJSON))
	decoder.UseNumber()
	if err := decoder.Decode(&profile); err != nil {
		t.Fatalf("parse embedded Chromium seccomp profile: %v", err)
	}
	if profile["defaultAction"] != "SCMP_ACT_ERRNO" {
		t.Fatal("Chromium seccomp profile must remain default-deny")
	}

	rules, ok := profile["syscalls"].([]any)
	if !ok || len(rules) != 28 {
		t.Fatal("expected the 27 original rules and one namespace chroot rule")
	}
	// The capability-gated rule is evaluated when the container seccomp filter
	// is assembled, before Chromium creates its user namespace. Appending a
	// syscall-only allow permits the kernel to enforce its own capability check
	// there without changing the filter's other rules or granting a capability.
	want := map[string]any{
		"names":    []any{"chroot"},
		"action":   "SCMP_ACT_ALLOW",
		"args":     []any{},
		"includes": map[string]any{},
		"excludes": map[string]any{},
	}
	if !reflect.DeepEqual(rules[len(rules)-1], want) {
		t.Fatalf("expected only the separately validated standalone chroot rule, got %#v", rules[len(rules)-1])
	}

	// Security regression: the exact original profile with the new rule removed
	// must have identical semantics to the profile used for the real A/B test.
	// encoding/json.Marshal sorts map keys; UseNumber preserves numeric precision.
	// Intentional future policy changes require their own measured profile review.
	profile["syscalls"] = rules[:len(rules)-1]
	original, err := json.Marshal(profile)
	if err != nil {
		t.Fatalf("canonicalize original profile: %v", err)
	}
	sum := sha256.Sum256(original)
	const originalSemanticSHA256 = "09293f2779f2611a01c58c56ee4a46f12e32c2cf3c96ccb055574f0dc13acabf"
	if got := hex.EncodeToString(sum[:]); got != originalSemanticSHA256 {
		t.Fatalf("another seccomp rule or top-level policy changed: %s", got)
	}
}
