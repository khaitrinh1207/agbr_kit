// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"testing"
	"time"
)

func TestLoopbackCARenewalDoesNotEvictOtherMultiLabelEntryAndClampsNotAfter(t *testing.T) {
	t.Parallel()

	ca, err := NewLoopbackCA()
	if err != nil {
		t.Fatal(err)
	}

	// Fill multiLeaves to exact capacity (maxMultiLabelLeafCache).
	for i := 0; i < maxMultiLabelLeafCache; i++ {
		host := fmt.Sprintf("svc%d.sub.localhost", i)
		if _, err := ca.LeafCertificate(host); err != nil {
			t.Fatalf("LeafCertificate(%s): %v", host, err)
		}
	}
	if len(ca.multiLeaves) != maxMultiLabelLeafCache {
		t.Fatalf("expected %d cached multi-label leaves, got %d", maxMultiLabelLeafCache, len(ca.multiLeaves))
	}

	// Force one existing key into its renewal window and renew it; no sibling entry may be evicted.
	renewHost := "svc0.sub.localhost"
	ca.mu.Lock()
	ca.multiLeaves[renewHost].notAfter = time.Now().Add(loopbackLeafRenewSkew / 2)
	ca.mu.Unlock()

	if _, err := ca.LeafCertificate(renewHost); err != nil {
		t.Fatalf("renew LeafCertificate(%s): %v", renewHost, err)
	}
	if len(ca.multiLeaves) != maxMultiLabelLeafCache {
		t.Fatalf("renewing existing key at capacity evicted a sibling entry: len=%d want %d", len(ca.multiLeaves), maxMultiLabelLeafCache)
	}
	for i := 0; i < maxMultiLabelLeafCache; i++ {
		host := fmt.Sprintf("svc%d.sub.localhost", i)
		if _, ok := ca.multiLeaves[host]; !ok {
			t.Fatalf("expected %s to remain cached after renewing %s", host, renewHost)
		}
	}

	// Clamp leaf NotAfter to ca.caCert.NotAfter when CA has less than loopbackLeafValidity remaining.
	shortCAExpiry := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	ca.mu.Lock()
	ca.caCert.NotAfter = shortCAExpiry
	delete(ca.fixedLeaves, "localhost")
	ca.mu.Unlock()

	leaf, err := ca.LeafCertificate("localhost")
	if err != nil {
		t.Fatalf("LeafCertificate(localhost) with short CA expiry: %v", err)
	}
	if leaf.Leaf.NotAfter.After(shortCAExpiry) {
		t.Fatalf("expected leaf NotAfter (%v) <= CA NotAfter (%v)", leaf.Leaf.NotAfter, shortCAExpiry)
	}
}

func TestValidateLoopbackSNIRejectsCollapsedOrMalformedValues(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{".", "..", "[]", "[.]", "[localhost]", "localhost..", "localhost\u00a0", "local host"} {
		if _, err := validateLoopbackSNI(bad, "localhost"); err == nil {
			t.Errorf("expected validateLoopbackSNI(%q, \"localhost\") to fail", bad)
		}
	}
	for _, good := range []string{"", "localhost", "LOCALHOST", "LOCALHOST."} {
		sn, err := validateLoopbackSNI(good, "localhost")
		if err != nil {
			t.Errorf("expected validateLoopbackSNI(%q, \"localhost\") to succeed, got %v", good, err)
		}
		if good != "" && sn != "localhost" {
			t.Errorf("expected normalized SNI \"localhost\", got %q", sn)
		}
	}
}
