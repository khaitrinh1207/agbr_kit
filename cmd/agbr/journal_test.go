// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/ui"
)

func TestJournalApproveNeedsAPersonAtATerminal(t *testing.T) {
	registry, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(registry) })
	t.Setenv(ui.EnvRegistryDir, registry)

	var confirmed atomic.Int32
	channel, err := ui.ListenOwnerChannel(filepath.Join(registry, "owner"),
		func(_ context.Context, code string, confirm bool) (protocol.JournalApproval, error) {
			if code != "ABCD-2345" {
				return protocol.JournalApproval{}, protocol.ErrJournalCodeNotFound
			}
			if confirm {
				confirmed.Add(1)
			}
			return protocol.JournalApproval{SessionID: "sess-1", SessionName: "checkout\x1b[2J", Approved: confirm}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()

	run := func(input string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), append([]string{"journal"}, args...),
			cliIO{stdin: strings.NewReader(input), stdout: &stdout, stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}

	// Piped input cannot approve: an agent running the command for itself gets nowhere.
	code, _, stderr := run("y\n", "approve", "ABCD-2345")
	if code != exitUsage || !strings.Contains(stderr, "terminal") || confirmed.Load() != 0 {
		t.Fatalf("piped: code=%d confirmed=%d stderr=%q", code, confirmed.Load(), stderr)
	}

	original := isTerminalInput
	isTerminalInput = func(io.Reader) bool { return true }
	t.Cleanup(func() { isTerminalInput = original })

	for _, input := range []string{"", "n\n", "\n", "yess\n"} {
		if code, _, _ := run(input, "approve", "ABCD-2345"); code != exitRuntime || confirmed.Load() != 0 {
			t.Fatalf("input %q: code=%d confirmed=%d", input, code, confirmed.Load())
		}
	}

	code, stdout, stderr := run("y\n", "approve", "ABCD-2345")
	if code != exitOK || confirmed.Load() != 1 {
		t.Fatalf("approve: code=%d confirmed=%d stderr=%q", code, confirmed.Load(), stderr)
	}
	if !strings.Contains(stdout, `"checkout\x1b[2J"`) || strings.Contains(stdout, "\x1b") {
		t.Fatalf("the session name must be quoted, got %q", stdout)
	}

	if code, _, stderr := run("y\n", "approve", "NOPE-2222"); code != exitRuntime || !strings.Contains(stderr, "unknown or expired") {
		t.Fatalf("unknown code: code=%d stderr=%q", code, stderr)
	}
	for _, args := range [][]string{{}, {"approve"}, {"approve", "a", "b"}, {"other"}} {
		if code, _, _ := run("", args...); code != exitUsage {
			t.Fatalf("%v: code=%d", args, code)
		}
	}
}
