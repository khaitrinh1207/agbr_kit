// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// Someone repairs an SSH key while the MCP server keeps running: the next call must be able to connect.
func TestBridgeRecoversOnceTheSSHProblemIsFixed(t *testing.T) {
	for _, code := range []protocol.Code{protocol.CodeSSHAuthDenied, protocol.CodeSSHPassphraseLocked, protocol.CodeSSHHostKeyUnknown} {
		t.Run(string(code), func(t *testing.T) {
			srv := newLabelTestServer(t)
			rt := &switchableRoundTripper{rt: srv.Client().Transport}
			var broken atomic.Bool
			var attempts atomic.Int32
			pr, pw := io.Pipe()
			outR, outW := io.Pipe()
			b, err := NewBridge(BridgeOptions{
				Client:  &http.Client{Transport: rt},
				BaseURL: srv.URL,
				Reconnector: func(context.Context) error {
					attempts.Add(1)
					if broken.Load() {
						return protocol.NewError(protocol.ErrorParams{Layer: protocol.LayerTransport, Code: code, Message: "ssh refused"})
					}
					rt.fail.Store(false)
					return nil
				},
				ReconnectBackoff: []time.Duration{time.Millisecond, time.Millisecond},
				Stdin:            pr,
				Stdout:           outW,
				Stderr:           io.Discard,
			})
			if err != nil {
				t.Fatal(err)
			}
			h := &labelHarness{pw: pw, rd: bufio.NewReader(outR), done: make(chan error, 1)}
			go func() {
				runErr := b.Run(context.Background())
				_ = outW.Close()
				h.done <- runErr
			}()
			h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)

			broken.Store(true)
			rt.fail.Store(true)
			if got := h.send(t, execLine(2, `{"code":"a"}`)); !strings.Contains(got, string(code)) {
				t.Fatalf("expected the real SSH error: %s", got)
			}
			if n := attempts.Load(); n != 1 {
				t.Fatalf("an SSH refusal must not be retried on its own, got %d attempts", n)
			}

			broken.Store(false)
			if got := h.send(t, execLine(3, `{"code":"b"}`)); strings.Contains(got, string(code)) {
				t.Fatalf("the SSH problem is fixed but the bridge still refuses to connect: %s", got)
			}
			h.stop(t)
		})
	}
}
