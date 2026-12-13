// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// reopenTestServer fakes the remote /mcp endpoint: each initialize mints esid-N, tools/call echoes the
// Mcp-Session-Id it was routed to, and expireNext makes exactly one tools/call answer 404 session_not_found.
func reopenTestServer(t *testing.T, expireNext *atomic.Bool) *httptest.Server {
	t.Helper()
	var (
		mu      sync.Mutex
		nextSID int
	)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		switch msg["method"] {
		case "initialize":
			mu.Lock()
			nextSID++
			sid := fmt.Sprintf("esid-%d", nextSID)
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/call":
			if expireNext.CompareAndSwap(true, false) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"layer":"playwright-mcp","code":"session_not_found","message":"expired"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": r.Header.Get(protocol.HeaderMcpSessionID)}}},
			})
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
}

type reopenHarness struct {
	pw   *io.PipeWriter
	rd   *bufio.Reader
	done chan error
}

func startReopenHarness(t *testing.T, srv *httptest.Server) *reopenHarness {
	t.Helper()
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		Stdin:   pr,
		Stdout:  outW,
		Stderr:  io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &reopenHarness{pw: pw, rd: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		runErr := b.Run(context.Background())
		_ = outW.Close()
		h.done <- runErr
	}()
	h.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	return h
}

func (h *reopenHarness) send(line string) string {
	_, _ = io.WriteString(h.pw, line+"\n")
	out, _ := h.rd.ReadString('\n')
	return out
}

func (h *reopenHarness) stop(t *testing.T) {
	t.Helper()
	_ = h.pw.Close()
	go func() { _, _ = io.Copy(io.Discard, h.rd) }()
	if err := <-h.done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

// Characterizes feedback #6: closing a named context and reopening the same name must work on the first call.
func TestBridgeNamedContextReopensAfterCloseOnFirstCall(t *testing.T) {
	var expire atomic.Bool
	srv := reopenTestServer(t, &expire)
	defer srv.Close()
	h := startReopenHarness(t, srv)
	defer h.stop(t)

	first := h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"login-wall","code":"a"}}}`)
	if !strings.Contains(first, "esid-2") {
		t.Fatalf("expected named context routed to esid-2, got %s", first)
	}
	closed := h.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"login-wall"}}}`)
	if strings.Contains(closed, `"isError":true`) {
		t.Fatalf("close failed: %s", closed)
	}
	reopened := h.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"login-wall","code":"b"}}}`)
	if strings.Contains(reopened, string(protocol.CodeSessionNotFound)) || !strings.Contains(reopened, "esid-3") {
		t.Fatalf("expected reopened context to provision esid-3 on the first call, got %s", reopened)
	}
}

// Reproduces feedback #6: when the server reaps a named context (TTL), the very next call fails with
// session_not_found even though the bridge can provision a fresh session itself.
func TestBridgeNamedContextTransparentlyReprovisionsAfterServerExpiry(t *testing.T) {
	if os.Getenv("AGBR_RUN_KNOWN_BUGS") != "1" {
		t.Skip("Wave 1: bridge should re-provision once on session_not_found; also update contexts_test.go:975/997 assertions (set AGBR_RUN_KNOWN_BUGS=1 to run)")
	}
	var expire atomic.Bool
	srv := reopenTestServer(t, &expire)
	defer srv.Close()
	h := startReopenHarness(t, srv)
	defer h.stop(t)

	first := h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"npm-package","code":"a"}}}`)
	if !strings.Contains(first, "esid-2") {
		t.Fatalf("expected named context routed to esid-2, got %s", first)
	}
	expire.Store(true)
	after := h.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"npm-package","code":"b"}}}`)
	if strings.Contains(after, string(protocol.CodeSessionNotFound)) || !strings.Contains(after, "esid-3") {
		t.Fatalf("expected the same call to succeed on a re-provisioned esid-3, got %s", after)
	}
}
