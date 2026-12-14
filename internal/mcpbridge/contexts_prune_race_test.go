// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// Reproduces the flaky E2E-10 "Context \"swarm-a\" was closed": opening a second named context while the
// first one is still initializing its remote session must not prune the first one as if it had expired.
func TestBridgeOpeningNamedContextDoesNotPruneOneStillInitializing(t *testing.T) {
	var (
		mu          sync.Mutex
		initCount   int
		releaseA    = make(chan struct{})
		aInitSeen   = make(chan struct{})
		bInitSeen   = make(chan struct{})
		releaseOnce sync.Once
	)
	defer releaseOnce.Do(func() { close(releaseA) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			initCount++
			n := initCount
			mu.Unlock()
			switch n {
			case 2: // swarm-a: hold its initialize until swarm-b has been dispatched
				close(aInitSeen)
				<-releaseA
			case 3:
				close(bInitSeen)
			}
			w.Header().Set(protocol.HeaderMcpSessionID, fmt.Sprintf("psid-%d", n))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/call":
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
	defer srv.Close()

	ls := &labelTestServer{Server: srv, calls: map[string]int{}}
	h := startLabelHarness(t, ls)
	defer h.stop(t)

	_, _ = io.WriteString(h.pw, execLine(2, `{"context":"swarm-a","code":"a"}`)+"\n")
	select {
	case <-aInitSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("swarm-a initialize never reached the server")
	}
	_, _ = io.WriteString(h.pw, execLine(3, `{"context":"swarm-b","code":"b"}`)+"\n")
	select {
	case <-bInitSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("swarm-b initialize never reached the server")
	}
	releaseOnce.Do(func() { close(releaseA) })

	responses := map[string]string{}
	for len(responses) < 2 {
		line := readLineWithTimeout(t, h)
		switch {
		case strings.Contains(line, `"id":2`):
			responses["a"] = line
		case strings.Contains(line, `"id":3`):
			responses["b"] = line
		}
	}
	if strings.Contains(responses["a"], "was closed") || !strings.Contains(responses["a"], "psid-2") {
		t.Fatalf("swarm-a must run on its own session, got %s", responses["a"])
	}
	if !strings.Contains(responses["b"], "psid-3") {
		t.Fatalf("swarm-b must run on its own session, got %s", responses["b"])
	}
	// A pruned slot is silently replaced: the next call would open a fresh session and lose cookies/storage.
	again := h.send(t, execLine(4, `{"context":"swarm-a","code":"c"}`))
	if !strings.Contains(again, "psid-2") {
		t.Fatalf("swarm-a must keep its session after swarm-b opened, got %s", again)
	}
}

// After a tunnel reconnect, resetForReconnect clears a used named context's session and flags a one-time
// "reconnected fresh session" notice. Opening another named context must not prune it and drop that notice.
func TestPruneKeepsNamedContextAwaitingResetNotice(t *testing.T) {
	b, err := NewBridge(BridgeOptions{Client: http.DefaultClient, BaseURL: "http://127.0.0.1:1", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	slotA, err := b.getOrCreateSlot("worker-a")
	if err != nil {
		t.Fatal(err)
	}
	slotA.mu.Lock()
	slotA.browserTouched = true
	slotA.mu.Unlock()
	slotA.resetForReconnect()

	if _, err := b.getOrCreateSlot("worker-b"); err != nil {
		t.Fatal(err)
	}
	if b.lookupSlot("worker-a") != slotA {
		t.Fatal("worker-a was pruned while its reconnect notice was still pending")
	}
	if !slotA.consumeResetNotice() {
		t.Fatal("worker-a must still deliver its reconnect notice")
	}
}

func readLineWithTimeout(t *testing.T, h *labelHarness) string {
	t.Helper()
	ch := make(chan string, 1)
	go func() {
		line, _ := h.rd.ReadString('\n')
		ch <- line
	}()
	select {
	case line := <-ch:
		return line
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for bridge output")
		return ""
	}
}
