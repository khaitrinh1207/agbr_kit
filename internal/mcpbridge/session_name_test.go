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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// labelTestServer fakes /mcp: initialize mints lsid-N, tools/call echoes the routed Mcp-Session-Id,
// and every forwarded tools/call is counted per session so tests can prove a rejected call never ran.
type labelTestServer struct {
	*httptest.Server
	mu          sync.Mutex
	next        int
	calls       map[string]int
	errorResult atomic.Bool
}

func newLabelTestServer(t *testing.T) *labelTestServer {
	t.Helper()
	s := &labelTestServer{calls: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/live/rename/") {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		switch msg["method"] {
		case "initialize":
			s.mu.Lock()
			s.next++
			sid := fmt.Sprintf("lsid-%d", s.next)
			s.mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/call":
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			s.mu.Lock()
			s.calls[sid]++
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			// Echo the raw id bytes so large integer ids survive the round trip exactly.
			var head struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(raw, &head)
			isErr := "false"
			if s.errorResult.Load() {
				isErr = "true"
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":%q}],"isError":%s}}`, head.ID, sid, isErr)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	return s
}

func (s *labelTestServer) totalCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

type labelHarness struct {
	pw   *io.PipeWriter
	rd   *bufio.Reader
	done chan error
}

func startLabelHarness(t *testing.T, srv *labelTestServer) *labelHarness {
	t.Helper()
	return startLabelHarnessWithQuery(t, srv, "")
}

func startLabelHarnessWithQuery(t *testing.T, srv *labelTestServer, query string) *labelHarness {
	t.Helper()
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:      srv.Client(),
		BaseURL:     srv.URL,
		QueryString: query,
		Stdin:       pr,
		Stdout:      outW,
		Stderr:      io.Discard,
		LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
			return "http://127.0.0.1:9333/?nonce=test#session=" + sessionID, nil
		},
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
	return h
}

func (h *labelHarness) send(t *testing.T, line string) string {
	t.Helper()
	_, _ = io.WriteString(h.pw, line+"\n")
	type readResult struct {
		line string
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		out, err := h.rd.ReadString('\n')
		ch <- readResult{out, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("read bridge output: %v", res.err)
		}
		return res.line
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for bridge response to %s", line)
		return ""
	}
}

func (h *labelHarness) stop(t *testing.T) {
	t.Helper()
	_ = h.pw.Close()
	go func() { _, _ = io.Copy(io.Discard, h.rd) }()
	if err := <-h.done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

func requireRecoveryFirst(t *testing.T, response, owner string) {
	t.Helper()
	var reply struct {
		Error struct {
			Code    int
			Message string
		}
	}
	if err := json.Unmarshal([]byte(response), &reply); err != nil {
		t.Fatal(err)
	}
	hint := fmt.Sprintf("pass context: %q", owner)
	if owner == "" {
		hint = "omit `context`"
	}
	if reply.Error.Code != -32602 || !strings.HasPrefix(reply.Error.Message, "To continue in that browser, "+hint+".") {
		t.Fatalf("expected recovery advice first for owner %q, got %s", owner, response)
	}
}

func execLine(id int, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"browser_execute","arguments":%s}}`, id, args)
}

// Reproduces the duplicate Live View tile: a call that drops `context` but repeats a session_name already
// owned by a named context must be rejected before it opens a second browser with the same label.
func TestBridgeRejectsSessionNameOwnedByNamedContext(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	first := h.send(t, execLine(2, `{"context":"overlay","session_name":"overlay-check","code":"a"}`))
	if strings.Contains(first, `"error"`) {
		t.Fatalf("first call failed: %s", first)
	}
	before := srv.totalCalls()

	dup := h.send(t, execLine(3, `{"session_name":"overlay-check","code":"b"}`))
	requireRecoveryFirst(t, dup, "overlay")
	if !strings.Contains(dup, `"error"`) || !strings.Contains(dup, `overlay-check`) || !strings.Contains(dup, `context: \"overlay\"`) {
		t.Fatalf("expected an error naming the owning context, got %s", dup)
	}
	if got := srv.totalCalls(); got != before {
		t.Fatalf("rejected call must not reach the server: calls %d -> %d", before, got)
	}

	again := h.send(t, execLine(4, `{"context":"overlay","session_name":"overlay-check","code":"c"}`))
	if strings.Contains(again, `"error"`) {
		t.Fatalf("the owning context must keep using its own name: %s", again)
	}
}

// A named context's key is its default label, so reusing the key as session_name elsewhere is the same mistake.
func TestBridgeRejectsSessionNameEqualToNamedContextKey(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"context":"reload-sub","code":"a"}`))
	dup := h.send(t, execLine(3, `{"session_name":"reload-sub","code":"b"}`))
	if !strings.Contains(dup, `"error"`) || !strings.Contains(dup, `context: \"reload-sub\"`) {
		t.Fatalf("expected rejection naming context reload-sub, got %s", dup)
	}
}

// The default context can own a name too; a named context must not silently share it.
func TestBridgeRejectsSessionNameOwnedByDefaultContext(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"session_name":"reload-subform","code":"a"}`))
	dup := h.send(t, execLine(3, `{"context":"reload-sub","session_name":"reload-subform","code":"b"}`))
	requireRecoveryFirst(t, dup, "")
	if !strings.Contains(dup, `"error"`) || !strings.Contains(dup, "default context") {
		t.Fatalf("expected rejection naming the default context, got %s", dup)
	}
}

func TestBridgeLiveViewRejectsSessionNameOwnedByAnotherContext(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"context":"overlay","session_name":"overlay-check","code":"a"}`))
	dup := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false,"session_name":"overlay-check"}}}`)
	requireRecoveryFirst(t, dup, "overlay")
	if !strings.Contains(dup, `"error"`) || strings.Contains(dup, "Live View ready") || !strings.Contains(dup, `context: \"overlay\"`) {
		t.Fatalf("expected browser_live_view to reject the duplicate name, got %s", dup)
	}
	own := h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false,"context":"overlay","session_name":"overlay-check"}}}`)
	if !strings.Contains(own, "Live View ready") {
		t.Fatalf("owning context must still open Live View: %s", own)
	}
}

// Closing a named context frees its name for reuse.
func TestBridgeSessionNameFreedAfterCloseContext(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"context":"overlay","session_name":"overlay-check","code":"a"}`))
	closed := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"overlay"}}}`)
	if strings.Contains(closed, `"isError":true`) {
		t.Fatalf("close failed: %s", closed)
	}
	reuse := h.send(t, execLine(4, `{"session_name":"overlay-check","code":"b"}`))
	if strings.Contains(reuse, `"error"`) {
		t.Fatalf("name must be free after close: %s", reuse)
	}
}

// When a call omits `context` and lands on an untouched default context while named contexts are open,
// the result carries a one-time notice so the agent notices it opened a second browser by mistake.
func TestBridgeDefaultContextNoticeWhenNamedContextsOpen(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"context":"overlay","code":"a"}`))
	first := h.send(t, execLine(3, `{"code":"b"}`))
	if strings.Contains(first, `"error"`) {
		t.Fatalf("default call failed: %s", first)
	}
	if !strings.Contains(first, "default context") || !strings.Contains(first, `overlay`) {
		t.Fatalf("expected a default-context notice listing open contexts, got %s", first)
	}
	second := h.send(t, execLine(4, `{"code":"c"}`))
	if strings.Contains(second, "default context") {
		t.Fatalf("notice must be shown once, got %s", second)
	}
}

func TestBridgeNoDefaultContextNoticeWithoutNamedContextsOrWithExplicitDefault(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()

	h := startLabelHarness(t, srv)
	plain := h.send(t, execLine(2, `{"code":"a"}`))
	if strings.Contains(plain, "default context") {
		t.Fatalf("no notice expected without named contexts: %s", plain)
	}
	h.stop(t)

	h2 := startLabelHarness(t, srv)
	defer h2.stop(t)
	_ = h2.send(t, execLine(2, `{"context":"overlay","code":"a"}`))
	explicit := h2.send(t, execLine(3, `{"context":"","code":"b"}`))
	if strings.Contains(explicit, "default context") {
		t.Fatalf("no notice expected when the agent explicitly chose the default context: %s", explicit)
	}
}

// Reverse order: the default context took a name first, then a new named context whose ID equals that
// name (its default label) must not silently show a second session with the same name.
func TestBridgeRejectsNamedContextWhoseDefaultLabelIsTaken(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"session_name":"overlay","code":"a"}`))
	before := srv.totalCalls()
	dup := h.send(t, execLine(3, `{"context":"overlay","code":"b"}`))
	requireRecoveryFirst(t, dup, "")
	if !strings.Contains(dup, `"error"`) || !strings.Contains(dup, "default context") {
		t.Fatalf("expected rejection of context overlay whose label is taken, got %s", dup)
	}
	if got := srv.totalCalls(); got != before {
		t.Fatalf("rejected call must not reach the server: calls %d -> %d", before, got)
	}
	ok := h.send(t, execLine(4, `{"context":"overlay","session_name":"overlay-2","code":"c"}`))
	if strings.Contains(ok, `"error"`) {
		t.Fatalf("an explicit distinct session_name must be accepted: %s", ok)
	}
}

// A default name configured via --session-name / AGBR_SESSION_NAME belongs to the default context.
func TestBridgeConfiguredSessionNameOwnedByDefaultContext(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarnessWithQuery(t, srv, "session_name=project-a")
	defer h.stop(t)

	dup := h.send(t, execLine(2, `{"context":"w1","session_name":"project-a","code":"a"}`))
	if !strings.Contains(dup, `"error"`) || !strings.Contains(dup, "default context") {
		t.Fatalf("expected the configured default name to be protected, got %s", dup)
	}
}

// The notice must reach the agent even when the stray default-context script fails.
func TestBridgeDefaultContextNoticeOnErrorResultAndLargeID(t *testing.T) {
	srv := newLabelTestServer(t)
	defer srv.Close()
	h := startLabelHarness(t, srv)
	defer h.stop(t)

	_ = h.send(t, execLine(2, `{"context":"overlay","code":"a"}`))
	srv.errorResult.Store(true)
	out := h.send(t, `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"b"}}}`)
	if !strings.Contains(out, "default context") {
		t.Fatalf("expected the notice on an isError result, got %s", out)
	}
	if !strings.Contains(out, `"id":9007199254740993`) {
		t.Fatalf("large JSON-RPC id must be preserved exactly, got %s", out)
	}
}

func TestEnrichToolsListTellsAgentsToShareLiveViewLink(t *testing.T) {
	in := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"browser_execute","description":"Run code.","inputSchema":{"type":"object","properties":{}}}]}}`)
	out := string(enrichToolsList(in, true))
	var payload struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, tool := range payload.Result.Tools {
		found[tool.Name] = tool.Description
	}
	if lv := strings.ToLower(found[liveViewToolName]); !strings.Contains(lv, "send") || !strings.Contains(lv, "user") {
		t.Fatalf("browser_live_view description must tell the agent to send the link to the user: %q", found[liveViewToolName])
	}
	// "Paste it into your reply" was read as the final reply, minutes after the user could have watched.
	for _, name := range []string{liveViewToolName, "browser_execute"} {
		if text := strings.ToLower(found[name]); !strings.Contains(text, "now") || !strings.Contains(text, "before") {
			t.Fatalf("%s must say to send the link now, before the next step: %q", name, found[name])
		}
	}
	if !strings.Contains(found["browser_execute"], liveViewToolName) {
		t.Fatalf("browser_execute description must point at %s when Live View is available: %q", liveViewToolName, found["browser_execute"])
	}

	without := string(enrichToolsList(in, false))
	if strings.Contains(without, liveViewToolName) {
		t.Fatalf("no Live View hint expected when Live View is disabled: %s", without)
	}
}
