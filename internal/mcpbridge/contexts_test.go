// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func TestBridgeMultiContextParallelIsolationAndLifecycle(t *testing.T) {
	projDir := t.TempDir()
	dlDir := t.TempDir()
	uploadFixture := filepath.Join(projDir, "doc.txt")
	if err := os.WriteFile(uploadFixture, []byte("hello-subagent"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		nextSID        int
		initNames      = map[string]string{}
		deletedSIDs    = map[string]int{}
		uploadedToSID  = map[string]string{}
		contextSeenRaw bool
		workerAEntered = make(chan struct{})
		releaseWorkerA = make(chan struct{})
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/sessions/") && strings.HasSuffix(r.URL.Path, "/files"):
			sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/sessions/"), "/files")
			_, _ = io.Copy(io.Discard, r.Body)
			mu.Lock()
			uploadedToSID[sid] = r.Header.Get(protocol.HeaderFilename)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(protocol.FileStageEntry{
				Name:       "doc.txt",
				RemotePath: "/run/agbr-files/" + sid + "/uploads/doc.txt",
				SizeBytes:  14,
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sessions/") && strings.Contains(r.URL.Path, "/files/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("downloaded-bytes"))

		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			mu.Lock()
			deletedSIDs[sid]++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			raw, _ := io.ReadAll(r.Body)
			var msg map[string]any
			_ = json.Unmarshal(raw, &msg)
			method, _ := msg["method"].(string)
			sid := r.Header.Get(protocol.HeaderMcpSessionID)

			switch method {
			case "initialize":
				mu.Lock()
				nextSID++
				newSID := fmt.Sprintf("sid-%d", nextSID)
				initNames[newSID] = r.URL.Query().Get("session_name")
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, newSID)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result":  map[string]any{"serverInfo": map[string]any{"name": "mock"}},
				})
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "browser_execute", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"code": map[string]any{"type": "string"}}}},
							{"name": "browser_docs", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"topic": map[string]any{"type": "string"}}}},
							{"name": "browser_file_upload", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"paths": map[string]any{"type": "array"}}}},
						},
					},
				})
			case "tools/call":
				params, _ := msg["params"].(map[string]any)
				args, _ := params["arguments"].(map[string]any)
				if _, hasCtx := args["context"]; hasCtx {
					mu.Lock()
					contextSeenRaw = true
					mu.Unlock()
				}
				code, _ := args["code"].(string)
				if code == "BLOCK_A" {
					close(workerAEntered)
					<-releaseWorkerA
				}
				if code == "DOWNLOAD_A" {
					dlMeta, _ := json.Marshal([]protocol.FileStageEntry{{
						Name:       "only-a.txt",
						RemotePath: "/run/agbr-files/" + sid + "/downloads/only-a.txt",
						SizeBytes:  16,
					}})
					w.Header().Set(protocol.HeaderDownloads, base64.StdEncoding.EncodeToString(dlMeta))
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      msg["id"],
						"result": map[string]any{
							"content": []map[string]any{{"type": "text", "text": `{"remotePath":"/run/agbr-files/` + sid + `/downloads/only-a.txt"}`}},
						},
					})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result": map[string]any{
						"content": []map[string]any{{"type": "text", "text": fmt.Sprintf(`{"sid":%q,"code":%q}`, sid, code)}},
					},
				})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	var liveViewCalls sync.Map
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()

	bridge, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		Sandbox:          sb,
		MaxNamedContexts: 2,
		LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
			liveViewCalls.Store(sessionID, true)
			return "http://127.0.0.1:50000/?nonce=test#session=" + sessionID, nil
		},
		Stdin:  pr,
		Stdout: outW,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}

	runDone := make(chan error, 1)
	go func() {
		err := bridge.Run(context.Background())
		_ = outW.Close()
		runDone <- err
	}()

	reader := bufio.NewReader(outR)
	readResp := func() map[string]any {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read stdout line: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			t.Fatalf("unmarshal stdout %q: %v", line, err)
		}
		return out
	}
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(pw, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	// 1. Initialize + tools/list enrichment check
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"antigravity"}}}`)
	_ = readResp()
	send(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	listResp := readResp()
	toolsRaw, _ := json.Marshal(listResp["result"])
	if !strings.Contains(string(toolsRaw), "browser_close_context") || !strings.Contains(string(toolsRaw), `"context"`) {
		t.Fatalf("expected context param & browser_close_context in tools/list: %s", toolsRaw)
	}

	// 2. Start blocking worker-a, then run worker-b IN PARALLEL -> worker-b must finish while worker-a is blocked!
	send(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-a","code":"BLOCK_A"}}}`)
	select {
	case <-workerAEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("worker-a did not reach mock server")
	}

	send(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-b","code":"FAST_B"}}}`)
	respB := readResp()
	if int(respB["id"].(float64)) != 11 {
		t.Fatalf("expected worker-b (id=11) to finish while worker-a is blocked, got %+v", respB)
	}
	bText := respB["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(bText, `"sid":"sid-3"`) {
		t.Fatalf("expected worker-b to get distinct session sid-3, got %s", bText)
	}

	// 3. MaxNamedContexts=2 -> opening a 3rd named context must fail with admission_rejected
	send(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-c","code":"OVER_CAP"}}}`)
	respCap := readResp()
	capText := respCap["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(capText, string(protocol.CodeQueueFull)) {
		t.Fatalf("expected queue_full on 3rd context, got %s", capText)
	}

	// 4. Invalid context rejected with -32602
	send(`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"../escape","code":"BAD"}}}`)
	respInvalid := readResp()
	if respInvalid["error"] == nil || int(respInvalid["error"].(map[string]any)["code"].(float64)) != rpcErrInvalidParams {
		t.Fatalf("expected -32602 for invalid context, got %+v", respInvalid)
	}

	// 5. browser_live_view({ context: "worker-b" }) focuses sid-3 cleanly
	send(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"context":"worker-b","open":false}}}`)
	lvResp := readResp()
	lvText := lvResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(lvText, "#session=sid-3") {
		t.Fatalf("expected worker-b Live View to focus #session=sid-3, got %s", lvText)
	}

	// Release worker-a and collect its response
	close(releaseWorkerA)
	respA := readResp()
	if int(respA["id"].(float64)) != 10 {
		t.Fatalf("expected worker-a response id=10, got %+v", respA)
	}
	aText := respA["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(aText, `"sid":"sid-2"`) {
		t.Fatalf("expected worker-a to get session sid-2, got %s", aText)
	}

	// 6. Per-context file upload & download isolation
	send(`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"context":"worker-a","paths":["doc.txt"]}}}`)
	_ = readResp()
	send(`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-a","code":"DOWNLOAD_A"}}}`)
	dlResp := readResp()
	dlText := dlResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(dlText, `"localPath"`) || !strings.Contains(dlText, "only-a.txt") {
		t.Fatalf("expected worker-a download rewritten with localPath, got %s", dlText)
	}

	// 7. Close worker-a frees slot and deletes sid-2; default context close is refused
	send(`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":""}}}`)
	defCloseResp := readResp()
	if defCloseResp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected closing default context to fail, got %+v", defCloseResp)
	}
	send(`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"worker-a"}}}`)
	closeAResp := readResp()
	closeAText := closeAResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(closeAText, `"closed":true`) || !strings.Contains(closeAText, `"sessionId":"sid-2"`) {
		t.Fatalf("expected closed:true for worker-a/sid-2, got %s", closeAText)
	}

	// 8. Re-opening worker-c now succeeds (cap freed) and gets fresh sid-4
	send(`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-c","code":"OK_C"}}}`)
	respC := readResp()
	cText := respC["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(cText, `"sid":"sid-4"`) {
		t.Fatalf("expected worker-c to get fresh sid-4 after closing worker-a, got %s", cText)
	}

	// EOF shutdown closes all remaining sessions (sid-1, sid-3, sid-4)
	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if contextSeenRaw {
		t.Fatal("upstream server saw unstripped `context` argument in tools/call")
	}
	if initNames["sid-2"] != "worker-a" || initNames["sid-3"] != "worker-b" || initNames["sid-4"] != "worker-c" {
		t.Fatalf("unexpected auto session_name per context: %+v", initNames)
	}
	if uploadedToSID["sid-2"] != "doc.txt" {
		t.Fatalf("expected upload staged under worker-a sid-2, got %+v", uploadedToSID)
	}
	for _, sid := range []string{"sid-1", "sid-2", "sid-3", "sid-4"} {
		if deletedSIDs[sid] != 1 {
			t.Fatalf("expected DELETE /mcp exactly once for %s, got map=%+v", sid, deletedSIDs)
		}
	}
}

func TestBridgeConcurrentLiveViewAndExecuteSingleInitPerContext(t *testing.T) {
	var initCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		method, _ := msg["method"].(string)
		switch method {
		case "initialize":
			n := initCount.Add(1)
			time.Sleep(40 * time.Millisecond)
			w.Header().Set(protocol.HeaderMcpSessionID, fmt.Sprintf("sid-%d", n))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": sid}}},
			})
		}
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
			return "http://127.0.0.1:50001/?nonce=n#session=" + sessionID, nil
		},
		Stdin:  pr,
		Stdout: outW,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() {
		err := bridge.Run(context.Background())
		_ = outW.Close()
		runDone <- err
	}()

	reader := bufio.NewReader(outR)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = reader.ReadString('\n')

	// Fire browser_live_view and browser_execute simultaneously for the SAME brand-new context "race-w1".
	_, _ = io.WriteString(pw,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"context":"race-w1","open":false}}}`+"\n"+
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"race-w1","code":"return 1"}}}`+"\n",
	)
	lineA, _ := reader.ReadString('\n')
	lineB, _ := reader.ReadString('\n')
	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}

	// Only 2 total initialize calls: sid-1 (default) + sid-2 (race-w1 shared by live_view & execute).
	if got := initCount.Load(); got != 2 {
		t.Fatalf("expected exactly 2 initialize calls (default + race-w1), got %d (lineA=%s lineB=%s)", got, lineA, lineB)
	}
	if !strings.Contains(lineA, "sid-2") || !strings.Contains(lineB, "sid-2") {
		t.Fatalf("expected both live_view and execute to share sid-2: lineA=%s lineB=%s", lineA, lineB)
	}
}

func TestBridgeMultiContextReconnectResetsTouchedNamedContext(t *testing.T) {
	var (
		mu       sync.Mutex
		nextSID  int
		dropNext atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if dropNext.CompareAndSwap(true, false) {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		method, _ := msg["method"].(string)
		switch method {
		case "initialize":
			mu.Lock()
			nextSID++
			sid := fmt.Sprintf("rsid-%d", nextSID)
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": sid}}},
			})
		}
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	bridge, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		ReconnectBackoff: []time.Duration{5 * time.Millisecond},
		Reconnector:      func(context.Context) error { return nil },
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() {
		err := bridge.Run(context.Background())
		_ = outW.Close()
		runDone <- err
	}()

	reader := bufio.NewReader(outR)
	sendAndRead := func(line string) string {
		t.Helper()
		_, _ = io.WriteString(pw, line+"\n")
		out, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read failed: %v", err)
		}
		return out
	}

	_ = sendAndRead(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	// Touch named context "sub-1" -> gets rsid-2
	out1 := sendAndRead(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"sub-1","code":"step1"}}}`)
	if !strings.Contains(out1, "rsid-2") {
		t.Fatalf("expected rsid-2 for sub-1, got %s", out1)
	}

	// Simulate transient drop on default call -> reconnect wipes default + marks sub-1 resetNoticePending
	dropNext.Store(true)
	_ = sendAndRead(`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)

	// Next call on touched sub-1 must notify once of fresh session instead of silently continuing on wiped state
	outReset := sendAndRead(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"sub-1","code":"step2"}}}`)
	if !strings.Contains(outReset, string(protocol.CodeTunnelClosed)) || !strings.Contains(outReset, "fresh browser session") {
		t.Fatalf("expected fresh browser session notice for touched sub-1, got %s", outReset)
	}

	// Subsequent retry on sub-1 lazily initializes a brand-new session (rsid-4) and succeeds!
	outRetry := sendAndRead(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"sub-1","code":"step3"}}}`)
	if !strings.Contains(outRetry, "rsid-4") {
		t.Fatalf("expected fresh rsid-4 on retry after reset notice, got %s", outRetry)
	}

	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

func TestStripContextEmptyNullAndLargeIntIDPreservation(t *testing.T) {
	// 1. Empty, whitespace, and null context must still report hasKey=true (strip) and key="" (default).
	for _, rawArgs := range []string{`{"context":"","code":"1"}`, `{"context":"   ","code":"1"}`, `{"context":null,"code":"1"}`} {
		key, hasKey, err := extractContextFromToolArgs(json.RawMessage(rawArgs))
		if err != nil || key != "" || !hasKey {
			t.Fatalf("extractContextFromToolArgs(%s) = (%q, %v, %v), want (\"\", true, nil)", rawArgs, key, hasKey, err)
		}
	}

	// 2. stripContextFromToolCall must preserve 64-bit integer IDs verbatim without float64 rounding.
	rawLine := []byte(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":null,"big":9007199254740995,"code":"return 1"}}}`)
	stripped, err := stripContextFromToolCall(rawLine)
	if err != nil {
		t.Fatalf("stripContextFromToolCall error: %v", err)
	}
	if strings.Contains(string(stripped), `"context"`) {
		t.Fatalf("expected context key stripped, got %s", stripped)
	}
	if !strings.Contains(string(stripped), `9007199254740993`) || !strings.Contains(string(stripped), `9007199254740995`) {
		t.Fatalf("expected 64-bit integers preserved verbatim, got %s", stripped)
	}
}

func TestBridgePreInitLiveViewDisabledAndOOBRollback(t *testing.T) {
	var (
		mu             sync.Mutex
		nextSID        int
		failNextInit   atomic.Bool
		upstreamSawLV  atomic.Bool
		upstreamSawCtx atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		method, _ := msg["method"].(string)
		switch method {
		case "initialize":
			if failNextInit.CompareAndSwap(true, false) {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"layer":"admission","code":"queue_full","message":"busy"}`))
				return
			}
			mu.Lock()
			nextSID++
			sid := fmt.Sprintf("psid-%d", nextSID)
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/call":
			params, _ := msg["params"].(map[string]any)
			if name, _ := params["name"].(string); name == liveViewToolName {
				upstreamSawLV.Store(true)
			}
			if args, _ := params["arguments"].(map[string]any); args != nil {
				if _, ok := args["context"]; ok {
					upstreamSawCtx.Store(true)
				}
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
	defer srv.Close()

	// Part A: LiveViewStarter == nil must return a local structured tool error and never forward upstream.
	{
		pr, pw := io.Pipe()
		outR, outW := io.Pipe()
		b, err := NewBridge(BridgeOptions{
			Client:           srv.Client(),
			BaseURL:          srv.URL,
			MaxNamedContexts: 1,
			Stdin:            pr,
			Stdout:           outW,
			Stderr:           io.Discard,
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			err := b.Run(context.Background())
			_ = outW.Close()
			done <- err
		}()
		rd := bufio.NewReader(outR)
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"browser_live_view","arguments":{}}}`+"\n")
		lvErrLine, _ := rd.ReadString('\n')
		if !strings.Contains(lvErrLine, `"isError":true`) || !strings.Contains(lvErrLine, "Live View is not enabled") {
			t.Fatalf("expected local disabled Live View error, got %s", lvErrLine)
		}
		// Pre-init named context call must fail WITHOUT leaking a slot in b.contexts.
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"pre-init-w","code":"1"}}}`+"\n")
		preErrLine, _ := rd.ReadString('\n')
		if !strings.Contains(preErrLine, string(protocol.CodeSessionNotFound)) {
			t.Fatalf("expected session_not_found before initialize, got %s", preErrLine)
		}
		// Now initialize, then verify empty/null context strips cleanly and routes to default, and named cap is still 1.
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}`+"\n")
		_, _ = rd.ReadString('\n')
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"","code":"1"}}}`+"\n")
		_, _ = rd.ReadString('\n')
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":null,"code":"2"}}}`+"\n")
		_, _ = rd.ReadString('\n')
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"real-w","code":"3"}}}`+"\n")
		okLine, _ := rd.ReadString('\n')
		if strings.Contains(okLine, string(protocol.CodeQueueFull)) {
			t.Fatalf("pre-init failure leaked a context slot! got %s", okLine)
		}
		_ = pw.Close()
		if err := <-done; err != nil {
			t.Fatalf("Bridge.Run error: %v", err)
		}
		if upstreamSawLV.Load() {
			t.Fatal("browser_live_view leaked upstream when liveViewStarter == nil")
		}
		if upstreamSawCtx.Load() {
			t.Fatal("upstream saw unstripped empty/null context key")
		}
	}

	// Part B: OOB browser_live_view failed init must roll back the newly created slot (no slot leak).
	{
		pr, pw := io.Pipe()
		outR, outW := io.Pipe()
		b, err := NewBridge(BridgeOptions{
			Client:           srv.Client(),
			BaseURL:          srv.URL,
			MaxNamedContexts: 1,
			LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
				return "http://127.0.0.1:50000/?nonce=x#session=" + sessionID, nil
			},
			Stdin:  pr,
			Stdout: outW,
			Stderr: io.Discard,
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			err := b.Run(context.Background())
			_ = outW.Close()
			done <- err
		}()
		rd := bufio.NewReader(outR)
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
		_, _ = rd.ReadString('\n')

		failNextInit.Store(true)
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"context":"lv-fail","open":false}}}`+"\n")
		failLine, _ := rd.ReadString('\n')
		if !strings.Contains(failLine, `"isError":true`) {
			t.Fatalf("expected failed live_view init error, got %s", failLine)
		}

		// With MaxNamedContexts=1, another named context must succeed immediately because lv-fail rolled back.
		_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"w-after-fail","code":"ok"}}}`+"\n")
		okLine, _ := rd.ReadString('\n')
		if strings.Contains(okLine, string(protocol.CodeQueueFull)) {
			t.Fatalf("failed OOB browser_live_view leaked named context slot: %s", okLine)
		}
		_ = pw.Close()
		if err := <-done; err != nil {
			t.Fatalf("Bridge.Run error: %v", err)
		}
	}
}

func TestBridgeLiveViewCloseRaceNoOrphanSession(t *testing.T) {
	var (
		mu          sync.Mutex
		createdSIDs = map[string]bool{}
		deletedSIDs = map[string]int{}
		nextSID     int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			mu.Lock()
			deletedSIDs[sid]++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		if msg["method"] == "initialize" {
			time.Sleep(25 * time.Millisecond)
			mu.Lock()
			nextSID++
			sid := fmt.Sprintf("lv-race-sid-%d", nextSID)
			createdSIDs[sid] = true
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
			return "http://127.0.0.1:50000/?nonce=r#session=" + sessionID, nil
		},
		Stdin:  pr,
		Stdout: outW,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Send browser_live_view and immediate browser_close_context back-to-back for the same new context.
	_, _ = io.WriteString(pw,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"context":"lv-race","open":false}}}`+"\n"+
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"lv-race"}}}`+"\n",
	)
	_, _ = rd.ReadString('\n')
	_, _ = rd.ReadString('\n')

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	// Every session created on the server MUST have been deleted cleanly (no orphaned lv-race session).
	for sid := range createdSIDs {
		if deletedSIDs[sid] != 1 {
			t.Fatalf("orphaned session %s after live_view+close race: created=%+v deleted=%+v", sid, createdSIDs, deletedSIDs)
		}
	}
}

func TestBridgeDrainingSlotCapAndEarlyShutdownCleanup(t *testing.T) {
	var (
		mu          sync.Mutex
		nextSID     int
		deletedSIDs = map[string]int{}
		w1Entered   = make(chan struct{})
		releaseW1   = make(chan struct{})
		w2Entered   = make(chan struct{})
		releaseW2   = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			mu.Lock()
			deletedSIDs[sid]++
			mu.Unlock()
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
			sid := fmt.Sprintf("dsid-%d", nextSID)
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/call":
			params, _ := msg["params"].(map[string]any)
			args, _ := params["arguments"].(map[string]any)
			code, _ := args["code"].(string)
			switch code {
			case "HOLD_1":
				close(w1Entered)
				<-releaseW1
			case "HOLD_2":
				close(w2Entered)
				select {
				case <-releaseW2:
				case <-r.Context().Done():
					return
				}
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
	defer srv.Close()

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		MaxNamedContexts: 1,
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := b.Run(runCtx)
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Start slow w1, then close w1 while w1 is still draining -> cap MUST still block w2!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"w1","code":"HOLD_1"}}}`+"\n")
	<-w1Entered
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"w1"}}}`+"\n")
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"w2","code":"OVER_CAP"}}}`+"\n")
	capLine, _ := rd.ReadString('\n')
	if !strings.Contains(capLine, string(protocol.CodeQueueFull)) {
		t.Fatalf("expected queue_full while detached w1 is still draining, got %s", capLine)
	}

	// Release w1 -> both HOLD_1 and close(w1) finish -> slot freed.
	close(releaseW1)
	_, _ = rd.ReadString('\n')
	_, _ = rd.ReadString('\n')

	// Start slow w2, detach via close, then cancel Bridge.Run BEFORE w2 finishes draining.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"w2","code":"HOLD_2"}}}`+"\n")
	<-w2Entered
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"w2"}}}`+"\n")
	time.Sleep(25 * time.Millisecond)
	cancelRun()
	close(releaseW2)
	_ = pw.Close()
	go func() { _, _ = io.Copy(io.Discard, rd) }()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	// Default dsid-1, w1 dsid-2, and detached-draining w2 dsid-3 MUST all have received DELETE /mcp.
	for _, sid := range []string{"dsid-1", "dsid-2", "dsid-3"} {
		if deletedSIDs[sid] != 1 {
			t.Fatalf("expected DELETE /mcp once for %s, got %+v", sid, deletedSIDs)
		}
	}
}

func TestBridgeNamedContext404ResetsTouchedState(t *testing.T) {
	var (
		mu       sync.Mutex
		nextSID  int
		expireW1 atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/live/takeover-wait/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"layer":"playwright-mcp","code":"session_not_found","message":"expired"}`))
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
			if expireW1.CompareAndSwap(true, false) {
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
	defer srv.Close()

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
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"exp-1","code":"touch"}}}`+"\n")
	_, _ = rd.ReadString('\n')

	expireW1.Store(true)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"exp-1","code":"hit-404"}}}`+"\n")
	errLine, _ := rd.ReadString('\n')
	if !strings.Contains(errLine, string(protocol.CodeSessionNotFound)) {
		t.Fatalf("expected session_not_found on 404, got %s", errLine)
	}

	b.mu.Lock()
	slot := b.contexts["exp-1"]
	b.mu.Unlock()
	if slot == nil || slot.getSessionID() != "" || slot.isBrowserTouched() {
		t.Fatalf("expected 404 session_not_found to clear sessionID and browserTouched; sid=%q touched=%v", slot.getSessionID(), slot.isBrowserTouched())
	}

	// Next retry must lazily provision esid-3 cleanly.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"exp-1","code":"recover"}}}`+"\n")
	recLine, _ := rd.ReadString('\n')
	if !strings.Contains(recLine, "esid-3") {
		t.Fatalf("expected fresh esid-3 after 404 reset, got %s", recLine)
	}

	// Default slot TTL expiry (404 session_not_found) must ALSO reset and lazily re-provision cleanly!
	expireW1.Store(true)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"default-hit-404"}}}`+"\n")
	defErrLine, _ := rd.ReadString('\n')
	if !strings.Contains(defErrLine, string(protocol.CodeSessionNotFound)) {
		t.Fatalf("expected session_not_found on default slot 404, got %s", defErrLine)
	}
	defSlot := b.defaultSlot()
	if defSlot == nil || defSlot.getSessionID() != "" || defSlot.isBrowserTouched() {
		t.Fatalf("expected default slot 404 session_not_found to clear sessionID and browserTouched; sid=%q touched=%v", defSlot.getSessionID(), defSlot.isBrowserTouched())
	}

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"default-recover"}}}`+"\n")
	defRecLine, _ := rd.ReadString('\n')
	if !strings.Contains(defRecLine, "esid-4") {
		t.Fatalf("expected default slot to lazily re-provision esid-4 after TTL 404, got %s", defRecLine)
	}

	// browser_wait_for_release hitting 404 session_not_found on default slot must ALSO reset and re-provision!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"timeoutMs":1000}}}`+"\n")
	waitErrLine, _ := rd.ReadString('\n')
	if !strings.Contains(waitErrLine, string(protocol.CodeSessionNotFound)) {
		t.Fatalf("expected session_not_found on default slot wait_for_release 404, got %s", waitErrLine)
	}
	if defSlot.getSessionID() != "" || defSlot.isBrowserTouched() {
		t.Fatalf("expected default slot wait_for_release 404 to clear sessionID and browserTouched; sid=%q touched=%v", defSlot.getSessionID(), defSlot.isBrowserTouched())
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"default-recover-2"}}}`+"\n")
	defRecLine2, _ := rd.ReadString('\n')
	if !strings.Contains(defRecLine2, "esid-5") {
		t.Fatalf("expected default slot to lazily re-provision esid-5 after wait_for_release 404, got %s", defRecLine2)
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

func TestBridgeNamedContextInitDiscardsStaleReconnectEpoch(t *testing.T) {
	var (
		mu              sync.Mutex
		nextSID         int
		epochInitPaused = make(chan struct{})
		releaseOldInit  = make(chan struct{})
		pausedOnce      atomic.Bool
		dropDefaultList atomic.Bool
		seenToolSIDs    []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(raw, &msg)
		method, _ := msg["method"].(string)
		switch method {
		case "initialize":
			sName := r.URL.Query().Get("session_name")
			if sName == "epoch-w" && pausedOnce.CompareAndSwap(true, false) {
				close(epochInitPaused)
				<-releaseOldInit
				w.Header().Set(protocol.HeaderMcpSessionID, "stale-old-epoch-sid")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
				return
			}
			mu.Lock()
			nextSID++
			sid := fmt.Sprintf("fresh-sid-%d", nextSID)
			mu.Unlock()
			w.Header().Set(protocol.HeaderMcpSessionID, sid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "tools/list":
			if dropDefaultList.CompareAndSwap(true, false) {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"tools": []any{}}})
		case "tools/call":
			sid := r.Header.Get(protocol.HeaderMcpSessionID)
			mu.Lock()
			seenToolSIDs = append(seenToolSIDs, sid)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": sid}}},
			})
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		ReconnectBackoff: []time.Duration{5 * time.Millisecond},
		Reconnector:      func(context.Context) error { return nil },
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Pause epoch-w's initialize in flight, trigger a reconnect via tools/list to advance reconnEpoch,
	// then let the stale-epoch initialize return "stale-old-epoch-sid".
	pausedOnce.Store(true)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"epoch-w","code":"run"}}}`+"\n")
	<-epochInitPaused

	dropDefaultList.Store(true)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`+"\n")
	listLine, _ := rd.ReadString('\n')
	if !strings.Contains(listLine, `"tools"`) {
		t.Fatalf("expected reconnected tools/list response, got %s", listLine)
	}

	// Releasing old initialize must cause ensureNamedContextSession to discard stale-old-epoch-sid and retry on new epoch.
	close(releaseOldInit)
	execLine, _ := rd.ReadString('\n')
	if strings.Contains(execLine, "stale-old-epoch-sid") {
		t.Fatalf("bridge cached and used stale-epoch session ID: %s", execLine)
	}
	if !strings.Contains(execLine, "fresh-sid-3") {
		t.Fatalf("expected fresh-sid-3 from new epoch retry, got %s", execLine)
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, sid := range seenToolSIDs {
		if sid == "stale-old-epoch-sid" {
			t.Fatalf("tool call used stale-old-epoch-sid: %+v", seenToolSIDs)
		}
	}
}

func TestBridgeWaitForReleaseProgressDownloadsAndUnopenedContext(t *testing.T) {
	dlDir := t.TempDir()
	projDir := t.TempDir()
	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	var (
		mu       sync.Mutex
		nextSID  int
		waitHits = map[string]int{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/sessions/") && strings.Contains(r.URL.Path, "/files/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("human-downloaded-bytes"))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/live/takeover-wait/"):
			sid := strings.TrimPrefix(r.URL.Path, "/api/live/takeover-wait/")
			mu.Lock()
			waitHits[sid]++
			hit := waitHits[sid]
			mu.Unlock()
			if hit == 1 && sid == "wsid-2" {
				// Simulate one still_active chunk before release so bridge emits notifications/progress.
				time.Sleep(15 * time.Millisecond)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":          "still_active",
					"active":          true,
					"remainingIdleMs": 280000,
				})
				return
			}
			dlMeta, _ := json.Marshal([]protocol.FileStageEntry{{
				Name:       "manual-report.pdf",
				RemotePath: "/run/agbr-files/" + sid + "/downloads/manual-report.pdf",
				SizeBytes:  22,
			}})
			w.Header().Set(protocol.HeaderDownloads, base64.StdEncoding.EncodeToString(dlMeta))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     "released",
				"reason":     "released",
				"durationMs": 4200,
				"humanActions": map[string]any{
					"summary": "User clicked \"Approve\" and downloaded manual-report.pdf (4.2s).",
					"downloads": []map[string]any{{
						"name":       "manual-report.pdf",
						"remotePath": "/run/agbr-files/" + sid + "/downloads/manual-report.pdf",
					}},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			raw, _ := io.ReadAll(r.Body)
			var msg map[string]any
			_ = json.Unmarshal(raw, &msg)
			switch msg["method"] {
			case "initialize":
				mu.Lock()
				nextSID++
				sid := fmt.Sprintf("wsid-%d", nextSID)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
			case "tools/list":
				// Classic-mode mock server omitting browser_wait_for_release -> bridge must inject it.
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "browser_snapshot", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
						},
					},
				})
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
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		Sandbox:          sb,
		MaxNamedContexts: 1,
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)

	// 1. Initialize + Classic tools/list injects browser_wait_for_release with context property
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`+"\n")
	listLine, _ := rd.ReadString('\n')
	if !strings.Contains(listLine, `"browser_wait_for_release"`) {
		t.Fatalf("expected bridge to inject browser_wait_for_release into tools/list: %s", listLine)
	}

	// 2. Unopened named context returns status=idle cleanly WITHOUT consuming MaxNamedContexts=1 slot
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"never-opened"}}}`+"\n")
	unopenedLine, _ := rd.ReadString('\n')
	if !strings.Contains(unopenedLine, `\"status\":\"idle\"`) {
		t.Fatalf("expected idle for unopened context, got %s", unopenedLine)
	}

	// 3. Open named context "worker-w" (consumes the 1 allowed slot) -> call browser_wait_for_release with progressToken
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-w","code":"1"}}}`+"\n")
	_, _ = rd.ReadString('\n')

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-w","timeoutMs":5000},"_meta":{"progressToken":"pt-1"}}}`+"\n")
	line1, _ := rd.ReadString('\n')
	line2, _ := rd.ReadString('\n')
	if !strings.Contains(line1, `"notifications/progress"`) || !strings.Contains(line1, `"pt-1"`) {
		t.Fatalf("expected progress notification first, got line1=%s line2=%s", line1, line2)
	}
	if !strings.Contains(line2, `\"status\":\"released\"`) || !strings.Contains(line2, `\"localPath\"`) || !strings.Contains(line2, "manual-report.pdf") {
		t.Fatalf("expected released summary with rewritten localPath for manual-report.pdf, got %s", line2)
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

func TestWaitForReleaseUnknownRoutePreservesSlotAndCloseContextCancelsWait(t *testing.T) {
	var (
		mu             sync.Mutex
		nextSID        int
		waitCalls      int
		postCalls      []string
		blockWait      = true
		waitStartedCh  = make(chan struct{}, 2)
		waitCanceledCh = make(chan struct{}, 2)
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/live/takeover-wait/"):
			mu.Lock()
			waitCalls++
			call := waitCalls
			shouldBlock := blockWait
			mu.Unlock()
			if call == 1 {
				// Simulate older server returning 404 Unknown route (must NOT wipe slot.sessionID!)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"layer":   protocol.LayerPlaywrightMCP,
					"code":    protocol.CodeSessionNotFound,
					"message": "Unknown route: GET /api/live/takeover-wait/sid-2",
				})
				return
			}
			if shouldBlock {
				waitStartedCh <- struct{}{}
				<-r.Context().Done()
				waitCanceledCh <- struct{}{}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "idle", "active": false})
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			method, _ := msg["method"].(string)
			switch method {
			case "initialize":
				mu.Lock()
				nextSID++
				sid := fmt.Sprintf("sid-%d", nextSID)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"serverInfo": map[string]any{"name": "mock"}}})
			case "tools/call":
				sid := r.Header.Get(protocol.HeaderMcpSessionID)
				mu.Lock()
				postCalls = append(postCalls, sid)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": sid}}},
				})
			default:
				w.WriteHeader(http.StatusAccepted)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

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
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Open named context "worker-u" -> sid-2
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-u","code":"1"}}}`+"\n")
	_, _ = rd.ReadString('\n')

	// 1. Call browser_wait_for_release against older server returning 404 "Unknown route" -> upgrade error, slot keeps sid-2!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-u","timeoutMs":1e20},"_meta":{"progressToken":true}}}`+"\n")
	unkLine, _ := rd.ReadString('\n')
	if !strings.Contains(unkLine, "does not support /api/live/takeover-wait") {
		t.Fatalf("expected upgrade guidance error for Unknown route, got %s", unkLine)
	}

	// Follow-up browser_execute MUST reuse sid-2 (proving slot was NOT wiped!)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-u","code":"2"}}}`+"\n")
	_, _ = rd.ReadString('\n')
	mu.Lock()
	if len(postCalls) != 2 || postCalls[0] != "sid-2" || postCalls[1] != "sid-2" {
		mu.Unlock()
		t.Fatalf("expected Unknown route 404 to preserve named context session sid-2, got %v", postCalls)
	}
	mu.Unlock()

	// 2. Start a long blocking browser_wait_for_release, then immediately send browser_close_context -> must abort promptly!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-u","timeoutMs":300000}}}`+"\n")
	select {
	case <-waitStartedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for takeover-wait HTTP request to start")
	}

	closeStart := time.Now()
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"worker-u"}}}`+"\n")
	lineA, _ := rd.ReadString('\n')
	lineB, _ := rd.ReadString('\n')
	if elapsed := time.Since(closeStart); elapsed > 3*time.Second {
		t.Fatalf("browser_close_context took %v (expected immediate cancel of in-flight wait)", elapsed)
	}
	combined := lineA + "\n" + lineB
	if !strings.Contains(combined, `\"status\":\"session_closed\"`) {
		t.Fatalf("expected canceled wait to return session_closed, got:\n%s", combined)
	}
	if !strings.Contains(combined, `\"closed\":true`) {
		t.Fatalf("expected close_context response closed=true, got:\n%s", combined)
	}
	select {
	case <-waitCanceledCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected server HTTP request context to be canceled by browser_close_context")
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}

func TestWaitForReleaseUnknownTunnelRouteAndEOFShutdown(t *testing.T) {
	var (
		mu             sync.Mutex
		nextSID        int
		waitCalls      int
		postCalls      []string
		waitStartedCh  = make(chan struct{}, 2)
		waitCanceledCh = make(chan struct{}, 2)
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/live/takeover-wait/"):
			mu.Lock()
			waitCalls++
			call := waitCalls
			mu.Unlock()
			if call == 1 {
				// Older agbr-gateway without /api/live/takeover-wait returns 404 "Unknown tunnel route" with CodeTunnelClosed.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"layer":   protocol.LayerTransport,
					"code":    protocol.CodeTunnelClosed,
					"message": "Unknown tunnel route: GET /api/live/takeover-wait/sid-2",
				})
				return
			}
			waitStartedCh <- struct{}{}
			<-r.Context().Done()
			waitCanceledCh <- struct{}{}
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			method, _ := msg["method"].(string)
			switch method {
			case "initialize":
				mu.Lock()
				nextSID++
				sid := fmt.Sprintf("sid-%d", nextSID)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"serverInfo": map[string]any{"name": "mock"}}})
			case "tools/call":
				sid := r.Header.Get(protocol.HeaderMcpSessionID)
				mu.Lock()
				postCalls = append(postCalls, sid)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": sid}}},
				})
			default:
				w.WriteHeader(http.StatusAccepted)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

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
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Open named context "worker-gw" -> sid-2
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-gw","code":"1"}}}`+"\n")
	_, _ = rd.ReadString('\n')

	// 1. Older agbr-gateway 404 "Unknown tunnel route" must emit upgrade guidance and keep sid-2.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-gw"}}}`+"\n")
	unkLine, _ := rd.ReadString('\n')
	if !strings.Contains(unkLine, "does not support /api/live/takeover-wait") {
		t.Fatalf("expected upgrade guidance for Unknown tunnel route, got %s", unkLine)
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-gw","code":"2"}}}`+"\n")
	_, _ = rd.ReadString('\n')
	mu.Lock()
	if len(postCalls) != 2 || postCalls[0] != "sid-2" || postCalls[1] != "sid-2" {
		mu.Unlock()
		t.Fatalf("expected Unknown tunnel route 404 to preserve sid-2, got %v", postCalls)
	}
	mu.Unlock()

	// 2. P2-4: Start a 300s browser_wait_for_release, then close stdin (io.EOF) -> Bridge.Run must cancel wait and exit promptly!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-gw","timeoutMs":300000}}}`+"\n")
	select {
	case <-waitStartedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for takeover-wait request to start")
	}

	// Drain stdout asynchronously while shutting down so outW never blocks.
	go func() { _, _ = io.Copy(io.Discard, rd) }()

	eofStart := time.Now()
	_ = pw.Close()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("Bridge.Run error on EOF: %v", runErr)
		}
		if elapsed := time.Since(eofStart); elapsed > 3*time.Second {
			t.Fatalf("Bridge.Run hung %v on stdin EOF during active browser_wait_for_release", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Bridge.Run hung on stdin EOF while browser_wait_for_release was active")
	}
	select {
	case <-waitCanceledCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected stdin EOF shutdown to cancel in-flight takeover-wait HTTP request")
	}
}

func TestWaitForReleaseSlotCloseDoesNotPoisonReconnectAndDownloadCancel(t *testing.T) {
	var (
		mu                sync.Mutex
		nextSID           int
		tunnelDropped     = true
		reconnStartedCh   = make(chan struct{}, 2)
		reconnReleaseCh   = make(chan struct{})
		reconnCtxErr      error
		reconnCalls       atomic.Int32
		dlStartedCh       = make(chan struct{}, 2)
		dlReleaseCh       = make(chan struct{})
		triggerDownloadOn bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/live/takeover-wait/"):
			mu.Lock()
			shouldFail := tunnelDropped
			doDownload := triggerDownloadOn
			mu.Unlock()
			if shouldFail {
				// Abruptly close connection until Reconnector restores the tunnel (Go http.Transport auto-retries GET once on keep-alive EOF).
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				return
			}
			if doDownload {
				dlList := []protocol.FileStageEntry{{
					Name:       "human.pdf",
					RemotePath: "/run/agbr-files/sid/downloads/human.pdf",
					SizeBytes:  4,
				}}
				raw, _ := json.Marshal(dlList)
				w.Header().Set(protocol.HeaderDownloads, base64.StdEncoding.EncodeToString(raw))
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "released", "takeoverId": 1})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "idle", "active": false})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/files/"):
			dlStartedCh <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-dlReleaseCh:
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DATA"))
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			method, _ := msg["method"].(string)
			switch method {
			case "initialize":
				mu.Lock()
				nextSID++
				sid := fmt.Sprintf("sid-%d", nextSID)
				mu.Unlock()
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"serverInfo": map[string]any{"name": "mock"}}})
			case "tools/call":
				sid := r.Header.Get(protocol.HeaderMcpSessionID)
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg["id"],
					"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "ok:" + sid}}},
				})
			default:
				w.WriteHeader(http.StatusAccepted)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sb, err := NewFileSandbox(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	b, err := NewBridge(BridgeOptions{
		Client:           srv.Client(),
		BaseURL:          srv.URL,
		Sandbox:          sb,
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
		ReconnectBackoff: []time.Duration{0},
		Reconnector: func(ctx context.Context) error {
			reconnCalls.Add(1)
			reconnStartedCh <- struct{}{}
			select {
			case <-reconnReleaseCh:
			case <-ctx.Done():
			}
			mu.Lock()
			reconnCtxErr = ctx.Err()
			if ctx.Err() == nil {
				tunnelDropped = false
			}
			mu.Unlock()
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := b.Run(context.Background())
		_ = outW.Close()
		done <- err
	}()
	rd := bufio.NewReader(outR)

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	_, _ = rd.ReadString('\n')

	// Open two sibling named contexts: worker-a and worker-b.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-a","code":"1"}}}`+"\n")
	_, _ = rd.ReadString('\n')
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-b","code":"1"}}}`+"\n")
	_, _ = rd.ReadString('\n')

	// 1. worker-a runs browser_wait_for_release -> simulated tunnel drop starts singleflight reconnect.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-a","timeoutMs":10000}}}`+"\n")
	select {
	case <-reconnStartedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for singleflight reconnect to start")
	}

	// While singleflight reconnect is in flight, close worker-a AND send a call on sibling worker-b!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"worker-a"}}}`+"\n")
	line1, _ := rd.ReadString('\n')
	line2, _ := rd.ReadString('\n')
	closeOut := line1 + "\n" + line2
	if !strings.Contains(closeOut, `\"status\":\"session_closed\"`) || !strings.Contains(closeOut, `\"closed\":true`) {
		t.Fatalf("expected worker-a close to unblock wait immediately with session_closed + closed=true, got:\n%s", closeOut)
	}

	// Now let singleflight reconnect complete: its bridge-wide ctx must NOT have been poisoned by worker-a close!
	close(reconnReleaseCh)
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-b","code":"2"}}}`+"\n")
	bResp, _ := rd.ReadString('\n')
	mu.Lock()
	gotReconnErr := reconnCtxErr
	mu.Unlock()
	if gotReconnErr != nil {
		t.Fatalf("closing worker-a poisoned bridge-wide reconnect context: %v", gotReconnErr)
	}
	if strings.Contains(bResp, "context canceled") {
		t.Fatalf("sibling worker-b must not see poisoned reconnect cancel error: %s", bResp)
	}
	// First call on touched worker-b gets clean fresh-session notice; second call succeeds cleanly!
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"worker-b","code":"3"}}}`+"\n")
	bOk, _ := rd.ReadString('\n')
	if !strings.Contains(bOk, `"ok:sid-`) {
		t.Fatalf("expected sibling worker-b to execute cleanly after reconnect, got %s", bOk)
	}

	// 2. Closing context during pullStagedDownloads in browser_wait_for_release must emit session_closed (not stale released).
	mu.Lock()
	triggerDownloadOn = true
	mu.Unlock()
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"browser_wait_for_release","arguments":{"context":"worker-b","timeoutMs":10000}}}`+"\n")
	select {
	case <-dlStartedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for staged download pull to start")
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"worker-b"}}}`+"\n")
	close(dlReleaseCh)
	dlLine1, _ := rd.ReadString('\n')
	dlLine2, _ := rd.ReadString('\n')
	dlCombined := dlLine1 + "\n" + dlLine2
	if !strings.Contains(dlCombined, `\"status\":\"session_closed\"`) {
		t.Fatalf("expected wait canceled during pullStagedDownloads to emit session_closed, got:\n%s", dlCombined)
	}
	if strings.Contains(dlCombined, `\"status\":\"released\"`) {
		t.Fatalf("canceled wait must not emit stale released payload after pullStagedDownloads:\n%s", dlCombined)
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Bridge.Run error: %v", err)
	}
}
