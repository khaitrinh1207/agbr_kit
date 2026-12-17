// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func TestFileSandboxUnsafeRootsAndDenylist(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	sbHome, err := NewFileSandbox(home, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sbHome.Close()
	if !sbHome.UploadDisabled() {
		t.Fatal("expected $HOME upload root to disable uploads")
	}
	_, _, _, err = sbHome.OpenUploadFile("any.txt")
	var se *protocol.StructuredError
	if !errors.As(err, &se) || se.Code != protocol.CodeUploadDisabledUnsafeRoot {
		t.Fatalf("expected upload_disabled_unsafe_root, got %v", err)
	}

	rootPath := string(filepath.Separator)
	if runtime.GOOS == "windows" {
		rootPath = filepath.VolumeName(home) + `\`
	}
	if unsafe, _ := IsUnsafeUploadRoot(rootPath); !unsafe {
		t.Fatalf("expected %q to be classified unsafe", rootPath)
	}

	projDir := t.TempDir()
	dlDir := t.TempDir()
	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	if sb.UploadDisabled() {
		t.Fatalf("expected temp project dir to be allowed")
	}

	// Secret files (including uppercase variants) must be rejected.
	secretPaths := []string{
		".env",
		".ENV",
		"sub/.env.local",
		"tls/server.key",
		"TLS/CERT.PEM",
		"certs/client.p12",
		"ssh/id_ed25519",
		"ssh/id_ecdsa",
		"ssh/id_dsa",
		".ssh/config",
		".aws/config",
		".kube/config",
		".docker/config.json",
		".gnupg/secring.gpg",
		".git/config",
		"config/aws_credentials.json",
	}
	for _, rel := range secretPaths {
		full := filepath.Join(projDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, _, err := sb.OpenUploadFile(rel)
		if !errors.As(err, &se) || se.Code != protocol.CodeUploadSecretDenied {
			t.Fatalf("expected upload_secret_denied for %q, got %v", rel, err)
		}
	}

	// Escaping symlink and in-root symlink to .env must both be blocked.
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(projDir, "escape.txt")
	if err := os.Symlink(outsideFile, symlinkPath); err == nil {
		_, _, _, err = sb.OpenUploadFile("escape.txt")
		if !errors.As(err, &se) || se.Code != protocol.CodeUploadSymlinkEscape {
			t.Fatalf("expected upload_symlink_escape, got %v", err)
		}
	}
	inRootSecretLink := filepath.Join(projDir, "innocent.txt")
	if err := os.Symlink(".env", inRootSecretLink); err == nil {
		_, _, _, err = sb.OpenUploadFile("innocent.txt")
		if !errors.As(err, &se) || se.Code != protocol.CodeUploadSymlinkEscape {
			t.Fatalf("expected upload_symlink_escape for in-root symlink to .env, got %v", err)
		}
	}

	// Valid regular file inside projDir must open cleanly.
	goodFile := filepath.Join(projDir, "fixture.txt")
	if err := os.WriteFile(goodFile, []byte("hello-agbr"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, base, size, err := sb.OpenUploadFile(goodFile)
	if err != nil {
		t.Fatalf("expected valid upload file to open, got %v", err)
	}
	_ = f.Close()
	if base != "fixture.txt" || size != int64(len("hello-agbr")) {
		t.Fatalf("unexpected open result: base=%q size=%d", base, size)
	}

	// Download sanitization + collision suffix + 0600 mode.
	firstPath, err := sb.SaveDownload("../../report.csv", strings.NewReader("a,b\n1,2\n"))
	if err != nil {
		t.Fatalf("SaveDownload first: %v", err)
	}
	collidingPath, err := sb.SaveDownload("report.csv", strings.NewReader("a,b\n3,4\n"))
	if err != nil {
		t.Fatalf("SaveDownload colliding: %v", err)
	}
	if filepath.Base(firstPath) != "report.csv" || filepath.Base(collidingPath) != "report-1.csv" {
		t.Fatalf("unexpected download names: %q, %q", firstPath, collidingPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(firstPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 download mode, got %04o", info.Mode().Perm())
		}
	}
}

func TestBridgeUploadDownloadAndShutdownDelete(t *testing.T) {
	projDir := t.TempDir()
	dlDir := t.TempDir()
	uploadFixture := filepath.Join(projDir, "sample.txt")
	if err := os.WriteFile(uploadFixture, []byte("upload-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	var uploadedBytes []byte
	var deletedCount atomic.Int32
	var receivedPaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/sessions/sess-1/files":
			uploadedBytes, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(protocol.FileStageEntry{
				Name:       "abcd1234-sample.txt",
				RemotePath: "/run/agbr-files/sess-1/uploads/abcd1234-sample.txt",
				SizeBytes:  int64(len(uploadedBytes)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/sessions/sess-1/files/report.csv":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("col1,col2\nok,1\n"))
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			deletedCount.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			method, _ := req["method"].(string)
			switch method {
			case "initialize":
				w.Header().Set(protocol.HeaderMcpSessionID, "sess-1")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`))
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/call":
				params := req["params"].(map[string]any)
				args := params["arguments"].(map[string]any)
				if paths, ok := args["paths"].([]any); ok {
					for _, p := range paths {
						receivedPaths = append(receivedPaths, p.(string))
					}
				}
				dlMeta, _ := json.Marshal([]protocol.FileStageEntry{{
					Name:       "report.csv",
					RemotePath: "/run/agbr-files/sess-1/downloads/report.csv",
					SizeBytes:  15,
				}})
				w.Header().Set(protocol.HeaderDownloads, base64.StdEncoding.EncodeToString(dlMeta))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"Saved to /run/agbr-files/sess-1/downloads/report.csv"}]}}`))
			}
		}
	}))
	defer srv.Close()

	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	inputLines := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"paths":["sample.txt"]}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		Sandbox: sb,
		Stdin:   strings.NewReader(inputLines),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Run(context.Background()); err != nil {
		t.Fatalf("Bridge.Run: %v", err)
	}

	if deletedCount.Load() != 1 {
		t.Fatalf("expected DELETE /mcp on stdin EOF, got %d", deletedCount.Load())
	}
	if string(uploadedBytes) != "upload-bytes" {
		t.Fatalf("unexpected uploaded bytes: %q", string(uploadedBytes))
	}
	if len(receivedPaths) != 1 || receivedPaths[0] != "/run/agbr-files/sess-1/uploads/abcd1234-sample.txt" {
		t.Fatalf("expected rewritten remotePath, got %v", receivedPaths)
	}

	// Stdout must contain exactly 2 JSON-RPC lines (initialize + tools/call; zero output for 202 notification).
	outLines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(outLines) != 2 {
		t.Fatalf("expected 2 stdout JSON-RPC lines, got %d: %q", len(outLines), stdout.String())
	}
	expectedLocal := filepath.Join(dlDir, "report.csv")
	var toolResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(outLines[1]), &toolResp); err != nil {
		t.Fatalf("unmarshal tool response: %v (raw=%s)", err, outLines[1])
	}
	if len(toolResp.Result.Content) == 0 || !strings.Contains(toolResp.Result.Content[0].Text, expectedLocal) {
		t.Fatalf("expected rewritten local download path %q in %s", expectedLocal, outLines[1])
	}
	dlContent, err := os.ReadFile(expectedLocal)
	if err != nil || string(dlContent) != "col1,col2\nok,1\n" {
		t.Fatalf("unexpected local download content: %q err=%v", string(dlContent), err)
	}
}

func TestBridgeLiveViewToolAndQueryString(t *testing.T) {
	var seenQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		seenQuery = r.URL.RawQuery
		var msg map[string]any
		_ = json.NewDecoder(r.Body).Decode(&msg)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(protocol.HeaderMcpSessionID, "sess-lv-1")
		if msg["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg["id"],
				"result": map[string]any{
					"tools": []map[string]any{{"name": "browser_execute"}},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"ok": true}})
	}))
	defer srv.Close()

	var calledSID string
	var calledOpen bool
	stdin := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false}}}`,
	}, "\n") + "\n")
	var stdout, stderr bytes.Buffer

	bridge, err := NewBridge(BridgeOptions{
		Client:      srv.Client(),
		BaseURL:     srv.URL,
		QueryString: "mode=code",
		LiveViewStarter: func(_ context.Context, sessionID string, openBrowser bool) (string, error) {
			calledSID = sessionID
			calledOpen = openBrowser
			return "http://127.0.0.1:45555/?nonce=abc#session=" + sessionID, nil
		},
		Stdin:  stdin,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Run(context.Background()); err != nil {
		t.Fatalf("bridge.Run: %v", err)
	}
	if seenQuery != "mode=code" {
		t.Fatalf("expected query mode=code, got %q", seenQuery)
	}
	if calledSID != "sess-lv-1" || calledOpen {
		t.Fatalf("unexpected LiveViewStarter call: sid=%q open=%v", calledSID, calledOpen)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 stdout lines, got %d: %s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[1], "browser_live_view") {
		t.Fatalf("expected browser_live_view injected in tools/list: %s", lines[1])
	}
	if !strings.Contains(lines[2], "http://127.0.0.1:45555/?nonce=abc#session=sess-lv-1") {
		t.Fatalf("expected Live View URL in tool response: %s", lines[2])
	}
}

func TestRewriteContentRemotePathsPreservesWindowsJSONEscaping(t *testing.T) {
	innerJSON := `{"result":{"ok":true},"downloads":[{"name":"report.csv","remotePath":"/run/agbr-files/s1/downloads/report.csv"}]}`
	outer, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": innerJSON},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	winLocal := `C:\Users\alice\repo\.agbr\downloads\report.csv`
	rewritten := rewriteContentRemotePaths(outer, map[string]string{
		"/run/agbr-files/s1/downloads/report.csv": winLocal,
	})

	var outerParsed struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rewritten, &outerParsed); err != nil {
		t.Fatalf("outer JSON invalid: %v", err)
	}
	var innerParsed struct {
		Downloads []struct {
			RemotePath string `json:"remotePath"`
		} `json:"downloads"`
	}
	if err := json.Unmarshal([]byte(outerParsed.Result.Content[0].Text), &innerParsed); err != nil {
		t.Fatalf("inner Code Mode JSON corrupted by Windows path rewrite: %v (raw=%s)", err, outerParsed.Result.Content[0].Text)
	}
	if len(innerParsed.Downloads) != 1 || innerParsed.Downloads[0].RemotePath != winLocal {
		t.Fatalf("unexpected rewritten path: %+v", innerParsed.Downloads)
	}
}

func TestBridgeRejectsInvalidLiveViewArgsAndIgnoresFailedSessionHeader(t *testing.T) {
	upstreamCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg map[string]any
		_ = json.NewDecoder(r.Body).Decode(&msg)
		if msg["method"] == "initialize" {
			// Failed initialize with a stray Mcp-Session-Id header must NOT be saved by the bridge.
			w.Header().Set(protocol.HeaderMcpSessionID, "bad-sess")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "error": map[string]any{"code": -32000, "message": "bad init"}})
			return
		}
		upstreamCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stdin := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":"not-a-bool"}}}`,
	}, "\n") + "\n")
	var stdout, stderr bytes.Buffer

	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		LiveViewStarter: func(_ context.Context, _ string, _ bool) (string, error) {
			t.Fatal("LiveViewStarter should not be invoked for invalid open arg")
			return "", nil
		},
		Stdin:  stdin,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Run(context.Background()); err != nil {
		t.Fatalf("bridge.Run: %v", err)
	}
	if bridge.SessionID() != "" {
		t.Fatalf("expected failed initialize sessionID not saved, got %q", bridge.SessionID())
	}
	if upstreamCalled {
		t.Fatal("invalid browser_live_view call should return -32602 locally instead of forwarding upstream")
	}
	if !strings.Contains(stdout.String(), "-32602") {
		t.Fatalf("expected -32602 invalid params error in stdout: %s", stdout.String())
	}
}

func TestBridgeOutOfBandLiveViewAndDocsRenameAndTunnelEOF(t *testing.T) {
	releaseSlow := make(chan struct{})
	slowStarted := make(chan struct{})
	var renamedName atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/live/rename/sess-oob":
			var req protocol.LiveRenameRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			renamedName.Store(req.SessionName)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.LiveRenameResponse{OK: true, ID: "sess-oob", SessionName: req.SessionName})
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(protocol.HeaderMcpSessionID, "sess-oob")
			if msg["method"] == "initialize" {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"ok": true}})
				return
			}
			if msg["method"] == "tools/call" {
				params := msg["params"].(map[string]any)
				if params["name"] == "browser_execute" {
					close(slowStarted)
					<-releaseSlow
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"done": "slow"}})
					return
				}
				if params["name"] == "browser_docs" {
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"docs": "ok"}})
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"ok": true}})
		}
	}))
	defer srv.Close()

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	var stderr bytes.Buffer

	var liveSID atomic.Value
	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		LiveViewStarter: func(_ context.Context, sid string, _ bool) (string, error) {
			liveSID.Store(sid)
			return "http://127.0.0.1:4444/?nonce=n1#session=" + sid, nil
		},
		Stdin:  pr,
		Stdout: outW,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- bridge.Run(context.Background())
		_ = outW.Close()
	}()

	outBuf := bufio.NewReader(outR)
	readResp := func() map[string]any {
		t.Helper()
		ch := make(chan map[string]any, 1)
		go func() {
			line, err := outBuf.ReadBytes('\n')
			if err != nil {
				return
			}
			var m map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(line), &m); err == nil {
				ch <- m
			}
		}()
		select {
		case m := <-ch:
			return m
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for JSON-RPC response")
			return nil
		}
	}

	// 1. Initialize -> synchronous so sessionID is populated immediately for cold-start browser_live_view.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	if r := readResp(); r["id"] != float64(1) {
		t.Fatalf("unexpected init resp: %+v", r)
	}

	// 2. Start blocking browser_execute, then invoke browser_live_view + browser_docs while it is blocked.
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"sleep"}}}`+"\n")
	<-slowStarted

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false,"session_name":"checkout-qa"}}}`+"\n")
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"navigation"}}}`+"\n")

	// Both id=3 and id=4 MUST return BEFORE releaseSlow is closed!
	seenOOB := map[float64]bool{}
	for len(seenOOB) < 2 {
		r := readResp()
		idVal, _ := r["id"].(float64)
		if idVal != 3 && idVal != 4 {
			t.Fatalf("expected out-of-band id 3 or 4 before slow browser_execute finished, got %+v", r)
		}
		seenOOB[idVal] = true
	}
	if liveSID.Load() != "sess-oob" {
		t.Fatalf("expected sessionID 'sess-oob' passed to LiveViewStarter, got %v", liveSID.Load())
	}
	if renamedName.Load() != "checkout-qa" {
		t.Fatalf("expected POST /api/live/rename/sess-oob with 'checkout-qa', got %v", renamedName.Load())
	}

	// Now unblock slow browser_execute and close stdin.
	close(releaseSlow)
	if r := readResp(); r["id"] != float64(2) {
		t.Fatalf("expected id=2 slow browser_execute response, got %+v", r)
	}
	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("bridge.Run returned error: %v", err)
	}

	// 3. TunnelDone channel closes -> Bridge.Run exits cleanly even while stdin stays open!
	pr2, pw2 := io.Pipe()
	defer pw2.Close()
	tunnelDone := make(chan struct{})
	b2, err := NewBridge(BridgeOptions{
		Client:     srv.Client(),
		BaseURL:    srv.URL,
		TunnelDone: tunnelDone,
		Stdin:      pr2,
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	exitCh := make(chan error, 1)
	go func() { exitCh <- b2.Run(context.Background()) }()
	close(tunnelDone)
	select {
	case err := <-exitCh:
		if err != nil {
			t.Fatalf("expected clean nil exit on TunnelDone, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge.Run hung after TunnelDone closed")
	}
}

func TestFileSandboxDefaultCacheDirAndHomeExpansion(t *testing.T) {
	projDir := t.TempDir()
	sb, err := NewFileSandbox(projDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		want := filepath.Join(cacheDir, "agbr", "downloads")
		if sb.DownloadDir() != want {
			t.Fatalf("default DownloadDir=%q, want %q", sb.DownloadDir(), want)
		}
	}
	if strings.HasPrefix(sb.DownloadDir(), projDir) {
		t.Fatalf("default DownloadDir %q must not live inside project dir %q", sb.DownloadDir(), projDir)
	}

	// Expanding ~ as uploadDir must trigger IsUnsafeUploadRoot ($HOME disabled).
	sbTilde, err := NewFileSandbox("~", "~/agbr-custom-dl")
	if err != nil {
		t.Fatal(err)
	}
	defer sbTilde.Close()
	if !sbTilde.UploadDisabled() {
		t.Fatalf("expected --upload-dir ~ to be caught as unsafe $HOME root (resolved=%q)", sbTilde.UploadDir())
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		wantDL := filepath.Join(home, "agbr-custom-dl")
		if sbTilde.DownloadDir() != wantDL {
			t.Fatalf("expanded DownloadDir=%q, want %q", sbTilde.DownloadDir(), wantDL)
		}
	}
}

func TestBridgeMultiTurnDownloadLocalPathAndUploadErrorEnvelope(t *testing.T) {
	projDir := t.TempDir()
	dlDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	var diskFullMode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/sessions/sess-dl/files":
			if diskFullMode.Load() {
				protocol.WriteHTTPError(w, http.StatusInsufficientStorage, protocol.NewError(protocol.ErrorParams{
					Layer:   protocol.LayerSandbox,
					Code:    protocol.CodeStagingDiskFull,
					Message: "disk full",
				}))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(protocol.FileStageEntry{
				Name:       "1234-ok.txt",
				RemotePath: "/run/agbr-files/sess-dl/uploads/1234-ok.txt",
				SizeBytes:  2,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/sessions/sess-dl/files/report.csv":
			_, _ = w.Write([]byte("csv"))
		case r.Method == http.MethodGet && r.URL.Path == "/sessions/sess-dl/files/report.csv.gz":
			_, _ = w.Write([]byte("gz"))
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(protocol.HeaderMcpSessionID, "sess-dl")
			switch msg["method"] {
			case "initialize":
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"ok": true}})
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": msg["id"],
					"result": map[string]any{"tools": []map[string]any{{"name": "browser_execute"}}},
				})
			case "tools/call":
				idNum := int(msg["id"].(float64))
				if idNum == 2 {
					// Turn 1: emits X-AGBR-Downloads with overlapping prefix names (report.csv & report.csv.gz).
					dlMeta, _ := json.Marshal([]protocol.FileStageEntry{
						{Name: "report.csv", RemotePath: "/run/agbr-files/sess-dl/downloads/report.csv", SizeBytes: 3},
						{Name: "report.csv.gz", RemotePath: "/run/agbr-files/sess-dl/downloads/report.csv.gz", SizeBytes: 2},
					})
					w.Header().Set(protocol.HeaderDownloads, base64.StdEncoding.EncodeToString(dlMeta))
					inner := `{"result":{"downloads":[{"name":"report.csv","remotePath":"/run/agbr-files/sess-dl/downloads/report.csv"},{"name":"report.csv.gz","remotePath":"/run/agbr-files/sess-dl/downloads/report.csv.gz"}]}}`
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": msg["id"],
						"result": map[string]any{"content": []map[string]any{{"type": "text", "text": inner}}},
					})
					return
				}
				// Turn 2: browser.downloads() WITHOUT X-AGBR-Downloads header must STILL rewrite remotePath and add localPath!
				inner := `{"result":[{"name":"report.csv.gz","remotePath":"/run/agbr-files/sess-dl/downloads/report.csv.gz"}]}`
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": msg["id"],
					"result": map[string]any{"content": []map[string]any{{"type": "text", "text": inner}}},
				})
			}
		}
	}))
	defer srv.Close()

	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	// Also verify #10 empty SessionID guard on browser_live_view before initialize, #15 secret denied & 507 as isError: true.
	diskFullMode.Store(true)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"dl"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"browser.downloads()"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"paths":[".env"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"paths":["ok.txt"]}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		Sandbox: sb,
		LiveViewStarter: func(_ context.Context, sid string, _ bool) (string, error) {
			return "http://127.0.0.1:4444/?nonce=n#session=" + sid, nil
		},
		Stdin:  strings.NewReader(input),
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	byID := map[int]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid json line %q: %v", line, err)
		}
		byID[int(m["id"].(float64))] = m
	}

	// id=0: browser_live_view before initialize must return structured isError tool error (never omit #session=)
	res0 := byID[0]["result"].(map[string]any)
	if res0["isError"] != true || !strings.Contains(res0["content"].([]any)[0].(map[string]any)["text"].(string), "session_not_found") {
		t.Fatalf("expected session_not_found isError for live_view before init, got %+v", byID[0])
	}

	// id=2: both report.csv and report.csv.gz rewritten cleanly without prefix collision AND localPath populated!
	text2 := byID[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var parsed2 struct {
		Result struct {
			Downloads []struct {
				RemotePath string `json:"remotePath"`
				LocalPath  string `json:"localPath"`
			} `json:"downloads"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(text2), &parsed2); err != nil {
		t.Fatalf("parse id=2 inner JSON: %v (raw=%s)", err, text2)
	}
	wantCSV := filepath.Join(dlDir, "report.csv")
	wantGZ := filepath.Join(dlDir, "report.csv.gz")
	if parsed2.Result.Downloads[0].RemotePath != wantCSV || parsed2.Result.Downloads[0].LocalPath != wantCSV {
		t.Fatalf("unexpected report.csv rewrite: %+v", parsed2.Result.Downloads[0])
	}
	if parsed2.Result.Downloads[1].RemotePath != wantGZ || parsed2.Result.Downloads[1].LocalPath != wantGZ {
		t.Fatalf("unexpected report.csv.gz rewrite (prefix collision?): %+v", parsed2.Result.Downloads[1])
	}

	// id=3: multi-turn browser.downloads() without X-AGBR-Downloads STILL rewrites remotePath & populates localPath!
	text3 := byID[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var parsed3 struct {
		Result []struct {
			RemotePath string `json:"remotePath"`
			LocalPath  string `json:"localPath"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(text3), &parsed3); err != nil {
		t.Fatalf("parse id=3 inner JSON: %v (raw=%s)", err, text3)
	}
	if len(parsed3.Result) != 1 || parsed3.Result[0].LocalPath != wantGZ || parsed3.Result[0].RemotePath != wantGZ {
		t.Fatalf("multi-turn rewrite failed: %+v", parsed3.Result)
	}

	// id=4 (.env secret denied) & id=5 (507 staging_disk_full) MUST return unified MCP tool error (result.isError: true, NOT JSON-RPC -32000)
	for id, wantCode := range map[int]string{4: "upload_secret_denied", 5: "staging_disk_full"} {
		resp := byID[id]
		if resp["error"] != nil {
			t.Fatalf("id=%d expected MCP tool error envelope (not JSON-RPC error): %+v", id, resp)
		}
		resObj := resp["result"].(map[string]any)
		if resObj["isError"] != true {
			t.Fatalf("id=%d expected isError=true, got %+v", id, resObj)
		}
		txt := resObj["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(txt, wantCode) {
			t.Fatalf("id=%d expected code %q in %q", id, wantCode, txt)
		}
	}
}

type switchableRoundTripper struct {
	fail atomic.Bool
	rt   http.RoundTripper
}

func (s *switchableRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if s.fail.Load() {
		return nil, errors.New("simulated tunnel EOF")
	}
	return s.rt.RoundTrip(req)
}

func TestBridgeAutoReconnectReplayDocsCacheExhaustionAndPermanentFailFast(t *testing.T) {
	var sessSeq atomic.Int32
	var renamedTo atomic.Value
	var execCount atomic.Int32
	var docsHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/live/rename/"):
			var req protocol.LiveRenameRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			renamedTo.Store(r.URL.Path + ":" + req.SessionName)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.LiveRenameResponse{OK: true, SessionName: req.SessionName})
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			w.Header().Set("Content-Type", "application/json")
			switch msg["method"] {
			case "initialize":
				n := sessSeq.Add(1)
				sid := "sess-" + string(rune('0'+n))
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"sid": sid}})
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": msg["id"],
					"result": map[string]any{"tools": []map[string]any{{"name": "browser_execute"}}},
				})
			case "tools/call":
				params := msg["params"].(map[string]any)
				name := params["name"].(string)
				if name == "browser_docs" {
					hits := docsHits.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": msg["id"],
						"result": map[string]any{"content": []map[string]any{{"type": "text", "text": "docs-payload"}}, "hits": hits},
					})
					return
				}
				c := execCount.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": msg["id"],
					"result": map[string]any{"content": []map[string]any{{"type": "text", "text": "exec-ok"}}, "count": c, "sid": r.Header.Get(protocol.HeaderMcpSessionID)},
				})
			}
		}
	}))
	defer srv.Close()

	rt := &switchableRoundTripper{rt: srv.Client().Transport}
	var reconnAttempts atomic.Int32
	var reconnShouldFail atomic.Bool
	var reconnPermErr atomic.Bool

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	bridge, err := NewBridge(BridgeOptions{
		Client:  &http.Client{Transport: rt},
		BaseURL: srv.URL,
		Reconnector: func(_ context.Context) error {
			reconnAttempts.Add(1)
			if reconnPermErr.Load() {
				return protocol.NewError(protocol.ErrorParams{
					Layer:   protocol.LayerAuth,
					Code:    protocol.CodeKeyRevoked,
					Message: "key revoked",
				})
			}
			if reconnShouldFail.Load() {
				return protocol.NewError(protocol.ErrorParams{
					Layer:   protocol.LayerTransport,
					Code:    protocol.CodeSSHConnectFailed,
					Message: "temporary ssh down",
				})
			}
			rt.fail.Store(false)
			return nil
		},
		ReconnectBackoff: []time.Duration{2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 16 * time.Millisecond},
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- bridge.Run(context.Background())
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	sendAndRead := func(line string) map[string]any {
		t.Helper()
		_, _ = io.WriteString(pw, line+"\n")
		ch := make(chan map[string]any, 1)
		go func() {
			raw, err := reader.ReadBytes('\n')
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(bytes.TrimSpace(raw), &m) == nil {
				ch <- m
			}
		}()
		select {
		case m := <-ch:
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for response to %s", line)
			return nil
		}
	}

	// 1. Initialize + initialized + prime browser_docs cache
	if r := sendAndRead(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`); r["id"] != float64(1) {
		t.Fatalf("init failed: %+v", r)
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	docs1 := sendAndRead(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"navigation"}}}`)
	if docs1["id"] != float64(2) || docsHits.Load() != 1 {
		t.Fatalf("unexpected docs1: %+v", docs1)
	}

	// 2. Cold-session drop (!browserTouched): drop tunnel BEFORE first browser_execute -> transparently reconnects, replays init, and succeeds!
	rt.fail.Store(true)
	coldExec := sendAndRead(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"goto","session_name":"my-qa"}}}`)
	if coldExec["error"] != nil {
		t.Fatalf("expected cold-session first browser_execute to retry transparently after reconnect, got %+v", coldExec)
	}
	if bridge.SessionID() != "sess-2" {
		t.Fatalf("expected reconnected sessionID sess-2, got %q", bridge.SessionID())
	}
	if renamedTo.Load() != "/api/live/rename/sess-2:my-qa" {
		t.Fatalf("expected session_name re-applied after reconnect, got %v", renamedTo.Load())
	}

	// 3. Post-touch drop (browserTouched == true): drop tunnel -> reconnects to fresh sess-3, does NOT silently replay mutating call!
	execBefore := execCount.Load()
	rt.fail.Store(true)
	touchedErr := sendAndRead(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"click"}}}`)
	if touchedErr["error"] == nil {
		t.Fatalf("expected explicit fresh-session error when browserTouched==true, got %+v", touchedErr)
	}
	if execCount.Load() != execBefore {
		t.Fatalf("mutating call MUST NOT be silently replayed after browserTouched==true")
	}
	if bridge.SessionID() != "sess-3" {
		t.Fatalf("expected fresh sessionID sess-3 established after reconnect, got %q", bridge.SessionID())
	}

	// 4. Exhaust transient backoff (4 attempts) -> returns tunnel_closed, keeps Bridge alive, AND serves cached browser_docs with current id!
	reconnAttempts.Store(0)
	reconnShouldFail.Store(true)
	rt.fail.Store(true)
	exhausted := sendAndRead(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"x"}}}`)
	if exhausted["error"] == nil || reconnAttempts.Load() != 4 {
		t.Fatalf("expected 4 bounded reconnect attempts and tunnel_closed error, got attempts=%d resp=%+v", reconnAttempts.Load(), exhausted)
	}

	// While offline, cached browser_docs MUST return immediately re-stamped with id=6 (NOT stale id=2!) and zero upstream hits!
	docsOffline := sendAndRead(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"navigation"}}}`)
	if docsOffline["id"] != float64(6) || docsOffline["error"] != nil || docsHits.Load() != 1 {
		t.Fatalf("expected cached offline browser_docs with re-stamped id=6 and 0 new upstream hits, got %+v (hits=%d)", docsOffline, docsHits.Load())
	}

	// 5. Bridge stayed alive after backoff exhaustion -> next call after recovery succeeds!
	reconnShouldFail.Store(false)
	recovered := sendAndRead(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"fresh"}}}`)
	if recovered["error"] != nil {
		t.Fatalf("expected recovery on next call after transient exhaustion, got %+v", recovered)
	}

	// 5b. Post-touch drop where an idempotent call (tools/list) triggers the reconnect first:
	// the NEXT browser_execute must STILL receive the fresh-session notice once, and the following call succeeds!
	rt.fail.Store(true)
	if listRes := sendAndRead(`{"jsonrpc":"2.0","id":71,"method":"tools/list","params":{}}`); listRes["error"] != nil {
		t.Fatalf("expected tools/list to reconnect transparently after drop, got %+v", listRes)
	}
	execBeforeNotice := execCount.Load()
	noticeRes := sendAndRead(`{"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"click-after-list-reconnect"}}}`)
	if noticeRes["error"] == nil {
		t.Fatalf("expected next browser_execute after idempotent reconnect to receive fresh-session error, got %+v", noticeRes)
	}
	if execCount.Load() != execBeforeNotice {
		t.Fatalf("browser_execute must not silently run on blank fresh session before notifying agent")
	}
	if afterNotice := sendAndRead(`{"jsonrpc":"2.0","id":73,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"goto-again"}}}`); afterNotice["error"] != nil {
		t.Fatalf("expected subsequent browser_execute to succeed cleanly once notice was delivered, got %+v", afterNotice)
	}

	// 6. Permanent error (key_revoked) fails fast on attempt 1 (NO retry!)
	reconnAttempts.Store(0)
	reconnPermErr.Store(true)
	rt.fail.Store(true)
	revoked := sendAndRead(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"x"}}}`)
	if revoked["error"] == nil || !strings.Contains(revoked["error"].(map[string]any)["message"].(string), "key_revoked") {
		t.Fatalf("expected key_revoked error, got %+v", revoked)
	}
	if reconnAttempts.Load() != 1 {
		t.Fatalf("permanent key_revoked MUST fail fast with 1 attempt (no retry), got %d", reconnAttempts.Load())
	}

	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run exited with error: %v", err)
	}
}

type failingReadCloser struct {
	prefix []byte
	read   bool
}

func (f *failingReadCloser) Read(p []byte) (int, error) {
	if !f.read && len(f.prefix) > 0 {
		f.read = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (f *failingReadCloser) Close() error { return nil }

type auditRoundTripper struct {
	rt             http.RoundTripper
	dropBodyOnce   atomic.Bool
	failUploadNum  atomic.Int32
	uploadSeen     atomic.Int32
	failAll        atomic.Bool
}

func (a *auditRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if a.failAll.Load() {
		return nil, errors.New("simulated transport EOF")
	}
	if req.Method == http.MethodPost && strings.Contains(req.URL.Path, "/files") {
		n := a.uploadSeen.Add(1)
		if target := a.failUploadNum.Load(); target > 0 && n == target {
			return nil, errors.New("simulated mid-upload tunnel drop")
		}
	}
	resp, err := a.rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if a.dropBodyOnce.CompareAndSwap(true, false) {
		_ = resp.Body.Close()
		resp.Body = &failingReadCloser{prefix: []byte(`{"jsonrpc":"2.0"`)}
	}
	return resp, nil
}

func TestBridgeReconnectAuditEdgeCases(t *testing.T) {
	projDir := t.TempDir()
	dlDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "b.txt"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}

	var sessSeq atomic.Int32
	var rejectInitReplay atomic.Bool
	var docsReturnErr atomic.Bool
	var docsHits atomic.Int32
	var liveViewCalls atomic.Int32
	var mcpUploadCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/sessions/") && strings.HasSuffix(r.URL.Path, "/files"):
			sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/sessions/"), "/files")
			name := r.Header.Get(protocol.HeaderFilename)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(protocol.FileStageEntry{
				Name:       name,
				RemotePath: "/run/agbr-files/" + sid + "/uploads/" + name,
				SizeBytes:  1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var msg map[string]any
			_ = json.NewDecoder(r.Body).Decode(&msg)
			w.Header().Set("Content-Type", "application/json")
			switch msg["method"] {
			case "initialize":
				if rejectInitReplay.Load() {
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte("upstream restarting"))
					return
				}
				n := sessSeq.Add(1)
				sid := fmt.Sprintf("audit-sess-%d", n)
				w.Header().Set(protocol.HeaderMcpSessionID, sid)
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"sid": sid}})
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": msg["id"],
					"result": map[string]any{"tools": []map[string]any{{"name": "browser_execute"}}},
				})
			case "tools/call":
				params := msg["params"].(map[string]any)
				name := params["name"].(string)
				switch name {
				case "browser_docs":
					h := docsHits.Add(1)
					if docsReturnErr.Load() {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"jsonrpc": "2.0", "id": msg["id"],
							"result": map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": "err"}}},
						})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": msg["id"],
						"result": map[string]any{"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("doc-%d", h)}}},
					})
				case "browser_file_upload":
					mcpUploadCalls.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": msg["id"],
						"result": map[string]any{"content": []map[string]any{{"type": "text", "text": "uploaded"}}},
					})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": msg["id"],
						"result": map[string]any{"content": []map[string]any{{"type": "text", "text": "exec-ok"}}},
					})
				}
			}
		}
	}))
	defer srv.Close()

	sb, err := NewFileSandbox(projDir, dlDir)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	rt := &auditRoundTripper{rt: srv.Client().Transport}
	var reconnCalls atomic.Int32
	var permRevoked atomic.Bool

	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	bridge, err := NewBridge(BridgeOptions{
		Client:  &http.Client{Transport: rt},
		BaseURL: srv.URL,
		Sandbox: sb,
		LiveViewStarter: func(_ context.Context, sid string, _ bool) (string, error) {
			liveViewCalls.Add(1)
			return "http://127.0.0.1:4321/?nonce=n#session=" + sid, nil
		},
		Reconnector: func(_ context.Context) error {
			reconnCalls.Add(1)
			if permRevoked.Load() {
				return protocol.NewError(protocol.ErrorParams{
					Layer:   protocol.LayerAuth,
					Code:    protocol.CodeKeyRevoked,
					Message: "key revoked",
				})
			}
			rt.failAll.Store(false)
			return nil
		},
		ReconnectBackoff: []time.Duration{1 * time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 4 * time.Millisecond},
		Stdin:            pr,
		Stdout:           outW,
		Stderr:           io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- bridge.Run(context.Background())
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	sendAndRead := func(line string) map[string]any {
		t.Helper()
		_, _ = io.WriteString(pw, line+"\n")
		ch := make(chan map[string]any, 1)
		go func() {
			raw, err := reader.ReadBytes('\n')
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(bytes.TrimSpace(raw), &m) == nil {
				ch <- m
			}
		}()
		select {
		case m := <-ch:
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for response to %s", line)
			return nil
		}
	}

	// 1. Initialize
	if r := sendAndRead(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`); r["error"] != nil {
		t.Fatalf("init failed: %+v", r)
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// 2. Mid-body EOF on tools/list MUST reconnect + retry and succeed (not leak raw UnexpectedEOF)
	rt.dropBodyOnce.Store(true)
	listResp := sendAndRead(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if listResp["error"] != nil || listResp["result"] == nil {
		t.Fatalf("expected tools/list mid-body EOF to reconnect and retry cleanly, got %+v", listResp)
	}

	// 3. Mid-body EOF on uncached browser_docs MUST reconnect + retry and succeed
	rt.dropBodyOnce.Store(true)
	docsResp := sendAndRead(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"frames"}}}`)
	if docsResp["error"] != nil || docsResp["result"] == nil {
		t.Fatalf("expected browser_docs mid-body EOF to reconnect and retry cleanly, got %+v", docsResp)
	}

	// 4. Multi-file upload where file 1 succeeds and file 2 drops -> MUST reconnect & return fresh-session error without calling MCP tools/call!
	rt.uploadSeen.Store(0)
	rt.failUploadNum.Store(2)
	upResp := sendAndRead(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"paths":["a.txt","b.txt"]}}}`)
	if upResp["error"] == nil {
		t.Fatalf("expected fresh-session error after mid-upload drop on file 2, got %+v", upResp)
	}
	if mcpUploadCalls.Load() != 0 {
		t.Fatalf("mid-upload drop must not forward stale file 1 remotePath to fresh session, got %d calls", mcpUploadCalls.Load())
	}
	rt.failUploadNum.Store(0)

	// 5. Dial succeeds but initialize replay returns 502 for all 4 attempts -> leaves tunnelOffline=true & sessionID="".
	// Next incoming browser_file_upload MUST proactively reconnect (NOT wedge on session_not_found)!
	reconnCalls.Store(0)
	rejectInitReplay.Store(true)
	rt.failAll.Store(true)
	wedgeFail := sendAndRead(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"x"}}}`)
	if wedgeFail["error"] == nil || reconnCalls.Load() != 4 {
		t.Fatalf("expected 4 replay retry attempts when initialize returns 502, got calls=%d resp=%+v", reconnCalls.Load(), wedgeFail)
	}
	// Server recovers -> next browser_file_upload proactively reconnects and succeeds!
	rejectInitReplay.Store(false)
	recoveredUp := sendAndRead(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"browser_file_upload","arguments":{"paths":["a.txt"]}}}`)
	if recoveredUp["error"] != nil {
		t.Fatalf("expected browser_file_upload to proactively reconnect after replay failure (no wedge), got %+v", recoveredUp)
	}
	if mcpUploadCalls.Load() != 1 {
		t.Fatalf("expected 1 successful upload after recovery, got %d", mcpUploadCalls.Load())
	}

	// 6. browser_docs cache cap (64 entries) + never caching isError: true
	docsReturnErr.Store(true)
	errDoc := sendAndRead(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"errtopic"}}}`)
	if errDoc["result"] == nil {
		t.Fatalf("expected tool error result for errtopic, got %+v", errDoc)
	}
	if _, cached := bridge.getCachedDocs(docsCacheKey(json.RawMessage(`{"topic":"errtopic"}`))); cached {
		t.Fatalf("isError: true browser_docs result must NEVER be cached")
	}
	docsReturnErr.Store(false)
	for i := 0; i < 70; i++ {
		bridge.putCachedDocs(fmt.Sprintf("topic-%d\x00q", i), json.RawMessage(`{"content":[]}`))
	}
	bridge.mu.Lock()
	cacheLen := len(bridge.docsCache)
	_, oldestStillPresent := bridge.docsCache["topic-0\x00q"]
	_, newestPresent := bridge.docsCache["topic-69\x00q"]
	bridge.mu.Unlock()
	if cacheLen != maxDocsCacheEntries || oldestStillPresent || !newestPresent {
		t.Fatalf("expected FIFO cache cap %d (oldest evicted, newest kept), got len=%d oldest=%v newest=%v",
			maxDocsCacheEntries, cacheLen, oldestStillPresent, newestPresent)
	}

	// 7. Concurrent browser_live_view + browser_docs + browser_execute during a tunnel drop (-race test)
	rt.failAll.Store(true)
	_, _ = io.WriteString(pw,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"a"}}}`+"\n"+
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"browser_docs","arguments":{"topic":"frames"}}}`+"\n"+
			`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false}}}`+"\n",
	)
	gotIDs := map[int]map[string]any{}
	for len(gotIDs) < 3 {
		raw, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read concurrent response: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(raw), &m); err != nil {
			t.Fatalf("unmarshal concurrent response: %v", err)
		}
		gotIDs[int(m["id"].(float64))] = m
	}
	if gotIDs[11]["error"] != nil {
		t.Fatalf("expected cached/reconnected browser_docs id=11 to succeed, got %+v", gotIDs[11])
	}
	if gotIDs[12]["error"] != nil {
		t.Fatalf("expected concurrent browser_live_view id=12 to succeed after barrier, got %+v", gotIDs[12])
	}

	// 8. Permanent key_revoked latches permErr -> subsequent browser_live_view MUST fail fast without invoking LiveViewStarter!
	liveBefore := liveViewCalls.Load()
	permRevoked.Store(true)
	rt.failAll.Store(true)
	_ = sendAndRead(`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"x"}}}`)
	liveAfterRevoke := sendAndRead(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false}}}`)
	if liveAfterRevoke["error"] == nil || !strings.Contains(liveAfterRevoke["error"].(map[string]any)["message"].(string), "key_revoked") {
		t.Fatalf("expected browser_live_view to fail fast with key_revoked after permErr, got %+v", liveAfterRevoke)
	}
	if liveViewCalls.Load() != liveBefore {
		t.Fatalf("LiveViewStarter must not be invoked after permanent key_revoked error")
	}

	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run exited with error: %v", err)
	}
}

func TestEncodeUploadFilenameAndSanitizeWindowsDownloads(t *testing.T) {
	if got := encodeUploadFilenameHeader("invoice.pdf"); got != "invoice.pdf" {
		t.Fatalf("plain ASCII filename changed unexpectedly: %q", got)
	}
	vn := encodeUploadFilenameHeader("báo cáo.pdf")
	if !strings.HasPrefix(vn, "UTF-8''") || strings.Contains(vn, "á") {
		t.Fatalf("expected RFC 5987 UTF-8 encoding for Vietnamese filename, got %q", vn)
	}
	if got := sanitizeDownloadFilename(`report:2026*final?.pdf`); strings.ContainsAny(got, `:*?`) {
		t.Fatalf("expected Windows-illegal chars sanitized, got %q", got)
	}
	if got := sanitizeDownloadFilename("CON.txt"); !strings.HasPrefix(got, "_") {
		t.Fatalf("expected Windows reserved device name prefixed with _, got %q", got)
	}
}

func TestFileSandboxRefreshesRecreatedUploadRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow removing a directory while an open handle exists")
	}

	parent := t.TempDir()
	uploadDir := filepath.Join(parent, "project-root")
	if err := os.MkdirAll(filepath.Join(uploadDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb, err := NewFileSandbox(uploadDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	// 1. Remove and recreate uploadDir (new inode) while FileSandbox remains open.
	if err := os.RemoveAll(uploadDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(uploadDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	newFile := filepath.Join(uploadDir, "tmp", "payload.json")
	if err := os.WriteFile(newFile, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Both relative and absolute paths inside the recreated upload root must open cleanly.
	f, base, size, err := sb.OpenUploadFile("tmp/payload.json")
	if err != nil {
		t.Fatalf("expected OpenUploadFile relative path to refresh stale dir fd, got %v", err)
	}
	_ = f.Close()
	if base != "payload.json" || size != int64(len(`{"ok":true}`)) {
		t.Fatalf("unexpected open result after recreate: base=%q size=%d", base, size)
	}

	fAbs, _, _, err := sb.OpenUploadFile(newFile)
	if err != nil {
		t.Fatalf("expected OpenUploadFile absolute path to succeed after recreate, got %v", err)
	}
	_ = fAbs.Close()

	// 2. Secret denylist must still hold after root refresh.
	if err := os.WriteFile(filepath.Join(uploadDir, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	var se *protocol.StructuredError
	if _, _, _, err := sb.OpenUploadFile(".env"); !errors.As(err, &se) || se.Code != protocol.CodeUploadSecretDenied {
		t.Fatalf("expected upload_secret_denied after refresh, got %v", err)
	}

	// 3. Replacing uploadDir with a symlink to $HOME must be rejected (unsafe root re-check).
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(uploadDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, uploadDir); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := sb.OpenUploadFile("any.txt"); !errors.As(err, &se) || se.Code != protocol.CodeUploadDisabledUnsafeRoot {
		t.Fatalf("expected upload_disabled_unsafe_root when root replaced by symlink to $HOME, got %v", err)
	}

	// 4. Upload dir that did not exist at startup becomes usable once created.
	lateDir := filepath.Join(t.TempDir(), "created-later")
	sbLate, err := NewFileSandbox(lateDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sbLate.Close()
	if err := os.MkdirAll(filepath.Join(lateDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	lateFile := filepath.Join(lateDir, "tmp", "late.txt")
	if err := os.WriteFile(lateFile, []byte("late"), 0o600); err != nil {
		t.Fatal(err)
	}
	fLate, baseLate, sizeLate, err := sbLate.OpenUploadFile("tmp/late.txt")
	if err != nil {
		t.Fatalf("expected late-created upload dir to open cleanly, got %v", err)
	}
	_ = fLate.Close()
	if baseLate != "late.txt" || sizeLate != 4 {
		t.Fatalf("unexpected late open result: base=%q size=%d", baseLate, sizeLate)
	}
}

func TestBridgeBrowserActivityCallbackAndLiveViewNameFragment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/live/rename/sess-act" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(protocol.HeaderMcpSessionID, "sess-act")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"content":[{"type":"text","text":"ok"}]}}`, req["id"])
	}))
	defer srv.Close()

	var activityCalls atomic.Int32
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()

	bridge, err := NewBridge(BridgeOptions{
		Client:  srv.Client(),
		BaseURL: srv.URL,
		LiveViewStarter: func(_ context.Context, sessionID string, _ bool) (string, error) {
			return "http://127.0.0.1:9333/?nonce=tok1#session=" + sessionID, nil
		},
		OnBrowserActivity: func(_ context.Context) {
			activityCalls.Add(1)
		},
		Stdin:  pr,
		Stdout: outW,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- bridge.Run(context.Background()) }()

	reader := bufio.NewReader(outR)
	send := func(line string) string {
		_, _ = io.WriteString(pw, line+"\n")
		resp, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return resp
	}

	_ = send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	_ = send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	_ = send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_docs","arguments":{}}}`)
	if activityCalls.Load() != 0 {
		t.Fatalf("expected 0 OnBrowserActivity calls before browser tools, got %d", activityCalls.Load())
	}

	_ = send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"1+1","session_name":"checkout-qa"}}}`)
	if activityCalls.Load() != 1 {
		t.Fatalf("expected 1 OnBrowserActivity call on browser_execute, got %d", activityCalls.Load())
	}

	lvResp := send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"browser_live_view","arguments":{"open":false}}}`)
	var lvParsed struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lvResp), &lvParsed); err != nil || len(lvParsed.Result.Content) == 0 {
		t.Fatalf("unmarshal live view response: %v (%s)", err, lvResp)
	}
	if !strings.Contains(lvParsed.Result.Content[0].Text, "#session=sess-act&name=checkout-qa") {
		t.Fatalf("expected Live View URL to include #session=sess-act&name=checkout-qa, got %s", lvParsed.Result.Content[0].Text)
	}

	_ = pw.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("Bridge.Run: %v", err)
	}
}
