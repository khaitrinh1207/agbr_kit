// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

// fakeBrowser stands in for agbr-browser: it owns MCP sessions per tunnel and forgets them when
// the gateway reports the tunnel closed, like server/src/mcp-host.mjs does.
type fakeBrowser struct {
	mu       sync.Mutex
	nextSID  int
	sessions map[string]string // sid -> tunnelID
	executed []string
	hanging  chan struct{}
}

func (f *fakeBrowser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/tunnels/") {
		f.mu.Lock()
		for sid, tid := range f.sessions {
			if tid == strings.TrimPrefix(r.URL.Path, "/internal/tunnels/") {
				delete(f.sessions, sid)
			}
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/mcp" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"protocolVersion":1}`))
		return
	}
	sid := r.Header.Get(protocol.HeaderMcpSessionID)
	if r.Method == http.MethodDelete {
		f.mu.Lock()
		delete(f.sessions, sid)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Code string `json:"code"`
			} `json:"arguments"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&msg)
	reply := func(result any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}
	if msg.Method == "initialize" {
		f.mu.Lock()
		f.nextSID++
		sid = fmt.Sprintf("sid-%d", f.nextSID)
		f.sessions[sid] = r.Header.Get(protocol.HeaderTunnelID)
		f.mu.Unlock()
		w.Header().Set(protocol.HeaderMcpSessionID, sid)
		reply(map[string]any{"serverInfo": map[string]any{"name": "remote"}})
		return
	}
	f.mu.Lock()
	_, known := f.sessions[sid]
	f.mu.Unlock()
	if !known {
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer: protocol.LayerPlaywrightMCP, Code: protocol.CodeSessionNotFound, Message: "MCP session not found: " + sid,
		}))
		return
	}
	switch msg.Method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		reply(map[string]any{"tools": []map[string]any{{"name": "browser_execute", "description": "remote list", "inputSchema": map[string]any{"type": "object"}}}})
	case "tools/call":
		f.mu.Lock()
		f.executed = append(f.executed, msg.Params.Arguments.Code)
		f.mu.Unlock()
		if msg.Params.Arguments.Code == "hang" {
			f.hanging <- struct{}{}
			<-r.Context().Done()
			return
		}
		reply(map[string]any{"content": []map[string]any{{"type": "text", "text": "ran in " + sid}}})
	default:
		reply(map[string]any{})
	}
}

func (f *fakeBrowser) runCount(code string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.executed {
		if c == code {
			n++
		}
	}
	return n
}

// cuttableLink is a TCP relay in front of the gateway that can drop, refuse or stall connections.
type cuttableLink struct {
	ln       net.Listener
	upstream string
	mode     atomic.Int32
	dials    atomic.Int32

	mu    sync.Mutex
	conns [][2]net.Conn
}

const (
	linkUp int32 = iota
	linkRefuse
	linkStall
)

func newCuttableLink(t *testing.T, upstream string) *cuttableLink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &cuttableLink{ln: ln, upstream: upstream}
	t.Cleanup(func() {
		_ = ln.Close()
		l.cut(true)
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.dials.Add(1)
			switch l.mode.Load() {
			case linkRefuse:
				_ = c.Close()
				continue
			case linkStall:
				l.track(c, nil)
				continue
			}
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = c.Close()
				continue
			}
			l.track(c, up)
			go func() { _, _ = io.Copy(up, c) }()
			go func() { _, _ = io.Copy(c, up) }()
		}
	}()
	return l
}

func (l *cuttableLink) track(c, up net.Conn) {
	l.mu.Lock()
	l.conns = append(l.conns, [2]net.Conn{c, up})
	l.mu.Unlock()
}

// cut drops every open connection. With bothEnds=false only the client notices, which is what a
// lost network path looks like: the gateway still believes the old tunnel is alive.
func (l *cuttableLink) cut(bothEnds bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, pair := range l.conns {
		_ = pair[0].Close()
		if bothEnds && pair[1] != nil {
			_ = pair[1].Close()
		}
	}
	if bothEnds {
		l.conns = nil
	}
}

type mcpLab struct {
	browser *fakeBrowser
	link    *cuttableLink
	in      *io.PipeWriter
	out     *bufio.Reader
	stderr  *lockedBuffer
	exit    chan int
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// startMCPLab runs the real `agbr mcp` command against a real gateway through a cuttable link.
func startMCPLab(t *testing.T, grace time.Duration, startMode int32) *mcpLab {
	t.Helper()
	return startMCPLabWithKey(t, grace, startMode, true)
}

func startMCPLabWithKey(t *testing.T, grace time.Duration, startMode int32, validKey bool) *mcpLab {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	keyPath := filepath.Join(t.TempDir(), "keys.json")
	rawKey, _, err := auth.Add(keyPath, "", "resilience")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("", "bbres")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "s")
	udsLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeBrowser{sessions: map[string]string{}, hanging: make(chan struct{}, 4)}
	udsSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: fb}
	go func() { _ = udsSrv.Serve(udsLn) }()
	t.Cleanup(func() { _ = udsSrv.Close() })

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:          ks,
		SplitProxy:        proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath:   sock,
		TunnelResumeGrace: grace,
		YamuxLogOutput:    io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(gw)
	t.Cleanup(ts.Close)
	t.Cleanup(gw.Close)

	lab := &mcpLab{
		browser: fb,
		link:    newCuttableLink(t, ts.Listener.Addr().String()),
		stderr:  &lockedBuffer{},
		exit:    make(chan int, 1),
	}
	lab.link.mode.Store(startMode)

	if !validKey {
		if rawKey, _, err = auth.Add(filepath.Join(t.TempDir(), "other.json"), "", "stranger"); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AGBR_KEY", rawKey)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	lab.in, lab.out = inW, bufio.NewReader(outR)
	port := lab.link.ln.Addr().(*net.TCPAddr).Port
	args := []string{"mcp", "--ssh", "local", "--port", strconv.Itoa(port), "--no-live-view", "--upload-dir", t.TempDir(), "--download-dir", t.TempDir()}
	go func() {
		lab.exit <- runCLI(context.Background(), args, cliIO{stdin: inR, stdout: outW, stderr: lab.stderr})
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		go func() { _, _ = io.Copy(io.Discard, outR) }()
		select {
		case <-lab.exit:
		case <-time.After(10 * time.Second):
			t.Errorf("agbr mcp did not exit after stdin closed; stderr:\n%s", lab.stderr.String())
		}
	})
	return lab
}

func (l *mcpLab) send(line string) {
	go func() { _, _ = io.WriteString(l.in, line+"\n") }()
}

// recv returns the reply to a request, skipping notifications.
func (l *mcpLab) recv(t *testing.T, within time.Duration) string {
	t.Helper()
	ch := make(chan string, 1)
	go func() {
		for {
			line, err := l.out.ReadString('\n')
			if err != nil {
				ch <- "EOF: " + err.Error()
				return
			}
			if strings.Contains(line, `"method":"notifications/`) {
				continue
			}
			ch <- line
			return
		}
	}()
	select {
	case line := <-ch:
		return line
	case <-time.After(within):
		t.Fatalf("no reply within %s; stderr:\n%s", within, l.stderr.String())
		return ""
	}
}

func (l *mcpLab) execute(t *testing.T, id int, code string) string {
	t.Helper()
	l.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":%q}}}`, id, code))
	return l.recv(t, 25*time.Second)
}

func (l *mcpLab) handshake(t *testing.T) {
	t.Helper()
	l.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if got := l.recv(t, 25*time.Second); !strings.Contains(got, `"result"`) {
		t.Fatalf("initialize failed: %s", got)
	}
}

func TestMCPDroppedTunnelKeepsTheBrowser(t *testing.T) {
	for name, bothEnds := range map[string]bool{"both ends notice": true, "only the client notices": false} {
		t.Run(name, func(t *testing.T) {
			lab := startMCPLab(t, 30*time.Second, linkUp)
			lab.handshake(t)
			if got := lab.execute(t, 2, "login"); !strings.Contains(got, "ran in sid-1") {
				t.Fatalf("first call: %s", got)
			}
			lab.link.cut(bothEnds)
			time.Sleep(200 * time.Millisecond)
			if got := lab.execute(t, 3, "read"); !strings.Contains(got, "ran in sid-1") {
				t.Fatalf("the signed-in browser was lost after a short drop: %s", got)
			}
		})
	}
}

func TestMCPResumeResetsOnlyTheContextWhoseBrowserIsGone(t *testing.T) {
	lab := startMCPLab(t, 30*time.Second, linkUp)
	lab.handshake(t)
	_ = lab.execute(t, 2, "login") // sid-1
	worker := func(id int) string {
		lab.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"browser_execute","arguments":{"context":"w1","code":"work"}}}`, id))
		return lab.recv(t, 25*time.Second)
	}
	if got := worker(3); !strings.Contains(got, "ran in sid-2") {
		t.Fatalf("worker context: %s", got)
	}
	lab.browser.mu.Lock()
	delete(lab.browser.sessions, "sid-2")
	lab.browser.mu.Unlock()
	lab.link.cut(true)
	time.Sleep(200 * time.Millisecond)
	if got := lab.execute(t, 4, "read"); !strings.Contains(got, "ran in sid-1") {
		t.Fatalf("the default browser survived and must be kept: %s", got)
	}
	if got := worker(5); !strings.Contains(got, "fresh browser session") {
		t.Fatalf("the worker must learn that its browser is gone: %s", got)
	}
	if got := worker(6); !strings.Contains(got, "ran in sid-3") {
		t.Fatalf("worker after the notice: %s", got)
	}
}

func TestMCPReportsARejectedKeyInsteadOfPretendingToConnect(t *testing.T) {
	lab := startMCPLabWithKey(t, 30*time.Second, linkUp, false)
	lab.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if got := lab.recv(t, 5*time.Second); !strings.Contains(got, `"error"`) || !strings.Contains(got, "key_") {
		t.Fatalf("a rejected key must fail initialize with the reason: %s", got)
	}
	_ = lab.in.Close()
	select {
	case code := <-lab.exit:
		lab.exit <- code
		if code != exitRuntime {
			t.Fatalf("exit code %d, want %d", code, exitRuntime)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit")
	}
}

func TestMCPIdleTunnelReconnectsWithoutWaitingForACall(t *testing.T) {
	lab := startMCPLab(t, 30*time.Second, linkUp)
	lab.handshake(t)
	_ = lab.execute(t, 2, "login")
	before := lab.link.dials.Load()
	lab.link.cut(true)
	deadline := time.Now().Add(15 * time.Second)
	for lab.link.dials.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("an idle agent would outlive the grace period: nothing reconnected the dropped tunnel")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestMCPCallCutMidFlightIsNotRepeatedAndKeepsTheBrowser(t *testing.T) {
	lab := startMCPLab(t, 30*time.Second, linkUp)
	lab.handshake(t)
	_ = lab.execute(t, 2, "login")
	lab.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_execute","arguments":{"code":"hang"}}}`)
	<-lab.browser.hanging
	lab.link.cut(true)
	got := lab.recv(t, 25*time.Second)
	if !strings.Contains(got, "tunnel_closed") || !strings.Contains(got, "may have run") {
		t.Fatalf("the agent must learn that the call may have run in a browser that is still open: %s", got)
	}
	if n := lab.browser.runCount("hang"); n != 1 {
		t.Fatalf("a call that may have run was sent %d times", n)
	}
	if got := lab.execute(t, 4, "read"); !strings.Contains(got, "ran in sid-1") {
		t.Fatalf("next call: %s", got)
	}
}

func TestMCPReportsAFreshBrowserWhenTheOldOneIsGone(t *testing.T) {
	lab := startMCPLab(t, 0, linkUp)
	lab.handshake(t)
	_ = lab.execute(t, 2, "login")
	lab.link.cut(true)
	time.Sleep(200 * time.Millisecond)
	if got := lab.execute(t, 3, "read"); !strings.Contains(got, "fresh browser session") {
		t.Fatalf("without resume the agent must be told once: %s", got)
	}
	if got := lab.execute(t, 4, "read"); !strings.Contains(got, "ran in sid-2") {
		t.Fatalf("next call: %s", got)
	}
}

func TestMCPAnswersInitializeWhileTheServerIsUnreachable(t *testing.T) {
	lab := startMCPLab(t, 30*time.Second, linkStall)
	start := time.Now()
	lab.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if got := lab.recv(t, 10*time.Second); !strings.Contains(got, `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("initialize after %s: %s", time.Since(start), got)
	}
	lab.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	lab.send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if got := lab.recv(t, 2*time.Second); !strings.Contains(got, `"browser_execute"`) {
		t.Fatalf("tools/list while connecting: %s", got)
	}
	lab.link.mode.Store(linkUp)
	lab.link.cut(true)
	if got := lab.execute(t, 3, "read"); !strings.Contains(got, "ran in sid-") {
		t.Fatalf("a call after the server came back: %s", got)
	}
}

func TestTunnelManagerRetriesSSHRefusalsAfterAPause(t *testing.T) {
	for _, autoMonitor := range []bool{false, true} {
		t.Run(fmt.Sprintf("autoMonitor=%v", autoMonitor), func(t *testing.T) {
			var dials atomic.Int32
			var fixed atomic.Bool
			rt := newTunnelManager(context.Background(), tunnelManagerOptions{
				Label: "test", Profile: &client.EffectiveProfile{}, Stderr: io.Discard,
				AutoMonitor: autoMonitor, RetryGetOnDrop: autoMonitor, Backoff: []time.Duration{time.Millisecond},
				SSHRetryPause: 400 * time.Millisecond,
				DialFn: func(context.Context, client.DialOptions) (*client.Tunnel, error) {
					dials.Add(1)
					if !fixed.Load() {
						return nil, protocol.NewError(protocol.ErrorParams{Layer: protocol.LayerTransport, Code: protocol.CodeSSHAuthDenied, Message: "denied"})
					}
					return nil, errors.New("dialed again")
				},
			})
			defer rt.Close()
			for i := 0; i < 5; i++ {
				if err := rt.ReconnectOnce(context.Background()); !protocol.IsCode(err, protocol.CodeSSHAuthDenied) {
					t.Fatalf("call %d: %v", i, err)
				}
			}
			if n := dials.Load(); n != 1 {
				t.Fatalf("%d SSH logins within the pause, want 1", n)
			}
			fixed.Store(true)
			deadline := time.Now().Add(5 * time.Second)
			for {
				err := rt.ReconnectOnce(context.Background())
				if err != nil && strings.Contains(err.Error(), "dialed again") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("never dialed again after the key was repaired: %v", err)
				}
				time.Sleep(20 * time.Millisecond)
			}
			select {
			case <-rt.done:
				if autoMonitor {
					t.Fatal("the reconnect monitor stopped for good on an SSH refusal")
				}
			default:
			}
		})
	}
}

func TestMCPRetriesTheFirstConnection(t *testing.T) {
	lab := startMCPLab(t, 30*time.Second, linkRefuse)
	time.AfterFunc(1500*time.Millisecond, func() { lab.link.mode.Store(linkUp) })
	lab.handshake(t)
	if got := lab.execute(t, 2, "read"); !strings.Contains(got, "ran in sid-1") {
		t.Fatalf("one failed first dial must not end the MCP server: %s", got)
	}
}
