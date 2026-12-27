// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// outageLab connects a Bridge over yamux to a server whose browser sessions survive a dropped tunnel,
// like the gateway does within its grace period.
type outageLab struct {
	*labelHarness
	stdin io.Closer

	refuse atomic.Bool   // Every dial fails at once.
	stall  chan struct{} // When set, a dial hangs until its context ends.
	dials  atomic.Int32

	mu       sync.Mutex
	sess     *yamux.Session
	conn     *heldConn
	sessions map[string]bool
	nextSID  int
	runs     map[string]int
	hanging  chan struct{}
}

// heldConn can hold one write back for a while and then deliver it, like a congested uplink.
type heldConn struct {
	net.Conn
	hold atomic.Int64
}

func (c *heldConn) Write(p []byte) (int, error) {
	if d := c.hold.Swap(0); d > 0 {
		time.Sleep(time.Duration(d))
	}
	return c.Conn.Write(p)
}

const outageWriteTimeout = 200 * time.Millisecond

func startOutageLab(t *testing.T, change func(*outageLab, *BridgeOptions)) *outageLab {
	t.Helper()
	lab := &outageLab{sessions: map[string]bool{}, runs: map[string]int{}, hanging: make(chan struct{}, 1)}
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	opts := BridgeOptions{
		Client: &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			lab.mu.Lock()
			defer lab.mu.Unlock()
			if lab.sess == nil {
				return nil, errors.New("no tunnel")
			}
			return lab.sess.Open()
		}}},
		BaseURL:     "http://agbr",
		Reconnector: lab.dial,
		TunnelState: func() (string, <-chan struct{}) {
			lab.mu.Lock()
			defer lab.mu.Unlock()
			if lab.sess == nil {
				return "", nil
			}
			return "tunnel-1", lab.sess.CloseChan()
		},
		ReconnectBackoff: []time.Duration{10 * time.Millisecond, 10 * time.Millisecond},
		ConnectWait:      300 * time.Millisecond,
		Stdin:            pr, Stdout: outW, Stderr: io.Discard,
	}
	if change != nil {
		change(lab, &opts)
	}
	if !opts.ConnectInBackground {
		if err := lab.dial(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	b, err := NewBridge(opts)
	if err != nil {
		t.Fatal(err)
	}
	lab.stdin = pw
	lab.labelHarness = &labelHarness{pw: pw, rd: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		runErr := b.Run(context.Background())
		_ = outW.Close()
		lab.done <- runErr
	}()
	return lab
}

func (l *outageLab) dial(ctx context.Context) error {
	l.dials.Add(1)
	if l.stall != nil {
		<-ctx.Done()
		return ctx.Err()
	}
	if l.refuse.Load() {
		return protocol.NewError(protocol.ErrorParams{Layer: protocol.LayerTransport, Code: protocol.CodeLocalConnectFailed, Message: "connection refused"})
	}
	cfg := protocol.NewYamuxConfig(io.Discard)
	cfg.ConnectionWriteTimeout = outageWriteTimeout
	near, far := net.Pipe()
	conn := &heldConn{Conn: near}
	srv, err := yamux.Server(far, cfg)
	if err != nil {
		return err
	}
	sess, err := yamux.Client(conn, cfg)
	if err != nil {
		return err
	}
	go func() { _ = (&http.Server{Handler: l, ReadHeaderTimeout: time.Second}).Serve(srv) }()
	l.mu.Lock()
	old := l.sess
	l.sess, l.conn = sess, conn
	l.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (l *outageLab) cut() {
	l.mu.Lock()
	sess := l.sess
	l.mu.Unlock()
	_ = sess.Close()
}

func (l *outageLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get(protocol.HeaderMcpSessionID)
	l.mu.Lock()
	known := l.sessions[sid]
	l.mu.Unlock()
	if r.Method == http.MethodDelete {
		l.mu.Lock()
		delete(l.sessions, sid)
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Arguments struct {
				Code string `json:"code"`
			} `json:"arguments"`
		} `json:"params"`
	}
	_ = json.Unmarshal(raw, &msg)
	switch {
	case msg.Method == "initialize":
		l.mu.Lock()
		l.nextSID++
		sid = fmt.Sprintf("sid-%d", l.nextSID)
		l.sessions[sid] = true
		l.mu.Unlock()
	case !known:
		protocol.WriteHTTPError(w, http.StatusNotFound, protocol.NewError(protocol.ErrorParams{
			Layer: protocol.LayerPlaywrightMCP, Code: protocol.CodeSessionNotFound, Message: "MCP session not found",
		}))
		return
	case msg.Method == "tools/call":
		code := msg.Params.Arguments.Code
		l.mu.Lock()
		l.runs[code]++
		l.mu.Unlock()
		if code == "hang" {
			l.hanging <- struct{}{}
			<-r.Context().Done()
			return
		}
	}
	w.Header().Set(protocol.HeaderMcpSessionID, sid)
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ran in %s"}]}}`, msg.ID, sid)
}

func (l *outageLab) hasSession(sid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions[sid]
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestIdleBridgeKeepsReconnectingThroughALongOutage(t *testing.T) {
	lab := startOutageLab(t, nil)
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	_ = lab.send(t, execLine(2, `{"code":"login"}`))
	lab.refuse.Store(true)
	lab.cut()
	eventually(t, "the bridge must not stop after its first round of attempts", func() bool { return lab.dials.Load() > 8 })
	lab.refuse.Store(false)
	eventually(t, "the tunnel is open again without a call", func() bool {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		return !lab.sess.IsClosed()
	})
	if got := lab.send(t, execLine(3, `{"code":"read"}`)); !strings.Contains(got, "ran in sid-1") {
		t.Fatalf("the same browser must be used: %s", got)
	}
	lab.stop(t)
}

func TestInterruptedCallIsReportedEvenWhileStillOffline(t *testing.T) {
	lab := startOutageLab(t, nil)
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	lab.refuse.Store(true)
	go func() {
		<-lab.hanging
		lab.cut()
	}()
	got := lab.send(t, execLine(2, `{"code":"hang"}`))
	for _, want := range []string{"may have run", "connection refused", string(protocol.CodeLocalConnectFailed)} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q: %s", want, got)
		}
	}
	// The next call never left this machine, so it must not claim that it may have run.
	if got := lab.send(t, execLine(3, `{"code":"read"}`)); strings.Contains(got, "may have run") || !strings.Contains(got, "connection refused") {
		t.Errorf("a call made while offline: %s", got)
	}
	lab.stop(t)
}

func TestCongestedUplinkDoesNotRepeatACall(t *testing.T) {
	lab := startOutageLab(t, func(_ *outageLab, o *BridgeOptions) { o.ConnectWait = 5 * time.Second })
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	lab.mu.Lock()
	lab.conn.hold.Store(int64(2 * outageWriteTimeout))
	lab.mu.Unlock()
	got := lab.send(t, execLine(2, `{"code":"submit"}`))
	time.Sleep(3 * outageWriteTimeout)
	lab.mu.Lock()
	runs := lab.runs["submit"]
	lab.mu.Unlock()
	if runs > 1 {
		t.Fatalf("the call ran %d times", runs)
	}
	if !strings.Contains(got, "may have run") && !strings.Contains(got, "ran in") {
		t.Fatalf("the agent must learn that the call may have run: %s", got)
	}
	lab.stop(t)
}

func TestContextClosedDuringAReconnectIsClosedOnTheServerLater(t *testing.T) {
	lab := startOutageLab(t, nil)
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if got := lab.send(t, execLine(2, `{"context":"w1","code":"work"}`)); !strings.Contains(got, "ran in sid-2") {
		t.Fatalf("worker context: %s", got)
	}
	lab.refuse.Store(true)
	lab.cut()
	before := lab.dials.Load()
	eventually(t, "reconnecting", func() bool { return lab.dials.Load() > before })
	got := lab.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_close_context","arguments":{"context":"w1"}}}`)
	if !strings.Contains(got, `\"closed\":true`) {
		t.Fatalf("close: %s", got)
	}
	lab.refuse.Store(false)
	eventually(t, "the closed browser is gone from the server", func() bool { return !lab.hasSession("sid-2") })
	if !lab.hasSession("sid-1") {
		t.Fatal("the default browser must stay open")
	}
	lab.stop(t)
}

func TestCallDoesNotWaitForeverForAStalledServer(t *testing.T) {
	lab := startOutageLab(t, func(l *outageLab, o *BridgeOptions) {
		l.stall = make(chan struct{})
		o.ConnectInBackground = true
		o.InitializeWait = 10 * time.Millisecond
	})
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	start := time.Now()
	got := lab.send(t, execLine(2, `{"code":"read"}`))
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("answered after %s", took)
	}
	if !strings.Contains(got, string(protocol.CodeTunnelClosed)) || strings.Contains(got, "may have run") {
		t.Fatalf("reply: %s", got)
	}
	lab.stop(t)
}

func TestClosedStdinEndsAWaitForTheConnection(t *testing.T) {
	lab := startOutageLab(t, func(l *outageLab, o *BridgeOptions) {
		l.stall = make(chan struct{})
		o.ConnectInBackground = true
		o.InitializeWait = 10 * time.Millisecond
		o.ConnectWait = time.Minute
	})
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	go func() { _, _ = io.WriteString(lab.pw, execLine(2, `{"code":"read"}`)+"\n"); _ = lab.stdin.Close() }()
	go func() { _, _ = io.Copy(io.Discard, lab.rd) }()
	select {
	case <-lab.done:
	case <-time.After(eofConnectWait + 3*time.Second):
		t.Fatal("still running after stdin closed")
	}
}

// `initialize` took longer than its limit on an open tunnel, so the built-in list was served and no
// reconnect will ever announce the real one.
func TestToolListIsAnnouncedAfterASlowInitialize(t *testing.T) {
	lab := startOutageLab(t, func(_ *outageLab, o *BridgeOptions) {
		o.ConnectInBackground = true
		o.InitializeWait = time.Nanosecond
	})
	eventually(t, "connected", func() bool {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		return lab.sess != nil
	})
	lab.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if got := lab.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); !strings.Contains(got, "browser_execute") {
		t.Fatalf("tools/list: %s", got)
	}
	first := lab.send(t, execLine(3, `{"code":"read"}`))
	if !strings.Contains(first, "notifications/tools/list_changed") {
		t.Fatalf("the client was never told to read the real tool list: %s", first)
	}
	if got, _ := lab.rd.ReadString('\n'); !strings.Contains(got, "ran in") {
		t.Fatalf("call: %s", got)
	}
	lab.stop(t)
}
