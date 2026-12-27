// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package gateway_test

import (
	"bufio"
	"context"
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

type resumeLab struct {
	gw         *gateway.Server
	ks         *auth.Keystore
	keyPath    string
	kid        string
	profile    *client.EffectiveProfile
	closed     atomic.Int32
	closeDelay atomic.Int64 // How long the browser takes to answer a DELETE, in nanoseconds.
}

func newResumeLab(t *testing.T) *resumeLab {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "keys.json")
	rawKey, rec, err := auth.Add(keyPath, "", "resume")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := auth.LoadKeystore(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "bbresume")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	lab := &resumeLab{ks: ks, keyPath: keyPath, kid: rec.Kid}
	browser := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			time.Sleep(time.Duration(lab.closeDelay.Load()))
		}
		switch {
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/internal/tunnels/"):
			lab.closed.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/mcp":
			w.Header().Set(protocol.HeaderMcpSessionID, "sid-1")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = browser.Serve(ln) }()
	t.Cleanup(func() { _ = browser.Close() })

	lab.gw, err = gateway.NewServer(gateway.ServerConfig{
		Keystore: ks, SplitProxy: proxy.NewSplitProxy(proxy.SplitProxyConfig{}), BrowserSockPath: sock,
		TunnelResumeGrace: 30 * time.Second, YamuxLogOutput: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(lab.gw)
	t.Cleanup(ts.Close)
	t.Cleanup(lab.gw.Close)
	lab.profile = &client.EffectiveProfile{Name: "resume", Profile: client.Profile{
		Transport: client.TransportLocal, RemotePort: ts.Listener.Addr().(*net.TCPAddr).Port, ConnectKey: rawKey,
	}}
	return lab
}

func (l *resumeLab) dial(t *testing.T, resumeID, token string) *client.Tunnel {
	t.Helper()
	tun, err := client.DialTunnel(context.Background(), client.DialOptions{
		Profile: l.profile, ResumeTunnelID: resumeID, ResumeToken: token, YamuxLogOutput: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun
}

func mcpRequest(t *testing.T, tun *client.Tunnel, method string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+protocol.GatewayVirtualHost+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodDelete {
		req.Header.Set(protocol.HeaderMcpSessionID, "sid-1")
	}
	resp, err := tun.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func (l *resumeLab) waitClosed(t *testing.T, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for l.closed.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("tunnel still parked: %d closed, want %d", l.closed.Load(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTunnelWithoutOpenBrowsersIsNotParked(t *testing.T) {
	lab := newResumeLab(t)
	_ = lab.dial(t, "", "").Close() // e.g. `agbr doctor`
	lab.waitClosed(t, 1)

	tun := lab.dial(t, "", "")
	mcpRequest(t, tun, http.MethodPost)
	mcpRequest(t, tun, http.MethodDelete) // a client that exits cleanly closes its sessions first
	_ = tun.Close()
	lab.waitClosed(t, 2)
}

func TestResumeTakesOverAConnectionTheGatewayStillBelievesAlive(t *testing.T) {
	lab := newResumeLab(t)
	first := lab.dial(t, "", "")
	mcpRequest(t, first, http.MethodPost)

	second := lab.dial(t, first.TunnelID, first.ResumeToken)
	if second.TunnelID != first.TunnelID {
		t.Fatalf("got a new tunnel %s instead of resuming %s", second.TunnelID, first.TunnelID)
	}
	if n := lab.closed.Load(); n != 0 {
		t.Fatalf("the browsers were closed during the takeover (%d)", n)
	}
	mcpRequest(t, second, http.MethodPost)
	if n := lab.gw.ActiveTunnelCount(); n != 1 {
		t.Fatalf("active tunnels = %d, want 1", n)
	}
}

func TestWrongResumeTokenLeavesTheLiveTunnelAlone(t *testing.T) {
	lab := newResumeLab(t)
	first := lab.dial(t, "", "")
	mcpRequest(t, first, http.MethodPost)

	second := lab.dial(t, first.TunnelID, strings.Repeat("0", len(first.ResumeToken)))
	if second.TunnelID == first.TunnelID {
		t.Fatal("a wrong token resumed someone else's tunnel")
	}
	mcpRequest(t, first, http.MethodPost)
}

// The takeover waits for the old connection to end, which is long enough for the key to be revoked.
func TestKeyRevokedDuringATakeoverGetsNoTunnel(t *testing.T) {
	lab := newResumeLab(t)
	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	go lab.ks.Watch(watchCtx, 20*time.Millisecond, lab.gw.RevokeKids)
	first := lab.dial(t, "", "")
	lab.closeDelay.Store(int64(time.Second))

	type dialResult struct {
		tun *client.Tunnel
		err error
	}
	dialed := make(chan dialResult, 1)
	go func() {
		tun, err := client.DialTunnel(context.Background(), client.DialOptions{
			Profile: lab.profile, ResumeTunnelID: first.TunnelID, ResumeToken: first.ResumeToken, YamuxLogOutput: io.Discard,
		})
		dialed <- dialResult{tun, err}
	}()
	time.Sleep(200 * time.Millisecond)
	if err := auth.Revoke(lab.keyPath, lab.kid); err != nil {
		t.Fatal(err)
	}
	got := <-dialed
	if got.err == nil {
		_ = got.tun.Close()
		t.Fatal("a revoked key received a live tunnel")
	}
	if !protocol.IsCode(got.err, protocol.CodeKeyRevoked) {
		t.Fatalf("the client must learn that its key is revoked: %v", got.err)
	}
}

// Requests of the old connection may still be running while the tunnel is resumed (checked by -race).
func TestTakeoverWhileRequestsAreRunning(t *testing.T) {
	lab := newResumeLab(t)
	cur := lab.dial(t, "", "")
	mcpRequest(t, cur, http.MethodPost)
	for i := 0; i < 10; i++ {
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for j := 0; j < 8; j++ {
			wg.Add(1)
			go func(c *client.Tunnel) {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					resp, err := c.Client.Post("http://"+protocol.GatewayVirtualHost+"/mcp", "application/json", strings.NewReader(`{}`))
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}(cur)
		}
		time.Sleep(20 * time.Millisecond)
		next := lab.dial(t, cur.TunnelID, cur.ResumeToken)
		if next.TunnelID != cur.TunnelID {
			t.Errorf("round %d: not resumed", i)
		}
		close(stop)
		wg.Wait()
		cur = next
	}
}

// A client that does not say it keeps its sessions would resume the tunnel and then open new browsers,
// leaving the old ones running unused.
func TestResumeIsOnlyOfferedToClientsThatKeepTheirSessions(t *testing.T) {
	lab := newResumeLab(t)
	for _, announces := range []bool{false, true} {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(lab.profile.Profile.RemotePort)))
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodGet, "http://"+conn.RemoteAddr().String()+protocol.TunnelUpgradePath, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", protocol.TunnelUpgradeHeader)
		req.Header.Set("Authorization", "Bearer "+lab.profile.Profile.ConnectKey)
		req.Header.Set(protocol.HeaderProtocolVersion, strconv.Itoa(protocol.ProtocolVersion))
		if announces {
			req.Header.Set(protocol.HeaderKeepsSessions, "1")
		}
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("HTTP %d", resp.StatusCode)
		}
		if offered := resp.Header.Get(protocol.HeaderResumeToken) != ""; offered != announces {
			t.Errorf("client announces it keeps sessions = %v, resume offered = %v", announces, offered)
		}
		_ = conn.Close()
	}
}
