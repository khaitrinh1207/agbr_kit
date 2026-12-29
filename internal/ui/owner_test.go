// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// shortDir keeps unix socket paths under the 104 byte limit of macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "owner")
}

type approverLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *approverLog) approver(known string) OwnerApprover {
	return func(_ context.Context, code string, confirm bool) (protocol.JournalApproval, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if code != known {
			return protocol.JournalApproval{}, protocol.ErrJournalCodeNotFound
		}
		if confirm {
			l.calls = append(l.calls, "confirm")
		} else {
			l.calls = append(l.calls, "describe")
		}
		return protocol.JournalApproval{SessionID: "sess-1", SessionName: "checkout", Approved: confirm}, nil
	}
}

func (l *approverLog) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.calls, ",")
}

func TestOwnerChannelAsksBeforeApprovingAndFindsTheRightProcess(t *testing.T) {
	dir := shortDir(t)
	var other, owner approverLog
	first, err := ListenOwnerChannel(dir, other.approver("ZZZZ-9999"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := ListenOwnerChannel(dir, owner.approver("ABCD-2345"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("owner dir must be 0700, got %v %v", info, err)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 2 {
			t.Fatalf("expected one socket per process, got %d", len(entries))
		}
		for _, entry := range entries {
			fi, err := entry.Info()
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("socket must be 0600, got %v %v", fi.Mode(), err)
			}
		}
	}

	var asked []string
	_, err = ApproveViaOwnerChannel(context.Background(), dir, "ABCD-2345", func(a protocol.JournalApproval) bool {
		asked = append(asked, a.SessionName)
		return false
	})
	if !errors.Is(err, ErrOwnerDeclined) {
		t.Fatalf("expected declined, got %v", err)
	}
	if got := owner.joined(); got != "describe" {
		t.Fatalf("declining must never confirm, got %q", got)
	}

	approval, err := ApproveViaOwnerChannel(context.Background(), dir, "ABCD-2345", func(protocol.JournalApproval) bool { return true })
	if err != nil || !approval.Approved || approval.SessionName != "checkout" {
		t.Fatalf("approval=%+v err=%v", approval, err)
	}
	if got := owner.joined(); got != "describe,describe,confirm" {
		t.Fatalf("calls=%q", got)
	}
	if other.joined() != "" || len(asked) != 1 {
		t.Fatalf("the other process must not be involved: %q %v", other.joined(), asked)
	}

	_, err = ApproveViaOwnerChannel(context.Background(), dir, "NOPE-2222", func(protocol.JournalApproval) bool {
		t.Fatal("must not prompt for an unknown code")
		return true
	})
	if !errors.Is(err, protocol.ErrJournalCodeNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestOwnerChannelFailsClosedWithoutAListener(t *testing.T) {
	dir := shortDir(t)
	yes := func(protocol.JournalApproval) bool { return true }
	if _, err := ApproveViaOwnerChannel(context.Background(), dir, "ABCD-2345", yes); !errors.Is(err, protocol.ErrJournalCodeNotFound) {
		t.Fatalf("missing dir: got %v", err)
	}
	var log approverLog
	channel, err := ListenOwnerChannel(dir, log.approver("ABCD-2345"))
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("closing must remove the socket, left %d", len(entries))
	}
	// A socket left behind by a killed process is skipped.
	stale, err := net.Listen("unix", filepath.Join(dir, "o-1-00000000.sock"))
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()
	if _, err := ApproveViaOwnerChannel(context.Background(), dir, "ABCD-2345", yes); !errors.Is(err, protocol.ErrJournalCodeNotFound) {
		t.Fatalf("stale socket: got %v", err)
	}

	long := filepath.Join(dir, strings.Repeat("x", 120))
	if _, err := ListenOwnerChannel(long, log.approver("ABCD-2345")); err == nil {
		t.Fatal("a socket path over the platform limit must be refused")
	}
}

func TestLiveJournalRoutesAreForwardedButApprovalIsNot(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	srv, err := NewServer(ServerOptions{
		Transport:    upstream.Client().Transport,
		UpstreamHost: strings.TrimPrefix(upstream.URL, "http://"),
		Port:         0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookie := resp.Cookies()[0]

	status := func(method, route, origin string) int {
		req, _ := http.NewRequest(method, srv.BaseURL()+route, strings.NewReader(`{}`))
		req.AddCookie(cookie)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	for _, route := range []string{"/api/live/journal/s1", "/api/live/journal-access/s1"} {
		if got := status(http.MethodPost, route, srv.BaseURL()); got != http.StatusOK {
			t.Fatalf("POST %s: %d", route, got)
		}
		if got := status(http.MethodPost, route, "http://evil.example"); got != http.StatusForbidden {
			t.Fatalf("cross-origin POST %s: %d", route, got)
		}
		if got := status(http.MethodGet, route, srv.BaseURL()); got != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: %d", route, got)
		}
	}
	// Approval must travel over the session creator's own connection, never through a browser.
	if got := status(http.MethodPost, "/api/live/journal-approve", srv.BaseURL()); got != http.StatusNotFound {
		t.Fatalf("journal-approve must not be reachable from the browser: %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(seen, "|") != "POST /api/live/journal/s1|POST /api/live/journal-access/s1" {
		t.Fatalf("forwarded=%v", seen)
	}
}
