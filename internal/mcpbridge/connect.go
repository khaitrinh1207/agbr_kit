// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	// DefaultInitializeWait leaves room below the shortest MCP client startup limit (10 s).
	DefaultInitializeWait = 8 * time.Second
	// DefaultConnectWait is how long one call waits for a connection before it reports why there is none.
	DefaultConnectWait = 30 * time.Second
	// eofConnectWait is what is left of that wait once stdin is closed: the MCP client is gone or, when
	// requests were piped in, still expects its answers.
	eofConnectWait = 5 * time.Second

	fallbackMCPProtocolVersion = "2025-06-18"
	sessionProbeTimeout        = 5 * time.Second
	// minProactiveReconnectGap keeps a link that drops right after connecting from being redialed in a tight loop.
	minProactiveReconnectGap = 10 * time.Second
	// After the first attempts a lost tunnel is retried at this pace, well inside the server's 30 s grace,
	// until the window ends. A later call starts over.
	maxBackgroundReconnectPause = 5 * time.Second
	backgroundReconnectWindow   = 5 * time.Minute
)

// codeModeToolsJSON is the Code Mode tool list served before the server has answered.
// server/test/offline-tools.test.mjs keeps it equal to the server's own list.
//
//go:embed assets/codemode_tools.json
var codeModeToolsJSON []byte

// startInitialConnect opens the first tunnel in the background, with the same retries as a reconnect,
// so a slow or failing connection never leaves the MCP client without an answer to `initialize`.
func (b *Bridge) startInitialConnect(ctx context.Context) {
	delays := append([]time.Duration(nil), b.reconnectBackoff...)
	delays[0] = 0
	ch := make(chan struct{})
	b.reconnMu.Lock()
	b.reconnDone = ch
	b.tunnelOffline = true
	b.reconnWg.Add(1)
	b.reconnMu.Unlock()
	go func() {
		defer b.reconnWg.Done()
		b.runReconnectLeader(ctx, ch, delays)
	}()
}

// handleStartupLine answers handshake messages that must not wait for the server.
// It returns false when the line should take the normal path.
func (b *Bridge) handleStartupLine(ctx context.Context, env rpcEnvelope, rawLine []byte) bool {
	if !b.connectInBackground {
		return false
	}
	if env.Method == "initialize" {
		b.handleBackgroundInitialize(ctx, env, rawLine)
		return true
	}
	if !b.isLocalSession() {
		return false
	}
	switch env.Method {
	case "notifications/initialized":
		b.mu.Lock()
		b.initializedRawLine = append([]byte(nil), rawLine...)
		b.mu.Unlock()
		return true
	case "ping":
		b.writeCachedResult(env.ID, json.RawMessage(`{}`))
		return true
	case "tools/list":
		if b.isClassicMode() {
			return false
		}
		b.mu.Lock()
		b.servedLocalTools = true
		b.mu.Unlock()
		b.writeRawLine(enrichToolsList(localToolsList(env.ID), b.liveViewStarter != nil))
		return true
	}
	return false
}

// isLocalSession reports whether the bridge answered `initialize` itself and no remote session exists yet.
func (b *Bridge) isLocalSession() bool {
	b.mu.Lock()
	local := b.localInit
	b.mu.Unlock()
	return local && b.defaultSlot().getSessionID() == ""
}

func (b *Bridge) isClassicMode() bool {
	q, err := url.ParseQuery(b.queryString)
	return err == nil && strings.EqualFold(q.Get("mode"), "classic")
}

func (b *Bridge) handleBackgroundInitialize(ctx context.Context, env rpcEnvelope, rawLine []byte) {
	waitCtx, cancel := context.WithTimeout(ctx, b.initializeWait)
	defer cancel()
	if b.waitReconnectBarrier(waitCtx) == nil {
		if permErr := b.getPermErr(); permErr != nil {
			b.writeStructuredRPCError(env.ID, permErr)
			return
		}
		if !b.isTunnelOffline() && b.forwardInitialize(waitCtx, env.ID, rawLine) {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}

	b.mu.Lock()
	b.initRawLine = append([]byte(nil), rawLine...)
	b.localInit = true
	b.mu.Unlock()
	fmt.Fprintf(b.stderr, "[agbr mcp] still connecting to the server; tool calls will wait for the connection\n")
	b.writeCachedResult(env.ID, b.localInitializeResult(env.Params))
}

// forwardInitialize sends initialize to the server and reports whether the client got its answer.
func (b *Bridge) forwardInitialize(ctx context.Context, id json.RawMessage, rawLine []byte) bool {
	resp, _, err := b.doMCPPost(ctx, rawLine, "")
	if err != nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMCPResponseBytes))
	_ = resp.Body.Close()
	body = bytes.TrimSpace(body)
	if err != nil || len(body) == 0 {
		return false
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		b.mu.Lock()
		b.localInit = false
		b.mu.Unlock()
		b.commitMCPSuccessState(b.defaultSlot(), "initialize", false, rawLine, resp.Header.Get(protocol.HeaderMcpSessionID))
	}
	b.writeUpstreamResponse(id, resp.StatusCode, body)
	return true
}

func (b *Bridge) localInitializeResult(params json.RawMessage) json.RawMessage {
	var req struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &req)
	if req.ProtocolVersion == "" {
		req.ProtocolVersion = fallbackMCPProtocolVersion
	}
	raw, _ := json.Marshal(map[string]any{
		"protocolVersion": req.ProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
		"serverInfo":      map[string]any{"name": "agbr-kit", "version": b.version},
	})
	return raw
}

func localToolsList(id json.RawMessage) []byte {
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  map[string]any{"tools": json.RawMessage(codeModeToolsJSON)},
	})
	return raw
}

// announceRemoteTools asks the client to read the tool list again after it was given the built-in one:
// the server may run Classic Mode or another version.
func (b *Bridge) announceRemoteTools() {
	b.mu.Lock()
	served := b.servedLocalTools
	b.servedLocalTools = false
	b.mu.Unlock()
	if served {
		b.writeRawLine([]byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`))
	}
}

// reconnectDelay returns the pause before an attempt, or false when the reconnect should give up.
func (b *Bridge) reconnectDelay(delays []time.Duration, attempt int, startedAt time.Time) (time.Duration, bool) {
	if attempt < len(delays) {
		return delays[attempt], true
	}
	if b.tunnelState == nil || time.Since(startedAt) >= backgroundReconnectWindow {
		return 0, false
	}
	return min(delays[len(delays)-1], maxBackgroundReconnectPause), true
}

// awaitReconnect waits at most connectWait for a reconnect in progress. On success or when the reconnect
// has given up it returns nil; callers then check isTunnelOffline.
func (b *Bridge) awaitReconnect(ctx context.Context) error {
	b.reconnMu.Lock()
	ch := b.reconnDone
	b.reconnMu.Unlock()
	if ch == nil {
		return nil
	}
	return b.awaitDone(ctx, ch)
}

func (b *Bridge) awaitDone(ctx context.Context, ch <-chan struct{}) error {
	waitCtx, cancel := context.WithTimeout(ctx, b.connectWait)
	defer cancel()
	if b.connWaitCtx != nil {
		defer context.AfterFunc(b.connWaitCtx, cancel)()
	}
	select {
	case <-ch:
		return nil
	case <-waitCtx.Done():
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	b.reconnMu.Lock()
	lastErr := b.reconnErr
	b.reconnMu.Unlock()
	if lastErr == nil {
		lastErr = errors.New("the server has not answered yet, still trying")
	}
	return wrapTunnelClosedErr("Not connected to the server", lastErr)
}

func (b *Bridge) isTunnelOpen() bool {
	if b.tunnelState == nil {
		return false
	}
	_, done := b.tunnelState()
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// watchTunnel reconnects as soon as the current tunnel drops. The server keeps the browsers only for a
// short time, so waiting for the agent's next call would usually lose them.
func (b *Bridge) watchTunnel(ctx context.Context, epoch uint64) {
	if b.tunnelState == nil || b.reconnector == nil || ctx == nil {
		return
	}
	b.reconnWg.Add(1)
	go func() {
		defer b.reconnWg.Done()
		if _, done := b.tunnelState(); done != nil {
			select {
			case <-ctx.Done():
				return
			case <-done:
			}
		}
		b.reconnMu.Lock()
		wait := time.Until(b.nextProactiveReconnect)
		b.reconnMu.Unlock()
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if ctx.Err() != nil {
			return
		}
		b.reconnMu.Lock()
		b.nextProactiveReconnect = time.Now().Add(minProactiveReconnectGap)
		b.reconnMu.Unlock()
		// A no-op when a tool call already reconnected: the epoch has moved on.
		_ = b.reconnectAndReplay(ctx, epoch)
	}()
}

// keepResumedSessions checks every browser session after the gateway resumed the same tunnel and resets
// only the ones the server no longer knows.
func (b *Bridge) keepResumedSessions(ctx context.Context, slots []*contextSlot) error {
	errs := make([]error, len(slots))
	var wg sync.WaitGroup
	for i, slot := range slots {
		sid := slot.getSessionID()
		if sid == "" {
			continue
		}
		wg.Add(1)
		go func(i int, slot *contextSlot, sid string) {
			defer wg.Done()
			alive, err := b.probeSession(ctx, sid)
			if err == nil && !alive {
				slot.resetForReconnect()
			}
			errs[i] = err
		}(i, slot, sid)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (b *Bridge) probeSession(ctx context.Context, sid string) (bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, sessionProbeTimeout)
	defer cancel()
	resp, _, err := b.doMCPPost(probeCtx, []byte(`{"jsonrpc":"2.0","id":"agbr-session-probe","method":"ping"}`), sid)
	if err != nil {
		return false, wrapTunnelClosedErr("Failed checking the browser session after reconnect", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices:
		return true, nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden:
		return false, nil
	default:
		return false, wrapTunnelClosedErr("Failed checking the browser session after reconnect", fmt.Errorf("HTTP %d", resp.StatusCode))
	}
}

// keptSession reports whether the slot still uses sid, i.e. the browser survived a reconnect.
func (s *contextSlot) keptSession(sid string) bool {
	return sid != "" && s.getSessionID() == sid
}

func newReconnectedSameSessionError() *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerTransport,
		Code:        protocol.CodeTunnelClosed,
		Message:     "Tunnel dropped and reconnected during this call. The same browser is still open (tabs and cookies kept), but " + mayHaveRunText,
		Remediation: "Check the current page first, then continue from there; do not repeat the whole step blindly. session_busy means the interrupted step is still finishing: wait a few seconds",
	})
}
