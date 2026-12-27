// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	// DefaultMaxNamedContexts bounds concurrent subagent/swarm contexts per stdio bridge.
	DefaultMaxNamedContexts = 16
	maxContextKeyLen        = 64

	closeContextToolName   = "browser_close_context"
	waitForReleaseToolName = "browser_wait_for_release"

	defaultTakeoverWaitMs  = 45_000
	minTakeoverWaitMs      = 1_000
	maxTakeoverWaitMs      = 300_000
	takeoverWaitChunkMs    = 20_000
	minTakeoverWaitChunkMs = 250
)

type contextSlot struct {
	key string

	mu                 sync.Mutex
	sessionID          string
	sessionName        string
	browserTouched     bool
	resetNoticePending bool
	downloadedPaths    map[string]string
	closing            bool
	waitCancel         context.CancelFunc

	initMu sync.Mutex
	closed bool

	// serialStarted, activeOOB and pendingSerial are guarded by Bridge.mu.
	serialStarted bool
	activeOOB     int
	// pendingSerial counts lines queued on serialCh or still being handled by the worker, so a slot that
	// is mid-initialize (queue already drained, no session ID yet) is never pruned as expired.
	pendingSerial int

	// serialCh is created and closed exclusively by Bridge.Run (single-producer invariant).
	serialCh chan []byte
}

func newContextSlot(key string) *contextSlot {
	return &contextSlot{
		key:             key,
		sessionName:     key,
		downloadedPaths: make(map[string]string),
	}
}

func (s *contextSlot) getSessionID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

func (s *contextSlot) setSessionID(sid string) {
	s.mu.Lock()
	s.sessionID = sid
	s.mu.Unlock()
}

func (s *contextSlot) getSessionName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionName
}

func (s *contextSlot) setSessionName(name string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return
	}
	s.mu.Lock()
	s.sessionName = trimmed
	s.mu.Unlock()
}

func (s *contextSlot) isBrowserTouched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.browserTouched
}

func (s *contextSlot) hasResetNoticePending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resetNoticePending
}

func (s *contextSlot) consumeResetNotice() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.resetNoticePending {
		return false
	}
	s.resetNoticePending = false
	return true
}

func (s *contextSlot) clearResetNotice() {
	s.mu.Lock()
	s.resetNoticePending = false
	s.mu.Unlock()
}

func (s *contextSlot) registerWaitCancel(cancel context.CancelFunc) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.waitCancel = cancel
	return true
}

func (s *contextSlot) clearWaitCancel() {
	s.mu.Lock()
	s.waitCancel = nil
	s.mu.Unlock()
}

func (s *contextSlot) cancelActiveWait() {
	s.mu.Lock()
	s.closing = true
	cancel := s.waitCancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *contextSlot) recordDownloadedPaths(rewrites map[string]string) {
	if len(rewrites) == 0 {
		return
	}
	s.mu.Lock()
	for k, v := range rewrites {
		s.downloadedPaths[k] = v
	}
	s.mu.Unlock()
}

func (s *contextSlot) snapshotDownloadedPaths() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.downloadedPaths) == 0 {
		return nil
	}
	cp := make(map[string]string, len(s.downloadedPaths))
	for k, v := range s.downloadedPaths {
		cp[k] = v
	}
	return cp
}

func (s *contextSlot) resetForReconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	wasTouched := s.browserTouched
	s.sessionID = ""
	s.browserTouched = false
	if wasTouched {
		s.resetNoticePending = true
	}
	s.downloadedPaths = make(map[string]string)
}

func (s *contextSlot) resetExpiredSession() {
	s.mu.Lock()
	s.sessionID = ""
	s.browserTouched = false
	s.resetNoticePending = false
	s.downloadedPaths = make(map[string]string)
	s.mu.Unlock()
}

func validateContextKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxContextKeyLen {
		return "", fmt.Errorf("context %q exceeds %d characters", trimmed, maxContextKeyLen)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return "", fmt.Errorf("invalid context %q: must start with [a-zA-Z0-9] and use only [a-zA-Z0-9._:-]", trimmed)
			}
			continue
		}
		if !isAlphaNum && c != '.' && c != '_' && c != ':' && c != '-' {
			return "", fmt.Errorf("invalid context %q: use 1-%d chars matching [a-zA-Z0-9][a-zA-Z0-9._:-]*", trimmed, maxContextKeyLen)
		}
	}
	return trimmed, nil
}

// extractContextFromToolArgs reads and validates the optional `context` field from tools/call arguments.
// The second return value (hasKey) is true whenever the "context" property is present in arguments
// (including null or empty string) so stripContextFromToolCall always strips it before upstream forwarding.
func extractContextFromToolArgs(rawArgs json.RawMessage) (string, bool, error) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false, nil
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &args); err != nil {
		return "", false, nil
	}
	rawVal, ok := args["context"]
	if !ok {
		return "", false, nil
	}
	valTrim := bytes.TrimSpace(rawVal)
	if len(valTrim) == 0 || bytes.Equal(valTrim, []byte("null")) {
		return "", true, nil
	}
	var strVal string
	if err := json.Unmarshal(valTrim, &strVal); err != nil {
		return "", true, errors.New("invalid context: expected a string (1-64 chars matching [a-zA-Z0-9][a-zA-Z0-9._:-]*)")
	}
	key, err := validateContextKey(strVal)
	if err != nil {
		return "", true, err
	}
	return key, true, nil
}

// stripContextFromToolCall removes the bridge-managed `context` argument from a tools/call
// JSON-RPC payload while preserving exact JSON tokens (such as large integer ids) via json.RawMessage.
func stripContextFromToolCall(rawLine []byte) ([]byte, error) {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(rawLine, &msg); err != nil {
		return rawLine, err
	}
	rawParams, ok := msg["params"]
	if !ok {
		return rawLine, nil
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return rawLine, nil
	}
	rawArgs, ok := params["arguments"]
	if !ok {
		return rawLine, nil
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return rawLine, nil
	}
	if _, exists := args["context"]; !exists {
		return rawLine, nil
	}
	delete(args, "context")
	newArgs, err := json.Marshal(args)
	if err != nil {
		return rawLine, err
	}
	params["arguments"] = newArgs
	newParams, err := json.Marshal(params)
	if err != nil {
		return rawLine, err
	}
	msg["params"] = newParams
	return json.Marshal(msg)
}

func newUninitializedContextError(key string) *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerPlaywrightMCP,
		Code:        protocol.CodeSessionNotFound,
		Message:     fmt.Sprintf("Cannot initialize context %q before MCP initialize establishes the primary session", key),
		Remediation: "Complete MCP initialize before invoking browser tools with a context key",
	})
}

func (b *Bridge) defaultSlot() *contextSlot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contexts[""]
}

// markSerialQueued must run on the Run goroutine before a line is sent to slot.serialCh, so the next
// line's getOrCreateSlot prune already sees it; markSerialDone runs after the worker handled the line.
func (b *Bridge) markSerialQueued(slot *contextSlot) {
	b.mu.Lock()
	slot.pendingSerial++
	b.mu.Unlock()
}

func (b *Bridge) markSerialDone(slot *contextSlot) {
	b.mu.Lock()
	if slot.pendingSerial > 0 {
		slot.pendingSerial--
	}
	b.mu.Unlock()
}

func (b *Bridge) lookupSlot(key string) *contextSlot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contexts[key]
}

// claimSessionName labels slot with name unless another open context in this bridge already carries it,
// so a call that drops `context` cannot open a second Live View session with the same name. explicit is
// false when name is the slot's implicit label (a named context's ID), which only changes the message.
func (b *Bridge) claimSessionName(slot *contextSlot, name string, explicit bool) error {
	trimmed := strings.TrimSpace(name)
	if slot == nil || trimmed == "" {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, other := range b.contexts {
		if other == nil || other == slot || other.getSessionName() != trimmed {
			continue
		}
		owner := fmt.Sprintf("context %q", key)
		routeHint := fmt.Sprintf("pass context: %q", key)
		if key == "" {
			owner = "the default context (calls without `context`)"
			routeHint = "omit `context`"
		}
		if !explicit {
			return fmt.Errorf("context %q would show in Live View as %q, which %s already uses as its session_name in this MCP connection. "+
				"Pass a different session_name with this context, use another context ID, or %s to keep working in that browser", slot.key, trimmed, owner, routeHint)
		}
		return fmt.Errorf("session_name %q is already used by %s in this MCP connection; "+
			"reusing it would show two Live View sessions with the same name. Choose a different session_name, or %s to keep working in that browser", trimmed, owner, routeHint)
	}
	slot.setSessionName(trimmed)
	return nil
}

// openNamedContextKeys lists the named contexts currently open in this bridge, sorted.
func (b *Bridge) openNamedContextKeys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	keys := make([]string, 0, len(b.contexts))
	for key, slot := range b.contexts {
		if key != "" && slot != nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func defaultContextNotice(namedKeys []string) string {
	return fmt.Sprintf("Note: this call ran in the default browser context because it had no `context` argument, "+
		"while named contexts are open in this MCP connection: %s. The default context is a separate browser and shows as its own Live View session. "+
		"If you meant one of the named contexts, pass `context` on every call; pass context: \"\" to use the default context on purpose.",
		strings.Join(namedKeys, ", "))
}

// appendToolResultNotice adds a text notice to a tools/call result (isError results included, since a
// failing script is the likeliest place for the mistake), leaving JSON-RPC errors and the raw id untouched.
func appendToolResultNotice(respBytes []byte, notice string) []byte {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(respBytes, &payload); err != nil {
		return respBytes
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(payload["result"], &result); err != nil || result == nil {
		return respBytes
	}
	var content []json.RawMessage
	if err := json.Unmarshal(result["content"], &content); err != nil || content == nil {
		return respBytes
	}
	item, err := json.Marshal(map[string]string{"type": "text", "text": notice})
	if err != nil {
		return respBytes
	}
	updatedContent, err := json.Marshal(append(content, item))
	if err != nil {
		return respBytes
	}
	result["content"] = updatedContent
	updatedResult, err := json.Marshal(result)
	if err != nil {
		return respBytes
	}
	payload["result"] = updatedResult
	out, err := json.Marshal(payload)
	if err != nil {
		return respBytes
	}
	return out
}

func (b *Bridge) pruneExpiredNamedSlotsLocked() {
	for k, slot := range b.contexts {
		if k == "" || slot == nil {
			continue
		}
		if slot.activeOOB > 0 || slot.pendingSerial > 0 || slot.getSessionID() != "" {
			continue
		}
		if slot.serialCh != nil && len(slot.serialCh) > 0 {
			continue
		}
		// Only prune named slots that previously held a session and have now expired/reset cleanly; a slot
		// still owing its "reconnected fresh session" notice after a tunnel reconnect is kept.
		if !slot.isBrowserTouched() && !slot.hasResetNoticePending() {
			slot.closed = true
			if slot.serialCh != nil {
				close(slot.serialCh)
				slot.serialCh = nil
			}
			delete(b.contexts, k)
		}
	}
}

func (b *Bridge) getOrCreateSlot(key string) (*contextSlot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if slot, ok := b.contexts[key]; ok {
		return slot, nil
	}
	if key != "" {
		b.pruneExpiredNamedSlotsLocked()
	}
	namedCount := len(b.contexts) + len(b.drainingSlots)
	if _, hasDefault := b.contexts[""]; hasDefault {
		namedCount--
	}
	if key != "" && namedCount >= b.maxNamedContexts {
		return nil, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerAdmission,
			Code:        protocol.CodeQueueFull,
			Message:     fmt.Sprintf("Maximum concurrent named contexts reached (%d)", b.maxNamedContexts),
			Remediation: fmt.Sprintf("Close finished subagent contexts with %s({ context }) before opening more", closeContextToolName),
		})
	}
	slot := newContextSlot(key)
	b.contexts[key] = slot
	return slot, nil
}

func (b *Bridge) acquireLiveViewSlot(key string) (*contextSlot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	slot, ok := b.contexts[key]
	if !ok {
		if key != "" {
			b.pruneExpiredNamedSlotsLocked()
		}
		namedCount := len(b.contexts) + len(b.drainingSlots)
		if _, hasDefault := b.contexts[""]; hasDefault {
			namedCount--
		}
		if key != "" && namedCount >= b.maxNamedContexts {
			return nil, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerAdmission,
				Code:        protocol.CodeQueueFull,
				Message:     fmt.Sprintf("Maximum concurrent named contexts reached (%d)", b.maxNamedContexts),
				Remediation: fmt.Sprintf("Close finished subagent contexts with %s({ context }) before opening more", closeContextToolName),
			})
		}
		slot = newContextSlot(key)
		b.contexts[key] = slot
	}
	if key != "" {
		slot.activeOOB++
	}
	return slot, nil
}

func (b *Bridge) releaseLiveViewSlot(slot *contextSlot, rollbackOnInitFail bool) {
	if slot == nil || slot.key == "" {
		return
	}
	b.mu.Lock()
	if slot.activeOOB > 0 {
		slot.activeOOB--
	}
	if rollbackOnInitFail && !slot.serialStarted && slot.activeOOB == 0 && b.contexts[slot.key] == slot && slot.getSessionID() == "" {
		delete(b.contexts, slot.key)
	}
	b.mu.Unlock()
}

func (b *Bridge) detachNamedSlot(key string) *contextSlot {
	if key == "" {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	slot, ok := b.contexts[key]
	if !ok {
		return nil
	}
	delete(b.contexts, key)
	b.drainingSlots[slot] = struct{}{}
	return slot
}

func (b *Bridge) finishDrainingSlot(slot *contextSlot) {
	if slot == nil {
		return
	}
	b.mu.Lock()
	delete(b.drainingSlots, slot)
	b.mu.Unlock()
}

func (b *Bridge) mcpEndpointForSessionName(sessionName string) string {
	trimmed := strings.TrimSpace(sessionName)
	if trimmed == "" {
		return b.mcpEndpoint()
	}
	q, err := url.ParseQuery(b.queryString)
	if err != nil {
		q = url.Values{}
	}
	q.Del("sessionName")
	q.Set("session_name", trimmed)
	return b.baseURL + "/mcp?" + q.Encode()
}

// ensureSlotSession lazily initializes a remote Mcp-Session-Id for either a named subagent/swarm
// context or a TTL-expired default session over the existing yamux tunnel, serialized via slot.initMu.
func (b *Bridge) ensureSlotSession(ctx context.Context, slot *contextSlot) (string, error) {
	if slot == nil {
		return "", errors.New("nil context slot")
	}
	if sid := slot.getSessionID(); sid != "" {
		return sid, nil
	}

	slotLabel := slot.key
	if slotLabel == "" {
		slotLabel = "default"
	}

	slot.initMu.Lock()
	defer slot.initMu.Unlock()
	if slot.closed {
		return "", protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     fmt.Sprintf("Context %q was closed", slotLabel),
			Remediation: "Retry to open a fresh context with the same name",
		})
	}
	if sid := slot.getSessionID(); sid != "" {
		return sid, nil
	}

	b.mu.Lock()
	initRaw := append([]byte(nil), b.initRawLine...)
	initializedRaw := append([]byte(nil), b.initializedRawLine...)
	b.mu.Unlock()

	if len(initRaw) == 0 {
		return "", newUninitializedContextError(slotLabel)
	}

	desiredName := slot.getSessionName()
	if desiredName == "" && slot.key != "" {
		desiredName = slot.key
	}
	endpoint := b.mcpEndpointForSessionName(desiredName)

	for attempt := 0; attempt < 2; attempt++ {
		if err := b.awaitReconnect(ctx); err != nil {
			return "", err
		}
		if permErr := b.getPermErr(); permErr != nil {
			return "", permErr
		}
		epochBefore := b.currentReconnectEpoch()
		if b.isTunnelOffline() && b.reconnector != nil {
			if reconnErr := b.reconnectAndReplay(ctx, epochBefore); reconnErr != nil {
				return "", reconnErr
			}
			// If reconnectAndReplay already provisioned the default slot cleanly, reuse it immediately.
			if sid := slot.getSessionID(); sid != "" {
				return sid, nil
			}
			epochBefore = b.currentReconnectEpoch()
		}

		resp, _, err := b.doMCPPostURL(ctx, endpoint, initRaw, "")
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if attempt > 0 || b.reconnector == nil {
				return "", wrapTunnelClosedErr(fmt.Sprintf("Failed initializing context %q over tunnel", slotLabel), err)
			}
			if reconnErr := b.reconnectAndReplay(ctx, epochBefore); reconnErr != nil {
				return "", reconnErr
			}
			if sid := slot.getSessionID(); sid != "" {
				return sid, nil
			}
			continue
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxMCPResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if attempt > 0 || b.reconnector == nil {
				return "", wrapTunnelClosedErr(fmt.Sprintf("Failed reading initialize response for context %q", slotLabel), readErr)
			}
			if reconnErr := b.reconnectAndReplay(ctx, epochBefore); reconnErr != nil {
				return "", reconnErr
			}
			if sid := slot.getSessionID(); sid != "" {
				return sid, nil
			}
			continue
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			var se protocol.StructuredError
			if json.Unmarshal(respBody, &se) == nil && se.Code != "" {
				return "", &se
			}
			return "", protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerPlaywrightMCP,
				Code:        protocol.CodeToolExecutionFailed,
				Message:     fmt.Sprintf("Initializing context %q returned HTTP %d: %s", slotLabel, resp.StatusCode, strings.TrimSpace(string(respBody))),
				Remediation: "Verify server capacity via agbr doctor or close unused contexts",
			})
		}

		newSID := strings.TrimSpace(resp.Header.Get(protocol.HeaderMcpSessionID))
		if newSID == "" {
			return "", protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerPlaywrightMCP,
				Code:        protocol.CodeSessionNotFound,
				Message:     fmt.Sprintf("Server returned empty Mcp-Session-Id for context %q", slotLabel),
				Remediation: "Retry or verify server health via agbr doctor",
			})
		}

		// Commit newSID atomically under reconnMu only if no tunnel reconnect started or finished
		// while initialize was in flight; otherwise discard the stale session ID and retry.
		b.reconnMu.Lock()
		staleEpoch := b.reconnEpoch != epochBefore || b.reconnDone != nil || b.tunnelOffline || b.permErr != nil
		permErr := b.permErr
		if !staleEpoch {
			slot.setSessionID(newSID)
		}
		b.reconnMu.Unlock()
		if permErr != nil {
			return "", permErr
		}
		if staleEpoch {
			if attempt == 0 {
				continue
			}
			return "", wrapTunnelClosedErr(fmt.Sprintf("Tunnel reconnected while initializing context %q", slotLabel), errors.New("stale tunnel epoch"))
		}

		if len(initializedRaw) > 0 {
			notifResp, _, notifErr := b.doMCPPostURL(ctx, endpoint, initializedRaw, newSID)
			if notifErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(notifResp.Body, 4096))
				_ = notifResp.Body.Close()
			}
		}
		b.announceRemoteTools()
		return newSID, nil
	}
	return "", wrapTunnelClosedErr(fmt.Sprintf("Failed initializing context %q over tunnel", slotLabel), errors.New("max retries reached"))
}

func (b *Bridge) handleCloseContextSlot(ctx context.Context, id json.RawMessage, key string, slot *contextSlot) {
	defer b.finishDrainingSlot(slot)
	if key == "" {
		b.writeStructuredToolError(id, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeToolExecutionFailed,
			Message:     "browser_close_context requires a non-empty named context (cannot close the default session)",
			Remediation: "Pass the named context ID used by the subagent or swarm worker (e.g. { context: \"worker-a\" })",
		}))
		return
	}
	if slot == nil {
		b.writeToolJSONResult(id, map[string]any{
			"closed":        false,
			"context":       key,
			"alreadyClosed": true,
		})
		return
	}
	slot.initMu.Lock()
	slot.closed = true
	sid := slot.getSessionID()
	slot.setSessionID("")
	slot.initMu.Unlock()
	if sid != "" {
		b.closeRemoteSession(context.WithoutCancel(ctx), sid)
	}
	// Release capacity BEFORE emitting the close response so an immediate follow-up context open never races with queue_full.
	b.finishDrainingSlot(slot)
	if ctx.Err() != nil {
		return
	}
	b.writeToolJSONResult(id, map[string]any{
		"closed":    true,
		"context":   key,
		"sessionId": sid,
	})
}

func isValidProgressToken(token json.RawMessage) bool {
	trimmed := bytes.TrimSpace(token)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	}
	var n float64
	return json.Unmarshal(trimmed, &n) == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}

func (b *Bridge) writeProgressNotification(token json.RawMessage, progress int, message string) {
	if !isValidProgressToken(token) {
		return
	}
	notif := map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/progress",
		"params": map[string]any{
			"progressToken": token,
			"progress":      progress,
			"message":       message,
		},
	}
	raw, err := json.Marshal(notif)
	if err != nil {
		return
	}
	b.writeRawLine(raw)
}

func (b *Bridge) handleWaitForReleaseTool(ctx context.Context, slot *contextSlot, id json.RawMessage, rawParams json.RawMessage) {
	var head struct {
		Arguments json.RawMessage `json:"arguments"`
		Meta      struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(rawParams, &head)

	var args struct {
		TimeoutMs      *float64 `json:"timeoutMs"`
		WaitForAcquire bool     `json:"waitForAcquire"`
	}
	if trimArgs := bytes.TrimSpace(head.Arguments); len(trimArgs) > 0 && !bytes.Equal(trimArgs, []byte("null")) {
		if err := json.Unmarshal(trimArgs, &args); err != nil {
			b.writeRPCError(rpcErrorParams{
				ID:      id,
				Code:    rpcErrInvalidParams,
				Message: fmt.Sprintf("invalid %s arguments: %v", waitForReleaseToolName, err),
			})
			return
		}
	}

	timeoutMs := defaultTakeoverWaitMs
	if args.TimeoutMs != nil {
		raw := *args.TimeoutMs
		if !math.IsNaN(raw) && !math.IsInf(raw, 0) {
			if raw < float64(minTakeoverWaitMs) {
				timeoutMs = minTakeoverWaitMs
			} else if raw > float64(maxTakeoverWaitMs) {
				timeoutMs = maxTakeoverWaitMs
			} else {
				timeoutMs = int(math.Round(raw))
			}
		}
	}

	if slot == nil {
		b.writeToolJSONResult(id, map[string]any{
			"status":  "idle",
			"active":  false,
			"message": "No active browser session or takeover on this context.",
		})
		return
	}

	waitCtx, waitCancel := context.WithCancel(ctx)
	if !slot.registerWaitCancel(waitCancel) {
		waitCancel()
		b.writeToolJSONResult(id, map[string]any{
			"status":  "session_closed",
			"active":  false,
			"message": "Browser context closed while waiting for release.",
		})
		return
	}
	defer func() {
		slot.clearWaitCancel()
		waitCancel()
	}()

	writeClosedIfCanceled := func() bool {
		if ctx.Err() != nil {
			return true
		}
		if waitCtx.Err() != nil {
			b.writeToolJSONResult(id, map[string]any{
				"status":  "session_closed",
				"active":  false,
				"message": "Browser context closed while waiting for release.",
			})
			return true
		}
		return false
	}

	if err := b.awaitReconnect(waitCtx); err != nil {
		if !writeClosedIfCanceled() {
			b.writeStructuredRPCError(id, err)
		}
		return
	}
	if permErr := b.getPermErr(); permErr != nil {
		b.writeStructuredRPCError(id, permErr)
		return
	}

	epochBefore := b.currentReconnectEpoch()
	if slot.consumeResetNotice() {
		b.writeStructuredRPCError(id, newReconnectedFreshSessionError())
		return
	}
	if b.isTunnelOffline() && b.reconnector != nil && b.hasCachedInit() {
		wasTouched := slot.isBrowserTouched()
		sidBefore := slot.getSessionID()
		if reconnErr := b.reconnectAndReplay(waitCtx, epochBefore); reconnErr != nil {
			if writeClosedIfCanceled() {
				return
			}
			b.writeStructuredRPCError(id, reconnErr)
			return
		}
		if writeClosedIfCanceled() {
			return
		}
		if wasTouched && !slot.keptSession(sidBefore) {
			slot.clearResetNotice()
			b.writeStructuredRPCError(id, newReconnectedFreshSessionError())
			return
		}
		epochBefore = b.currentReconnectEpoch()
	}

	sid := slot.getSessionID()
	if sid == "" {
		// Synchronize against any concurrent out-of-band browser_live_view lazily initializing this slot.
		slot.initMu.Lock()
		sid = slot.getSessionID()
		slot.initMu.Unlock()
	}
	if sid == "" {
		b.writeToolJSONResult(id, map[string]any{
			"status":  "idle",
			"active":  false,
			"message": "No active browser session or takeover on this context.",
		})
		return
	}

	waitStart := time.Now()
	deadline := waitStart.Add(time.Duration(timeoutMs) * time.Millisecond)
	progressTick := 0
	for {
		remaining := int(time.Until(deadline).Milliseconds())
		if remaining < minTakeoverWaitChunkMs {
			remaining = minTakeoverWaitChunkMs
		}
		chunkMs := remaining
		if chunkMs > takeoverWaitChunkMs {
			chunkMs = takeoverWaitChunkMs
		}
		waitFlag := "0"
		if args.WaitForAcquire {
			waitFlag = "1"
		}
		endpoint := fmt.Sprintf(
			"%s/api/live/takeover-wait/%s?timeoutMs=%d&waitForAcquire=%s",
			b.baseURL,
			url.PathEscape(sid),
			chunkMs,
			waitFlag,
		)
		req, err := http.NewRequestWithContext(waitCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			b.writeStructuredToolError(id, err)
			return
		}
		resp, err := b.client.Do(req)
		if err != nil {
			if writeClosedIfCanceled() {
				return
			}
			if b.reconnector != nil && b.hasCachedInit() {
				if reconnErr := b.reconnectAndReplay(waitCtx, epochBefore); reconnErr != nil {
					if writeClosedIfCanceled() {
						return
					}
					b.writeStructuredRPCError(id, reconnErr)
					return
				}
				if writeClosedIfCanceled() {
					return
				}
				if slot.keptSession(sid) && time.Now().Before(deadline) {
					epochBefore = b.currentReconnectEpoch()
					continue
				}
				if slot.keptSession(sid) {
					b.writeStructuredRPCError(id, newReconnectedSameSessionError())
					return
				}
				slot.clearResetNotice()
				b.writeStructuredRPCError(id, newReconnectedFreshSessionError())
				return
			}
			b.writeStructuredRPCError(id, wrapTunnelClosedErr("Failed waiting for takeover release over tunnel", err))
			return
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxMCPResponseBytes))
		dlHeader := strings.TrimSpace(resp.Header.Get(protocol.HeaderDownloads))
		_ = resp.Body.Close()
		if readErr != nil {
			if writeClosedIfCanceled() {
				return
			}
			if b.reconnector != nil && b.hasCachedInit() {
				if reconnErr := b.reconnectAndReplay(waitCtx, epochBefore); reconnErr != nil {
					if writeClosedIfCanceled() {
						return
					}
					b.writeStructuredRPCError(id, reconnErr)
					return
				}
				if writeClosedIfCanceled() {
					return
				}
				if slot.keptSession(sid) {
					// The lost response may have carried the release summary, so waiting again could wait forever.
					b.writeStructuredRPCError(id, newReconnectedSameSessionError())
					return
				}
				slot.clearResetNotice()
				b.writeStructuredRPCError(id, newReconnectedFreshSessionError())
				return
			}
			b.writeStructuredRPCError(id, wrapTunnelClosedErr("Failed reading takeover-wait response over tunnel", readErr))
			return
		}

		if resp.StatusCode == http.StatusNotFound {
			var se protocol.StructuredError
			if json.Unmarshal(respBody, &se) == nil && se.Code != "" {
				if strings.Contains(se.Message, "Unknown route") || strings.Contains(se.Message, "Unknown tunnel route") {
					b.writeStructuredToolError(id, protocol.NewError(protocol.ErrorParams{
						Layer:       protocol.LayerPlaywrightMCP,
						Code:        protocol.CodeToolExecutionFailed,
						Message:     "Remote agbr-kit server does not support /api/live/takeover-wait",
						Remediation: "Upgrade agbr-browser and agbr-gateway on the VPS (agbr upgrade)",
					}))
					return
				}
				if se.Code == protocol.CodeSessionNotFound {
					slot.resetExpiredSession()
				}
				b.writeStructuredToolError(id, &se)
				return
			}
			b.writeStructuredToolError(id, protocol.NewError(protocol.ErrorParams{
				Layer:   protocol.LayerPlaywrightMCP,
				Code:    protocol.CodeSessionNotFound,
				Message: fmt.Sprintf("takeover-wait returned HTTP 404: %s", strings.TrimSpace(string(respBody))),
			}))
			return
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			var se protocol.StructuredError
			if json.Unmarshal(respBody, &se) == nil && se.Code != "" {
				b.writeStructuredToolError(id, &se)
				return
			}
			b.writeStructuredToolError(id, protocol.NewError(protocol.ErrorParams{
				Layer:   protocol.LayerPlaywrightMCP,
				Code:    protocol.CodeToolExecutionFailed,
				Message: fmt.Sprintf("takeover-wait returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody))),
			}))
			return
		}

		var parsed map[string]any
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			b.writeStructuredToolError(id, fmt.Errorf("invalid takeover-wait JSON: %w", err))
			return
		}
		status, _ := parsed["status"].(string)
		stillWaiting := status == "still_active" || status == "takeover_pending" || (args.WaitForAcquire && status == "waiting_for_user")
		if stillWaiting && time.Until(deadline) >= minTakeoverWaitChunkMs*time.Millisecond {
			progressTick++
			msg := "Waiting for human to release Takeover Control..."
			if status == "takeover_pending" {
				msg = "Waiting for the pending Takeover claim to settle..."
			} else if status == "waiting_for_user" {
				msg = "Waiting for human to take and release Takeover Control..."
			}
			b.writeProgressNotification(head.Meta.ProgressToken, progressTick, msg)
			continue
		}
		if status == "still_active" || status == "takeover_pending" || status == "waiting_for_user" {
			parsed["elapsedMs"] = time.Since(waitStart).Milliseconds()
		}

		if dlHeader != "" && b.sandbox != nil && sid != "" {
			if rewrites := b.pullStagedDownloads(waitCtx, sid, dlHeader); len(rewrites) > 0 {
				slot.recordDownloadedPaths(rewrites)
			}
			if writeClosedIfCanceled() {
				return
			}
		}

		textBytes, err := json.Marshal(parsed)
		if err != nil {
			b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrInternal, Message: err.Error()})
			return
		}
		if rewrites := slot.snapshotDownloadedPaths(); len(rewrites) > 0 {
			textBytes = []byte(rewriteTextValue(string(textBytes), sortedRewritePairs(rewrites)))
		}
		b.writeToolTextResult(id, string(textBytes))
		return
	}
}

func (b *Bridge) writeToolTextResult(id json.RawMessage, text string) {
	if isNotificationID(id) {
		return
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": text},
			},
		},
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrInternal, Message: err.Error()})
		return
	}
	b.writeRawLine(raw)
}

func (b *Bridge) writeToolJSONResult(id json.RawMessage, payload any) {
	if isNotificationID(id) {
		return
	}
	textBytes, err := json.Marshal(payload)
	if err != nil {
		b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrInternal, Message: err.Error()})
		return
	}
	b.writeToolTextResult(id, string(textBytes))
}

// Kept short: the whole tools/list payload has a 6000-byte budget (e2e E2E-10).
const liveViewShareHint = "Once per task, before other steps: call " + liveViewToolName + " and send its link to the user now."

func enrichToolsList(respBytes []byte, includeLiveView bool) []byte {
	var payload map[string]any
	if err := json.Unmarshal(respBytes, &payload); err != nil {
		return respBytes
	}
	resultObj, ok := payload["result"].(map[string]any)
	if !ok {
		return respBytes
	}
	toolsArr, ok := resultObj["tools"].([]any)
	if !ok {
		return respBytes
	}

	contextProp := map[string]any{
		"type":        "string",
		"description": "Optional isolated browser context ID for parallel subagents/swarms (1-64 chars: [a-zA-Z0-9][a-zA-Z0-9._:-]*); omit for default session.",
	}

	hasLiveView := false
	hasCloseContext := false
	hasWaitForRelease := false
	for _, item := range toolsArr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		switch name {
		case liveViewToolName:
			hasLiveView = true
		case closeContextToolName:
			hasCloseContext = true
		case waitForReleaseToolName:
			hasWaitForRelease = true
		}
		if name == "browser_execute" && includeLiveView {
			desc, _ := m["description"].(string)
			if !strings.Contains(desc, liveViewToolName) {
				m["description"] = strings.TrimSpace(desc + " " + liveViewShareHint)
			}
		}
		if name == "browser_docs" || name == closeContextToolName {
			continue
		}
		schema, ok := m["inputSchema"].(map[string]any)
		if !ok {
			continue
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			props = map[string]any{}
			schema["properties"] = props
		}
		if _, exists := props["context"]; !exists {
			props["context"] = contextProp
		}
	}

	if !hasWaitForRelease {
		waitTool := map[string]any{
			"name":        waitForReleaseToolName,
			"description": "Block until the human releases Live View Takeover Control and return a privacy-safe summary of their actions (clicks, non-secret inputs, navigations, tabs, downloads) so you can resume automatically.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"timeoutMs": map[string]any{
						"type":        "number",
						"description": "Optional wait budget in ms (default 45000, max 300000). Returns still_active if held, takeover_pending for a pending claim, or takeover_not_granted if the claim ended before control was granted.",
					},
					"waitForAcquire": map[string]any{
						"type":        "boolean",
						"description": "If true and takeover is not active yet, wait for the user to take control and then release it.",
					},
					"context": contextProp,
				},
			},
		}
		toolsArr = append(toolsArr, waitTool)
	}

	if includeLiveView && !hasLiveView {
		liveTool := map[string]any{
			"name":        liveViewToolName,
			"description": "Start or reuse the shared local Live View & Takeover console and return a single-use URL for this session. Send the user the URL now, before the next step: they cannot see tool output.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"open": map[string]any{
						"type":        "boolean",
						"description": "Open the Live View URL in the local OS browser automatically (default: true; pass false to share the link in chat without stealing focus).",
					},
					"session_name": map[string]any{
						"type":        "string",
						"description": "Optional human-readable session label displayed in Live View (max 64 chars).",
					},
					"context": contextProp,
				},
			},
		}
		toolsArr = append(toolsArr, liveTool)
	}

	if !hasCloseContext {
		closeTool := map[string]any{
			"name":        closeContextToolName,
			"description": "Close a named subagent/swarm browser context previously opened via `context`, immediately freeing its remote Chromium context and RAM.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"context": map[string]any{
						"type":        "string",
						"description": "Named context ID to close (cannot close the default session).",
					},
				},
				"required": []string{"context"},
			},
		}
		toolsArr = append(toolsArr, closeTool)
	}

	resultObj["tools"] = toolsArr
	out, err := json.Marshal(payload)
	if err != nil {
		return respBytes
	}
	return out
}
