// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	DefaultBaseURL        = "http://" + protocol.GatewayVirtualHost
	MaxStdioLineBytes     = 12 * 1024 * 1024
	MaxMCPResponseBytes   = 10 * 1024 * 1024
	ShutdownDeleteTimeout = 2 * time.Second
	oobShutdownGrace      = 1 * time.Second
	maxDocsCacheEntries   = 64

	rpcErrParse         = -32700
	rpcErrInvalidParams = -32602
	rpcErrInternal      = -32603
	rpcErrServer        = -32000
)

var defaultReconnectBackoff = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
}

// LiveViewStarter lazily starts or refreshes a local Live View server over an independent tunnel.
type LiveViewStarter func(ctx context.Context, sessionID string, openBrowser bool) (string, error)

type liveViewSessionNameCtxKey struct{}

// WithLiveViewSessionName attaches the calling context's session_name to ctx so a LiveViewStarter
// can include &name=<sessionName> in the URL before opening the browser.
func WithLiveViewSessionName(ctx context.Context, sessionName string) context.Context {
	trimmed := strings.TrimSpace(sessionName)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, liveViewSessionNameCtxKey{}, trimmed)
}

// LiveViewSessionNameFromContext retrieves the optional session_name attached by Bridge.
func LiveViewSessionNameFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(liveViewSessionNameCtxKey{}).(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// TunnelReconnector re-dials the underlying gateway tunnel once and returns any dial error.
type TunnelReconnector func(ctx context.Context) error

// BridgeOptions configures the stdio-to-Streamable-HTTP MCP bridge.
type BridgeOptions struct {
	Client            *http.Client
	BaseURL           string
	QueryString       string
	Sandbox           *FileSandbox
	LiveViewStarter   LiveViewStarter
	OnBrowserActivity func(ctx context.Context)
	TunnelDone        <-chan struct{}
	Reconnector       TunnelReconnector
	// TunnelState returns the ID of the latest tunnel and a channel closed when it drops (nil while
	// there is none). With it the bridge reconnects on its own and keeps resumed browser sessions.
	TunnelState func() (tunnelID string, done <-chan struct{})
	// ConnectInBackground makes Run open the first tunnel itself through Reconnector.
	ConnectInBackground bool
	InitializeWait      time.Duration // Longest wait before `initialize` is answered locally.
	ConnectWait         time.Duration // Longest wait of one call for a connection.
	Version             string
	ReconnectBackoff    []time.Duration
	MaxNamedContexts    int
	Stdin               io.Reader
	Stdout              io.Writer
	Stderr              io.Writer
}

// Bridge translates newline-delimited JSON-RPC on stdin/stdout to remote POST /mcp over yamux,
// handling client-side file upload jailing, download staging, client-local Live View,
// per-context multiplexing for parallel subagents/swarms, transparent auto-reconnect with
// session replay, offline browser_docs caching, and teardown.
type Bridge struct {
	client            *http.Client
	baseURL           string
	queryString       string
	sandbox           *FileSandbox
	liveViewStarter   LiveViewStarter
	onBrowserActivity func(ctx context.Context)
	tunnelDone        <-chan struct{}
	reconnector       TunnelReconnector
	tunnelState       func() (string, <-chan struct{})
	reconnectBackoff  []time.Duration
	maxNamedContexts  int

	connectInBackground bool
	initializeWait      time.Duration
	connectWait         time.Duration
	version             string
	// Both are set once by Run before any line is handled. connWaitCtx ends shortly after stdin closes.
	runCtx      context.Context
	connWaitCtx context.Context

	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer

	mu                 sync.Mutex
	contexts           map[string]*contextSlot
	drainingSlots      map[*contextSlot]struct{}
	initRawLine        []byte
	initializedRawLine []byte
	docsCache          map[string]json.RawMessage
	docsCacheOrder     []string
	localInit          bool // `initialize` was answered by the bridge, not the server.
	servedLocalTools   bool
	pendingCloses      map[string]struct{} // Session IDs whose DELETE has not reached the server yet.

	nextProactiveReconnect time.Time // Guarded by reconnMu.

	reconnMu      sync.Mutex
	reconnWg      sync.WaitGroup
	reconnDone    chan struct{}
	reconnEpoch   uint64
	reconnErr     error
	permErr       error
	tunnelOffline bool

	outMu sync.Mutex
}

// NewBridge creates a new stdio MCP Bridge.
func NewBridge(opts BridgeOptions) (*Bridge, error) {
	if opts.Client == nil {
		return nil, errors.New("mcpbridge requires a non-nil HTTP client")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	backoff := defaultReconnectBackoff
	if len(opts.ReconnectBackoff) > 0 {
		backoff = append([]time.Duration(nil), opts.ReconnectBackoff...)
	}
	maxCtx := opts.MaxNamedContexts
	if maxCtx <= 0 {
		maxCtx = DefaultMaxNamedContexts
	}
	queryString := strings.TrimPrefix(strings.TrimSpace(opts.QueryString), "?")
	defaultSlot := newContextSlot("")
	// A name configured via --session-name / AGBR_SESSION_NAME / .agbr.json belongs to the default context.
	if q, qErr := url.ParseQuery(queryString); qErr == nil {
		name := q.Get("session_name")
		if name == "" {
			name = q.Get("sessionName")
		}
		defaultSlot.setSessionName(name)
	}
	contexts := map[string]*contextSlot{
		"": defaultSlot,
	}
	initializeWait := opts.InitializeWait
	if initializeWait <= 0 {
		initializeWait = DefaultInitializeWait
	}
	connectWait := opts.ConnectWait
	if connectWait <= 0 {
		connectWait = DefaultConnectWait
	}
	return &Bridge{
		connectWait:         connectWait,
		pendingCloses:       make(map[string]struct{}),
		tunnelState:         opts.TunnelState,
		connectInBackground: opts.ConnectInBackground && opts.Reconnector != nil,
		initializeWait:      initializeWait,
		version:             opts.Version,

		client:            opts.Client,
		baseURL:           baseURL,
		queryString:       queryString,
		sandbox:           opts.Sandbox,
		liveViewStarter:   opts.LiveViewStarter,
		onBrowserActivity: opts.OnBrowserActivity,
		tunnelDone:        opts.TunnelDone,
		reconnector:       opts.Reconnector,
		reconnectBackoff:  backoff,
		maxNamedContexts:  maxCtx,
		stdin:             stdin,
		stdout:            stdout,
		stderr:            stderr,
		contexts:          contexts,
		drainingSlots:     make(map[*contextSlot]struct{}),
		docsCache:         make(map[string]json.RawMessage),
	}, nil
}

// SessionID returns the active primary Mcp-Session-Id assigned by the remote server,
// waiting on any in-progress reconnect barrier so callers never observe a stale ID.
func (b *Bridge) SessionID() string {
	_ = b.awaitReconnect(context.Background())
	return b.defaultSlot().getSessionID()
}

func (b *Bridge) hasCachedInit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.initRawLine) > 0
}

func (b *Bridge) getCachedDocs(key string) (json.RawMessage, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, ok := b.docsCache[key]
	if !ok {
		return nil, false
	}
	return append(json.RawMessage(nil), raw...), true
}

func (b *Bridge) putCachedDocs(key string, result json.RawMessage) {
	if key == "" || len(result) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.docsCache[key]; !exists {
		if len(b.docsCacheOrder) >= maxDocsCacheEntries {
			oldest := b.docsCacheOrder[0]
			b.docsCacheOrder = b.docsCacheOrder[1:]
			delete(b.docsCache, oldest)
		}
		b.docsCacheOrder = append(b.docsCacheOrder, key)
	}
	b.docsCache[key] = append(json.RawMessage(nil), result...)
}

func (b *Bridge) waitReconnectBarrier(ctx context.Context) error {
	b.reconnMu.Lock()
	ch := b.reconnDone
	b.reconnMu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *Bridge) isReconnectingOrOffline() bool {
	b.reconnMu.Lock()
	defer b.reconnMu.Unlock()
	return b.reconnDone != nil || b.tunnelOffline
}

func (b *Bridge) isTunnelOffline() bool {
	b.reconnMu.Lock()
	defer b.reconnMu.Unlock()
	return b.tunnelOffline
}

func (b *Bridge) clearTunnelOffline() {
	b.reconnMu.Lock()
	b.tunnelOffline = false
	b.reconnErr = nil
	b.reconnMu.Unlock()
}

func (b *Bridge) currentReconnectEpoch() uint64 {
	b.reconnMu.Lock()
	defer b.reconnMu.Unlock()
	return b.reconnEpoch
}

func (b *Bridge) getPermErr() error {
	b.reconnMu.Lock()
	defer b.reconnMu.Unlock()
	return b.permErr
}

// Run reads JSON-RPC messages from Stdin until EOF, ctx cancellation, or fatal tunnel EOF
// (when Reconnector is nil), routing stateful calls to per-context FIFO workers so distinct
// subagent/swarm contexts execute in parallel while browser_live_view and browser_docs run
// out-of-band. Always sends DELETE /mcp for all active contexts within a 2 s shutdown budget.
func (b *Bridge) Run(ctx context.Context) error {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	oobCtx, cancelOOB := context.WithCancel(runCtx)
	defer cancelOOB()

	connWaitCtx, cancelConnWait := context.WithCancel(runCtx)
	defer cancelConnWait()

	var fatalTunnelDone <-chan struct{}
	if b.tunnelDone != nil && b.reconnector == nil {
		fatalTunnelDone = b.tunnelDone
		go func() {
			select {
			case <-fatalTunnelDone:
				cancelRun()
			case <-runCtx.Done():
			}
		}()
	}

	var serialWg sync.WaitGroup
	var oobWg sync.WaitGroup

	ensureSlotWorker := func(slot *contextSlot) {
		if slot.serialCh != nil {
			return
		}
		b.mu.Lock()
		slot.serialStarted = true
		b.mu.Unlock()
		ch := make(chan []byte, 64)
		slot.serialCh = ch
		serialWg.Add(1)
		go func(s *contextSlot, q <-chan []byte) {
			defer serialWg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				select {
				case <-runCtx.Done():
					return
				case line, ok := <-q:
					if !ok || runCtx.Err() != nil {
						return
					}
					func() {
						defer b.markSerialDone(s)
						b.handleJSONRPCLineForSlot(runCtx, s, line)
					}()
				}
			}
		}(slot, ch)
	}

	defer func() {
		defer time.AfterFunc(eofConnectWait, cancelConnWait).Stop()
		b.mu.Lock()
		for _, slot := range b.contexts {
			slot.cancelActiveWait()
			if slot.serialCh != nil {
				close(slot.serialCh)
				slot.serialCh = nil
			}
		}
		for slot := range b.drainingSlots {
			slot.cancelActiveWait()
		}
		b.mu.Unlock()

		serialWg.Wait()

		oobDone := make(chan struct{})
		go func() {
			oobWg.Wait()
			close(oobDone)
		}()
		if runCtx.Err() == nil {
			select {
			case <-oobDone:
			case <-time.After(oobShutdownGrace):
				cancelOOB()
				<-oobDone
			}
		} else {
			cancelOOB()
			<-oobDone
		}
		cancelRun()
		b.reconnWg.Wait()
		b.closeAllRemoteSessions()
	}()

	b.runCtx = runCtx
	b.connWaitCtx = connWaitCtx
	if b.connectInBackground {
		b.startInitialConnect(runCtx)
	} else {
		b.watchTunnel(runCtx, b.currentReconnectEpoch())
	}

	lineCh := make(chan readLineResult, 1)
	go b.readLines(lineCh)

	for {
		select {
		case <-ctx.Done():
			cancelRun()
			return nil
		case <-fatalTunnelDone:
			cancelRun()
			return nil
		case res, ok := <-lineCh:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				cancelRun()
				return res.err
			}
			line := bytes.TrimSpace(res.line)
			if len(line) == 0 {
				continue
			}
			lineCopy := append([]byte(nil), line...)
			info := inspectDispatchLine(lineCopy)
			if info.contextErr != nil {
				b.writeRPCError(rpcErrorParams{
					ID:      info.id,
					Code:    rpcErrInvalidParams,
					Message: info.contextErr.Error(),
				})
				continue
			}

			switch info.kind {
			case dispatchSync:
				// Run initialize, notifications/initialized, and tools/list synchronously so session state
				// is established before any out-of-band browser_live_view or per-context tool call runs.
				b.handleJSONRPCLineForSlot(runCtx, b.defaultSlot(), lineCopy)
			case dispatchOutOfBand:
				oobWg.Add(1)
				go func(payload []byte) {
					defer oobWg.Done()
					b.handleJSONRPCLineForSlot(oobCtx, nil, payload)
				}(lineCopy)
			case dispatchLiveView:
				if b.liveViewStarter == nil {
					b.writeStructuredToolError(info.id, newLiveViewDisabledError())
					continue
				}
				if info.contextKey != "" && !b.hasCachedInit() {
					b.writeStructuredToolError(info.id, newUninitializedContextError(info.contextKey))
					continue
				}
				// Resolve the target slot synchronously before spawning the OOB goroutine so an
				// immediately following browser_close_context targets this exact slot without racing.
				slot, slotErr := b.acquireLiveViewSlot(info.contextKey)
				if slotErr != nil {
					b.writeStructuredToolError(info.id, slotErr)
					continue
				}
				oobWg.Add(1)
				go func(s *contextSlot, payload []byte) {
					defer oobWg.Done()
					b.handleLiveViewLineForSlot(oobCtx, s, payload, true)
				}(slot, lineCopy)
			case dispatchWaitForRelease:
				var slot *contextSlot
				if info.contextKey == "" {
					slot = b.defaultSlot()
				} else {
					slot = b.lookupSlot(info.contextKey)
				}
				if slot == nil {
					b.writeToolJSONResult(info.id, map[string]any{
						"status":  "idle",
						"active":  false,
						"context": info.contextKey,
						"message": "No active browser session or takeover on this context.",
					})
					continue
				}
				ensureSlotWorker(slot)
				b.markSerialQueued(slot)
				select {
				case slot.serialCh <- lineCopy:
				case <-runCtx.Done():
					return nil
				case <-fatalTunnelDone:
					cancelRun()
					return nil
				}
			case dispatchCloseContext:
				if info.contextKey == "" {
					oobWg.Add(1)
					go func(reqID json.RawMessage) {
						defer oobWg.Done()
						b.handleCloseContextSlot(oobCtx, reqID, "", nil)
					}(info.id)
					continue
				}
				slot := b.detachNamedSlot(info.contextKey)
				if slot != nil {
					// Abort any in-flight browser_wait_for_release blocking this slot's serial queue.
					slot.cancelActiveWait()
				}
				if slot == nil || slot.serialCh == nil {
					oobWg.Add(1)
					go func(reqID json.RawMessage, key string, s *contextSlot) {
						defer oobWg.Done()
						b.handleCloseContextSlot(oobCtx, reqID, key, s)
					}(info.id, info.contextKey, slot)
					continue
				}
				// Queue close behind earlier calls for this context, then close its single-producer queue.
				b.markSerialQueued(slot)
				select {
				case slot.serialCh <- lineCopy:
					close(slot.serialCh)
					slot.serialCh = nil
				case <-runCtx.Done():
					close(slot.serialCh)
					slot.serialCh = nil
					return nil
				case <-fatalTunnelDone:
					close(slot.serialCh)
					slot.serialCh = nil
					cancelRun()
					return nil
				}
			default:
				if info.contextKey != "" && !b.hasCachedInit() {
					b.writeStructuredRPCError(info.id, newUninitializedContextError(info.contextKey))
					continue
				}
				slot, slotErr := b.getOrCreateSlot(info.contextKey)
				if slotErr != nil {
					b.writeStructuredToolError(info.id, slotErr)
					continue
				}
				ensureSlotWorker(slot)
				b.markSerialQueued(slot)
				select {
				case slot.serialCh <- lineCopy:
				case <-runCtx.Done():
					return nil
				case <-fatalTunnelDone:
					cancelRun()
					return nil
				}
			}
		}
	}
}

type dispatchKind int

const (
	dispatchSerial dispatchKind = iota
	dispatchSync
	dispatchOutOfBand
	dispatchLiveView
	dispatchWaitForRelease
	dispatchCloseContext
)

type dispatchInfo struct {
	kind       dispatchKind
	id         json.RawMessage
	contextKey string
	contextErr error
}

func inspectDispatchLine(rawLine []byte) dispatchInfo {
	var env rpcEnvelope
	if json.Unmarshal(rawLine, &env) != nil {
		return dispatchInfo{kind: dispatchSerial}
	}
	if env.Method == "initialize" || env.Method == "notifications/initialized" || env.Method == "tools/list" {
		return dispatchInfo{kind: dispatchSync, id: env.ID}
	}
	if env.Method == "ping" || env.Method == "notifications/cancelled" {
		return dispatchInfo{kind: dispatchOutOfBand, id: env.ID}
	}
	if env.Method == "tools/call" && len(env.Params) > 0 {
		toolName, toolArgs := parseToolCallHead(env.Params)
		if toolName == "browser_docs" {
			return dispatchInfo{kind: dispatchOutOfBand, id: env.ID}
		}
		ctxKey, _, ctxErr := extractContextFromToolArgs(toolArgs)
		if ctxErr != nil {
			return dispatchInfo{id: env.ID, contextErr: ctxErr}
		}
		if toolName == liveViewToolName {
			return dispatchInfo{kind: dispatchLiveView, id: env.ID, contextKey: ctxKey}
		}
		if toolName == waitForReleaseToolName {
			return dispatchInfo{kind: dispatchWaitForRelease, id: env.ID, contextKey: ctxKey}
		}
		if toolName == closeContextToolName {
			return dispatchInfo{kind: dispatchCloseContext, id: env.ID, contextKey: ctxKey}
		}
		return dispatchInfo{kind: dispatchSerial, id: env.ID, contextKey: ctxKey}
	}
	return dispatchInfo{kind: dispatchSerial, id: env.ID}
}

type readLineResult struct {
	line []byte
	err  error
}

func (b *Bridge) readLines(out chan<- readLineResult) {
	defer close(out)
	reader := bufio.NewReaderSize(b.stdin, 64*1024)
	for {
		line, err := readBoundedJSONLine(reader, MaxStdioLineBytes)
		if len(line) > 0 {
			out <- readLineResult{line: line}
		}
		if err != nil {
			out <- readLineResult{err: err}
			return
		}
	}
}

func readBoundedJSONLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if len(chunk) > 0 {
			if buf.Len()+len(chunk) > maxBytes {
				return nil, fmt.Errorf("stdin JSON-RPC line exceeds %d bytes", maxBytes)
			}
			buf.Write(chunk)
		}
		if err != nil {
			return buf.Bytes(), err
		}
		if !isPrefix {
			return buf.Bytes(), nil
		}
	}
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func parseToolCallHead(rawParams json.RawMessage) (string, json.RawMessage) {
	var head struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(rawParams, &head) != nil {
		return "", nil
	}
	return head.Name, head.Arguments
}

func docsCacheKey(rawArgs json.RawMessage) string {
	var args struct {
		Topic string `json:"topic"`
		Query string `json:"query"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	topic := strings.ToLower(strings.TrimSpace(args.Topic))
	if topic == "" {
		topic = "all"
	}
	query := strings.ToLower(strings.TrimSpace(args.Query))
	return topic + "\x00" + query
}

func extractSessionNameArg(rawArgs json.RawMessage) string {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		return ""
	}
	var args struct {
		SessionName    string `json:"session_name"`
		SessionNameAlt string `json:"sessionName"`
	}
	if json.Unmarshal(rawArgs, &args) != nil {
		return ""
	}
	if v := strings.TrimSpace(args.SessionName); v != "" {
		return v
	}
	return strings.TrimSpace(args.SessionNameAlt)
}

func (b *Bridge) handleJSONRPCLineForSlot(ctx context.Context, slot *contextSlot, rawLine []byte) {
	var env rpcEnvelope
	if err := json.Unmarshal(rawLine, &env); err != nil {
		b.writeRPCError(rpcErrorParams{
			ID:           json.RawMessage("null"),
			ForceRespond: true,
			Code:         rpcErrParse,
			Message:      "Parse error: invalid JSON-RPC payload",
		})
		return
	}

	if b.handleStartupLine(ctx, env, rawLine) {
		return
	}

	var toolName string
	var toolArgs json.RawMessage
	var hadContext bool
	if env.Method == "tools/call" && len(env.Params) > 0 {
		toolName, toolArgs = parseToolCallHead(env.Params)
		if toolName == closeContextToolName {
			ctxKey, _, ctxErr := extractContextFromToolArgs(toolArgs)
			if ctxErr != nil {
				b.writeRPCError(rpcErrorParams{ID: env.ID, Code: rpcErrInvalidParams, Message: ctxErr.Error()})
				return
			}
			b.handleCloseContextSlot(ctx, env.ID, ctxKey, slot)
			return
		}
		if toolName == waitForReleaseToolName {
			ctxKey, _, ctxErr := extractContextFromToolArgs(toolArgs)
			if ctxErr != nil {
				b.writeRPCError(rpcErrorParams{ID: env.ID, Code: rpcErrInvalidParams, Message: ctxErr.Error()})
				return
			}
			if slot == nil {
				slot = b.lookupSlot(ctxKey)
			}
			b.handleWaitForReleaseTool(ctx, slot, env.ID, env.Params)
			return
		}
		if b.maybeHandleLiveViewTool(ctx, env.ID, env.Params, slot, false) {
			return
		}
		ctxKey, hasCtx, ctxErr := extractContextFromToolArgs(toolArgs)
		if ctxErr != nil {
			b.writeRPCError(rpcErrorParams{ID: env.ID, Code: rpcErrInvalidParams, Message: ctxErr.Error()})
			return
		}
		hadContext = hasCtx
		if slot == nil && toolName != "browser_docs" {
			if ctxKey != "" && !b.hasCachedInit() {
				b.writeStructuredRPCError(env.ID, newUninitializedContextError(ctxKey))
				return
			}
			resolved, slotErr := b.getOrCreateSlot(ctxKey)
			if slotErr != nil {
				b.writeStructuredToolError(env.ID, slotErr)
				return
			}
			slot = resolved
		}
	}
	if slot == nil {
		slot = b.defaultSlot()
	}

	if env.Method == "tools/call" && toolName != "browser_docs" {
		label, explicit := "", false
		if toolName == "browser_execute" {
			label = extractSessionNameArg(toolArgs)
			explicit = label != ""
		}
		if label == "" {
			label = slot.getSessionName()
		}
		if claimErr := b.claimSessionName(slot, label, explicit); claimErr != nil {
			b.writeRPCError(rpcErrorParams{ID: env.ID, Code: rpcErrInvalidParams, Message: claimErr.Error()})
			return
		}
	}

	isDocs := env.Method == "tools/call" && toolName == "browser_docs"
	var dKey string
	if isDocs {
		dKey = docsCacheKey(toolArgs)
		// Serve cached browser_docs results immediately while offline or reconnecting.
		if b.isReconnectingOrOffline() {
			if cached, ok := b.getCachedDocs(dKey); ok {
				b.writeCachedResult(env.ID, cached)
				return
			}
		}
	}

	// Gate all non-cached upstream calls behind any in-flight reconnect barrier.
	if err := b.awaitReconnect(ctx); err != nil {
		if ctx.Err() == nil {
			b.writeStructuredRPCError(env.ID, err)
		}
		return
	}

	if permErr := b.getPermErr(); permErr != nil {
		b.writeStructuredRPCError(env.ID, permErr)
		return
	}

	isIdempotent := env.Method == "initialize" || env.Method == "notifications/initialized" || env.Method == "tools/list" || isDocs
	isBrowserCall := env.Method == "tools/call" && !isDocs && toolName != liveViewToolName && toolName != closeContextToolName
	if isBrowserCall && b.onBrowserActivity != nil {
		b.onBrowserActivity(ctx)
	}
	wasBrowserTouched := slot.isBrowserTouched()
	sidBefore := slot.getSessionID()
	epochBefore := b.currentReconnectEpoch()

	// Flag the first browser call that lands on the default context only because `context` was omitted
	// while named contexts are open: that browser shows up as an extra Live View session.
	var defaultNotice string
	if isBrowserCall && slot.key == "" && !wasBrowserTouched {
		if _, explicitCtx, _ := extractContextFromToolArgs(toolArgs); !explicitCtx {
			if named := b.openNamedContextKeys(); len(named) > 0 {
				defaultNotice = defaultContextNotice(named)
			}
		}
	}

	// If a previous idempotent call (e.g. tools/list or browser_docs) reconnected and wiped a touched
	// browser session, notify the next browser tool call once instead of silently running on blank state.
	if isBrowserCall && slot.consumeResetNotice() {
		b.writeStructuredRPCError(env.ID, newReconnectedFreshSessionError())
		return
	}

	// If a previous reconnect attempt left the bridge offline (e.g. backoff exhausted or replay failed
	// after dialing), proactively reconnect and replay initialize before uploading or posting /mcp so
	// the bridge never gets wedged with an empty sessionID.
	if b.isTunnelOffline() && b.reconnector != nil && b.hasCachedInit() && env.Method != "initialize" {
		if reconnErr := b.reconnectAndReplay(ctx, epochBefore); reconnErr != nil {
			if ctx.Err() != nil {
				return
			}
			if isDocs {
				if cached, ok := b.getCachedDocs(dKey); ok {
					b.writeCachedResult(env.ID, cached)
					return
				}
			}
			b.writeStructuredRPCError(env.ID, reconnErr)
			return
		}
		if isBrowserCall && wasBrowserTouched && !slot.keptSession(sidBefore) {
			slot.clearResetNotice()
			b.writeStructuredRPCError(env.ID, newReconnectedFreshSessionError())
			return
		}
		epochBefore = b.currentReconnectEpoch()
		wasBrowserTouched = slot.isBrowserTouched()
	}

	// Lazily initialize a dedicated remote Mcp-Session-Id for named subagent/swarm contexts
	// or a TTL-expired default session (once initial MCP initialize has been cached).
	if env.Method != "initialize" && slot.getSessionID() == "" && ((isBrowserCall && slot.key != "") || (slot.key == "" && b.hasCachedInit())) {
		if _, initErr := b.ensureSlotSession(ctx, slot); initErr != nil {
			if ctx.Err() != nil {
				return
			}
			b.writeStructuredRPCError(env.ID, initErr)
			return
		}
	}

	payload := rawLine
	if hadContext {
		stripped, stripErr := stripContextFromToolCall(payload)
		if stripErr != nil {
			b.writeRPCError(rpcErrorParams{ID: env.ID, Code: rpcErrInvalidParams, Message: stripErr.Error()})
			return
		}
		payload = stripped
	}

	wroteUpload := false
	sidBefore = slot.getSessionID()
	if env.Method == "tools/call" && toolName == "browser_file_upload" {
		rewritten, didWriteUpload, uploadErr := b.maybeInterceptFileUpload(ctx, slot, payload, env.Params)
		wroteUpload = didWriteUpload
		if uploadErr != nil {
			if ctx.Err() != nil {
				return
			}
			if !protocol.IsCode(uploadErr, protocol.CodeTunnelClosed) {
				if protocol.IsCode(uploadErr, protocol.CodeSessionNotFound) {
					slot.resetExpiredSession()
				}
				b.writeStructuredToolError(env.ID, uploadErr)
				return
			}
			if b.reconnector == nil {
				b.writeStructuredRPCError(env.ID, uploadErr)
				return
			}
			if reconnErr := b.reconnectAndReplay(ctx, epochBefore); reconnErr != nil {
				if ctx.Err() != nil {
					return
				}
				b.writeStructuredRPCError(env.ID, reconnErr)
				return
			}
			if (wasBrowserTouched || wroteUpload) && !slot.keptSession(sidBefore) {
				slot.clearResetNotice()
				b.writeStructuredRPCError(env.ID, newReconnectedFreshSessionError())
				return
			}
			if slot.key != "" || (slot.getSessionID() == "" && b.hasCachedInit()) {
				if _, initErr := b.ensureSlotSession(ctx, slot); initErr != nil {
					if ctx.Err() != nil {
						return
					}
					b.writeStructuredRPCError(env.ID, initErr)
					return
				}
			}
			epochBefore = b.currentReconnectEpoch()
			rewritten, didWriteUpload, uploadErr = b.maybeInterceptFileUpload(ctx, slot, payload, env.Params)
			wroteUpload = didWriteUpload
			if uploadErr != nil {
				if ctx.Err() != nil {
					return
				}
				if protocol.IsCode(uploadErr, protocol.CodeTunnelClosed) {
					b.writeStructuredRPCError(env.ID, uploadErr)
				} else {
					if protocol.IsCode(uploadErr, protocol.CodeSessionNotFound) {
						slot.resetExpiredSession()
					}
					b.writeStructuredToolError(env.ID, uploadErr)
				}
				return
			}
		}
		payload = rewritten
	}

	var resp *http.Response
	var respBody []byte
	var usedSID string
	for attempt := 0; attempt < 2; attempt++ {
		sid := slot.getSessionID()
		if env.Method == "initialize" {
			sid = ""
		} else if sid == "" && ((isBrowserCall && slot.key != "") || (slot.key == "" && b.hasCachedInit())) {
			ensuredSID, initErr := b.ensureSlotSession(ctx, slot)
			if initErr != nil {
				if ctx.Err() != nil {
					return
				}
				b.writeStructuredRPCError(env.ID, initErr)
				return
			}
			sid = ensuredSID
		}
		usedSID = sid

		var mayHaveRun bool
		var err error
		resp, mayHaveRun, err = b.doMCPPost(ctx, payload, sid)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isDocs {
				if cached, ok := b.getCachedDocs(dKey); ok {
					b.writeCachedResult(env.ID, cached)
					return
				}
			}
			if attempt > 0 || b.reconnector == nil {
				msg := "MCP request failed over tunnel"
				if attempt > 0 {
					msg = "MCP request failed after tunnel reconnect"
				}
				b.writeLostConnectionError(env.ID, wrapTunnelClosedErr(msg, err), isBrowserCall && mayHaveRun)
				return
			}
			reconnErr := b.reconnectAndReplay(ctx, epochBefore)
			if reconnErr != nil {
				if isDocs {
					if cached, ok := b.getCachedDocs(dKey); ok {
						b.writeCachedResult(env.ID, cached)
						return
					}
				}
				b.writeLostConnectionError(env.ID, reconnErr, isBrowserCall && mayHaveRun)
				return
			}
			if isBrowserCall && slot.keptSession(usedSID) {
				if mayHaveRun {
					b.writeStructuredRPCError(env.ID, newReconnectedSameSessionError())
					return
				}
				// The server never received the call, so sending it once more cannot repeat anything.
			} else if isBrowserCall && mayHaveRun {
				slot.clearResetNotice()
				b.writeStructuredRPCError(env.ID, newInterruptedFreshSessionError())
				return
			} else if isBrowserCall && (wasBrowserTouched || wroteUpload) {
				slot.clearResetNotice()
				b.writeStructuredRPCError(env.ID, newReconnectedFreshSessionError())
				return
			}
			epochBefore = b.currentReconnectEpoch()
			continue
		}

		// JSON-RPC notifications return 202 Accepted with no stdout output.
		if resp.StatusCode == http.StatusAccepted {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			b.commitMCPSuccessState(slot, env.Method, isBrowserCall, rawLine, resp.Header.Get(protocol.HeaderMcpSessionID))
			return
		}

		respBody, err = io.ReadAll(io.LimitReader(resp.Body, MaxMCPResponseBytes+1))
		_ = resp.Body.Close()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isDocs {
				if cached, ok := b.getCachedDocs(dKey); ok {
					b.writeCachedResult(env.ID, cached)
					return
				}
			}
			if attempt > 0 || b.reconnector == nil {
				b.writeLostConnectionError(env.ID, wrapTunnelClosedErr("Failed reading MCP response over tunnel", err), isBrowserCall)
				return
			}
			reconnErr := b.reconnectAndReplay(ctx, epochBefore)
			if reconnErr != nil {
				if isDocs {
					if cached, ok := b.getCachedDocs(dKey); ok {
						b.writeCachedResult(env.ID, cached)
						return
					}
				}
				b.writeLostConnectionError(env.ID, reconnErr, isBrowserCall)
				return
			}
			if isBrowserCall && slot.keptSession(usedSID) {
				b.writeStructuredRPCError(env.ID, newReconnectedSameSessionError())
				return
			}
			if isBrowserCall {
				slot.clearResetNotice()
				b.writeStructuredRPCError(env.ID, newInterruptedFreshSessionError())
				return
			}
			if !isIdempotent {
				b.writeStructuredRPCError(env.ID, wrapTunnelClosedErr("Failed reading MCP response over tunnel", err))
				return
			}
			epochBefore = b.currentReconnectEpoch()
			continue
		}
		break
	}

	if len(respBody) > MaxMCPResponseBytes {
		b.writeStructuredRPCError(env.ID, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeResponseTooLarge,
			Message:     "MCP response exceeded 10 MiB ceiling",
			Remediation: "Reduce screenshot/snapshot payload size or save to a file",
		}))
		return
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		b.commitMCPSuccessState(slot, env.Method, isBrowserCall, rawLine, resp.Header.Get(protocol.HeaderMcpSessionID))
	} else if resp.StatusCode == http.StatusNotFound && bytes.Contains(respBody, []byte(protocol.CodeSessionNotFound)) {
		// Clear expired session state (both default and named contexts) so the next retry lazily provisions a fresh session cleanly.
		slot.resetExpiredSession()
	}

	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 {
		if isNotificationID(env.ID) {
			return
		}
		b.writeRPCError(rpcErrorParams{
			ID:      env.ID,
			Code:    rpcErrInternal,
			Message: fmt.Sprintf("Empty response from server (HTTP %d)", resp.StatusCode),
		})
		return
	}

	// Pull any newly staged downloads referenced in X-AGBR-Downloads and cache them per context.
	dlSID := strings.TrimSpace(resp.Header.Get(protocol.HeaderMcpSessionID))
	if dlSID == "" {
		dlSID = usedSID
	}
	if dlSID == "" {
		dlSID = slot.getSessionID()
	}
	if dlHeader := strings.TrimSpace(resp.Header.Get(protocol.HeaderDownloads)); dlHeader != "" && b.sandbox != nil && dlSID != "" {
		if rewrites := b.pullStagedDownloads(ctx, dlSID, dlHeader); len(rewrites) > 0 {
			slot.recordDownloadedPaths(rewrites)
		}
	}

	// Rewrite remote paths scoped to this context (fixes multi-turn browser.downloads() without cross-subagent bleed).
	if env.Method == "tools/call" && resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		if rewrites := slot.snapshotDownloadedPaths(); len(rewrites) > 0 {
			trimmed = rewriteContentRemotePaths(trimmed, rewrites)
		}
	}

	// Cache browser_docs result payload only (never raw envelope with stale id).
	if isDocs && resp.StatusCode == http.StatusOK {
		if resPayload, ok := extractCacheableResult(trimmed); ok {
			b.putCachedDocs(dKey, resPayload)
		}
	}

	// Advertise per-context `context` schema parameter, `browser_close_context`, and client-local `browser_live_view`.
	if env.Method == "tools/list" && resp.StatusCode == http.StatusOK {
		trimmed = enrichToolsList(trimmed, b.liveViewStarter != nil)
	}

	if defaultNotice != "" && looksLikeJSONRPC(trimmed) && resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		trimmed = appendToolResultNotice(trimmed, defaultNotice)
	}
	b.writeUpstreamResponse(env.ID, resp.StatusCode, trimmed)
}

// writeUpstreamResponse forwards valid JSON-RPC responses directly and wraps plain StructuredErrors into JSON-RPC errors.
func (b *Bridge) writeUpstreamResponse(id json.RawMessage, status int, body []byte) {
	if looksLikeJSONRPC(body) {
		b.writeRawLine(body)
		return
	}
	var se protocol.StructuredError
	if json.Unmarshal(body, &se) == nil && se.Code != "" {
		b.writeStructuredRPCError(id, &se)
		return
	}
	b.writeRPCError(rpcErrorParams{
		ID:      id,
		Code:    rpcErrServer,
		Message: fmt.Sprintf("Server HTTP %d: %s", status, string(body)),
	})
}

func (b *Bridge) commitMCPSuccessState(slot *contextSlot, method string, isBrowserCall bool, rawLine []byte, rawSID string) {
	newSID := strings.TrimSpace(rawSID)
	switch method {
	case "initialize":
		b.mu.Lock()
		b.initRawLine = append([]byte(nil), rawLine...)
		b.mu.Unlock()
		slot.mu.Lock()
		if newSID != "" {
			slot.sessionID = newSID
		}
		slot.browserTouched = false
		slot.resetNoticePending = false
		slot.downloadedPaths = make(map[string]string)
		slot.mu.Unlock()
		b.clearTunnelOffline()
	case "notifications/initialized":
		b.mu.Lock()
		b.initializedRawLine = append([]byte(nil), rawLine...)
		b.mu.Unlock()
		if newSID != "" {
			slot.setSessionID(newSID)
		}
	default:
		slot.mu.Lock()
		if newSID != "" {
			slot.sessionID = newSID
		}
		if isBrowserCall {
			slot.browserTouched = true
		}
		slot.mu.Unlock()
	}
}

func (b *Bridge) mcpEndpoint() string {
	ep := b.baseURL + "/mcp"
	if b.queryString != "" {
		ep += "?" + b.queryString
	}
	return ep
}

func (b *Bridge) doMCPPost(ctx context.Context, payload []byte, sessionID string) (*http.Response, bool, error) {
	return b.doMCPPostURL(ctx, b.mcpEndpoint(), payload, sessionID)
}

// doMCPPostURL also reports whether the server may have received the request, even when it returns an error.
func (b *Bridge) doMCPPostURL(ctx context.Context, endpoint string, payload []byte, sessionID string) (*http.Response, bool, error) {
	var tunnelWasOpen, mayHaveArrived atomic.Bool
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { tunnelWasOpen.Store(b.isTunnelOpen()) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			// On a slow or closing tunnel yamux fails a write whose data it may still deliver.
			if info.Err == nil || tunnelWasOpen.Load() {
				mayHaveArrived.Store(true)
			}
		},
	})
	req, err := http.NewRequestWithContext(traceCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, false, err
	}
	// Without GetBody net/http cannot send the call a second time on its own after such a failed write.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set(protocol.HeaderMcpSessionID, sessionID)
	}
	resp, err := b.client.Do(req)
	return resp, mayHaveArrived.Load(), err
}

// reconnectAndReplay makes sure a reconnect newer than seenEpoch is running and waits for it, at most
// connectWait. The reconnect itself goes on after the wait ends.
func (b *Bridge) reconnectAndReplay(ctx context.Context, seenEpoch uint64) error {
	leaderCtx := b.runCtx
	if leaderCtx == nil {
		leaderCtx = ctx
	}
	b.reconnMu.Lock()
	if b.permErr != nil {
		err := b.permErr
		b.reconnMu.Unlock()
		return err
	}
	if b.reconnEpoch > seenEpoch && !b.tunnelOffline {
		b.reconnMu.Unlock()
		return nil
	}
	ch := b.reconnDone
	if ch == nil {
		ch = make(chan struct{})
		b.reconnDone = ch
		b.tunnelOffline = true
		b.reconnErr = nil
		b.reconnWg.Add(1)
		go func() {
			defer b.reconnWg.Done()
			b.runReconnectLeader(leaderCtx, ch, b.reconnectBackoff)
		}()
	}
	b.reconnMu.Unlock()

	if err := b.awaitDone(ctx, ch); err != nil {
		return err
	}

	b.reconnMu.Lock()
	defer b.reconnMu.Unlock()
	if b.permErr != nil {
		return b.permErr
	}
	if b.reconnEpoch > seenEpoch && !b.tunnelOffline {
		return nil
	}
	if b.reconnErr != nil {
		return b.reconnErr
	}
	return wrapTunnelClosedErr("Tunnel reconnect failed", errors.New("disconnected"))
}

func (b *Bridge) runReconnectLeader(ctx context.Context, ch chan struct{}, delays []time.Duration) {
	var finalErr error
	var isPerm bool
	previousTunnel := b.latestTunnelID()
	startedAt := time.Now()

	for attempt := 0; ; attempt++ {
		delay, ok := b.reconnectDelay(delays, attempt, startedAt)
		if !ok {
			break
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
			if ctx.Err() != nil {
				finalErr = ctx.Err()
				break
			}
		}
		resumed := false
		err := b.reconnector(ctx)
		if err == nil {
			resumed = previousTunnel != "" && b.latestTunnelID() == previousTunnel
			err = b.restoreSessionsAfterReconnect(ctx, resumed)
		}
		if err == nil {
			switch {
			case resumed:
				fmt.Fprintf(b.stderr, "[agbr mcp] tunnel resumed with its browser sessions\n")
			case previousTunnel == "" && b.connectInBackground:
				fmt.Fprintf(b.stderr, "[agbr mcp] connected\n")
			default:
				fmt.Fprintf(b.stderr, "[agbr mcp] tunnel reconnected with fresh MCP session\n")
			}
			b.reconnMu.Lock()
			b.reconnEpoch++
			epoch := b.reconnEpoch
			b.tunnelOffline = false
			b.reconnErr = nil
			b.reconnDone = nil
			close(ch)
			b.reconnMu.Unlock()
			b.watchTunnel(b.runCtx, epoch)
			b.announceRemoteTools()
			b.flushPendingCloses(ctx)
			return
		}
		if ctx.Err() != nil {
			finalErr = ctx.Err()
			break
		}
		if protocol.IsPermanentTunnelError(err) {
			// An SSH refusal can be repaired while this process runs, so the next call may try again.
			isPerm = !protocol.IsSSHSetupError(err)
			finalErr = err
			fmt.Fprintf(b.stderr, "[agbr mcp] permanent tunnel error (not retrying): %v\n", err)
			break
		}
		finalErr = err
		b.reconnMu.Lock()
		b.reconnErr = err // Reported to calls that stop waiting before the reconnect ends.
		b.reconnMu.Unlock()
		if attempt < len(delays) {
			fmt.Fprintf(b.stderr, "[agbr mcp] connection attempt %d/%d failed: %v\n", attempt+1, len(delays), err)
		}
		if attempt == len(delays)-1 && b.tunnelState != nil {
			fmt.Fprintf(b.stderr, "[agbr mcp] still trying in the background for up to %s\n", backgroundReconnectWindow)
		}
	}

	if finalErr == nil {
		finalErr = wrapTunnelClosedErr("Tunnel reconnect exhausted", errors.New("max retries reached"))
	} else if !errors.Is(finalErr, context.Canceled) && !errors.Is(finalErr, context.DeadlineExceeded) {
		var se *protocol.StructuredError
		if !errors.As(finalErr, &se) {
			finalErr = wrapTunnelClosedErr("Tunnel reconnect failed", finalErr)
		}
	}

	b.reconnMu.Lock()
	if isPerm {
		b.permErr = finalErr
	}
	b.reconnErr = finalErr
	b.reconnDone = nil
	close(ch)
	b.reconnMu.Unlock()
}

func (b *Bridge) latestTunnelID() string {
	if b.tunnelState == nil {
		return ""
	}
	id, _ := b.tunnelState()
	return id
}

// restoreSessionsAfterReconnect keeps the browser sessions of a resumed tunnel and opens a new default
// session when the old one is gone.
func (b *Bridge) restoreSessionsAfterReconnect(ctx context.Context, resumed bool) error {
	b.mu.Lock()
	initRaw := append([]byte(nil), b.initRawLine...)
	initializedRaw := append([]byte(nil), b.initializedRawLine...)
	allSlots := make([]*contextSlot, 0, len(b.contexts)+len(b.drainingSlots))
	for _, s := range b.contexts {
		allSlots = append(allSlots, s)
	}
	for s := range b.drainingSlots {
		allSlots = append(allSlots, s)
	}
	defSlot := b.contexts[""]
	b.mu.Unlock()

	if resumed {
		if err := b.keepResumedSessions(ctx, allSlots); err != nil {
			return err
		}
	} else {
		for _, s := range allSlots {
			s.resetForReconnect()
		}
	}
	defName := defSlot.getSessionName()

	if len(initRaw) == 0 || defSlot.getSessionID() != "" {
		return nil
	}

	resp, _, err := b.doMCPPost(ctx, initRaw, "")
	if err != nil {
		return wrapTunnelClosedErr("Failed replaying initialize after reconnect", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxMCPResponseBytes))
	_ = resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return wrapTunnelClosedErr(
			fmt.Sprintf("initialize replay returned HTTP %d", resp.StatusCode),
			errors.New("replay rejected"),
		)
	}
	newSID := strings.TrimSpace(resp.Header.Get(protocol.HeaderMcpSessionID))
	if newSID == "" {
		return wrapTunnelClosedErr("initialize replay returned empty Mcp-Session-Id", errors.New("missing session id"))
	}
	defSlot.setSessionID(newSID)

	if len(initializedRaw) > 0 {
		notifResp, _, notifErr := b.doMCPPost(ctx, initializedRaw, newSID)
		if notifErr != nil {
			return wrapTunnelClosedErr("Failed replaying notifications/initialized after reconnect", notifErr)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(notifResp.Body, 4096))
		_ = notifResp.Body.Close()
	}

	if defName != "" {
		if err := b.renameRemoteSession(ctx, newSID, defName); err != nil {
			fmt.Fprintf(b.stderr, "[mcpbridge] warning: re-applying session name after reconnect failed: %v\n", err)
		}
	}
	return nil
}

func wrapTunnelClosedErr(prefix string, cause error) *protocol.StructuredError {
	var se *protocol.StructuredError
	if errors.As(cause, &se) {
		return se
	}
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerTransport,
		Code:        protocol.CodeTunnelClosed,
		Message:     fmt.Sprintf("%s: %v", prefix, cause),
		Remediation: "Verify tunnel connectivity via agbr doctor",
	})
}

func newReconnectedFreshSessionError() *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerTransport,
		Code:        protocol.CodeTunnelClosed,
		Message:     "Tunnel dropped and automatically reconnected with a fresh browser session (tabs, cookies, and staged uploads were reset)",
		Remediation: "Re-navigate to your target URL and retry the operation on the fresh session",
	})
}

const mayHaveRunText = "the interrupted call may have run fully or in part"

// newInterruptedFreshSessionError is the fresh-session notice for a call that was already on its way.
func newInterruptedFreshSessionError() *protocol.StructuredError {
	fresh := newReconnectedFreshSessionError()
	fresh.Message += "; " + mayHaveRunText
	fresh.Remediation = "Re-navigate to your target URL and check what the interrupted step already changed before repeating it"
	return fresh
}

// writeLostConnectionError reports a call that failed because there is no connection. mayHaveRun is false
// when the call certainly never left this machine.
func (b *Bridge) writeLostConnectionError(id json.RawMessage, cause error, mayHaveRun bool) {
	if !mayHaveRun {
		b.writeStructuredRPCError(id, cause)
		return
	}
	se := wrapTunnelClosedErr("Connection lost", cause)
	b.writeStructuredRPCError(id, protocol.NewError(protocol.ErrorParams{
		Layer:       se.Layer,
		Code:        se.Code,
		Message:     se.Message + ". The connection was lost during this call: " + mayHaveRunText,
		Remediation: strings.TrimSpace("Once calls work again, check the current page before repeating the step. " + se.Remediation),
	}))
}

func extractCacheableResult(raw []byte) (json.RawMessage, bool) {
	var parsed struct {
		JSONRPC string          `json:"jsonrpc"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &parsed) != nil || parsed.JSONRPC != "2.0" {
		return nil, false
	}
	if len(bytes.TrimSpace(parsed.Error)) > 0 || len(bytes.TrimSpace(parsed.Result)) == 0 {
		return nil, false
	}
	var errCheck struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(parsed.Result, &errCheck) == nil && errCheck.IsError {
		return nil, false
	}
	return parsed.Result, true
}

func (b *Bridge) writeCachedResult(id json.RawMessage, result json.RawMessage) {
	if isNotificationID(id) {
		return
	}
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b.writeRawLine(raw)
}

func (b *Bridge) maybeInterceptFileUpload(ctx context.Context, slot *contextSlot, rawLine []byte, rawParams json.RawMessage) ([]byte, bool, error) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return rawLine, false, nil
	}
	if params.Name != "browser_file_upload" {
		return rawLine, false, nil
	}
	rawPaths, ok := params.Arguments["paths"]
	if !ok || rawPaths == nil {
		return rawLine, false, nil
	}
	pathSlice, ok := rawPaths.([]any)
	if !ok || len(pathSlice) == 0 {
		// Empty paths: [] intentionally clears the Playwright file chooser; pass through untouched.
		return rawLine, false, nil
	}
	if b.sandbox == nil {
		return nil, false, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadDisabledUnsafeRoot,
			Message:     "File upload sandbox is not configured",
			Remediation: "Launch agbr mcp with --upload-dir <project-dir>",
		})
	}
	sid := slot.getSessionID()
	if sid == "" {
		return nil, false, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     "Cannot upload file before MCP initialize establishes a session",
			Remediation: "Call MCP initialize before browser_file_upload",
		})
	}

	type stagedLocalFile struct {
		file     *os.File
		baseName string
		size     int64
	}
	openedFiles := make([]stagedLocalFile, 0, len(pathSlice))
	defer func() {
		for _, sf := range openedFiles {
			_ = sf.file.Close()
		}
	}()
	// Validate and open every local file BEFORE uploading any of them so an invalid 2nd file
	// never leaks session staging quota on the server.
	for _, item := range pathSlice {
		pStr, ok := item.(string)
		if !ok {
			return nil, false, fmt.Errorf("browser_file_upload paths must be strings")
		}
		f, baseName, size, err := b.sandbox.OpenUploadFile(pStr)
		if err != nil {
			return nil, false, err
		}
		openedFiles = append(openedFiles, stagedLocalFile{file: f, baseName: baseName, size: size})
	}

	rewrittenPaths := make([]string, 0, len(openedFiles))
	wroteAny := false
	for _, sf := range openedFiles {
		remotePath, wrote, err := b.uploadOpenedFile(ctx, sid, sf.file, sf.baseName, sf.size)
		if wrote {
			wroteAny = true
		}
		if err != nil {
			return nil, wroteAny, err
		}
		rewrittenPaths = append(rewrittenPaths, remotePath)
	}

	var fullMsg map[string]any
	if err := json.Unmarshal(rawLine, &fullMsg); err != nil {
		return nil, wroteAny, err
	}
	paramsMap, ok := fullMsg["params"].(map[string]any)
	if !ok {
		return nil, wroteAny, errors.New("malformed tools/call params object")
	}
	argsMap, ok := paramsMap["arguments"].(map[string]any)
	if !ok {
		return nil, wroteAny, errors.New("malformed browser_file_upload arguments object")
	}
	argsMap["paths"] = rewrittenPaths
	encoded, err := json.Marshal(fullMsg)
	return encoded, wroteAny, err
}

func encodeUploadFilenameHeader(baseName string) string {
	for i := 0; i < len(baseName); i++ {
		c := baseName[i]
		if c < 0x20 || c >= 0x7f {
			return "UTF-8''" + url.PathEscape(baseName)
		}
	}
	if strings.HasPrefix(strings.ToLower(baseName), "utf-8''") {
		return "UTF-8''" + url.PathEscape(baseName)
	}
	return baseName
}

func (b *Bridge) uploadOpenedFile(ctx context.Context, sessionID string, f *os.File, baseName string, size int64) (string, bool, error) {
	var wroteReq atomic.Bool
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				wroteReq.Store(true)
			}
		},
	})
	endpoint := fmt.Sprintf("%s/sessions/%s/files", b.baseURL, url.PathEscape(sessionID))
	req, err := http.NewRequestWithContext(traceCtx, http.MethodPost, endpoint, f)
	if err != nil {
		return "", false, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(protocol.HeaderFilename, encodeUploadFilenameHeader(baseName))

	resp, err := b.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", wroteReq.Load(), err
		}
		return "", wroteReq.Load(), wrapTunnelClosedErr(fmt.Sprintf("upload %s failed over tunnel", baseName), err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		if ctx.Err() != nil {
			return "", true, readErr
		}
		return "", true, wrapTunnelClosedErr(fmt.Sprintf("read upload response for %s", baseName), readErr)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var se protocol.StructuredError
		if json.Unmarshal(body, &se) == nil && se.Code != "" {
			return "", true, &se
		}
		return "", true, fmt.Errorf("upload %s rejected with HTTP %d: %s", baseName, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var entry protocol.FileStageEntry
	if err := json.Unmarshal(body, &entry); err != nil || entry.RemotePath == "" {
		return "", true, fmt.Errorf("invalid upload response for %s", baseName)
	}
	return entry.RemotePath, true, nil
}

func (b *Bridge) pullStagedDownloads(ctx context.Context, sid string, encodedHeader string) map[string]string {
	rawJSON, err := base64.StdEncoding.DecodeString(encodedHeader)
	if err != nil {
		rawJSON, err = base64.RawStdEncoding.DecodeString(encodedHeader)
		if err != nil {
			fmt.Fprintf(b.stderr, "[mcpbridge] warning: invalid X-AGBR-Downloads header: %v\n", err)
			return nil
		}
	}
	var entries []protocol.FileStageEntry
	if err := json.Unmarshal(rawJSON, &entries); err != nil {
		fmt.Fprintf(b.stderr, "[mcpbridge] warning: decode X-AGBR-Downloads: %v\n", err)
		return nil
	}
	if sid == "" {
		return nil
	}

	rewrites := make(map[string]string, len(entries))
	for _, entry := range entries {
		endpoint := fmt.Sprintf("%s/sessions/%s/files/%s", b.baseURL, url.PathEscape(sid), url.PathEscape(entry.Name))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := b.client.Do(req)
		if err != nil {
			fmt.Fprintf(b.stderr, "[mcpbridge] warning: fetch download %s: %v\n", entry.Name, err)
			continue
		}
		if resp.StatusCode == http.StatusOK {
			h := sha256.New()
			counter := &byteCountWriter{w: h}
			localPath, saveErr := b.sandbox.SaveDownload(entry.Name, io.TeeReader(resp.Body, counter))
			if saveErr != nil {
				fmt.Fprintf(b.stderr, "[mcpbridge] warning: save download %s: %v\n", entry.Name, saveErr)
			} else if entry.SizeBytes > 0 && counter.n != entry.SizeBytes {
				_ = os.Remove(localPath)
				fmt.Fprintf(b.stderr, "[mcpbridge] warning: download %s size mismatch (got %d, expected %d)\n", entry.Name, counter.n, entry.SizeBytes)
			} else if entry.SHA256 != "" && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), entry.SHA256) {
				_ = os.Remove(localPath)
				fmt.Fprintf(b.stderr, "[mcpbridge] warning: download %s SHA-256 checksum mismatch\n", entry.Name)
			} else if entry.RemotePath != "" {
				rewrites[entry.RemotePath] = localPath
			}
		} else {
			fmt.Fprintf(b.stderr, "[mcpbridge] warning: fetch download %s returned HTTP %d\n", entry.Name, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	return rewrites
}

type byteCountWriter struct {
	w io.Writer
	n int64
}

func (c *byteCountWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type pathRewritePair struct {
	remote string
	local  string
}

func sortedRewritePairs(rewrites map[string]string) []pathRewritePair {
	pairs := make([]pathRewritePair, 0, len(rewrites))
	for r, l := range rewrites {
		if r == "" {
			continue
		}
		pairs = append(pairs, pathRewritePair{remote: r, local: l})
	}
	// Longest remote path first prevents prefix collisions (e.g. report.csv vs report.csv.gz).
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].remote) != len(pairs[j].remote) {
			return len(pairs[i].remote) > len(pairs[j].remote)
		}
		return pairs[i].remote < pairs[j].remote
	})
	return pairs
}

func rewriteContentRemotePaths(respBytes []byte, rewrites map[string]string) []byte {
	pairs := sortedRewritePairs(rewrites)
	if len(pairs) == 0 {
		return respBytes
	}
	var payload map[string]any
	if err := json.Unmarshal(respBytes, &payload); err != nil {
		return respBytes
	}
	resultObj, ok := payload["result"].(map[string]any)
	if !ok {
		return respBytes
	}
	contentArr, ok := resultObj["content"].([]any)
	if !ok {
		return respBytes
	}
	changed := false
	for _, item := range contentArr {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		text, ok := entry["text"].(string)
		if !ok {
			continue
		}
		updated := rewriteTextValue(text, pairs)
		if updated != text {
			entry["text"] = updated
			changed = true
		}
	}
	if !changed {
		return respBytes
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return respBytes
	}
	return out
}

// rewriteTextValue rewrites remote paths inside structured JSON text safely (preserving valid JSON
// escaping for Windows backslashes) and falls back to plain replacement for markdown text.
func rewriteTextValue(text string, pairs []pathRewritePair) string {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var parsed any
		if err := json.Unmarshal([]byte(text), &parsed); err == nil {
			if rewritten, changed := rewriteJSONLeaves(parsed, pairs); changed {
				if encoded, marshalErr := json.Marshal(rewritten); marshalErr == nil {
					return string(encoded)
				}
			}
			return text
		}
	}
	updated, _ := rewriteStringLeaf(text, pairs)
	return updated
}

func rewriteStringLeaf(s string, pairs []pathRewritePair) (string, bool) {
	// Prefer exact leaf equality first so exact remote paths never undergo chained replacements.
	for _, p := range pairs {
		if s == p.remote {
			return p.local, p.local != s
		}
	}
	updated := s
	for _, p := range pairs {
		updated = strings.ReplaceAll(updated, p.remote, p.local)
	}
	return updated, updated != s
}

func rewriteJSONLeaves(node any, pairs []pathRewritePair) (any, bool) {
	switch v := node.(type) {
	case string:
		return rewriteStringLeaf(v, pairs)
	case map[string]any:
		changed := false
		var matchedLocal string
		for k, val := range v {
			next, c := rewriteJSONLeaves(val, pairs)
			if c {
				v[k] = next
				changed = true
				if k == "remotePath" {
					if s, ok := next.(string); ok {
						matchedLocal = s
					}
				}
			}
		}
		if matchedLocal != "" {
			if _, exists := v["localPath"]; !exists {
				v["localPath"] = matchedLocal
				changed = true
			}
		}
		return v, changed
	case []any:
		changed := false
		for i, val := range v {
			next, c := rewriteJSONLeaves(val, pairs)
			if c {
				v[i] = next
				changed = true
			}
		}
		return v, changed
	default:
		return node, false
	}
}

// closeRemoteSession ends a browser session now, or right after the next reconnect when there is no connection.
func (b *Bridge) closeRemoteSession(ctx context.Context, sid string) {
	b.mu.Lock()
	b.pendingCloses[sid] = struct{}{}
	b.mu.Unlock()
	if !b.isReconnectingOrOffline() {
		b.flushPendingCloses(ctx)
	}
}

func (b *Bridge) flushPendingCloses(ctx context.Context) {
	b.mu.Lock()
	sids := make([]string, 0, len(b.pendingCloses))
	for sid := range b.pendingCloses {
		sids = append(sids, sid)
	}
	b.mu.Unlock()
	for _, sid := range sids {
		if b.deleteRemoteSessionID(ctx, sid) {
			b.mu.Lock()
			delete(b.pendingCloses, sid)
			b.mu.Unlock()
		}
	}
}

// deleteRemoteSessionID reports whether the server answered the DELETE.
func (b *Bridge) deleteRemoteSessionID(ctx context.Context, sid string) bool {
	if sid == "" {
		return true
	}
	delCtx, cancel := context.WithTimeout(ctx, ShutdownDeleteTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(delCtx, http.MethodDelete, b.baseURL+"/mcp", nil)
	if err != nil {
		return false
	}
	req.Header.Set(protocol.HeaderMcpSessionID, sid)
	resp, err := b.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return true
}

func (b *Bridge) closeAllRemoteSessions() {
	b.mu.Lock()
	seen := make(map[string]struct{}, len(b.contexts)+len(b.drainingSlots))
	sids := make([]string, 0, len(b.contexts)+len(b.drainingSlots))
	for sid := range b.pendingCloses {
		seen[sid] = struct{}{}
		sids = append(sids, sid)
	}
	collect := func(slot *contextSlot) {
		if sid := slot.getSessionID(); sid != "" {
			if _, ok := seen[sid]; !ok {
				seen[sid] = struct{}{}
				sids = append(sids, sid)
			}
		}
	}
	for _, slot := range b.contexts {
		collect(slot)
	}
	for slot := range b.drainingSlots {
		collect(slot)
	}
	b.drainingSlots = make(map[*contextSlot]struct{})
	b.mu.Unlock()
	if len(sids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownDeleteTimeout)
	defer cancel()

	var wg sync.WaitGroup
	for _, sid := range sids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			b.deleteRemoteSessionID(ctx, id)
		}(sid)
	}
	wg.Wait()
}

type rpcErrorParams struct {
	ID           json.RawMessage
	ForceRespond bool
	Code         int
	Message      string
	Data         any
}

func (b *Bridge) writeStructuredToolError(id json.RawMessage, err error) {
	if isNotificationID(id) {
		return
	}
	var se *protocol.StructuredError
	if !errors.As(err, &se) {
		se = protocol.NewError(protocol.ErrorParams{
			Layer:   protocol.LayerPlaywrightMCP,
			Code:    protocol.CodeToolExecutionFailed,
			Message: err.Error(),
		})
	}
	errJSON, marshalErr := json.Marshal(se)
	if marshalErr != nil {
		b.writeStructuredRPCError(id, err)
		return
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"isError": true,
			"content": []map[string]any{
				{"type": "text", "text": string(errJSON)},
			},
		},
	}
	raw, marshalErr := json.Marshal(resp)
	if marshalErr != nil {
		b.writeStructuredRPCError(id, err)
		return
	}
	b.writeRawLine(raw)
}

func (b *Bridge) writeStructuredRPCError(id json.RawMessage, err error) {
	if isNotificationID(id) {
		return
	}
	var se *protocol.StructuredError
	if errors.As(err, &se) {
		b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrServer, Message: se.Error(), Data: se})
		return
	}
	b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrServer, Message: err.Error()})
}

func (b *Bridge) writeRPCError(params rpcErrorParams) {
	if !params.ForceRespond && isNotificationID(params.ID) {
		return
	}
	type rpcErrBody struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data,omitempty"`
	}
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   rpcErrBody      `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      params.ID,
		Error: rpcErrBody{
			Code:    params.Code,
			Message: params.Message,
			Data:    params.Data,
		},
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b.writeRawLine(raw)
}

func (b *Bridge) writeRawLine(data []byte) {
	// Ensure single-line JSON-RPC output with zero stray newlines in one atomic Write call.
	var compact bytes.Buffer
	if json.Compact(&compact, data) == nil {
		data = compact.Bytes()
	}
	line := make([]byte, len(data)+1)
	copy(line, data)
	line[len(data)] = '\n'
	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, _ = b.stdout.Write(line)
}

const liveViewToolName = "browser_live_view"

func newLiveViewDisabledError() *protocol.StructuredError {
	return protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerPlaywrightMCP,
		Code:        protocol.CodeToolExecutionFailed,
		Message:     "Live View is not enabled on this MCP bridge",
		Remediation: "Launch agbr mcp without --no-live-view or start Live View separately via agbr ui",
	})
}

func (b *Bridge) handleLiveViewLineForSlot(ctx context.Context, slot *contextSlot, rawLine []byte, slotAcquired bool) {
	var env rpcEnvelope
	if err := json.Unmarshal(rawLine, &env); err != nil {
		if slotAcquired {
			b.releaseLiveViewSlot(slot, true)
		}
		b.writeRPCError(rpcErrorParams{
			ID:           json.RawMessage("null"),
			ForceRespond: true,
			Code:         rpcErrParse,
			Message:      "Parse error: invalid JSON-RPC payload",
		})
		return
	}
	if !b.maybeHandleLiveViewTool(ctx, env.ID, env.Params, slot, slotAcquired) && slotAcquired {
		b.releaseLiveViewSlot(slot, true)
	}
}

func (b *Bridge) maybeHandleLiveViewTool(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, preResolvedSlot *contextSlot, slotAcquired bool) bool {
	var head struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &head); err != nil || head.Name != liveViewToolName {
		return false
	}
	initFailed := false
	slot := preResolvedSlot
	acquired := slotAcquired
	released := false
	releaseOnce := func(rollback bool) {
		if acquired && !released {
			released = true
			b.releaseLiveViewSlot(slot, rollback)
		}
	}
	defer func() {
		releaseOnce(initFailed)
	}()
	if b.liveViewStarter == nil {
		initFailed = true
		b.writeStructuredToolError(id, newLiveViewDisabledError())
		return true
	}
	var args struct {
		Open           *bool  `json:"open"`
		SessionName    string `json:"session_name"`
		SessionNameAlt string `json:"sessionName"`
		Context        string `json:"context"`
	}
	if len(bytes.TrimSpace(head.Arguments)) > 0 && string(bytes.TrimSpace(head.Arguments)) != "null" {
		if err := json.Unmarshal(head.Arguments, &args); err != nil {
			initFailed = true
			b.writeRPCError(rpcErrorParams{
				ID:      id,
				Code:    rpcErrInvalidParams,
				Message: fmt.Sprintf("invalid %s arguments: %v", liveViewToolName, err),
			})
			return true
		}
	}
	ctxKey, err := validateContextKey(args.Context)
	if err != nil {
		initFailed = true
		b.writeRPCError(rpcErrorParams{
			ID:      id,
			Code:    rpcErrInvalidParams,
			Message: err.Error(),
		})
		return true
	}
	openBrowser := true
	if args.Open != nil {
		openBrowser = *args.Open
	}

	if err := b.awaitReconnect(ctx); err != nil {
		initFailed = true
		if ctx.Err() == nil {
			b.writeStructuredRPCError(id, err)
		}
		return true
	}
	if permErr := b.getPermErr(); permErr != nil {
		initFailed = true
		b.writeStructuredRPCError(id, permErr)
		return true
	}
	if b.isReconnectingOrOffline() && b.reconnector != nil && b.hasCachedInit() {
		if err := b.reconnectAndReplay(ctx, b.currentReconnectEpoch()); err != nil {
			initFailed = true
			b.writeStructuredRPCError(id, err)
			return true
		}
	}

	if slot == nil {
		if ctxKey != "" && !b.hasCachedInit() {
			b.writeStructuredToolError(id, newUninitializedContextError(ctxKey))
			return true
		}
		resolved, slotErr := b.acquireLiveViewSlot(ctxKey)
		if slotErr != nil {
			b.writeStructuredToolError(id, slotErr)
			return true
		}
		slot = resolved
		acquired = true
	}

	desiredName := strings.TrimSpace(args.SessionName)
	if desiredName == "" {
		desiredName = strings.TrimSpace(args.SessionNameAlt)
	}
	claimName, explicitName := desiredName, desiredName != ""
	if claimName == "" {
		claimName = slot.getSessionName()
	}
	if claimName != "" {
		if claimErr := b.claimSessionName(slot, claimName, explicitName); claimErr != nil {
			initFailed = true
			releaseOnce(true)
			b.writeRPCError(rpcErrorParams{ID: id, Code: rpcErrInvalidParams, Message: claimErr.Error()})
			return true
		}
	}

	var sid string
	if slot.key != "" || (slot.getSessionID() == "" && b.hasCachedInit()) {
		ensuredSID, initErr := b.ensureSlotSession(ctx, slot)
		if initErr != nil {
			initFailed = true
			// Release/roll back the slot BEFORE writing the error response so an immediate retry never hits queue_full.
			releaseOnce(true)
			if ctx.Err() != nil {
				return true
			}
			b.writeStructuredToolError(id, initErr)
			return true
		}
		sid = ensuredSID
	} else {
		sid = slot.getSessionID()
	}
	if sid == "" {
		initFailed = true
		releaseOnce(true)
		b.writeStructuredToolError(id, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerPlaywrightMCP,
			Code:        protocol.CodeSessionNotFound,
			Message:     "Cannot open Live View: no active MCP session ID (call initialize first or wait for reconnect)",
			Remediation: "Ensure MCP initialize completed before calling browser_live_view",
		}))
		return true
	}

	if desiredName != "" {
		if err := b.renameRemoteSession(ctx, sid, desiredName); err != nil {
			fmt.Fprintf(b.stderr, "[mcpbridge] warning: rename session %s failed: %v\n", sid, err)
		}
	}
	sessionName := slot.getSessionName()
	liveURL, err := b.liveViewStarter(WithLiveViewSessionName(ctx, sessionName), sid, openBrowser)
	if err != nil {
		b.writeStructuredRPCError(id, err)
		return true
	}
	if sessionName != "" && strings.Contains(liveURL, "#session=") && !strings.Contains(liveURL, "&name=") {
		liveURL += "&name=" + url.QueryEscape(sessionName)
	}
	msgText := fmt.Sprintf(
		"Live View ready (shared local console, single-use pairing link — once paired in your browser, you can bookmark/open the base URL directly without a new nonce):\n%s\n\nSend this URL to the user now, before the next step. There they can watch the browser or click Take Control inside the screen frame to interact manually (including Vietnamese/CJK IME).",
		liveURL,
	)
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": msgText},
			},
		},
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		b.writeStructuredRPCError(id, err)
		return true
	}
	b.writeRawLine(raw)
	return true
}

func (b *Bridge) renameRemoteSession(ctx context.Context, sessionID, sessionName string) error {
	renameCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	payload, err := json.Marshal(protocol.LiveRenameRequest{SessionName: sessionName})
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/api/live/rename/%s", b.baseURL, url.PathEscape(sessionID))
	req, err := http.NewRequestWithContext(renameCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("POST /api/live/rename/%s returned HTTP %d", sessionID, resp.StatusCode)
	}
	return nil
}

func looksLikeJSONRPC(data []byte) bool {
	var probe struct {
		JSONRPC string `json:"jsonrpc"`
	}
	return json.Unmarshal(data, &probe) == nil && probe.JSONRPC == "2.0"
}

func isNotificationID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}
