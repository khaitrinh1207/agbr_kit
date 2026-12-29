// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
	"unicode"

	"github.com/hashicorp/yamux"
)

const (
	ProtocolVersion     = 1
	TunnelUpgradePath   = "/v1/tunnel"
	TunnelWSUpgradePath = "/v1/tunnel-ws"
	TunnelUpgradeHeader = "agbr-yamux/1"

	GatewayVirtualHost = "agbr-gateway.internal"
	BrowserVirtualHost = "agbr-browser.internal"
	MaxUploadFileBytes = 50 * 1024 * 1024

	HeaderClientID        = "X-AGBR-Client-Id"
	HeaderTunnelID        = "X-AGBR-Tunnel-Id"
	HeaderResumeToken     = "X-AGBR-Resume-Token"   //nolint:gosec // HTTP header name, not a credential.
	HeaderKeepsSessions   = "X-AGBR-Keeps-Sessions" // Client reuses its browser sessions after a resume.
	HeaderCorrelationID   = "X-AGBR-Correlation-Id"
	HeaderProxyURL        = "X-AGBR-Proxy-Url"
	HeaderHasLocalPorts   = "X-AGBR-Has-Local-Ports"
	HeaderAllowedModes    = "X-AGBR-Allowed-Modes"
	HeaderMcpSessionID    = "Mcp-Session-Id"
	HeaderDownloads       = "X-AGBR-Downloads"
	HeaderFilename        = "X-AGBR-Filename"
	HeaderProtocolVersion = "X-AGBR-Protocol-Version"

	// MaxControlLineBytes bounds NDJSON handshake frames against memory abuse.
	MaxControlLineBytes = 8192
	// MaxModeBALPNProtos bounds the number of ALPN protocol identifiers forwarded in ModeBDialRequest.
	MaxModeBALPNProtos = 32
	// MaxModeBALPNProtoBytes enforces RFC 7301's 255-byte per-protocol length bound.
	MaxModeBALPNProtoBytes = 255
	// MaxModeBServerNameBytes enforces DNS RFC 1035's 253-byte hostname length bound.
	MaxModeBServerNameBytes = 253
)

// TrustedHeaders enumerates headers stripped from untrusted callers at agbr-gateway.
var TrustedHeaders = []string{
	HeaderClientID,
	HeaderTunnelID,
	HeaderProxyURL,
	HeaderHasLocalPorts,
	HeaderAllowedModes,
	HeaderMcpSessionID,
	HeaderDownloads,
	HeaderFilename,
	HeaderProtocolVersion,
}

// NewYamuxConfig builds the shared yamux configuration with stderr logging so
// MCP stdio clients never leak yamux diagnostics onto stdout.
func NewYamuxConfig(logOutput io.Writer) *yamux.Config {
	cfg := yamux.DefaultConfig()
	if logOutput == nil {
		logOutput = os.Stderr
	}
	cfg.LogOutput = logOutput
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.MaxStreamWindowSize = 1024 * 1024 // 1 MiB stream window for smooth high-RTT streaming within 384 MiB GOMEMLIMIT.
	return cfg
}

// BufferedConn drains any bytes already buffered by http.Hijacker or
// http.ReadResponse before reading directly from the underlying connection.
type BufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

// NewBufferedConn wraps conn with reader so coalesced yamux SYN frames are preserved.
func NewBufferedConn(conn net.Conn, reader *bufio.Reader) *BufferedConn {
	return &BufferedConn{Conn: conn, reader: reader}
}

// Read serves buffered bytes first, then delegates to the underlying net.Conn.
func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// CloseWrite delegates TCP half-close to the underlying net.Conn when supported.
func (c *BufferedConn) CloseWrite() error {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

// StdioConn adapts an ssh -W stdin/stdout pipe pair into a net.Conn for yamux.
type StdioConn struct {
	r      io.ReadCloser
	w      io.WriteCloser
	remote net.Addr
}

type staticAddr string

func (a staticAddr) Network() string { return "stdio" }
func (a staticAddr) String() string  { return string(a) }

// NewStdioConn wraps a child process's stdout (r) and stdin (w) as a net.Conn.
func NewStdioConn(r io.ReadCloser, w io.WriteCloser, target string) *StdioConn {
	if target == "" {
		target = "ssh-stdio"
	}
	return &StdioConn{r: r, w: w, remote: staticAddr(target)}
}

func (c *StdioConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *StdioConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *StdioConn) LocalAddr() net.Addr              { return staticAddr("local-stdio") }
func (c *StdioConn) RemoteAddr() net.Addr             { return c.remote }
func (c *StdioConn) SetDeadline(time.Time) error      { return nil }
func (c *StdioConn) SetReadDeadline(time.Time) error  { return nil }
func (c *StdioConn) SetWriteDeadline(time.Time) error { return nil }
func (c *StdioConn) Close() error {
	wErr := c.w.Close()
	rErr := c.r.Close()
	return errors.Join(wErr, rErr)
}

// ModeBDialRequest is the single NDJSON header written by agbr-gateway when
// opening a server-initiated yamux stream for a Mode B private or loopback connection.
type ModeBDialRequest struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	TLS        bool     `json:"tls,omitempty"`
	ServerName string   `json:"serverName,omitempty"`
	ALPN       []string `json:"alpn,omitempty"`
}

// ModeBDialAck is the single NDJSON response written by the client Mode B dialer.
type ModeBDialAck struct {
	OK             bool             `json:"ok"`
	TLS            bool             `json:"tls,omitempty"`
	NegotiatedALPN string           `json:"negotiatedAlpn,omitempty"`
	Error          *StructuredError `json:"error,omitempty"`
}

// WriteModeBDialRequest encodes and writes a validated ModeBDialRequest line.
func WriteModeBDialRequest(w io.Writer, req ModeBDialRequest) error {
	if err := validateModeBDialRequest(req); err != nil {
		return err
	}
	return writeNDJSONLine(w, req)
}

// ReadModeBDialRequest reads and validates a single ModeBDialRequest line.
func ReadModeBDialRequest(r io.Reader) (ModeBDialRequest, error) {
	line, err := readBoundedLine(r, MaxControlLineBytes)
	if err != nil {
		return ModeBDialRequest{}, err
	}
	var req ModeBDialRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return ModeBDialRequest{}, fmt.Errorf("decode mode-b dial request: %w", err)
	}
	if err := validateModeBDialRequest(req); err != nil {
		return ModeBDialRequest{}, err
	}
	return req, nil
}

// WriteModeBDialAck writes a single ModeBDialAck NDJSON line.
func WriteModeBDialAck(w io.Writer, ack ModeBDialAck) error {
	return writeNDJSONLine(w, ack)
}

// ReadModeBDialAck reads a single ModeBDialAck NDJSON line.
func ReadModeBDialAck(r io.Reader) (ModeBDialAck, error) {
	line, err := readBoundedLine(r, MaxControlLineBytes)
	if err != nil {
		return ModeBDialAck{}, err
	}
	var ack ModeBDialAck
	if err := json.Unmarshal(line, &ack); err != nil {
		return ModeBDialAck{}, fmt.Errorf("decode mode-b dial ack: %w", err)
	}
	return ack, nil
}

// VPNRulesRequest is the payload for PUT /v1/vpn-rules.
type VPNRulesRequest struct {
	VPNDomains  []string `json:"vpnDomains"`
	VPNCIDRs    []string `json:"vpnCidrs"`
	LocalPorts  []int    `json:"localPorts,omitempty"`
	LoopbackTLS bool     `json:"loopbackTls,omitempty"`
}

// VPNRulesResponse is the response for PUT /v1/vpn-rules.
type VPNRulesResponse struct {
	OK bool `json:"ok"`
}

// LoopbackCARequest is the payload for POST /internal/loopback-ca over UDS.
type LoopbackCARequest struct {
	CertPEM string `json:"certPem"`
}

// TunnelLocalPortsRequest is the payload for PUT /internal/tunnels/:id/local-ports over UDS.
type TunnelLocalPortsRequest struct {
	HasLocalPorts bool `json:"hasLocalPorts"`
}

// HealthWorkers reports worker pool counts in /health and /internal/health.
type HealthWorkers struct {
	Warm     int  `json:"warm"`
	Active   int  `json:"active"`
	Max      int  `json:"max,omitempty"`
	Draining *int `json:"draining,omitempty"`
}

// HealthSessions reports active and queued session counts.
type HealthSessions struct {
	Active int `json:"active"`
	Queued int `json:"queued"`
}

// HealthThresholds reports configured admission control limits.
type HealthThresholds struct {
	MemoryAdmissionPct *int `json:"memoryAdmissionPct,omitempty"`
	ShmAdmissionPct    *int `json:"shmAdmissionPct,omitempty"`
	MinFilesFreeMiB    *int `json:"minFilesFreeMiB,omitempty"`
	MaxSessions        *int `json:"maxSessions,omitempty"`
}

// HealthDiagnosticTiming reports opt-in fixed-bucket aggregate durations.
type HealthDiagnosticTiming struct {
	Count         uint64    `json:"count"`
	SumMs         float64   `json:"sumMs"`
	MaxMs         float64   `json:"maxMs"`
	BucketUpperMs []float64 `json:"bucketUpperMs"`
	BucketCounts  []uint64  `json:"bucketCounts"`
}

// HealthCodeMode reports QuickJS worker pool metrics.
type HealthCodeMode struct {
	Total           int                               `json:"total"`
	Idle            int                               `json:"idle"`
	Queued          int                               `json:"queued"`
	DiagnosticEpoch string                            `json:"diagnosticEpoch,omitempty"`
	ReadyContexts   *int                              `json:"readyContexts,omitempty"`
	Timings         map[string]HealthDiagnosticTiming `json:"timings,omitempty"`
}

// BrowserReadiness reports cached sandboxed renderer startup evidence. Missing means not tested.
type BrowserReadiness struct {
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	CheckedAt string `json:"checkedAt,omitempty"`
}

func (h *HealthResponse) RendererReady() bool {
	return h != nil && h.OK && h.BrowserReadiness != nil && h.BrowserReadiness.State == "ready"
}

// HealthResponse is returned by GET /health and GET /internal/health.
type HealthResponse struct {
	BrowserReadiness    *BrowserReadiness `json:"browserReadiness,omitempty"`
	OK                  bool              `json:"ok"`
	ProtocolVersion     int               `json:"protocolVersion"`
	ServerVersion       string            `json:"serverVersion"`
	PlaywrightVersion   string            `json:"playwrightVersion"`
	ToolMode            string            `json:"toolMode,omitempty"`
	Workers             HealthWorkers     `json:"workers"`
	Sessions            HealthSessions    `json:"sessions"`
	MemoryWorkingSetPct float64           `json:"memoryWorkingSetPct"`
	MemoryUsedMiB       *int              `json:"memoryUsedMiB,omitempty"`
	MemoryLimitMiB      *int              `json:"memoryLimitMiB,omitempty"`
	MemorySource        string            `json:"memorySource,omitempty"`
	ShmPct              float64           `json:"shmPct"`
	ShmUsedMiB          *int              `json:"shmUsedMiB,omitempty"`
	ShmTotalMiB         *int              `json:"shmTotalMiB,omitempty"`
	CPUPct              *float64          `json:"cpuPct,omitempty"`
	CPUCores            *float64          `json:"cpuCores,omitempty"`
	LoadAvg1m           *float64          `json:"loadAvg1m,omitempty"`
	FilesFreeMiB        int64             `json:"filesFreeMiB"`
	UptimeSec           *int64            `json:"uptimeSec,omitempty"`
	Thresholds          *HealthThresholds `json:"thresholds,omitempty"`
	CodeMode            *HealthCodeMode   `json:"codeMode,omitempty"`
}

// FileStageEntry describes an uploaded or downloaded staged file.
type FileStageEntry struct {
	Name       string `json:"name"`
	RemotePath string `json:"remotePath"`
	HandleID   string `json:"handleId,omitempty"`
	SizeBytes  int64  `json:"sizeBytes"`
	SHA256     string `json:"sha256"`
}

// LivePageSummary describes one open browser tab inside a session.
type LivePageSummary struct {
	Index             int        `json:"index"`
	URL               string     `json:"url"`
	Title             string     `json:"title"`
	TabID             string     `json:"tabId,omitempty"`
	ContextGeneration int        `json:"contextGeneration,omitempty"`
	Model             *LiveModel `json:"model,omitempty"`
}

// LiveModel is the model an agent declared for the calls operating a tab. ModelID is null when the
// agent did not declare one. State is "running", "last" or "none".
type LiveModel struct {
	ModelID *string `json:"modelId"`
	Running int     `json:"running"`
	State   string  `json:"state"`
}

// JournalApproveRequest is sent by the connection that created a session to approve a Live View
// viewer that asked to see journal values. Confirm false only describes the request.
type JournalApproveRequest struct {
	Code    string `json:"code"`
	Confirm bool   `json:"confirm"`
}

// JournalApproval names the session a journal approval code belongs to.
type JournalApproval struct {
	SessionID   string `json:"sessionId"`
	SessionName string `json:"sessionName"`
	Approved    bool   `json:"approved"`
}

// ErrJournalCodeNotFound means no session of this connection has the approval code.
var ErrJournalCodeNotFound = errors.New("unknown or expired approval code")

// LiveViewport describes the active page viewport dimensions.
type LiveViewport struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

// LiveLastAction describes the most recent agent action executed on a session.
type LiveLastAction struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	At     string `json:"at"`
}

// LiveSessionSummary describes a session returned by GET /api/live/sessions.
type LiveSessionSummary struct {
	ID                 string            `json:"id"`
	SessionName        string            `json:"sessionName,omitempty"`
	AgentName          string            `json:"agentName,omitempty"`
	AgentVersion       string            `json:"agentVersion,omitempty"`
	ToolMode           string            `json:"toolMode,omitempty"`
	Status             string            `json:"status,omitempty"`
	Running            bool              `json:"running,omitempty"`
	LastAction         *LiveLastAction   `json:"lastAction,omitempty"`
	CreatedAt          string            `json:"createdAt"`
	LastActiveAt       string            `json:"lastActiveAt"`
	ExpiresAt          string            `json:"expiresAt,omitempty"`
	ViewerPinned       bool              `json:"viewerPinned,omitempty"`
	ViewerPinnedUntil  string            `json:"viewerPinnedUntil,omitempty"`
	TakeoverActive     bool              `json:"takeoverActive"`
	TakeoverWaitActive bool              `json:"takeoverWaitActive,omitempty"`
	HasContext         bool              `json:"hasContext,omitempty"`
	StreamActive       bool              `json:"streamActive,omitempty"`
	HDActive           bool              `json:"hdActive,omitempty"`
	Viewport           *LiveViewport     `json:"viewport,omitempty"`
	Pages              []LivePageSummary `json:"pages"`
	ActivePageIndex    int               `json:"activePageIndex"`
	Model              *LiveModel        `json:"model,omitempty"`
	JournalVersion     int64             `json:"journalVersion,omitempty"`
}

// LiveSessionsResponse is returned by GET /api/live/sessions.
type LiveSessionsResponse struct {
	Sessions []LiveSessionSummary `json:"sessions"`
	Health   HealthResponse       `json:"health"`
}

// LiveHeartbeatRequest is the body for POST /api/live/heartbeat.
type LiveHeartbeatRequest struct {
	SessionIDs []string `json:"sessionIds"`
}

// LiveHeartbeatResponse is returned by POST /api/live/heartbeat.
type LiveHeartbeatResponse struct {
	OK       bool     `json:"ok"`
	Extended []string `json:"extended"`
	Expired  []string `json:"expired"`
}

// LiveRenameRequest is the body for POST /api/live/rename/:id.
type LiveRenameRequest struct {
	SessionName string `json:"sessionName"`
}

// LiveRenameResponse is returned by POST /api/live/rename/:id.
type LiveRenameResponse struct {
	OK          bool   `json:"ok"`
	ID          string `json:"id"`
	SessionName string `json:"sessionName"`
}

// TakeoverRequest is the body for POST /api/live/takeover/:id.
type TakeoverRequest struct {
	Active   bool   `json:"active"`
	ViewerID string `json:"viewerId"`
}

// TakeoverResponse is returned by POST /api/live/takeover/:id.
type TakeoverResponse struct {
	Active    bool   `json:"active"`
	ExpiresAt string `json:"expiresAt"`
}

// TakeoverPageSnapshot summarizes browser page state before or after Human Takeover.
type TakeoverPageSnapshot struct {
	URL            string            `json:"url"`
	Title          string            `json:"title"`
	TabCount       int               `json:"tabCount"`
	ActiveTabIndex int               `json:"activeTabIndex"`
	Viewport       *LiveViewport     `json:"viewport,omitempty"`
	Tabs           []LivePageSummary `json:"tabs,omitempty"`
}

// TakeoverNavigation records a sanitized navigation during Human Takeover.
type TakeoverNavigation struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Source string `json:"source"`
}

// TakeoverClick records a privacy-safe click target during Human Takeover.
type TakeoverClick struct {
	X        int    `json:"x"`
	Y        int    `json:"y"`
	Tag      string `json:"tag,omitempty"`
	Role     string `json:"role,omitempty"`
	Text     string `json:"text,omitempty"`
	Field    string `json:"field,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
	Href     string `json:"href,omitempty"`
}

// TakeoverInput records a coalesced form input (sensitive values strictly redacted).
type TakeoverInput struct {
	Tag          string `json:"tag"`
	Type         string `json:"type"`
	Field        string `json:"field"`
	Redacted     bool   `json:"redacted,omitempty"`
	ValuePreview string `json:"valuePreview,omitempty"`
}

// TakeoverTabEvent records a tab lifecycle event during Human Takeover.
type TakeoverTabEvent struct {
	Kind  string `json:"kind"`
	URL   string `json:"url,omitempty"`
	Index *int   `json:"index,omitempty"`
}

// TakeoverHumanActions summarizes privacy-safe human actions recorded during Takeover.
type TakeoverHumanActions struct {
	Navigations     []TakeoverNavigation `json:"navigations"`
	Clicks          []TakeoverClick      `json:"clicks"`
	Inputs          []TakeoverInput      `json:"inputs"`
	Keys            []string             `json:"keys"`
	TabEvents       []TakeoverTabEvent   `json:"tabEvents"`
	ViewportChanged *LiveViewport        `json:"viewportChanged"`
	Downloads       []FileStageEntry     `json:"downloads"`
	TotalEvents     int                  `json:"totalEvents"`
	Summary         string               `json:"summary"`
	Truncated       bool                 `json:"truncated,omitempty"`
}

// TakeoverWaitResponse is returned by GET /api/live/takeover-wait/:id.
type TakeoverWaitResponse struct {
	Status          string                `json:"status"`
	Active          bool                  `json:"active,omitempty"`
	AlreadyReleased bool                  `json:"alreadyReleased,omitempty"`
	TakeoverID      int                   `json:"takeoverId,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	StartedAt       string                `json:"startedAt,omitempty"`
	ReleasedAt      string                `json:"releasedAt,omitempty"`
	DurationMs      int64                 `json:"durationMs,omitempty"`
	ElapsedMs       int64                 `json:"elapsedMs,omitempty"`
	RemainingIdleMs int64                 `json:"remainingIdleMs,omitempty"`
	Before          *TakeoverPageSnapshot `json:"before,omitempty"`
	After           *TakeoverPageSnapshot `json:"after,omitempty"`
	CurrentPage     *TakeoverPageSnapshot `json:"currentPage,omitempty"`
	HumanActions    *TakeoverHumanActions `json:"humanActions,omitempty"`
	Message         string                `json:"message,omitempty"`
	Note            string                `json:"note,omitempty"`
}

// LiveIdleClosedResponse is emitted by the local Live View server on idle auto-shutdown.
type LiveIdleClosedResponse struct {
	Sessions       []LiveSessionSummary `json:"sessions"`
	IdleClosed     bool                 `json:"idleClosed"`
	Reason         string               `json:"reason"`
	IdleTimeoutSec int                  `json:"idleTimeoutSec"`
	Message        string               `json:"message"`
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func validateModeBDialRequest(req ModeBDialRequest) error {
	if req.Host == "" {
		return errors.New("mode-b dial request missing host")
	}
	if hasControlOrWhitespace(req.Host) {
		return errors.New("mode-b dial request host contains whitespace or control characters")
	}
	if req.Port < 1 || req.Port > 65535 {
		return fmt.Errorf("mode-b dial request port out of range: %d", req.Port)
	}
	if req.ServerName != "" {
		if len(req.ServerName) > MaxModeBServerNameBytes {
			return fmt.Errorf("mode-b dial request serverName exceeds %d bytes", MaxModeBServerNameBytes)
		}
		if hasControlOrWhitespace(req.ServerName) {
			return errors.New("mode-b dial request serverName contains whitespace or control characters")
		}
	}
	if len(req.ALPN) > MaxModeBALPNProtos {
		return fmt.Errorf("mode-b dial request ALPN count %d exceeds limit %d", len(req.ALPN), MaxModeBALPNProtos)
	}
	for _, proto := range req.ALPN {
		if proto == "" || len(proto) > MaxModeBALPNProtoBytes || hasControlOrWhitespace(proto) {
			return fmt.Errorf("mode-b dial request contains invalid ALPN entry %q", proto)
		}
	}
	return nil
}

func writeNDJSONLine(w io.Writer, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	_, err = w.Write(payload)
	return err
}

// readBoundedLine reads one newline-terminated line byte-by-byte so it never
// consumes past '\n' into subsequent raw TCP tunnel bytes.
func readBoundedLine(r io.Reader, maxBytes int) ([]byte, error) {
	buf := make([]byte, 0, 128)
	var single [1]byte
	for len(buf) < maxBytes {
		n, err := r.Read(single[:])
		if n == 1 {
			if single[0] == '\n' {
				return buf, nil
			}
			buf = append(buf, single[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return nil, fmt.Errorf("control frame exceeds %d bytes", maxBytes)
}
