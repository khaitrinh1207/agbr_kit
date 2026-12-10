// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package protocol_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hashicorp/yamux"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func TestBufferedConnPreservesCoalescedYamuxBytes(t *testing.T) {
	t.Parallel()

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	// Simulate an HTTP upgrade response followed immediately by coalesced yamux bytes
	// already pulled into bufio.Reader during http.ReadResponse.
	serverReader := bufio.NewReader(serverRaw)
	clientWriterDone := make(chan error, 1)
	pongWritten := make(chan struct{})

	go func() {
		_, err := clientRaw.Write([]byte("UPGRADE_OK\n"))
		if err != nil {
			clientWriterDone <- err
			return
		}
		session, err := yamux.Client(clientRaw, protocol.NewYamuxConfig(io.Discard))
		if err != nil {
			clientWriterDone <- err
			return
		}
		defer session.Close()

		stream, err := session.Open()
		if err != nil {
			clientWriterDone <- err
			return
		}
		defer stream.Close()
		_, err = stream.Write([]byte("ping"))
		if err != nil {
			clientWriterDone <- err
			return
		}
		buf := make([]byte, 4)
		_, err = io.ReadFull(stream, buf)
		if err != nil {
			clientWriterDone <- err
			return
		}
		if string(buf) != "pong" {
			clientWriterDone <- io.ErrUnexpectedEOF
			return
		}
		// Wait for server stream.Write to finish before defer session.Close() shuts down yamux.
		<-pongWritten
		clientWriterDone <- nil
	}()

	line, err := serverReader.ReadString('\n')
	if err != nil || line != "UPGRADE_OK\n" {
		close(pongWritten)
		t.Fatalf("unexpected upgrade line %q, err=%v", line, err)
	}

	wrapped := protocol.NewBufferedConn(serverRaw, serverReader)
	serverSession, err := yamux.Server(wrapped, protocol.NewYamuxConfig(io.Discard))
	if err != nil {
		close(pongWritten)
		t.Fatalf("yamux.Server failed: %v", err)
	}
	defer serverSession.Close()

	stream, err := serverSession.Accept()
	if err != nil {
		close(pongWritten)
		t.Fatalf("server Accept failed: %v", err)
	}
	defer stream.Close()

	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		close(pongWritten)
		t.Fatalf("read ping failed: %v", err)
	}
	if string(buf) != "ping" {
		close(pongWritten)
		t.Fatalf("got %q, want ping", string(buf))
	}
	if _, err := stream.Write([]byte("pong")); err != nil {
		close(pongWritten)
		t.Fatalf("write pong failed: %v", err)
	}
	close(pongWritten)
	if err := <-clientWriterDone; err != nil {
		t.Fatalf("client yamux flow failed: %v", err)
	}
}

func TestModeBDialFramingDoesNotOverReadStreamBytes(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	wantReq := protocol.ModeBDialRequest{Host: "staging.internal.corp", Port: 443}
	if err := protocol.WriteModeBDialRequest(&buf, wantReq); err != nil {
		t.Fatalf("WriteModeBDialRequest: %v", err)
	}
	// Trailing raw TCP payload must stay untouched in the reader.
	buf.WriteString("RAW_TLS_CLIENT_HELLO")

	gotReq, err := protocol.ReadModeBDialRequest(&buf)
	if err != nil {
		t.Fatalf("ReadModeBDialRequest: %v", err)
	}
	if !reflect.DeepEqual(gotReq, wantReq) {
		t.Fatalf("got %+v, want %+v", gotReq, wantReq)
	}
	rest, err := io.ReadAll(&buf)
	if err != nil {
		t.Fatalf("ReadAll trailing bytes: %v", err)
	}
	if string(rest) != "RAW_TLS_CLIENT_HELLO" {
		t.Fatalf("trailing payload corrupted: got %q", string(rest))
	}
}

func TestModeBDialFramingValidationAndAckRoundTrip(t *testing.T) {
	t.Parallel()

	if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "", Port: 443}); err == nil {
		t.Fatal("expected error for empty host")
	}
	if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "a.internal", Port: 0}); err == nil {
		t.Fatal("expected error for port 0")
	}
	if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "a.internal\n", Port: 443}); err == nil {
		t.Fatal("expected error for whitespace host")
	}
	if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "a.internal\x00", Port: 443}); err == nil {
		t.Fatal("expected error for NUL byte in host")
	}
	for _, badSNI := range []string{
		"localhost\n",
		"local host",
		"localhost\x00",
		"localhost\x7f",
		"localhost\u00a0",
		"localhost\u0085",
		string(bytes.Repeat([]byte("a"), protocol.MaxModeBServerNameBytes+1)),
	} {
		if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "localhost", Port: 8443, TLS: true, ServerName: badSNI}); err == nil {
			t.Fatalf("expected error for invalid serverName %q", badSNI)
		}
		rawBad, _ := json.Marshal(protocol.ModeBDialRequest{Host: "localhost", Port: 8443, TLS: true, ServerName: badSNI})
		rawBad = append(rawBad, '\n')
		if _, err := protocol.ReadModeBDialRequest(bytes.NewReader(rawBad)); err == nil {
			t.Fatalf("expected ReadModeBDialRequest error for invalid serverName %q", badSNI)
		}
	}
	for _, badALPN := range [][]string{
		{""},
		{"h2", ""},
		{"http/1.1\n"},
		{"h 2"},
		{"h2\x00"},
		{"h2\x7f"},
		{"h2\u00a0"},
		{string(bytes.Repeat([]byte("x"), protocol.MaxModeBALPNProtoBytes+1))},
	} {
		if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "localhost", Port: 8443, TLS: true, ALPN: badALPN}); err == nil {
			t.Fatalf("expected error for invalid ALPN %v", badALPN)
		}
	}
	tooManyALPN := make([]string, protocol.MaxModeBALPNProtos+1)
	for i := range tooManyALPN {
		tooManyALPN[i] = "h2"
	}
	if err := protocol.WriteModeBDialRequest(io.Discard, protocol.ModeBDialRequest{Host: "localhost", Port: 8443, TLS: true, ALPN: tooManyALPN}); err == nil {
		t.Fatal("expected error when ALPN exceeds MaxModeBALPNProtos")
	}

	var tlsReqBuf bytes.Buffer
	wantTLSReq := protocol.ModeBDialRequest{
		Host:       "localhost",
		Port:       8443,
		TLS:        true,
		ServerName: "localhost",
		ALPN:       []string{"h2", "http/1.1"},
	}
	if err := protocol.WriteModeBDialRequest(&tlsReqBuf, wantTLSReq); err != nil {
		t.Fatalf("WriteModeBDialRequest valid TLS: %v", err)
	}
	gotTLSReq, err := protocol.ReadModeBDialRequest(&tlsReqBuf)
	if err != nil || !reflect.DeepEqual(gotTLSReq, wantTLSReq) {
		t.Fatalf("TLS dial request round-trip mismatch: got=%+v err=%v", gotTLSReq, err)
	}

	oversized := bytes.Repeat([]byte("a"), protocol.MaxControlLineBytes+10)
	if _, err := protocol.ReadModeBDialRequest(bytes.NewReader(oversized)); err == nil {
		t.Fatal("expected error for oversized control frame")
	}

	var ackBuf bytes.Buffer
	wantAck := protocol.ModeBDialAck{
		OK: false,
		Error: protocol.NewError(protocol.ErrorParams{
			Layer:         protocol.LayerRouting,
			Code:          protocol.CodeVPNPortDenied,
			Message:       "port 22 not allowed",
			CorrelationID: "corr-test",
			Remediation:   "Use ports 80 or 443",
		}),
	}
	if err := protocol.WriteModeBDialAck(&ackBuf, wantAck); err != nil {
		t.Fatalf("WriteModeBDialAck: %v", err)
	}
	gotAck, err := protocol.ReadModeBDialAck(&ackBuf)
	if err != nil {
		t.Fatalf("ReadModeBDialAck: %v", err)
	}
	if !reflect.DeepEqual(gotAck, wantAck) {
		t.Fatalf("got %+v, want %+v", gotAck, wantAck)
	}
	if !protocol.IsCode(gotAck.Error, protocol.CodeVPNPortDenied) {
		t.Fatal("expected IsCode to match CodeVPNPortDenied")
	}
}

func TestWriteHTTPError(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	se := protocol.NewError(protocol.ErrorParams{
		Layer:       protocol.LayerAuth,
		Code:        protocol.CodeKeyRevoked,
		Message:     "revoked",
		Remediation: "create new key",
	})
	protocol.WriteHTTPError(rec, http.StatusUnauthorized, se)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type=%q, want application/json", ct)
	}
	var decoded protocol.StructuredError
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if decoded.Code != protocol.CodeKeyRevoked || decoded.CorrelationID == "" {
		t.Fatalf("unexpected decoded error: %+v", decoded)
	}
}

func TestGoldenFixturesParity(t *testing.T) {
	t.Parallel()

	fixturesDir := filepath.Join("..", "..", "contracts", "fixtures")

	t.Run("errors.json matches canonical catalog", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(fixturesDir, "errors.json"))
		if err != nil {
			t.Fatalf("read errors.json: %v", err)
		}
		var doc struct {
			Layers       []protocol.Layer                   `json:"layers"`
			CodesByLayer map[protocol.Layer][]protocol.Code `json:"codesByLayer"`
			Examples     []protocol.StructuredError         `json:"examples"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal errors.json: %v", err)
		}
		if !reflect.DeepEqual(doc.Layers, protocol.AllLayers) {
			t.Fatalf("layers mismatch: fixture=%v, go=%v", doc.Layers, protocol.AllLayers)
		}
		if !reflect.DeepEqual(doc.CodesByLayer, protocol.CodesByLayer) {
			t.Fatalf("codesByLayer mismatch:\nfixture=%+v\ngo=%+v", doc.CodesByLayer, protocol.CodesByLayer)
		}
		if len(doc.Examples) != len(protocol.AllLayers) {
			t.Fatalf("expected 1 example per layer, got %d", len(doc.Examples))
		}
		for _, ex := range doc.Examples {
			if ex.Layer == "" || ex.Code == "" || ex.Message == "" || ex.CorrelationID == "" || ex.Remediation == "" {
				t.Fatalf("incomplete example error: %+v", ex)
			}
		}
	})

	t.Run("internal-api.json decodes into protocol structs", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(fixturesDir, "internal-api.json"))
		if err != nil {
			t.Fatalf("read internal-api.json: %v", err)
		}
		var doc struct {
			Version                 int                              `json:"version"`
			TrustedHeaders          []string                         `json:"trustedHeaders"`
			Health                  protocol.HealthResponse          `json:"health"`
			FileUploadResponse      protocol.FileStageEntry          `json:"fileUploadResponse"`
			DownloadsHeader         []protocol.FileStageEntry        `json:"downloadsHeader"`
			MCPQueryModes           []string                         `json:"mcpQueryModes"`
			VPNRulesRequest         protocol.VPNRulesRequest         `json:"vpnRulesRequest"`
			VPNRulesResponse        protocol.VPNRulesResponse        `json:"vpnRulesResponse"`
			LoopbackCARequest       protocol.LoopbackCARequest       `json:"loopbackCARequest"`
			TunnelLocalPortsRequest protocol.TunnelLocalPortsRequest `json:"tunnelLocalPortsRequest"`
			ModeBDialRequest        protocol.ModeBDialRequest        `json:"modeBDialRequest"`
			ModeBDialAckOk          protocol.ModeBDialAck            `json:"modeBDialAckOk"`
			ModeBDialAckError       protocol.ModeBDialAck            `json:"modeBDialAckError"`
			LiveSessionsResponse    protocol.LiveSessionsResponse    `json:"liveSessionsResponse"`
			LiveHeartbeatRequest    protocol.LiveHeartbeatRequest    `json:"liveHeartbeatRequest"`
			LiveHeartbeatResponse   protocol.LiveHeartbeatResponse   `json:"liveHeartbeatResponse"`
			LiveRenameRequest       protocol.LiveRenameRequest       `json:"liveRenameRequest"`
			LiveRenameResponse      protocol.LiveRenameResponse      `json:"liveRenameResponse"`
			TakeoverRequest         protocol.TakeoverRequest         `json:"takeoverRequest"`
			TakeoverResponse        protocol.TakeoverResponse        `json:"takeoverResponse"`
			TakeoverWaitResponse    protocol.TakeoverWaitResponse    `json:"takeoverWaitResponse"`
			LiveIdleClosedResponse  protocol.LiveIdleClosedResponse  `json:"liveIdleClosedResponse"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("strict decode internal-api.json: %v", err)
		}
		if doc.Version != protocol.ProtocolVersion {
			t.Fatalf("version=%d, want %d", doc.Version, protocol.ProtocolVersion)
		}
		if !reflect.DeepEqual(doc.TrustedHeaders, protocol.TrustedHeaders) {
			t.Fatalf("trustedHeaders mismatch: fixture=%v, go=%v", doc.TrustedHeaders, protocol.TrustedHeaders)
		}
		if !doc.Health.OK || doc.Health.PlaywrightVersion != "1.65.2" {
			t.Fatalf("unexpected health fixture: %+v", doc.Health)
		}
		if len(doc.DownloadsHeader) != 1 || doc.ModeBDialAckError.Error == nil {
			t.Fatalf("missing download or error ack fixtures")
		}
		if !doc.VPNRulesRequest.LoopbackTLS {
			t.Fatalf("expected vpnRulesRequest.loopbackTls == true in fixture")
		}
		if doc.LoopbackCARequest.CertPEM == "" || !doc.TunnelLocalPortsRequest.HasLocalPorts {
			t.Fatalf("missing loopbackCARequest or tunnelLocalPortsRequest fixture fields: ca=%+v lp=%+v",
				doc.LoopbackCARequest, doc.TunnelLocalPortsRequest)
		}
		if !doc.ModeBDialRequest.TLS || doc.ModeBDialRequest.ServerName != "localhost" || len(doc.ModeBDialRequest.ALPN) != 2 {
			t.Fatalf("unexpected modeBDialRequest TLS fixture: %+v", doc.ModeBDialRequest)
		}
		if !doc.ModeBDialAckOk.OK || !doc.ModeBDialAckOk.TLS || doc.ModeBDialAckOk.NegotiatedALPN != "http/1.1" {
			t.Fatalf("unexpected modeBDialAckOk TLS fixture: %+v", doc.ModeBDialAckOk)
		}
		if len(doc.LiveHeartbeatResponse.Extended) != 1 || doc.LiveRenameResponse.SessionName != "checkout-payment" {
			t.Fatalf("unexpected live heartbeat/rename fixtures: hb=%+v ren=%+v", doc.LiveHeartbeatResponse, doc.LiveRenameResponse)
		}
		if len(doc.LiveSessionsResponse.Sessions) != 1 || doc.LiveSessionsResponse.Sessions[0].SessionName != "checkout-payment" || doc.LiveSessionsResponse.Sessions[0].AgentName != "antigravity" {
			t.Fatalf("unexpected liveSessionsResponse metadata: %+v", doc.LiveSessionsResponse.Sessions)
		}
		if doc.TakeoverWaitResponse.Status != "released" || doc.TakeoverWaitResponse.HumanActions == nil || len(doc.TakeoverWaitResponse.HumanActions.Inputs) != 1 || !doc.TakeoverWaitResponse.HumanActions.Inputs[0].Redacted {
			t.Fatalf("unexpected takeoverWaitResponse fixture: %+v", doc.TakeoverWaitResponse)
		}
		if !doc.LiveIdleClosedResponse.IdleClosed || doc.LiveIdleClosedResponse.IdleTimeoutSec != 300 {
			t.Fatalf("unexpected liveIdleClosedResponse fixture: %+v", doc.LiveIdleClosedResponse)
		}
	})
}

func TestHealthResponseOptionalZeroFieldsRoundTrip(t *testing.T) {
	t.Parallel()

	raw := `{
		"ok": true,
		"protocolVersion": 1,
		"serverVersion": "1.0.0",
		"playwrightVersion": "1.65.2",
		"toolMode": "code",
		"workers": { "warm": 1, "active": 1, "max": 6, "draining": 0 },
		"sessions": { "active": 0, "queued": 0 },
		"memoryWorkingSetPct": 12.5,
		"memoryUsedMiB": 512,
		"memoryLimitMiB": 4096,
		"memorySource": "cgroup-v2",
		"shmPct": 0.0,
		"shmUsedMiB": 0,
		"shmTotalMiB": 1024,
		"cpuPct": 0.0,
		"cpuCores": 4.0,
		"loadAvg1m": 0.0,
		"filesFreeMiB": 4096,
		"uptimeSec": 0,
		"thresholds": {
			"memoryAdmissionPct": 80,
			"shmAdmissionPct": 80,
			"minFilesFreeMiB": 1024,
			"maxSessions": 0
		}
	}`

	var decoded protocol.HealthResponse
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict decode HealthResponse: %v", err)
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal HealthResponse: %v", err)
	}
	var roundTripped map[string]any
	if err := json.Unmarshal(encoded, &roundTripped); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}
	for _, key := range []string{"shmUsedMiB", "cpuPct", "loadAvg1m", "uptimeSec", "memoryUsedMiB", "memoryLimitMiB", "shmTotalMiB", "cpuCores", "thresholds"} {
		if _, ok := roundTripped[key]; !ok {
			t.Fatalf("expected key %q preserved across round-trip, got %s", key, string(encoded))
		}
	}
	workers := roundTripped["workers"].(map[string]any)
	if _, ok := workers["draining"]; !ok {
		t.Fatalf("expected zero workers.draining preserved, got %s", string(encoded))
	}
	thresholds := roundTripped["thresholds"].(map[string]any)
	if _, ok := thresholds["maxSessions"]; !ok {
		t.Fatalf("expected zero thresholds.maxSessions preserved, got %s", string(encoded))
	}
}
