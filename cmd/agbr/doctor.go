// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

type doctorReport struct {
	OK      bool                     `json:"ok"`
	Profile map[string]any           `json:"profile,omitempty"`
	Tunnel  map[string]any           `json:"tunnel,omitempty"`
	Health  *protocol.HealthResponse `json:"health,omitempty"`
	TestURL map[string]any           `json:"testUrl,omitempty"`
	Error   string                   `json:"error,omitempty"`
}

func runDoctor(ctx context.Context, args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	workDir := fs.String("dir", "", "Working directory for .agbr.json")
	testURL := fs.String("test-url", "", "Optional internal URL to test Mode B or localPorts reachability")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	report := doctorReport{}
	emitJSON := func(code int) int {
		enc, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return code
	}

	if !*asJSON {
		fmt.Fprintln(ioCfg.stdout, "[1/4] Checking profile and project config...")
	}
	resolveOpts, err := inlineFlags.resolveOptions(*workDir)
	if err != nil {
		report.Error = err.Error()
		if *asJSON {
			return emitJSON(exitRuntime)
		}
		fmt.Fprintf(ioCfg.stderr, "  FAIL: %v\n", err)
		return exitRuntime
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		report.Error = err.Error()
		if *asJSON {
			return emitJSON(exitRuntime)
		}
		fmt.Fprintf(ioCfg.stderr, "  FAIL: %v\n", err)
		return exitRuntime
	}
	report.Profile = map[string]any{
		"name":                  eff.Name,
		"transport":             eff.Profile.Transport,
		"port":                  eff.Profile.RemotePort,
		"endpointUrl":           eff.Profile.EndpointURL,
		"vpnDomains":            len(eff.VPNDomains),
		"vpnCidrs":              len(eff.VPNCIDRs),
		"localPorts":            eff.LocalPorts,
		"localCa":               len(eff.LocalCA),
		"localTlsSpki":          len(eff.LocalTLSSPKI),
		"localTlsInsecurePorts": eff.LocalTLSInsecurePorts,
	}
	if !*asJSON {
		fmt.Fprintf(ioCfg.stdout, "  OK: profile=%s transport=%s port=%d vpnDomains=%d vpnCidrs=%d localPorts=%v localCa=%d localTlsSpki=%d localTlsInsecurePorts=%v\n",
			eff.Name, eff.Profile.Transport, eff.Profile.RemotePort, len(eff.VPNDomains), len(eff.VPNCIDRs), eff.LocalPorts,
			len(eff.LocalCA), len(eff.LocalTLSSPKI), eff.LocalTLSInsecurePorts)
		fmt.Fprintln(ioCfg.stdout, "[2/4] Dialing tunnel & authenticating connect key...")
	}

	sshBin, sshExtraArgs := inlineFlags.sshDialArgs()
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        eff,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		YamuxLogOutput: ioCfg.stderr,
	})
	if err != nil {
		report.Error = err.Error()
		if *asJSON {
			return emitJSON(exitRuntime)
		}
		fmt.Fprintf(ioCfg.stderr, "  FAIL: %v\n", err)
		return exitRuntime
	}
	defer tun.Close()
	report.Tunnel = map[string]any{
		"tunnelId":        tun.TunnelID,
		"protocolVersion": protocol.ProtocolVersion,
	}
	if !*asJSON {
		fmt.Fprintf(ioCfg.stdout, "  OK: tunnelId=%s protocolVersion=%d\n", tun.TunnelID, protocol.ProtocolVersion)
		fmt.Fprintln(ioCfg.stdout, "[3/4] Querying remote /health...")
	}

	health, err := tun.FetchHealth(ctx)
	report.Health = health
	if health != nil && !health.RendererReady() {
		state := "not_tested"
		if probe := health.BrowserReadiness; probe != nil {
			state = probe.State + ": " + probe.Reason
		}
		err = fmt.Errorf("sandboxed renderer is not ready (%s); connectivity alone does not establish readiness", state)
	}
	if err != nil {
		report.Error = err.Error()
		if *asJSON {
			return emitJSON(exitRuntime)
		}
		fmt.Fprintf(ioCfg.stderr, "  FAIL: %v\n", err)
		return exitRuntime
	}
	workerCap := health.Workers.Warm
	if health.Workers.Max > 0 {
		workerCap = health.Workers.Max
	}
	if !*asJSON {
		fmt.Fprintf(ioCfg.stdout, "  OK: sandboxed renderer preflight passed; server=%s playwright=%s workers=%d/%d sessions=%d(q:%d) mem=%.1f%% shm=%.1f%% freeDisk=%dMiB\n",
			health.ServerVersion, health.PlaywrightVersion,
			health.Workers.Active, workerCap,
			health.Sessions.Active, health.Sessions.Queued,
			health.MemoryWorkingSetPct, health.ShmPct, health.FilesFreeMiB)
	}

	if strings.TrimSpace(*testURL) == "" {
		report.OK = true
		if *asJSON {
			return emitJSON(exitOK)
		}
		fmt.Fprintln(ioCfg.stdout, "[4/4] Mode B test URL skipped (pass --test-url <url> to test private routing).")
		return exitOK
	}

	if !*asJSON {
		fmt.Fprintf(ioCfg.stdout, "[4/4] Testing Mode B reachability for %s...\n", *testURL)
	}
	if err := runDoctorModeBTest(ctx, tun, *testURL); err != nil {
		report.TestURL = map[string]any{"url": *testURL, "ok": false, "error": err.Error()}
		report.Error = err.Error()
		if *asJSON {
			return emitJSON(exitRuntime)
		}
		fmt.Fprintf(ioCfg.stderr, "  FAIL: %v\n", err)
		return exitRuntime
	}
	report.TestURL = map[string]any{"url": *testURL, "ok": true}
	report.OK = true
	if *asJSON {
		return emitJSON(exitOK)
	}
	fmt.Fprintf(ioCfg.stdout, "  OK: Mode B dial succeeded for %s\n", *testURL)
	return exitOK
}

func runDoctorModeBTest(ctx context.Context, tun *client.Tunnel, rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid --test-url %q", rawURL)
	}
	host := parsed.Hostname()
	isTLS := strings.EqualFold(parsed.Scheme, "https") || strings.EqualFold(parsed.Scheme, "wss")
	port := 80
	if isTLS {
		port = 443
	}
	if pStr := parsed.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid port in --test-url %q", rawURL)
		}
		port = p
	}

	clientEnd, dialerEnd := net.Pipe()
	defer clientEnd.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	go tun.ModeBDialer.HandleStream(dialCtx, dialerEnd)

	if err := protocol.WriteModeBDialRequest(clientEnd, protocol.ModeBDialRequest{
		Host: host,
		Port: port,
		TLS:  isTLS && proxy.IsLoopbackHost(host),
	}); err != nil {
		return err
	}
	ack, err := protocol.ReadModeBDialAck(clientEnd)
	if err != nil {
		return err
	}
	if !ack.OK {
		if ack.Error != nil {
			return ack.Error
		}
		return fmt.Errorf("Mode B dial rejected for %s:%d", host, port)
	}
	return nil
}
