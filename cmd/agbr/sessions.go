// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func runSessionsCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr sessions <list|close|rename> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		fmt.Fprintln(ioCfg.stdout, "usage: agbr sessions <list|close|rename> [flags]")
		return exitOK
	case "list", "ls":
		return runSessionsList(ctx, rest, ioCfg)
	case "close", "kill":
		return runSessionsClose(ctx, rest, ioCfg)
	case "rename":
		return runSessionsRename(ctx, rest, ioCfg)
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown sessions subcommand %q (expected list, close, or rename)\n", sub)
		return exitUsage
	}
}

func dialControlTunnel(ctx context.Context, inlineFlags *inlineClientFlags, ioCfg cliIO) (*client.Tunnel, int) {
	resolveOpts, err := inlineFlags.resolveOptions("")
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "config error: %v\n", err)
		return nil, exitRuntime
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "config error: %v\n", err)
		return nil, exitRuntime
	}
	sshBin, sshExtraArgs := inlineFlags.sshDialArgs()
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        stripProfileForUI(eff),
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		YamuxLogOutput: ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "tunnel error: %v\n", err)
		return nil, exitRuntime
	}
	return tun, exitOK
}

func runSessionsList(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("sessions list", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	includeIdle := fs.Bool("include-idle", false, "Include idle sessions without open browser pages")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}

	tun, code := dialControlTunnel(ctx, inlineFlags, ioCfg)
	if code != exitOK {
		return code
	}
	defer tun.Close()

	reqURL := "http://" + protocol.GatewayVirtualHost + "/api/live/sessions"
	if *includeIdle {
		reqURL += "?includeIdle=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "request error: %v\n", err)
		return exitRuntime
	}
	resp, err := tun.Client.Do(req)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "list sessions failed: %v\n", err)
		return exitRuntime
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "read response failed: %v\n", err)
		return exitRuntime
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(ioCfg.stderr, "list sessions failed (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return exitRuntime
	}
	if *asJSON {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "", "  ") == nil {
			fmt.Fprintf(ioCfg.stdout, "%s\n", pretty.String())
		} else {
			fmt.Fprintf(ioCfg.stdout, "%s\n", strings.TrimSpace(string(body)))
		}
		return exitOK
	}

	var parsed struct {
		Sessions []protocol.LiveSessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		fmt.Fprintf(ioCfg.stderr, "decode sessions response: %v\n", err)
		return exitRuntime
	}
	if len(parsed.Sessions) == 0 {
		fmt.Fprintln(ioCfg.stdout, "No active browser sessions.")
		return exitOK
	}
	for _, s := range parsed.Sessions {
		status := s.Status
		if s.TakeoverActive {
			status = "takeover"
		} else if s.TakeoverWaitActive {
			status = "waiting-human"
		} else if status == "" {
			status = "live"
		}
		label := s.SessionName
		if label == "" {
			label = "-"
		}
		activeURL := ""
		if len(s.Pages) > 0 {
			idx := s.ActivePageIndex
			if idx < 0 || idx >= len(s.Pages) {
				idx = 0
			}
			activeURL = s.Pages[idx].URL
		}
		fmt.Fprintf(ioCfg.stdout, "%s\tname=%q\tmode=%s\tstatus=%s\turl=%s\n", s.ID, label, s.ToolMode, status, activeURL)
	}
	return exitOK
}

func runSessionsClose(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("sessions close", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr sessions close <sessionId> [connection flags]")
		return exitUsage
	}
	sessionID := strings.TrimSpace(fs.Arg(0))
	tun, code := dialControlTunnel(ctx, inlineFlags, ioCfg)
	if code != exitOK {
		return code
	}
	defer tun.Close()

	reqURL := "http://" + protocol.GatewayVirtualHost + "/api/live/close/" + url.PathEscape(sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "request error: %v\n", err)
		return exitRuntime
	}
	resp, err := tun.Client.Do(req)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "close session failed: %v\n", err)
		return exitRuntime
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(ioCfg.stderr, "close session failed (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Closed session %s\n", sessionID)
	return exitOK
}

func runSessionsRename(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("sessions rename", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	if err := fs.Parse(reorderLeadingPositionals(args, 2)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr sessions rename <sessionId> <name> [connection flags]")
		return exitUsage
	}
	sessionID := strings.TrimSpace(fs.Arg(0))
	newName := strings.TrimSpace(fs.Arg(1))

	tun, code := dialControlTunnel(ctx, inlineFlags, ioCfg)
	if code != exitOK {
		return code
	}
	defer tun.Close()

	payload, _ := json.Marshal(map[string]string{"name": newName})
	reqURL := "http://" + protocol.GatewayVirtualHost + "/api/live/rename/" + url.PathEscape(sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "request error: %v\n", err)
		return exitRuntime
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := tun.Client.Do(req)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "rename session failed: %v\n", err)
		return exitRuntime
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(ioCfg.stderr, "rename session failed (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Renamed session %s -> %q\n", sessionID, newName)
	return exitOK
}
