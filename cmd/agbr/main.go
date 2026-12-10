// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/mcpbridge"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/setup"
	"github.com/khaitrinh1207/agbr_kit/internal/ui"
)

const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
)

var version = "1.0.0"

type cliIO struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	code := runCLI(ctx, os.Args[1:], cliIO{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
	})
	os.Exit(code)
}

func runCLI(ctx context.Context, args []string, ioCfg cliIO) int {
	if len(args) == 0 {
		printUsage(ioCfg.stderr)
		return exitUsage
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "setup":
		return runSetupCmd(ctx, rest, ioCfg)
	case "start":
		return runStartCmd(ctx, rest, ioCfg)
	case "stop":
		return runStopCmd(ctx, rest, ioCfg)
	case "status":
		return runStatusCmd(ctx, rest, ioCfg)
	case "logs":
		return runLogsCmd(ctx, rest, ioCfg)
	case "upgrade":
		return runUpgradeCmd(ctx, rest, ioCfg)
	case "destroy":
		return runDestroyCmd(ctx, rest, ioCfg)
	case "keys":
		return runKeysCmd(ctx, rest, ioCfg)
	case "init":
		return runInit(ctx, rest, ioCfg)
	case "mcp":
		return runMCPCmd(ctx, rest, ioCfg)
	case "ui":
		return runUICmd(ctx, rest, ioCfg)
	case "vpn":
		return runVPN(rest, ioCfg)
	case "doctor":
		return runDoctor(ctx, rest, ioCfg)
	case "mcp-config":
		return runMCPConfigCmd(rest, ioCfg)
	case "version", "--version", "-v":
		fmt.Fprintf(ioCfg.stdout, "agbr %s (protocol v%d)\n", version, protocol.ProtocolVersion)
		return exitOK
	case "help", "--help", "-h":
		printUsage(ioCfg.stdout)
		return exitOK
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown command %q\n\n", sub)
		printUsage(ioCfg.stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `agbr — Remote Browser Sandbox

Server commands (run on VPS or Docker host):
  setup      Configure Docker stack, auto-size RAM/shm, mint initial connect key, start services
  start      Start agbr_kit containers and verify /health
  stop       Stop containers while preserving keys.json and config
  status     Show Compose container state and /health telemetry
  logs       Stream agbr-gateway / agbr-browser logs
  upgrade    Pull and apply updated images with 60s health verification
  destroy    Stop containers and remove volumes (--purge deletes state directory)
  keys       Manage connect keys: create | list | rotate <kid> | revoke <kid>

Client commands (run on developer workstation):
  mcp        Run stdio MCP bridge (supports --env-file, inline --ssh + AGBR_KEY, or profile)
  mcp-config Print ready-to-paste MCP client JSON/TOML (claude|cursor|antigravity|codex)
  init       Configure a profile in ~/.agbr/profiles.json and MCP client entry
  ui         Open local Live View & Takeover web console over an independent tunnel
  vpn        Manage Mode B private routing rules: add | remove | list
  doctor     Verify transport, auth, server health, and optional --test-url reachability
  version    Print CLI and protocol version
`)
}

func runSetupCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	autoShort := fs.Bool("a", false, "Non-interactive auto-sizing setup")
	autoLong := fs.Bool("auto", false, "Non-interactive auto-sizing setup")
	noInstallDocker := fs.Bool("no-install-docker", false, "Do not install Docker automatically if missing")
	rotateKey := fs.Bool("rotate-key", false, "Rotate the existing connect key on re-run")
	stateDir := fs.String("state-dir", "", "Override server state directory")
	port := fs.Int("port", setup.DefaultGatewayPort, "Gateway loopback port")
	ramMiB := fs.Int("ram-mib", 0, "Override browser RAM ceiling in MiB")
	ttlMin := fs.Int("ttl-min", setup.DefaultSessionTTLMinutes, "Idle session TTL in minutes")
	label := fs.String("label", "default", "Initial connect key label")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	_, err := setup.RunSetup(ctx, setup.SetupOptions{
		Auto:            *autoShort || *autoLong,
		NoInstallDocker: *noInstallDocker,
		RotateKey:       *rotateKey,
		StateDir:        *stateDir,
		GatewayPort:     *port,
		RAMCeilingMiB:   *ramMiB,
		SessionTTLMin:   *ttlMin,
		KeyLabel:        *label,
		Stdin:           ioCfg.stdin,
		Stdout:          ioCfg.stdout,
		Stderr:          ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "setup failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runStartCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Start(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "start failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runStopCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Stop(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "stop failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runStatusCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Status(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "status failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runLogsCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	service := fs.String("service", "", "Optional service name (agbr-gateway or agbr-browser)")
	followShort := fs.Bool("f", false, "Follow log output")
	followLong := fs.Bool("follow", false, "Follow log output")
	tail := fs.Int("tail", 100, "Number of lines to show from the end of logs")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Logs(ctx, setup.LogsOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		Service:          *service,
		Follow:           *followShort || *followLong,
		Tail:             *tail,
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "logs failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runUpgradeCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	ver := fs.String("version", "", "Target image tag or sha256 digest")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Upgrade(ctx, setup.UpgradeOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		Version:          *ver,
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "upgrade failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runDestroyCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("destroy", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	purge := fs.Bool("purge", false, "Delete the entire state directory including keys.json")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := setup.Destroy(ctx, setup.DestroyOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		Purge:            *purge,
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "destroy failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runKeysCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr keys <create|list|rotate|revoke> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "create":
		fs := flag.NewFlagSet("keys create", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		clientID := fs.String("client-id", "", "Optional explicit clientId (defaults to client-<kid>)")
		label := fs.String("label", "default", "Human-readable key label")
		printConfig := fs.Bool("print-config", false, "Print copy-paste agbr-kit JSON snippet")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if _, _, err := setup.KeysCreate(ctx, setup.KeysCreateOptions{
			StateDir:    *stateDir,
			ClientID:    *clientID,
			Label:       *label,
			PrintConfig: *printConfig,
			Stdout:      ioCfg.stdout,
			Stderr:      ioCfg.stderr,
		}); err != nil {
			fmt.Fprintf(ioCfg.stderr, "keys create failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	case "list", "ls":
		fs := flag.NewFlagSet("keys list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if _, err := setup.KeysList(ctx, setup.LifecycleOptions{
			StateDir: *stateDir,
			Stdout:   ioCfg.stdout,
			Stderr:   ioCfg.stderr,
		}); err != nil {
			fmt.Fprintf(ioCfg.stderr, "keys list failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	case "rotate":
		fs := flag.NewFlagSet("keys rotate", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		if err := fs.Parse(reorderSinglePositional(rest)); err != nil {
			return exitUsage
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(ioCfg.stderr, "usage: agbr keys rotate <kid> [--state-dir <dir>]")
			return exitUsage
		}
		if _, _, err := setup.KeysRotate(ctx, setup.LifecycleOptions{
			StateDir: *stateDir,
			Stdout:   ioCfg.stdout,
			Stderr:   ioCfg.stderr,
		}, fs.Arg(0)); err != nil {
			fmt.Fprintf(ioCfg.stderr, "keys rotate failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	case "revoke":
		fs := flag.NewFlagSet("keys revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		if err := fs.Parse(reorderSinglePositional(rest)); err != nil {
			return exitUsage
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(ioCfg.stderr, "usage: agbr keys revoke <kid> [--state-dir <dir>]")
			return exitUsage
		}
		if err := setup.KeysRevoke(ctx, setup.LifecycleOptions{
			StateDir: *stateDir,
			Stdout:   ioCfg.stdout,
			Stderr:   ioCfg.stderr,
		}, fs.Arg(0)); err != nil {
			fmt.Fprintf(ioCfg.stderr, "keys revoke failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown keys subcommand %q (expected create, list, rotate, revoke)\n", sub)
		return exitUsage
	}
}

func runMCPCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}

	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	uploadDir := fs.String("upload-dir", "", "Root directory permitted for browser_file_upload (default: cwd, env: AGBR_UPLOAD_DIR)")
	downloadDir := fs.String("download-dir", "", "Directory for downloaded files (default: OS user cache dir/agbr/downloads, env: AGBR_DOWNLOAD_DIR)")
	modeFlag := fs.String("mode", "", "Optional MCP tool mode override: code | classic (env: AGBR_MODE)")
	sessionNameFlag := fs.String("session-name", "", "Optional human-readable session label displayed in Live View (env: AGBR_SESSION_NAME)")
	timezoneFlag := fs.String("timezone", "", "Optional browser IANA timezoneId (e.g. Asia/Ho_Chi_Minh, env: AGBR_TIMEZONE)")
	localeFlag := fs.String("locale", "", "Optional browser BCP-47 locale (e.g. vi-VN, env: AGBR_LOCALE)")
	uiPortFlag := fs.Int("ui-port", ui.DefaultPort, "Preferred local loopback port for Live View UI (0 = ephemeral, env: AGBR_UI_PORT; falls back if busy)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	uiPortSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "ui-port" {
			uiPortSet = true
		}
	})

	resolveOpts, err := inlineFlags.resolveOptions("")
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] config error: %v\n", err)
		return exitRuntime
	}
	uiPort, err := resolveUIPort(*uiPortFlag, uiPortSet, inlineFlags.envLookup(ui.EnvPort))
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] %v\n", err)
		return exitUsage
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] config error: %v\n", err)
		return exitRuntime
	}

	resolvedUploadDir := client.ExpandHomePath(*uploadDir)
	if resolvedUploadDir == "" {
		resolvedUploadDir = client.ExpandHomePath(inlineFlags.envLookup(client.EnvUploadDir))
	}
	resolvedDownloadDir := client.ExpandHomePath(*downloadDir)
	if resolvedDownloadDir == "" {
		resolvedDownloadDir = client.ExpandHomePath(inlineFlags.envLookup(client.EnvDownloadDir))
	}
	sandbox, err := mcpbridge.NewFileSandbox(resolvedUploadDir, resolvedDownloadDir)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] sandbox error: %v\n", err)
		return exitRuntime
	}
	defer sandbox.Close()

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if mode == "" {
		mode = strings.ToLower(inlineFlags.envLookup(client.EnvMode))
	}
	q := url.Values{}
	if mode != "" {
		if mode != toolModeCode && mode != toolModeClassic {
			fmt.Fprintf(ioCfg.stderr, "[agbr mcp] invalid --mode %q (expected code or classic)\n", mode)
			return exitUsage
		}
		q.Set("mode", mode)
	}
	sessionName := strings.TrimSpace(*sessionNameFlag)
	if sessionName == "" {
		sessionName = strings.TrimSpace(inlineFlags.envLookup(client.EnvSessionName))
	}
	if sessionName == "" {
		sessionName = strings.TrimSpace(eff.SessionName)
	}
	if sessionName != "" {
		q.Set("session_name", sessionName)
	}
	timezone := strings.TrimSpace(*timezoneFlag)
	if timezone == "" {
		timezone = strings.TrimSpace(inlineFlags.envLookup(client.EnvTimezone))
	}
	if timezone == "" {
		timezone = strings.TrimSpace(eff.Timezone)
	}
	if timezone != "" {
		q.Set("timezone", timezone)
	}
	locale := strings.TrimSpace(*localeFlag)
	if locale == "" {
		locale = strings.TrimSpace(inlineFlags.envLookup(client.EnvLocale))
	}
	if locale == "" {
		locale = strings.TrimSpace(eff.Locale)
	}
	if locale != "" {
		q.Set("locale", locale)
	}
	queryString := q.Encode()

	sshBin, sshExtraArgs := inlineFlags.sshDialArgs()
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        eff,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		YamuxLogOutput: ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] tunnel error: %v\n", err)
		return exitRuntime
	}
	tunMgr := newTunnelManager(ctx, tunnelManagerOptions{
		Label:          "mcp",
		InitialTunnel:  tun,
		Profile:        eff,
		ResolveOpts:    &resolveOpts,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		Stderr:         ioCfg.stderr,
		AutoMonitor:    false,
		RetryGetOnDrop: false,
	})
	defer tunMgr.Close()

	nonceTTL := ui.ParseNonceTTL(inlineFlags.envLookup(ui.EnvNonceTTLSec))
	idleTimeout := ui.ParseIdleTimeout(inlineFlags.envLookup(ui.EnvIdleTimeout), ui.DefaultIdleTimeout)
	liveMgr := newLiveViewManager(eff, sshBin, sshExtraArgs, ioCfg.stderr)
	liveMgr.configure(liveViewConfig{
		ParentCtx:   ctx,
		ResolveOpts: &resolveOpts,
		UIPort:      uiPort,
		NonceTTL:    nonceTTL,
		IdleTimeout: idleTimeout,
	})
	defer liveMgr.Close()

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	go client.WatchRules(watchCtx, client.WatchRulesOptions{
		Resolve:  resolveOpts,
		Interval: client.DefaultWatchInterval,
		OnChange: func(rules client.VPNRuleSet) {
			if err := tunMgr.UpdateVPNRules(watchCtx, rules); err != nil {
				fmt.Fprintf(ioCfg.stderr, "[agbr mcp] failed pushing updated vpn rules: %v\n", err)
			}
		},
	})

	bridge, err := mcpbridge.NewBridge(mcpbridge.BridgeOptions{
		Client:          &http.Client{Transport: tunMgr},
		QueryString:     queryString,
		Sandbox:         sandbox,
		LiveViewStarter: liveMgr.StartOrRefresh,
		Reconnector:     tunMgr.ReconnectOnce,
		Stdin:           ioCfg.stdin,
		Stdout:          ioCfg.stdout,
		Stderr:          ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] bridge init error: %v\n", err)
		return exitRuntime
	}
	if err := bridge.Run(ctx); err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] bridge error: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runUICmd(ctx context.Context, args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}

	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "gateway-port")
	port := fs.Int("port", ui.DefaultPort, "Local loopback port for Live View UI (0 = ephemeral, env: AGBR_UI_PORT)")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the OS browser")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	portSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "port" {
			portSet = true
		}
	})

	resolveOpts, err := inlineFlags.resolveOptions("")
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] config error: %v\n", err)
		return exitRuntime
	}
	uiPort, err := resolveUIPort(*port, portSet, inlineFlags.envLookup(ui.EnvPort))
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] %v\n", err)
		return exitUsage
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] config error: %v\n", err)
		return exitRuntime
	}

	// Standalone Live View tunnels must never expose workstation Mode B, localPorts, or local TLS overrides.
	uiEff := stripProfileForUI(eff)

	sshBin, sshExtraArgs := inlineFlags.sshDialArgs()
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        uiEff,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		YamuxLogOutput: ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] tunnel error: %v\n", err)
		return exitRuntime
	}
	reconn := newTunnelManager(ctx, tunnelManagerOptions{
		Label:          "ui",
		InitialTunnel:  tun,
		Profile:        uiEff,
		ResolveOpts:    &resolveOpts,
		StripForUI:     true,
		SSHBinary:      sshBin,
		SSHExtraArgs:   sshExtraArgs,
		Stderr:         ioCfg.stderr,
		AutoMonitor:    true,
		RetryGetOnDrop: true,
	})
	defer reconn.Close()

	uiSrv, err := ui.NewServer(ui.ServerOptions{
		Transport:         reconn,
		UpstreamHost:      protocol.GatewayVirtualHost,
		Port:              uiPort,
		FallbackEphemeral: !portSet && uiPort > 0,
		OnPortFallback: func(requested, actual int, cause error) {
			fmt.Fprintf(ioCfg.stderr, "[agbr ui] warning: Live View port 127.0.0.1:%d unavailable (%v); falling back to 127.0.0.1:%d\n", requested, cause, actual)
		},
		NonceTTL:    ui.ParseNonceTTL(inlineFlags.envLookup(ui.EnvNonceTTLSec)),
		HealthCheck: reconn.PermanentError,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] init error: %v\n", err)
		return exitRuntime
	}
	if err := uiSrv.Start(); err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] start error: %v\n", err)
		return exitRuntime
	}

	targetHash := ui.ComputeTargetHash(targetFingerprintForUI(uiEff, sshBin, sshExtraArgs))
	if reg, regErr := ui.NewRegistry(""); regErr == nil {
		if err := reg.Write(ui.RegistryEntry{
			TargetHash:   targetHash,
			PID:          os.Getpid(),
			Port:         uiSrv.Port(),
			ControlToken: uiSrv.ControlToken(),
		}); err == nil {
			defer reg.DeleteIfOwned(targetHash, os.Getpid(), uiSrv.Port())
		}
	}

	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = uiSrv.Close(shutCtx)
	}()

	liveURL := uiSrv.URL()
	fmt.Fprintf(ioCfg.stdout, "agbr_kit Live View (one-time link):\n  %s\n", liveURL)
	if !*noOpen {
		if err := ui.OpenBrowser(liveURL); err != nil {
			fmt.Fprintf(ioCfg.stderr, "[agbr ui] could not open OS browser automatically: %v\n", err)
		}
	}

	<-ctx.Done()
	return exitOK
}
