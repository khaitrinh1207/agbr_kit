// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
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
	case "restart":
		return runRestartCmd(ctx, rest, ioCfg)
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
	case "config":
		return runConfigCmd(ctx, rest, ioCfg)
	case "backup":
		return runBackupCmd(ctx, rest, ioCfg)
	case "restore":
		return runRestoreCmd(ctx, rest, ioCfg)
	case "support-bundle":
		return runSupportBundleCmd(ctx, rest, ioCfg)
	case "init":
		return runInit(ctx, rest, ioCfg)
	case "profile":
		return runProfileCmd(rest, ioCfg)
	case "sessions":
		return runSessionsCmd(ctx, rest, ioCfg)
	case "mcp":
		return runMCPCmd(ctx, rest, ioCfg)
	case "ui":
		return runUICmd(ctx, rest, ioCfg)
	case "journal":
		return runJournalCmd(ctx, rest, ioCfg)
	case "vpn":
		return runVPN(rest, ioCfg)
	case "doctor":
		return runDoctor(ctx, rest, ioCfg)
	case "mcp-config":
		return runMCPConfigCmd(rest, ioCfg)
	case "completion":
		return runCompletionCmd(rest, ioCfg)
	case "version", "--version", "-v":
		return runVersionCmd(rest, ioCfg)
	case "help", "--help", "-h":
		if sub == "help" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") && rest[0] != "help" {
			return runCLI(ctx, []string{rest[0], "--help"}, ioCfg)
		}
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
  setup          Configure Docker stack, auto-size RAM/shm, mint initial connect key, start services
  start          Start agbr-kit containers and verify /health
  stop           Stop containers while preserving keys.json and config
  restart        Recreate containers (applying .env changes) and verify /health
  status         Show Compose container state and /health telemetry (--json)
  logs           Stream agbr-gateway / agbr-browser logs
  upgrade        Pull and apply updated images with 60s health verification and auto-rollback
  destroy        Stop containers and remove volumes (--purge deletes state directory)
  keys           Manage connect keys: create | list | rotate <kid> | revoke <kid>
  config         Read or update server .env settings: get | set | list
  backup         Archive server state directory (compose, .env, seccomp, keys.json) to 0600 tar.gz
  restore        Restore server state directory from a verified backup archive
  support-bundle Collect redacted server diagnostics archive (zero secrets/keys/hashes)

Client commands (run on developer workstation):
  mcp            Run stdio MCP bridge (supports --env-file, --ssh/--url + AGBR_KEY, or profile)
  mcp-config     Print or --write MCP client config (claude|cursor|antigravity|codex|vscode|windsurf|zed|opencode|claude-desktop)
  init           Configure a profile in ~/.agbr/profiles.json and MCP client entry
  profile        Manage profiles: list | use | show | remove | rename
  sessions       Inspect or manage live browser sessions: list | close | rename
  ui             Open local Live View & Takeover web console over an independent tunnel
  journal        Approve a Live View to see typed values: approve <code>
  vpn           Manage & test Mode B routing rules: add | remove | list | test <url>
  doctor         Verify transport, auth, server health, and optional --test-url reachability (--json)
  completion     Generate shell completions: bash | zsh | fish | powershell
  version        Print CLI and protocol version (--json)
`)
}

func runVersionCmd(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}
	if *asJSON {
		enc, _ := json.MarshalIndent(map[string]any{
			"version":         version,
			"protocolVersion": protocol.ProtocolVersion,
		}, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return exitOK
	}
	fmt.Fprintf(ioCfg.stdout, "agbr %s (protocol v%d)\n", version, protocol.ProtocolVersion)
	return exitOK
}

func parseFlagSet(fs *flag.FlagSet, args []string, errOut io.Writer, allowExtraArgs bool) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, false
		}
		return exitUsage, false
	}
	if !allowExtraArgs && fs.NArg() > 0 {
		fmt.Fprintf(errOut, "unexpected arguments for %s: %s\n", fs.Name(), strings.Join(fs.Args(), " "))
		return exitUsage, false
	}
	return exitOK, true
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

	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}
	if _, err := setup.StatusWithOptions(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}, *asJSON); err != nil {
		if !*asJSON {
			fmt.Fprintf(ioCfg.stderr, "status failed: %v\n", err)
		}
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	case "help", "--help", "-h":
		fmt.Fprintln(ioCfg.stdout, "usage: agbr keys <create|list|rotate|revoke> [flags]")
		return exitOK
	case "create":
		fs := flag.NewFlagSet("keys create", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		clientID := fs.String("client-id", "", "Optional explicit clientId (defaults to client-<kid>)")
		label := fs.String("label", "default", "Human-readable key label")
		expires := fs.String("expires", "", "Optional key TTL duration (e.g. 30d, 720h, 24h)")
		noDirectHTTP := fs.Bool("no-direct-http", false, "Deny Direct Streamable HTTP /mcp for this key")
		noModeB := fs.Bool("no-mode-b", false, "Deny Mode B private VPN routing for this key")
		noLocalPorts := fs.Bool("no-local-ports", false, "Deny workstation localhost port forwarding for this key")
		allowedModes := fs.String("allowed-modes", "", "Optional comma-separated allowed MCP modes (code,classic)")
		maxTunnels := fs.Int("max-tunnels", 0, "Optional maximum concurrent tunnels for this key (0 = unlimited)")
		maxDirect := fs.Int("max-direct-sessions", 0, "Optional maximum concurrent Direct HTTP sessions (0 = unlimited)")
		printConfig := fs.Bool("print-config", false, "Print copy-paste agbr-kit JSON snippet")
		asJSON := fs.Bool("json", false, "Emit JSON output")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		var expiresAt *time.Time
		if strings.TrimSpace(*expires) != "" {
			d, err := parseFlexibleDuration(*expires)
			if err != nil {
				fmt.Fprintf(ioCfg.stderr, "invalid --expires: %v\n", err)
				return exitUsage
			}
			t := time.Now().UTC().Add(d)
			expiresAt = &t
		}
		var scopes *auth.KeyScopes
		modesList := client.ParseCSVList(*allowedModes)
		for _, m := range modesList {
			lm := strings.ToLower(m)
			if lm != toolModeCode && lm != toolModeClassic {
				fmt.Fprintf(ioCfg.stderr, "invalid --allowed-modes entry %q (expected code or classic)\n", m)
				return exitUsage
			}
		}
		if *maxTunnels < 0 || *maxDirect < 0 {
			fmt.Fprintln(ioCfg.stderr, "--max-tunnels and --max-direct-sessions must be >= 0")
			return exitUsage
		}
		if *noDirectHTTP || *noModeB || *noLocalPorts || len(modesList) > 0 || *maxTunnels > 0 || *maxDirect > 0 {
			scopes = &auth.KeyScopes{
				AllowedModes:      modesList,
				MaxTunnels:        *maxTunnels,
				MaxDirectSessions: *maxDirect,
			}
			falseVal := false
			if *noDirectHTTP {
				scopes.AllowDirectHTTP = &falseVal
			}
			if *noModeB {
				scopes.AllowModeB = &falseVal
			}
			if *noLocalPorts {
				scopes.AllowLocalPorts = &falseVal
			}
		}
		if _, _, err := setup.KeysCreate(ctx, setup.KeysCreateOptions{
			StateDir:    *stateDir,
			ClientID:    *clientID,
			Label:       *label,
			ExpiresAt:   expiresAt,
			Scopes:      scopes,
			PrintConfig: *printConfig,
			JSON:        *asJSON,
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
		asJSON := fs.Bool("json", false, "Emit JSON output")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if _, err := setup.KeysListWithOptions(ctx, setup.LifecycleOptions{
			StateDir: *stateDir,
			Stdout:   ioCfg.stdout,
			Stderr:   ioCfg.stderr,
		}, *asJSON); err != nil {
			fmt.Fprintf(ioCfg.stderr, "keys list failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	case "rotate":
		fs := flag.NewFlagSet("keys rotate", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		grace := fs.String("grace", "", "Optional grace period keeping old key active (e.g. 24h, 7d)")
		expires := fs.String("expires", "", "Optional expiration TTL for the replacement key (e.g. 90d)")
		asJSON := fs.Bool("json", false, "Emit JSON output")
		if err := fs.Parse(reorderSinglePositional(rest)); err != nil {
			return exitUsage
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(ioCfg.stderr, "usage: agbr keys rotate <kid> [--grace <dur>] [--expires <dur>] [--state-dir <dir>] [--json]")
			return exitUsage
		}
		var graceDur time.Duration
		if strings.TrimSpace(*grace) != "" {
			d, err := parseFlexibleDuration(*grace)
			if err != nil {
				fmt.Fprintf(ioCfg.stderr, "invalid --grace: %v\n", err)
				return exitUsage
			}
			graceDur = d
		}
		var expiresAt *time.Time
		if strings.TrimSpace(*expires) != "" {
			d, err := parseFlexibleDuration(*expires)
			if err != nil {
				fmt.Fprintf(ioCfg.stderr, "invalid --expires: %v\n", err)
				return exitUsage
			}
			t := time.Now().UTC().Add(d)
			expiresAt = &t
		}
		if _, _, err := setup.KeysRotateWithOptions(ctx, setup.KeysRotateOptions{
			LifecycleOptions: setup.LifecycleOptions{
				StateDir: *stateDir,
				Stdout:   ioCfg.stdout,
				Stderr:   ioCfg.stderr,
			},
			GracePeriod: graceDur,
			ExpiresAt:   expiresAt,
			JSON:        *asJSON,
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
	maxContextsFlag := fs.Int("max-contexts", 0, "Maximum concurrent named subagent contexts (default 16, env: AGBR_MAX_CONTEXTS)")
	noLiveView := fs.Bool("no-live-view", false, "Disable client-hosted browser_live_view console")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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
	// The bridge opens the tunnel in the background: MCP clients give up on a server that does not
	// answer `initialize` in time, and then nobody sees why the connection failed.
	tunMgr := newTunnelManager(ctx, tunnelManagerOptions{
		Label:          "mcp",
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

	maxContexts := *maxContextsFlag
	if maxContexts == 0 {
		if rawMax := strings.TrimSpace(inlineFlags.envLookup(client.EnvMaxContexts)); rawMax != "" {
			parsedMax, parseErr := strconv.Atoi(rawMax)
			if parseErr != nil || parsedMax < 1 || parsedMax > 128 {
				fmt.Fprintf(ioCfg.stderr, "[agbr mcp] invalid %s %q (expected 1..128)\n", client.EnvMaxContexts, rawMax)
				return exitUsage
			}
			maxContexts = parsedMax
		}
	} else if maxContexts < 1 || maxContexts > 128 {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] invalid --max-contexts %d (expected 1..128)\n", maxContexts)
		return exitUsage
	}

	var liveStarter mcpbridge.LiveViewStarter
	var onBrowserActivity func(context.Context)
	if !*noLiveView {
		liveStarter = liveMgr.StartOrRefresh
		onBrowserActivity = liveMgr.EnsureStartedAsync
	}

	bridge, err := mcpbridge.NewBridge(mcpbridge.BridgeOptions{
		Client:              &http.Client{Transport: tunMgr},
		QueryString:         queryString,
		Sandbox:             sandbox,
		LiveViewStarter:     liveStarter,
		OnBrowserActivity:   onBrowserActivity,
		Reconnector:         tunMgr.ReconnectOnce,
		TunnelState:         tunMgr.State,
		ConnectInBackground: true,
		Version:             version,
		MaxNamedContexts:    maxContexts,
		Stdin:               ioCfg.stdin,
		Stdout:              ioCfg.stdout,
		Stderr:              ioCfg.stderr,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] bridge init error: %v\n", err)
		return exitRuntime
	}
	// `agbr journal approve` reaches this process here; without it Live View shows no typed values.
	ownerDir, err := ui.OwnerChannelDir()
	if err == nil {
		var ownerChannel *ui.OwnerChannel
		if ownerChannel, err = ui.ListenOwnerChannel(ownerDir, bridge.ApproveJournalAccess); err == nil {
			defer ownerChannel.Close()
		}
	}
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] journal values cannot be approved from this process: %v\n", err)
	}
	if err := bridge.Run(ctx); err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr mcp] bridge error: %v\n", err)
		return exitRuntime
	}
	if permErr := tunMgr.PermanentError(); permErr != nil && ctx.Err() == nil {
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
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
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

	targetHash := ui.ComputeTargetHash(targetFingerprintForUI(uiEff, sshBin, sshExtraArgs))
	reg, regErr := ui.NewRegistry("")
	var cookieSecret string
	if regErr == nil && reg != nil {
		if sec, secErr := reg.LoadOrCreateCookieSecret(targetHash); secErr == nil {
			cookieSecret = sec
		} else {
			fmt.Fprintf(ioCfg.stderr, "[agbr ui] warning: could not persist Live View cookie secret: %v\n", secErr)
		}
	}

	uiSrv, err := ui.NewServer(ui.ServerOptions{
		Transport:         reconn,
		UpstreamHost:      protocol.GatewayVirtualHost,
		Port:              uiPort,
		FallbackEphemeral: !portSet && uiPort > 0,
		OnPortFallback: func(requested, actual int, cause error) {
			fmt.Fprintf(ioCfg.stderr, "[agbr ui] warning: Live View port 127.0.0.1:%d unavailable (%v); falling back to 127.0.0.1:%d\n", requested, cause, actual)
		},
		NonceTTL:      ui.ParseNonceTTL(inlineFlags.envLookup(ui.EnvNonceTTLSec)),
		SessionCookie: cookieSecret,
		HealthCheck:   reconn.PermanentError,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] init error: %v\n", err)
		return exitRuntime
	}
	if err := uiSrv.Start(); err != nil {
		fmt.Fprintf(ioCfg.stderr, "[agbr ui] start error: %v\n", err)
		return exitRuntime
	}

	if regErr == nil && reg != nil {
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
	fmt.Fprintf(ioCfg.stdout, "agbr-kit Live View (one-time link):\n  %s\n", liveURL)
	if !*noOpen {
		if err := ui.OpenBrowser(liveURL); err != nil {
			fmt.Fprintf(ioCfg.stderr, "[agbr ui] could not open OS browser automatically: %v\n", err)
		}
	}

	<-ctx.Done()
	return exitOK
}
