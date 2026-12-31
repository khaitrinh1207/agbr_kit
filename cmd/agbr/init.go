// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
)

type initProfileInput struct {
	ProfilesPath  string
	Name          string
	Transport     string
	SSHTarget     string
	EndpointURL   string
	TLSCAFile     string
	TLSClientCert string
	TLSClientKey  string
	Port          int
	ConnectKey    string
}

func runInit(ctx context.Context, args []string, ioCfg cliIO) int {
	if rejectRawKeyFlag(args, ioCfg.stderr) {
		return exitUsage
	}

	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	sshArg := fs.String("ssh", "", "SSH target alias/host (from ~/.ssh/config or user@host), or 'local' for local Docker")
	urlArg := fs.String("url", "", "HTTPS/WSS gateway endpoint URL (e.g. wss://browser.example.com/v1/tunnel-ws)")
	tlsCA := fs.String("tls-ca", "", "Custom PEM CA bundle path for --url TLS verification")
	tlsCert := fs.String("tls-client-cert", "", "Client certificate PEM path for mTLS --url connections")
	tlsKey := fs.String("tls-client-key", "", "Client private key PEM path for mTLS --url connections")
	profileName := fs.String("profile", "", "Profile name to save in ~/.agbr/profiles.json")
	port := fs.Int("port", client.DefaultRemotePort, "Gateway loopback port on target host")
	aiClient := fs.String("client", "", "Agents to set up, comma separated, or all (--write asks at a terminal; otherwise claude): "+clientNames())
	scopeArg := fs.String("scope", "", "Where the MCP entry goes: global (all projects, default) | workspace (current directory)")
	writeCfg := fs.Bool("write", false, "Write MCP server entry into the selected client's config file")
	configPath := fs.String("config-path", "", "Override MCP config file path when --write is set")
	keyStdin := fs.Bool("key-stdin", false, "Read connect key from stdin (first line)")
	keyFile := fs.String("key-file", "", "Read connect key from a file")
	newKey := fs.Bool("new-key", false, "Create a fresh connect key over SSH instead of reusing the saved one")
	skipCheck := fs.Bool("skip-check", false, "Skip live connectivity check during init")
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	target := strings.TrimSpace(*sshArg)
	endpointURL := strings.TrimSpace(*urlArg)
	if target == "" && endpointURL == "" {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr init (--ssh <alias|user@host|local> | --url <https://...|wss://...>) [--profile <name>] [--port 9300] [--client <agent,...>|all] [--scope global|workspace] [--write] [--key-stdin|--key-file <path>|--new-key]")
		return exitUsage
	}

	transport := client.TransportSSH
	sshTarget := target
	if endpointURL != "" {
		transport = client.TransportHTTPS
		sshTarget = ""
	} else if strings.EqualFold(target, client.TransportLocal) {
		transport = client.TransportLocal
		sshTarget = ""
	}
	// Settle the agents and their files before anything is created on the server.
	requestedScope := strings.ToLower(strings.TrimSpace(*scopeArg))
	// With --config-path the file is already chosen, so no other agent is guessed for it.
	agents, err := selectAgents(*aiClient, *writeCfg && strings.TrimSpace(*configPath) == "", ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}
	explicit := strings.TrimSpace(*aiClient) != "" && !strings.EqualFold(strings.TrimSpace(*aiClient), allAgents)
	targets, err := resolveAgentTargets(agentTargetRequest{
		Agents:     agents,
		Scope:      requestedScope,
		Explicit:   explicit,
		Write:      *writeCfg,
		ConfigPath: strings.TrimSpace(*configPath),
	}, ioCfg.stderr)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}
	if len(targets) > 1 && strings.TrimSpace(*configPath) != "" {
		fmt.Fprintln(ioCfg.stderr, "error: --config-path names one file, so choose one agent with --client")
		return exitUsage
	}
	if *port == 0 {
		*port = client.DefaultRemotePort
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintf(ioCfg.stderr, "error: invalid --port %d (expected 1..65535)\n", *port)
		return exitUsage
	}

	customProfiles := client.ExpandHomePath(strings.TrimSpace(*profilesPath))
	if customProfiles != "" {
		if customProfiles, err = filepath.Abs(customProfiles); err != nil {
			fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
			return exitRuntime
		}
	}
	// One spelling of the path from here on: what is checked is what gets read and written.
	*profilesPath = customProfiles
	if err := keepProfilesApart(customProfiles, targets); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}

	// VS Code writes a project file without --scope, so that is a per-project setup too.
	perProject := requestedScope == scopeWorkspace ||
		!slices.ContainsFunc(targets, func(t mcpConfigTarget) bool { return t.Scope.Scope != scopeWorkspace })
	name := strings.TrimSpace(*profileName)
	if name == "" && !perProject && requestedScope == "" &&
		slices.ContainsFunc(targets, func(t mcpConfigTarget) bool { return t.Scope.Scope == scopeWorkspace }) {
		// One profile cannot be both this project's and everyone else's without being asked for.
		fmt.Fprintln(ioCfg.stderr, "error: VS Code writes a project file and the other agents your user config; add --scope workspace, or name a shared profile with --profile")
		return exitUsage
	}
	if name == "" {
		switch {
		case perProject:
			// One profile per project, so projects can point at different servers.
			dir, err := os.Getwd()
			if err != nil {
				fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
				return exitRuntime
			}
			name = projectProfileName(dir)
		case transport == client.TransportLocal:
			name = "local"
		default:
			name = "prod"
		}
	}

	keyGiven := *keyStdin || strings.TrimSpace(*keyFile) != "" || strings.TrimSpace(os.Getenv(client.EnvKey)) != ""
	mintsKeys := !keyGiven && transport == client.TransportSSH
	if *newKey && !mintsKeys {
		fmt.Fprintln(ioCfg.stderr, "error: --new-key applies only to --ssh <user@host> without a supplied key")
		return exitUsage
	}

	// Read before minting, so an unreadable file never leaves an unused key on the server.
	existing, found, err := savedProfileNamed(*profilesPath, name)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	input := initProfileInput{
		ProfilesPath:  *profilesPath,
		Name:          name,
		Transport:     transport,
		SSHTarget:     sshTarget,
		EndpointURL:   endpointURL,
		TLSCAFile:     client.ExpandHomePath(strings.TrimSpace(*tlsCA)),
		TLSClientCert: client.ExpandHomePath(strings.TrimSpace(*tlsCert)),
		TLSClientKey:  client.ExpandHomePath(strings.TrimSpace(*tlsKey)),
		Port:          *port,
	}
	sameServer := found && input.samesServerAs(existing)
	if found && !sameServer && perProject && strings.TrimSpace(*profileName) == "" {
		fmt.Fprintf(ioCfg.stderr, "error: profile %q already points at another server; pass --profile to choose another name\n", name)
		return exitUsage
	}

	var rawKey string
	reusedKey, createdKey := false, false
	if mintsKeys {
		if !*newKey && sameServer {
			rawKey = existing.ConnectKey
			reusedKey = rawKey != ""
		}
		if reusedKey {
			fmt.Fprintf(ioCfg.stderr, "Reusing the connect key saved in profile %q (--new-key creates another).\n", name)
		} else {
			rawKey, err = createKeyOverSSH(ctx, sshTarget)
			switch {
			case errors.Is(err, errSSHFailed):
				fmt.Fprintf(ioCfg.stderr, "error: %v\nMake `ssh %s` log in with a key and without prompts, then run this again.\n", err, shellArg(sshTarget))
				return exitRuntime
			case err != nil:
				fmt.Fprintf(ioCfg.stderr, "note: could not create a key over SSH (%v); paste one instead.\n", err)
			default:
				createdKey = true
				fmt.Fprintf(ioCfg.stderr, "Created a connect key on %s over SSH.\n", sshTarget)
			}
		}
	}
	if rawKey == "" {
		if rawKey, err = resolveInitKey(*keyStdin, *keyFile, ioCfg); err != nil {
			fmt.Fprintf(ioCfg.stderr, "error reading connect key: %v\n", err)
			return exitRuntime
		}
	}
	if _, err := auth.ParseConnectKey(rawKey); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: invalid connect key format: %v\n", err)
		return exitUsage
	}

	input.ConnectKey = rawKey
	// A key created here is lost unless the profile gets saved.
	unusedKeyHint := func() {
		if key, err := auth.ParseConnectKey(rawKey); createdKey && err == nil {
			fmt.Fprintf(ioCfg.stderr, "The new key is unused. Revoke it with: %s\n", revokeCommand(sshTarget, key.Kid))
		}
	}

	// The check runs before saving, so a failure leaves a working profile as it was.
	if !*skipCheck {
		_, candidate, _, err := updatedProfiles(input)
		if err == nil {
			verify := func() error { return verifyInitConnection(ctx, candidate, name, ioCfg) }
			if createdKey {
				err = waitForNewKey(ctx, verify)
			} else {
				err = verify()
			}
		}
		if err != nil {
			// The tunnel's ssh output is part of the error and may repeat what was sent over it.
			fmt.Fprintf(ioCfg.stderr, "%s\nProfile %q was not changed; --skip-check saves it without checking.\n", redactKeys(err.Error()), name)
			unusedKeyHint()
			if reusedKey {
				fmt.Fprintln(ioCfg.stderr, "The saved key was reused; run again with --new-key to create a fresh one.")
			}
			return exitRuntime
		}
	}

	savedPath, dropped, err := upsertProfile(input)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error saving profile: %v\n", err)
		unusedKeyHint()
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Saved profile %q (%s) to %s\n", name, transport, savedPath)
	if len(dropped) > 0 {
		fmt.Fprintf(ioCfg.stderr, "note: profile %q now points at another server, so these were not carried over: %s. Add them again if the new server should have them.\n",
			name, strings.Join(dropped, ", "))
	}

	code := exitOK
	for _, target := range targets {
		target.ProfileName = name
		target.ProfilesPath = customProfiles
		target.Write = *writeCfg
		if applied := applyMCPClientConfig(target, ioCfg); applied != exitOK {
			code = applied
		}
	}
	route := "--ssh <user@host>"
	switch transport {
	case client.TransportHTTPS:
		route = "--url " + shellArg(endpointURL)
	case client.TransportLocal:
		route = "--ssh local"
	}
	if *port != client.DefaultRemotePort && transport != client.TransportHTTPS {
		route = fmt.Sprintf("%s --port %d", route, *port)
	}
	printAfterInit(ioCfg.stdout, afterInit{Profile: name, ProfilesPath: customProfiles, Route: route, Targets: targets})
	if customProfiles != "" && slices.ContainsFunc(targets, func(t mcpConfigTarget) bool { return t.Scope.Scope == scopeWorkspace }) {
		fmt.Fprintf(ioCfg.stderr, "note: the project file does not name your profiles file; set %s=%s for the agent.\n",
			client.EnvProfilesFile, shellArg(customProfiles))
	}
	return code
}

type agentTargetRequest struct {
	Agents     []string
	Scope      string
	Explicit   bool
	Write      bool
	ConfigPath string
}

// resolveAgentTargets gives each agent its config file and checks that it can be written. An agent
// picked by "all" or from the list is skipped when that fails; one named with --client is an error.
func resolveAgentTargets(req agentTargetRequest, stderr io.Writer) ([]mcpConfigTarget, error) {
	var targets []mcpConfigTarget
	for _, agent := range req.Agents {
		target, err := resolveAgentTarget(agent, req)
		if err != nil {
			if req.Explicit || len(req.Agents) == 1 {
				return nil, err
			}
			fmt.Fprintf(stderr, "note: skipping %s: %v\n", agent, err)
			continue
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil, errors.New("none of the selected agents can be set up")
	}
	return targets, nil
}

func resolveAgentTarget(agent string, req agentTargetRequest) (mcpConfigTarget, error) {
	cfg, err := resolveConfigTarget(agent, req.Scope)
	if err != nil {
		return mcpConfigTarget{}, err
	}
	target := mcpConfigTarget{ClientKind: agent, Scope: cfg, ConfigPath: req.ConfigPath}
	if !req.Write {
		return target, nil
	}
	// A dry merge finds an unreadable or unmergeable file before anything is created.
	snippet, err := renderMCPClientConfig(agent, "check", "", cfg.Scope)
	if err != nil {
		return mcpConfigTarget{}, err
	}
	resolved, err := writeDestination(target.path())
	if err != nil {
		return mcpConfigTarget{}, err
	}
	if _, err := mergedConfig(agent, resolved, snippet); err != nil {
		return mcpConfigTarget{}, err
	}
	return target, nil
}

// keepProfilesApart stops profiles.json, which holds the connect key, from being one of the files
// an agent entry is written to.
func keepProfilesApart(profilesPath string, targets []mcpConfigTarget) error {
	if profilesPath == "" {
		defaultPath, err := client.DefaultProfilesPath()
		if err != nil {
			return err
		}
		profilesPath = defaultPath
	}
	profiles, err := resolveAbsolutePath(profilesPath)
	if err != nil {
		return err
	}
	for _, target := range targets {
		config, err := resolveAbsolutePath(target.path())
		if err != nil {
			continue
		}
		a, aErr := os.Stat(profiles)
		b, bErr := os.Stat(config)
		if strings.EqualFold(config, profiles) || (aErr == nil && bErr == nil && os.SameFile(a, b)) {
			return fmt.Errorf("the profiles file holds the connect key and cannot also be the MCP config %s", target.path())
		}
	}
	return nil
}

func (t mcpConfigTarget) path() string {
	if t.ConfigPath != "" {
		return client.ExpandHomePath(t.ConfigPath)
	}
	return client.ExpandHomePath(t.Scope.Path)
}

// samesServerAs reports whether a saved profile already points where this run connects, reading
// the defaults a hand-written profile may leave out.
func (in initProfileInput) samesServerAs(p client.Profile) bool {
	transport := p.Transport
	if transport == "" {
		transport = client.TransportSSH
		if strings.TrimSpace(p.EndpointURL) != "" {
			transport = client.TransportHTTPS
		}
	}
	port := p.RemotePort
	if port <= 0 {
		port = client.DefaultRemotePort
	}
	return transport == in.Transport && p.SSHTarget == in.SSHTarget && p.EndpointURL == in.EndpointURL && port == in.Port
}

// grantsOf names what a profile lets its server reach beyond the defaults.
func grantsOf(p client.Profile) []string {
	var held []string
	if len(p.VPNDomains) > 0 {
		held = append(held, "VPN domains")
	}
	if len(p.VPNCIDRs) > 0 {
		held = append(held, "VPN CIDRs")
	}
	if len(p.AllowPorts) > 0 && !slices.Equal(p.AllowPorts, []int{80, 443}) {
		held = append(held, "allowed ports")
	}
	if len(p.LocalPorts) > 0 {
		held = append(held, "local ports")
	}
	if len(p.LocalCA)+len(p.LocalTLSSPKI)+len(p.LocalTLSInsecurePorts) > 0 {
		held = append(held, "local TLS settings")
	}
	return held
}

func upsertProfile(in initProfileInput) (string, []string, error) {
	pPath, pf, dropped, err := updatedProfiles(in)
	if err != nil {
		return "", nil, err
	}
	if err := client.SaveProfiles(pPath, pf); err != nil {
		return "", nil, err
	}
	return pPath, dropped, nil
}

// updatedProfiles returns the profiles file as it would be after this run, and the grants left
// behind because the profile moves to another server.
func updatedProfiles(in initProfileInput) (string, *client.ProfilesFile, []string, error) {
	pPath := strings.TrimSpace(in.ProfilesPath)
	if pPath == "" {
		var err error
		pPath, err = client.DefaultProfilesPath()
		if err != nil {
			return "", nil, nil, err
		}
	}

	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", nil, nil, fmt.Errorf("load %s: %w", pPath, err)
		}
		pf = &client.ProfilesFile{
			Version:        client.ProfilesVersion,
			DefaultProfile: in.Name,
			Profiles:       make(map[string]client.Profile),
		}
	}

	existing, found := pf.Profiles[in.Name]
	var dropped []string
	if found && !in.samesServerAs(existing) {
		// Permissions were granted to one server, so another one starts from the defaults.
		dropped = grantsOf(existing)
		existing = client.Profile{}
	}
	allowPorts := existing.AllowPorts
	if len(allowPorts) == 0 {
		allowPorts = []int{80, 443}
	}
	vpnDomains := existing.VPNDomains
	if vpnDomains == nil {
		vpnDomains = []string{}
	}
	vpnCIDRs := existing.VPNCIDRs
	if vpnCIDRs == nil {
		vpnCIDRs = []string{}
	}

	pf.Profiles[in.Name] = client.Profile{
		Transport:             in.Transport,
		SSHTarget:             in.SSHTarget,
		EndpointURL:           in.EndpointURL,
		TLSCAFile:             in.TLSCAFile,
		TLSClientCert:         in.TLSClientCert,
		TLSClientKey:          in.TLSClientKey,
		RemotePort:            in.Port,
		ConnectKey:            in.ConnectKey,
		VPNDomains:            vpnDomains,
		VPNCIDRs:              vpnCIDRs,
		AllowPorts:            allowPorts,
		LocalPorts:            existing.LocalPorts,
		LocalCA:               existing.LocalCA,
		LocalTLSSPKI:          existing.LocalTLSSPKI,
		LocalTLSInsecurePorts: existing.LocalTLSInsecurePorts,
	}
	if pf.DefaultProfile == "" {
		pf.DefaultProfile = in.Name
	}
	return pPath, pf, dropped, nil
}

func verifyInitConnection(ctx context.Context, profiles *client.ProfilesFile, name string, ioCfg cliIO) error {
	eff, err := client.ResolveEffectiveProfile(client.ResolveOptions{
		Profiles:    profiles,
		ProfileName: name,
	})
	if err != nil {
		return fmt.Errorf("profile validation error: %w", err)
	}
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        eff,
		SSHBinary:      sshBinary(),
		SSHExtraArgs:   sshOptions(),
		YamuxLogOutput: ioCfg.stderr,
	})
	if err != nil {
		return fmt.Errorf("connection check failed: %w", err)
	}
	defer tun.Close()

	health, err := tun.FetchHealth(ctx)
	if err != nil {
		return fmt.Errorf("health check failed: %w", err)
	}
	workerCap := health.Workers.Warm
	if health.Workers.Max > 0 {
		workerCap = health.Workers.Max
	}
	fmt.Fprintf(ioCfg.stdout, "Connection verified: protocol=v%d server=%s playwright=%s workers=%d/%d\n",
		health.ProtocolVersion, health.ServerVersion, health.PlaywrightVersion, health.Workers.Active, workerCap)
	return nil
}

type mcpConfigTarget struct {
	ClientKind   string
	ProfileName  string
	ProfilesPath string // set only for a --profiles-file override
	Scope        configTarget
	Write        bool
	ConfigPath   string
}

func applyMCPClientConfig(target mcpConfigTarget, ioCfg cliIO) int {
	snippet, err := renderMCPClientConfig(target.ClientKind, target.ProfileName, target.ProfilesPath, target.Scope.Scope)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}

	dst := target.path()
	if note := workspaceNotes[target.ClientKind]; note != "" && target.Scope.Scope == scopeWorkspace {
		fmt.Fprintf(ioCfg.stderr, "note: %s\n", note)
	}
	if target.ClientKind == "pi" {
		fmt.Fprintln(ioCfg.stderr, "note: Pi reads MCP servers from version 0.99; update an older Pi with: npm i -g @earendil-works/pi-coding-agent")
	}

	if target.Write {
		if err := writeMergedConfig(target.ClientKind, dst, snippet); err != nil {
			fmt.Fprintf(ioCfg.stderr, "failed writing MCP config to %s: %v\n", dst, err)
			return exitRuntime
		}
		fmt.Fprintf(ioCfg.stdout, "Updated MCP client config: %s\n", dst)
	} else {
		fmt.Fprintf(ioCfg.stdout, "\nAdd this MCP server entry to %s (or re-run with --write):\n\n%s\n", dst, snippet)
	}
	return exitOK
}

type afterInit struct {
	Profile      string
	ProfilesPath string
	Route        string
	Targets      []mcpConfigTarget
}

func printAfterInit(out io.Writer, done afterInit) {
	profile := shellArg(done.Profile)
	custom := ""
	if done.ProfilesPath != "" {
		custom = " --profiles-file " + shellArg(done.ProfilesPath)
	}
	fmt.Fprintf(out, "Check the connection any time: npx -y @agbr-kit/mcp doctor --profile %s%s\n", profile, custom)
	var shared []string
	for _, target := range done.Targets {
		if target.Scope.Scope == scopeWorkspace {
			shared = append(shared, target.ClientKind)
		}
	}
	if len(shared) > 0 {
		fmt.Fprintf(out, "Others who clone this project run: npx -y @agbr-kit/mcp init %s --client %s --scope workspace --profile %s --write\n",
			done.Route, strings.Join(shared, ","), profile)
	}
}

var (
	// Letters of any language stay, so a project name remains recognisable.
	unsafeProfileChars = regexp.MustCompile(`[^\p{L}\p{M}\p{N}._-]+`)
	plainShellArg      = regexp.MustCompile(`^[\p{L}\p{M}\p{N}._/:@=+,-]+$`)
)

func projectProfileName(dir string) string {
	name := strings.Trim(unsafeProfileChars.ReplaceAllString(filepath.Base(dir), "-"), "-")
	if name == "" {
		return "project"
	}
	return name
}

// shellArg quotes a value placed in a command that a person or an agent is told to run.
func shellArg(value string) string {
	// A backslash separates paths on Windows and escapes in a POSIX shell.
	checked := value
	if runtime.GOOS == "windows" {
		checked = strings.ReplaceAll(value, `\`, "/")
	}
	if plainShellArg.MatchString(checked) {
		return value
	}
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(value, `"`, "") + `"`
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func resolveInitKey(fromStdin bool, keyFile string, ioCfg cliIO) (string, error) {
	if fromStdin {
		reader := bufio.NewReader(ioCfg.stdin)
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", fmt.Errorf("stdin empty: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	if trimmedFile := client.ExpandHomePath(keyFile); trimmedFile != "" {
		raw, err := os.ReadFile(trimmedFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if envKey := strings.TrimSpace(os.Getenv("AGBR_KEY")); envKey != "" {
		return envKey, nil
	}
	return readSecretPrompt(ioCfg.stdin, ioCfg.stderr, "Enter agbr-kit connect key (agbr_v1_...): ")
}

func agbrCommandFor(exe string) string {
	if strings.TrimSpace(exe) == "" {
		return "agbr"
	}
	base := filepath.Base(exe)
	// Keep plain "agbr" during `go test` binaries or standard system PATH dirs;
	// use the absolute path when installed in user-local dirs (e.g. ~/.local/bin) that GUI apps omit from PATH.
	if base != "agbr" && base != "agbr.exe" {
		return "agbr"
	}
	dir := filepath.Clean(filepath.Dir(exe))
	switch dir {
	case "/usr/local/bin", "/usr/bin", "/opt/homebrew/bin":
		return "agbr"
	default:
		return exe
	}
}

func renderMCPClientConfig(clientKind, profileName, profilesPath, scope string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		exe = ""
	}
	cmd, args, env := stdioLauncher(exe, scope, runtime.GOOS)
	args = append(args, "--profile", profileName)
	// A project file is shared, so it never names a path on this machine.
	if profilesPath != "" && scope != scopeWorkspace {
		args = append(args, "--profiles-file", profilesPath)
	}
	if clientKind == "codex" {
		return renderCodexStdioTOML(cmd, args, env), nil
	}
	topKey, serverCfg := buildClientStdioEntry(clientKind, cmd, args, env)
	raw, err := json.MarshalIndent(wrapServerEntry(clientKind, topKey, serverCfg), "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal MCP config snippet: %w", err)
	}
	return string(raw), nil
}
