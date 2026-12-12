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
	"os"
	"path/filepath"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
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
	aiClient := fs.String("client", "claude", "Target MCP client snippet: claude | cursor | antigravity | codex | vscode | windsurf | zed | opencode | claude-desktop")
	writeCfg := fs.Bool("write", false, "Write MCP server entry into the selected client's config file")
	configPath := fs.String("config-path", "", "Override MCP config file path when --write is set")
	keyStdin := fs.Bool("key-stdin", false, "Read connect key from stdin (first line)")
	keyFile := fs.String("key-file", "", "Read connect key from a file")
	skipCheck := fs.Bool("skip-check", false, "Skip live connectivity check during init")
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	target := strings.TrimSpace(*sshArg)
	endpointURL := strings.TrimSpace(*urlArg)
	if target == "" && endpointURL == "" {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr init (--ssh <alias|user@host|local> | --url <https://...|wss://...>) [--profile <name>] [--port 9300] [--client claude|cursor|antigravity|codex|vscode|windsurf|zed|opencode|claude-desktop] [--write] [--key-stdin|--key-file <path>]")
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
	name := strings.TrimSpace(*profileName)
	if name == "" {
		if transport == client.TransportLocal {
			name = "local"
		} else {
			name = "prod"
		}
	}

	clientKind := strings.ToLower(strings.TrimSpace(*aiClient))
	if _, _, err := renderMCPClientConfig(clientKind, name); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}

	rawKey, err := resolveInitKey(*keyStdin, *keyFile, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error reading connect key: %v\n", err)
		return exitRuntime
	}
	if _, err := auth.ParseConnectKey(rawKey); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: invalid connect key format: %v\n", err)
		return exitUsage
	}

	savedPath, err := upsertProfile(initProfileInput{
		ProfilesPath:  *profilesPath,
		Name:          name,
		Transport:     transport,
		SSHTarget:     sshTarget,
		EndpointURL:   endpointURL,
		TLSCAFile:     client.ExpandHomePath(strings.TrimSpace(*tlsCA)),
		TLSClientCert: client.ExpandHomePath(strings.TrimSpace(*tlsCert)),
		TLSClientKey:  client.ExpandHomePath(strings.TrimSpace(*tlsKey)),
		Port:          *port,
		ConnectKey:    rawKey,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error saving profile: %v\n", err)
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Saved profile %q (%s) to %s\n", name, transport, savedPath)

	if !*skipCheck {
		if err := verifyInitConnection(ctx, savedPath, name, ioCfg); err != nil {
			fmt.Fprintf(ioCfg.stderr, "%v\n", err)
			return exitRuntime
		}
	}

	return applyMCPClientConfig(mcpConfigTarget{
		ClientKind:  clientKind,
		ProfileName: name,
		Write:       *writeCfg,
		ConfigPath:  strings.TrimSpace(*configPath),
	}, ioCfg)
}

func upsertProfile(in initProfileInput) (string, error) {
	pPath := strings.TrimSpace(in.ProfilesPath)
	if pPath == "" {
		var err error
		pPath, err = client.DefaultProfilesPath()
		if err != nil {
			return "", err
		}
	}

	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("load %s: %w", pPath, err)
		}
		pf = &client.ProfilesFile{
			Version:        client.ProfilesVersion,
			DefaultProfile: in.Name,
			Profiles:       make(map[string]client.Profile),
		}
	}

	existing := pf.Profiles[in.Name]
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
	if err := client.SaveProfiles(pPath, pf); err != nil {
		return "", err
	}
	return pPath, nil
}

func verifyInitConnection(ctx context.Context, profilesPath, name string, ioCfg cliIO) error {
	eff, err := client.ResolveEffectiveProfile(client.ResolveOptions{
		ProfilesPath: profilesPath,
		ProfileName:  name,
	})
	if err != nil {
		return fmt.Errorf("profile validation error: %w", err)
	}
	tun, err := client.DialTunnel(ctx, client.DialOptions{
		Profile:        eff,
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
	ClientKind  string
	ProfileName string
	Write       bool
	ConfigPath  string
}

func applyMCPClientConfig(target mcpConfigTarget, ioCfg cliIO) int {
	snippet, defaultCfgPath, err := renderMCPClientConfig(target.ClientKind, target.ProfileName)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}

	if target.Write {
		dst := target.ConfigPath
		if dst == "" {
			dst = defaultCfgPath
		}
		if err := writeMCPClientConfig(target.ClientKind, dst, target.ProfileName); err != nil {
			fmt.Fprintf(ioCfg.stderr, "failed writing MCP config to %s: %v\n", dst, err)
			return exitRuntime
		}
		fmt.Fprintf(ioCfg.stdout, "Updated MCP client config: %s\n", dst)
		return exitOK
	}

	fmt.Fprintf(ioCfg.stdout, "\nAdd this MCP server entry for %s (or re-run with --write):\n\n%s\n", target.ClientKind, snippet)
	return exitOK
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

func resolveAgbrCommand() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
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

func formatCodexTOMLBlock(profileName string) string {
	return fmt.Sprintf("[mcp_servers.agbr-kit]\ncommand = %q\nargs = [\"mcp\", \"--profile\", %q]\n", resolveAgbrCommand(), profileName)
}

func upsertCodexTOMLBlock(existing, block string) string {
	const header = "[mcp_servers.agbr-kit]"
	idx := strings.Index(existing, header)
	if idx < 0 {
		trimmed := strings.TrimRight(existing, "\r\n")
		if trimmed == "" {
			return block
		}
		return trimmed + "\n\n" + block
	}
	afterHeader := existing[idx+len(header):]
	endOffset := len(existing)
	lines := strings.SplitAfter(afterHeader, "\n")
	pos := idx + len(header)
	for i, line := range lines {
		if i > 0 {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				endOffset = pos
				break
			}
		}
		pos += len(line)
	}
	prefix := strings.TrimRight(existing[:idx], "\r\n")
	suffix := strings.TrimLeft(existing[endOffset:], "\r\n")
	var out strings.Builder
	if prefix != "" {
		out.WriteString(prefix)
		out.WriteString("\n\n")
	}
	out.WriteString(block)
	if suffix != "" {
		out.WriteString("\n")
		out.WriteString(suffix)
	}
	return out.String()
}

func renderMCPClientConfig(clientKind, profileName string) (string, string, error) {
	if !isSupportedMCPClient(clientKind) {
		return "", "", fmt.Errorf("unsupported --client %q (expected claude, cursor, antigravity, codex, vscode, windsurf, zed, opencode, or claude-desktop)", clientKind)
	}
	args := []string{"mcp", "--profile", profileName}
	cmdBin := resolveAgbrCommand()
	defaultPath := client.ExpandHomePath(defaultClientConfigHint(clientKind))
	if clientKind == "codex" {
		return formatCodexTOMLBlock(profileName), defaultPath, nil
	}
	topKey, serverCfg := buildClientStdioEntry(clientKind, cmdBin, args, nil)
	entry := map[string]any{
		topKey: map[string]any{
			"agbr-kit": serverCfg,
		},
	}
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("marshal MCP config snippet: %w", err)
	}
	return string(raw), defaultPath, nil
}

func writeMCPClientConfig(clientKind, path, profileName string) error {
	writeOpts := fileutil.AtomicWriteOptions{Perm: 0o600, DirPerm: 0o700, ChownUID: -1, ChownGID: -1}
	if clientKind == "codex" {
		existing, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		updated := upsertCodexTOMLBlock(string(existing), formatCodexTOMLBlock(profileName))
		return fileutil.WriteAtomic(path, []byte(updated), writeOpts)
	}

	root := make(map[string]any)
	if existing, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &root); err != nil {
			return fmt.Errorf("parse existing %s: %w", path, err)
		}
	}
	topKey, serverCfg := buildClientStdioEntry(clientKind, resolveAgbrCommand(), []string{"mcp", "--profile", profileName}, nil)
	servers, ok := root[topKey].(map[string]any)
	if !ok {
		servers = make(map[string]any)
	}
	servers["agbr-kit"] = serverCfg
	root[topKey] = servers

	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fileutil.WriteAtomic(path, data, writeOpts)
}
