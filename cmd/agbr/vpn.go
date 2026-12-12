// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

type vpnMutateParams struct {
	Add          bool
	IsCIDR       bool
	Value        string
	ProfileName  string
	ProfilesPath string
	WorkDir      string
	IO           cliIO
}

func runVPN(args []string, ioCfg cliIO) int {
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr vpn <add|remove|list|test> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		fmt.Fprintln(ioCfg.stdout, "usage: agbr vpn <add|remove|list|test> [flags]")
		return exitOK
	case "add":
		return runVPNMutate(true, rest, ioCfg)
	case "remove", "rm":
		return runVPNMutate(false, rest, ioCfg)
	case "list", "ls":
		return runVPNList(rest, ioCfg)
	case "test":
		return runVPNTest(rest, ioCfg)
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown vpn subcommand %q (expected add, remove, list, or test)\n", sub)
		return exitUsage
	}
}

func runVPNMutate(isAdd bool, args []string, ioCfg cliIO) int {
	cmdName := "vpn add"
	if !isAdd {
		cmdName = "vpn remove"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profileName := fs.String("profile", "", "Profile name (used with --global)")
	global := fs.Bool("global", false, "Edit ~/.agbr/profiles.json instead of project .agbr.json")
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	workDir := fs.String("dir", "", "Working directory for .agbr.json")

	// Allow positional <domain|cidr> before flags (e.g. `agbr vpn add foo.internal --global`).
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(ioCfg.stderr, "usage: agbr %s <domain|cidr> [--profile <name>] [--global]\n", cmdName)
		return exitUsage
	}
	rawTarget := strings.TrimSpace(fs.Arg(0))

	isCIDR := strings.Contains(rawTarget, "/")
	var normalized string
	if isCIDR {
		prefixes, err := proxy.ParseCIDRList([]string{rawTarget})
		if err != nil || len(prefixes) != 1 {
			fmt.Fprintf(ioCfg.stderr, "invalid CIDR %q: %v\n", rawTarget, err)
			return exitUsage
		}
		normalized = prefixes[0].String()
	} else {
		norm, err := proxy.ValidateDomainPattern(rawTarget)
		if err != nil {
			fmt.Fprintf(ioCfg.stderr, "invalid domain pattern %q: %v\n", rawTarget, err)
			return exitUsage
		}
		normalized = norm
	}

	params := vpnMutateParams{
		Add:          isAdd,
		IsCIDR:       isCIDR,
		Value:        normalized,
		ProfileName:  *profileName,
		ProfilesPath: *profilesPath,
		WorkDir:      *workDir,
		IO:           ioCfg,
	}
	if *global {
		return mutateGlobalVPN(params)
	}
	return mutateProjectVPN(params)
}

func mutateProjectVPN(p vpnMutateParams) int {
	cwd := strings.TrimSpace(p.WorkDir)
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			fmt.Fprintf(p.IO.stderr, "error resolving cwd: %v\n", err)
			return exitRuntime
		}
	}

	projPath, cfg, err := client.FindProjectConfig(cwd)
	if err != nil {
		fmt.Fprintf(p.IO.stderr, "error loading project config: %v\n", err)
		return exitRuntime
	}
	if cfg == nil {
		projPath = filepath.Join(cwd, client.ProjectConfigFilename)
		cfg = &client.ProjectConfig{}
	}

	if p.IsCIDR {
		cfg.VPNCIDRs = mutateStringList(cfg.VPNCIDRs, p.Value, p.Add)
	} else {
		cfg.VPNDomains = mutateStringList(cfg.VPNDomains, p.Value, p.Add)
	}

	if err := client.SaveProjectConfig(projPath, cfg); err != nil {
		fmt.Fprintf(p.IO.stderr, "error writing %s: %v\n", projPath, err)
		return exitRuntime
	}
	action := "Added"
	if !p.Add {
		action = "Removed"
	}
	fmt.Fprintf(p.IO.stdout, "%s %s in %s\n", action, p.Value, projPath)
	return exitOK
}

func mutateGlobalVPN(p vpnMutateParams) int {
	pPath := strings.TrimSpace(p.ProfilesPath)
	if pPath == "" {
		var err error
		pPath, err = client.DefaultProfilesPath()
		if err != nil {
			fmt.Fprintf(p.IO.stderr, "error: %v\n", err)
			return exitRuntime
		}
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(p.IO.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	name := strings.TrimSpace(p.ProfileName)
	if name == "" {
		name = pf.DefaultProfile
	}
	prof, ok := pf.Profiles[name]
	if !ok {
		fmt.Fprintf(p.IO.stderr, "profile %q not found in %s\n", name, pPath)
		return exitRuntime
	}

	if p.IsCIDR {
		prof.VPNCIDRs = mutateStringList(prof.VPNCIDRs, p.Value, p.Add)
	} else {
		prof.VPNDomains = mutateStringList(prof.VPNDomains, p.Value, p.Add)
	}
	pf.Profiles[name] = prof

	if err := client.SaveProfiles(pPath, pf); err != nil {
		fmt.Fprintf(p.IO.stderr, "error saving %s: %v\n", pPath, err)
		return exitRuntime
	}
	action := "Added"
	if !p.Add {
		action = "Removed"
	}
	fmt.Fprintf(p.IO.stdout, "%s %s in global profile %q (%s)\n", action, p.Value, name, pPath)
	return exitOK
}

func runVPNList(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("vpn list", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	workDir := fs.String("dir", "", "Working directory for .agbr.json")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	resolveOpts, err := inlineFlags.resolveOptions(*workDir)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}

	if *asJSON {
		enc, _ := json.MarshalIndent(map[string]any{
			"profile":               eff.Name,
			"profilesPath":          eff.ProfilesPath,
			"projectConfigPath":     eff.ProjectConfigPath,
			"allowPorts":            eff.AllowPorts,
			"localPorts":            eff.LocalPorts,
			"localCa":               eff.LocalCA,
			"localTlsSpkiCount":     len(eff.LocalTLSSPKI),
			"localTlsInsecurePorts": eff.LocalTLSInsecurePorts,
			"vpnDomains":            eff.VPNDomains,
			"vpnCidrs":              eff.VPNCIDRStrings,
		}, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return exitOK
	}

	fmt.Fprintf(ioCfg.stdout, "Profile               : %s (%s)\n", eff.Name, eff.ProfilesPath)
	if eff.ProjectConfigPath != "" {
		fmt.Fprintf(ioCfg.stdout, "Project config        : %s\n", eff.ProjectConfigPath)
	}
	fmt.Fprintf(ioCfg.stdout, "allowPorts            : %v\n", eff.AllowPorts)
	fmt.Fprintf(ioCfg.stdout, "localPorts            : %v\n", eff.LocalPorts)
	fmt.Fprintf(ioCfg.stdout, "localCa               : %d %v\n", len(eff.LocalCA), eff.LocalCA)
	fmt.Fprintf(ioCfg.stdout, "localTlsSpki          : %d\n", len(eff.LocalTLSSPKI))
	fmt.Fprintf(ioCfg.stdout, "localTlsInsecurePorts : %v\n", eff.LocalTLSInsecurePorts)
	fmt.Fprintf(ioCfg.stdout, "vpnDomains            : %v\n", eff.VPNDomains)
	fmt.Fprintf(ioCfg.stdout, "vpnCidrs              : %v\n", eff.VPNCIDRStrings)
	return exitOK
}

func runVPNTest(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("vpn test", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	inlineFlags := registerInlineClientFlags(fs, "port")
	workDir := fs.String("dir", "", "Working directory for .agbr.json")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr vpn test <url> [--profile <name>] [--dir <dir>] [--json]")
		return exitUsage
	}
	rawURL := strings.TrimSpace(fs.Arg(0))
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		fmt.Fprintf(ioCfg.stderr, "invalid URL %q\n", fs.Arg(0))
		return exitUsage
	}
	host := proxy.NormalizeHost(parsed.Hostname())
	port := 80
	if strings.EqualFold(parsed.Scheme, "https") || strings.EqualFold(parsed.Scheme, "wss") {
		port = 443
	}
	if pStr := parsed.Port(); pStr != "" {
		p, pErr := strconv.Atoi(pStr)
		if pErr != nil || p < 1 || p > 65535 {
			fmt.Fprintf(ioCfg.stderr, "invalid port in URL %q\n", fs.Arg(0))
			return exitUsage
		}
		port = p
	}

	resolveOpts, err := inlineFlags.resolveOptions(*workDir)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitUsage
	}
	eff, err := client.ResolveEffectiveProfile(resolveOpts)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}

	route, reason := evaluateVPNRoute(eff, host, port)
	if *asJSON {
		enc, _ := json.MarshalIndent(map[string]any{
			"url":     rawURL,
			"host":    host,
			"port":    port,
			"profile": eff.Name,
			"route":   route,
			"reason":  reason,
		}, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return exitOK
	}
	fmt.Fprintf(ioCfg.stdout, "URL    : %s (%s:%d)\n", rawURL, host, port)
	fmt.Fprintf(ioCfg.stdout, "Route  : %s\n", route)
	fmt.Fprintf(ioCfg.stdout, "Reason : %s\n", reason)
	return exitOK
}

func evaluateVPNRoute(eff *client.EffectiveProfile, host string, port int) (string, string) {
	if proxy.IsLoopbackHost(host) {
		for _, p := range eff.LocalPorts {
			if p == port {
				return "loopback", fmt.Sprintf("loopback host matches workstation localPorts (%d)", port)
			}
		}
		return "blocked", fmt.Sprintf("loopback host port %d is not in localPorts %v", port, eff.LocalPorts)
	}

	inAllowPorts := false
	for _, p := range eff.AllowPorts {
		if p == port {
			inAllowPorts = true
			break
		}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		unmapped := ip.Unmap()
		for _, pfx := range eff.VPNCIDRs {
			if pfx.Contains(unmapped) {
				if !inAllowPorts {
					return "blocked", fmt.Sprintf("matches vpnCidrs (%s) but port %d is not in allowPorts %v", pfx.String(), port, eff.AllowPorts)
				}
				return "mode_b", fmt.Sprintf("IP %s matches vpnCidrs (%s) and port %d is allowed", unmapped.String(), pfx.String(), port)
			}
		}
		if err := proxy.NewDirectSSRFPolicy(nil)(unmapped); err != nil {
			return "blocked", fmt.Sprintf("private/reserved IP %s not in vpnCidrs; blocked by Direct SSRF guard", unmapped.String())
		}
		return "direct", fmt.Sprintf("public IP %s exits directly from server (subject to server DIRECT_ALLOW_PORTS)", unmapped.String())
	}

	if proxy.MatchDomain(host, eff.VPNDomains) {
		if !inAllowPorts {
			return "blocked", fmt.Sprintf("domain %q matches vpnDomains but port %d is not in allowPorts %v", host, port, eff.AllowPorts)
		}
		return "mode_b", fmt.Sprintf("domain %q matches vpnDomains and port %d is allowed", host, port)
	}
	return "direct", fmt.Sprintf("domain %q does not match vpnDomains; exits directly from server (subject to server SSRF & DIRECT_ALLOW_PORTS)", host)
}

func mutateStringList(list []string, target string, add bool) []string {
	var out []string
	found := false
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			found = true
			if add {
				out = append(out, target)
			}
			continue
		}
		out = append(out, item)
	}
	if add && !found {
		out = append(out, target)
	}
	return out
}

func reorderSinglePositional(args []string) []string {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return append(append([]string(nil), args[1:]...), args[0])
	}
	return args
}
