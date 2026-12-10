// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
		fmt.Fprintln(ioCfg.stderr, "usage: agbr vpn <add|remove|list> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "add":
		return runVPNMutate(true, rest, ioCfg)
	case "remove", "rm":
		return runVPNMutate(false, rest, ioCfg)
	case "list", "ls":
		return runVPNList(rest, ioCfg)
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown vpn subcommand %q (expected add, remove, or list)\n", sub)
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
