// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"sort"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
)

func runProfileCmd(args []string, ioCfg cliIO) int {
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr profile <list|use|show|remove|rename> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		fmt.Fprintln(ioCfg.stdout, "usage: agbr profile <list|use|show|remove|rename> [flags]")
		return exitOK
	case "list", "ls":
		return runProfileList(rest, ioCfg)
	case "use":
		return runProfileUse(rest, ioCfg)
	case "show":
		return runProfileShow(rest, ioCfg)
	case "remove", "rm":
		return runProfileRemove(rest, ioCfg)
	case "rename", "mv":
		return runProfileRename(rest, ioCfg)
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown profile subcommand %q (expected list, use, show, remove, or rename)\n", sub)
		return exitUsage
	}
}

func maskConnectKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if parsed, err := auth.ParseConnectKey(trimmed); err == nil {
		return fmt.Sprintf("agbr_v1_%s_***", parsed.Kid)
	}
	return "***"
}

type maskedProfileView struct {
	Name                  string   `json:"name"`
	Default               bool     `json:"default"`
	Transport             string   `json:"transport"`
	SSHTarget             string   `json:"sshTarget,omitempty"`
	EndpointURL           string   `json:"endpointUrl,omitempty"`
	TLSCAFile             string   `json:"tlsCaFile,omitempty"`
	TLSClientCert         string   `json:"tlsClientCert,omitempty"`
	TLSClientKey          string   `json:"tlsClientKey,omitempty"`
	RemotePort            int      `json:"remotePort"`
	ConnectKeyMasked      string   `json:"connectKey"`
	VPNDomains            []string `json:"vpnDomains"`
	VPNCIDRs              []string `json:"vpnCidrs"`
	AllowPorts            []int    `json:"allowPorts"`
	LocalPorts            []int    `json:"localPorts,omitempty"`
	LocalCA               []string `json:"localCa,omitempty"`
	LocalTLSSPKI          []string `json:"localTlsSpki,omitempty"`
	LocalTLSInsecurePorts []int    `json:"localTlsInsecurePorts,omitempty"`
}

func toMaskedProfileView(name string, isDefault bool, p client.Profile) maskedProfileView {
	return maskedProfileView{
		Name:                  name,
		Default:               isDefault,
		Transport:             p.Transport,
		SSHTarget:             p.SSHTarget,
		EndpointURL:           p.EndpointURL,
		TLSCAFile:             p.TLSCAFile,
		TLSClientCert:         p.TLSClientCert,
		TLSClientKey:          p.TLSClientKey,
		RemotePort:            p.RemotePort,
		ConnectKeyMasked:      maskConnectKey(p.ConnectKey),
		VPNDomains:            p.VPNDomains,
		VPNCIDRs:              p.VPNCIDRs,
		AllowPorts:            p.AllowPorts,
		LocalPorts:            p.LocalPorts,
		LocalCA:               p.LocalCA,
		LocalTLSSPKI:          p.LocalTLSSPKI,
		LocalTLSInsecurePorts: p.LocalTLSInsecurePorts,
	}
}

func resolveProfilesPathArg(raw string) (string, error) {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return client.ExpandHomePath(trimmed), nil
	}
	return client.DefaultProfilesPath()
}

func runProfileList(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("profile list", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}

	pPath, err := resolveProfilesPathArg(*profilesPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	names := make([]string, 0, len(pf.Profiles))
	for name := range pf.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)

	if *asJSON {
		views := make([]maskedProfileView, 0, len(names))
		for _, n := range names {
			views = append(views, toMaskedProfileView(n, n == pf.DefaultProfile, pf.Profiles[n]))
		}
		enc, _ := json.MarshalIndent(map[string]any{
			"profilesPath":   pPath,
			"defaultProfile": pf.DefaultProfile,
			"profiles":       views,
		}, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return exitOK
	}

	if len(names) == 0 {
		fmt.Fprintf(ioCfg.stdout, "No profiles in %s\n", pPath)
		return exitOK
	}
	for _, n := range names {
		p := pf.Profiles[n]
		marker := " "
		if n == pf.DefaultProfile {
			marker = "*"
		}
		target := p.SSHTarget
		switch p.Transport {
		case client.TransportLocal:
			target = fmt.Sprintf("127.0.0.1:%d", p.RemotePort)
		case client.TransportHTTPS:
			target = p.EndpointURL
		}
		fmt.Fprintf(ioCfg.stdout, "%s %s\ttransport=%s\ttarget=%s\tkey=%s\n", marker, n, p.Transport, target, maskConnectKey(p.ConnectKey))
	}
	return exitOK
}

func runProfileUse(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("profile use", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr profile use <name> [--profiles-file <path>]")
		return exitUsage
	}
	name := strings.TrimSpace(fs.Arg(0))
	pPath, err := resolveProfilesPathArg(*profilesPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	if _, ok := pf.Profiles[name]; !ok {
		fmt.Fprintf(ioCfg.stderr, "profile %q not found in %s\n", name, pPath)
		return exitRuntime
	}
	pf.DefaultProfile = name
	if err := client.SaveProfiles(pPath, pf); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error saving %s: %v\n", pPath, err)
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Default profile set to %q (%s)\n", name, pPath)
	return exitOK
}

func runProfileShow(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("profile show", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr profile show [name] [--profiles-file <path>] [--json]")
		return exitUsage
	}
	pPath, err := resolveProfilesPathArg(*profilesPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	name := strings.TrimSpace(pf.DefaultProfile)
	if fs.NArg() == 1 {
		name = strings.TrimSpace(fs.Arg(0))
	}
	prof, ok := pf.Profiles[name]
	if !ok {
		fmt.Fprintf(ioCfg.stderr, "profile %q not found in %s\n", name, pPath)
		return exitRuntime
	}
	view := toMaskedProfileView(name, name == pf.DefaultProfile, prof)
	if *asJSON {
		enc, _ := json.MarshalIndent(view, "", "  ")
		fmt.Fprintf(ioCfg.stdout, "%s\n", string(enc))
		return exitOK
	}
	fmt.Fprintf(ioCfg.stdout, "Profile       : %s (default=%v)\n", view.Name, view.Default)
	fmt.Fprintf(ioCfg.stdout, "Transport     : %s\n", view.Transport)
	if view.SSHTarget != "" {
		fmt.Fprintf(ioCfg.stdout, "SSH Target    : %s\n", view.SSHTarget)
	}
	if view.EndpointURL != "" {
		fmt.Fprintf(ioCfg.stdout, "Endpoint URL  : %s\n", view.EndpointURL)
	}
	fmt.Fprintf(ioCfg.stdout, "Remote Port   : %d\n", view.RemotePort)
	fmt.Fprintf(ioCfg.stdout, "Connect Key   : %s\n", view.ConnectKeyMasked)
	fmt.Fprintf(ioCfg.stdout, "allowPorts    : %v\n", view.AllowPorts)
	fmt.Fprintf(ioCfg.stdout, "localPorts    : %v\n", view.LocalPorts)
	fmt.Fprintf(ioCfg.stdout, "vpnDomains    : %v\n", view.VPNDomains)
	fmt.Fprintf(ioCfg.stdout, "vpnCidrs      : %v\n", view.VPNCIDRs)
	return exitOK
}

func runProfileRemove(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("profile remove", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr profile remove <name> [--profiles-file <path>]")
		return exitUsage
	}
	name := strings.TrimSpace(fs.Arg(0))
	pPath, err := resolveProfilesPathArg(*profilesPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	if _, ok := pf.Profiles[name]; !ok {
		fmt.Fprintf(ioCfg.stderr, "profile %q not found in %s\n", name, pPath)
		return exitRuntime
	}
	delete(pf.Profiles, name)
	if pf.DefaultProfile == name {
		pf.DefaultProfile = ""
		if len(pf.Profiles) > 0 {
			names := make([]string, 0, len(pf.Profiles))
			for k := range pf.Profiles {
				names = append(names, k)
			}
			sort.Strings(names)
			pf.DefaultProfile = names[0]
		}
	}
	if err := client.SaveProfiles(pPath, pf); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error saving %s: %v\n", pPath, err)
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Removed profile %q from %s\n", name, pPath)
	return exitOK
}

func runProfileRename(args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("profile rename", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	profilesPath := fs.String("profiles-file", "", "Override profiles.json path")
	if err := fs.Parse(reorderLeadingPositionals(args, 2)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr profile rename <old> <new> [--profiles-file <path>]")
		return exitUsage
	}
	oldName := strings.TrimSpace(fs.Arg(0))
	newName := strings.TrimSpace(fs.Arg(1))
	if oldName == "" || newName == "" {
		fmt.Fprintln(ioCfg.stderr, "profile names cannot be empty")
		return exitUsage
	}
	pPath, err := resolveProfilesPathArg(*profilesPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return exitRuntime
	}
	pf, err := client.LoadProfiles(pPath)
	if err != nil {
		fmt.Fprintf(ioCfg.stderr, "error loading %s: %v\n", pPath, err)
		return exitRuntime
	}
	prof, ok := pf.Profiles[oldName]
	if !ok {
		fmt.Fprintf(ioCfg.stderr, "profile %q not found in %s\n", oldName, pPath)
		return exitRuntime
	}
	if _, exists := pf.Profiles[newName]; exists {
		fmt.Fprintf(ioCfg.stderr, "profile %q already exists in %s\n", newName, pPath)
		return exitRuntime
	}
	delete(pf.Profiles, oldName)
	pf.Profiles[newName] = prof
	if pf.DefaultProfile == oldName {
		pf.DefaultProfile = newName
	}
	if err := client.SaveProfiles(pPath, pf); err != nil {
		fmt.Fprintf(ioCfg.stderr, "error saving %s: %v\n", pPath, err)
		return exitRuntime
	}
	fmt.Fprintf(ioCfg.stdout, "Renamed profile %q -> %q in %s\n", oldName, newName, pPath)
	return exitOK
}

func reorderLeadingPositionals(args []string, maxPos int) []string {
	var pos []string
	var rest []string
	collecting := true
	for _, a := range args {
		if collecting && len(pos) < maxPos && !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		collecting = false
		rest = append(rest, a)
	}
	return append(rest, pos...)
}
