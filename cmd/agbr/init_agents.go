// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/client"
)

const (
	defaultAgent = "claude"
	allAgents    = "all"
)

var supportedMCPClients = []string{
	"claude", "claude-desktop", "codex", "agy", "antigravity", "opencode", "cursor", "gemini",
	"copilot", "kiro", "cline", "pi", "vscode", "windsurf", "zed",
}

// agentBinaries lists the agents init can find on PATH. Editors without a reliable binary
// have to be named with --client.
var agentBinaries = []struct {
	client   string
	binaries []string
}{
	{"claude", []string{"claude"}},
	{"codex", []string{"codex"}},
	{"agy", []string{"agy"}},
	{"opencode", []string{"opencode"}},
	{"cursor", []string{"cursor-agent", "cursor"}},
	{"gemini", []string{"gemini"}},
	{"copilot", []string{"copilot"}},
	{"kiro", []string{"kiro-cli"}},
	{"cline", []string{"cline"}},
	{"pi", []string{"pi"}},
}

var stdinIsTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && isTerminalFile(f)
}

var errNoAgentSelected = errors.New("no agent selected")

var majorVersionPattern = regexp.MustCompile(`(\d+)\.\d+\.\d+`)

// openCodeNestsServers reports whether the installed OpenCode reads mcp.servers (2.x) rather than
// mcp (1.x). Without a readable version the 1.x layout is kept.
func openCodeNestsServers() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, "opencode", "--version")
	probe.Env = client.ScrubSensitiveEnv(os.Environ())
	out, err := probe.Output()
	if err != nil {
		return false
	}
	match := majorVersionPattern.FindSubmatch(out)
	if match == nil {
		return false
	}
	major, err := strconv.Atoi(string(match[1]))
	return err == nil && major >= 2
}

// wrapServerEntry places the agbr-kit entry where the client's config file expects it.
func wrapServerEntry(clientKind, topKey string, entry map[string]any) map[string]any {
	servers := map[string]any{"agbr-kit": entry}
	if clientKind == "opencode" && openCodeNestsServers() {
		delete(entry, "enabled")
		return map[string]any{topKey: map[string]any{"servers": servers}}
	}
	return map[string]any{topKey: servers}
}

func clientNames() string {
	return strings.Join(supportedMCPClients, ", ")
}

func installedAgents() []string {
	var found []string
	for _, agent := range agentBinaries {
		for _, binary := range agent.binaries {
			if _, err := exec.LookPath(binary); err == nil {
				found = append(found, agent.client)
				break
			}
		}
	}
	return found
}

// selectAgents resolves --client. Without it, a person at a terminal running --write picks from
// the installed agents; scripts and coding agents keep the Claude default.
func selectAgents(raw string, write bool, ioCfg cliIO) ([]string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == allAgents {
		found := installedAgents()
		if len(found) == 0 {
			return nil, errors.New("no agent found on PATH; name one with --client")
		}
		return found, nil
	}
	if raw != "" {
		return parseAgentList(raw)
	}
	if !write {
		return []string{defaultAgent}, nil
	}
	found := installedAgents()
	switch {
	case len(found) == 0:
		return []string{defaultAgent}, nil
	case !stdinIsTerminal(ioCfg.stdin):
		if others := slices.DeleteFunc(slices.Clone(found), func(c string) bool { return c == defaultAgent }); len(others) > 0 {
			fmt.Fprintf(ioCfg.stderr, "Setting up %s. Also found: %s (choose with --client, or --client all).\n", defaultAgent, strings.Join(others, ", "))
		}
		return []string{defaultAgent}, nil
	case len(found) == 1:
		return found, nil
	default:
		return askAgents(found, ioCfg)
	}
}

func parseAgentList(raw string) ([]string, error) {
	var agents []string
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if !isSupportedMCPClient(name) {
			return nil, fmt.Errorf("unsupported --client %q (expected %s, or %s)", name, clientNames(), allAgents)
		}
		if !slices.Contains(agents, name) {
			agents = append(agents, name)
		}
	}
	return agents, nil
}

func askAgents(found []string, ioCfg cliIO) ([]string, error) {
	fmt.Fprintln(ioCfg.stderr, "Agents found on this computer:")
	for i, agent := range found {
		fmt.Fprintf(ioCfg.stderr, "  %d) %s\n", i+1, agent)
	}
	fmt.Fprintf(ioCfg.stderr, "Set up which? Numbers separated by commas, or %q: ", allAgents)

	line, err := bufio.NewReader(ioCfg.stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, errNoAgentSelected
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == allAgents {
		return found, nil
	}
	var picked []string
	for _, field := range strings.Split(answer, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n < 1 || n > len(found) {
			return nil, errNoAgentSelected
		}
		if !slices.Contains(picked, found[n-1]) {
			picked = append(picked, found[n-1])
		}
	}
	return picked, nil
}
