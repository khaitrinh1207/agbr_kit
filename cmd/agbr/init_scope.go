// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

const (
	scopeGlobal    = "global"
	scopeWorkspace = "workspace"
)

// workspaceConfigPaths lists the project file each client reads, relative to the project root.
var workspaceConfigPaths = map[string]string{
	"claude":      ".mcp.json",
	"cursor":      ".cursor/mcp.json",
	"codex":       ".codex/config.toml",
	"agy":         ".agents/mcp_config.json",
	"antigravity": ".agents/mcp_config.json",
	"opencode":    "opencode.json",
	"vscode":      ".vscode/mcp.json",
	"gemini":      ".gemini/settings.json",
	"copilot":     ".mcp.json",
	"kiro":        ".kiro/settings/mcp.json",
	"pi":          ".pi/mcp.json",
}

// workspaceNotes holds what the user must know before an agent loads its project file.
var workspaceNotes = map[string]string{
	"codex": "Codex loads a project .codex/config.toml only in projects you have trusted.",
	"pi":    "Pi loads a project .pi/mcp.json only in projects you have trusted.",
}

type configTarget struct {
	Scope string
	Path  string
}

// resolveConfigTarget maps --scope to a config file. An empty request keeps the client's default,
// which is a project file for VS Code only.
func resolveConfigTarget(clientKind, requested string) (configTarget, error) {
	projectOnly := clientKind == "vscode"
	switch requested {
	case "":
		if projectOnly {
			return configTarget{Scope: scopeWorkspace, Path: workspaceConfigPaths[clientKind]}, nil
		}
		return configTarget{Scope: scopeGlobal, Path: defaultClientConfigHint(clientKind)}, nil
	case scopeGlobal:
		if projectOnly {
			return configTarget{}, fmt.Errorf("--scope global is not supported for --client %s", clientKind)
		}
		return configTarget{Scope: scopeGlobal, Path: defaultClientConfigHint(clientKind)}, nil
	case scopeWorkspace:
		path, ok := workspaceConfigPaths[clientKind]
		if !ok {
			return configTarget{}, fmt.Errorf("--scope workspace is not supported for --client %s", clientKind)
		}
		return configTarget{Scope: scopeWorkspace, Path: filepath.FromSlash(path)}, nil
	default:
		return configTarget{}, fmt.Errorf("unsupported --scope %q (expected global or workspace)", requested)
	}
}

// stdioLauncher picks how the client starts `agbr mcp`. A project file is shared between machines
// and the npx cache is temporary, so neither may hold this binary's path.
func stdioLauncher(exe, scope, goos string) (string, []string, map[string]string) {
	fromNpxCache := strings.Contains(strings.ReplaceAll(exe, `\`, "/"), "/_npx/")
	if scope == scopeWorkspace || fromNpxCache {
		cmd, args, env := npxLauncher(goos, defaultNPXPackage)
		return cmd, append(args, "mcp"), env
	}
	return agbrCommandFor(exe), []string{"mcp"}, nil
}

func npxLauncher(goos, pkg string) (string, []string, map[string]string) {
	env := map[string]string{
		"NPM_CONFIG_UPDATE_NOTIFIER": "false",
		"NPM_CONFIG_LOGLEVEL":        "error",
	}
	if goos == "windows" {
		return "cmd", []string{"/c", "npx", "-y", "-q", pkg}, env
	}
	return "npx", []string{"-y", "-q", pkg}, env
}
