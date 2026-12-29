// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
)

func runCompletionCmd(args []string, ioCfg cliIO) int {
	if len(args) != 1 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		out := ioCfg.stderr
		code := exitUsage
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			out = ioCfg.stdout
			code = exitOK
		}
		fmt.Fprintln(out, "usage: agbr completion <bash|zsh|fish|powershell>")
		return code
	}

	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "bash":
		fmt.Fprint(ioCfg.stdout, bashCompletionScript)
		return exitOK
	case "zsh":
		fmt.Fprint(ioCfg.stdout, zshCompletionScript)
		return exitOK
	case "fish":
		fmt.Fprint(ioCfg.stdout, fishCompletionScript)
		return exitOK
	case "powershell", "pwsh":
		fmt.Fprint(ioCfg.stdout, powershellCompletionScript)
		return exitOK
	default:
		fmt.Fprintf(ioCfg.stderr, "unsupported shell %q (expected bash, zsh, fish, or powershell)\n", args[0])
		return exitUsage
	}
}

const bashCompletionScript = `# bash completion for agbr
_agbr_completions() {
  local cur prev cmd
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmd="${COMP_WORDS[1]}"

  local top_cmds="setup start stop restart status logs upgrade destroy keys config backup restore support-bundle mcp mcp-config init profile sessions ui journal vpn doctor completion version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${top_cmds}" -- "${cur}") )
    return 0
  fi

  case "${cmd}" in
    keys)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "create list rotate revoke" -- "${cur}") )
      ;;
    config)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "get set list" -- "${cur}") )
      ;;
    profile)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "list use show remove rename" -- "${cur}") )
      ;;
    sessions)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "list close rename" -- "${cur}") )
      ;;
    journal)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "approve" -- "${cur}") )
      ;;
    vpn)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "add remove list test" -- "${cur}") )
      ;;
    completion)
      [[ ${COMP_CWORD} -eq 2 ]] && COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") )
      ;;
  esac
}
complete -F _agbr_completions agbr
`

const zshCompletionScript = `#compdef agbr
_agbr() {
  local -a commands
  commands=(
    'setup:Configure Docker stack, auto-size RAM/shm, mint connect key'
    'start:Start agbr-kit containers and verify /health'
    'stop:Stop containers while preserving state'
    'restart:Recreate containers and verify /health'
    'status:Show container state and /health telemetry'
    'logs:Stream agbr-gateway / agbr-browser logs'
    'upgrade:Pull and apply updated images with rollback'
    'destroy:Stop containers and remove volumes'
    'keys:Manage connect keys (create|list|rotate|revoke)'
    'config:Get, set, or list server .env values'
    'backup:Create a 0600 tar.gz backup of server state'
    'restore:Restore server state from a backup archive'
    'support-bundle:Collect sanitized server diagnostics'
    'mcp:Run stdio MCP bridge'
    'mcp-config:Print or write MCP client config'
    'init:Configure profile and MCP client entry'
    'profile:Manage ~/.agbr/profiles.json profiles'
    'sessions:List, rename, or close live browser sessions'
    'ui:Open local Live View & Takeover console'
    'journal:Approve a Live View to see typed values'
    'vpn:Manage and test Mode B routing rules'
    'doctor:Verify transport, auth, health, and test URL'
    'completion:Generate shell completion scripts'
    'version:Print CLI and protocol version'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi
  case "$words[2]" in
    keys) _values 'keys subcommand' create list rotate revoke ;;
    config) _values 'config subcommand' get set list ;;
    profile) _values 'profile subcommand' list use show remove rename ;;
    sessions) _values 'sessions subcommand' list close rename ;;
    journal) _values 'journal subcommand' approve ;;
    vpn) _values 'vpn subcommand' add remove list test ;;
    completion) _values 'shell' bash zsh fish powershell ;;
  esac
}
compdef _agbr agbr
`

const fishCompletionScript = `# fish completion for agbr
set -l top_cmds setup start stop restart status logs upgrade destroy keys config backup restore support-bundle mcp mcp-config init profile sessions ui journal vpn doctor completion version help
complete -c agbr -f -n "not __fish_seen_subcommand_from $top_cmds" -a "$top_cmds"
complete -c agbr -f -n "__fish_seen_subcommand_from keys" -a "create list rotate revoke"
complete -c agbr -f -n "__fish_seen_subcommand_from config" -a "get set list"
complete -c agbr -f -n "__fish_seen_subcommand_from profile" -a "list use show remove rename"
complete -c agbr -f -n "__fish_seen_subcommand_from sessions" -a "list close rename"
complete -c agbr -f -n "__fish_seen_subcommand_from journal" -a "approve"
complete -c agbr -f -n "__fish_seen_subcommand_from vpn" -a "add remove list test"
complete -c agbr -f -n "__fish_seen_subcommand_from completion" -a "bash zsh fish powershell"
`

const powershellCompletionScript = `# PowerShell completion for agbr
Register-ArgumentCompleter -Native -CommandName agbr -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }
  $top = @('setup','start','stop','restart','status','logs','upgrade','destroy','keys','config','backup','restore','support-bundle','mcp','mcp-config','init','profile','sessions','ui','journal','vpn','doctor','completion','version','help')
  $sub = @{
    'keys' = @('create','list','rotate','revoke')
    'config' = @('get','set','list')
    'profile' = @('list','use','show','remove','rename')
    'sessions' = @('list','close','rename')
    'journal' = @('approve')
    'vpn' = @('add','remove','list','test')
    'completion' = @('bash','zsh','fish','powershell')
  }
  $candidates = if ($tokens.Count -le 2) { $top } elseif ($sub.ContainsKey($tokens[1])) { $sub[$tokens[1]] } else { @() }
  $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`
