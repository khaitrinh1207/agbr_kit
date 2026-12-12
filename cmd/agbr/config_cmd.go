// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/setup"
)

func runRestartCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}
	if err := setup.Restart(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "restart failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runConfigCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr config <get|set|list> [flags]")
		return exitUsage
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		fmt.Fprintln(ioCfg.stdout, "usage: agbr config <get|set|list> [flags]")
		return exitOK
	case "get":
		fs := flag.NewFlagSet("config get", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		if err := fs.Parse(reorderSinglePositional(rest)); err != nil {
			return exitUsage
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(ioCfg.stderr, "usage: agbr config get <KEY> [--state-dir <dir>]")
			return exitUsage
		}
		val, found, err := setup.ConfigGet(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}, fs.Arg(0))
		if err != nil {
			fmt.Fprintf(ioCfg.stderr, "config get failed: %v\n", err)
			return exitRuntime
		}
		if !found {
			fmt.Fprintf(ioCfg.stderr, "key %q is not set in .env\n", fs.Arg(0))
			return exitRuntime
		}
		fmt.Fprintln(ioCfg.stdout, val)
		return exitOK
	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		if err := fs.Parse(reorderLeadingPositionals(rest, 2)); err != nil {
			return exitUsage
		}
		if fs.NArg() != 2 {
			fmt.Fprintln(ioCfg.stderr, "usage: agbr config set <KEY> <VALUE> [--state-dir <dir>]")
			return exitUsage
		}
		if err := setup.ConfigSet(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}, fs.Arg(0), fs.Arg(1)); err != nil {
			fmt.Fprintf(ioCfg.stderr, "config set failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	case "list", "ls":
		fs := flag.NewFlagSet("config list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.stderr)
		stateDir := fs.String("state-dir", "", "Override server state directory")
		asJSON := fs.Bool("json", false, "Emit JSON output")
		if code, ok := parseFlagSet(fs, rest, ioCfg.stderr, false); !ok {
			return code
		}
		if _, err := setup.ConfigList(ctx, setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr}, *asJSON); err != nil {
			fmt.Fprintf(ioCfg.stderr, "config list failed: %v\n", err)
			return exitRuntime
		}
		return exitOK
	default:
		fmt.Fprintf(ioCfg.stderr, "unknown config subcommand %q (expected get, set, or list)\n", sub)
		return exitUsage
	}
}

func runBackupCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	output := fs.String("output", "", "Destination .tar.gz path (default: ./agbr-backup-<timestamp>.tar.gz)")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}
	if _, err := setup.Backup(ctx, setup.BackupOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		OutputPath:       *output,
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "backup failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runRestoreCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	if err := fs.Parse(reorderSinglePositional(args)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(ioCfg.stderr, "usage: agbr restore <archive.tar.gz> [--state-dir <dir>]")
		return exitUsage
	}
	if _, err := setup.Restore(ctx, setup.RestoreOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		ArchivePath:      fs.Arg(0),
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "restore failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runSupportBundleCmd(ctx context.Context, args []string, ioCfg cliIO) int {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	stateDir := fs.String("state-dir", "", "Override server state directory")
	output := fs.String("output", "", "Destination .tar.gz path (default: ./agbr-support-<timestamp>.tar.gz)")
	tail := fs.Int("tail", 200, "Number of recent log lines to capture per container")
	if code, ok := parseFlagSet(fs, args, ioCfg.stderr, false); !ok {
		return code
	}
	if _, err := setup.SupportBundle(ctx, setup.SupportBundleOptions{
		LifecycleOptions: setup.LifecycleOptions{StateDir: *stateDir, Stdout: ioCfg.stdout, Stderr: ioCfg.stderr},
		OutputPath:       *output,
		LogTail:          *tail,
	}); err != nil {
		fmt.Fprintf(ioCfg.stderr, "support-bundle failed: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

// parseFlexibleDuration parses Go durations ("24h", "30m") as well as day suffixes ("30d", "7d").
func parseFlexibleDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseFloat(numStr, 64)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid day duration %q (expected positive number like 30d)", raw)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q (examples: 24h, 30d, 15m)", raw)
	}
	return d, nil
}
