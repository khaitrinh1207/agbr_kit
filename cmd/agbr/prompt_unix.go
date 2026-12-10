// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

func readSecretPrompt(in io.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	if f, ok := in.(*os.File); ok {
		if info, err := f.Stat(); err == nil && (info.Mode()&os.ModeCharDevice) != 0 {
			// Disable terminal echo via POSIX stty so connect keys are never displayed on screen.
			disableEcho := exec.Command("stty", "-echo")
			disableEcho.Stdin = f
			_ = disableEcho.Run()
			defer func() {
				enableEcho := exec.Command("stty", "echo")
				enableEcho.Stdin = f
				_ = enableEcho.Run()
				fmt.Fprintln(out)
			}()
		}
	}
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
