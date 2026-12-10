// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

func readSecretPrompt(in io.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
