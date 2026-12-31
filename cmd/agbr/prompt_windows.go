// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const enableEchoInput uint32 = 0x0004

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32DLL.NewProc("SetConsoleMode")
)

// isTerminalFile asks for the console mode, which only a real console has; NUL is refused.
func isTerminalFile(f *os.File) bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

func readSecretPrompt(in io.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	if f, ok := in.(*os.File); ok {
		var mode uint32
		handle := uintptr(f.Fd())
		if r, _, _ := procGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(&mode))); r != 0 {
			_, _, _ = procSetConsoleMode.Call(handle, uintptr(mode&^enableEchoInput))
			defer func() {
				_, _, _ = procSetConsoleMode.Call(handle, uintptr(mode))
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
