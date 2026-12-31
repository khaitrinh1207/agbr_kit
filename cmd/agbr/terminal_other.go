// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "os"

func isTerminalFile(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	// The null device is a character device too, and scripts often use it as stdin.
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}
