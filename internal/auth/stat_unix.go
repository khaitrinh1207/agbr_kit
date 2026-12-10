// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package auth

import (
	"os"
	"syscall"
)

func fileInode(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}
