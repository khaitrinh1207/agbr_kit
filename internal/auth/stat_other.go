// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package auth

import "os"

func fileInode(os.FileInfo) uint64 {
	return 0
}
