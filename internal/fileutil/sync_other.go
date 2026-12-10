// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package fileutil

import "os"

func syncDir(_ string) {}

func chownTempIfRoot(_ *os.File, _, _ int) error {
	return nil
}
