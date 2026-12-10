// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package fileutil

import "os"

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func chownTempIfRoot(f *os.File, uid, gid int) error {
	if uid < 0 || gid < 0 || os.Geteuid() != 0 {
		return nil
	}
	return f.Chown(uid, gid)
}
