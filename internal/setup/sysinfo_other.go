// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package setup

import (
	"fmt"
	"runtime"
)

// HostTotalRAMMiB is unsupported for server hosting on non-Unix platforms.
func HostTotalRAMMiB() (int64, error) {
	return 0, fmt.Errorf("agbr server setup targets Linux/macOS Docker hosts (current OS: %s)", runtime.GOOS)
}

// FreeDiskMiB is unsupported for server hosting on non-Unix platforms.
func FreeDiskMiB(_ string) (int64, error) {
	return 0, fmt.Errorf("agbr server setup targets Linux/macOS Docker hosts (current OS: %s)", runtime.GOOS)
}

// IsRoot returns false on non-Unix platforms.
func IsRoot() bool {
	return false
}

// CurrentUID returns the default gateway container UID on non-Unix platforms.
func CurrentUID() int {
	return DefaultGatewayUID
}

// ChownIfRoot is a no-op on non-Unix platforms.
func ChownIfRoot(_ string, _, _ int) error {
	return nil
}

func fileOwnerUID(_ string) (int, bool) {
	return 0, false
}

// CheckHostWarnings returns no Linux-specific warnings on non-Unix platforms.
func CheckHostWarnings() []string {
	return nil
}
