// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package setup

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// HostTotalRAMMiB returns the host's total physical RAM in MiB.
func HostTotalRAMMiB() (int64, error) {
	if runtime.GOOS == "linux" {
		if mib, err := readLinuxMemTotalMiB(); err == nil && mib > 0 {
			return mib, nil
		}
	}
	if runtime.GOOS == "darwin" {
		// On macOS, Docker containers run inside a Linux VM (Docker Desktop / OrbStack / Colima)
		// whose memory ceiling is typically smaller than host RAM. Prefer Docker VM MemTotal when reachable.
		if vmMiB, err := readDockerVMMemTotalMiB(); err == nil && vmMiB > 0 {
			return vmMiB, nil
		}
		out, err := exec.Command("sysctl", "-n", "hw.memsize").Output()
		if err != nil {
			return 0, fmt.Errorf("read macOS hw.memsize: %w", err)
		}
		bytes, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse hw.memsize: %w", err)
		}
		return bytes / (1024 * 1024), nil
	}
	return 0, fmt.Errorf("unable to determine host RAM on %s", runtime.GOOS)
}

func readDockerVMMemTotalMiB() (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.MemTotal}}").Output()
	if err != nil {
		return 0, err
	}
	bytes, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || bytes <= 0 {
		return 0, fmt.Errorf("invalid docker MemTotal %q", strings.TrimSpace(string(out)))
	}
	return bytes / (1024 * 1024), nil
}

func readLinuxMemTotalMiB() (int64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0, err
		}
		return kb / 1024, nil
	}
	return 0, fmt.Errorf("MemTotal not found in /proc/meminfo")
}

// FreeDiskMiB returns available disk space in MiB for the filesystem containing path.
func FreeDiskMiB(path string) (int64, error) {
	target := existingAncestor(path)
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", target, err)
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid statfs block size %d", st.Bsize)
	}
	bsize := uint64(st.Bsize)
	bavail := uint64(st.Bavail)
	mib := (bavail / 1024) * bsize / 1024
	if mib > math.MaxInt64 {
		return math.MaxInt64, nil
	}
	return int64(mib), nil
}

func existingAncestor(p string) string {
	cur := filepath.Clean(p)
	for {
		if _, err := os.Stat(cur); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "/"
		}
		cur = parent
	}
}

// IsRoot reports whether the current process is running as effective UID 0.
func IsRoot() bool {
	return os.Geteuid() == 0
}

// CurrentUID returns the current numeric user ID.
func CurrentUID() int {
	return os.Getuid()
}

// ChownIfRoot applies chown when running as root; no-op for non-root installs.
func ChownIfRoot(path string, uid, gid int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(path, uid, gid)
}

func fileOwnerUID(path string) (int, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// CheckHostWarnings inspects Linux cgroup v2 swap accounting and Ubuntu AppArmor userns restrictions.
func CheckHostWarnings() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	var warnings []string

	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		warnings = append(warnings, "cgroup v2 not detected at /sys/fs/cgroup/cgroup.controllers; container memory accounting will fall back to cgroup v1")
	} else if !hasProcessCgroupSwapFile() {
		warnings = append(warnings, "cgroup v2 swap accounting (memory.swap.max) is unavailable; ensure host swap is disabled or swapaccount=1 is enabled")
	}

	if data, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			warnings = append(warnings, "kernel.apparmor_restrict_unprivileged_userns=1 detected (e.g. Ubuntu 24.04); this observation alone does not establish Chromium compatibility; confirm sandboxed renderer readiness on target host")
		}
	}
	return warnings
}

func hasProcessCgroupSwapFile() bool {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimSpace(line), "0::")
		if rel == "" || rel == "/" {
			// Root cgroup omits memory.swap.max by Linux kernel design; cannot report missing.
			return true
		}
		_, statErr := os.Stat(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(rel, "/"), "memory.swap.max"))
		return statErr == nil
	}
	return true
}
