// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import os from "node:os";
import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";
import { parseNonNegativeInt } from "./utils.mjs";

const MIB = 1024 * 1024;

function readTextSafe(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8").trim();
  } catch {
    return null;
  }
}

function parseKeyValueMap(text) {
  const map = new Map();
  if (!text) return map;
  for (const line of text.split("\n")) {
    const idx = line.indexOf(" ");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = Number(line.slice(idx + 1).trim());
    if (Number.isFinite(val)) map.set(key, val);
  }
  return map;
}

// Reads container working-set memory from cgroup v2 (with cgroup v1 and os.totalmem fallbacks).
// Preserves unreclaimable shmem under swap-disabled limits without double counting.
export function readCgroupMemory({
  cgroupV2Dir = "/sys/fs/cgroup",
  cgroupV1Dir = "/sys/fs/cgroup/memory",
  hostTotalBytes = os.totalmem(),
  hostFreeBytes = os.freemem(),
} = {}) {
  const v2CurStr = readTextSafe(`${cgroupV2Dir}/memory.current`);
  const v2MaxStr = readTextSafe(`${cgroupV2Dir}/memory.max`);
  if (v2CurStr !== null && v2MaxStr !== null) {
    const currentBytes = Number(v2CurStr);
    const limitBytes = v2MaxStr === "max" ? hostTotalBytes : Number(v2MaxStr);
    if (Number.isFinite(currentBytes) && Number.isFinite(limitBytes) && limitBytes > 0) {
      const statMap = parseKeyValueMap(readTextSafe(`${cgroupV2Dir}/memory.stat`));
      const inactiveFile = statMap.get("inactive_file") || 0;
      const shmem = statMap.get("shmem") || 0;
      const workingSetBytes = Math.min(currentBytes, Math.max(0, currentBytes - inactiveFile) + shmem);
      return {
        source: "cgroup-v2",
        workingSetBytes,
        limitBytes,
        workingSetPct: (workingSetBytes / limitBytes) * 100,
      };
    }
  }

  const v1CurStr = readTextSafe(`${cgroupV1Dir}/memory.usage_in_bytes`);
  const v1MaxStr = readTextSafe(`${cgroupV1Dir}/memory.limit_in_bytes`);
  if (v1CurStr !== null && v1MaxStr !== null) {
    const currentBytes = Number(v1CurStr);
    const rawLimit = Number(v1MaxStr);
    const limitBytes = rawLimit > hostTotalBytes * 2 ? hostTotalBytes : rawLimit;
    if (Number.isFinite(currentBytes) && Number.isFinite(limitBytes) && limitBytes > 0) {
      const statMap = parseKeyValueMap(readTextSafe(`${cgroupV1Dir}/memory.stat`));
      const inactiveFile = statMap.get("total_inactive_file") || statMap.get("inactive_file") || 0;
      const shmem = statMap.get("total_shmem") || statMap.get("shmem") || 0;
      const workingSetBytes = Math.min(currentBytes, Math.max(0, currentBytes - inactiveFile) + shmem);
      return {
        source: "cgroup-v1",
        workingSetBytes,
        limitBytes,
        workingSetPct: (workingSetBytes / limitBytes) * 100,
      };
    }
  }

  const usedBytes = Math.max(0, hostTotalBytes - hostFreeBytes);
  return {
    source: "host",
    workingSetBytes: usedBytes,
    limitBytes: Math.max(1, hostTotalBytes),
    workingSetPct: (usedBytes / Math.max(1, hostTotalBytes)) * 100,
  };
}

export function readShmUsage(shmPath = "/dev/shm") {
  try {
    const st = fs.statfsSync(shmPath);
    const totalBytes = Number(st.blocks) * Number(st.bsize);
    const availBytes = Number(st.bavail) * Number(st.bsize);
    if (!Number.isFinite(totalBytes) || totalBytes <= 0) {
      return { usedBytes: 0, totalBytes: 0, usedPct: 0 };
    }
    const usedBytes = Math.max(0, Math.min(totalBytes, totalBytes - Math.max(0, availBytes)));
    const usedPct = Math.max(0, Math.min(100, (usedBytes / totalBytes) * 100));
    return { usedBytes, totalBytes, usedPct };
  } catch {
    return { usedBytes: 0, totalBytes: 0, usedPct: 0 };
  }
}

export function readShmUsagePct(shmPath = "/dev/shm") {
  return readShmUsage(shmPath).usedPct;
}

function readRawCgroupCpu({
  cgroupV2Dir = "/sys/fs/cgroup",
  cgroupV1CpuacctDir = "/sys/fs/cgroup/cpuacct",
  cgroupV1CpuDir = "/sys/fs/cgroup/cpu",
  hostCpuCount = Math.max(1, os.cpus().length || 1),
} = {}) {
  const v2Stat = parseKeyValueMap(readTextSafe(`${cgroupV2Dir}/cpu.stat`));
  if (v2Stat.has("usage_usec")) {
    const usageUsec = v2Stat.get("usage_usec");
    let cores = hostCpuCount;
    const maxStr = readTextSafe(`${cgroupV2Dir}/cpu.max`);
    if (maxStr) {
      const parts = maxStr.split(/\s+/);
      if (parts.length >= 2 && parts[0] !== "max") {
        const quota = Number(parts[0]);
        const period = Number(parts[1]);
        if (Number.isFinite(quota) && quota > 0 && Number.isFinite(period) && period > 0) {
          cores = quota / period;
        }
      }
    }
    return { source: "cgroup-v2", usageUsec, cores };
  }

  const v1UsageStr =
    readTextSafe(`${cgroupV1CpuacctDir}/cpuacct.usage`) ??
    readTextSafe(`${cgroupV1CpuDir}/cpuacct.usage`);
  if (v1UsageStr !== null) {
    const usageNs = Number(v1UsageStr);
    if (Number.isFinite(usageNs) && usageNs >= 0) {
      let cores = hostCpuCount;
      const quotaStr = readTextSafe(`${cgroupV1CpuDir}/cpu.cfs_quota_us`);
      const periodStr = readTextSafe(`${cgroupV1CpuDir}/cpu.cfs_period_us`);
      if (quotaStr !== null && periodStr !== null) {
        const quota = Number(quotaStr);
        const period = Number(periodStr);
        if (Number.isFinite(quota) && quota > 0 && Number.isFinite(period) && period > 0) {
          cores = quota / period;
        }
      }
      return { source: "cgroup-v1", usageUsec: usageNs / 1000, cores };
    }
  }

  return null;
}

const defaultCpuSamplerState = {
  lastUsageUsec: null,
  lastTimeNs: null,
  cached: null,
};

// Reads container-wide cgroup CPU utilization using monotonic hrtime deltas (>= 1000ms).
// Returns null outside Linux cgroups (never uses process.cpuUsage()).
export function readCgroupCpu({
  cgroupV2Dir = "/sys/fs/cgroup",
  cgroupV1CpuacctDir = "/sys/fs/cgroup/cpuacct",
  cgroupV1CpuDir = "/sys/fs/cgroup/cpu",
  hostCpuCount = Math.max(1, os.cpus().length || 1),
  minDeltaMs = 1000,
  nowNs = () => process.hrtime.bigint(),
  samplerState = defaultCpuSamplerState,
} = {}) {
  const raw = readRawCgroupCpu({ cgroupV2Dir, cgroupV1CpuacctDir, cgroupV1CpuDir, hostCpuCount });
  if (!raw) return null;

  const curTimeNs = typeof nowNs === "function" ? nowNs() : BigInt(nowNs);
  const cpuCores = Number(raw.cores.toFixed(2));
  if (samplerState.lastTimeNs === null || samplerState.lastUsageUsec === null) {
    samplerState.lastTimeNs = curTimeNs;
    samplerState.lastUsageUsec = raw.usageUsec;
    samplerState.cached = { source: raw.source, cpuPct: null, cpuCores };
    return samplerState.cached;
  }

  const elapsedNs = curTimeNs - samplerState.lastTimeNs;
  const minDeltaNs = BigInt(Math.max(1, Math.round(minDeltaMs))) * 1_000_000n;
  if (elapsedNs < minDeltaNs) {
    return samplerState.cached || { source: raw.source, cpuPct: null, cpuCores };
  }

  const elapsedUsec = Number(elapsedNs) / 1000;
  const deltaUsec = Math.max(0, raw.usageUsec - samplerState.lastUsageUsec);
  const rawPct = elapsedUsec > 0 && raw.cores > 0 ? (deltaUsec / (elapsedUsec * raw.cores)) * 100 : 0;
  const cpuPct = Number(Math.max(0, Math.min(100, rawPct)).toFixed(1));
  samplerState.lastTimeNs = curTimeNs;
  samplerState.lastUsageUsec = raw.usageUsec;
  samplerState.cached = { source: raw.source, cpuPct, cpuCores };
  return samplerState.cached;
}

export function readFreeDiskMiB(dirPath = "/run/agbr-files") {
  try {
    const st = fs.statfsSync(dirPath);
    const avail = Number(st.bavail) * Number(st.bsize);
    if (!Number.isFinite(avail) || avail < 0) return 0;
    return Math.floor(avail / MIB);
  } catch {
    return 0;
  }
}

export class AdmissionController {
  constructor(options = {}) {
    this.memoryAdmissionPct = parseNonNegativeInt(
      options.memoryAdmissionPct ?? process.env.MEMORY_ADMISSION_PCT,
      80
    );
    this.shmAdmissionPct = parseNonNegativeInt(
      options.shmAdmissionPct ?? process.env.SHM_ADMISSION_PCT,
      80
    );
    this.minFilesFreeMiB = parseNonNegativeInt(
      options.minFilesFreeMiB ?? process.env.MIN_FILES_FREE_MIB,
      1024
    );
    this.startupReserveMiB = parseNonNegativeInt(
      options.startupReserveMiB ?? process.env.STARTUP_RESERVE_MIB,
      250
    );
    this.startupReserveMs = parseNonNegativeInt(
      options.startupReserveMs ?? process.env.STARTUP_RESERVE_MS,
      20_000
    );
    this.maxQueue = parseNonNegativeInt(options.maxQueue ?? process.env.MAX_QUEUE, 16);
    this.queueTimeoutMs = parseNonNegativeInt(
      options.queueTimeoutMs ?? process.env.QUEUE_TIMEOUT_MS,
      30_000
    );
    this.maxSessions = parseNonNegativeInt(options.maxSessions ?? process.env.MAX_SESSIONS, 0);
    this.queuePollMs = parseNonNegativeInt(options.queuePollMs, 250);

    this.filesDir = options.filesDir || "/run/agbr-files";
    this.shmDir = options.shmDir || "/dev/shm";
    this.readMemory = options.readMemory || (() => readCgroupMemory());
    this.readShm =
      options.readShm ||
      (options.readShmPct
        ? () => ({ usedBytes: null, totalBytes: null, usedPct: options.readShmPct() })
        : () => readShmUsage(this.shmDir));
    this.readShmPct = options.readShmPct || (() => this.readShm().usedPct);
    this.readFilesFreeMiB = options.readFilesFreeMiB || (() => readFreeDiskMiB(this.filesDir));
    this.cpuSamplerState = { lastUsageUsec: null, lastTimeNs: null, cached: null };
    this.readCpu = options.readCpu || (() => readCgroupCpu({ samplerState: this.cpuSamplerState }));
    this.readLoadAvg1m =
      options.readLoadAvg1m ||
      (() => {
        if (process.platform === "win32") return null;
        const avg = os.loadavg?.()[0];
        return Number.isFinite(avg) ? Number(avg.toFixed(2)) : null;
      });

    if (!options.readCpu) {
      // Prime initial cgroup CPU baseline so the first poll >= 1s later has a real window delta.
      this.readCpu();
    }

    this.activeSessions = 0;
    this.reservations = new Set();
    this.waitQueue = [];
    this.pollTimer = null;
  }

  snapshot() {
    const mem = this.readMemory();
    const reserveBytes = this.reservations.size * this.startupReserveMiB * MIB;
    const effectiveBytes = mem.workingSetBytes + reserveBytes;
    const effectivePct = (effectiveBytes / Math.max(1, mem.limitBytes)) * 100;
    const shm = this.readShm();
    const shmPct = Number.isFinite(shm?.usedPct) ? shm.usedPct : 0;
    const shmHasTotals = Number.isFinite(shm?.totalBytes) && shm.totalBytes > 0;
    const shmUsedMiB = shmHasTotals && Number.isFinite(shm?.usedBytes) ? Math.round(shm.usedBytes / MIB) : null;
    const shmTotalMiB = shmHasTotals ? Math.round(shm.totalBytes / MIB) : null;
    const filesFreeMiB = this.readFilesFreeMiB();
    const cpu = this.readCpu();
    const loadAvg1m = this.readLoadAvg1m();
    const memoryUsedMiB = Number.isFinite(mem.workingSetBytes) ? Math.round(mem.workingSetBytes / MIB) : null;
    const memoryLimitMiB = Number.isFinite(mem.limitBytes) && mem.limitBytes > 0 ? Math.round(mem.limitBytes / MIB) : null;
    const memorySource = typeof mem.source === "string" && mem.source ? mem.source : null;
    return {
      memoryWorkingSetPct: Number(mem.workingSetPct.toFixed(1)),
      effectiveMemoryPct: Number(effectivePct.toFixed(1)),
      memoryUsedMiB,
      memoryLimitMiB,
      memorySource,
      shmPct: Number(shmPct.toFixed(1)),
      shmUsedMiB,
      shmTotalMiB,
      cpuPct: typeof cpu?.cpuPct === "number" && Number.isFinite(cpu.cpuPct) ? cpu.cpuPct : null,
      cpuCores: typeof cpu?.cpuCores === "number" && Number.isFinite(cpu.cpuCores) ? cpu.cpuCores : null,
      loadAvg1m: typeof loadAvg1m === "number" && Number.isFinite(loadAvg1m) ? loadAvg1m : null,
      filesFreeMiB,
      activeSessions: this.activeSessions,
      queuedSessions: this.waitQueue.length,
      startingReservations: this.reservations.size,
      thresholds: {
        memoryAdmissionPct: this.memoryAdmissionPct,
        shmAdmissionPct: this.shmAdmissionPct,
        minFilesFreeMiB: this.minFilesFreeMiB,
        maxSessions: this.maxSessions,
      },
    };
  }

  #checkAdmissionGates() {
    const snap = this.snapshot();
    if (snap.shmPct >= this.shmAdmissionPct) {
      return {
        ok: false,
        hardReject: true,
        error: new StructuredError({
          layer: LAYERS.ADMISSION,
          code: ERROR_CODES.SHM_LIMIT_REACHED,
          message: `/dev/shm occupancy (${snap.shmPct}%) reached limit (${this.shmAdmissionPct}%)`,
          remediation: "Close idle browser sessions or raise BROWSER_SHM_SIZE",
          httpStatus: 503,
        }),
      };
    }
    if (snap.filesFreeMiB < this.minFilesFreeMiB) {
      return {
        ok: false,
        hardReject: true,
        error: new StructuredError({
          layer: LAYERS.ADMISSION,
          code: ERROR_CODES.DISK_LIMIT_REACHED,
          message: `Staging free space (${snap.filesFreeMiB} MiB) is below ${this.minFilesFreeMiB} MiB`,
          remediation: "Close idle sessions or free disk space on the server host",
          httpStatus: 507,
        }),
      };
    }
    if (this.maxSessions > 0 && this.activeSessions >= this.maxSessions) {
      return { ok: false, hardReject: false, reason: "max_sessions" };
    }
    if (snap.effectiveMemoryPct >= this.memoryAdmissionPct) {
      return { ok: false, hardReject: false, reason: "memory" };
    }
    return { ok: true, snap };
  }

  #grantSlot() {
    this.activeSessions += 1;
    const reservation = { timer: null, done: new AbortController() };
    const clearStartup = () => {
      if (!this.reservations.delete(reservation)) return false;
      clearTimeout(reservation.timer);
      reservation.timer = null;
      reservation.done.abort();
      return true;
    };
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      clearStartup();
      this.activeSessions = Math.max(0, this.activeSessions - 1);
      this.#drainQueue();
    };
    // Startup headroom and the active session have independent lifetimes.
    release.finishStartup = () => {
      if (clearStartup()) this.#drainQueue();
    };
    if (this.startupReserveMs > 0 && this.startupReserveMiB > 0) {
      release.startupDone = reservation.done.signal;
      reservation.timer = setTimeout(release.finishStartup, this.startupReserveMs);
      reservation.timer.unref?.();
      this.reservations.add(reservation);
    }
    return release;
  }

  #ensurePollTimer() {
    if (this.pollTimer || this.waitQueue.length === 0) return;
    this.pollTimer = setInterval(() => {
      this.#drainQueue();
    }, this.queuePollMs);
    this.pollTimer.unref?.();
  }

  #stopPollTimerIfIdle() {
    if (this.waitQueue.length === 0 && this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  #drainQueue() {
    while (this.waitQueue.length > 0) {
      const gate = this.#checkAdmissionGates();
      if (!gate.ok) {
        if (gate.hardReject) {
          const waiter = this.waitQueue.shift();
          waiter.finishError(gate.error);
          continue;
        }
        break;
      }
      const waiter = this.waitQueue.shift();
      waiter.finishGrant(this.#grantSlot());
    }
    this.#stopPollTimerIfIdle();
  }

  async acquireSlot(signal = null) {
    if (signal?.aborted) {
      throw new StructuredError({
        layer: LAYERS.ADMISSION,
        code: ERROR_CODES.QUEUE_TIMEOUT,
        message: "Session admission canceled before slot acquisition",
        httpStatus: 499,
      });
    }

    if (this.waitQueue.length === 0) {
      const gate = this.#checkAdmissionGates();
      if (gate.ok) {
        return this.#grantSlot();
      }
      if (gate.hardReject) {
        throw gate.error;
      }
      if (this.maxQueue === 0 && gate.reason === "memory") {
        throw new StructuredError({
          layer: LAYERS.ADMISSION,
          code: ERROR_CODES.MEMORY_LIMIT_REACHED,
          message: `Container memory working set reached admission ceiling (${this.memoryAdmissionPct}%)`,
          remediation: "Close idle browser sessions or increase BROWSER_MEM_LIMIT",
          httpStatus: 503,
        });
      }
    }

    if (this.waitQueue.length >= this.maxQueue) {
      throw new StructuredError({
        layer: LAYERS.ADMISSION,
        code: ERROR_CODES.QUEUE_FULL,
        message: `Admission wait queue is full (${this.maxQueue} waiters)`,
        remediation: "Retry after active agent sessions finish or increase server RAM budget",
        httpStatus: 503,
      });
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const waiter = {
        finishGrant: (release) => {
          if (settled) {
            release();
            return;
          }
          settled = true;
          cleanup();
          resolve(release);
        },
        finishError: (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        },
      };

      const removeFromQueue = () => {
        const idx = this.waitQueue.indexOf(waiter);
        if (idx >= 0) this.waitQueue.splice(idx, 1);
        this.#stopPollTimerIfIdle();
      };

      const onAbort = () => {
        removeFromQueue();
        waiter.finishError(
          new StructuredError({
            layer: LAYERS.ADMISSION,
            code: ERROR_CODES.QUEUE_TIMEOUT,
            message: "Client aborted while waiting in admission queue",
            httpStatus: 499,
          })
        );
      };

      const timeoutHandle = setTimeout(() => {
        removeFromQueue();
        waiter.finishError(
          new StructuredError({
            layer: LAYERS.ADMISSION,
            code: ERROR_CODES.QUEUE_TIMEOUT,
            message: `Timed out waiting ${this.queueTimeoutMs}ms for a browser session slot`,
            remediation: "Close idle sessions or increase server RAM budget",
            httpStatus: 503,
          })
        );
      }, this.queueTimeoutMs);
      timeoutHandle.unref?.();

      const cleanup = () => {
        clearTimeout(timeoutHandle);
        if (signal) signal.removeEventListener("abort", onAbort);
      };

      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      this.waitQueue.push(waiter);
      this.#ensurePollTimer();
    });
  }

  close() {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    for (const r of this.reservations) {
      if (r.timer) clearTimeout(r.timer);
      r.done.abort();
    }
    this.reservations.clear();
    while (this.waitQueue.length > 0) {
      const waiter = this.waitQueue.shift();
      waiter.finishError(
        new StructuredError({
          layer: LAYERS.ADMISSION,
          code: "queue_timeout",
          message: "Server shutting down while queued for admission",
          httpStatus: 503,
        })
      );
    }
  }
}
