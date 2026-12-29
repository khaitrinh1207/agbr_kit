// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import os from "node:os";
import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";
import { parseNonNegativeInt } from "./utils.mjs";

const MIB = 1024 * 1024;
// Explicit percentages stop at 90% up to 40 GiB; larger containers may go higher.
const SMALL_ADMISSION_PCT = 90;
const LARGE_CONTAINER_BYTES = 40 * 1024 * MIB;
const DEFAULT_SETTLE_RESERVE_MS = 2_000;
const SPIKE_WINDOW_MS = 2_000;
const SPIKE_BUCKET_MS = 100;
const STARTUP_COVERED_KINDS = new Set(["tab", "navigation"]);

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

// Auto keeps a fixed host and browser reserve: 256 MiB, 512 MiB above 3 GiB, 1 GiB above 14.5 GiB.
// Each tier holds the previous ceiling until it catches up, so a larger container never gets a smaller budget.
function autoCeilingBytes(limitBytes) {
  if (limitBytes > 14848 * MIB) return Math.max(14336 * MIB, limitBytes - 1024 * MIB);
  if (limitBytes > 3072 * MIB) return Math.max(2816 * MIB, limitBytes - 512 * MIB);
  return Math.max(0, limitBytes - 256 * MIB);
}

// `configured` is null for auto, whose percentage is for display only: it gates on bytes.
function effectiveAdmissionPct(configured, limitBytes) {
  if (configured === null) return Math.floor((100 * autoCeilingBytes(limitBytes)) / limitBytes);
  return Math.min(configured, limitBytes > LARGE_CONTAINER_BYTES ? 100 : SMALL_ADMISSION_PCT);
}

function parseBytes(text) {
  return /^\d+$/.test(text ?? "") ? Number(text) : NaN;
}

// A cgroup that exists but cannot be parsed is reported invalid rather than replaced by a larger host budget.
function cgroupReading(source, currentBytes, limitBytes, statText) {
  if (!Number.isFinite(currentBytes) || !(limitBytes > 0)) {
    return { source, invalid: true, workingSetBytes: NaN, limitBytes: NaN, workingSetPct: NaN };
  }
  const statMap = parseKeyValueMap(statText);
  const stat = (name) => statMap.get(`total_${name}`) || statMap.get(name) || 0;
  const inactiveFile = stat("inactive_file");
  const workingSetBytes = Math.min(currentBytes, Math.max(0, currentBytes - inactiveFile) + stat("shmem"));
  // Dirty and writeback file pages cannot be reclaimed at once during an allocation spike.
  const pinnedFile =
    (stat("file_dirty") || stat("dirty")) + (stat("file_writeback") || stat("writeback"));
  return {
    source,
    workingSetBytes,
    unreclaimableBytes: Math.min(currentBytes, Math.max(workingSetBytes, currentBytes - inactiveFile + pinnedFile)),
    limitBytes,
    workingSetPct: (workingSetBytes / limitBytes) * 100,
  };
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
  if (v2CurStr !== null || v2MaxStr !== null) {
    const limitBytes = v2MaxStr === "max" ? hostTotalBytes : parseBytes(v2MaxStr);
    return cgroupReading("cgroup-v2", parseBytes(v2CurStr), limitBytes, readTextSafe(`${cgroupV2Dir}/memory.stat`));
  }

  const v1CurStr = readTextSafe(`${cgroupV1Dir}/memory.usage_in_bytes`);
  const v1MaxStr = readTextSafe(`${cgroupV1Dir}/memory.limit_in_bytes`);
  if (v1CurStr !== null || v1MaxStr !== null) {
    const rawLimit = parseBytes(v1MaxStr);
    const limitBytes = rawLimit > hostTotalBytes * 2 ? hostTotalBytes : rawLimit;
    return cgroupReading("cgroup-v1", parseBytes(v1CurStr), limitBytes, readTextSafe(`${cgroupV1Dir}/memory.stat`));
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
    const rawAdmissionPct = options.memoryAdmissionPct ?? process.env.MEMORY_ADMISSION_PCT;
    const autoAdmission = ["", "auto"].includes(String(rawAdmissionPct ?? "").trim().toLowerCase());
    this.configuredAdmissionPct = autoAdmission ? null : parseNonNegativeInt(rawAdmissionPct, 80);
    // The effective threshold, refreshed from the real container limit on every valid reading.
    this.memoryAdmissionPct = Math.min(this.configuredAdmissionPct ?? SMALL_ADMISSION_PCT, SMALL_ADMISSION_PCT);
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
    this.settleReserveMs = parseNonNegativeInt(options.settleReserveMs, DEFAULT_SETTLE_RESERVE_MS);
    this.now = options.now || (() => performance.now());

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
    this.startupEntries = new WeakMap();
    this.liveOwners = new WeakSet();
    this.growthMark = 0;
    this.memorySamples = [];
    this.sawCgroup = false;
    this.waitQueue = [];
    this.pollTimer = null;
  }

  #readMemoryOrNull() {
    let mem;
    try {
      mem = this.readMemory();
    } catch {
      return null;
    }
    if (!mem || mem.invalid) return null;
    // A cgroup signal that disappears must not silently widen the budget to host memory.
    if (this.sawCgroup && mem.source === "host") return null;
    // Injected readers may report only a percentage; project it against host memory.
    if (mem.source === undefined && mem.workingSetBytes === undefined && Number.isFinite(mem.workingSetPct)) {
      const limitBytes = os.totalmem();
      mem = { ...mem, workingSetBytes: (mem.workingSetPct / 100) * limitBytes, limitBytes };
    }
    const valid =
      Number.isFinite(mem.workingSetBytes) && mem.workingSetBytes >= 0 &&
      Number.isFinite(mem.limitBytes) && mem.limitBytes > 0;
    return valid ? mem : null;
  }

  // One observation of container memory: validity, recent raw growth, and settling-reserve credit.
  #sampleMemory() {
    const mem = this.#readMemoryOrNull();
    if (!mem) return { valid: false };
    if (String(mem.source).startsWith("cgroup")) this.sawCgroup = true;
    this.memoryAdmissionPct = effectiveAdmissionPct(this.configuredAdmissionPct, mem.limitBytes);

    let spikeBytes = 0;
    const basis = mem.unreclaimableBytes ?? mem.workingSetBytes;
    if (Number.isFinite(mem.unreclaimableBytes)) {
      const at = this.now();
      this.memorySamples = this.memorySamples.filter((s) => at - s.at <= SPIKE_WINDOW_MS);
      spikeBytes = basis - this.memorySamples.reduce((low, s) => Math.min(low, s.basis), basis);
      // One low-water sample per bucket keeps the window bounded during request bursts.
      const last = this.memorySamples.at(-1);
      if (last && at - last.at < SPIKE_BUCKET_MS) last.basis = Math.min(last.basis, basis);
      else this.memorySamples.push({ at, basis });
    }
    this.#creditGrowth(mem.workingSetBytes);
    return { valid: true, mem, basis, spikeBytes };
  }

  // A reserve whose operation is still running outlives its deadline; the operation's release ends it.
  #expire(entry) {
    if (entry.inFlight > 0) entry.overdue = true;
    else this.#drop(entry);
  }

  #settleWindowMs() {
    return Math.min(this.settleReserveMs, this.startupReserveMs);
  }

  // Ends one operation riding on the startup reserve. A failed claim is handed back for the retry.
  #releaseCovered(entry, kind, success) {
    entry.inFlight -= 1;
    if (!success) entry.claimed.delete(kind);
    if (!entry.overdue || entry.inFlight > 0 || !this.reservations.has(entry)) return;
    entry.overdue = false;
    if (!success) this.#drop(entry);
    else if (entry.state === "loading") this.#settle(entry);
    else this.#armExpiry(entry, this.#settleWindowMs());
  }

  // Growth that already shows in the working set pays down settling reserve, each byte once (high-water mark).
  // While anything is still loading or in flight the rise cannot be attributed, so the full reserve stays billed.
  #creditGrowth(workingSetBytes) {
    let rise = workingSetBytes - this.growthMark;
    if (!(rise > 0)) return;
    this.growthMark = workingSetBytes;
    const entries = [...this.reservations];
    if (entries.some((entry) => entry.state !== "settling" || entry.inFlight > 0)) return;
    for (const entry of entries) {
      const paid = Math.min(entry.bytes, rise);
      entry.bytes -= paid;
      rise -= paid;
    }
  }

  #reservedBytes() {
    let total = 0;
    for (const entry of this.reservations) total += entry.bytes;
    return total;
  }

  #memoryBlock(sample, pendingBytes) {
    if (!sample.valid) return "Container memory reading is unavailable";
    const { workingSetBytes, limitBytes } = sample.mem;
    // Scaled by 100 so both the byte budget and an explicit percentage compare exactly.
    const auto = this.configuredAdmissionPct === null;
    const ceiling = auto ? autoCeilingBytes(limitBytes) * 100 : limitBytes * this.memoryAdmissionPct;
    if (workingSetBytes * 100 >= ceiling || (workingSetBytes + pendingBytes) * 100 > ceiling) {
      const budget = auto ? `${Math.floor(ceiling / 100 / MIB)} MiB` : `${this.memoryAdmissionPct}%`;
      return `Container memory would exceed the admission ceiling (${budget})`;
    }
    if (sample.basis + sample.spikeBytes + pendingBytes > limitBytes) {
      return "Container memory is rising too fast for the remaining headroom";
    }
    return null;
  }

  #memoryError(message) {
    return new StructuredError({
      layer: LAYERS.ADMISSION,
      code: ERROR_CODES.MEMORY_LIMIT_REACHED,
      message,
      remediation: "Close idle browser sessions or increase BROWSER_MEM_LIMIT",
      httpStatus: 503,
    });
  }

  // `owner` is the session's release handle; null for work that names no session.
  #addReservation(state, workingSetBytes, owner, kind) {
    if (this.reservations.size === 0) this.growthMark = workingSetBytes;
    const entry = {
      bytes: this.startupReserveMiB * MIB,
      state,
      owner,
      kind,
      inFlight: 0,
      overdue: false,
      claimed: new Set(),
      timer: null,
      done: new AbortController(),
    };
    if (this.startupReserveMs > 0) this.#armExpiry(entry, this.startupReserveMs);
    this.reservations.add(entry);
    return entry;
  }

  #armExpiry(entry, ms) {
    clearTimeout(entry.timer);
    entry.timer = setTimeout(() => this.#expire(entry), ms);
    entry.timer.unref?.();
  }

  #drop(entry) {
    if (!this.reservations.delete(entry)) return;
    clearTimeout(entry.timer);
    entry.done.abort();
  }

  // Keeps the reserve for a bounded window after success, against delayed SPA allocations.
  #settle(entry) {
    if (!this.reservations.has(entry) || entry.state === "settling") return;
    // Observe first: growth from this allocation itself must not pay down its own settling reserve.
    this.#sampleMemory();
    const windowMs = this.#settleWindowMs();
    if (windowMs <= 0) {
      this.#drop(entry);
      return;
    }
    entry.state = "settling";
    this.#armExpiry(entry, windowMs);
    entry.done.abort();

    // Each new tab is extra memory and keeps its own reserve. Other work repeats on an existing tab, so it
    // shares one settling reserve per session (plus one for ownerless work).
    if (entry.kind === "tab") return;
    for (const other of this.reservations) {
      if (other !== entry && other.kind !== "tab" && other.state === "settling" && other.owner === entry.owner) {
        this.#drop(other);
      }
    }
  }

  snapshot(sample = this.#sampleMemory()) {
    const mem = sample.valid ? sample.mem : null;
    // Unreadable memory closes admission (effective 100%) without reporting an emergency that would evict.
    const workingSetPct = mem ? mem.workingSetPct : 0;
    const effectiveBytes = mem ? mem.workingSetBytes + this.#reservedBytes() : 0;
    const effectivePct = mem ? (effectiveBytes / mem.limitBytes) * 100 : 100;
    // Byte budget for the pressure guard: auto only, and null when there is no usable reading to act on.
    let memoryBudget = null;
    if (mem) {
      memoryBudget =
        this.configuredAdmissionPct === null
          ? {
              limitBytes: mem.limitBytes,
              ceilingBytes: autoCeilingBytes(mem.limitBytes),
              workingSetBytes: mem.workingSetBytes,
              effectiveBytes,
            }
          : undefined;
    }
    const shm = this.readShm();
    const shmPct = Number.isFinite(shm?.usedPct) ? shm.usedPct : 0;
    const shmHasTotals = Number.isFinite(shm?.totalBytes) && shm.totalBytes > 0;
    const shmUsedMiB = shmHasTotals && Number.isFinite(shm?.usedBytes) ? Math.round(shm.usedBytes / MIB) : null;
    const shmTotalMiB = shmHasTotals ? Math.round(shm.totalBytes / MIB) : null;
    const filesFreeMiB = this.readFilesFreeMiB();
    const cpu = this.readCpu();
    const loadAvg1m = this.readLoadAvg1m();
    const memoryUsedMiB = mem ? Math.round(mem.workingSetBytes / MIB) : null;
    const memoryLimitMiB = mem ? Math.round(mem.limitBytes / MIB) : null;
    const memorySource = typeof mem?.source === "string" && mem.source ? mem.source : null;
    return {
      memoryWorkingSetPct: Number(workingSetPct.toFixed(1)),
      effectiveMemoryPct: Number(effectivePct.toFixed(1)),
      memoryUsedMiB,
      memoryLimitMiB,
      memorySource,
      memoryBudget,
      shmPct: Number(shmPct.toFixed(1)),
      shmUsedMiB,
      shmTotalMiB,
      cpuPct: typeof cpu?.cpuPct === "number" && Number.isFinite(cpu.cpuPct) ? cpu.cpuPct : null,
      cpuCores: typeof cpu?.cpuCores === "number" && Number.isFinite(cpu.cpuCores) ? cpu.cpuCores : null,
      loadAvg1m: typeof loadAvg1m === "number" && Number.isFinite(loadAvg1m) ? loadAvg1m : null,
      filesFreeMiB,
      activeSessions: this.activeSessions,
      queuedSessions: this.waitQueue.length,
      startingReservations: [...this.reservations].filter((entry) => entry.state === "loading").length,
      thresholds: {
        memoryAdmissionPct: this.memoryAdmissionPct,
        shmAdmissionPct: this.shmAdmissionPct,
        minFilesFreeMiB: this.minFilesFreeMiB,
        maxSessions: this.maxSessions,
      },
    };
  }

  #checkAdmissionGates() {
    const sample = this.#sampleMemory();
    const snap = this.snapshot(sample);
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
    const incomingBytes = this.startupReserveMiB * MIB;
    const blocked = this.#memoryBlock(sample, this.#reservedBytes() + incomingBytes);
    if (blocked) {
      return { ok: false, hardReject: true, error: this.#memoryError(blocked) };
    }
    if (this.maxSessions > 0 && this.activeSessions >= this.maxSessions) {
      return { ok: false, hardReject: false };
    }
    return { ok: true, workingSetBytes: sample.mem.workingSetBytes };
  }

  #grantSlot(workingSetBytes) {
    this.activeSessions += 1;
    const entry =
      this.startupReserveMs > 0 && this.startupReserveMiB > 0
        ? this.#addReservation("loading", workingSetBytes, null, "tab")
        : null;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.liveOwners.delete(release);
      for (const owned of this.reservations) if (owned.owner === release) this.#drop(owned);
      this.activeSessions = Math.max(0, this.activeSessions - 1);
      this.#drainQueue();
    };
    // Startup headroom and the active session have independent lifetimes.
    release.finishStartup = () => {
      if (entry) this.#settle(entry);
    };
    if (entry) {
      entry.owner = release;
      release.startupDone = entry.done.signal;
      this.startupEntries.set(release, entry);
    }
    this.liveOwners.add(release);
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
      waiter.finishGrant(this.#grantSlot(gate.workingSetBytes));
    }
    this.#stopPollTimerIfIdle();
  }

  // Bills headroom for new tab/navigation/reset/preview work. Check and bill share one synchronous step, so
  // concurrent callers cannot claim the same headroom. Call release() on failure, release(true) on success.
  // `owner` is the session's release handle: its reserve leaves with the session and replaces only its own.
  reserveGrowth({ startup, kind, owner = startup } = {}) {
    const startupEntry = this.startupEntries.get(startup);
    // Only the initial blank page and its first goto ride on the startup reserve, once each, while it loads.
    const covered =
      startupEntry?.state === "loading" &&
      !startupEntry.overdue &&
      this.reservations.has(startupEntry) &&
      STARTUP_COVERED_KINDS.has(kind) &&
      !startupEntry.claimed.has(kind);
    const incomingBytes = covered ? 0 : this.startupReserveMiB * MIB;
    const sample = this.#sampleMemory();
    const paidBytes = covered ? startupEntry.bytes : 0;
    const blocked = this.#memoryBlock(sample, this.#reservedBytes() - paidBytes + incomingBytes);
    if (blocked) throw this.#memoryError(`${blocked}; ${kind} rejected`);

    let entry = null;
    if (covered) {
      startupEntry.claimed.add(kind);
      startupEntry.inFlight += 1;
    } else if (incomingBytes) {
      entry = this.#addReservation("held", sample.mem.workingSetBytes, owner ?? null, kind);
      // A live session releases or closes, so its work may outlast the deadline; anything else may not.
      if (this.liveOwners.has(owner)) entry.inFlight = 1;
    }
    let released = false;
    return (success = false) => {
      if (released) return;
      released = true;
      if (covered) this.#releaseCovered(startupEntry, kind, success);
      if (!entry) return;
      entry.inFlight = 0;
      if (success) this.#settle(entry);
      else this.#drop(entry);
    };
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

    // Hard limits (including memory) fail fast even behind a queue; only the session cap waits FIFO.
    const gate = this.#checkAdmissionGates();
    if (gate.hardReject) {
      throw gate.error;
    }
    if (gate.ok && this.waitQueue.length === 0) {
      return this.#grantSlot(gate.workingSetBytes);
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
    for (const entry of this.reservations) this.#drop(entry);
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
