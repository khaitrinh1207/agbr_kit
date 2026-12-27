// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AdmissionController,
  readCgroupCpu,
  readCgroupMemory,
  readShmUsage,
  readShmUsagePct,
} from "../src/admission.mjs";

const MIB = 1024 * 1024;

test("startup fallback, shutdown and disabled reservations keep the session lifetime independent", async () => {
  const options = {
    readMemory: () => ({ workingSetBytes: 100 * MIB, limitBytes: 1000 * MIB, workingSetPct: 10 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  };
  const ctrl = new AdmissionController({ ...options, startupReserveMs: 30 });
  const disabled = new AdmissionController({ ...options, startupReserveMs: 0 });
  const keepAlive = setInterval(() => {}, 1000);
  try {
    const release = await ctrl.acquireSlot();
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(release.startupDone.aborted, true);
    assert.equal(ctrl.snapshot().startingReservations, 0);
    assert.equal(ctrl.snapshot().activeSessions, 1);
    release.finishStartup();
    release();
    const closed = await ctrl.acquireSlot();
    ctrl.close();
    assert.equal(closed.startupDone.aborted, true);
    closed();
    const noReserve = await disabled.acquireSlot();
    assert.equal(noReserve.startupDone, undefined);
    noReserve.finishStartup();
    assert.equal(disabled.snapshot().startingReservations, 0);
    noReserve();
  } finally {
    clearInterval(keepAlive);
    disabled.close();
    ctrl.close();
  }
});

test("startup completion wakes waiters only when actual memory allows, without closing a session", async () => {
  let used = 600;
  const ctrl = new AdmissionController({
    readMemory: () => ({ workingSetBytes: used * MIB, limitBytes: 1000 * MIB, workingSetPct: used / 10 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
    startupReserveMiB: 250, startupReserveMs: 20000, queuePollMs: 60000,
  });
  try {
    const first = await ctrl.acquireSlot();
    const pending = ctrl.acquireSlot();
    pending.catch(() => {});
    assert.equal(ctrl.snapshot().queuedSessions, 1);
    used = 810;
    first.finishStartup();
    assert.equal(ctrl.snapshot().startingReservations, 0);
    assert.equal(ctrl.snapshot().queuedSessions, 1);
    assert.equal(ctrl.snapshot().activeSessions, 1);
    used = 600;
    first();
    const second = await pending;
    const next = ctrl.acquireSlot();
    next.catch(() => {});
    assert.equal(ctrl.snapshot().queuedSessions, 1);
    second.finishStartup();
    assert.equal(ctrl.snapshot().queuedSessions, 0);
    const third = await next;
    first.finishStartup();
    second.finishStartup();
    assert.equal(ctrl.snapshot().startingReservations, 1);
    assert.equal(ctrl.snapshot().activeSessions, 2);
    second();
    third();
    assert.equal(ctrl.snapshot().activeSessions, 0);
    assert.equal(ctrl.snapshot().startingReservations, 0);
  } finally {
    ctrl.close();
  }
});

test("readCgroupMemory parses cgroup v2 working set preserving unreclaimable shmem and max fallback", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cg2-"));
  try {
    fs.writeFileSync(path.join(dir, "memory.current"), String(1000 * MIB));
    fs.writeFileSync(path.join(dir, "memory.max"), String(2000 * MIB));
    fs.writeFileSync(
      path.join(dir, "memory.stat"),
      `anon ${600 * MIB}\ninactive_file ${300 * MIB}\nshmem ${200 * MIB}\n`
    );

    const res = readCgroupMemory({ cgroupV2Dir: dir, cgroupV1Dir: "/nonexistent" });
    assert.equal(res.source, "cgroup-v2");
    // 1000 - 300 + 200 = 900 MiB (unreclaimable shmem preserved; only 100 MiB page cache deducted)
    assert.equal(res.workingSetBytes, 900 * MIB);
    assert.equal(res.limitBytes, 2000 * MIB);
    assert.equal(res.workingSetPct, 45);

    // Unlimited ("max") falls back to hostTotalBytes
    fs.writeFileSync(path.join(dir, "memory.max"), "max");
    const unlimited = readCgroupMemory({
      cgroupV2Dir: dir,
      cgroupV1Dir: "/nonexistent",
      hostTotalBytes: 4000 * MIB,
    });
    assert.equal(unlimited.limitBytes, 4000 * MIB);
    assert.equal(unlimited.workingSetPct, 22.5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AdmissionController enforces startup reservation, FIFO queue, abort removal, and queue_full", async () => {
  let baseUsedMiB = 500;
  const limitMiB = 1000;
  const ctrl = new AdmissionController({
    memoryAdmissionPct: 80,
    startupReserveMiB: 250,
    startupReserveMs: 5000,
    maxQueue: 2,
    queueTimeoutMs: 2000,
    queuePollMs: 25,
    readMemory: () => ({
      source: "mock",
      workingSetBytes: baseUsedMiB * MIB,
      limitBytes: limitMiB * MIB,
      workingSetPct: (baseUsedMiB / limitMiB) * 100,
    }),
    readShmPct: () => 10,
    readFilesFreeMiB: () => 4096,
  });

  try {
    // 500 + 0 < 800 -> immediate slot #1; adds 250 MiB reserve -> effective 750 MiB (75%)
    const releaseFirst = await ctrl.acquireSlot();
    assert.equal(ctrl.snapshot().activeSessions, 1);
    assert.equal(ctrl.snapshot().effectiveMemoryPct, 75);

    // 500 + 250 = 750 < 800 -> immediate slot #2; adds 250 MiB reserve -> effective 1000 MiB (100%)
    const releaseSecond = await ctrl.acquireSlot();
    assert.equal(ctrl.snapshot().activeSessions, 2);

    // Slot #3 queues because effectiveMemoryPct (100%) >= 80%
    const abortCtrl = new AbortController();
    const queuedThird = ctrl.acquireSlot(abortCtrl.signal);
    const queuedFourth = ctrl.acquireSlot();
    assert.equal(ctrl.snapshot().queuedSessions, 2);

    // Queue is full (maxQueue = 2) -> slot #5 rejected with queue_full
    await assert.rejects(() => ctrl.acquireSlot(), (err) => err.code === "queue_full");

    // Aborting queuedThird removes it immediately from queue
    abortCtrl.abort();
    await assert.rejects(() => queuedThird, (err) => err.code === "queue_timeout");
    assert.equal(ctrl.snapshot().queuedSessions, 1);

    // Releasing releaseFirst drops effective memory to 750 MiB (< 800) -> queuedFourth wakes and succeeds
    releaseFirst();
    const releaseFourth = await queuedFourth;
    assert.equal(ctrl.snapshot().queuedSessions, 0);
    assert.equal(ctrl.snapshot().activeSessions, 2);

    releaseSecond();
    releaseFourth();
    assert.equal(ctrl.snapshot().activeSessions, 0);
  } finally {
    ctrl.close();
  }
});

test("AdmissionController hard-rejects /dev/shm and disk free thresholds", async () => {
  const shmCtrl = new AdmissionController({
    readMemory: () => ({ workingSetBytes: 100 * MIB, limitBytes: 1000 * MIB, workingSetPct: 10 }),
    readShmPct: () => 85,
    readFilesFreeMiB: () => 4096,
  });
  await assert.rejects(() => shmCtrl.acquireSlot(), (err) => err.code === "shm_limit_reached");
  shmCtrl.close();

  const diskCtrl = new AdmissionController({
    minFilesFreeMiB: 1024,
    readMemory: () => ({ workingSetBytes: 100 * MIB, limitBytes: 1000 * MIB, workingSetPct: 10 }),
    readShmPct: () => 10,
    readFilesFreeMiB: () => 512,
  });
  await assert.rejects(() => diskCtrl.acquireSlot(), (err) => err.code === "disk_limit_reached");
  diskCtrl.close();
});

test("readShmUsage returns byte totals alongside percentage and fails safely on missing path", () => {
  const real = readShmUsage(os.tmpdir());
  assert.equal(typeof real.usedBytes, "number");
  assert.equal(typeof real.totalBytes, "number");
  assert.ok(real.totalBytes > 0);
  assert.ok(real.usedPct >= 0 && real.usedPct <= 100);
  assert.equal(typeof readShmUsagePct(os.tmpdir()), "number");

  const missing = readShmUsage("/nonexistent-agbr-shm-path");
  assert.deepEqual(missing, { usedBytes: 0, totalBytes: 0, usedPct: 0 });
  assert.equal(readShmUsagePct("/nonexistent-agbr-shm-path"), 0);
});

test("readCgroupCpu parses cgroup v2, max fallback, cgroup v1, >=1000ms caching, and returns null without cgroups", () => {
  assert.equal(
    readCgroupCpu({
      cgroupV2Dir: "/nonexistent-v2",
      cgroupV1CpuacctDir: "/nonexistent-v1a",
      cgroupV1CpuDir: "/nonexistent-v1c",
      samplerState: { lastUsageUsec: null, lastTimeNs: null, cached: null },
    }),
    null
  );

  // cgroup v2 with 2.0 core quota and monotonic >= 1000ms cache
  const v2Dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cpu-v2-"));
  try {
    const state = { lastUsageUsec: null, lastTimeNs: null, cached: null };
    fs.writeFileSync(path.join(v2Dir, "cpu.stat"), "usage_usec 1000000\nuser_usec 700000\n");
    fs.writeFileSync(path.join(v2Dir, "cpu.max"), "200000 100000\n");

    let clockNs = 10_000_000_000n;
    const first = readCgroupCpu({ cgroupV2Dir: v2Dir, nowNs: () => clockNs, samplerState: state });
    assert.deepEqual(first, { source: "cgroup-v2", cpuPct: null, cpuCores: 2 });

    // 500ms later (< 1000ms) -> returns cached value without updating baseline
    clockNs += 500_000_000n;
    fs.writeFileSync(path.join(v2Dir, "cpu.stat"), "usage_usec 2000000\n");
    const cached = readCgroupCpu({ cgroupV2Dir: v2Dir, nowNs: () => clockNs, samplerState: state });
    assert.deepEqual(cached, { source: "cgroup-v2", cpuPct: null, cpuCores: 2 });

    // 1500ms after first sample: delta usage = 1,500,000 usec over 1,500,000 usec * 2 cores = 50.0%
    clockNs += 1_000_000_000n;
    fs.writeFileSync(path.join(v2Dir, "cpu.stat"), "usage_usec 2500000\n");
    const sampled = readCgroupCpu({ cgroupV2Dir: v2Dir, nowNs: () => clockNs, samplerState: state });
    assert.deepEqual(sampled, { source: "cgroup-v2", cpuPct: 50, cpuCores: 2 });

    // 200ms after sampled -> returns cached 50%
    clockNs += 200_000_000n;
    fs.writeFileSync(path.join(v2Dir, "cpu.stat"), "usage_usec 2700000\n");
    const cachedAgain = readCgroupCpu({ cgroupV2Dir: v2Dir, nowNs: () => clockNs, samplerState: state });
    assert.deepEqual(cachedAgain, { source: "cgroup-v2", cpuPct: 50, cpuCores: 2 });

    // Unlimited ("max") quota falls back to hostCpuCount
    fs.writeFileSync(path.join(v2Dir, "cpu.max"), "max 100000\n");
    clockNs += 1_000_000_000n; // 1.2s since sampled (2,500,000 -> 3,700,000 = 1,200,000 usec across 4 cores = 25%)
    fs.writeFileSync(path.join(v2Dir, "cpu.stat"), "usage_usec 3700000\n");
    const unlimited = readCgroupCpu({
      cgroupV2Dir: v2Dir,
      hostCpuCount: 4,
      nowNs: () => clockNs,
      samplerState: state,
    });
    assert.deepEqual(unlimited, { source: "cgroup-v2", cpuPct: 25, cpuCores: 4 });
  } finally {
    fs.rmSync(v2Dir, { recursive: true, force: true });
  }

  // cgroup v1 fallback
  const v1Dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cpu-v1-"));
  try {
    const state = { lastUsageUsec: null, lastTimeNs: null, cached: null };
    fs.writeFileSync(path.join(v1Dir, "cpuacct.usage"), String(500_000_000)); // 0.5s in ns
    fs.writeFileSync(path.join(v1Dir, "cpu.cfs_quota_us"), "100000");
    fs.writeFileSync(path.join(v1Dir, "cpu.cfs_period_us"), "100000");

    let clockNs = 1_000_000_000n;
    readCgroupCpu({
      cgroupV2Dir: "/nonexistent-v2",
      cgroupV1CpuacctDir: v1Dir,
      cgroupV1CpuDir: v1Dir,
      nowNs: () => clockNs,
      samplerState: state,
    });
    clockNs += 1_000_000_000n;
    fs.writeFileSync(path.join(v1Dir, "cpuacct.usage"), String(900_000_000)); // +0.4s across 1 core = 40%
    const v1Sample = readCgroupCpu({
      cgroupV2Dir: "/nonexistent-v2",
      cgroupV1CpuacctDir: v1Dir,
      cgroupV1CpuDir: v1Dir,
      nowNs: () => clockNs,
      samplerState: state,
    });
    assert.deepEqual(v1Sample, { source: "cgroup-v1", cpuPct: 40, cpuCores: 1 });
  } finally {
    fs.rmSync(v1Dir, { recursive: true, force: true });
  }
});

test("AdmissionController.snapshot reports rich VPS telemetry and thresholds via readShm & readCpu", () => {
  const ctrl = new AdmissionController({
    memoryAdmissionPct: 82,
    shmAdmissionPct: 75,
    minFilesFreeMiB: 512,
    maxSessions: 12,
    readMemory: () => ({
      source: "cgroup-v2",
      workingSetBytes: 1536 * MIB,
      limitBytes: 4096 * MIB,
      workingSetPct: 37.5,
    }),
    readShm: () => ({
      usedBytes: 128 * MIB,
      totalBytes: 1024 * MIB,
      usedPct: 12.5,
    }),
    readCpu: () => ({ source: "cgroup-v2", cpuPct: 24.6, cpuCores: 4 }),
    readLoadAvg1m: () => 0.85,
    readFilesFreeMiB: () => 6144,
  });
  try {
    const snap = ctrl.snapshot();
    assert.equal(snap.memoryUsedMiB, 1536);
    assert.equal(snap.memoryLimitMiB, 4096);
    assert.equal(snap.memorySource, "cgroup-v2");
    assert.equal(snap.shmPct, 12.5);
    assert.equal(snap.shmUsedMiB, 128);
    assert.equal(snap.shmTotalMiB, 1024);
    assert.equal(snap.cpuPct, 24.6);
    assert.equal(snap.cpuCores, 4);
    assert.equal(snap.loadAvg1m, 0.85);
    assert.deepEqual(snap.thresholds, {
      memoryAdmissionPct: 82,
      shmAdmissionPct: 75,
      minFilesFreeMiB: 512,
      maxSessions: 12,
    });
  } finally {
    ctrl.close();
  }
});
