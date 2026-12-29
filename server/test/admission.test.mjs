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

// Controller over a mutable fake reading: limit 1000 MiB, `mem.used` in MiB (fractions allow single bytes).
function fakeController(used, options = {}) {
  const mem = { used };
  const ctrl = new AdmissionController({
    readMemory: () => ({ workingSetBytes: mem.used * MIB, limitBytes: 1000 * MIB, workingSetPct: mem.used / 10 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
    memoryAdmissionPct: 90, startupReserveMiB: 250, startupReserveMs: 20000, queuePollMs: 10,
    ...options,
  });
  const effective = () => ctrl.snapshot().effectiveMemoryPct;
  return { ctrl, mem, effective };
}

const memoryRejected = (err) => err.code === "memory_limit_reached" && err.httpStatus === 503;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function withKeepAlive(run) {
  const keepAlive = setInterval(() => {}, 1000);
  try {
    await run();
  } finally {
    clearInterval(keepAlive);
  }
}

test("projected admission rejects before granting, including same-tick requests", async () => {
  const { ctrl } = fakeController(500);
  const burst = fakeController(400);
  try {
    await ctrl.acquireSlot();
    await assert.rejects(() => ctrl.acquireSlot(), memoryRejected);
    const snap = ctrl.snapshot();
    assert.equal(snap.activeSessions, 1);
    assert.equal(snap.startingReservations, 1);
    assert.equal(snap.queuedSessions, 0);
    assert.equal(ctrl.pollTimer, null);

    const results = await Promise.allSettled([1, 2, 3].map(() => burst.ctrl.acquireSlot()));
    assert.deepEqual(results.map((r) => r.status), ["fulfilled", "fulfilled", "rejected"]);
    assert.ok(memoryRejected(results[2].reason));
  } finally {
    ctrl.close();
    burst.ctrl.close();
  }
});

test("projected admission is byte-exact: equality is admitted, one byte over is not", async () => {
  const exact = fakeController(650);
  const over = fakeController(650 + 1 / MIB);
  const noReserveAt = fakeController(900, { startupReserveMiB: 0 });
  const noReserveUnder = fakeController(900 - 1 / MIB, { startupReserveMiB: 0 });
  try {
    await exact.ctrl.acquireSlot();
    await assert.rejects(() => over.ctrl.acquireSlot(), memoryRejected);
    // A current reading that already reached the ceiling admits nothing, even with no reserve to add.
    await assert.rejects(() => noReserveAt.ctrl.acquireSlot(), memoryRejected);
    await noReserveUnder.ctrl.acquireSlot();
  } finally {
    for (const f of [exact, over, noReserveAt, noReserveUnder]) f.ctrl.close();
  }
});

const GIB = 1024 * MIB;

// Effective threshold per container size: [limit GiB, auto, explicit 80, explicit 90, explicit 95, explicit 120].
// The auto column is display only: floor of the fixed-reserve byte ceiling over the limit.
const THRESHOLDS = [
  [2, 87, 80, 90, 90, 90],
  [6, 91, 80, 90, 90, 90],
  [40, 97, 80, 90, 90, 90],
  [48, 97, 80, 90, 95, 100],
  [72, 98, 80, 90, 95, 100],
  [88, 98, 80, 90, 95, 100],
  [96, 98, 80, 90, 95, 100],
  [256, 99, 80, 90, 95, 100],
];

function sizedController(limitBytes, memoryAdmissionPct) {
  const mem = { used: 0, limit: limitBytes };
  const ctrl = new AdmissionController({
    memoryAdmissionPct, startupReserveMiB: 250,
    readMemory: () => ({ workingSetBytes: mem.used, limitBytes: mem.limit, workingSetPct: (mem.used / mem.limit) * 100 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  });
  return { ctrl, mem };
}

test("effective threshold follows the container size and is byte-exact at every size", () => {
  const configured = [undefined, 80, 90, 95, 120];
  for (const [gib, ...expected] of THRESHOLDS) {
    configured.forEach((value, i) => {
      const label = `${gib} GiB, configured ${value ?? "unset"}`;
      const { ctrl, mem } = sizedController(gib * GIB, value);
      try {
        const snap = ctrl.snapshot();
        assert.equal(snap.thresholds.memoryAdmissionPct, expected[i], label);
        assert.equal(ctrl.memoryAdmissionPct, expected[i], label);
        // Auto gates on bytes, not on the rounded percentage (covered by the fixed-reserve tests).
        if (value === undefined || expected[i] === 100) return;
        const highest = Math.floor((mem.limit * expected[i]) / 100) - 250 * MIB;
        mem.used = highest - 1;
        ctrl.reserveGrowth({ kind: "tab" })();
        mem.used = highest;
        ctrl.reserveGrowth({ kind: "tab" })();
        mem.used = highest + 1;
        assert.throws(() => ctrl.reserveGrowth({ kind: "tab" }), memoryRejected, label);
      } finally {
        ctrl.close();
      }
    });
  }
});

test("auto comes from the option or env, tracks each reading, and garbage keeps the old 80%", () => {
  const previous = process.env.MEMORY_ADMISSION_PCT;
  const open = [];
  const sized = (limitBytes, value) => {
    const f = sizedController(limitBytes, value);
    open.push(f.ctrl);
    return f;
  };
  try {
    const live = sized(88 * GIB, "auto");
    assert.equal(live.ctrl.snapshot().thresholds.memoryAdmissionPct, 98);
    live.mem.limit = 6 * GIB;
    assert.equal(live.ctrl.snapshot().thresholds.memoryAdmissionPct, 91);

    for (const [env, expected] of [["auto", 98], [" AUTO ", 98], ["", 98], ["85", 85], ["80%", 80]]) {
      process.env.MEMORY_ADMISSION_PCT = env;
      assert.equal(sized(88 * GIB).ctrl.snapshot().thresholds.memoryAdmissionPct, expected, JSON.stringify(env));
    }
  } finally {
    if (previous === undefined) delete process.env.MEMORY_ADMISSION_PCT;
    else process.env.MEMORY_ADMISSION_PCT = previous;
    for (const ctrl of open) ctrl.close();
  }
});

const budgetOf = (limitBytes) => {
  const { ctrl } = sizedController(limitBytes, "auto");
  try {
    return ctrl.snapshot().memoryBudget.ceilingBytes;
  } finally {
    ctrl.close();
  }
};

test("auto reserves fixed host and browser headroom at the anchor sizes", () => {
  for (const [limitGiB, budgetGiB] of [[3, 2.75], [7, 6.5], [14.5, 14], [30, 29], [62, 61], [94, 93], [254, 253]]) {
    assert.equal(budgetOf(limitGiB * GIB), budgetGiB * GIB, `${limitGiB} GiB`);
  }
});

test("auto budget is byte-exact and never drops across reserve tiers", () => {
  const cases = [
    [100 * MIB, 0],
    [256 * MIB, 0],
    [256 * MIB + 1, 1],
    [3072 * MIB - 1, 2816 * MIB - 1],
    [3072 * MIB, 2816 * MIB],
    [3072 * MIB + 1, 2816 * MIB],
    [3328 * MIB, 2816 * MIB],
    [3328 * MIB + 1, 2816 * MIB + 1],
    [14848 * MIB - 1, 14336 * MIB - 1],
    [14848 * MIB, 14336 * MIB],
    [14848 * MIB + 1, 14336 * MIB],
    [15360 * MIB, 14336 * MIB],
    [15360 * MIB + 1, 14336 * MIB + 1],
    [8_123_456_789, 8_123_456_789 - 512 * MIB],
  ];
  for (const [limit, ceiling] of cases) assert.equal(budgetOf(limit), ceiling, `limit ${limit}`);
});

test("auto gates direct, same-tick, growth and queued work on the byte ceiling", async () => {
  for (const limit of [3328 * MIB + 1, 8_123_456_789, 30 * GIB]) {
    const ceiling = budgetOf(limit);
    const at = (workingSetBytes, options = {}) => {
      const mem = { used: workingSetBytes };
      const ctrl = new AdmissionController({
        memoryAdmissionPct: "auto", startupReserveMiB: 250, queuePollMs: 10,
        readMemory: () => ({ workingSetBytes: mem.used, limitBytes: limit, workingSetPct: (mem.used / limit) * 100 }),
        readShmPct: () => 0, readFilesFreeMiB: () => 4096,
        ...options,
      });
      return { ctrl, mem };
    };
    const label = `limit ${limit}`;
    const exact = at(ceiling - 250 * MIB);
    const over = at(ceiling - 250 * MIB + 1);
    const burst = at(ceiling - 500 * MIB);
    const full = at(ceiling, { startupReserveMiB: 0 });
    const under = at(ceiling - 1, { startupReserveMiB: 0 });
    const queued = at(0, { maxSessions: 1 });
    try {
      exact.ctrl.reserveGrowth({ kind: "tab" })();
      await exact.ctrl.acquireSlot();
      assert.throws(() => over.ctrl.reserveGrowth({ kind: "tab" }), memoryRejected, label);
      await assert.rejects(() => over.ctrl.acquireSlot(), memoryRejected, label);

      const results = await Promise.allSettled([1, 2, 3].map(() => burst.ctrl.acquireSlot()));
      assert.deepEqual(results.map((r) => r.status), ["fulfilled", "fulfilled", "rejected"], label);

      await assert.rejects(() => full.ctrl.acquireSlot(), memoryRejected, label);
      await under.ctrl.acquireSlot();

      await queued.ctrl.acquireSlot();
      const waiter = queued.ctrl.acquireSlot();
      waiter.catch(() => {});
      queued.mem.used = ceiling;
      await withKeepAlive(async () => {
        await assert.rejects(() => waiter, memoryRejected, label);
      });
    } finally {
      for (const f of [exact, over, burst, full, under, queued]) f.ctrl.close();
    }
  }
});

test("snapshot exposes a byte budget for valid auto readings only", async () => {
  const auto = sizedController(8 * GIB, "auto");
  const explicit = sizedController(8 * GIB, 90);
  let reading = { source: "cgroup-v2", workingSetBytes: GIB, limitBytes: 8 * GIB, workingSetPct: 12.5 };
  const stale = new AdmissionController({
    memoryAdmissionPct: "auto", readMemory: () => reading, readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  });
  try {
    auto.mem.used = GIB;
    await auto.ctrl.acquireSlot();
    const snap = auto.ctrl.snapshot();
    assert.deepEqual(snap.memoryBudget, {
      limitBytes: 8 * GIB,
      ceilingBytes: 7.5 * GIB,
      workingSetBytes: GIB,
      effectiveBytes: GIB + 250 * MIB,
    });
    assert.equal(snap.thresholds.memoryAdmissionPct, 93);
    assert.equal("memoryBudget" in snap.thresholds, false);
    auto.mem.limit = 30 * GIB;
    assert.equal(auto.ctrl.snapshot().memoryBudget.ceilingBytes, 29 * GIB);

    assert.equal(explicit.ctrl.snapshot().memoryBudget, undefined);

    assert.equal(stale.snapshot().memoryBudget.workingSetBytes, GIB);
    reading = { source: "host", workingSetBytes: GIB, limitBytes: 64 * GIB, workingSetPct: 1.6 };
    assert.equal(stale.snapshot().memoryBudget, null);
    reading = null;
    assert.equal(stale.snapshot().memoryBudget, null);
    assert.equal(Number.isInteger(stale.snapshot().thresholds.memoryAdmissionPct), true);
  } finally {
    for (const ctrl of [auto.ctrl, explicit.ctrl, stale]) ctrl.close();
  }
});

test("a large container still enforces physical headroom at a 100% threshold", () => {
  let clockMs = 0;
  let used = 50 * GIB;
  const ctrl = new AdmissionController({
    memoryAdmissionPct: 100, now: () => clockMs,
    readMemory: () => ({ source: "cgroup-v2", workingSetBytes: used, unreclaimableBytes: used, limitBytes: 88 * GIB, workingSetPct: 1 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  });
  try {
    ctrl.snapshot();
    used = 70 * GIB;
    clockMs = 500;
    assert.throws(() => ctrl.reserveGrowth({ kind: "tab" }), memoryRejected);
  } finally {
    ctrl.close();
  }
});

test("memory pressure fails fast past a non-empty queue and rejects queued waiters", async () => {
  const { ctrl, mem } = fakeController(100, { maxSessions: 1 });
  try {
    const first = await ctrl.acquireSlot();
    const waiter = ctrl.acquireSlot();
    waiter.catch(() => {});
    assert.equal(ctrl.snapshot().queuedSessions, 1);

    mem.used = 700;
    await assert.rejects(() => ctrl.acquireSlot(), memoryRejected);
    await withKeepAlive(async () => {
      await assert.rejects(() => waiter, memoryRejected);
    });
    assert.equal(ctrl.snapshot().queuedSessions, 0);
    assert.equal(ctrl.snapshot().activeSessions, 1);
    assert.equal(ctrl.pollTimer, null);

    mem.used = 100;
    first();
    (await ctrl.acquireSlot())();
  } finally {
    ctrl.close();
  }
});

test("startup reserve stays billed for a bounded settling window after first load", async () => {
  const { ctrl, effective } = fakeController(100, { settleReserveMs: 30 });
  try {
    const release = await ctrl.acquireSlot();
    release.finishStartup();
    assert.equal(release.startupDone.aborted, true);
    assert.equal(ctrl.snapshot().startingReservations, 0);
    assert.equal(effective(), 35);
    release.finishStartup();
    await withKeepAlive(() => sleep(80));
    assert.equal(effective(), 10);
    assert.equal(ctrl.snapshot().activeSessions, 1);
  } finally {
    ctrl.close();
  }
});

test("the default settling window is two seconds", async () => {
  const { ctrl, effective } = fakeController(100);
  try {
    (await ctrl.acquireSlot()).finishStartup();
    await withKeepAlive(async () => {
      await sleep(1500);
      assert.equal(effective(), 35);
      await sleep(800);
      assert.equal(effective(), 10);
    });
  } finally {
    ctrl.close();
  }
});

test("delayed growth after load is credited once and never while another allocation is loading", async () => {
  const { ctrl, mem, effective } = fakeController(100);
  try {
    const first = await ctrl.acquireSlot();
    const second = await ctrl.acquireSlot();
    first.finishStartup();
    mem.used = 150;
    assert.equal(effective(), 65, "second is still loading: the rise may be its own");
    second.finishStartup();
    mem.used = 250;
    assert.equal(effective(), 65, "150+100 rise moves reserve into the working set");
    mem.used = 150;
    assert.equal(effective(), 55);
    mem.used = 250;
    assert.equal(effective(), 65, "the same rise must not release reserve twice");
    second();
    first();
    assert.equal(effective(), 25, "closing a session drops its settling reserve");
  } finally {
    ctrl.close();
  }
});

test("reserveGrowth bills synchronously, releases idempotently and retains only successful work", async () => {
  const { ctrl, effective } = fakeController(100, { settleReserveMs: 30 });
  try {
    const failed = ctrl.reserveGrowth({ kind: "tab" });
    assert.equal(effective(), 35);
    failed();
    failed(true);
    assert.equal(effective(), 10);

    const ok = ctrl.reserveGrowth({ kind: "navigation" });
    ok(true);
    ok();
    assert.equal(effective(), 35);
    await withKeepAlive(() => sleep(80));
    assert.equal(effective(), 10);
  } finally {
    ctrl.close();
  }
});

test("reserveGrowth throws memory_limit_reached without touching the ledger", () => {
  const { ctrl, mem, effective } = fakeController(400);
  try {
    ctrl.reserveGrowth({ kind: "tab" });
    ctrl.reserveGrowth({ kind: "reset" });
    assert.throws(() => ctrl.reserveGrowth({ kind: "preview" }), memoryRejected);
    assert.equal(effective(), 90);
    mem.used = 900;
    assert.throws(() => ctrl.reserveGrowth({ kind: "navigation" }), memoryRejected);
  } finally {
    ctrl.close();
  }
});

test("startup reserve covers exactly the initial blank page and first goto while loading", async () => {
  const { ctrl, mem, effective } = fakeController(650);
  try {
    const startup = await ctrl.acquireSlot();
    mem.used = 660;
    ctrl.reserveGrowth({ startup, kind: "tab" })(true);
    const goto = ctrl.reserveGrowth({ startup, kind: "navigation" });
    assert.equal(effective(), 91, "the initial page is not billed twice");

    // Concurrent or repeated work cannot share the reserve already claimed.
    for (const kind of ["tab", "navigation", "reset", "preview"]) {
      assert.throws(() => ctrl.reserveGrowth({ startup, kind }), memoryRejected, kind);
    }
    // A failed claim is handed back so the retry stays covered.
    goto();
    ctrl.reserveGrowth({ startup, kind: "navigation" })(true);
    assert.equal(effective(), 91);
  } finally {
    ctrl.close();
  }
});

test("reset and preview are billed even on a loading session", async () => {
  const { ctrl, effective } = fakeController(100);
  try {
    const startup = await ctrl.acquireSlot();
    ctrl.reserveGrowth({ startup, kind: "reset" });
    ctrl.reserveGrowth({ startup, kind: "preview" });
    assert.equal(effective(), 85);
  } finally {
    ctrl.close();
  }
});

test("a covered initial page still respects other sessions' reservations", async () => {
  const { ctrl, mem } = fakeController(100);
  try {
    const startup = await ctrl.acquireSlot();
    await ctrl.acquireSlot();
    mem.used = 660;
    assert.throws(() => ctrl.reserveGrowth({ startup, kind: "tab" }), memoryRejected);
    mem.used = 650;
    ctrl.reserveGrowth({ startup, kind: "tab" })(true);
  } finally {
    ctrl.close();
  }
});

test("after first load a settling startup reserve never covers new navigations", async () => {
  const { ctrl, mem, effective } = fakeController(100);
  try {
    const startup = await ctrl.acquireSlot();
    startup.finishStartup();
    const first = ctrl.reserveGrowth({ startup, kind: "navigation" });
    assert.equal(effective(), 60);
    // Settling reserve fully paid down by growth: still billed like any other navigation.
    first();
    mem.used = 400;
    assert.equal(effective(), 40);
    ctrl.reserveGrowth({ startup, kind: "navigation" });
    assert.equal(effective(), 65);
    ctrl.reserveGrowth({ startup, kind: "reset" });
    assert.throws(() => ctrl.reserveGrowth({ startup, kind: "navigation" }), memoryRejected);
  } finally {
    ctrl.close();
  }
});

test("one session keeps a single settling reserve across repeated navigations", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMiB: 100 });
  try {
    const a = await ctrl.acquireSlot();
    const b = await ctrl.acquireSlot();
    a.finishStartup();
    b.finishStartup();
    b();
    const c = await ctrl.acquireSlot();
    c.finishStartup();
    for (let i = 0; i < 5; i++) ctrl.reserveGrowth({ startup: a, kind: "navigation" })(true);
    assert.equal(ctrl.reservations.size, 3, "two initial pages and one navigation reserve");
    assert.equal(effective(), 40);
    a();
    assert.equal(effective(), 20, "closing a session drops the reserve settled on its behalf");
  } finally {
    ctrl.close();
  }
});

test("each active session keeps its own settling reserve", async () => {
  const { ctrl, effective } = fakeController(100, { memoryAdmissionPct: 90, startupReserveMiB: 100 });
  try {
    const sessions = [];
    for (let i = 0; i < 4; i++) sessions.push(await ctrl.acquireSlot());
    for (const session of sessions.slice(0, 3)) session.finishStartup();
    assert.equal(ctrl.reservations.size, 4);
    assert.equal(effective(), 50);
  } finally {
    ctrl.close();
  }
});

test("memory samples stay bounded during request bursts", () => {
  let clockMs = 0;
  const ctrl = new AdmissionController({
    now: () => clockMs,
    readMemory: () => ({ source: "cgroup-v2", workingSetBytes: clockMs, unreclaimableBytes: clockMs, limitBytes: 1000 * MIB, workingSetPct: 1 }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  });
  try {
    for (clockMs = 0; clockMs < 5000; clockMs++) ctrl.snapshot();
    assert.ok(ctrl.memorySamples.length <= 21, `${ctrl.memorySamples.length} samples retained`);
    assert.ok(ctrl.memorySamples[0].at >= 2900);
  } finally {
    ctrl.close();
  }
});

test("work naming no session keeps one shared settling reserve and displaces no session's", async () => {
  const { ctrl, effective } = fakeController(100);
  try {
    const release = await ctrl.acquireSlot();
    release.finishStartup();
    for (let i = 0; i < 6; i++) ctrl.reserveGrowth({ kind: "navigation" })(true);
    assert.equal(ctrl.reservations.size, 2);
    assert.equal(effective(), 60);
  } finally {
    ctrl.close();
  }
});

test("every new tab keeps its own settling reserve until it expires; repeats of other work coalesce", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMiB: 50, settleReserveMs: 30 });
  try {
    const a = await ctrl.acquireSlot();
    ctrl.reserveGrowth({ owner: a, kind: "tab" })(true);
    a.finishStartup();
    ctrl.reserveGrowth({ owner: a, kind: "tab" })(true);
    ctrl.reserveGrowth({ owner: a, kind: "tab" })(true);
    assert.equal(effective(), 30, "initial page plus three tabs");

    for (const kind of ["navigation", "navigation", "reset", "preview"]) {
      ctrl.reserveGrowth({ owner: a, kind })(true);
    }
    assert.equal(effective(), 35, "one reserve for non-tab work, tabs untouched");
    await withKeepAlive(() => sleep(80));
    assert.equal(effective(), 10);
  } finally {
    ctrl.close();
  }
});

test("new tabs are admitted against the reserve of the tabs still settling", async () => {
  const { ctrl } = fakeController(400);
  try {
    const a = await ctrl.acquireSlot();
    a.finishStartup();
    ctrl.reserveGrowth({ owner: a, kind: "tab" })(true);
    assert.throws(() => ctrl.reserveGrowth({ owner: a, kind: "tab" }), memoryRejected);
  } finally {
    ctrl.close();
  }
});

test("a held allocation of a live session outlasts the startup deadline, then settles", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMs: 30, settleReserveMs: 30 });
  try {
    const a = await ctrl.acquireSlot();
    a.finishStartup();
    await withKeepAlive(async () => {
      await sleep(80);
      const done = ctrl.reserveGrowth({ owner: a, kind: "navigation" });
      const failed = ctrl.reserveGrowth({ owner: a, kind: "tab" });
      await sleep(80);
      assert.equal(effective(), 60, "still in flight past the deadline");
      failed();
      done(true);
      assert.equal(effective(), 35, "success gets normal settling coverage");
      await sleep(80);
      assert.equal(effective(), 10);

      const stuck = ctrl.reserveGrowth({ owner: a, kind: "preview" });
      a();
      assert.equal(effective(), 10, "closing the session drops what it held");
      stuck(true);
      assert.equal(effective(), 10);

      ctrl.reserveGrowth({ owner: a, kind: "preview" });
      await sleep(80);
      assert.equal(effective(), 10, "a closed session cannot hold reserve past the deadline");
    });
  } finally {
    ctrl.close();
  }
});

test("a slow first navigation keeps the startup reserve until it completes", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMs: 30, settleReserveMs: 30 });
  try {
    const a = await ctrl.acquireSlot();
    const goto = ctrl.reserveGrowth({ startup: a, kind: "navigation" });
    await withKeepAlive(async () => {
      await sleep(80);
      assert.equal(effective(), 35);
      const extra = ctrl.reserveGrowth({ startup: a, kind: "tab" });
      assert.equal(effective(), 60, "an overdue startup reserve covers nothing new");
      extra();
      goto(true);
      assert.equal(a.startupDone.aborted, true);
      assert.equal(effective(), 35);
      await sleep(80);
      assert.equal(effective(), 10);
    });
  } finally {
    ctrl.close();
  }
});

test("a first navigation that fails past the deadline leaks nothing", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMs: 30 });
  try {
    const a = await ctrl.acquireSlot();
    const goto = ctrl.reserveGrowth({ startup: a, kind: "navigation" });
    await withKeepAlive(() => sleep(80));
    assert.equal(effective(), 35);
    goto();
    assert.equal(effective(), 10);
    assert.equal(ctrl.reservations.size, 0);
  } finally {
    ctrl.close();
  }
});

test("pageload during a covered navigation keeps coverage until the operation ends", async () => {
  const { ctrl, mem, effective } = fakeController(100, { settleReserveMs: 30 });
  try {
    const a = await ctrl.acquireSlot();
    const goto = ctrl.reserveGrowth({ startup: a, kind: "navigation" });
    a.finishStartup();
    await withKeepAlive(async () => {
      await sleep(80);
      mem.used = 200;
      assert.equal(effective(), 45, "a rise during the operation pays nothing down yet");
      goto(true);
      assert.equal(effective(), 45);
      await sleep(80);
      assert.equal(effective(), 20);
    });
  } finally {
    ctrl.close();
  }
});

test("owner ties extra tabs and previews to their session: cleanup on close, no displacement", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMiB: 100 });
  try {
    const a = await ctrl.acquireSlot();
    const b = await ctrl.acquireSlot();
    a.finishStartup();
    b.finishStartup();
    for (let i = 0; i < 3; i++) ctrl.reserveGrowth({ owner: a, kind: "preview" })(true);
    assert.equal(ctrl.reservations.size, 3, "a replaces only its own settling preview");
    const inFlight = ctrl.reserveGrowth({ owner: a, kind: "preview" });
    assert.equal(effective(), 50);
    a();
    assert.equal(effective(), 20, "held and settling reserve leave with the closed session");
    inFlight(true);
    assert.equal(effective(), 20);
    b();
    assert.equal(ctrl.reservations.size, 0);
  } finally {
    ctrl.close();
  }
});

test("an unreleased growth reservation expires at the startup deadline", async () => {
  const { ctrl, effective } = fakeController(100, { startupReserveMs: 30 });
  try {
    ctrl.reserveGrowth({ kind: "tab" });
    await withKeepAlive(() => sleep(80));
    assert.equal(effective(), 10);
  } finally {
    ctrl.close();
  }
});

test("raw headroom guard rejects a rising working set that could overrun the limit", () => {
  let clockMs = 0;
  let basis = 100;
  const ctrl = new AdmissionController({
    memoryAdmissionPct: 90, startupReserveMiB: 250, now: () => clockMs,
    readMemory: () => ({
      source: "cgroup-v2", workingSetBytes: basis * MIB, unreclaimableBytes: basis * MIB,
      limitBytes: 1000 * MIB, workingSetPct: basis / 10,
    }),
    readShmPct: () => 0, readFilesFreeMiB: () => 4096,
  });
  try {
    ctrl.snapshot();
    basis = 600;
    clockMs = 500;
    assert.throws(() => ctrl.reserveGrowth({ kind: "tab" }), memoryRejected);
    clockMs = 5000;
    ctrl.reserveGrowth({ kind: "tab" })();
  } finally {
    ctrl.close();
  }
});

test("invalid memory readings fail closed while the host fallback keeps working", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cg-bad-"));
  const read = () => readCgroupMemory({ cgroupV2Dir: dir, cgroupV1Dir: "/nonexistent", hostTotalBytes: 4000 * MIB, hostFreeBytes: 3000 * MIB });
  const controller = (readMemory) =>
    new AdmissionController({ readMemory, readShmPct: () => 0, readFilesFreeMiB: () => 4096 });
  const write = (current, max) => {
    fs.writeFileSync(path.join(dir, "memory.current"), current);
    fs.writeFileSync(path.join(dir, "memory.max"), max);
  };
  const ctrl = controller(read);
  const throwing = controller(() => { throw new Error("EIO"); });
  try {
    // No cgroup files at all: plain host.
    assert.equal(read().source, "host");
    (await ctrl.acquireSlot())();

    for (const [current, max] of [["", "1000"], ["garbage", "1000"], ["-1", "1000"], ["10", "0"], ["10", ""], ["10", "nope"]]) {
      write(current, max);
      assert.equal(read().invalid, true, `current=${JSON.stringify(current)} max=${JSON.stringify(max)}`);
      await assert.rejects(() => ctrl.acquireSlot(), memoryRejected);
      assert.throws(() => ctrl.reserveGrowth({ kind: "tab" }), memoryRejected);
    }
    const snap = ctrl.snapshot();
    assert.equal(snap.memoryWorkingSetPct, 0, "an unreadable signal must not trigger eviction");
    assert.equal(snap.effectiveMemoryPct, 100);
    assert.equal(snap.memoryUsedMiB, null);
    assert.equal(snap.memoryLimitMiB, null);

    // Half a cgroup is a broken cgroup, not a host.
    fs.rmSync(path.join(dir, "memory.max"));
    assert.equal(read().invalid, true);

    // A cgroup signal that disappears must not widen the budget to host memory.
    write(String(10 * MIB), String(1000 * MIB));
    (await ctrl.acquireSlot())();
    fs.rmSync(path.join(dir, "memory.current"));
    fs.rmSync(path.join(dir, "memory.max"));
    await assert.rejects(() => ctrl.acquireSlot(), memoryRejected);

    await assert.rejects(() => throwing.acquireSlot(), memoryRejected);
  } finally {
    ctrl.close();
    throwing.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("readCgroupMemory counts dirty and writeback file pages as unreclaimable headroom", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cg-dirty-"));
  try {
    fs.writeFileSync(path.join(dir, "memory.current"), String(1000 * MIB));
    fs.writeFileSync(path.join(dir, "memory.max"), String(2000 * MIB));
    fs.writeFileSync(path.join(dir, "memory.stat"), `inactive_file ${300 * MIB}\nfile_dirty ${50 * MIB}\nfile_writeback ${20 * MIB}\n`);
    const res = readCgroupMemory({ cgroupV2Dir: dir, cgroupV1Dir: "/nonexistent" });
    assert.equal(res.workingSetBytes, 700 * MIB);
    assert.equal(res.unreclaimableBytes, 770 * MIB);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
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
  let baseUsedMiB = 0;
  const limitMiB = 1000;
  const ctrl = new AdmissionController({
    memoryAdmissionPct: 80,
    startupReserveMiB: 250,
    startupReserveMs: 5000,
    maxSessions: 2,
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
    const releaseFirst = await ctrl.acquireSlot();
    assert.equal(ctrl.snapshot().activeSessions, 1);
    assert.equal(ctrl.snapshot().effectiveMemoryPct, 25);

    const releaseSecond = await ctrl.acquireSlot();
    assert.equal(ctrl.snapshot().activeSessions, 2);

    // Slot #3 queues on the session cap; memory pressure never queues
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

    // Releasing releaseFirst frees a session slot -> queuedFourth wakes and succeeds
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
