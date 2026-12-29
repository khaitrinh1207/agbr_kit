#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// CONTRACT: benchmark-only service; telemetry is JSON lines on stdout, server logs stay on stderr,
// and no record carries guest code, arguments, results, errors or page content.
// AGBR_DIAGNOSTIC_TIMING=1 node bench/executor-trial.mjs 2|3|4    serve
// node bench/executor-trial.mjs window START_MS END_MS [FILE]      report one time window

import fs from "node:fs";
import path from "node:path";
import { text } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { latencyStats, runTimingDelta } from "./measurement.mjs";
import { loadServerModule as load } from "./server-source.mjs";

const { createBrowserServer } = await load("index.mjs");
const { CodeModeExecutor } = await load("codemode/executor.mjs");
const { readCgroupMemory, readShmUsage } = await load("admission.mjs");

const WORKER_LEVELS = [2, 3, 4];
const RPC_KINDS = ["goto", "snapshot", "text", "click", "count"];
const SAMPLE_INTERVAL_MS = 200;
const MAX_GAP_INTERVALS = 3;
const PF_EXITING = 0x4;
const PSS_RETRIES = 3;
const PSS_RETRY_MS = 5;
const USAGE = "usage: AGBR_DIAGNOSTIC_TIMING=1 node executor-trial.mjs 2|3|4 | executor-trial.mjs window START_MS END_MS [FILE]";

// ---------------------------------------------------------------- instrumentation

/** Wall time covered by at least one of the [start, end] spans. */
export function unionMs(spans) {
  let total = 0;
  let covered = -Infinity;
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0])) {
    total += Math.max(0, end - Math.max(start, covered));
    covered = Math.max(covered, end);
  }
  return total;
}

function summarizeRpc(spans) {
  const kinds = [...new Set(spans.map((span) => span.kind))];
  return Object.fromEntries(kinds.map((kind) => {
    const own = spans.filter((span) => span.kind === kind);
    return [kind, { calls: own.length, unionMs: unionMs(own.map((span) => [span.start, span.end])) }];
  }));
}

function instrumentExecutor(executor, host, write) {
  const rpc = Object.fromEntries([...RPC_KINDS, "other"].map((kind) => [kind, 0]));
  const runs = { started: 0, finished: 0, failed: 0 };
  const peak = { peakBusy: 0, peakQueued: 0, peakInflight: 0 };
  let inflight = 0;
  let emitted = "";
  const pool = () => ({
    workers: executor.workers.size,
    busy: executor.workers.size - executor.idleWorkers.length,
    queued: executor.waitQueue.length,
  });
  const observe = () => {
    const { busy, queued } = pool();
    peak.peakBusy = Math.max(peak.peakBusy, busy);
    peak.peakQueued = Math.max(peak.peakQueued, queued);
    peak.peakInflight = Math.max(peak.peakInflight, inflight);
  };

  const track = (dispatchRpc, spans) => async (method, args) => {
    const kind = RPC_KINDS.includes(method) ? method : "other";
    const span = { kind, start: performance.now(), end: null };
    spans.push(span);
    rpc[kind] += 1;
    inflight += 1;
    observe();
    try {
      return await dispatchRpc(method, args);
    } finally {
      span.end = performance.now();
      inflight -= 1;
    }
  };

  const execute = executor.execute.bind(executor);
  executor.execute = async (options) => {
    const spans = [];
    const startedAtMs = Date.now();
    const start = performance.now();
    let ok = false;
    runs.started += 1;
    const pending = execute({ ...options, dispatchRpc: track(options.dispatchRpc, spans) });
    observe(); // the slot is taken or the run is queued before execute() first yields
    try {
      const out = await pending;
      ok = true;
      return out;
    } finally {
      const end = performance.now();
      runs.finished += 1;
      if (!ok) runs.failed += 1;
      // A timed out or aborted run can end while its RPC is still in flight.
      const closed = spans.map((span) => ({ ...span, end: span.end ?? end }));
      write({
        type: "trial-run", startedAtMs, endedAtMs: Date.now(), ms: end - start, ok,
        rpc: summarizeRpc(closed), rpcUnionMs: unionMs(closed.map((span) => [span.start, span.end])),
      });
    }
  };

  // Counters since start, peaks since the previous call, phase timings only when they moved.
  function drain() {
    observe();
    const out = { ...pool(), ...peak, inflight, rpc: { ...rpc }, runs: { ...runs } };
    Object.assign(peak, { peakBusy: 0, peakQueued: 0, peakInflight: 0 });
    const stats = host.codeModeStats?.();
    const timings = stats?.timings ? JSON.stringify(stats.timings) : "";
    if (timings !== emitted) {
      emitted = timings;
      Object.assign(out, { diagnosticEpoch: stats.diagnosticEpoch ?? null, timings: stats.timings });
    }
    return out;
  }

  return { drain };
}

/** The stock browser server with a diagnostic executor of the requested size, not yet started. */
export function createTrial(maxWorkers, { write = () => {}, ...serverOptions } = {}) {
  if (!WORKER_LEVELS.includes(maxWorkers)) throw new RangeError("executor trial takes 2, 3 or 4 workers");
  const app = createBrowserServer(serverOptions);
  const host = app.mcpHost;
  if (host.codeExecutor || !host.ownsCodeExecutor) throw new Error("executor trial cannot replace a started executor");
  // The host still owns the executor, so app.close() closes it exactly as it closes the stock one.
  host.codeExecutor = new CodeModeExecutor({ maxWorkers, diagnostics: true });
  app.trial = instrumentExecutor(host.codeExecutor, host, write);
  return app;
}

// ---------------------------------------------------------------- resource sampling

async function readStat(pid, procRoot) {
  const stat = await fs.promises.readFile(`${procRoot}/${pid}/stat`, "utf8");
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return {
    pid, state: fields[0], ppid: Number(fields[1]), flags: Number(fields[6]),
    startTicks: Number(fields[19]), vsize: Number(fields[20]),
  };
}

const statOrGone = (pid, procRoot) => readStat(pid, procRoot).catch((err) => {
  if (err.code === "ENOENT" || err.code === "ESRCH") return null;
  throw err;
});

// Reaped, a zombie, replaced by another process, or exiting with its memory already released.
const hasExited = (listed, now) => now === null || now.startTicks !== listed.startTicks || "ZX".includes(now.state)
  || ((now.flags & PF_EXITING) !== 0 && now.vsize === 0);

/** PSS in KiB, 0 for a process that exited while being read, null for a live one that stays unreadable. */
async function readPss(listed, procRoot, settle) {
  for (let attempt = 0; ; attempt++) {
    try {
      const rollup = await fs.promises.readFile(`${procRoot}/${listed.pid}/smaps_rollup`, "utf8");
      const pss = Number(rollup.match(/^Pss:\s+(\d+)/m)[1]);
      const reused = attempt > 0 && (await statOrGone(listed.pid, procRoot))?.startTicks !== listed.startTicks;
      return reused ? 0 : pss;
    } catch {
      if (hasExited(listed, await statOrGone(listed.pid, procRoot).catch(() => listed))) return 0;
      if (attempt === PSS_RETRIES) return null;
      await settle();
    }
  }
}

const schedulingTurn = () => new Promise((resolve) => setTimeout(resolve, PSS_RETRY_MS));

// Asynchronous on purpose: a synchronous smaps walk would stall the event loop being measured.
export async function readProcessTree(rootPid, { procRoot = "/proc", settle = schedulingTurn } = {}) {
  const stats = new Map();
  for (const name of await fs.promises.readdir(procRoot)) {
    if (!/^\d+$/.test(name)) continue;
    const stat = await readStat(Number(name), procRoot).catch(() => null); // exited while scanning
    if (stat) stats.set(stat.pid, stat);
  }
  const root = stats.get(rootPid);
  if (!root) throw new Error("root process is gone");
  const queue = [rootPid];
  let pssKiB = 0;
  let unreadable = 0;
  while (queue.length) {
    const pid = queue.pop();
    queue.push(...[...stats.values()].filter((stat) => stat.ppid === pid).map((stat) => stat.pid));
    if (stats.get(pid).state === "Z") continue;
    const pss = await readPss(stats.get(pid), procRoot, settle);
    if (pss === null) unreadable += 1;
    else pssKiB += pss;
  }
  return { rootStart: root.startTicks, pssKiB, unreadable };
}

async function readSample(rootPid) {
  const cpu = await fs.promises.readFile("/sys/fs/cgroup/cpu.stat", "utf8");
  const counter = (name) => Number(cpu.match(new RegExp(`^${name} (\\d+)`, "m"))?.[1]);
  const memory = readCgroupMemory();
  const shm = readShmUsage();
  return {
    cpuUsec: counter("usage_usec"),
    throttledUsec: counter("throttled_usec"),
    memoryPct: memory.source === "cgroup-v2" ? memory.workingSetPct : null,
    shmPct: shm.totalBytes > 0 ? shm.usedPct : null,
    ...(await readProcessTree(rootPid)),
  };
}

const NUMERIC_FIELDS = ["pssKiB", "cpuUsec", "throttledUsec", "memoryPct", "shmPct"];
const validSample = (s) => !s.error && s.unreadable === 0 && NUMERIC_FIELDS.every((key) => Number.isFinite(s[key]));

/** The samples of a window plus the one on each side of it. */
function selectWindow(samples, startMs, endMs) {
  if (!(endMs > startMs)) throw new RangeError("window end must be after its start");
  const before = samples.findLastIndex((s) => s.at <= startMs);
  const after = samples.findIndex((s) => s.at >= endMs);
  return {
    bracketed: (startMs === -Infinity || before >= 0) && (endMs === Infinity || after >= 0),
    selected: samples.slice(Math.max(0, before), after < 0 ? samples.length : after + 1),
  };
}

/**
 * Peaks, CPU and throttling of a sample series. `complete` is false when a sample is missing or unreadable,
 * the window is not bracketed, the root process changed or a counter went backwards.
 */
export function summarizeSamples(samples, { intervalMs = SAMPLE_INTERVAL_MS, startMs = -Infinity, endMs = Infinity } = {}) {
  const { bracketed, selected } = selectWindow(samples, startMs, endMs);
  const valid = selected.filter(validSample);
  const peak = (key) => (valid.length ? Math.max(...valid.map((s) => s[key])) : null);
  const spent = (key) => {
    const delta = valid.length > 1 ? (valid.at(-1)[key] - valid[0][key]) / 1000 : -1;
    return delta >= 0 ? delta : null;
  };
  const follows = (s, previous) => s.rootStart === previous.rootStart && s.cpuUsec >= previous.cpuUsec
    && s.throttledUsec >= previous.throttledUsec && s.at > previous.at && s.at - previous.at <= MAX_GAP_INTERVALS * intervalMs;
  const complete = bracketed && selected.length > 1 && valid.length === selected.length
    && selected.every((s, i) => i === 0 || follows(s, selected[i - 1]));
  const pss = peak("pssKiB");
  return {
    peakPssMiB: pss === null ? null : Math.round(pss / 1024),
    cpuMs: spent("cpuUsec"),
    throttledMs: spent("throttledUsec"),
    peakMemoryPct: peak("memoryPct"),
    peakShmPct: peak("shmPct"),
    samples: selected.length,
    complete,
  };
}

/** Samples the process tree of `rootPid` and its cgroup until the returned function is called. */
export function sampleTrial(rootPid, intervalMs = SAMPLE_INTERVAL_MS, { onSample = () => {} } = {}) {
  const samples = [];
  let timer = null;
  let stopped = false;
  let pending;
  const take = async () => {
    const at = Date.now();
    const sample = { at, ...(await readSample(rootPid).catch(() => ({ error: "read_failed" }))) };
    samples.push(sample);
    onSample(sample);
  };
  const tick = () => {
    const began = performance.now();
    pending = take().then(() => {
      if (stopped) return;
      timer = setTimeout(tick, Math.max(0, intervalMs - (performance.now() - began)));
      timer.unref();
    });
  };
  tick();
  return async () => {
    stopped = true;
    clearTimeout(timer);
    await pending;
    await take();
    return summarizeSamples(samples, { intervalMs });
  };
}

// ---------------------------------------------------------------- window report

function bucketRange(upper, counts, quantile) {
  let seen = 0;
  const target = Math.ceil(quantile * counts.reduce((total, n) => total + n, 0));
  const index = counts.findIndex((n) => (seen += n) >= target);
  return [upper[index - 1] ?? 0, upper[index] ?? null];
}

/** Means and histogram ranges of what each phase added between two snapshots of one server process. */
function phaseDelta(before, after) {
  if (!before || !after || before.diagnosticEpoch !== after.diagnosticEpoch) return null;
  const phases = {};
  for (const [name, end] of Object.entries(after.timings)) {
    const start = before.timings[name];
    const count = end.count - start.count;
    if (count < 0) return null;
    if (count === 0) continue;
    const counts = end.bucketCounts.map((n, i) => n - start.bucketCounts[i]);
    const sumMs = end.sumMs - start.sumMs;
    phases[name] = {
      count, sumMs, meanMs: sumMs / count,
      p50BucketMs: bucketRange(end.bucketUpperMs, counts, 0.5),
      p95BucketMs: bucketRange(end.bucketUpperMs, counts, 0.95),
    };
  }
  return phases;
}

function summarizeRuns(runs) {
  const kinds = [...new Set(runs.flatMap((run) => Object.keys(run.rpc)))];
  return {
    count: runs.length,
    failed: runs.filter((run) => !run.ok).length,
    ms: latencyStats(runs.map((run) => run.ms)),
    rpcUnionMs: latencyStats(runs.map((run) => run.rpcUnionMs)),
    byKind: Object.fromEntries(kinds.map((kind) => [kind, {
      calls: runs.reduce((total, run) => total + (run.rpc[kind]?.calls ?? 0), 0),
      unionMs: latencyStats(runs.map((run) => run.rpc[kind]?.unionMs)),
    }])),
  };
}

export function windowReport(records, startMs, endMs) {
  const env = records.find((record) => record.type === "trial-env");
  const samples = records.filter((record) => record.type === "trial-sample");
  const usage = summarizeSamples(samples, { intervalMs: env?.intervalMs, startMs, endMs });
  const { selected } = selectWindow(samples, startMs, endMs);
  const [first, last] = [selected[0], selected.at(-1)];
  // Each sample's peaks cover the time since the one before it, so the leading sample's lie outside.
  const peakOf = (key) => Math.max(0, ...selected.slice(1).map((s) => s[key]));
  const snapshotAt = (limit) => samples.findLast((s) => s.timings && s.at <= limit);
  const before = first && snapshotAt(first.at);
  const after = last && snapshotAt(last.at);
  const runs = records.filter((r) => r.type === "trial-run" && r.startedAtMs >= startMs && r.endedAtMs <= endMs);
  const phases = phaseDelta(before, after);
  return {
    type: "trial-window",
    startMs,
    endMs,
    maxWorkers: env?.maxWorkers ?? null,
    usage,
    peaks: { workers: peakOf("workers"), busy: peakOf("peakBusy"), queued: peakOf("peakQueued"), rpcInflight: peakOf("peakInflight") },
    rpcCalls: first ? Object.fromEntries(Object.keys(last.rpc).map((kind) => [kind, last.rpc[kind] - first.rpc[kind]])) : null,
    runs: summarizeRuns(runs),
    phases,
    // False when sessions outlive a run, so admission and context timings cannot be divided among the runs.
    jobsAttributed: phases !== null && runTimingDelta(before, after, runs.length) !== null,
  };
}

// ---------------------------------------------------------------- command line

async function report([startMs, endMs, file]) {
  const input = file ? fs.readFileSync(file, "utf8") : await text(process.stdin);
  const records = input.split("\n").filter((line) => line.startsWith('{"type":"trial-')).map((line) => JSON.parse(line));
  const out = windowReport(records, Number(startMs), Number(endMs));
  console.log(JSON.stringify(out));
  if (!out.usage.complete) process.exitCode = 1;
}

/** `START END [FILE]` with plain decimal times in increasing order. */
function isWindowArgs([start, end, ...file]) {
  return [start, end].every((value) => /^\d+(\.\d+)?$/.test(value ?? "")) && Number(end) > Number(start)
    && file.length <= 1 && file[0] !== "";
}

// Mirrors the stock entrypoint in server/src/index.mjs; only the executor and the telemetry differ.
function serve(maxWorkers) {
  process.umask(0o007);
  const write = (record) => process.stdout.write(`${JSON.stringify(record)}\n`);
  const app = createTrial(maxWorkers, { write });
  app
    .start()
    .then(({ socketPath }) => {
      console.error(`[agbr-trial] listening on unix://${socketPath} (${maxWorkers} code workers)`);
      write({ type: "trial-env", at: Date.now(), maxWorkers, intervalMs: SAMPLE_INTERVAL_MS, pid: process.pid });
      sampleTrial(process.pid, SAMPLE_INTERVAL_MS, {
        onSample: (sample) => write({ type: "trial-sample", ...sample, ...app.trial.drain() }),
      });
    })
    .catch((err) => {
      console.error("[agbr-trial] fatal startup error:", err);
      process.exit(1);
    });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error(`[agbr-trial] received ${signal}, shutting down...`);
    app
      .close()
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "window" && isWindowArgs(rest)) {
    await report(rest);
  } else if (rest.length === 0 && WORKER_LEVELS.map(String).includes(command) && process.env.AGBR_DIAGNOSTIC_TIMING === "1") {
    serve(Number(command));
  } else {
    console.error(USAGE);
    process.exitCode = 2;
  }
}
