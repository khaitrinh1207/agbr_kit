// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import {
  createTrial,
  readProcessTree,
  sampleTrial,
  summarizeSamples,
  unionMs,
  windowReport,
} from "../../bench/executor-trial.mjs";

const linux = fs.existsSync("/proc/self/smaps_rollup") && fs.existsSync("/sys/fs/cgroup/cpu.stat");
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const stubPool = {
  startVerified: async () => {},
  close: async () => {},
  stats: () => ({ warm: 0, active: 0 }),
};

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-trial-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function gate() {
  let open;
  const promise = new Promise((resolve) => { open = resolve; });
  return { promise, open };
}

/** A hung executor must fail the test, not hold the runner open. */
async function within(promise, label, ms = 20_000) {
  let timer;
  const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out: ${label}`)), ms); });
  try {
    return await Promise.race([promise, late]);
  } finally {
    clearTimeout(timer);
  }
}

const BOUNDED = { timeout: 90_000 };

test("trial_bounds_and_overlap", () => {
  for (const workers of [8, 1, 5, 0, 2.5, "2", undefined]) {
    assert.throws(() => createTrial(workers), /2, 3 or 4/, String(workers));
  }
  assert.equal(unionMs([[1, 5], [2, 7], [10, 11]]), 7);
  assert.equal(unionMs([[10, 11], [1, 5], [5, 6], [2, 3]]), 6);
  assert.equal(unionMs([]), 0);
});

test("trial_refuses_started_executor", () => {
  const mcpHost = { codeExecutor: {}, ownsCodeExecutor: false };
  assert.throws(() => createTrial(2, { mcpHost, pool: stubPool }), /started executor/);
});

test("trial_fifo_abort_close", BOUNDED, async (t) => {
  const dir = tempDir(t);
  const records = [];
  const app = createTrial(2, {
    socketPath: path.join(dir, "browser.sock"), filesBaseDir: dir, pool: stubPool,
    write: (record) => records.push(record),
  });
  const gates = Array.from({ length: 8 }, gate);
  const post = Worker.prototype.postMessage;
  t.after(async () => {
    Worker.prototype.postMessage = post;
    for (const held of gates) held.open(true);
    await app.close();
  });
  const executor = app.mcpHost.codeExecutor;
  assert.equal(executor?.maxWorkers, 2);
  assert.ok(executor.diagnostics, "the trial executor records phase timings");

  // Slot grants are the only synchronous moment an "exec" message is posted, so this order is the FIFO order.
  const served = [];
  Worker.prototype.postMessage = function (message, ...rest) {
    if (message?.type === "exec") served.push(Number(message.code.match(/task (\d+)/)[1]));
    return post.call(this, message, ...rest);
  };

  const blocked = gate();
  let entered = 0;
  const abort = new AbortController();
  const tasks = gates.map((held, i) => executor.execute({
    code: `await browser.hold(); return "task ${i + 1}"`,
    methods: ["hold"],
    dispatchRpc: () => {
      if (++entered === 2) blocked.open();
      return held.promise;
    },
    signal: i === 2 ? abort.signal : null,
  }));
  for (const task of tasks) task.catch(() => {});
  const aborted = assert.rejects(tasks[2]);
  const { total, idle, queued: peakQueued } = executor.stats();
  const peakBusy = total - idle;
  assert.equal(peakBusy, 2);
  assert.equal(peakQueued, 6);

  await within(blocked.promise, "two RPCs in flight");
  abort.abort();
  await within(aborted, "abort of task 3");
  for (const id of [1, 2, 4, 5, 6, 7, 8]) {
    gates[id - 1].open(true);
    assert.equal((await within(tasks[id - 1], `task ${id}`)).result, `task ${id}`);
  }
  assert.deepEqual(served, [1, 2, 4, 5, 6, 7, 8]);

  const counters = app.trial.drain();
  assert.deepEqual([counters.peakBusy, counters.peakQueued, counters.peakInflight], [2, 6, 2]);
  assert.deepEqual(counters.runs, { started: 8, finished: 8, failed: 1 });
  assert.equal(counters.rpc.other, 7);
  assert.equal(counters.inflight, 0);
  const runs = records.filter((record) => record.type === "trial-run");
  assert.equal(runs.length, 8);
  assert.equal(runs.filter((run) => !run.ok).length, 1);
  assert.equal(runs.find((run) => run.ok).rpc.other.calls, 1);
  assert.ok(!JSON.stringify(records).includes("task "), "telemetry carries no guest code or results");

  await app.close();
  assert.equal(executor.stats().total, 0);
});

test("trial_rpc_kinds_and_union", BOUNDED, async (t) => {
  const dir = tempDir(t);
  const records = [];
  const app = createTrial(3, {
    socketPath: path.join(dir, "browser.sock"), filesBaseDir: dir, pool: stubPool,
    write: (record) => records.push(record),
  });
  t.after(() => app.close());
  const executor = app.mcpHost.codeExecutor;
  assert.equal(executor?.maxWorkers, 3);

  // A hand-moved clock makes every span exact however loaded the machine is.
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  const together = gate();
  let calls = 0;
  await executor.execute({
    code: `await Promise.all([browser.goto(), browser.text(), browser.text()]); await browser.click();
      await browser.count(); await browser.snapshot(); await browser.title(); return true`,
    methods: ["goto", "snapshot", "text", "click", "count", "title"],
    timeoutMs: 20_000,
    dispatchRpc: async () => {
      calls += 1;
      if (calls > 3) { await null; clock += 40; return; }
      if (calls === 3) { clock += 40; together.open(); }
      await together.promise;
    },
  });
  await assert.rejects(executor.execute({
    code: "await browser.goto()", methods: ["goto"], timeoutMs: 20_000,
    dispatchRpc: async () => { throw new Error("secret page text"); },
  }));

  const [first, second] = records.filter((record) => record.type === "trial-run");
  assert.deepEqual(Object.fromEntries(Object.entries(first.rpc).map(([kind, v]) => [kind, v.calls])),
    { goto: 1, snapshot: 1, text: 2, click: 1, count: 1, other: 1 });
  assert.equal(first.rpc.text.unionMs, 40, "parallel calls of one kind count their overlap once");
  assert.equal(first.rpcUnionMs, 200, "parallel calls of different kinds are not added together");
  assert.equal(first.ms, 200);
  assert.ok(first.endedAtMs >= first.startedAtMs);
  assert.equal(second.ok, false);
  assert.ok(!JSON.stringify(records).includes("secret"), "errors are not recorded");
});

const sample = (at, extra = {}) => ({
  at, rootStart: 7, pssKiB: 204_800, unreadable: 0, cpuUsec: at * 1_500, throttledUsec: at * 100,
  memoryPct: 40, shmPct: 5, ...extra,
});
const series = () => [sample(1_000), sample(1_200, { pssKiB: 409_600, memoryPct: 55.5, shmPct: 9 }), sample(1_400), sample(1_600)];

test("trial_window_usage", () => {
  assert.deepEqual(summarizeSamples(series(), { startMs: 1_050, endMs: 1_350 }), {
    peakPssMiB: 400, cpuMs: 600, throttledMs: 40, peakMemoryPct: 55.5, peakShmPct: 9, samples: 3, complete: true,
  });
});

test("trial_missing_sample", async () => {
  const incomplete = (samples, window = {}) => {
    const usage = summarizeSamples(samples, window);
    assert.equal(usage.complete, false);
    return usage;
  };
  incomplete([]);
  incomplete([sample(1_000)]);
  incomplete(series(), { startMs: 900, endMs: 1_350 });
  incomplete(series(), { startMs: 1_050, endMs: 1_700 });
  incomplete([sample(1_000), sample(1_900)]);
  incomplete([sample(1_200), sample(1_200)]);
  incomplete([sample(1_200), sample(1_100, { cpuUsec: 9_000_000, throttledUsec: 900_000 })]);
  incomplete([sample(1_000), { at: 1_200, error: "read_failed" }, sample(1_400)]);
  incomplete([sample(1_000), sample(1_200, { unreadable: 1 })]);
  incomplete([sample(1_000), sample(1_200, { rootStart: 8 })]);
  assert.equal(incomplete([sample(1_200), sample(1_400, { cpuUsec: 1 })]).cpuMs, null);
  assert.equal(incomplete([sample(1_200), sample(1_400, { throttledUsec: 1 })]).throttledMs, null);

  const stop = sampleTrial(2 ** 30, 20);
  await pause(60);
  const usage = await stop();
  assert.equal(usage.complete, false);
  assert.equal(usage.peakPssMiB, null);
});

test("a live process tree is sampled from /proc and cgroup v2", async (t) => {
  if (!linux) return t.skip("needs Linux /proc and cgroup v2");
  if (!fs.existsSync("/sys/fs/cgroup/memory.current") || !fs.existsSync("/sys/fs/cgroup/memory.max")) {
    return t.skip("needs the cgroup v2 memory controller");
  }
  const seen = [];
  // Gaps over three intervals mean a missing sample, so the interval stays wide on a loaded runner.
  const stop = sampleTrial(process.pid, 500, { onSample: (value) => seen.push(value) });
  await pause(1_200);
  const usage = await stop();
  assert.equal(usage.complete, true, JSON.stringify(seen));
  assert.ok(usage.peakPssMiB > 0);
  assert.ok(usage.samples >= 3);
  assert.equal(seen.length, usage.samples);
  assert.ok(usage.cpuMs >= 0 && usage.peakMemoryPct > 0);
});

/** A two-process /proc: a readable root (100 KiB) and one child without smaps_rollup. */
function fakeProc(t, child = {}) {
  const proc = tempDir(t);
  const write = (pid, { ppid = 100, state = "S", flags = 0, start = 500, vsize = 4096, pss = null } = {}) => {
    const fields = Array(21).fill(0);
    Object.assign(fields, { 0: state, 1: ppid, 6: flags, 19: start, 20: vsize });
    fs.mkdirSync(path.join(proc, String(pid)), { recursive: true });
    fs.writeFileSync(path.join(proc, String(pid), "stat"), `${pid} (a) b) ${fields.join(" ")}`);
    if (pss !== null) fs.writeFileSync(path.join(proc, String(pid), "smaps_rollup"), `Rss: 999 kB\nPss:  ${pss} kB\n`);
  };
  write(100, { ppid: 1, pss: 100 });
  write(101, child);
  return { proc, write, remove: () => fs.rmSync(path.join(proc, "101"), { recursive: true }) };
}

test("trial_unreadable_pss_is_retried_and_never_hides_a_live_process", async (t) => {
  const read = async (change = () => {}, child = {}) => {
    const fake = fakeProc(t, child);
    let turns = 0;
    const tree = await readProcessTree(100, { procRoot: fake.proc, settle: async () => { turns += 1; change(fake); } });
    return [tree.pssKiB, tree.unreadable, turns];
  };

  assert.deepEqual(await read(), [100, 1, 3], "a live process stays unreadable after a bounded retry");
  assert.deepEqual(await read((fake) => fake.write(101, { pss: 7 })), [107, 0, 1], "a transient failure is recovered");
  assert.deepEqual(await read((fake) => fake.write(101, { state: "Z" })), [100, 0, 1], "became a zombie");
  assert.deepEqual(await read((fake) => fake.remove()), [100, 0, 1], "reaped");
  assert.deepEqual(await read((fake) => fake.write(101, { start: 900, pss: 50 })), [100, 0, 1], "the pid was reused");
  const PF_EXITING = 4;
  assert.deepEqual(await read(undefined, { flags: PF_EXITING, vsize: 0 }), [100, 0, 0], "exiting, memory released");
  assert.deepEqual(await read(undefined, { flags: PF_EXITING }), [100, 1, 3], "exiting but still mapped");
  assert.deepEqual(await read(undefined, { vsize: 0 }), [100, 1, 3], "not exiting");
  await assert.rejects(readProcessTree(999, { procRoot: fakeProc(t).proc }), /root process is gone/);
});

test("trial_window_report", () => {
  const bounds = [1, 10, 100];
  const metric = (values) => ({
    count: values.length, sumMs: values.reduce((a, b) => a + b, 0), maxMs: Math.max(0, ...values), bucketUpperMs: bounds,
    bucketCounts: [0, 1, 2, 3].map((i) => values.filter((v) => v > (bounds[i - 1] ?? -1) && v <= (bounds[i] ?? Infinity)).length),
  });
  const names = ["admissionWait", "contextAcquire", "contextRelease", "executorWait", "executorRun", "executorCleanup"]
    .flatMap((name) => [name, `${name}Failed`]);
  const timings = (values) => Object.fromEntries(names.map((name) => [name, metric(name.endsWith("Failed") ? [] : values)]));
  const counters = (n) => ({
    workers: 2, busy: 0, queued: 0, peakBusy: n ? 2 : 0, peakQueued: n ? 6 : 0, inflight: 0, peakInflight: n ? 2 : 0,
    rpc: { goto: n, snapshot: 0, text: 2 * n, click: n, count: 0, other: 0 },
    runs: { started: n, finished: n, failed: 0 },
  });
  const run = (startedAtMs, endedAtMs) => ({
    type: "trial-run", startedAtMs, endedAtMs, ms: endedAtMs - startedAtMs, ok: true, rpcUnionMs: 50,
    rpc: { goto: { calls: 1, unionMs: 40 } },
  });
  const records = [
    { type: "trial-env", maxWorkers: 2, intervalMs: 200 },
    { type: "trial-sample", ...sample(1_000), ...counters(3), diagnosticEpoch: "e", timings: timings([5]) },
    run(1_060, 1_160),
    { type: "trial-sample", ...sample(1_200), ...counters(4) },
    run(1_210, 1_290),
    { type: "trial-sample", ...sample(1_400), ...counters(5), diagnosticEpoch: "e", timings: timings([5, 20, 200]) },
    run(1_500, 1_590),
  ];
  const report = windowReport(records, 1_050, 1_350);
  assert.equal(report.usage?.complete, true);
  assert.equal(report.maxWorkers, 2);
  assert.deepEqual(report.peaks, { workers: 2, busy: 2, queued: 6, rpcInflight: 2 });
  assert.deepEqual(report.rpcCalls, { goto: 2, snapshot: 0, text: 4, click: 2, count: 0, other: 0 });
  assert.equal(report.runs.count, 2);
  assert.equal(report.runs.failed, 0);
  assert.equal(report.runs.ms.p95, 100);
  assert.equal(report.runs.rpcUnionMs.p50, 50);
  assert.equal(report.runs.byKind.goto.unionMs.p50, 40);
  assert.deepEqual(report.phases.executorWait, {
    count: 2, sumMs: 220, meanMs: 110, p50BucketMs: [10, 100], p95BucketMs: [100, null],
  });
  assert.equal(report.phases.executorWaitFailed, undefined);
  assert.equal(report.jobsAttributed, true);

  const restarted = structuredClone(records);
  restarted[5].diagnosticEpoch = "other";
  assert.equal(windowReport(restarted, 1_050, 1_350).phases, null);
});

function health(socketPath) {
  return new Promise((resolve) => {
    const request = http.get({ socketPath, path: "/internal/health", timeout: 2_000 }, (res) => {
      let body = "";
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve(JSON.parse(body)));
    });
    request.on("timeout", () => request.destroy(new Error("health timed out")));
    request.on("error", () => resolve(null));
  });
}

const script = fileURLToPath(new URL("../../bench/executor-trial.mjs", import.meta.url));

function launch(args, env) {
  const child = spawn(process.execPath, [script, ...args], { env: { ...process.env, ...env } });
  child.stdin.end();
  const out = { stdout: "", stderr: "" };
  child.stdout.on("data", (chunk) => { out.stdout += chunk; });
  child.stderr.on("data", (chunk) => { out.stderr += chunk; });
  const exited = new Promise((resolve) => child.on("close", (code) => resolve(code)));
  return { child, out, exited };
}

test("the trial entrypoint rejects a wrong worker count or missing diagnostics", async (t) => {
  const dir = tempDir(t);
  const env = { AGBR_IPC_SOCKET: path.join(dir, "browser.sock"), AGBR_FILES_DIR: path.join(dir, "files") };
  for (const [args, diagnostics] of [[["8"], "1"], [[], "1"], [["2"], "0"]]) {
    const { child, out, exited } = launch(args, { ...env, AGBR_DIAGNOSTIC_TIMING: diagnostics });
    const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
    assert.equal(await exited, 2, `${args} ${diagnostics}: ${out.stderr}`);
    clearTimeout(timer);
    assert.match(out.stderr, /usage:/);
  }
});

test("trial_invalid_window_is_rejected", async (t) => {
  const reason = /end must be after/;
  for (const [startMs, endMs] of [[1_150, 1_100], [1_100, 1_100], [Number.NaN, 1_200], [1_000, Number.NaN]]) {
    assert.throws(() => summarizeSamples(series(), { startMs, endMs }), reason, `${startMs}..${endMs}`);
    assert.throws(() => windowReport([], startMs, endMs), reason, `${startMs}..${endMs}`);
  }

  const file = path.join(tempDir(t), "trial.jsonl");
  const records = series().map((value) => ({ type: "trial-sample", ...value, rpc: { goto: 0 } }));
  fs.writeFileSync(file, records.map((record) => JSON.stringify(record)).join("\n"));
  const window = async (...args) => {
    const { child, out, exited } = launch(["window", ...args], {});
    const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
    const code = await exited;
    clearTimeout(timer);
    return { code, ...out };
  };

  const invalid = [
    ["1150", "1100"], ["1100", "1100"], ["", "1200"], ["1000", ""], [" ", "1200"], ["abc", "1200"], ["0x10", "1200"],
    ["-1", "1200"], ["1e3", "1200"], ["1000"], ["1050", "1350", file, "extra"], ["1050", "1350", ""],
  ];
  for (const args of invalid) {
    const { code, stdout, stderr } = await window(...args);
    assert.deepEqual([code, stdout], [2, ""], `${JSON.stringify(args)}: ${stderr}`);
    assert.match(stderr, /usage:/);
  }
  const valid = await window("1050", "1350", file);
  assert.equal(valid.code, 0, valid.stderr);
  assert.equal(JSON.parse(valid.stdout).usage.complete, true);
});

test("the trial entrypoint serves, samples and shuts down like the stock one", BOUNDED, async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" || !linux) return t.skip("needs AGBR_RUN_CHROMIUM_TESTS=1 and Linux");
  const dir = tempDir(t);
  const socketPath = path.join(dir, "ipc", "browser.sock");
  const { child, out, exited } = launch(["4"], {
    AGBR_IPC_SOCKET: socketPath, AGBR_FILES_DIR: path.join(dir, "files"), AGBR_DIAGNOSTIC_TIMING: "1",
  });
  t.after(() => child.kill("SIGKILL"));
  const deadline = Date.now() + 60_000;
  let state = null;
  while (Date.now() < deadline && child.exitCode === null
    && !(state?.ok && (out.stdout.match(/"type":"trial-sample"/g)?.length ?? 0) >= 3)) {
    await pause(100);
    state = await health(socketPath);
  }
  assert.equal(state?.ok, true, out.stderr);
  assert.equal(typeof state.codeMode.diagnosticEpoch, "string");
  assert.equal(fs.statSync(socketPath).mode & 0o777, 0o660);
  child.kill("SIGTERM");
  assert.equal(await within(exited, "shutdown after SIGTERM"), 0, out.stderr);
  assert.ok(!fs.existsSync(socketPath), "shutdown removes the socket");
  assert.match(out.stderr, /received SIGTERM/);
  const records = out.stdout.trim().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual([records[0].type, records[0].maxWorkers, records[0].intervalMs], ["trial-env", 4, 200]);
  const first = records.find((record) => record.type === "trial-sample");
  assert.equal(first.error, undefined);
  assert.equal(first.unreadable, 0);
  assert.ok(first.pssKiB > 0 && first.timings.executorWait);
});
