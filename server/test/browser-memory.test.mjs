// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import {
  SAMPLER_SCRIPT, ballastMiB, classifyToolFailure, createDriver, holdProcess, parseArgs, pressureTarget, processGroup,
  runScenario, sameBrowser, stopReason, summarizePressure, verdict,
} from "../../bench/browser-memory.mjs";
import { AdmissionController } from "../src/admission.mjs";
import { sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { WorkerPool } from "../src/pool.mjs";

const MIB = 1024 * 1024;
const LIMIT = 1000 * MIB;
const chromiumSkip = process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" && "set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium";
const UNIT = { timeout: 5_000 };
const REAL = { skip: chromiumSkip, timeout: 45_000 };

function sample(atMs, overrides = {}) {
  return {
    atMs, containerId: "c1", restartCount: 0, startedAt: "t0", oom: 0, oomKill: 0,
    currentBytes: 500 * MIB, maxBytes: LIMIT, peakBytes: 600 * MIB, workingSetBytes: 400 * MIB,
    shmBytes: 10 * MIB, sessions: 1, queued: 0, unreadable: 0, ...overrides,
  };
}
const trace = (...overrides) => overrides.map((o, i) => sample(i * 200, o));

test("pressure_trace: a clean trace passes and keeps cgroup, SHM and PSS apart", () => {
  const out = summarizePressure(trace(
    { pss: { renderer: 100 * 1024, browser: 50 * 1024 }, sessions: 1 },
    { workingSetBytes: 700 * MIB, pss: { renderer: 300 * 1024, browser: 40 * 1024 }, sessions: 4 },
    {},
  ));
  assert.equal(out?.status, "PASS", JSON.stringify(out));
  assert.equal(out.peak.workingSetPct, 70);
  assert.equal(out.peak.workingSetMiB, 700);
  assert.equal(out.peak.shmMiB, 10);
  assert.deepEqual(out.peak.pssMiB, { renderer: 300, browser: 50 });
  assert.equal(out.peak.sessions, 4);
});

test("pressure_trace: a new OOM, OOM kill or restart fails the run", () => {
  for (const change of [{ oomKill: 1 }, { oom: 1 }, { restartCount: 1 }, { startedAt: "t1" }]) {
    const out = summarizePressure(trace({}, {}, change));
    assert.equal(out?.status, "FAIL", `${JSON.stringify(change)} -> ${JSON.stringify(out)}`);
  }
  const events = summarizePressure(trace({}, {}), { events: [{ atMs: 100, action: "oom" }] });
  assert.equal(events?.status, "FAIL");
});

test("pressure_trace: a changed container or missing evidence is inconclusive", () => {
  const cases = {
    empty: [],
    single: trace({}),
    otherContainer: trace({}, { containerId: "c2" }),
    missingField: trace({}, { workingSetBytes: null }),
    missingEvents: trace({}, { oomKill: undefined }),
    gap: [sample(0), sample(5000)],
  };
  for (const [name, samples] of Object.entries(cases)) {
    const out = summarizePressure(samples);
    assert.equal(out?.status, "INCONCLUSIVE", `${name} -> ${JSON.stringify(out)}`);
  }
  const both = summarizePressure(trace({}, { containerId: "c2", oomKill: 2 }));
  assert.equal(both?.status, "FAIL", "a recorded OOM kill outranks missing evidence");
});

test("pressure_trace: time above 90% of the real limit is reported on its own", () => {
  const out = summarizePressure(trace({}, { workingSetBytes: 910 * MIB }, { workingSetBytes: 950 * MIB }, {}));
  assert.equal(out?.status, "PASS");
  assert.deepEqual(out.over90, { ceilingPct: 90, firstAtMs: 200, totalMs: 400, peakPct: 95 });
  assert.equal(out.overAdmission, null, "no threshold reported by the stack");
});

test("pressure_trace: a budget above 90% is reported beside the fixed 90% excursion", () => {
  const thresholds = { memoryAdmissionPct: 93 };
  const out = summarizePressure(trace({ thresholds }, { workingSetBytes: 910 * MIB }, { workingSetBytes: 950 * MIB }, {}));
  assert.equal(out?.status, "PASS");
  assert.deepEqual(out.over90, { ceilingPct: 90, firstAtMs: 200, totalMs: 400, peakPct: 95 });
  assert.deepEqual(out.overAdmission, { ceilingPct: 93, firstAtMs: 400, totalMs: 200, peakPct: 95 });
});

test("pressure_trace: unreadable processes mark PSS incomplete without hiding the verdict", () => {
  const out = summarizePressure(trace({ unreadable: 2, pss: { renderer: 1024 } }, {}));
  assert.equal(out?.status, "PASS");
  assert.equal(out.pssComplete, false);
});

const toolError = (code, message = "x") => ({ result: { isError: true, content: [{ type: "text", text: JSON.stringify({ code, message }) }] } });

test("tool failures separate the bridge quota, the admission queue and the memory refusal", () => {
  assert.equal(classifyToolFailure(toolError("memory_limit_reached")), "memory_limit_reached");
  assert.equal(classifyToolFailure(toolError("queue_full", "Admission wait queue is full (16 waiters)")), "admission_queue");
  assert.equal(classifyToolFailure(toolError("queue_timeout")), "admission_queue");
  assert.equal(classifyToolFailure(toolError("queue_full", "Maximum concurrent named contexts reached (16)")), "bridge_context_limit");
  assert.equal(classifyToolFailure({ error: { code: -32000, message: "x", data: { code: "memory_limit_reached" } } }), "memory_limit_reached");
  assert.equal(classifyToolFailure(toolError("run_code_timeout")), "run_code_timeout");
  assert.equal(classifyToolFailure({ result: { isError: true, content: [{ type: "text", text: "http://secret.invalid" }] } }), "other");
  assert.equal(classifyToolFailure({ result: { content: [] } }), null);
});

test("options are bounded and a container is required before any load", () => {
  const full = parseArgs?.(["--container", "agbr-browser"]);
  assert.deepEqual(full?.levels, [1, 4, 8, 12, 16]);
  assert.equal(full.bridges, 1);
  assert.equal(full.stopPct, 88);
  const smoke = parseArgs(["--smoke", "--container", "b"]);
  assert.deepEqual(smoke.levels, [1, 4]);
  assert.ok(smoke.holdMs < full.holdMs);
  assert.deepEqual(parseArgs(["--smoke", "--container", "b", "--levels", "2"]).levels, [2]);
  assert.equal(parseArgs(["--container", "b", "--bridges", "2", "--levels", "1,32"]).levels.at(-1), 32);
  for (const bad of [
    [], ["--container", "b", "--levels", "17"], ["--container", "b", "--levels", "4,1"], ["--container", "b", "--levels", "0"],
    ["--container", "b", "--stop-pct", "99"], ["--container", "b", "--bridges", "0"], ["--container", "b", "--unknown"],
    ["--container", "b", "--fixture-url", "file:///etc/passwd"], ["--container", "-x"],
    ["--container", "b", "--max-pressure-mib", "-1"],
  ]) assert.throws(() => parseArgs(bad), undefined, JSON.stringify(bad));
});

test("load stops on a missing, stale or unsafe signal", () => {
  const first = sample(0);
  const reason = (current, now = current?.atMs) => stopReason?.({ first, current, nowMs: now, stopPct: 88 });
  assert.equal(reason(sample(100)), null);
  assert.equal(stopReason({ first, current: null, nowMs: 0, stopPct: 88 }), "signal_missing");
  assert.equal(reason(sample(100), 4000), "signal_stale");
  assert.equal(reason(sample(100, { workingSetBytes: null })), "signal_missing");
  assert.equal(reason(sample(100, { workingSetBytes: 880 * MIB })), "memory_ceiling");
  assert.equal(reason(sample(100, { shmBytes: 90 * MIB, shmTotalBytes: 100 * MIB })), "shm_ceiling");
  assert.equal(reason(sample(100, { oomKill: 1 })), "oom");
  assert.equal(reason(sample(100, { restartCount: 1 })), "restart");
  assert.equal(reason(sample(100, { containerId: "c2" })), "container_changed");
});

test("processes are grouped by Chromium type without keeping their arguments", () => {
  assert.equal(processGroup?.("/ms/chrome\0--headless", "chrome"), "browser");
  assert.equal(processGroup("/ms/chrome --type=renderer --lang=vi", "chrome"), "renderer");
  assert.equal(processGroup("/ms/chrome\0--type=gpu-process", "chrome"), "gpu");
  assert.equal(processGroup("/ms/chrome\0--type=utility", "chrome"), "utility");
  assert.equal(processGroup("/ms/chrome\0--type=zygote", "chrome"), "zygote");
  assert.equal(processGroup("/ms/chrome_crashpad_handler", "chrome_crashpad"), "other");
  assert.equal(processGroup("node\0/app/src/index.mjs", "node"), "node");
  assert.equal(processGroup("node\0/app/src/index.mjs", "node-MainThread"), "node");
  assert.equal(processGroup("/sbin/docker-init", "docker-init"), "other");
});

test("ballast stops between what the old gate admits and what the projected gate refuses", () => {
  const health = { memoryUsedMiB: 500, memoryLimitMiB: 3000, thresholds: { memoryAdmissionPct: 80 } };
  // ceiling 2400 MiB, target 2275 MiB
  assert.equal(ballastMiB?.(health), 1775);
  assert.equal(ballastMiB({ ...health, memoryUsedMiB: 2300 }), null);
  assert.equal(ballastMiB({ ...health, thresholds: { memoryAdmissionPct: 95 } }), null);
  assert.equal(ballastMiB({ memoryUsedMiB: 500 }), null);
});

test("the pressure E2E needs a named target container and rejects a bare opt-in", UNIT, () => {
  assert.equal(pressureTarget?.(undefined), null);
  assert.equal(pressureTarget(""), null);
  assert.equal(pressureTarget("trial-agbr-browser"), "trial-agbr-browser");
  for (const bad of ["1", "0", "true", "yes", "-x", "a b"]) assert.throws(() => pressureTarget(bad), undefined, bad);
});

test("the named container must be the browser the gateway reports on", UNIT, () => {
  const gateway = { memoryLimitMiB: 2921, uptimeSec: 500 };
  assert.equal(sameBrowser?.(gateway, { memoryLimitMiB: 2921, uptimeSec: 502 }), true);
  for (const other of [{ memoryLimitMiB: 6144, uptimeSec: 500 }, { memoryLimitMiB: 2921, uptimeSec: 90_000 }, {}, null]) {
    assert.equal(sameBrowser(gateway, other), false, JSON.stringify(other));
  }
  assert.equal(sameBrowser({}, {}), false);
});

test("releasing ballast is bounded when it never started, already exited or ignores stdin", UNIT, async () => {
  for (const [name, command, args] of [
    ["spawn failure", "/nonexistent-agbr-ballast", []],
    ["already exited", process.execPath, ["-e", ""]],
    ["ignores stdin", process.execPath, ["-e", "setInterval(() => {}, 1000)"]],
  ]) {
    const held = holdProcess?.(command, args, { releaseMs: 300 });
    assert.ok(held, "no process handle");
    await new Promise((resolve) => setTimeout(resolve, 200));
    const started = Date.now();
    await held.release();
    await held.release();
    assert.ok(Date.now() - started < 1500, name);
    assert.equal(held.running(), false, name);
  }
});

// A stack model: opening past the budget is refused, growth raises the working set, release returns it.
function fakeStack({ budgetMiB = 800, perSessionMiB = 50, lose = false, refusalMs = 5 } = {}) {
  const sessions = new Map();
  let clock = 0;
  const log = [];
  const used = () => 100 + [...sessions.values()].reduce((sum, s) => sum + perSessionMiB + s.heap, 0);
  const driver = {
    async open(id) {
      log.push(["open", id]);
      if (used() + 100 > budgetMiB) return { ok: false, category: "memory_limit_reached", ms: refusalMs };
      sessions.set(id, { heap: 0 });
      return { ok: true, ms: 10 };
    },
    async read(id) { log.push(["read", id]); return sessions.has(id) && !lose; },
    async grow(id, mib) { log.push(["grow", id]); sessions.get(id).heap += mib; return { ok: true }; },
    async release(id) { sessions.get(id).heap = 0; return { ok: true }; },
    async close(id) { log.push(["close", id]); sessions.delete(id); return { ok: true }; },
  };
  const monitor = {
    latest: () => sample(clock, { workingSetBytes: used() * MIB, sessions: sessions.size }),
    now: () => clock,
  };
  const sleep = async (ms) => { clock += ms; };
  return { driver, monitor, sleep, log, sessions };
}
const scenarioOptions = {
  levels: [1, 4], bridges: 1, extra: 0, holdMs: 100, settleMs: 100, stopPct: 88, pressure: true,
  pressureStepMiB: 100, maxPressureMiB: 1000, recoveryMs: 2000,
};

test("scenario: refusal under pressure keeps sessions usable, recovers, rehydrates and closes", UNIT, async () => {
  const stack = fakeStack();
  const out = await runScenario?.(stack.driver, stack.monitor, scenarioOptions, { sleep: stack.sleep });
  assert.equal(out?.refusalObserved, true, JSON.stringify(out));
  assert.equal(out.lostSessions, 0);
  assert.equal(out.recovered, true);
  assert.equal(out.peakServed, 4);
  assert.equal(out.stopped, null);
  assert.deepEqual(out.unexpected, {});
  assert.deepEqual(out.phases.map((p) => p.name),
    ["idle", "level-1", "level-4", "pressure", "release", "recovery", "close-half", "rehydrate", "cleanup"]);
  assert.equal(out.closes[0].count, 2);
  assert.equal(stack.sessions.size, 0, "every session is closed at the end");
  assert.equal(verdict({ status: "PASS", failures: [], inconclusive: [] }, out, scenarioOptions).status, "PASS");
});

test("scenario: an unsafe signal stops new load but still reads and closes what is open", UNIT, async () => {
  const stack = fakeStack({ budgetMiB: 5000, perSessionMiB: 400 });
  const out = await runScenario?.(stack.driver, stack.monitor, { ...scenarioOptions, levels: [1, 4, 8] }, { sleep: stack.sleep });
  assert.equal(out?.stopped, "memory_ceiling");
  assert.ok(!stack.log.some(([kind]) => kind === "grow"));
  assert.ok(stack.log.filter(([kind]) => kind === "open").length <= 4);
  assert.equal(stack.sessions.size, 0);
  assert.equal(verdict({ status: "PASS", failures: [], inconclusive: [] }, out, scenarioOptions).status, "INCONCLUSIVE");
});

test("scenario: lost sessions, a slow refusal or refusing everything cannot pass", UNIT, async () => {
  const clean = { status: "PASS", failures: [], inconclusive: [] };
  for (const [name, stack] of Object.entries({
    lost: fakeStack({ lose: true }),
    slow: fakeStack({ refusalMs: 1500 }),
    refuseAll: fakeStack({ budgetMiB: 50 }),
  })) {
    const out = await runScenario?.(stack.driver, stack.monitor, scenarioOptions, { sleep: stack.sleep });
    assert.equal(verdict?.(clean, out, scenarioOptions)?.status, "FAIL", `${name} -> ${JSON.stringify(out)}`);
  }
});

test("scenario report carries no session inputs", async () => {
  const stack = fakeStack();
  const out = await runScenario?.(stack.driver, stack.monitor, scenarioOptions, { sleep: stack.sleep });
  assert.ok(out, "scenario returned nothing");
  assert.doesNotMatch(JSON.stringify(out), /mem-\d|probe|https?:|marker/);
});

test("the in-container sampler reads cgroup accounting and per-group PSS of a sandboxed Chromium", {
  skip: chromiumSkip || (!fs.existsSync("/sys/fs/cgroup/memory.current") && "needs cgroup v2"),
  timeout: 30_000,
}, async () => {
  const browser = await chromium.launch({ chromiumSandbox: true });
  let proc;
  try {
    const page = await browser.newPage();
    await page.setContent("<h1>sampler</h1>");
    assert.ok(SAMPLER_SCRIPT, "no sampler script");
    proc = spawn(process.execPath, ["-e", SAMPLER_SCRIPT], { stdio: ["pipe", "pipe", "inherit"] });
    const seen = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no PSS sample within 10s")), 10_000);
      readline.createInterface({ input: proc.stdout }).on("line", (line) => {
        const row = JSON.parse(line);
        if (row.pss) { clearTimeout(timer); resolve(row); }
      });
    });
    assert.ok(seen.currentBytes > 0 && seen.workingSetBytes > 0, JSON.stringify(seen));
    const limit = fs.readFileSync("/sys/fs/cgroup/memory.max", "utf8").trim();
    assert.equal(seen.maxBytes, limit === "max" ? null : Number(limit));
    assert.ok([seen.oom, seen.oomKill].every(Number.isSafeInteger), JSON.stringify(seen));
    assert.ok(seen.pss.renderer > 0 && seen.pss.browser > 0 && seen.pss.sampler > 0, JSON.stringify(seen));
    assert.ok(seen.pss.node > 0, `the test runner's own node must not land in "other": ${JSON.stringify(seen.pss)}`);
    assert.equal(seen.unreadable, 0, JSON.stringify(seen));
    const exited = new Promise((resolve) => proc.on("exit", resolve));
    proc.stdin.end();
    assert.equal(await exited, 0, "the sampler exits when the harness goes away");
  } finally {
    proc?.kill("SIGKILL");
    await browser.close();
  }
});

const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const cgroupLimit = () => {
  try {
    return Number(fs.readFileSync("/sys/fs/cgroup/memory.max", "utf8")) > 0;
  } catch {
    return false;
  }
};

// `docker exec` runs the sampler right here, against this test container's own cgroup.
const FAKE_DOCKER = `#!/usr/bin/env node
const [verb, ...rest] = process.argv.slice(2);
if (verb === "inspect") console.log("cid|0|t0");
else if (verb === "events") setInterval(() => {}, 1000);
else require("node:child_process").spawn(process.execPath, ["-e", rest.at(-1)], { stdio: "inherit" }).on("exit", (code) => process.exit(code));
`;

// Refuses the extra context while any page holds grown memory, like a stack at its ceiling.
// The flag is a file because each bridge is its own process.
const FAKE_AGBR = `#!/usr/bin/env node
const fs = require("node:fs");
const grown = __dirname + "/grown";
const markers = new Map();
const reply = (id, result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\\n");
const text = (value, isError) => ({ isError, content: [{ type: "text", text: JSON.stringify(value) }] });
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, params } = JSON.parse(line);
  if (id === undefined) return;
  const { context, code } = params?.arguments || {};
  if (!code) return reply(id, { content: [] });
  if (code.includes("__agbrMark = m")) {
    if (context === "mem-probe" && fs.existsSync(grown)) return reply(id, text({ code: "memory_limit_reached" }, true));
    markers.set(context, code.match(/[0-9a-f-]{36}/)[0]);
  }
  if (code.includes("setTimeout")) fs.writeFileSync(grown, "");
  if (code.includes("transfer(0)")) fs.rmSync(grown, { force: true });
  reply(id, text({ result: code.includes("=> window.__agbrMark") ? markers.get(context) : 1 }));
});
`;

test("command line: smoke run against stand-in docker and agbr gives a clean report without inputs", {
  skip: chromiumSkip || (!cgroupLimit() && "needs a cgroup v2 memory limit"),
  timeout: 45_000,
}, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mem-cli-"));
  const socketPath = path.join(dir, "browser.sock");
  const health = http.createServer((_req, res) => res.end(JSON.stringify({
    sessions: { active: 0, queued: 0 }, thresholds: { memoryAdmissionPct: 90 },
  })));
  await new Promise((resolve) => health.listen(socketPath, resolve));
  t.after(() => {
    health.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(dir, "docker"), FAKE_DOCKER, { mode: 0o755 });
  const bin = path.join(dir, "secret-agbr");
  fs.writeFileSync(bin, FAKE_AGBR, { mode: 0o755 });
  const proc = spawn(process.execPath, [
    fileURLToPath(new URL("../../bench/browser-memory.mjs", import.meta.url)),
    "--container", "secret-container", "--bin", bin, "--profile", "secret-profile", "--levels", "1,2", "--extra", "0",
    "--hold-ms", "300", "--settle-ms", "300", "--max-pressure-mib", "32", "--pressure-step-mib", "16", "--recovery-ms", "1000",
  ], { env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, AGBR_IPC_SOCKET: socketPath }, stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => proc.kill("SIGKILL"));
  let stdout = "";
  let stderr = "";
  proc.stdout.on("data", (chunk) => { stdout += chunk; });
  proc.stderr.on("data", (chunk) => { stderr += chunk; });
  const code = await new Promise((resolve) => proc.on("close", resolve));
  assert.ok(stdout, stderr);
  const report = JSON.parse(stdout);
  assert.equal(report.status, "PASS", stdout);
  assert.equal(code, 0);
  assert.equal(report.scenario.refusalObserved, true);
  assert.equal(report.scenario.recovered, true);
  assert.equal(report.scenario.peakServed, 2);
  assert.ok(report.protection.peak.pssMiB.sampler > 0, stdout);
  assert.ok(report.scenario.phases.every((phase) => phase.peak && phase.endMs >= phase.startMs));
  assert.doesNotMatch(stdout, /secret|127\.0\.0\.1|https?:|__agbr|[0-9a-f]{8}-[0-9a-f]{4}-/);
});

// Every handle registers its own cleanup, so a failure half way never leaves the process running.
async function startMemoryHost(t) {
  const state = { usedBytes: 100 * MIB, limitBytes: 4096 * MIB };
  const cleanups = [];
  t.after(async () => {
    for (const cleanup of cleanups.reverse()) await cleanup();
  });
  const closeServer = (server) => () => {
    server.closeAllConnections();
    server.close();
  };
  const fixture = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><title>Kept</title><h1>Kept</h1>");
  });
  await listen(fixture);
  cleanups.push(closeServer(fixture));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mem-"));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = new FileStagingStore({ baseDir: dir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: dir, memoryAdmissionPct: 90, startupReserveMiB: 250, queueTimeoutMs: 2000,
    readMemory: () => ({ workingSetBytes: state.usedBytes, limitBytes: state.limitBytes, workingSetPct: (state.usedBytes / state.limitBytes) * 100 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const pool = new WorkerPool({
    warmWorkers: 1, maxWorkers: 1, targetSessionsPerWorker: 8, shmReapIntervalMs: 0,
    getWorkingSetPct: () => admission.snapshot().memoryWorkingSetPct,
  });
  cleanups.push(() => admission.close(), () => pool.close());
  await pool.start();
  const host = new McpHost({ admission, pool, files, toolMode: "code" });
  cleanups.push(() => host.close());
  const server = http.createServer((req, res) => {
    host.handleMcpPost(req, res).catch((err) => sendStructuredError(res, err));
  });
  await listen(server);
  cleanups.push(closeServer(server));
  const url = `http://127.0.0.1:${server.address().port}/mcp`;
  let nextId = 1;

  const post = async (sessionId, payload) => {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json", "X-AGBR-Client-Id": "mem-client", "X-AGBR-Tunnel-Id": "mem-tunnel",
        ...(sessionId ? { "Mcp-Session-Id": sessionId } : {}),
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    return { headers: res.headers, json: text ? JSON.parse(text) : null };
  };
  const connect = async () => {
    const init = await post("", { jsonrpc: "2.0", id: nextId++, method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "mem", version: "1" } } });
    const sid = init.headers.get("mcp-session-id");
    await post(sid, { jsonrpc: "2.0", method: "notifications/initialized" });
    return async (code) => {
      const started = performance.now();
      const { json } = await post(sid, { jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name: "browser_execute", arguments: { code } } });
      const category = classifyToolFailure(json);
      const value = category ? null : JSON.parse(json.result.content[0].text).result;
      return { category, value, ms: performance.now() - started, raw: JSON.stringify(json) };
    };
  };

  // Stands in for one `agbr mcp` process: a server session per named context.
  const bridge = () => {
    const contexts = new Map();
    return {
      async callTool(name, { context, ...args }) {
        if (name === "browser_close_context") {
          contexts.delete(context);
          return { result: { content: [] } };
        }
        if (!contexts.has(context)) contexts.set(context, await connect());
        return JSON.parse((await contexts.get(context)(args.code)).raw);
      },
    };
  };

  return {
    state, admission, connect, bridge,
    fixtureUrl: `http://127.0.0.1:${fixture.address().port}/`,
    ceilingBytes: state.limitBytes * 0.9,
  };
}

test("the harness steps run on the real Code Mode runtime: open, keep state, grow later, release", REAL, async (t) => {
  assert.equal(typeof createDriver, "function", "no driver");
  const stack = await startMemoryHost(t);
  const [load, spare] = [stack.bridge(), stack.bridge()];
  const driver = createDriver([load, spare], stack.fixtureUrl);
  const heapMiB = async () => {
    const msg = await load.callTool("browser_execute", {
      context: "mem-s1", code: "return await browser.eval(() => (window.__agbrHeap || []).reduce((n, a) => n + a.length, 0) / 1048576);",
    });
    return JSON.parse(msg.result.content[0].text).result;
  };

  const opened = await driver.open("s1");
  assert.equal(opened.ok, true, JSON.stringify(opened));
  assert.equal(await driver.read("s1"), true);
  assert.equal((await driver.grow("s1", 16)).category, null);
  assert.equal(await heapMiB(), 0, "growth starts after the call has returned");
  await new Promise((resolve) => setTimeout(resolve, 1500));
  assert.equal(await heapMiB(), 16);
  assert.equal((await driver.release("s1")).category, null);
  assert.equal(await heapMiB(), 0);
  assert.equal(await driver.read("s1"), true, "release keeps the session");
  assert.equal((await driver.close("s1")).ok, true);
});

test("real refusal: the running session keeps working and a new one is admitted after recovery", REAL, async (t) => {
  const stack = await startMemoryHost(t);
  const running = await stack.connect();
  const setup = await running(`await browser.goto(${JSON.stringify(stack.fixtureUrl)}); await browser.eval(() => { window.kept = 7; }); return 1;`);
  assert.equal(setup.category, null, setup.raw);

  // 125 MiB under the ceiling: below it now, above it once a 250 MiB admission is added.
  stack.state.usedBytes = stack.ceilingBytes - 125 * MIB;
  const late = await stack.connect();
  const refused = await late("return await browser.url();");
  assert.equal(refused.category, "memory_limit_reached", refused.raw);
  assert.ok(refused.ms < 1000, `refusal took ${refused.ms}ms`);

  const read = await running("return await browser.eval(() => window.kept);");
  assert.equal(read.value, 7, read.raw);
  const tab = await running("await browser.newTab(); return 1;");
  assert.equal(tab.category, "memory_limit_reached", tab.raw);
  const tabs = await running("return (await browser.tabs()).length;");
  assert.equal(tabs.value, 1, tabs.raw);

  stack.state.usedBytes = 100 * MIB;
  const admitted = await late("return await browser.url();");
  assert.equal(admitted.category, null, admitted.raw);
  assert.equal(stack.admission.snapshot().queuedSessions, 0);
});

test("real refusal: simultaneous requests never reserve past the ceiling", REAL, async (t) => {
  const stack = await startMemoryHost(t);
  const [first, second] = [await stack.connect(), await stack.connect()];
  stack.state.usedBytes = stack.ceilingBytes - 300 * MIB;
  const results = await Promise.all([first, second].map((run) => run("return await browser.url();")));
  assert.deepEqual(results.map((r) => r.category).sort(), ["memory_limit_reached", null].sort(),
    results.map((r) => r.raw).join("\n"));
  assert.equal(stack.admission.snapshot().activeSessions, 1);
});
