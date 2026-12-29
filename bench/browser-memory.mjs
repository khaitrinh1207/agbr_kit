#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Memory-pressure harness for a private trial stack, never for one that has users. See measurement.md.
// The report holds counts, sizes and timings: no URL, profile, host, script, argument or page content.

import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { spawnMCPClient } from "../e2e/mcp-client.mjs";
import { latencyStats } from "./measurement.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIB = 1024 * 1024;
const CEILING_PCT = 90;
const SHM_STOP_PCT = 80;
const MAX_GAP_MS = 1000;
const STALE_MS = 3000;
const CONTEXTS_PER_BRIDGE = 16;
const REFUSAL_LIMIT_MS = 1000;
const CONTAINER_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const GROW_DELAY_MS = 500;
const GROW_WAIT_MS = 2000;
const HARD_STOPS = new Set(["signal_missing", "signal_stale", "container_changed", "restart", "oom", "interrupted"]);
const REFUSALS = new Set(["memory_limit_reached", "admission_queue", "bridge_context_limit"]);
const REQUIRED = ["containerId", "restartCount", "startedAt", "oom", "oomKill", "currentBytes", "maxBytes", "workingSetBytes"];

const missing = (value) => value === null || value === undefined;
const toMiB = (bytes) => Math.round(bytes / MIB);
const oneDecimal = (n) => Math.round(n * 10) / 10;
const count = (into, key) => { into[key] = (into[key] || 0) + 1; };

/** Chromium process type, or node. The command line is only matched, never kept. */
export function processGroup(cmdline, comm) {
  if (comm === "node" || comm === "node-MainThread") return "node"; // Node may rename its main thread
  const type = cmdline.match(/--type=([a-z-]+)/)?.[1];
  if (type) return { renderer: "renderer", "gpu-process": "gpu", utility: "utility", zygote: "zygote" }[type] || "other";
  return /^(chrome|chromium|headless_shell|chrome-headless)$/.test(comm) ? "browser" : "other";
}

// Runs inside the browser container as `node -e`, so it may only use `require` and processGroup.
function samplerMain() {
  const fs = require("node:fs");
  const http = require("node:http");
  const read = (file) => { try { return fs.readFileSync(file, "utf8"); } catch { return null; } };
  const number = (text) => (text !== null && text.trim() !== "" && Number.isFinite(Number(text)) ? Number(text) : null);
  const field = (text, name) => {
    const match = text && text.match(new RegExp("^" + name + " (\\d+)", "m"));
    return match ? Number(match[1]) : null;
  };
  let health = {};
  let processes = null;
  let scanning = false;

  async function scan() {
    const pss = {};
    let unreadable = 0;
    for (const pid of await fs.promises.readdir("/proc")) {
      if (!/^\d+$/.test(pid)) continue;
      const dir = "/proc/" + pid;
      try {
        const cmdline = await fs.promises.readFile(dir + "/cmdline", "utf8");
        if (!cmdline) continue; // kernel thread or zombie
        const comm = (await fs.promises.readFile(dir + "/comm", "utf8")).trim();
        const rollup = await fs.promises.readFile(dir + "/smaps_rollup", "utf8");
        const group = Number(pid) === process.pid ? "sampler" : processGroup(cmdline, comm);
        pss[group] = (pss[group] || 0) + Number(rollup.match(/^Pss:\s+(\d+)/m)[1]);
      } catch {
        if (fs.existsSync(dir + "/cmdline") && read(dir + "/cmdline")) unreadable += 1;
      }
    }
    return { pss, unreadable };
  }

  function pollHealth() {
    const request = http.get({ socketPath: process.env.AGBR_IPC_SOCKET || "/run/agbr-ipc/browser.sock", path: "/internal/health", timeout: 900 }, (res) => {
      let body = "";
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => {
        try {
          const h = JSON.parse(body);
          health = { sessions: h.sessions.active, queued: h.sessions.queued, thresholds: h.thresholds };
        } catch { health = {}; }
      });
    });
    request.on("timeout", () => request.destroy());
    request.on("error", () => { health = {}; });
  }

  function scanSoon() {
    if (scanning) return;
    scanning = true;
    scan().then((found) => { processes = found; }, () => {}).finally(() => { scanning = false; });
  }

  function sample() {
    const current = number(read("/sys/fs/cgroup/memory.current"));
    const stat = read("/sys/fs/cgroup/memory.stat");
    const events = read("/sys/fs/cgroup/memory.events");
    const inactive = field(stat, "inactive_file");
    const shmem = field(stat, "shmem");
    let shm = {};
    try {
      const fsStat = fs.statfsSync("/dev/shm");
      shm = { shmBytes: (fsStat.blocks - fsStat.bfree) * fsStat.bsize, shmTotalBytes: fsStat.blocks * fsStat.bsize };
    } catch {}
    const row = {
      t: Date.now(), currentBytes: current, maxBytes: number(read("/sys/fs/cgroup/memory.max")),
      peakBytes: number(read("/sys/fs/cgroup/memory.peak")),
      workingSetBytes: current === null || inactive === null ? null : Math.min(current, Math.max(0, current - inactive) + (shmem || 0)),
      oom: field(events, "oom"), oomKill: field(events, "oom_kill"), ...shm, ...health, ...processes,
    };
    processes = null; // each process scan is reported once
    process.stdout.write(JSON.stringify(row) + "\n");
  }

  process.stdin.on("end", () => process.exit(0));
  process.stdin.resume();
  setTimeout(() => process.exit(0), 4 * 60 * 60 * 1000); // never outlive a lost harness for long
  pollHealth();
  scanSoon();
  setInterval(sample, 200);
  setInterval(pollHealth, 1000);
  setInterval(scanSoon, 1000);
}

export const SAMPLER_SCRIPT = `${processGroup}\n(${samplerMain})();`;

function excursion(samples, ceilingPct) {
  let over = null;
  samples.forEach((s, i) => {
    if (missing(s.workingSetBytes) || !(s.maxBytes > 0)) return;
    const pct = oneDecimal((s.workingSetBytes / s.maxBytes) * 100);
    if (pct <= ceilingPct) return;
    over ??= { ceilingPct, firstAtMs: s.atMs - samples[0].atMs, totalMs: 0, peakPct: pct };
    over.peakPct = Math.max(over.peakPct, pct);
    over.totalMs += (samples[i + 1]?.atMs ?? s.atMs) - s.atMs;
  });
  return over;
}

/** A gap or another container could hide a kill, so neither may pass. Cgroup and PSS stay separate figures. */
export function summarizePressure(samples, { events = [], maxGapMs = MAX_GAP_MS } = {}) {
  const failures = new Set();
  const inconclusive = new Set();
  const first = samples[0];
  const peak = { workingSetPct: null, workingSetMiB: null, currentMiB: null, cgroupPeakMiB: null, shmMiB: null, pssMiB: {}, sessions: null };
  const raise = (key, value) => { if (!missing(value) && (peak[key] === null || value > peak[key])) peak[key] = value; };
  const admissionPct = samples.find((s) => s.thresholds)?.thresholds.memoryAdmissionPct;
  let pssSeen = false;
  let unreadable = false;

  if (samples.length < 2) inconclusive.add("no_samples");
  samples.forEach((s, i) => {
    if (REQUIRED.some((key) => missing(s[key]))) inconclusive.add("missing_fields");
    if (i && s.atMs - samples[i - 1].atMs > maxGapMs) inconclusive.add("sample_gap");
    for (const key of ["oom", "oomKill", "restartCount"]) if (s[key] > first[key]) failures.add(key);
    if (s.containerId !== first.containerId) inconclusive.add("container_changed");
    else if (!missing(s.startedAt) && s.startedAt !== first.startedAt) failures.add("restart");
    if (s.unreadable > 0) unreadable = true;
    for (const [group, kib] of Object.entries(s.pss || {})) {
      pssSeen = true;
      peak.pssMiB[group] = Math.max(peak.pssMiB[group] || 0, Math.round(kib / 1024));
    }
    raise("sessions", s.sessions);
    if (!missing(s.currentBytes)) raise("currentMiB", toMiB(s.currentBytes));
    if (!missing(s.peakBytes)) raise("cgroupPeakMiB", toMiB(s.peakBytes));
    if (!missing(s.shmBytes)) raise("shmMiB", toMiB(s.shmBytes));
    if (missing(s.workingSetBytes) || !(s.maxBytes > 0)) return;
    raise("workingSetPct", oneDecimal((s.workingSetBytes / s.maxBytes) * 100));
    raise("workingSetMiB", toMiB(s.workingSetBytes));
  });
  for (const { action } of events) if (["oom", "die", "restart"].includes(action)) failures.add(`docker_${action}`);
  return {
    status: failures.size ? "FAIL" : inconclusive.size ? "INCONCLUSIVE" : "PASS",
    failures: [...failures], inconclusive: [...inconclusive], samples: samples.length, peak,
    over90: excursion(samples, CEILING_PCT),
    overAdmission: admissionPct > 0 ? excursion(samples, admissionPct) : null,
    pssComplete: pssSeen && !unreadable,
  };
}

/** Why no more load may be sent, or null. A missing or old reading is a reason, not a pass. */
export function stopReason({ first, current, nowMs, stopPct }) {
  if (!first || !current || REQUIRED.some((key) => missing(current[key]))) return "signal_missing";
  if (nowMs - current.atMs > STALE_MS) return "signal_stale";
  if (current.containerId !== first.containerId) return "container_changed";
  if (current.restartCount > first.restartCount || current.startedAt !== first.startedAt) return "restart";
  if (current.oomKill > first.oomKill || current.oom > first.oom) return "oom";
  if (current.workingSetBytes * 100 >= current.maxBytes * stopPct) return "memory_ceiling";
  if (current.shmTotalBytes > 0 && current.shmBytes * 100 >= current.shmTotalBytes * SHM_STOP_PCT) return "shm_ceiling";
  return null;
}

function parseDetail(text) {
  try { return JSON.parse(text); } catch { return null; }
}

/** Error category of a tools/call response, or null for success. Never returns message text. */
export function classifyToolFailure(msg) {
  if (msg?.result && !msg.result.isError) return null;
  const detail = msg?.error ? (msg.error.data?.code ? msg.error.data : parseDetail(msg.error.message)) : parseDetail(msg?.result?.content?.[0]?.text);
  const code = typeof detail?.code === "string" && /^[a-z_]+$/.test(detail.code) ? detail.code : null;
  if (!code) return "other";
  if (code === "queue_full" && /named contexts/.test(detail.message)) return "bridge_context_limit";
  return code === "queue_full" || code === "queue_timeout" ? "admission_queue" : code;
}

/**
 * MiB of outside ballast that leaves 125 MiB under the admission ceiling: a gate that ignores the incoming
 * 250 MiB reservation still admits there, a projected gate must refuse. Null when that cannot be built.
 */
export function ballastMiB(health) {
  const used = health?.memoryUsedMiB;
  const limit = health?.memoryLimitMiB;
  const pct = health?.thresholds?.memoryAdmissionPct;
  if (![used, limit, pct].every(Number.isFinite) || pct <= 0 || pct > CEILING_PCT) return null;
  const mib = Math.floor((limit * pct) / 100 - used - 125);
  return mib > 0 ? mib : null;
}

/** The E2E opt-in names the private trial browser container; a bare flag could hit the wrong one. */
export function pressureTarget(value) {
  if (!value) return null;
  if (/^(\d+|true|false|yes|no)$/i.test(value) || !CONTAINER_NAME.test(value)) {
    throw new Error("set AGBR_E2E_MEMORY_PRESSURE to the name of the private trial browser container");
  }
  return value;
}

/** Same memory limit and process age: the named container is the browser behind the gateway. */
export function sameBrowser(gateway, container) {
  return Number.isFinite(gateway?.memoryLimitMiB) && gateway.memoryLimitMiB === container?.memoryLimitMiB &&
    Math.abs(gateway.uptimeSec - container.uptimeSec) <= 5;
}

/** A child that lasts while its stdin is open. `release` always returns, killing it after `releaseMs`. */
export function holdProcess(command, args, { releaseMs = 5000 } = {}) {
  const child = spawn(command, args, { stdio: ["pipe", "ignore", "inherit"] });
  let running = true;
  const closed = new Promise((resolve) => {
    const done = () => {
      running = false;
      resolve();
    };
    child.on("close", done);
    child.on("error", done);
  });
  child.stdin?.on("error", () => {});
  return {
    running: () => running,
    async release() {
      if (!running) return;
      child.stdin?.end();
      const timer = setTimeout(() => child.kill("SIGKILL"), releaseMs);
      await closed;
      clearTimeout(timer);
    },
  };
}

/**
 * Drives the load through `driver` while `monitor` says it is safe. Levels, extra sessions, pressure,
 * release, recovery, close half and reopen, then close everything (also when a step throws).
 */
export async function runScenario(driver, monitor, options, { sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  const out = {
    phases: [], closes: [], stopped: null, refusalObserved: false, refusals: { count: 0, maxMs: null },
    unexpected: {}, lostSessions: 0, peakServed: 0, recovered: null, recoveryMs: null, grownMiB: 0,
  };
  const first = monitor.latest();
  const live = [];
  const lost = new Set();
  let created = 0;
  let hard = null;
  let phase = null;
  let openMs = [];

  const reason = () => {
    const found = hard || (options.interrupted?.() ? "interrupted" : stopReason({ first, current: monitor.latest(), nowMs: monitor.now(), stopPct: options.stopPct }));
    if (HARD_STOPS.has(found)) hard = found;
    if (found) out.stopped ??= found;
    return found;
  };
  const endPhase = () => {
    if (!phase) return;
    Object.assign(phase, { endMs: monitor.now(), sessions: live.length, tabs: live.length, openMs: latencyStats(openMs) });
    openMs = [];
  };
  const startPhase = (name) => {
    endPhase();
    phase = { name, startMs: monitor.now(), attempted: 0, served: 0, refused: {}, failed: {} };
    out.phases.push(phase);
  };
  const open = async (id) => {
    phase.attempted += 1;
    const result = await driver.open(id);
    if (result.ok) {
      phase.served += 1;
      openMs.push(result.ms);
    } else if (REFUSALS.has(result.category)) {
      count(phase.refused, result.category);
      out.refusals.count += 1;
      out.refusals.maxMs = Math.max(out.refusals.maxMs ?? 0, Math.round(result.ms));
    } else {
      count(phase.failed, result.category);
      count(out.unexpected, result.category);
    }
    return result;
  };
  const keep = async (id) => {
    if ((await open(id)).ok) {
      live.push(id);
      out.peakServed = Math.max(out.peakServed, live.length);
    }
  };
  const openAll = async (ids) => {
    if (options.ramp === "sequential") {
      for (const id of ids) {
        if (reason()) return;
        await keep(id);
      }
    } else if (ids.length && !reason()) {
      await Promise.all(ids.map(keep));
    }
  };
  const newIds = (n) => Array.from({ length: Math.max(0, n) }, () => `s${++created}`);
  const readAll = async () => {
    await Promise.all(live.map(async (id) => { if (!(await driver.read(id))) lost.add(id); }));
    out.lostSessions = lost.size;
  };
  const close = async (ids) => {
    if (ids.length) out.closes.push({ atMs: monitor.now(), count: ids.length });
    for (const id of ids) {
      const result = await driver.close(id);
      if (!result.ok) count(out.unexpected, result.category);
      live.splice(live.indexOf(id), 1);
    }
  };

  try {
    startPhase("idle");
    await sleep(options.holdMs);
    for (const level of options.levels) {
      if (reason()) break;
      startPhase(`level-${level}`);
      await openAll(newIds(level - live.length));
      await sleep(options.holdMs);
      await readAll();
    }

    if (options.extra > 0 && !reason()) {
      startPhase("extra");
      const before = out.refusals.count;
      for (let i = 0; i < options.extra && live.length < options.bridges * CONTEXTS_PER_BRIDGE; i++) {
        if (reason() || out.refusals.count > before) break;
        await openAll(newIds(1));
        await sleep(options.holdMs);
      }
      await readAll();
    }

    if (options.pressure && live.length && !reason()) {
      startPhase("pressure");
      const step = options.pressureStepMiB;
      for (let turn = 0; out.grownMiB + step <= options.maxPressureMiB && !reason(); turn++) {
        // Page growth is not gated by the server, so the harness keeps its own headroom for each step.
        const now = monitor.latest();
        if ((now.workingSetBytes + step * MIB) * 100 > now.maxBytes * options.stopPct) break;
        const grown = await driver.grow(live[turn % live.length], step);
        if (!grown.ok) {
          count(out.unexpected, grown.category);
          break;
        }
        out.grownMiB += step;
        await sleep(GROW_WAIT_MS);
        if (reason()) break;
        const extra = await open("probe");
        if (extra.ok) {
          await driver.close("probe");
        } else {
          out.refusalObserved = extra.category === "memory_limit_reached";
          break;
        }
      }
      await readAll(); // running sessions must still answer while new ones are refused

      startPhase("release");
      for (const id of live) {
        const result = await driver.release(id);
        if (!result.ok) count(out.unexpected, result.category);
      }
      await sleep(options.holdMs);

      if (out.refusalObserved) {
        startPhase("recovery");
        const started = monitor.now();
        out.recovered = false;
        while (!out.recovered && monitor.now() - started <= options.recoveryMs) {
          reason();
          if (hard) break;
          const result = await driver.open("probe");
          if (result.ok) {
            out.recovered = true;
            out.recoveryMs = Math.round(monitor.now() - started);
            await driver.close("probe");
          } else {
            await sleep(500);
          }
        }
      }
    }

    for (let cycle = 0; cycle < (options.cycles ?? 1) && live.length && !reason(); cycle++) {
      startPhase("close-half");
      const closed = live.slice(Math.ceil(live.length / 2));
      await close(closed);
      await sleep(options.holdMs);
      startPhase("rehydrate");
      await openAll(closed);
      await sleep(options.holdMs);
      await readAll();
    }
  } finally {
    startPhase("cleanup");
    await close([...live]);
    await sleep(options.settleMs);
    endPhase();
  }
  return out;
}

/** Protection evidence plus what the agents saw. Refusing everything or never reaching a refusal cannot pass. */
export function verdict(protection, scenario, options) {
  const failures = [...protection.failures];
  const inconclusive = [...protection.inconclusive];
  if (scenario.lostSessions) failures.push("lost_sessions");
  if (!scenario.peakServed) failures.push("no_useful_sessions");
  if (scenario.refusals.maxMs > REFUSAL_LIMIT_MS) failures.push("slow_refusal");
  if (scenario.recovered === false) failures.push("no_recovery");
  if (Object.keys(scenario.unexpected).length) failures.push("unexpected_errors");
  if (scenario.stopped) inconclusive.push(`stopped_${scenario.stopped}`);
  if (options.pressure && !scenario.refusalObserved) inconclusive.push("refusal_not_exercised");
  return { status: failures.length ? "FAIL" : inconclusive.length ? "INCONCLUSIVE" : "PASS", failures, inconclusive };
}

const USAGE = `usage: node bench/browser-memory.mjs --container NAME [--smoke]
  connection: [--bin PATH] [--profile NAME] [--profiles-file FILE] [--ssh user@host]   (DOCKER_HOST selects the Docker host)
  fixture:    [--fixture-port N] or [--fixture-url https://PUBLIC_PAGE]
  load:       [--levels 1,4,8,12,16] [--bridges N] [--ramp burst|sequential] [--extra N] [--cycles N] [--hold-ms N] [--settle-ms N]
  pressure:   [--no-pressure] [--pressure-step-mib N] [--max-pressure-mib N] [--stop-pct N] [--recovery-ms N]
  other:      [--live-view] [--samples FILE] [--allow-shared]`;

const TEXT_FLAGS = { "--container": "container", "--bin": "bin", "--profile": "profile", "--profiles-file": "profilesFile", "--ssh": "ssh",
  "--fixture-url": "fixtureUrl", "--ramp": "ramp", "--samples": "samplesFile" };
const NUMBER_FLAGS = {
  "--fixture-port": ["fixturePort", 0, 65535], "--bridges": ["bridges", 1, 8], "--extra": ["extra", 0, 16], "--cycles": ["cycles", 0, 20],
  "--hold-ms": ["holdMs", 0, 1_800_000], "--settle-ms": ["settleMs", 0, 600_000], "--stop-pct": ["stopPct", 50, 95],
  "--pressure-step-mib": ["pressureStepMiB", 16, 512], "--max-pressure-mib": ["maxPressureMiB", 0, 16_384],
  "--recovery-ms": ["recoveryMs", 1000, 600_000],
};

export function parseArgs(argv) {
  const opts = {
    container: "", bin: path.join(HERE, "..", "bin", "agbr"), profile: "", profilesFile: process.env.AGBR_PROFILES_FILE || "", ssh: "",
    fixtureUrl: "", fixturePort: 0, levels: [1, 4, 8, 12, 16], bridges: 1, ramp: "burst", extra: 4, cycles: 1, holdMs: 15_000,
    settleMs: 30_000, stopPct: 88, pressure: true, pressureStepMiB: 128, maxPressureMiB: 4096, recoveryMs: 60_000, liveView: false,
    samplesFile: "", allowShared: false, smoke: argv.includes("--smoke"),
  };
  if (opts.smoke) Object.assign(opts, { levels: [1, 4], extra: 0, holdMs: 3000, settleMs: 10_000, maxPressureMiB: 2048, recoveryMs: 30_000 });
  const fail = (message) => { throw new Error(`${message}\n${USAGE}`); };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--smoke") continue;
    if (flag === "--no-pressure") { opts.pressure = false; continue; }
    if (flag === "--live-view") { opts.liveView = true; continue; }
    if (flag === "--allow-shared") { opts.allowShared = true; continue; }
    const value = argv[++i];
    if (!(flag in TEXT_FLAGS) && !(flag in NUMBER_FLAGS) && flag !== "--levels") fail(`unknown option ${flag}`);
    if (value === undefined) fail(`${flag} needs a value`);
    if (flag === "--levels") {
      opts.levels = value.split(",").map(Number);
    } else if (flag in TEXT_FLAGS) {
      opts[TEXT_FLAGS[flag]] = value;
    } else {
      const [key, min, max] = NUMBER_FLAGS[flag];
      const n = Number(value);
      if (!Number.isSafeInteger(n) || n < min || n > max) fail(`${flag} must be an integer from ${min} to ${max}`);
      opts[key] = n;
    }
  }
  if (!CONTAINER_NAME.test(opts.container)) fail("--container is required: without cgroup readings there is no safety stop");
  const limit = opts.bridges * CONTEXTS_PER_BRIDGE;
  if (!opts.levels.every((n, i) => Number.isSafeInteger(n) && n > (opts.levels[i - 1] ?? 0) && n <= limit)) {
    fail(`--levels must increase and stay within ${limit} (${CONTEXTS_PER_BRIDGE} per bridge)`);
  }
  if (!["burst", "sequential"].includes(opts.ramp)) fail("--ramp is burst or sequential");
  if (opts.fixtureUrl) {
    const url = URL.canParse(opts.fixtureUrl) ? new URL(opts.fixtureUrl) : null;
    if (!url || !["http:", "https:"].includes(url.protocol) || url.username || url.password) fail("--fixture-url must be a plain public http(s) page");
  }
  return opts;
}

const docker = async (...args) => (await promisify(execFile)("docker", args, { timeout: 10_000 })).stdout.trim();

async function inspect(container) {
  try {
    const [containerId, restarts, startedAt] = (await docker("inspect", "--format", "{{.Id}}|{{.RestartCount}}|{{.State.StartedAt}}", container)).split("|");
    return { containerId, restartCount: Number(restarts), startedAt };
  } catch {
    return { containerId: null, restartCount: null, startedAt: null };
  }
}

async function startContainerMonitor(container) {
  const samples = [];
  const events = [];
  let state = await inspect(container);
  if (!state.containerId) throw new Error("cannot inspect the container; check --container and DOCKER_HOST");
  const watch = spawn("docker", ["events", "--filter", `container=${container}`, "--format", "{{json .}}"], { stdio: ["ignore", "pipe", "ignore"] });
  readline.createInterface({ input: watch.stdout }).on("line", (line) => {
    const action = parseDetail(line)?.Action;
    if (["oom", "die", "restart", "kill", "stop", "start"].includes(action)) events.push({ atMs: Math.round(performance.now()), action });
  });
  const probe = spawn("docker", ["exec", "-i", container, "node", "-e", SAMPLER_SCRIPT], { stdio: ["pipe", "pipe", "inherit"] });
  let offset = null;
  readline.createInterface({ input: probe.stdout }).on("line", (line) => {
    const row = parseDetail(line);
    if (!row) return;
    const { t, ...values } = row;
    offset ??= performance.now() - t; // container spacing, host origin
    samples.push({ atMs: Math.round(t + offset), ...state, ...values });
  });
  let inspecting = false;
  const timer = setInterval(async () => {
    if (inspecting) return;
    inspecting = true;
    state = await inspect(container);
    inspecting = false;
  }, 2000);
  const stop = () => {
    clearInterval(timer);
    watch.kill();
    probe.stdin.end();
  };
  const deadline = Date.now() + 15_000;
  while (!samples.some((s) => s.pss && !missing(s.sessions))) {
    if (Date.now() > deadline || probe.exitCode !== null) {
      stop();
      throw new Error("no cgroup, PSS and health sample from the container within 15s");
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return { samples, events, stop, latest: () => samples.at(-1), now: () => performance.now() };
}

function startFixture(port) {
  const html = fs.readFileSync(path.join(HERE, "fixture.html"), "utf8");
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

function loadChromium() {
  const require = createRequire(import.meta.url);
  for (const name of [process.env.PLAYWRIGHT_PKG, path.join(HERE, "..", "server", "node_modules", "playwright-core"), "playwright-core"]) {
    try {
      if (name) return require(name).chromium;
    } catch {
      /* try the next location */
    }
  }
  throw new Error("--live-view needs playwright-core (run npm ci in server/ or set PLAYWRIGHT_PKG)");
}

/** Session steps over named contexts; the last bridge only carries the extra ("probe") request. */
export function createDriver(bridges, fixtureUrl, { afterOpen = async () => {} } = {}) {
  const loadBridges = bridges.length - 1;
  const markers = new Map();
  const bridgeOf = (id) => (id === "probe" ? bridges[loadBridges] : bridges[(Number(id.slice(1)) - 1) % loadBridges]);

  async function call(id, name, args) {
    const started = performance.now();
    let msg = null;
    try {
      msg = await bridgeOf(id).callTool(name, { context: `mem-${id}`, ...args });
    } catch {
      /* timeout or a dead bridge: classified as "other" */
    }
    const category = classifyToolFailure(msg);
    return { ok: !category, category, ms: performance.now() - started, msg };
  }
  const execute = (id, code) => call(id, "browser_execute", { code });
  const evaluate = (id, fn, arg) => execute(id, `return await browser.eval(${JSON.stringify(fn)}, ${JSON.stringify(arg ?? null)});`);
  const strip = ({ ok, category, ms }) => ({ ok, category, ms });

  return {
    async open(id) {
      const marker = randomUUID();
      const result = await execute(id, `await browser.goto(${JSON.stringify(fixtureUrl)});
await browser.eval((m) => { window.__agbrMark = m; }, ${JSON.stringify(marker)});`);
      if (result.ok) {
        markers.set(id, marker);
        if (id !== "probe") await afterOpen((name, args) => call(id, name, args));
      } else {
        await call(id, "browser_close_context", {}); // free the bridge slot of a refused context
      }
      return strip(result);
    },
    async read(id) {
      const result = await evaluate(id, "() => window.__agbrMark");
      return result.ok && parseDetail(result.msg.result.content[0].text)?.result === markers.get(id);
    },
    // Allocates after the call has returned, the way an application grows after it has loaded.
    async grow(id, mib) {
      return strip(await evaluate(id, `(a) => { setTimeout(() => {
        const heap = (window.__agbrHeap ||= []);
        for (let i = 0; i < a.mib; i++) heap.push(new Uint8Array(1048576).fill(1));
      }, a.delayMs); return 1; }`, { mib, delayMs: GROW_DELAY_MS }));
    },
    async release(id) {
      return strip(await evaluate(id, "() => { for (const a of window.__agbrHeap || []) a.buffer.transfer(0); window.__agbrHeap = []; return 1; }"));
    },
    async close(id) {
      markers.delete(id);
      return strip(await call(id, "browser_close_context", {}));
    },
  };
}

/** One headless viewer on the first session, so the run includes the screencast cost. */
function liveViewer(chromium) {
  let browser = null;
  return {
    async afterOpen(call) {
      if (browser) return;
      browser = chromium.launch({ headless: true });
      const link = (await call("browser_live_view", { open: false })).msg?.result?.content?.[0]?.text
        ?.match(/http:\/\/127\.0\.0\.1:\d+\/\?nonce=[^\s#]+(#\S+)?/)?.[0];
      if (!link) throw new Error("browser_live_view returned no link");
      await (await (await browser).newPage({ viewport: { width: 1440, height: 900 } })).goto(link, { waitUntil: "domcontentloaded" });
    },
    close: async () => (await browser)?.close(),
  };
}

/** createDriver over real `agbr mcp` processes, one extra for the request that must not use a session slot. */
async function startDriver(opts, fixtureUrl, localPort) {
  const viewer = opts.liveView ? liveViewer(loadChromium()) : null;
  const bridges = Array.from({ length: opts.bridges + 1 }, () => spawnMCPClient({
    binPath: opts.bin, profile: opts.profile, profilesFile: opts.profilesFile, ssh: opts.ssh, mode: "code",
    localPorts: localPort ? String(localPort) : "", clientName: "agbr-bench-memory", defaultTimeoutMs: 90_000,
  }));
  const stop = async () => {
    await viewer?.close();
    await Promise.all(bridges.map((bridge) => bridge.closeGraceful(10_000)));
  };
  try {
    await Promise.all(bridges.map((bridge) => bridge.init()));
  } catch (err) {
    await stop();
    throw err;
  }
  return { ...createDriver(bridges, fixtureUrl, viewer ? { afterOpen: viewer.afterOpen } : {}), stop };
}

async function main(argv) {
  const opts = parseArgs(argv);
  const monitor = await startContainerMonitor(opts.container);
  let fixture = null;
  let driver = null;
  let interrupted = false;
  const interrupt = () => { interrupted = true; };
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    const first = monitor.latest();
    const busy = !opts.allowShared && (first.sessions > 0 || first.queued > 0);
    const unsafe = busy ? "stack_has_sessions" : stopReason({ first, current: first, nowMs: first.atMs, stopPct: opts.stopPct });
    if (unsafe) {
      console.log(JSON.stringify({ tool: "browser-memory", status: "INCONCLUSIVE", aborted: unsafe }));
      return 2;
    }
    if (!opts.fixtureUrl) fixture = await startFixture(opts.fixturePort);
    const port = fixture?.address().port;
    driver = await startDriver(opts, opts.fixtureUrl || `http://127.0.0.1:${port}/`, port);
    const scenario = await runScenario(driver, monitor, { ...opts, interrupted: () => interrupted });

    const samples = [...monitor.samples];
    const protection = summarizePressure(samples, { events: monitor.events });
    const origin = samples[0].atMs;
    const relative = (ms) => Math.round(ms - origin);
    for (const phase of scenario.phases) {
      phase.peak = summarizePressure(samples.filter((s) => s.atMs >= phase.startMs && s.atMs <= phase.endMs)).peak;
      phase.startMs = relative(phase.startMs);
      phase.endMs = relative(phase.endMs);
    }
    for (const closed of scenario.closes) closed.atMs = relative(closed.atMs);
    const last = samples.at(-1);
    if (opts.samplesFile) {
      fs.writeFileSync(opts.samplesFile, samples.map(({ atMs, thresholds, ...s }) => JSON.stringify({ atMs: relative(atMs), ...s })).join("\n") + "\n", { mode: 0o600 });
    }
    const result = verdict(protection, scenario, opts);
    const { levels, bridges, ramp, extra, cycles, holdMs, settleMs, stopPct, pressure, pressureStepMiB, maxPressureMiB, liveView, smoke } = opts;
    console.log(JSON.stringify({
      tool: "browser-memory", ...result,
      config: { levels, bridges, ramp, extra, cycles, holdMs, settleMs, stopPct, pressure, pressureStepMiB, maxPressureMiB, liveView, smoke,
        fixture: opts.fixtureUrl ? "public" : "local" },
      thresholds: first.thresholds ?? null, limitMiB: toMiB(first.maxBytes),
      baseline: { workingSetMiB: toMiB(first.workingSetBytes), sessions: first.sessions },
      residual: { workingSetMiB: missing(last.workingSetBytes) ? null : toMiB(last.workingSetBytes), sessions: last.sessions ?? null },
      protection, scenario,
      events: monitor.events.map(({ atMs, action }) => ({ atMs: relative(atMs), action })),
    }, null, 2));
    return { PASS: 0, FAIL: 1, INCONCLUSIVE: 2 }[result.status];
  } finally {
    await driver?.stop();
    fixture?.closeAllConnections();
    fixture?.close();
    monitor.stop();
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (err) => { console.error(err.message); process.exitCode = 2; }
  );
}
