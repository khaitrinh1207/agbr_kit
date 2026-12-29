#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// CONTRACT: trials are proved by the fixture server and a page readback; output carries no page content.
// node bench/observation-ab.mjs --variant baseline|candidate [--clients N] [--rounds R] [--flows a,b]
//   sdk (default): --server-dir DIR [--sha SHA]; runs in process and splits time into phases
//   mcp: --transport mcp [--bin --profile --profiles-file --port --fixture-host --health-url --container]
// Round 0 is the cold round. Opt-in flows: scoped-form, and mixed8 (alone, exactly 8 clients).

import { AsyncLocalStorage } from "node:async_hooks";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";
import { latencyStats } from "./measurement.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CARD_COUNT = 300;
const TABLE_ROWS = 400;
const SAMPLE_MS = 200;
const RUN_TIMEOUT_MS = 30_000;
const ACTION_METHODS = new Set(["click", "dblclick", "fill", "type", "select", "check", "press"]);
const SNAPSHOT_METHODS = new Set(["snapshot", "find"]);

const FLOWS = {
  search: { kind: "search" },
  fill1: { kind: "fill", fields: 1 },
  fill8: { kind: "fill", fields: 8 },
  fill32: { kind: "fill", fields: 32 },
  "click-sync": { kind: "click", delayMs: 0, sync: true },
  delay60: { kind: "click", delayMs: 60 },
  delay200: { kind: "click", delayMs: 200 },
  delay600: { kind: "click", delayMs: 600 },
  popup: { kind: "popup" },
  error: { kind: "error" },
  load400: { kind: "load" },
  "read-form": { kind: "read", fields: 32 },
  "find-form": { kind: "find", fields: 32 },
  "scoped-form": { kind: "scoped", fields: 32 },
};
const DEFAULT_FLOWS = Object.keys(FLOWS).filter((name) => name !== "scoped-form");
const MIXED = "mixed8";
const MIX = ["search", "search", "find-form", "find-form", "delay200", "delay600", "fill8", "scoped-form"];
const SCOPED_ITEMS = 8;

// ---------------------------------------------------------------- reporting

export function utf8Bytes(value) {
  if (value === undefined) return 0;
  return Buffer.byteLength(typeof value === "string" ? value : JSON.stringify(value), "utf8");
}

export function collectMessage(totals, request, response) {
  totals.bytesOut += utf8Bytes(request);
  totals.bytesIn += utf8Bytes(response);
}

const measured = (value) => Number.isFinite(value) && value >= 0;

export function summarizeTrials(rows) {
  const complete = (row) => ["ms", "bytesIn", "bytesOut", "pssMiB"].every((key) => measured(row[key]));
  const failures = rows.filter((row) => row.ok !== true || !complete(row)).length;
  const latency = latencyStats(rows.map((row) => row.ms));
  const sum = (key) => rows.reduce((total, row) => total + (measured(row[key]) ? row[key] : 0), 0);
  const pssKnown = rows.length > 0 && rows.every((row) => measured(row.pssMiB));
  return {
    n: rows.length,
    failures,
    p50Ms: latency.p50,
    p95Ms: latency.p95,
    bytesIn: sum("bytesIn"),
    bytesOut: sum("bytesOut"),
    peakPssMiB: pssKnown ? Math.max(...rows.map((row) => row.pssMiB)) : null,
    proof: rows.length > 0 && failures === 0,
  };
}

function trialStats(rows) {
  const latency = latencyStats(rows.map((row) => row.ms));
  const failed = rows.filter((row) => row.ok !== true);
  return {
    n: rows.length,
    ok: rows.length - failed.length,
    failed: failed.length,
    timeouts: failed.filter((row) => row.failed?.some((reason) => reason.endsWith(":timeout"))).length,
    p50Ms: latency.p50,
    p95Ms: latency.p95,
    p99Ms: latency.p99,
  };
}

const statsByFlow = (rows) => Object.fromEntries([...new Set(rows.map((row) => row.flow))]
  .map((flow) => [flow, trialStats(rows.filter((row) => row.flow === flow))]));

export function summarizeAgents(rows) {
  return [...new Set(rows.map((row) => row.client))].sort((a, b) => a - b).map((client) => {
    const own = rows.filter((row) => row.client === client);
    return { client, ...trialStats(own), flows: statsByFlow(own) };
  });
}

/** Warm mixed rounds. Correct trials per minute is null unless every round has a timed action window. */
function summarizeMix(rows, batches) {
  const agents = summarizeAgents(rows);
  const timed = batches.length > 0 && batches.every((batch) => batch.actionWallMs > 0);
  const actionWallMs = timed ? batches.reduce((total, batch) => total + batch.actionWallMs, 0) : null;
  const correct = rows.filter((row) => row.ok).length;
  return {
    agents,
    flows: statsByFlow(rows),
    slowestAgentP95Ms: Math.max(...agents.map((agent) => agent.p95Ms)),
    correct,
    actionWallMs,
    correctPerMin: timed ? (correct * 60_000) / actionWallMs : null,
  };
}

/** Keys of `expected` that the observation does not reproduce exactly. */
export function verifyProof(expected, observed) {
  return Object.keys(expected).filter((key) => !isDeepStrictEqual(expected[key], observed[key]));
}

// ---------------------------------------------------------------- process telemetry

/** PSS and CPU ticks of the given processes and all their descendants, each process counted once. */
export function processTreeUsage(rootPids, procRoot = "/proc") {
  const children = new Map();
  const stats = new Map();
  for (const name of fs.readdirSync(procRoot)) {
    if (!/^\d+$/.test(name)) continue;
    try {
      const stat = fs.readFileSync(path.join(procRoot, name, "stat"), "utf8");
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      const pid = Number(name);
      const ppid = Number(fields[1]);
      stats.set(pid, { state: fields[0], ticks: Number(fields[11]) + Number(fields[12]) });
      if (!children.has(ppid)) children.set(ppid, []);
      children.get(ppid).push(pid);
    } catch {
      /* exited while scanning */
    }
  }
  const seen = new Set();
  const queue = [...rootPids];
  const usage = { pssKiB: 0, cpuTicks: 0, processes: 0, unreadable: 0 };
  while (queue.length) {
    const pid = queue.pop();
    if (seen.has(pid) || !stats.has(pid)) continue;
    seen.add(pid);
    queue.push(...(children.get(pid) || []));
    const { state, ticks } = stats.get(pid);
    if (state === "Z") continue;
    let pss = null;
    try {
      const rollup = fs.readFileSync(path.join(procRoot, String(pid), "smaps_rollup"), "utf8");
      pss = Number(rollup.match(/^Pss:\s+(\d+)/m)?.[1]);
    } catch {
      if (!fs.existsSync(path.join(procRoot, String(pid), "stat"))) continue;
    }
    usage.processes += 1;
    usage.cpuTicks += ticks;
    if (Number.isFinite(pss)) usage.pssKiB += pss;
    else usage.unreadable += 1;
  }
  return usage;
}

function readNumber(file) {
  try {
    const value = Number(fs.readFileSync(file, "utf8").trim());
    return Number.isFinite(value) ? value : null;
  } catch {
    return null;
  }
}

function localUsage() {
  const tree = processTreeUsage([process.pid]);
  let shm = null;
  try {
    const stat = fs.statfsSync("/dev/shm");
    shm = (stat.blocks - stat.bfree) * stat.bsize;
  } catch {
    /* no /dev/shm on this platform */
  }
  return { ...tree, cgroupBytes: readNumber("/sys/fs/cgroup/memory.current"), shmBytes: shm };
}

// Runs inside the serving container: every process there belongs to the browser service.
const CONTAINER_PROBE = `const fs=require("fs");let pssKiB=0,cpuTicks=0,processes=0,unreadable=0;
for(const p of fs.readdirSync("/proc")){if(!/^\\d+$/.test(p)||Number(p)===process.pid)continue;try{
const s=fs.readFileSync("/proc/"+p+"/stat","utf8"),f=s.slice(s.lastIndexOf(")")+2).split(" ");if(f[0]==="Z")continue;
processes++;cpuTicks+=Number(f[11])+Number(f[12]);
try{pssKiB+=Number(fs.readFileSync("/proc/"+p+"/smaps_rollup","utf8").match(/^Pss:\\s+(\\d+)/m)[1])}catch{unreadable++}}catch{}}
const n=f=>{try{return Number(fs.readFileSync(f,"utf8"))}catch{return null}};const d=fs.statfsSync("/dev/shm");
console.log(JSON.stringify({pssKiB,cpuTicks,processes,unreadable,cgroupBytes:n("/sys/fs/cgroup/memory.current"),shmBytes:(d.blocks-d.bfree)*d.bsize}))`;

async function containerUsage(name) {
  try {
    const { stdout } = await promisify(execFile)("docker", ["exec", name, "node", "-e", CONTAINER_PROBE], { timeout: 5_000 });
    return JSON.parse(stdout);
  } catch {
    return null;
  }
}

/** WARNING: intervalMs 0 samples only before and after a batch, so peaks between the two are missed. */
export async function startSampler(read, intervalMs) {
  const peak = { pssKiB: null, cgroupBytes: null, shmBytes: null, unreadable: 0 };
  const sample = async () => {
    const usage = await read();
    if (!usage) return null;
    for (const key of ["pssKiB", "cgroupBytes", "shmBytes", "unreadable"]) {
      if (Number.isFinite(usage[key])) peak[key] = Math.max(peak[key] ?? 0, usage[key]);
    }
    return usage;
  };
  const first = await sample();
  const timer = intervalMs ? setInterval(sample, intervalMs) : null;
  return async () => {
    clearInterval(timer);
    const last = await sample();
    // Ticks of processes which exited during the round are missing from the last sample.
    const cpuTicks = first && last ? Math.max(0, last.cpuTicks - first.cpuTicks) : null;
    return {
      pssMiB: peak.pssKiB === null || peak.unreadable ? null : Math.round(peak.pssKiB / 1024),
      cgroupMiB: peak.cgroupBytes === null ? null : Math.round(peak.cgroupBytes / 1048576),
      shmMiB: peak.shmBytes === null ? null : Math.round(peak.shmBytes / 1048576),
      cpuTicks,
      unreadable: peak.unreadable,
      sampling: intervalMs ? `periodic-${intervalMs}ms` : "batch-boundaries",
    };
  };
}

// ---------------------------------------------------------------- fixture

const fieldValue = (id, i) => `Giá trị ${i} · ${id}`;

function fixtureScript(flow) {
  const post = `fetch(location.pathname + "/post", { method: "POST", body: JSON.stringify(values()) })`;
  const click = {
    search: `await ${post}; state.textContent = "Results for " + q.value`,
    fill: `await ${post}; state.textContent = "saved"`,
    click: flow.sync ? `state.textContent = "done"; void ${post}` : `await ${post}; state.textContent = "done"`,
    popup: `window.open(location.pathname + "/popup"); state.textContent = "opened"`,
    load: `await ${post}; state.textContent = "done"`,
  }[flow.kind];
  return `<script>const values = () => Object.fromEntries([...document.querySelectorAll("form input")].map(e => [e.id, e.value]));
${click ? `document.querySelector("#go").onclick = async () => { ${click} };` : ""}</script>`;
}

function fixtureHtml(flow) {
  const inputs = flow.kind === "search"
    ? `<label>Query <input id="q"></label>`
    : Array.from({ length: flow.fields || 0 }, (_, i) =>
      `<label>Field ${i} <input id="f${i}"${i % 2 ? " required" : ""}></label>`).join("");
  const button = ["error", "read", "find", "scoped"].includes(flow.kind) ? "" : `<button id="go" type="button">Go</button>`;
  const load = flow.kind !== "load" ? "" : `<table>${Array.from({ length: TABLE_ROWS }, (_, i) =>
    `<tr><td>INV-${i}</td><td><button>View ${i}</button> <a href="#i${i}">Open ${i}</a></td></tr>`).join("")}</table>` +
    Array.from({ length: CARD_COUNT }, (_, i) => `<article>Card ${i}</article>`).join("");
  return `<!doctype html><meta charset="utf-8"><title>Flow</title><form onsubmit="return false">${inputs}${button}</form>
<output id="state">idle</output>${load}${fixtureScript(flow)}`;
}

/** One case per trial. `record(id)` is what the server saw, independent of anything the agent reports. */
export function createFlowFixture() {
  const cases = new Map();
  function handle(req, res) {
    const [, id, extra] = new URL(req.url, "http://fixture.invalid").pathname.split("/").slice(1);
    const entry = cases.get(id);
    if (!entry) return res.writeHead(404).end();
    const flow = FLOWS[entry.flow];
    if (!extra && req.method === "GET") {
      return res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }).end(fixtureHtml(flow));
    }
    if (extra === "popup" && req.method === "GET") {
      entry.popups += 1;
      return res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end("<!doctype html><title>Popup</title><p>popup</p>");
    }
    if (extra !== "post" || req.method !== "POST") return res.writeHead(404).end();
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      entry.posts += 1;
      entry.path = new URL(req.url, "http://fixture.invalid").pathname;
      try {
        entry.values = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        entry.values = null;
      }
      setTimeout(() => res.writeHead(204).end(), flow.delayMs || 0);
    });
  }
  return {
    handle,
    add(id, flow) { cases.set(id, { flow, posts: 0, popups: 0, path: null, values: null }); },
    record(id) { const { posts, popups, path: target, values } = cases.get(id); return { posts, popups, path: target, values }; },
  };
}

// ---------------------------------------------------------------- guest scripts and expectations

export const mixFlow = (clientIndex, round) => MIX[(clientIndex + round) % MIX.length];

/** The first 8 of 32 alternately required fields, in order and with exact flags, then the other 24 summarized. */
export function scopedFormProof(text) {
  const lines = String(text).split("\n");
  const fields = lines.slice(0, -1);
  const field = (i) => `e# textbox "Field ${i}"${i % 2 ? " [required]" : ""} [editable]`;
  const hidden = FLOWS["scoped-form"].fields - SCOPED_ITEMS;
  return {
    ok: fields.length === SCOPED_ITEMS && fields.every((line, i) => line === field(i))
      && lines.at(-1) === `… +${hidden} more (raise maxItems or use find())`,
    visible: fields.filter((line) => line.includes(" textbox ")).length,
    required: fields.filter((line) => line.includes(" [required]")).length,
  };
}

export function flowPlan(name, id, url) {
  const flow = FLOWS[name];
  const fields = Array.from({ length: flow.fields || 0 }, (_, i) => fieldValue(id, i));
  const js = JSON.stringify;
  const clickStep = (expected) => `browser.steps([["click","#go","#state",${js(expected)}]])`;
  // Responses past the steps() window stay unverified there; the script then waits for the same text.
  const clickOrWait = (expected) => `try { await ${clickStep(expected)}; return "verified" } catch (e) {
  if (!/unverified/.test(e.message)) throw e;
  await browser.waitForText(${js(expected)}, { exact: true }); return "late" }`;
  const values = Object.fromEntries(fields.map((value, i) => [`f${i}`, value]));
  const posted = (state, extra = {}) => ({ posts: 1, popups: 0, path: `/t/${id}/post`, url, state, cards: 0, ...extra });
  const unposted = (extra = {}) => ({ posts: 0, popups: 0, path: null, url, state: "idle", cards: 0, ...extra });

  switch (flow.kind) {
    case "search": {
      const query = `Hà Nội ${id}`;
      return {
        code: `await browser.steps([["fill","#q",${js(query)}],["click","#go","#state",${js(`Results for ${query}`)}]]); return "verified"`,
        expected: posted(`Results for ${query}`, { values: { q: query } }),
      };
    }
    case "fill": {
      const steps = fields.map((value, i) => ["fill", `#f${i}`, value]);
      return {
        code: `await browser.steps(${js(steps)}); await ${clickStep("saved")}; return "verified"`,
        expected: posted("saved", { values }),
      };
    }
    case "click":
      return { code: clickOrWait("done"), expected: posted("done") };
    case "load":
      return {
        code: `await browser.snapshot({ interactive: true, viewport: true }); ${clickOrWait("done")}`,
        expected: posted("done", { cards: CARD_COUNT }),
      };
    case "popup":
      return {
        code: `const r = await browser.click("#go", { observe: true });
if (r.newTab) await browser.closeTab(r.newTab.tabId);
return r.newTab ? r.newTab.url : "no popup"`,
        expected: unposted({ popups: 1, state: "opened" }),
        result: `${url}/popup`,
      };
    case "error":
      return {
        code: `try { await browser.click("#missing", { missTimeout: 500 }) } catch (e) { return /not found/i.test(e.message) ? "not found" : "other" }
return "clicked"`,
        expected: unposted(),
        result: "not found",
      };
    case "read":
      return {
        code: `const s = await browser.snapshot({ interactive: true, collapse: false }); return s.replace(/\\be\\d+\\b/g, "e#")`,
        expected: unposted(),
        check: (text) => (text.match(/textbox "Field \d+"/g)?.length === flow.fields
          && text.match(/\[editable\]/g)?.length === flow.fields
          && text.match(/\[required\]/g)?.length === Math.floor(flow.fields / 2)),
      };
    case "find":
      return {
        code: `const r = await browser.find("Field ${flow.fields - 1}", { role: "textbox" }); return r.total + " " + r.matches.map((m) => m.role + " " + m.name).join()`,
        expected: unposted(),
        result: `1 textbox Field ${flow.fields - 1}`,
      };
    case "scoped":
      return {
        code: `const s = await browser.snapshot({ selector: "form", interactive: true, collapse: false, maxItems: ${SCOPED_ITEMS} })
return s.replace(/^(f\\d+)?e\\d+ /gm, "e# ")`,
        expected: unposted(),
        check: (text) => scopedFormProof(text).ok,
      };
    default:
      throw new Error(`Unknown flow ${name}`);
  }
}

const READBACK = `return browser.eval(() => ({ url: location.href, state: document.querySelector("#state").textContent,
  cards: document.querySelectorAll("article").length }))`;

// ---------------------------------------------------------------- command line

export function parseArgs(argv) {
  const opts = {
    clients: 1, rounds: 3, variant: "", transport: "sdk", flows: [...DEFAULT_FLOWS], sha: "",
    serverDir: path.join(REPO_ROOT, "server"), bin: path.join(REPO_ROOT, "bin", "agbr"), profile: "local",
    profilesFile: process.env.AGBR_PROFILES_FILE || "", port: 9300, fixtureHost: "127.0.0.1", fixturePort: 0,
    healthUrl: "", container: "",
  };
  const names = {
    "--clients": "clients", "--rounds": "rounds", "--variant": "variant", "--transport": "transport", "--flows": "flows",
    "--sha": "sha", "--server-dir": "serverDir", "--bin": "bin", "--profile": "profile", "--profiles-file": "profilesFile",
    "--port": "port", "--fixture-host": "fixtureHost", "--fixture-port": "fixturePort", "--health-url": "healthUrl",
    "--container": "container",
  };
  for (let i = 0; i < argv.length; i += 2) {
    const key = names[argv[i]];
    if (!key || argv[i + 1] === undefined) throw new Error(`Unknown or incomplete option ${argv[i]}`);
    opts[key] = argv[i + 1];
  }
  if (typeof opts.flows === "string") opts.flows = opts.flows.split(",");
  for (const key of ["clients", "rounds", "port", "fixturePort"]) opts[key] = Number(opts[key]);
  if (!["baseline", "candidate"].includes(opts.variant)) throw new Error("--variant must be baseline or candidate");
  if (!["sdk", "mcp"].includes(opts.transport)) throw new Error("--transport must be sdk or mcp");
  for (const key of ["clients", "rounds"]) {
    if (!Number.isSafeInteger(opts[key]) || opts[key] < 1) throw new Error(`--${key} must be a positive integer`);
  }
  if (!opts.flows.every((name) => name === MIXED || Object.hasOwn(FLOWS, name))) {
    throw new Error(`Unknown flow; choose from ${[...Object.keys(FLOWS), MIXED]}`);
  }
  if (opts.flows.includes(MIXED)) {
    if (opts.flows.length > 1) throw new Error(`--flows ${MIXED} runs on its own`);
    if (opts.clients !== MIX.length) throw new Error(`--flows ${MIXED} needs exactly ${MIX.length} clients`);
  }
  return opts;
}

// ---------------------------------------------------------------- drivers

// Benchmark-only timers around the Playwright calls behind a snapshot. Flag reads run in parallel,
// so their time is the wall time while at least one is in flight.
function instrumentPlaywright(page, trace) {
  const flagLocators = new WeakSet();
  const pageProto = Object.getPrototypeOf(page);
  const makeLocator = pageProto.locator;
  pageProto.locator = function (selector, ...rest) {
    const locator = makeLocator.call(this, selector, ...rest);
    if (String(selector).startsWith("aria-ref=")) flagLocators.add(locator);
    return locator;
  };
  const locatorProto = Object.getPrototypeOf(page.locator("html"));
  const ariaSnapshot = locatorProto.ariaSnapshotJSON;
  locatorProto.ariaSnapshotJSON = async function (...args) {
    const phase = trace.getStore();
    const start = performance.now();
    try {
      return await ariaSnapshot.apply(this, args);
    } finally {
      if (phase) phase.ariaMs += performance.now() - start;
    }
  };
  for (const name of ["evaluate", "evaluateAll"]) {
    const original = locatorProto[name];
    locatorProto[name] = async function (...args) {
      const phase = trace.getStore();
      if (!phase || !(flagLocators.has(this) || SNAPSHOT_METHODS.has(phase.method))) return original.apply(this, args);
      phase.flagReads += 1;
      if (phase.active++ === 0) phase.activeSince = performance.now();
      try {
        return await original.apply(this, args);
      } finally {
        if (--phase.active === 0) phase.flagsMs += performance.now() - phase.activeSince;
      }
    };
  }
}

const emptyPhases = () => ({
  rpc: 0, beforeMs: 0, actionMs: 0, waitMs: 0, ariaMs: 0, flagsMs: 0, formatMs: 0, flagReads: 0,
  active: 0, activeSince: 0, method: "", acted: false,
});

async function sdkDriver(opts) {
  const load = (relative) => import(pathToFileURL(path.join(opts.serverDir, relative)).href);
  const { chromium } = createRequire(path.join(opts.serverDir, "package.json"))("playwright-core");
  const { CodeModeSession, SDK_METHODS } = await load("src/codemode/sdk.mjs");
  const { CodeModeExecutor } = await load("src/codemode/executor.mjs");
  const { FileStagingStore } = await load("src/files.mjs");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-observation-"));
  const browser = await chromium.launch({ chromiumSandbox: true });
  const executor = new CodeModeExecutor({ diagnostics: true });
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const trace = new AsyncLocalStorage();
  const probe = await browser.newPage();
  instrumentPlaywright(probe, trace);
  await probe.close();

  const client = async (index) => {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const session = { id: `bench-${index}`, lastAction: null, activeStream: null, timezoneId: "", locale: "" };
    const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
    return {
      async run(code) {
        const totals = { bytesIn: 0, bytesOut: 0 };
        const phases = emptyPhases();
        const execCtx = { signal: new AbortController().signal, attachedImages: [], reservedImages: 0, actions: [] };
        const dispatchRpc = (method, args) => trace.run(phases, async () => {
          phases.rpc += 1;
          phases.method = method;
          const before = { aria: phases.ariaMs, flags: phases.flagsMs };
          const start = performance.now();
          try {
            return await cm.dispatch(method, args, execCtx);
          } finally {
            const elapsed = performance.now() - start;
            if (SNAPSHOT_METHODS.has(method)) {
              phases.formatMs += Math.max(0, elapsed - (phases.ariaMs - before.aria) - (phases.flagsMs - before.flags));
            } else if (ACTION_METHODS.has(method)) {
              phases.acted = true;
              phases.actionMs += elapsed;
            } else if (phases.acted) phases.waitMs += elapsed;
            else phases.beforeMs += elapsed;
          }
        });
        collectMessage(totals, code, undefined);
        const out = await executor.execute({ code, methods: SDK_METHODS, dispatchRpc, timeoutMs: RUN_TIMEOUT_MS });
        collectMessage(totals, undefined, { result: out.result ?? null, logs: out.logs });
        const { active, activeSince, method, acted, ...report } = phases;
        return { result: out.result, ...totals, phases: report };
      },
      close: () => context.close(),
    };
  };

  return {
    client,
    usage: localUsage,
    sampleMs: SAMPLE_MS,
    chromium: browser.version(),
    executorStats: () => ({ maxWorkers: executor.maxWorkers, timings: executor.diagnostics?.snapshot() ?? null }),
    async close() {
      await executor.close();
      await browser.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

async function mcpDriver(opts, fixturePort) {
  const { spawnMCPClient } = await import(pathToFileURL(path.join(REPO_ROOT, "e2e", "mcp-client.mjs")).href);
  const client = async (index) => {
    const mcp = spawnMCPClient({
      binPath: opts.bin, profilesFile: opts.profilesFile, profile: opts.profile, port: opts.port,
      localPorts: String(fixturePort), mode: "code", clientName: `observation-${index}`,
    });
    await mcp.init();
    return {
      async run(code) {
        const totals = { bytesIn: 0, bytesOut: 0 };
        const args = { session_name: `observation ${index}`, code, timeoutMs: RUN_TIMEOUT_MS };
        const reply = await mcp.callTool("browser_execute", args);
        const text = reply.result?.content?.[0]?.text ?? "";
        collectMessage(totals, args, text);
        if (reply.error || reply.result?.isError) throw new Error(text || "browser_execute failed");
        return { result: JSON.parse(text).result, ...totals, phases: null };
      },
      close: () => mcp.closeGraceful(2000),
    };
  };
  const health = async () => {
    if (!opts.healthUrl) return null;
    try {
      const h = await (await fetch(opts.healthUrl)).json();
      return { memoryUsedMiB: h.memoryUsedMiB, shmUsedMiB: h.shmUsedMiB, sessions: h.sessions };
    } catch {
      return null;
    }
  };
  return {
    client,
    usage: () => (opts.container ? containerUsage(opts.container) : null),
    // A probe inside the measured container during an action would add its own load and latency.
    sampleMs: 0,
    chromium: "",
    health,
    executorStats: () => null,
    close: async () => {},
  };
}

// ---------------------------------------------------------------- run

/** Releases every waiter once `parties` have arrived; abort() rejects them all instead. */
function createBarrier(parties) {
  let arrived = 0;
  let release;
  let reject;
  const gate = new Promise((resolve, fail) => { release = resolve; reject = fail; });
  gate.catch(() => {});
  const barrier = {
    released: null,
    wait() {
      if (++arrived === parties) {
        barrier.released = { ms: performance.now(), atMs: Date.now() };
        release();
      }
      return gate;
    },
    abort() { reject(new Error("a peer client failed to prepare")); },
  };
  return barrier;
}

/** Eight different flows: every client prepares, all act at once, and readbacks start after the last action. */
export async function runMixedRound({ clients, fixture, baseUrl, round }) {
  const gates = { ready: createBarrier(clients.length), acted: createBarrier(clients.length) };
  const rows = await Promise.all(clients.map((client, i) =>
    runTrial({ client, fixture, baseUrl, flow: mixFlow(i, round), id: `${MIXED}-${round}-${i}`, gates })));
  const [start, end] = [gates.ready.released, gates.acted.released];
  return {
    rows,
    actionStartedAtMs: start?.atMs ?? null,
    actionEndedAtMs: end?.atMs ?? null,
    actionWallMs: start && end ? end.ms - start.ms : null,
  };
}

async function runTrial({ client, fixture, baseUrl, flow, id, gates }) {
  const url = `${baseUrl}/t/${id}`;
  fixture.add(id, flow);
  const plan = flowPlan(flow, id, url);
  const row = { flow, ok: false, bytesIn: 0, bytesOut: 0 };
  let phase = "setup";
  let start = performance.now();
  try {
    await client.run(`await browser.goto(${JSON.stringify(url)}); return true`);
    row.setupMs = performance.now() - start;
    phase = "barrier";
    await gates?.ready.wait();
    phase = "action";
    start = performance.now();
    const out = await client.run(plan.code).finally(() => {
      row.ms = performance.now() - start;
      return gates?.acted.wait();
    });
    Object.assign(row, { bytesIn: out.bytesIn, bytesOut: out.bytesOut, phases: out.phases });
    row.unverified = out.result === "late";
    phase = "verify";
    start = performance.now();
    const page = (await client.run(READBACK)).result;
    row.verifyMs = performance.now() - start;
    const failed = verifyProof(plan.expected, { ...fixture.record(id), ...page });
    if (plan.result !== undefined && out.result !== plan.result) failed.push("result");
    if (plan.check) {
      if (!plan.check(String(out.result))) failed.push("result");
      row.outputSha = createHash("sha256").update(String(out.result)).digest("hex").slice(0, 16);
    }
    row.ok = failed.length === 0;
    if (!row.ok) row.failed = failed;
  } catch (err) {
    if (phase === "setup") gates?.ready.abort();
    row.ms ??= performance.now() - start;
    row.failed =[`${phase}:${/timeout/i.test(String(err?.message)) ? "timeout" : "error"}`];
    if (process.env.AGBR_BENCH_DEBUG === "1") process.stderr.write(`${flow} ${phase}: ${err?.message}\n`);
  }
  return row;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const fixture = createFlowFixture();
  const server = http.createServer(fixture.handle);
  const bind = opts.fixtureHost === "127.0.0.1" ? "127.0.0.1" : "0.0.0.0";
  await new Promise((resolve, reject) => server.once("error", reject).listen(opts.fixturePort, bind, resolve));
  const { port } = server.address();
  const baseUrl = `http://${opts.fixtureHost}:${port}`;
  const driver = opts.transport === "sdk" ? await sdkDriver(opts) : await mcpDriver(opts, port);
  const clients = [];
  const rows = [];
  const batches = [];
  const mixed = opts.flows[0] === MIXED;
  try {
    for (let i = 0; i < opts.clients; i++) clients.push(await driver.client(i));
    console.log(JSON.stringify({
      type: "env", variant: opts.variant, sha: opts.sha, transport: opts.transport, clients: opts.clients,
      rounds: opts.rounds, flows: opts.flows, node: process.version, chromium: driver.chromium,
      cpus: os.availableParallelism(), memMiB: Math.round(os.totalmem() / 1048576),
      pssSampling: driver.sampleMs ? `periodic-${driver.sampleMs}ms` : "batch-boundaries",
    }));
    for (let round = 0; round <= opts.rounds; round++) {
      for (const flow of opts.flows) {
        const stop = await startSampler(driver.usage, driver.sampleMs);
        const startedAtMs = Date.now();
        const start = performance.now();
        const { rows: trials, ...action } = mixed
          ? await runMixedRound({ clients, fixture, baseUrl, round })
          : { rows: await Promise.all(clients.map((client, i) =>
            runTrial({ client, fixture, baseUrl, flow, id: `${flow}-${round}-${i}` }))) };
        const wallMs = performance.now() - start;
        // Wall-clock bounds for cutting the server's telemetry to this batch.
        const timing = { wallMs, startedAtMs, endedAtMs: Date.now(), ...action };
        const usage = await stop();
        const health = await driver.health?.();
        for (const [i, row] of trials.entries()) {
          Object.assign(row, { type: "trial", round, cold: round === 0, client: i, pssMiB: usage.pssMiB ?? undefined });
          rows.push(row);
          console.log(JSON.stringify(row));
        }
        batches.push({ round, ...timing });
        console.log(JSON.stringify({ type: "batch", round, flow, ...timing, ...usage, ...(health ? { health } : {}) }));
      }
    }
    const warm = rows.filter((row) => !row.cold);
    const windowOf = (list) => (list.length ? [list[0].startedAtMs, list.at(-1).endedAtMs] : null);
    const summary = {
      type: "summary", variant: opts.variant, cold: summarizeTrials(rows.filter((row) => row.cold)), warm: summarizeTrials(warm),
      windows: { cold: windowOf(batches.filter((b) => b.round === 0)), warm: windowOf(batches.filter((b) => b.round > 0)) },
      ...(mixed ? { mix: summarizeMix(warm, batches.filter((b) => b.round > 0)) } : {}),
      flows: Object.fromEntries((mixed ? [...new Set(MIX)] : opts.flows).map((flow) => {
        const own = warm.filter((row) => row.flow === flow);
        const median = (key) => latencyStats(own.map((row) => row.phases?.[key])).p50;
        return [flow, {
          ...summarizeTrials(own),
          unverified: own.filter((row) => row.unverified).length,
          verifyP50Ms: latencyStats(own.map((row) => row.verifyMs)).p50,
          phasesP50: Object.fromEntries(["rpc", "beforeMs", "actionMs", "waitMs", "ariaMs", "flagsMs", "formatMs", "flagReads"]
            .map((key) => [key, median(key)])),
        }];
      })),
      executor: driver.executorStats(),
    };
    console.log(JSON.stringify(summary));
    if (!summary.cold.proof || !summary.warm.proof) process.exitCode = 1;
  } finally {
    await Promise.allSettled(clients.map((client) => client.close()));
    await driver.close();
    server.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
