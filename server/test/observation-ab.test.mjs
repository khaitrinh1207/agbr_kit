// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  collectMessage,
  createFlowFixture,
  flowPlan,
  mixFlow,
  parseArgs,
  processTreeUsage,
  runMixedRound,
  scopedFormProof,
  startSampler,
  summarizeAgents,
  summarizeTrials,
  utf8Bytes,
  verifyProof,
} from "../../bench/observation-ab.mjs";

const trial = (ms, extra = {}) => ({ ms, ok: true, bytesIn: 10, bytesOut: 2, pssMiB: 100, ...extra });
const twenty = () => Array.from({ length: 20 }, (_, i) => trial(20 - i));

test("nearest_rank_and_failed_proof", () => {
  const summary = summarizeTrials(twenty());
  assert.deepEqual(summary, {
    n: 20, failures: 0, p50Ms: 10, p95Ms: 19, bytesIn: 200, bytesOut: 40, peakPssMiB: 100, proof: true,
  });

  const wrong = twenty();
  wrong[3].ok = false;
  const failed = summarizeTrials(wrong);
  assert.equal(failed.proof, false);
  assert.equal(failed.failures, 1);
  assert.equal(failed.n, 20, "a failed trial stays in the sample");
  assert.equal(failed.p95Ms, 19);

  for (const missing of ["pssMiB", "bytesIn", "bytesOut", "ms"]) {
    const rows = twenty();
    delete rows[7][missing];
    const out = summarizeTrials(rows);
    assert.equal(out.proof, false, `missing ${missing} must fail the report`);
    assert.equal(out.failures, 1, missing);
  }
  assert.equal(summarizeTrials([trial(1), trial(2, { pssMiB: undefined })]).peakPssMiB, null);
  assert.deepEqual(summarizeTrials([]), {
    n: 0, failures: 0, p50Ms: null, p95Ms: null, bytesIn: 0, bytesOut: 0, peakPssMiB: null, proof: false,
  });
});

test("Vietnamese text is measured in UTF-8 bytes, not characters", () => {
  assert.equal(utf8Bytes("Hà Nội"), 9);
  assert.equal(utf8Bytes({ a: "ộ" }), Buffer.byteLength('{"a":"ộ"}'));
  assert.equal(utf8Bytes(undefined), 0);
  const totals = { bytesIn: 0, bytesOut: 0 };
  collectMessage(totals, "Đã lưu", "ố");
  assert.deepEqual(totals, { bytesOut: utf8Bytes("Đã lưu"), bytesIn: 3 });
});

test("process tree usage counts every descendant once and reports unreadable processes", (t) => {
  const proc = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-proc-"));
  t.after(() => fs.rmSync(proc, { recursive: true, force: true }));
  const add = (pid, ppid, pssKb, ticks = 0) => {
    const dir = path.join(proc, String(pid));
    fs.mkdirSync(dir);
    // Field 2 may contain spaces and parentheses; utime and stime are fields 14 and 15.
    fs.writeFileSync(path.join(dir, "stat"), `${pid} (a) b) S ${ppid} 0 0 0 0 0 0 0 0 0 ${ticks} ${ticks} 0 0`);
    if (pssKb !== null) fs.writeFileSync(path.join(dir, "smaps_rollup"), `Rss: 999 kB\nPss:  ${pssKb} kB\n`);
  };
  add(10, 1, 1024, 5);
  add(11, 10, 2048, 1);
  add(12, 11, 1024);
  add(99, 1, 9999);
  assert.deepEqual(processTreeUsage([10, 11], proc), { pssKiB: 4096, cpuTicks: 12, processes: 3, unreadable: 0 });
  add(13, 12, null);
  assert.equal(processTreeUsage([10], proc).unreadable, 1);
});

test("boundary sampling reads an asynchronous source only before and after a batch", async () => {
  let reads = 0;
  const read = async () => {
    reads += 1;
    await new Promise((resolve) => setTimeout(resolve, 20));
    return { pssKiB: 1024 * reads, cpuTicks: 10 * reads, unreadable: 0, cgroupBytes: null, shmBytes: null };
  };
  const stop = await startSampler(read, 0);
  let usage;
  try {
    await new Promise((resolve) => setTimeout(resolve, 450));
    assert.equal(reads, 1, "nothing may sample while the timed actions run");
  } finally {
    usage = await stop();
  }
  assert.equal(reads, 2);
  assert.deepEqual([usage.pssMiB, usage.cpuTicks, usage.sampling], [2, 10, "batch-boundaries"]);
  const none = await (await startSampler(async () => null, 0))();
  assert.deepEqual([none.pssMiB, none.cpuTicks], [null, null]);
});

test("the fixture proof rejects each wrong outcome", () => {
  const expected = { posts: 1, values: { f0: "Hà Nội" }, path: "/t/1", url: "http://x/t/1", popups: 0, state: "saved", cards: 300 };
  assert.deepEqual(verifyProof(expected, { ...expected }), []);
  for (const [key, value] of Object.entries({
    posts: 2, values: { f0: "Ha Noi" }, path: "/t/2", url: "http://x/other", popups: 1, state: "idle", cards: 299,
  })) {
    assert.deepEqual(verifyProof(expected, { ...expected, [key]: value }), [key]);
  }
  assert.deepEqual(verifyProof({ posts: 1 }, {}), ["posts"]);
});

// CI mounts the benchmarks at /bench and the server at /app.
const serverDir = fileURLToPath(new URL("../", import.meta.url));
const script = fileURLToPath(new URL("../../bench/observation-ab.mjs", import.meta.url));
const candidateArgs = [script, "--server-dir", serverDir, "--variant", "candidate"];

test("every flow is proved end to end against this source tree", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" || !fs.existsSync("/proc/self/smaps_rollup")) {
    t.skip("needs AGBR_RUN_CHROMIUM_TESTS=1 and Linux /proc");
    return;
  }
  const { stdout } = await promisify(execFile)(process.execPath, [...candidateArgs, "--rounds", "1"],
    { timeout: 120_000 });
  const rows = stdout.trim().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(rows.filter((row) => row.type === "trial" && !row.ok).map((row) => `${row.flow}: ${row.failed}`), []);
  assert.equal(rows.at(-1).warm.proof, true);
  assert.ok(!stdout.includes("Field 0"), "reports carry no page content");
});

test("mixed8_rotates_and_counts_failures", () => {
  const firstRound = Array.from({ length: 8 }, (_, client) => mixFlow(client, 0));
  assert.deepEqual(firstRound, ["search", "search", "find-form", "find-form", "delay200", "delay600", "fill8", "scoped-form"]);
  assert.equal(mixFlow(7, 1), "search");
  for (let client = 0; client < 8; client++) {
    const warm = Array.from({ length: 32 }, (_, i) => mixFlow(client, i + 1));
    assert.deepEqual(warm.slice(0, 8).sort(), [...firstRound].sort(), "eight rounds visit every slot");
    assert.equal(warm.filter((flow) => flow === "fill8").length, 4);
    assert.equal(warm.filter((flow) => flow === "search").length, 8);
  }

  const row = (client, flow, ms, failed) => ({ client, flow, ms, ok: !failed, ...(failed ? { failed: [failed] } : {}) });
  const byAgent = summarizeAgents([
    row(1, "search", 30), row(0, "search", 10), row(0, "fill8", 500, "action:timeout"), row(0, "search", 20),
  ]);
  assert.equal(byAgent[0]?.failed, 1);
  assert.deepEqual(byAgent[0], {
    client: 0, n: 3, ok: 2, failed: 1, timeouts: 1, p50Ms: 20, p95Ms: 500, p99Ms: 500,
    flows: {
      search: { n: 2, ok: 2, failed: 0, timeouts: 0, p50Ms: 10, p95Ms: 20, p99Ms: 20 },
      fill8: { n: 1, ok: 0, failed: 1, timeouts: 1, p50Ms: 500, p95Ms: 500, p99Ms: 500 },
    },
  });
  assert.equal(byAgent[1].client, 1);
});

/** Stands in for eight MCP clients: records the order of setup, action and readback. */
function fakeClients(order, failing = {}) {
  return Array.from({ length: 8 }, (_, index) => ({
    async run(code) {
      const step = code.startsWith("await browser.goto") ? "setup" : code.includes("browser.eval") ? "verify" : "action";
      await new Promise((resolve) => setTimeout(resolve, step === "verify" ? 0 : (8 - index) * 5));
      order.push(step);
      if (failing[step] === index) throw new Error("boom");
      return { result: step === "verify" ? { url: "", state: "idle", cards: 0 } : "x", bytesIn: 1, bytesOut: 1 };
    },
  }));
}

test("a mixed round times actions only after every client is ready, and verifies after every action", async () => {
  const run = async (failing) => {
    const order = [];
    const batch = await runMixedRound({
      clients: fakeClients(order, failing), fixture: createFlowFixture(), baseUrl: "http://fixture.invalid", round: 1,
    });
    return { order, batch };
  };
  const phases = (step) => Array(8).fill(step);

  const clean = await run({});
  assert.deepEqual(clean.order, [...phases("setup"), ...phases("action"), ...phases("verify")]);
  assert.deepEqual(clean.batch.rows.map((row) => row.flow), Array.from({ length: 8 }, (_, i) => mixFlow(i, 1)));
  assert.ok(clean.batch.actionWallMs >= 35, "the slowest action bounds the action window");
  assert.ok(clean.batch.actionEndedAtMs >= clean.batch.actionStartedAtMs);

  const failedSetup = await run({ setup: 7 });
  assert.deepEqual(failedSetup.order, phases("setup"), "no action runs when a client cannot prepare");
  assert.equal(failedSetup.batch.rows[7].failed[0], "setup:error");
  assert.deepEqual(failedSetup.batch.rows.slice(0, 7).map((row) => row.failed[0]), Array(7).fill("barrier:error"));
  assert.equal(failedSetup.batch.actionWallMs, null);

  const failedAction = await run({ action: 7 });
  assert.equal(failedAction.batch.rows[7].failed[0], "action:error");
  assert.equal(failedAction.order.filter((step) => step === "verify").length, 7);
});

test("scoped_form_proof", () => {
  const field = (i) => `e# textbox "Field ${i}"${i % 2 ? " [required]" : ""} [editable]`;
  const fields = Array.from({ length: 8 }, (_, i) => field(i));
  const summary = "… +24 more (raise maxItems or use find())";
  const { ok, visible, required } = scopedFormProof([...fields, summary].join("\n"));
  assert.equal(visible, 8);
  assert.equal(required, 4);
  assert.equal(ok, true);

  const wrong = {
    "a missing required flag": [...fields.with(1, 'e# textbox "Field 1" [editable]'), summary],
    "a missing editable flag": [...fields.with(0, 'e# textbox "Field 0"'), summary],
    "an extra flag": [...fields.with(0, `${field(0)} [disabled]`), summary],
    "a wrong field": [...fields.with(2, field(10)), summary],
    "a wrong order": [...fields.with(0, field(2)).with(2, field(0)), summary],
    "a ninth field": [...fields, field(8), summary],
    "no summary": fields,
    "a wrong count": [...fields, "… +23 more (raise maxItems or use find())"],
  };
  for (const [name, lines] of Object.entries(wrong)) assert.equal(scopedFormProof(lines.join("\n")).ok, false, name);
});

test("scoped-form proof holds on a reused tab whose refs carry a frame prefix", async () => {
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
  const guest = new AsyncFunction("browser", flowPlan("scoped-form", "case", "http://fixture.invalid/t/case").code);
  const summary = "… +24 more (raise maxItems or use find())";
  const output = (prefix, extra = "") => guest({
    snapshot: async () => [...Array.from({ length: 8 }, (_, i) =>
      `${prefix}e${3 + 2 * i} textbox "Field ${i}"${i % 2 ? " [required]" : ""} [editable]${i ? "" : extra}`), summary].join("\n"),
  });
  const results = await Promise.all(["", "f1", "f12"].map((prefix) => output(prefix)));
  for (const result of results) assert.equal(scopedFormProof(result).ok, true, result);
  assert.equal(new Set(results).size, 1, "the output hash does not depend on how often the tab navigated");
  for (const prefix of ["x1", "f", "e1"]) assert.equal(scopedFormProof(await output(prefix)).ok, false, prefix);
  assert.equal(scopedFormProof(await output("f1", " [disabled]")).ok, false);
});

test("mixed8 and scoped-form are opt-in flows", () => {
  const base = ["--variant", "baseline"];
  assert.deepEqual(parseArgs(base).flows, [
    "search", "fill1", "fill8", "fill32", "click-sync", "delay60", "delay200", "delay600", "popup", "error", "load400",
    "read-form", "find-form",
  ]);
  assert.doesNotThrow(() => parseArgs([...base, "--flows", "scoped-form"]));
  assert.doesNotThrow(() => parseArgs([...base, "--flows", "scoped-form", "--clients", "16"]));
  assert.doesNotThrow(() => parseArgs([...base, "--flows", "mixed8", "--clients", "8"]));
  for (const clients of ["1", "7", "16"]) {
    assert.throws(() => parseArgs([...base, "--flows", "mixed8", "--clients", clients]), /8 clients/, clients);
  }
  assert.throws(() => parseArgs([...base, "--flows", "mixed8,search", "--clients", "8"]), /on its own/);
});

test("scoped-form and mixed8 are proved end to end against this source tree", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" || !fs.existsSync("/proc/self/smaps_rollup")) {
    t.skip("needs AGBR_RUN_CHROMIUM_TESTS=1 and Linux /proc");
    return;
  }
  const bench = async (...args) => {
    const { stdout, stderr } = await promisify(execFile)(process.execPath, [...candidateArgs, ...args],
      { timeout: 180_000, env: { ...process.env, AGBR_BENCH_DEBUG: "1" } });
    assert.ok(stdout.trim(), stderr);
    assert.ok(!stdout.includes("Field 0"), "reports carry no page content");
    const rows = stdout.trim().split("\n").map((line) => JSON.parse(line));
    assert.deepEqual(rows.filter((row) => row.type === "trial" && !row.ok).map((row) => `${row.flow}: ${row.failed}`), [], stderr);
    return rows;
  };

  const scoped = await bench("--flows", "scoped-form", "--rounds", "1");
  assert.equal(scoped.at(-1).warm.proof, true);
  assert.equal(scoped.at(-1).mix, undefined);

  const mixed = await bench("--flows", "mixed8", "--clients", "8", "--rounds", "2");
  const summary = mixed.at(-1);
  assert.equal(summary.warm.n, 16);
  assert.equal(summary.warm.proof, true);
  assert.deepEqual(summary.mix.agents.map((agent) => [agent.client, agent.n, agent.ok]),
    Array.from({ length: 8 }, (_, i) => [i, 2, 2]));
  assert.equal(summary.mix.slowestAgentP95Ms, Math.max(...summary.mix.agents.map((agent) => agent.p95Ms)));
  assert.equal(summary.mix.correct, 16);
  assert.ok(summary.mix.correctPerMin > 0);
  assert.equal(summary.mix.flows.search.n, summary.flows.search.n);
  assert.ok(Number.isFinite(summary.mix.flows.search.p99Ms));
  const batches = mixed.filter((row) => row.type === "batch");
  assert.ok(batches.every((row) => row.endedAtMs >= row.actionEndedAtMs && row.actionStartedAtMs >= row.startedAtMs));
  assert.deepEqual(summary.windows.warm, [batches[1].startedAtMs, batches.at(-1).endedAtMs]);
});

test("command line accepts only known variants and positive counts", () => {
  const opts = parseArgs(["--clients", "4", "--rounds", "3", "--variant", "candidate"]);
  assert.equal(opts.clients, 4);
  assert.equal(opts.rounds, 3);
  assert.equal(opts.variant, "candidate");
  assert.equal(opts.transport, "sdk");
  assert.throws(() => parseArgs(["--variant", "new"]), /variant/);
  assert.throws(() => parseArgs(["--variant", "baseline", "--clients", "0"]), /clients/);
  assert.throws(() => parseArgs(["--variant", "baseline", "--rounds", "x"]), /rounds/);
  assert.throws(() => parseArgs(["--variant", "baseline", "--transport", "ftp"]), /transport/);
  assert.throws(() => parseArgs(["--variant", "baseline", "--bogus"]), /bogus/);
  assert.throws(() => parseArgs(["--variant", "baseline", "--flows", "nope"]), /flow/);
});
