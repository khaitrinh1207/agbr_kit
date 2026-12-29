#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// CONTRACT: experiment only, no SDK response uses it. A delta applies to exactly one base of one tab,
// document, scope and Takeover epoch; anything else must be answered with a full snapshot.
// Usage: node bench/diff-revision.mjs

import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadServerModule } from "./server-source.mjs";

const { DEFAULT_MAX_DIFF_LINES, diffElementStates, elementStateMap } = await loadServerModule("codemode/snapshot-tools.mjs");

const IDENTITY_KEYS = ["tabId", "documentId", "scope", "epoch"];
const RESYNC = Object.freeze({ resync: true });
const REBUILD_RUNS = 30;

const digest = (state) => createHash("sha256")
  .update(JSON.stringify([...IDENTITY_KEYS.map((key) => state[key]), state.entries]))
  .digest("hex").slice(0, 16);

export function createState({ tabId, documentId, scope, epoch, entries }) {
  const identity = { tabId, documentId, scope, epoch };
  for (const key of IDENTITY_KEYS) {
    if (identity[key] === undefined || identity[key] === "") throw new TypeError(`Missing ${key}`);
  }
  if (new Set(entries.map(([ref]) => ref)).size !== entries.length) throw new TypeError("Duplicate ref in snapshot");
  const state = { ...identity, entries: entries.map(([ref, line]) => [ref, line]) };
  return { ...state, revision: digest(state) };
}

// The order a receiver gets without help: kept refs in their old order, then new refs as listed.
function impliedOrder(previous, removed, upsert) {
  const gone = new Set(removed);
  const kept = previous.entries.map(([ref]) => ref).filter((ref) => !gone.has(ref));
  const known = new Set(kept);
  return [...kept, ...upsert.map(([ref]) => ref).filter((ref) => !known.has(ref))];
}

export function buildDelta(previous, current, expectedBase) {
  if (!previous || !current || previous.revision !== expectedBase) return RESYNC;
  if (IDENTITY_KEYS.some((key) => previous[key] !== current[key])) return RESYNC;
  const before = new Map(previous.entries);
  const after = new Map(current.entries);
  const removed = previous.entries.map(([ref]) => ref).filter((ref) => !after.has(ref));
  const upsert = current.entries.filter(([ref, line]) => before.get(ref) !== line);
  if (removed.length + upsert.length > DEFAULT_MAX_DIFF_LINES) return RESYNC;
  const order = current.entries.map(([ref]) => ref);
  const implied = impliedOrder(previous, removed, upsert);
  const needsOrder = order.some((ref, i) => implied[i] !== ref);
  return { base: previous.revision, revision: current.revision, removed, upsert, order: needsOrder ? order : null };
}

export function applyDelta(previous, delta) {
  if (!previous || delta.resync || delta.base !== previous.revision) return RESYNC;
  const lines = new Map(previous.entries);
  for (const ref of delta.removed) lines.delete(ref);
  for (const [ref, line] of delta.upsert) lines.set(ref, line);
  const order = delta.order ?? impliedOrder(previous, delta.removed, delta.upsert);
  if (order.length !== lines.size || !order.every((ref) => lines.has(ref))) return RESYNC;
  const state = { ...Object.fromEntries(IDENTITY_KEYS.map((key) => [key, previous[key]])),
    entries: order.map((ref) => [ref, lines.get(ref)]) };
  const revision = digest(state);
  return revision === delta.revision ? { ...state, revision } : RESYNC;
}

// ---------------------------------------------------------------- synthetic measurement

function pageEntries(rows) {
  const entry = (ref, role, name, flags = []) => ({ ref, role, name, flags, text: "" });
  const nav = Array.from({ length: 25 }, (_, i) => entry(`e${i + 1}`, "link", `Menu ${i}`));
  const body = Array.from({ length: rows }, (_, i) => [
    entry(`e${100 + i * 3}`, "button", `View ${i}`),
    entry(`e${101 + i * 3}`, "link", `Open ${i}`),
    entry(`e${102 + i * 3}`, "checkbox", `Select ${i}`),
  ]).flat();
  return [...elementStateMap([...nav, ...body])];
}

const changed = (entries, count) => entries.map(([ref, line], i) => [ref, i < count ? `${line} [pressed]` : line]);

const SCENARIOS = {
  unchanged: (entries) => ({ entries }),
  "one alert added": (entries) => ({ entries: [["e9000", 'e9000 alert: Đã lưu'], ...entries] }),
  "5 changed": (entries) => ({ entries: changed(entries, 5) }),
  "40 changed": (entries) => ({ entries: changed(entries, 40) }),
  "41 changed": (entries) => ({ entries: changed(entries, 41) }),
  "2 removed": (entries) => ({ entries: entries.slice(2) }),
  "rows re-sorted": (entries) => ({ entries: [...entries].reverse() }),
  "same URL reload": (entries) => ({ entries, documentId: "doc-2" }),
  "tab switched": (entries) => ({ entries, tabId: "t2" }),
  "after Takeover": (entries) => ({ entries, epoch: 1 }),
};

const bytes = (text) => Buffer.byteLength(text, "utf8");
const median = (values) => values.sort((a, b) => a - b)[Math.floor(values.length / 2)];
const header = (state) => `# snapshot tab=${state.tabId} revision=${state.revision}\n`;
const full = (state) => header(state) + state.entries.map(([, line]) => line).join("\n");

// What `observe: "diff"` returns today: no base, revision or order.
function currentDiff(previous, current) {
  const diff = diffElementStates(new Map(previous.entries), new Map(current.entries));
  return `# diff: +${diff.added} ~${diff.changed} -${diff.removed}\n${diff.lines.join("\n")}`;
}

function measure(rows) {
  const identity = { tabId: "t1", documentId: "doc-1", scope: "body", epoch: 0 };
  const base = createState({ ...identity, entries: pageEntries(rows) });
  return Object.entries(SCENARIOS).map(([name, mutate]) => {
    const after = createState({ ...identity, ...mutate(base.entries) });
    let delta;
    const buildMs = [];
    const rebuildMs = [];
    for (let i = 0; i < REBUILD_RUNS; i++) {
      let start = performance.now();
      delta = buildDelta(base, after, base.revision);
      buildMs.push(performance.now() - start);
      start = performance.now();
      const rebuilt = applyDelta(base, delta);
      rebuildMs.push(performance.now() - start);
      if (!delta.resync && rebuilt.revision !== after.revision) throw new Error(`${name}: rebuild differs`);
    }
    return {
      scenario: name,
      entries: base.entries.length,
      resync: Boolean(delta.resync),
      fullBytes: bytes(full(after)),
      currentDiffBytes: bytes(currentDiff(base, after)),
      versionedBytes: delta.resync ? bytes(JSON.stringify(delta) + "\n" + full(after)) : bytes(JSON.stringify(delta)),
      buildMs: Number(median(buildMs).toFixed(3)),
      rebuildMs: Number(median(rebuildMs).toFixed(3)),
    };
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const rows of [10, 400]) {
    const report = measure(rows);
    console.log(`rows=${rows}`);
    console.table(report);
    console.log(`resync ${report.filter((row) => row.resync).length}/${report.length} synthetic scenarios`);
  }
}
