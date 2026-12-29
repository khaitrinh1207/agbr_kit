// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { applyDelta, buildDelta, createState } from "../../bench/diff-revision.mjs";

const lines = (count) => Array.from({ length: count }, (_, i) => [`e${i + 1}`, `e${i + 1} button "Row ${i + 1}"`]);
const identity = { tabId: "t1", documentId: "doc-1", scope: "body", epoch: 0 };
const state = (entries, overrides = {}) => createState({ ...identity, ...overrides, entries });
const RESYNC = { resync: true };

test("apply_delta_or_resync", () => {
  const before = state(lines(5));
  const edits = {
    add: [...lines(5), ["e9", 'e9 alert: Đã lưu']],
    change: lines(5).map(([ref, line]) => [ref, ref === "e2" ? `${line} [disabled]` : line]),
    remove: lines(5).filter(([ref]) => ref !== "e3"),
    reorder: [...lines(5)].reverse(),
    insertFirst: [["e9", 'e9 link "New"'], ...lines(5)],
    everything: [["e7", 'e7 tab "T"'], ["e5", 'e5 button "Renamed"'], ["e1", 'e1 button "Row 1"']],
    empty: [],
    same: lines(5),
  };
  for (const [name, entries] of Object.entries(edits)) {
    const after = state(entries);
    const delta = buildDelta(before, after, before.revision);
    assert.equal(delta.base, before.revision, name);
    assert.equal(delta.revision, after.revision, name);
    assert.deepEqual(applyDelta(before, delta), after, name);
    assert.deepEqual(applyDelta(before, JSON.parse(JSON.stringify(delta))), after, `${name} over JSON`);
  }
  const unchanged = buildDelta(before, state(lines(5)), before.revision);
  assert.deepEqual([unchanged.upsert, unchanged.removed, unchanged.order], [[], [], null]);
  assert.equal(buildDelta(before, state([...lines(5), ["e9", "e9 alert"]]), before.revision).order, null,
    "appended elements need no order list");
});

test("a lost base, another tab, another document or a Takeover forces a full snapshot", () => {
  const before = state(lines(5));
  const after = state(lines(6));
  assert.deepEqual(buildDelta(before, after, "stale"), RESYNC);
  assert.deepEqual(buildDelta(before, after, undefined), RESYNC);
  assert.deepEqual(buildDelta(null, after, before.revision), RESYNC);
  assert.deepEqual(buildDelta(before, null, before.revision), RESYNC);
  for (const change of [{ tabId: "t2" }, { documentId: "doc-2" }, { scope: "form" }, { epoch: 1 }]) {
    assert.deepEqual(buildDelta(before, state(lines(5), change), before.revision), RESYNC, JSON.stringify(change));
  }

  const delta = buildDelta(before, after, before.revision);
  assert.deepEqual(applyDelta(state(lines(4)), delta), RESYNC, "a missed delta");
  assert.deepEqual(applyDelta(before, RESYNC), RESYNC);
  assert.deepEqual(applyDelta(before, { ...delta, upsert: [["e6", "tampered"]] }), RESYNC);
  assert.deepEqual(applyDelta(before, { ...delta, order: ["e1", "e404"] }), RESYNC);
});

test("more than 40 changes are never truncated into a delta", () => {
  const before = state(lines(50));
  const edit = (count) => state(lines(50).map(([ref, line], i) => [ref, i < count ? `${line} [pressed]` : line]));
  assert.equal(buildDelta(before, edit(40), before.revision).upsert.length, 40);
  assert.deepEqual(buildDelta(before, edit(41), before.revision), RESYNC);
  assert.deepEqual(buildDelta(before, state(lines(9)), before.revision), RESYNC, "41 removals");
});

test("states reject incomplete identity and duplicate refs", () => {
  assert.throws(() => createState({ ...identity, tabId: "", entries: [] }), /tabId/);
  assert.throws(() => createState({ ...identity, documentId: undefined, entries: [] }), /documentId/);
  assert.throws(() => createState({ ...identity, entries: [["e1", "a"], ["e1", "b"]] }), /duplicate/i);
});
