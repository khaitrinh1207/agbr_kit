// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";
import { CodeModeSession } from "../src/codemode/sdk.mjs";
import { FileStagingStore } from "../src/files.mjs";

const SKIP_REASON = "set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium ARIA flag tests";
const SECRET = "PRIVATE-VALUE-7f3a";

async function withPage(t, fn) {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip(SKIP_REASON);
    return;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-aria-flags-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const browser = await chromium.launch({ chromiumSandbox: true });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const session = { id: "s-flags", lastAction: null, activeStream: null, timezoneId: "", locale: "" };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  const controller = new AbortController();
  const call = (method, ...args) => cm.dispatch(method, args, { signal: controller.signal, screenshots: [] });
  const { page } = await cm.ensurePage();

  const probe = page.locator("html");
  const proto = Object.getPrototypeOf(probe);
  const { evaluate, ariaSnapshotJSON } = proto;
  const seen = { evaluations: 0, afterSnapshot: null, onEvaluate: null };
  proto.evaluate = function (...args) {
    seen.evaluations += 1;
    seen.onEvaluate?.();
    return evaluate.apply(this, args);
  };
  proto.ariaSnapshotJSON = async function (...args) {
    const tree = await ariaSnapshotJSON.apply(this, args);
    await seen.afterSnapshot?.();
    return tree;
  };
  try {
    await fn({ call, page, seen, controller });
  } finally {
    Object.assign(proto, { evaluate, ariaSnapshotJSON });
    await browser.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// Every control names its own expected flags, so a flag bound to the wrong ref is caught.
function input(name, attrs, want) {
  return `<input aria-label="${name} want:${want}" value="${SECRET}" ${attrs}>`;
}

const VARIANTS = [
  ["", "editable"],
  ["required", "editable+required"],
  ["readonly", "readonly"],
  ["required readonly", "readonly+required"],
  ['aria-readonly="true"', "readonly"],
  ["disabled", "disabled"],
];

function checkedLines(snapshot) {
  return [...snapshot.matchAll(/e\d+ textbox "([^"]*) want:([a-z+]*)"(.*)$/gm)].map(([, name, want, rest]) => ({
    name,
    want: want.split("+").filter(Boolean).sort(),
    got: [...rest.matchAll(/\[(editable|required|readonly|disabled)\]/g)].map((m) => m[1]).sort(),
  }));
}

test("flags_are_bound_to_ref", async (t) => {
  await withPage(t, async ({ call, page, seen }) => {
    for (const count of [1, 8, 32, 33]) {
      await page.setContent(Array.from({ length: count }, (_, i) => {
        const [attrs, want] = VARIANTS[i % 5];
        return input(`c${i}`, attrs, i < 32 ? want : "");
      }).join(""));
      seen.evaluations = 0;
      const snapshot = await call("snapshot", { interactive: true, collapse: false });
      const lines = checkedLines(snapshot);
      assert.equal(lines.length, count);
      for (const line of lines.slice(0, 32)) assert.deepEqual(line.got, line.want, `${count}: ${line.name}`);
      for (const line of lines.slice(32)) assert.ok(!line.got.includes("editable"), "only 32 controls are read");
      assert.equal(seen.evaluations, Math.min(count, 32), `${count} controls`);
      assert.ok(!snapshot.includes(SECRET));
    }
  });
});

test("flags follow refs into frames, open shadow roots and rich editors", async (t) => {
  await withPage(t, async ({ call, page }) => {
    await page.setContent(`${input("light", "", "editable")}<div id="host"></div>
      <iframe srcdoc='${input("framed", "required readonly", "readonly+required")}'></iframe>
      <div role="textbox" contenteditable="true" aria-label="rich want:editable"></div>
      ${input("disabled", "disabled", "disabled")}<select aria-label="choice want:"><option>${SECRET}</option></select>`);
    await page.locator("#host").evaluate((host, html) => { host.attachShadow({ mode: "open" }).innerHTML = html; },
      input("shadow", "readonly", "readonly"));
    await page.frameLocator("iframe").locator("input").waitFor();
    const snapshot = await call("snapshot", { interactive: true, collapse: false });
    const lines = checkedLines(snapshot);
    assert.deepEqual(lines.map((line) => line.name).sort(), ["disabled", "framed", "light", "rich", "shadow"]);
    for (const line of lines) assert.deepEqual(line.got, line.want, line.name);
    assert.match(snapshot, /combobox "choice want:"/);
    assert.ok(!snapshot.includes(SECRET));
  });
});

test("a node replaced after the tree was read never lends its flags to the old ref", async (t) => {
  await withPage(t, async ({ call, page, seen }) => {
    await page.setContent(input("city", "", "editable"));
    seen.afterSnapshot = () => page.evaluate(() => {
      document.querySelector("input").outerHTML = '<input aria-label="city want:editable" required readonly>';
    });
    const [line] = checkedLines(await call("snapshot", { interactive: true }));
    assert.deepEqual(line.got, [], "stale refs resolve to no element");
  });
});

test("find reads no flags and returns the same matches", async (t) => {
  await withPage(t, async ({ call, page, seen }) => {
    await page.setContent(Array.from({ length: 40 }, (_, i) => input(`c${i}`, "required", "editable+required")).join(""));
    seen.evaluations = 0;
    const found = await call("find", "c3", { role: "textbox", maxResults: 50 });
    assert.equal(seen.evaluations, 0, "find() never prints flags");
    assert.equal(found.total, 11);
    assert.deepEqual(Object.keys(found.matches[0]), ["ref", "role", "name", "path"]);
    assert.equal(found.matches[0].name, "c3 want:editable+required");
    await call("click", { ref: found.matches[0].ref });
    assert.ok(!JSON.stringify(found).includes(SECRET));
  });
});

test("cancelling during the flag reads fails the snapshot", async (t) => {
  await withPage(t, async ({ call, page, seen, controller }) => {
    await page.setContent(input("city", "", "editable"));
    seen.onEvaluate = () => controller.abort();
    await assert.rejects(call("snapshot", { interactive: true }), /abort/i);
  });
});
