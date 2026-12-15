// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CodeModeSession } from "../src/codemode/sdk.mjs";
import { FileStagingStore } from "../src/files.mjs";

function makeFakePage(initialViewport) {
  const calls = [];
  let vp = initialViewport;
  return {
    calls,
    url: () => "about:blank",
    title: async () => "",
    on: () => {},
    isClosed: () => false,
    bringToFront: async () => {},
    viewportSize: () => vp,
    setViewportSize: async (size) => {
      calls.push(size);
      vp = size;
    },
  };
}

function makeHarness(contextViewport) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-vp-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const pages = [];
  const context = {
    pages: () => pages,
    newPage: async () => {
      const pg = makeFakePage(contextViewport);
      pages.push(pg);
      return pg;
    },
    on: () => {},
  };
  const session = {
    id: "s-vp",
    lastAction: null,
    activeStream: null,
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 10_000, screenshots: [] };
  return { cm, pages, execCtx, cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }) };
}

// Reproduces the "stuck at 1280x800" report: agents call setViewport({ width, height }) (Playwright's shape),
// which used to fall back silently to the 1280x800 default.
test("browser.setViewport accepts both (width, height) and { width, height }", async () => {
  const h = makeHarness({ width: 1280, height: 800 });
  try {
    const objForm = await h.cm.dispatch("setViewport", [{ width: 1600, height: 1000 }], h.execCtx);
    assert.deepEqual(objForm, { width: 1600, height: 1000 });
    assert.deepEqual(h.pages[0].viewportSize(), { width: 1600, height: 1000 });

    const posForm = await h.cm.dispatch("setViewport", [1366, 768], h.execCtx);
    assert.deepEqual(posForm, { width: 1366, height: 768 });

    await assert.rejects(
      () => h.cm.dispatch("setViewport", [{ w: 1600, h: 1000 }], h.execCtx),
      /setViewport/,
      "an unreadable size must fail loudly instead of resetting to 1280x800"
    );
    await assert.rejects(() => h.cm.dispatch("setViewport", ["wide"], h.execCtx), /setViewport/);
    for (const partial of [[1600], [{ width: 1600, height: null }], [{ width: "", height: "" }], [null, null]]) {
      await assert.rejects(
        () => h.cm.dispatch("setViewport", partial, h.execCtx),
        /setViewport/,
        `partial size ${JSON.stringify(partial)} must fail instead of defaulting`
      );
    }
    assert.deepEqual(h.pages[0].viewportSize(), { width: 1366, height: 768 }, "failed calls must not change the viewport");
  } finally {
    h.cleanup();
  }
});

test("browser.setViewport() with no arguments resets to the 1920x1080 default", async () => {
  const h = makeHarness({ width: 1600, height: 1000 });
  try {
    assert.deepEqual(await h.cm.dispatch("setViewport", [], h.execCtx), { width: 1920, height: 1080 });
  } finally {
    h.cleanup();
  }
});

// resetContext({ viewport }) builds a context with that viewport; the first page must keep it.
test("the first page keeps the context viewport instead of being forced to 1280x800", async () => {
  const h = makeHarness({ width: 1600, height: 1000 });
  try {
    await h.cm.dispatch("url", [], h.execCtx);
    assert.equal(h.pages.length, 1);
    assert.deepEqual(h.pages[0].calls, [], "must not override the context viewport");
    assert.deepEqual(h.pages[0].viewportSize(), { width: 1600, height: 1000 });
  } finally {
    h.cleanup();
  }
});

test("a context without a viewport still gets the 1920x1080 default", async () => {
  const h = makeHarness(null);
  try {
    await h.cm.dispatch("url", [], h.execCtx);
    assert.deepEqual(h.pages[0].calls, [{ width: 1920, height: 1080 }]);
  } finally {
    h.cleanup();
  }
});

test("newTab opens at the active tab's viewport", async () => {
  const h = makeHarness({ width: 1280, height: 800 });
  try {
    await h.cm.dispatch("setViewport", [1600, 1000], h.execCtx);
    await h.cm.dispatch("newTab", [], h.execCtx);
    assert.deepEqual(h.pages[1].viewportSize(), { width: 1600, height: 1000 });
  } finally {
    h.cleanup();
  }
});
