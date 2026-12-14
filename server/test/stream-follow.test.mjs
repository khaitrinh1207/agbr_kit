// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import EventEmitter from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CodeModeSession } from "../src/codemode/sdk.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { attachSessionStream } from "../src/stream.mjs";

const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

function makeClientWs() {
  const sentJson = [];
  const closeHandlers = [];
  let closed = false;
  return {
    sentJson,
    get closed() {
      return closed;
    },
    get bufferedAmount() {
      return 0;
    },
    sendJson(obj) {
      sentJson.push(obj);
      return true;
    },
    sendRawFrame() {
      return true;
    },
    close() {
      if (closed) return;
      closed = true;
      for (const fn of closeHandlers) fn("closed");
    },
    onText() {},
    onBinary() {},
    onClose(fn) {
      closeHandlers.push(fn);
    },
    onDrain() {},
  };
}

function makePage(url) {
  const p = new EventEmitter();
  p.url = () => url;
  p.isClosed = () => false;
  return p;
}

function makeCdpSession() {
  let detached = false;
  return {
    get detached() {
      return detached;
    },
    on() {},
    off() {},
    send: async (method) => (method === "Page.getNavigationHistory" ? { currentIndex: 0, entries: [] } : {}),
    detach: async () => {
      detached = true;
    },
  };
}

// Reproduces the Live View bug: the agent opens or switches tabs, the tab strip updates, but the screen keeps
// streaming the old tab until the viewer remounts the tile.
test("attachSessionStream.followPage moves the screencast to the tab the agent made active", async () => {
  const tab0 = makePage("https://tab0.example/");
  const tab1 = makePage("https://tab1.example/");
  const pages = [tab0];
  const context = new EventEmitter();
  context.pages = () => pages;
  const cdpByPage = new Map();
  context.newCDPSession = async (page) => {
    const s = makeCdpSession();
    cdpByPage.set(page, s);
    return s;
  };

  let takeoverHeld = false;
  const ws = makeClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "viewer-follow",
    initialPageIndex: 0,
    isTakeoverHeld: () => takeoverHeld,
    initialFrameFallbackMs: 5000,
  });
  try {
    await tick();
    assert.equal(handle.activePageIndex, 0);

    // Agent opens a second tab: Playwright emits context "page", then the SDK marks it active.
    pages.push(tab1);
    context.emit("page", tab1);
    assert.equal(typeof handle.followPage, "function", "stream must expose followPage for the SDK");
    await handle.followPage(1);
    await tick();
    assert.equal(handle.activePageIndex, 1, "screen must follow the agent's active tab");
    assert.equal(cdpByPage.get(tab0).detached, true, "old tab CDP session must be released");
    const lastReady = ws.sentJson.filter((m) => m.type === "ready").at(-1);
    assert.equal(lastReady.pageIndex, 1, "viewer must be told the new active tab");

    // Following the tab that is already on screen is a no-op.
    const readyCount = ws.sentJson.filter((m) => m.type === "ready").length;
    await handle.followPage(1);
    await tick();
    assert.equal(ws.sentJson.filter((m) => m.type === "ready").length, readyCount);

    // While a human holds Takeover, the human owns tab selection.
    takeoverHeld = true;
    await handle.followPage(0);
    await tick();
    assert.equal(handle.activePageIndex, 1, "must not switch tabs under a human in Takeover");
  } finally {
    ws.close();
    await tick();
  }
});

// newTab() then an immediate switchTab(0): the second follow must win even though the first attach
// has not finished yet (activePage still points at tab0 while the tab1 attach is in flight).
test("attachSessionStream.followPage lets the latest agent tab win over an in-flight switch", async () => {
  const tab0 = makePage("https://tab0.example/");
  const tab1 = makePage("https://tab1.example/");
  const pages = [tab0];
  const context = new EventEmitter();
  context.pages = () => pages;
  let slowNext = false;
  context.newCDPSession = async () => {
    if (slowNext) {
      slowNext = false;
      await tick(40);
    }
    return makeCdpSession();
  };
  const ws = makeClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "viewer-race",
    initialPageIndex: 0,
    isTakeoverHeld: () => false,
    initialFrameFallbackMs: 5000,
  });
  try {
    await tick();
    pages.push(tab1);
    slowNext = true;
    const toTab1 = handle.followPage(1);
    const toTab0 = handle.followPage(0);
    await Promise.all([toTab1, toTab0]);
    await tick(60);
    assert.equal(handle.activePageIndex, 0, "the screen must end on the agent's latest tab");
    assert.equal(handle.getActivePage(), tab0);
  } finally {
    ws.close();
    await tick();
  }
});

test("CodeModeSession newTab/switchTab/closeTab tell the open Live View stream which tab is active", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-follow-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const makeFakePage = (url) => {
    const pg = {
      url: () => url,
      title: async () => url,
      bringToFront: async () => {},
      setViewportSize: async () => {},
      on: () => {},
      isClosed: () => closedPages.has(pg),
      close: async () => {
        closedPages.add(pg);
      },
    };
    return pg;
  };
  const closedPages = new Set();
  const all = [makeFakePage("https://example.com/a")];
  const mockContext = {
    pages: () => all.filter((p) => !closedPages.has(p)),
    newPage: async () => {
      const pg = makeFakePage(`https://example.com/${all.length}`);
      all.push(pg);
      return pg;
    },
    on: () => {},
  };
  const followed = [];
  const session = {
    id: "s-follow",
    lastAction: null,
    activeStream: { followPage: async (idx) => followed.push(idx) },
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 10_000, screenshots: [] };
  try {
    const cm = new CodeModeSession({ session, ensureContext: async () => mockContext, files });
    await cm.dispatch("newTab", [], execCtx);
    assert.deepEqual(followed, [1], "newTab must move the stream to the new tab");
    await cm.dispatch("switchTab", [0], execCtx);
    assert.deepEqual(followed, [1, 0], "switchTab must move the stream");
    await cm.dispatch("closeTab", [0], execCtx);
    assert.deepEqual(followed, [1, 0, 0], "closeTab must re-point the stream at the remaining active tab");

    // No stream open (nobody watching): nothing to notify, and no crash.
    session.activeStream = null;
    await cm.dispatch("newTab", [], execCtx);
    assert.equal(session.activePageIndex, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
