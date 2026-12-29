// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Growth inside an already admitted session must be admitted before anything is allocated.
import assert from "node:assert/strict";
import EventEmitter from "node:events";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { CodeModeSession } from "../src/codemode/sdk.mjs";
import { ERROR_CODES, LAYERS, StructuredError, sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { createBrowserServer } from "../src/index.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { attachSessionStream } from "../src/stream.mjs";

const REFUSED = ERROR_CODES.MEMORY_LIMIT_REACHED;
const full = () => new StructuredError({
  layer: LAYERS.ADMISSION, code: REFUSED, message: "Container memory budget is full", httpStatus: 503,
});
const tick = (ms = 30) => new Promise((resolve) => setTimeout(resolve, ms));

// Contract with the core: success calls release(true), failure calls release() with no argument.
const KEPT = [[true]];
const RETURNED = [[]];

// Stands in for both admission.reserveGrowth() and session.reserveGrowth().
function gate() {
  const state = { deny: false, calls: [] };
  const grant = (call) => {
    if (state.deny) throw full();
    call.released = [];
    state.calls.push(call);
    return (...args) => call.released.push(args);
  };
  return {
    state,
    admission: ({ owner, startup, kind }) => grant({ kind, startup, owner }),
    session: (kind, initial) => grant({ kind, initial }),
  };
}

function fakeBrowser(pageCount = 1) {
  const pages = [];
  const counts = { newPage: 0, goto: 0, reload: 0, back: 0, forward: 0, previewContext: 0, traceStop: 0 };
  const behaviour = { goto: async () => {} };
  const make = () => {
    let url = "about:blank";
    const locator = {
      first: () => locator,
      innerText: async () => "body text",
      evaluate: async () => [{ text: "Docs", url: "https://example.test/docs", section: "" }],
    };
    const page = {
      url: () => url,
      title: async () => "t",
      isClosed: () => !pages.includes(page),
      on() {},
      off() {},
      viewportSize: () => ({ width: 800, height: 600 }),
      setViewportSize: async () => {},
      goto: async (next) => { counts.goto += 1; await behaviour.goto(next); url = next; return null; },
      reload: async () => { counts.reload += 1; return null; },
      goBack: async () => { counts.back += 1; },
      goForward: async () => { counts.forward += 1; },
      evaluate: async () => null,
      frames: () => [],
      locator: () => locator,
      bringToFront: async () => {},
      close: async () => { pages.splice(pages.indexOf(page), 1); },
    };
    pages.push(page);
    return page;
  };
  for (let i = 0; i < pageCount; i += 1) make();
  const context = {
    on() {},
    off() {},
    pages: () => pages.slice(),
    newPage: async () => { counts.newPage += 1; return make(); },
    browser: () => ({ newContext: async () => { counts.previewContext += 1; throw new Error("preview renderer failed"); } }),
    tracing: { start: async () => {}, stop: async () => { counts.traceStop += 1; } },
  };
  return { context, pages, counts, behaviour, make };
}

function codeSession(pageCount, options = {}) {
  const browser = fakeBrowser(pageCount);
  const budget = gate();
  const session = { id: "guard", context: browser.context, reserveGrowth: budget.session };
  const files = { readPreview: async () => ({ kind: "image" }) };
  const codeMode = new CodeModeSession({ session, ensureContext: async () => browser.context, files, ...options });
  const run = (method, ...args) => codeMode.dispatch(method, args,
    { signal: new AbortController().signal, attachedImages: [], reservedImages: 0, actions: [] });
  return { ...browser, budget, session, codeMode, run };
}

const refused = (promise) => assert.rejects(promise, (err) => err.code === REFUSED && err.httpStatus === 503);

test("reject_before_allocate: a full budget blocks the implicit first page, navigations and new tabs", async () => {
  const empty = codeSession(0);
  empty.budget.state.deny = true;
  await refused(empty.run("url"));
  await refused(empty.run("goto", "https://example.test/"));
  assert.equal(empty.counts.newPage, 0);
  assert.equal(empty.counts.goto, 0);

  const open = codeSession(1);
  open.budget.state.deny = true;
  await refused(open.run("goto", "https://example.test/"));
  await refused(open.run("openLink", "docs"));
  await refused(open.run("newTab", "https://example.test/"));
  await refused(open.run("reload"));
  await refused(open.run("back"));
  await refused(open.run("forward"));
  assert.deepEqual(
    [open.counts.goto, open.counts.newPage, open.counts.reload, open.counts.back, open.counts.forward],
    [0, 0, 0, 0, 0]
  );
});

test("one allocation takes one reservation, shared by the implicit page and its navigation", async () => {
  const s = codeSession(0);
  await s.run("goto", "https://example.test/");
  assert.equal(s.counts.newPage, 1);
  assert.deepEqual(s.budget.state.calls, [{ kind: "navigation", initial: true, released: KEPT }]);

  s.budget.state.calls.length = 0;
  await s.run("newTab", "https://example.test/two");
  assert.deepEqual(s.budget.state.calls, [{ kind: "tab", initial: false, released: KEPT }]);

  s.budget.state.calls.length = 0;
  await s.run("openLink", "docs");
  assert.deepEqual(s.budget.state.calls, [{ kind: "navigation", initial: false, released: KEPT }]);

  const implicit = codeSession(0);
  await implicit.run("url");
  assert.deepEqual(implicit.budget.state.calls, [{ kind: "tab", initial: true, released: KEPT }]);

  // openLink reads the page first, so its implicit page is a tab and the load is a navigation.
  const link = codeSession(0);
  await link.run("openLink", "docs");
  assert.equal(link.counts.newPage, 1);
  assert.deepEqual(link.budget.state.calls, [
    { kind: "tab", initial: true, released: KEPT },
    { kind: "navigation", initial: true, released: KEPT },
  ]);
});

test("newTab on a session without tabs opens one tab, never a blank one as well", async () => {
  const s = codeSession(0);
  const tab = await s.run("newTab", "https://example.test/");
  assert.deepEqual([s.counts.newPage, s.pages.length, tab.index], [1, 1, 0]);
  assert.deepEqual(s.budget.state.calls, [{ kind: "tab", initial: true, released: KEPT }]);

  const none = codeSession(0);
  none.budget.state.deny = true;
  await refused(none.run("newTab"));
  assert.deepEqual([none.counts.newPage, none.pages.length], [0, 0]);
});

test("a load which ends on a blocking challenge is not a success", async () => {
  const s = codeSession(1);
  let url = "about:blank";
  s.pages[0].url = () => url;
  s.behaviour.goto = async () => {
    url = "https://example.test/?__cf_chl_tk=1";
    throw Object.assign(new Error("Timeout 500ms exceeded"), { name: "TimeoutError" });
  };
  const out = await s.run("goto", "https://example.test/", { timeout: 500 });
  assert.equal(out.timedOut, true);
  assert.deepEqual(s.budget.state.calls.map((c) => c.released), [RETURNED]);
});

test("a failed navigation or tab returns its reservation without retrying", async () => {
  const s = codeSession(1);
  s.behaviour.goto = async () => { throw new Error("net::ERR_CONNECTION_REFUSED"); };
  await assert.rejects(s.run("goto", "https://example.test/"), /ERR_CONNECTION_REFUSED/);
  await assert.rejects(s.run("newTab", "https://example.test/"), /ERR_CONNECTION_REFUSED/);
  assert.deepEqual(s.budget.state.calls.map((c) => [c.kind, c.released]), [["navigation", RETURNED], ["tab", RETURNED]]);
  assert.equal(s.counts.goto, 2);
});

test("close_under_pressure: closing and reading existing tabs never asks for headroom", async () => {
  const s = codeSession(2);
  s.budget.state.deny = true;
  await s.run("url");
  await s.run("text");
  assert.equal((await s.run("tabs")).length, 2);
  assert.deepEqual(await s.run("closeTab", 1), { remaining: 1 });
  assert.deepEqual(s.budget.state.calls, []);
});

test("a preview renderer is admitted before it is created and returns headroom when it fails", async () => {
  const s = codeSession(1);
  s.codeMode.savedDownloads.push({ name: "shot.png", sizeBytes: 10, remotePath: "/nowhere" });
  s.budget.state.deny = true;
  await refused(s.run("previewFile", "shot.png"));
  assert.equal(s.counts.previewContext, 0);

  s.budget.state.deny = false;
  await assert.rejects(s.run("previewFile", "shot.png"), /preview renderer failed/);
  assert.deepEqual(s.budget.state.calls, [{ kind: "preview", initial: false, released: RETURNED }]);
});

test("a refused context reset keeps the running trace", async () => {
  let admit = false;
  const s = codeSession(1, {
    resetContext: async ({ flushDownloads }) => {
      if (!admit) throw full();
      await flushDownloads();
      return { ok: true, reset: true };
    },
  });
  await s.run("startTracing");
  await refused(s.run("resetContext", {}));
  assert.equal(s.counts.traceStop, 0);
  admit = true;
  await s.run("resetContext", {});
  assert.equal(s.counts.traceStop, 1);
});

async function host(t, { toolMode = "code", handler = null, ...hostOptions } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-guard-"));
  const files = new FileStagingStore({ baseDir: dir, readFreeMiB: () => 4096 });
  const budget = gate();
  const slot = { deny: false };
  const admission = {
    acquireSlot: async () => {
      if (slot.deny) throw full();
      const release = () => {};
      release.finishStartup = () => {};
      return release;
    },
    reserveGrowth: budget.admission,
    snapshot: () => ({ queuedSessions: 0, memoryWorkingSetPct: 0, shmPct: 0, effectiveMemoryPct: 0 }),
    close() {},
  };
  const contexts = [];
  const pool = {
    failNext: false,
    acquireContext: async () => {
      if (pool.failNext) { pool.failNext = false; throw new Error("worker launch failed"); }
      const browser = fakeBrowser(0);
      browser.released = 0;
      contexts.push(browser);
      return { context: browser.context, release: async () => { browser.released += 1; } };
    },
    close: async () => {},
    stats: () => ({ warm: 0, active: 0, total: 0 }),
  };
  // Like @playwright/mcp: tools open the first tab themselves and report failures as tool results.
  const ran = [];
  const createConnection = async (_config, contextGetter) => {
    const server = new Server({ name: "classic-fixture", version: "1" }, { capabilities: { tools: {} } });
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;
      try {
        const context = await contextGetter();
        if (context.pages().length === 0 && name !== "browser_close") await context.newPage();
        ran.push(args?.action ? `${name}:${args.action}` : name);
        return await handler?.(name) ?? { content: [{ type: "text", text: "ok" }] };
      } catch (err) {
        if (handler) throw err;
        return { isError: true, content: [{ type: "text", text: `### Error\n${err}` }] };
      }
    });
    return server;
  };
  const mcpHost = new McpHost({ admission, pool, files, toolMode, ...hostOptions,
    ...(toolMode === "classic" ? { createConnection } : {}) });
  const server = http.createServer((req, res) => {
    mcpHost.handleMcpPost(req, res).catch((err) => sendStructuredError(res, err));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await mcpHost.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  let sid, id = 0;
  const post = async (method, params) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c", "X-AGBR-Tunnel-Id": "t",
        ...(sid ? { "Mcp-Session-Id": sid } : {}) },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    });
    sid ??= res.headers.get("mcp-session-id");
    const text = await res.text();
    return text ? JSON.parse(text) : {};
  };
  await post("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "g", version: "1" } });
  const call = async (name, args = {}) => (await post("tools/call", { name, arguments: args })).result;
  const execute = async (code, extra = {}) =>
    JSON.parse((await call("browser_execute", { code, ...extra })).content[0].text);
  return { mcpHost, session: mcpHost.sessions.get(sid), budget, slot, pool, contexts, ran, call, execute };
}

test("the startup reservation is offered for the first page only, not for later tabs", async (t) => {
  const h = await host(t);
  await h.execute("return await browser.url()");
  await h.execute("return await browser.newTab()");
  const [first, second] = h.budget.state.calls;
  assert.equal(typeof h.session.releaseSlot, "function");
  assert.equal(first.startup, h.session.releaseSlot);
  assert.equal(second.startup, undefined);
  assert.equal(h.budget.state.calls.length, 2);
  // Every reservation names its session, so the core can drop it when the session ends.
  assert.equal(first.owner, h.session.releaseSlot);
  assert.equal(second.owner, h.session.releaseSlot);
});

test("a refused reset keeps the old context and typed errors cross the sandbox", async (t) => {
  const h = await host(t);
  await h.execute("return await browser.url()");
  let suspended = 0;
  h.session.activeStream = { suspendForContextReset: async () => { suspended += 1; }, cleanup() {} };
  h.budget.state.deny = true;

  assert.equal((await h.execute("return await browser.resetContext({ locale: 'vi-VN' })")).code, REFUSED);
  assert.equal((await h.execute("return await browser.newTab()")).code, REFUSED);
  const receipt = await h.execute("await browser.url(); await browser.newTab()", { actionReceipt: true });
  assert.equal(receipt.code, REFUSED);
  assert.deepEqual([h.contexts.length, h.contexts[0].released, suspended], [1, 0, 0]);
  assert.equal(h.session.context, h.contexts[0].context);
  assert.equal(h.session.locale, "");
  assert.equal((await h.execute("return await browser.url()")).result, "about:blank");
  h.session.activeStream = null;
});

test("an admitted reset bills once, including its initial page, and returns headroom on failure", async (t) => {
  const h = await host(t);
  await h.execute("return await browser.url()");
  h.budget.state.calls.length = 0;
  await h.execute("return await browser.resetContext({})");
  assert.deepEqual(h.budget.state.calls.map((c) => [c.kind, c.released]), [["reset", KEPT]]);
  assert.equal(h.budget.state.calls[0].owner, h.session.releaseSlot);
  assert.equal(h.contexts[1].counts.newPage, 1);

  h.budget.state.calls.length = 0;
  h.pool.failNext = true;
  await h.execute("return await browser.resetContext({})");
  assert.deepEqual(h.budget.state.calls.map((c) => [c.kind, c.released]), [["reset", RETURNED]]);
});

test("Classic refuses growth before the tool runs and still closes and reads", async (t) => {
  const h = await host(t, { toolMode: "classic" });
  // The first call has no context yet: the session slot already covers it.
  await h.call("browser_navigate", { url: "https://example.test/" });
  assert.deepEqual(h.budget.state.calls, []);

  h.budget.state.deny = true;
  h.ran.length = 0;
  for (const [name, args] of [["browser_navigate", { url: "https://example.test/" }], ["browser_navigate_back", {}],
    ["browser_tabs", { action: "new" }]]) {
    const out = await h.call(name, args);
    assert.equal(out.isError, true);
    assert.equal(JSON.parse(out.content[0].text).code, REFUSED);
  }
  assert.deepEqual(h.ran, []);
  await h.call("browser_snapshot");
  await h.call("browser_tabs", { action: "list" });
  await h.call("browser_tabs", { action: "close" });
  assert.deepEqual(h.ran, ["browser_snapshot", "browser_tabs:list", "browser_tabs:close"]);

  // With every tab closed, the next tool would open a page.
  h.contexts[0].pages.length = 0;
  h.ran.length = 0;
  assert.equal(JSON.parse((await h.call("browser_snapshot")).content[0].text).code, REFUSED);
  await h.call("browser_close");
  assert.deepEqual(h.ran, ["browser_close"]);
});

test("Classic settles the reservation by the tool outcome", async (t) => {
  let outcome = async () => undefined;
  const h = await host(t, { toolMode: "classic", handler: () => outcome() });
  await h.call("browser_snapshot");
  await h.call("browser_navigate", { url: "https://example.test/" });
  outcome = async () => ({ isError: true, content: [{ type: "text", text: "nope" }] });
  await h.call("browser_navigate", { url: "https://example.test/" });
  outcome = async () => { throw new Error("adapter crashed"); };
  await h.call("browser_tabs", { action: "new" });
  assert.deepEqual(h.budget.state.calls.map((c) => [c.kind, c.released]),
    [["navigation", KEPT], ["navigation", RETURNED], ["tab", RETURNED]]);
  assert.equal(typeof h.session.releaseSlot, "function");
  assert.ok(h.budget.state.calls.every((c) => c.owner === h.session.releaseSlot));
});

test("Classic keeps the typed error when the session slot itself is refused", async (t) => {
  const h = await host(t, { toolMode: "classic" });
  h.slot.deny = true;
  const out = await h.call("browser_navigate", { url: "https://example.test/" });
  assert.equal(out.isError, true);
  assert.equal(JSON.parse(out.content[0].text).code, REFUSED);
});

function viewer() {
  const sent = [];
  const text = [];
  return {
    sent,
    closed: false,
    bufferedAmount: 0,
    sendJson: (message) => { sent.push(message); return true; },
    sendRawFrame: () => true,
    close() {},
    onText: (fn) => text.push(fn),
    onBinary() {},
    onClose() {},
    onDrain() {},
    emit: (message) => text.forEach((fn) => fn(JSON.stringify(message))),
  };
}

test("Live View asks before opening a tab or navigating, and still reads history and closes", async (t) => {
  const browser = fakeBrowser(2);
  const budget = gate();
  const cdp = [];
  let cdpFails = false;
  browser.context.newCDPSession = async () => ({
    on() {},
    off() {},
    detach: async () => {},
    send: async (method) => {
      cdp.push(method);
      if (cdpFails) throw new Error("navigation failed");
      return { currentIndex: 0, entries: [] };
    },
  });
  const clientWs = viewer();
  const stream = attachSessionStream({ clientWs, context: browser.context, viewerId: "v", reserveGrowth: budget.session });
  t.after(() => stream.cleanup("done"));
  await tick();
  const reply = (id) => clientWs.sent.find((m) => m.id === id);

  budget.state.deny = true;
  clientWs.emit({ type: "newPage", id: 1, url: "https://example.test/" });
  clientWs.emit({ type: "cdp", id: 2, method: "Page.navigate", params: { url: "https://example.test/" } });
  clientWs.emit({ type: "cdp", id: 3, method: "Page.reload", params: {} });
  clientWs.emit({ type: "cdp", id: 4, method: "Page.navigateToHistoryEntry", params: { entryId: 1 } });
  await tick();
  for (const id of [1, 2, 3, 4]) assert.equal(reply(id)?.error?.code, REFUSED, `message ${id}`);
  assert.equal(browser.counts.newPage, 0);
  assert.deepEqual(cdp.filter((m) => m.startsWith("Page.") && m !== "Page.getNavigationHistory"
    && (m === "Page.reload" || m.startsWith("Page.navigate"))), []);

  clientWs.emit({ type: "cdp", id: 5, method: "Page.getNavigationHistory", params: {} });
  clientWs.emit({ type: "closePage", id: 6, pageIndex: 1 });
  await tick();
  assert.equal(reply(5).error, null);
  assert.equal(reply(6).error, null);
  assert.equal(browser.pages.length, 1);

  budget.state.deny = false;
  clientWs.emit({ type: "cdp", id: 7, method: "Page.reload", params: {} });
  await tick();
  cdpFails = true;
  clientWs.emit({ type: "cdp", id: 8, method: "Page.reload", params: {} });
  await tick();
  cdpFails = false;
  clientWs.emit({ type: "newPage", id: 9 });
  await tick();
  // The tab opens, but its first load fails.
  browser.behaviour.goto = async () => { throw new Error("net::ERR_CONNECTION_REFUSED"); };
  clientWs.emit({ type: "newPage", id: 10, url: "https://example.test/" });
  await tick();
  assert.equal(reply(10).error, null);
  assert.deepEqual(budget.state.calls, [
    { kind: "navigation", initial: true, released: KEPT },
    { kind: "navigation", initial: true, released: RETURNED },
    { kind: "tab", initial: false, released: KEPT },
    { kind: "tab", initial: false, released: RETURNED },
  ]);
});

function maskedTextFrame(message) {
  const payload = Buffer.from(JSON.stringify(message));
  // A zero mask leaves the payload readable and is valid per RFC 6455.
  return Buffer.concat([Buffer.from([0x81, 0x80 | payload.length, 0, 0, 0, 0]), payload]);
}

test("the Live View route gates the stream with the session's budget", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-guard-ws-"));
  const socketPath = path.join(root, "browser.sock");
  const app = createBrowserServer({
    socketPath,
    filesBaseDir: path.join(root, "files"),
    pool: { startVerified: async () => {}, close: async () => {}, stats: () => ({ warm: 0, active: 0, total: 0 }) },
  });
  const browser = fakeBrowser(1);
  browser.context.newCDPSession = async () => ({ on() {}, off() {}, send: async () => ({}), detach: async () => {} });
  const budget = gate();
  budget.state.deny = true;
  const session = {
    id: "s1", clientId: "c1", context: browser.context, activeStream: null, actionHistory: [], reserveGrowth: budget.session,
    takeover: { active: true, ready: true, viewerId: "v1", seq: 1 },
  };
  app.mcpHost.getSessionForClient = () => session;
  app.mcpHost.releaseTakeover = async () => {};
  app.mcpHost.touchTakeover = () => {};
  await app.start();
  const socket = net.createConnection(socketPath);
  t.after(async () => {
    socket.destroy();
    await app.close();
    fs.rmSync(root, { recursive: true, force: true });
  });
  let received = "";
  socket.on("data", (data) => { received += data.toString("latin1"); });
  socket.write(["GET /api/live/stream/s1?viewerId=v1 HTTP/1.1", "Host: agbr-browser.internal", "Upgrade: websocket",
    "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13",
    "X-AGBR-Client-Id: c1", "", ""].join("\r\n"));
  await until(() => received.includes('"type":"ready"'), "stream ready");
  socket.write(maskedTextFrame({ type: "newPage", id: 1 }));
  await until(() => received.includes('"type":"pageCreated"'), "newPage reply");
  assert.match(received, new RegExp(REFUSED));
  assert.equal(browser.counts.newPage, 0);
});

async function until(condition, what, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`);
    await tick(5);
  }
}
