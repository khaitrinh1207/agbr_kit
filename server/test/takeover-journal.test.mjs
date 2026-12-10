// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { compactJsonPayload } from "../src/codemode/server.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { attachSessionStream } from "../src/stream.mjs";
import {
  TakeoverJournal,
  captureSessionPageSnapshot,
  isSensitiveFieldMeta,
  sanitizeTitleForSummary,
  sanitizeUrlForSummary,
} from "../src/takeover-journal.mjs";

function makeAdmission() {
  return {
    acquireSlot: async () => () => {},
    snapshot: () => ({
      activeSessions: 0,
      queuedSessions: 0,
      memoryWorkingSetPct: 10,
      effectiveMemoryPct: 10,
      shmPct: 5,
      filesFreeMiB: 4096,
    }),
    close: () => {},
  };
}

async function startHostHttp(host) {
  const server = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url || "/", "http://127.0.0.1");
      if (u.pathname === "/mcp" && req.method === "POST") {
        await host.handleMcpPost(req, res);
        return;
      }
      if (u.pathname === "/mcp" && req.method === "DELETE") {
        await host.handleMcpDelete(req, res);
        return;
      }
      const waitMatch = u.pathname.match(/^\/api\/live\/takeover-wait\/([^/]+)$/);
      if (waitMatch && req.method === "GET") {
        const sid = decodeURIComponent(waitMatch[1]);
        const clientId = String(req.headers["x-agbr-client-id"] || "");
        const rawTimeout = Number(u.searchParams.get("timeoutMs"));
        const waitForAcquire = u.searchParams.get("waitForAcquire") === "1";
        const ac = new AbortController();
        req.once("close", () => {
          if (!res.writableFinished) ac.abort();
        });
        const out = await host.waitForTakeoverRelease(sid, clientId, {
          timeoutMs: Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : undefined,
          waitForAcquire,
          signal: ac.signal,
        });
        const headers = { "Content-Type": "application/json", "Cache-Control": "no-store" };
        if (Array.isArray(out?.humanActions?.downloads) && out.humanActions.downloads.length > 0) {
          headers["x-agbr-downloads"] = Buffer.from(JSON.stringify(out.humanActions.downloads), "utf8").toString("base64");
        }
        res.writeHead(200, headers);
        res.end(JSON.stringify(out));
        return;
      }
      res.writeHead(404);
      res.end();
    } catch (err) {
      res.writeHead(err.httpStatus || 500, { "Content-Type": "application/json" });
      res.end(JSON.stringify(typeof err.toJSON === "function" ? err.toJSON() : { message: String(err) }));
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("sanitizeUrlForSummary masks sensitive query params & strips hash, and isSensitiveFieldMeta flags secrets", () => {
  assert.equal(
    sanitizeUrlForSummary("https://app.example.com/auth/callback?code=secret123&page=2&token=abc#access_token=xyz"),
    "https://app.example.com/auth/callback?code=[REDACTED]&page=2&token=[REDACTED]"
  );
  assert.equal(
    sanitizeUrlForSummary("https://s3.example.com/doc?X-Amz-Signature=deadbeef&accessToken=tok1&csrf_token=c1&session_id=s9&tab=info"),
    "https://s3.example.com/doc?X-Amz-Signature=[REDACTED]&accessToken=[REDACTED]&csrf_token=[REDACTED]&session_id=[REDACTED]&tab=info"
  );
  assert.equal(sanitizeUrlForSummary("about:blank"), "about:blank");
  assert.equal(sanitizeUrlForSummary("data:text/html,secret-token-html"), "data://[redacted]");
  assert.equal(sanitizeUrlForSummary("javascript:alert(secret)"), "javascript://[redacted]");
  assert.equal(
    sanitizeUrlForSummary("://broken-url?apiKey=secret42&ok=1#frag=secret"),
    "://broken-url?apiKey=[REDACTED]&ok=1"
  );
  assert.equal(sanitizeUrlForSummary("https://app.example.com/orders?status=open"), "https://app.example.com/orders?status=open");

  assert.equal(isSensitiveFieldMeta({ type: "password", name: "x" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", autocomplete: "one-time-code" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", name: "otp_code" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", placeholder: "Nhập mật khẩu / password" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", label: "Mã xác thực" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", label: "Số thẻ thanh toán" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", inputMode: "numeric", maxLength: 6 }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", maxLength: 1, name: "d1" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", webkitTextSecurity: "disc" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", legend: "Security Code" }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", sensitiveAttr: true }), true);
  assert.equal(isSensitiveFieldMeta({ type: "text", name: "customer_name", placeholder: "Họ và tên" }), false);
});

test("TakeoverJournal captures clicks, coalesced non-secret inputs, redacts passwords, navigations, tabs, viewport, and downloads", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-tk-journal-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  files.initSessionDir("s-j1");

  let curUrl = "https://app.example.com/login";
  let curTitle = "Login";
  let activeField = { tag: "input", type: "text", field: "Mã hồ sơ", redacted: false, valuePreview: "HS-2026-01" };
  const navListeners = [];
  const mockPage = {
    url: () => curUrl,
    title: async () => curTitle,
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => curUrl }),
    on: (ev, fn) => {
      if (ev === "framenavigated") navListeners.push(fn);
    },
    off: () => {},
    evaluate: async (fn, arg) => {
      if (arg && typeof arg.x === "number") {
        return { tag: "button", role: "button", text: "Đăng nhập", field: "", isSensitive: false };
      }
      return activeField;
    },
  };
  const session = {
    id: "s-j1",
    context: {
      pages: () => [mockPage],
      on: () => {},
      off: () => {},
    },
    activePageIndex: 0,
    activeStream: null,
  };

  try {
    const journal = new TakeoverJournal({ takeoverId: 1, session, files });
    await journal.start();

    // 1. User types into non-secret field
    journal.noteInputActivity(mockPage, { method: "Input.insertText" });
    await journal.flushActiveInput(mockPage);

    // 2. User types into password field (MUST stay redacted!)
    activeField = { tag: "input", type: "password", field: "Mật khẩu", redacted: true };
    journal.noteInputActivity(mockPage, { method: "Input.insertText" });
    journal.noteInputActivity(mockPage, { method: "Input.dispatchKeyEvent", key: "Enter" });

    // 3. User clicks login button -> page navigates -> user resizes viewport & downloads a file
    journal.recordClickAt(mockPage, 640, 420);
    curUrl = "https://app.example.com/dashboard?token=supersecret&tab=main";
    curTitle = "Dashboard";
    for (const fn of navListeners) fn(mockPage.mainFrame());
    journal.recordViewport(1440, 900);
    journal.recordTabEvent("switched", curUrl, 0);
    fs.writeFileSync(path.join(files.downloadsDir("s-j1"), "export.pdf"), "PDFDATA");

    const record = await journal.finalize("released");
    assert.equal(record.reason, "released");
    assert.equal(record.before.url, "https://app.example.com/login");
    assert.equal(record.after.url, "https://app.example.com/dashboard?token=[REDACTED]&tab=main");
    assert.equal(record.humanActions.inputs.length, 2);
    assert.deepEqual(record.humanActions.inputs[0], {
      tag: "input",
      type: "text",
      field: "Mã hồ sơ",
      valuePreview: "HS-2026-01",
    });
    assert.deepEqual(record.humanActions.inputs[1], {
      tag: "input",
      type: "password",
      field: "Mật khẩu",
      redacted: true,
    });
    assert.equal(record.humanActions.clicks[0].text, "Đăng nhập");
    assert.deepEqual(record.humanActions.keys, ["Enter"]);
    assert.deepEqual(record.humanActions.viewportChanged, { width: 1440, height: 900 });
    assert.equal(record.humanActions.downloads.length, 1);
    assert.equal(record.humanActions.downloads[0].name, "export.pdf");
    assert.match(record.humanActions.summary, /filled 2 fields \(1 redacted\)/);
    assert.match(record.humanActions.summary, /clicked "Đăng nhập"/);
    assert.match(record.humanActions.summary, /export\.pdf/);
    assert.ok(!JSON.stringify(record).includes("supersecret"), "secret token must be redacted from journal");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost waitForTakeoverRelease wakes immediately on Release, handles alreadyReleased/timeout/waitForAcquire, and auto-delivers summary to next browser_execute", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-tk-wait-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = makeAdmission();

  let curUrl = "https://app.example.com/step1";
  const mockPage = {
    url: () => curUrl,
    title: async () => "Step 1",
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => curUrl }),
    on: () => {},
    off: () => {},
    evaluate: async () => ({ tag: "button", role: "button", text: "Confirm", field: "", isSensitive: false }),
  };
  const mockPool = {
    acquireContext: async () => ({
      context: {
        pages: () => [mockPage],
        newPage: async () => mockPage,
        on: () => {},
        off: () => {},
        close: async () => {},
      },
      workerIndex: 0,
      release: async () => {},
    }),
  };

  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code" });
  const srv = await startHostHttp(host);

  const postMcp = async (sid, payload) => {
    const resp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
        ...(sid ? { "Mcp-Session-Id": sid } : {}),
      },
      body: JSON.stringify(payload),
    });
    return { status: resp.status, headers: resp.headers, json: await resp.json() };
  };

  try {
    const init = await postMcp(null, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    const sid = init.headers.get("mcp-session-id");
    // Materialize context once
    await postMcp(sid, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return await browser.url();" } },
    });

    // 1. User takes control -> browser_execute fast-fails with 409 and points to browser_wait_for_release
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    const blocked = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 1;" } },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error.data.code, "human_takeover_active");
    assert.match(blocked.json.error.data.remediation, /browser_wait_for_release/);

    // 2. Agent calls browser_wait_for_release while Takeover is held (exempt from 409!) -> wakes immediately when user releases!
    const sess = host.sessions.get(sid);
    sess.takeover.journal.recordClickAt(mockPage, 100, 100);
    curUrl = "https://app.example.com/step2";

    const waitPromise = postMcp(sid, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "browser_wait_for_release", arguments: { timeoutMs: 10_000 } },
    });
    await new Promise((r) => setTimeout(r, 40));
    const tRelease = performance.now();
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    const waitRes = await waitPromise;
    const wakeMs = performance.now() - tRelease;
    assert.equal(waitRes.status, 200);
    assert.ok(wakeMs < 500, `waitForTakeoverRelease took ${wakeMs.toFixed(1)}ms to wake`);
    const waitPayload = JSON.parse(waitRes.json.result.content[0].text);
    assert.equal(waitPayload.status, "released");
    assert.equal(waitPayload.before.url, "https://app.example.com/step1");
    assert.equal(waitPayload.after.url, "https://app.example.com/step2");
    assert.equal(waitPayload.humanActions.clicks[0].text, "Confirm");

    // 3. Subsequent wait when already acknowledged returns idle immediately
    const idleRes = await host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 2_000 });
    assert.equal(idleRes.status, "idle");

    // 4. Takeover & Release happens BEFORE agent calls wait -> returns alreadyReleased=true immediately!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    curUrl = "https://app.example.com/step3";
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    const fastAlready = await host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 5_000 });
    assert.equal(fastAlready.status, "released");
    assert.equal(fastAlready.alreadyReleased, true);
    assert.equal(fastAlready.after.url, "https://app.example.com/step3");

    // 5. Takeover & Release between turns WITHOUT calling wait -> next browser_execute receives humanTakeover ONCE!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    curUrl = "https://app.example.com/step4";
    fs.writeFileSync(path.join(files.downloadsDir(sid), "receipt.txt"), "OK");
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });

    const nextExec = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'ok';" } },
    });
    assert.equal(nextExec.status, 200);
    const nextData = JSON.parse(nextExec.json.result.content[0].text);
    assert.ok(nextData.humanTakeover, "expected unacknowledged humanTakeover attached to next browser_execute");
    assert.equal(nextData.humanTakeover.after.url, "https://app.example.com/step4");
    assert.ok(nextExec.headers.get("x-agbr-downloads"), "expected X-AGBR-Downloads for human download delivered on next execute");

    const secondExec = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'ok2';" } },
    });
    const secondData = JSON.parse(secondExec.json.result.content[0].text);
    assert.equal(secondData.humanTakeover, undefined, "humanTakeover must only be delivered once");

    // 6. Timeout while still active returns clean status='still_active' (no throw)
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    const stillRes = await host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 1_000 });
    assert.equal(stillRes.status, "still_active");
    assert.equal(stillRes.active, true);
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    await host.consumePendingTakeoverSummary(sess);

    // 7. HTTP GET /api/live/takeover-wait/:id with waitForAcquire=1 wakes after user acquires and releases!
    const httpWaitPromise = fetch(`${srv.baseUrl}/api/live/takeover-wait/${encodeURIComponent(sid)}?timeoutMs=5000&waitForAcquire=1`, {
      headers: { "x-agbr-client-id": "c1" },
    }).then((r) => r.json());
    await new Promise((r) => setTimeout(r, 30));
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    await new Promise((r) => setTimeout(r, 30));
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    const httpWaitOut = await httpWaitPromise;
    assert.equal(httpWaitOut.status, "released");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("TakeoverJournal keeps field redacted across Show-Password toggle and resists post-finalize mutation", async () => {
  let activeField = { tag: "input", type: "password", field: "Login Secret", redacted: true };
  const mockPage = {
    url: () => "https://app.example.com/login?token=leakme",
    title: async () => "https://app.example.com/login?token=leakme",
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => "https://app.example.com/login?token=leakme" }),
    on: () => {},
    off: () => {},
    evaluate: async () => activeField,
  };
  const session = {
    id: "s-red",
    context: { pages: () => [mockPage], on: () => {}, off: () => {} },
    activePageIndex: 0,
    activeStream: null,
  };
  const journal = new TakeoverJournal({ takeoverId: 9, session });
  await journal.start();
  // Password entered first
  journal.noteInputActivity(mockPage, { method: "Input.insertText" });
  await journal.flushActiveInput(mockPage);
  // User clicks "Show password" eye toggle -> input switches to type="text" with same field name
  activeField = { tag: "input", type: "text", field: "Login Secret", redacted: false, valuePreview: "SuperSecret99" };
  journal.noteInputActivity(mockPage, { method: "Input.insertText" });
  await journal.flushActiveInput(mockPage);

  // Trigger a click whose inner flush (150ms) + inspect (150ms) outlives finalize's 200ms settle window.
  // Hold a ref'd timer during finalize() because TakeoverJournal's internal withTimeout timers are unref'd.
  journal.noteInputActivity(mockPage, { method: "Input.insertText" });
  activeField = null;
  const pendingResolvers = [];
  mockPage.evaluate = async () =>
    await new Promise((resolve) => {
      pendingResolvers.push(() => resolve({ tag: "button", role: "button", text: "Late", field: "", isSensitive: false }));
    });
  const keepAlive = setTimeout(() => {}, 5_000);
  let record;
  let clicksAtFinalize;
  try {
    journal.recordClickAt(mockPage, 10, 10);
    record = await journal.finalize("released");
    clicksAtFinalize = record.humanActions.clicks.length;
    for (const resolvePending of pendingResolvers) resolvePending();
    await new Promise((r) => setTimeout(r, 170));
  } finally {
    clearTimeout(keepAlive);
  }

  assert.equal(record.humanActions.inputs.length, 1, "Show-Password toggle must reuse existing redacted entry");
  assert.equal(record.humanActions.inputs[0].redacted, true);
  assert.equal(record.humanActions.inputs[0].valuePreview, undefined);
  assert.equal(record.humanActions.clicks.length, clicksAtFinalize, "late click op must not mutate finalized record");
  assert.equal(journal.clicks.length, clicksAtFinalize, "late click op must not mutate journal after finalize");
  assert.ok(!JSON.stringify(record).includes("Late"), "post-finalize evaluate result must be dropped");
  assert.ok(!JSON.stringify(record).includes("SuperSecret99"), "revealed password must never appear in record");
  assert.ok(!JSON.stringify(record).includes("leakme"), "URL-as-title secret query must be redacted");
});

test("McpHost takeover concurrency: release during setTakeover drain, aborted browser_execute preserves humanTakeover, and no duplicate download delivery", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-tk-race-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = makeAdmission();

  let curUrl = "https://app.example.com/start";
  const streamEvents = [];
  const mockPage = {
    url: () => curUrl,
    title: async () => "Race Test",
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => curUrl }),
    on: () => {},
    off: () => {},
    evaluate: async () => null,
  };
  const mockPool = {
    acquireContext: async () => ({
      context: {
        pages: () => [mockPage],
        newPage: async () => mockPage,
        on: () => {},
        off: () => {},
        close: async () => {},
      },
      workerIndex: 0,
      release: async () => {},
    }),
  };

  let holdExecResolve = null;
  const customExecutor = {
    execute: async ({ code, signal }) => {
      if (code.includes("HOLD_UNTIL_ABORT")) {
        await new Promise((resolve, reject) => {
          holdExecResolve = resolve;
          signal?.addEventListener("abort", () => reject(signal.reason || new Error("aborted")), { once: true });
        });
      }
      return { result: "ok", logs: [] };
    },
    close: async () => {},
  };

  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code", codeExecutor: customExecutor });
  const srv = await startHostHttp(host);

  const postMcp = async (sid, payload) => {
    const resp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
        ...(sid ? { "Mcp-Session-Id": sid } : {}),
      },
      body: JSON.stringify(payload),
    });
    return { status: resp.status, headers: resp.headers, json: await resp.json() };
  };

  try {
    const init = await postMcp(null, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    const sid = init.headers.get("mcp-session-id");
    await postMcp(sid, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 1;" } },
    });
    const sess = host.sessions.get(sid);
    sess.activeStream = {
      activePageIndex: 0,
      notifyTakeover: (active, reason) => streamEvents.push({ active, reason }),
      cleanup: () => {},
    };

    // 1. Download delivered via GET /api/live/takeover-wait (alreadyReleased) must NOT leak onto subsequent POST /mcp!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    fs.writeFileSync(path.join(files.downloadsDir(sid), "manual-once.txt"), "ONCE");
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });

    const waitHttpResp = await fetch(`${srv.baseUrl}/api/live/takeover-wait/${encodeURIComponent(sid)}?timeoutMs=2000`, {
      headers: { "x-agbr-client-id": "c1" },
    });
    assert.ok(waitHttpResp.headers.get("x-agbr-downloads"), "GET /api/live/takeover-wait must emit x-agbr-downloads once");
    const waitJson = await waitHttpResp.json();
    assert.equal(waitJson.alreadyReleased, true);

    const execAfterWait = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'clean';" } },
    });
    assert.equal(execAfterWait.headers.get("x-agbr-downloads"), null, "subsequent browser_execute must not receive duplicate x-agbr-downloads");

    // 2. Unacknowledged takeover summary is NOT lost when next browser_execute is aborted mid-script by a new takeover
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    curUrl = "https://app.example.com/first-takeover";
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    const firstId = sess.lastCompletedTakeover.takeoverId;

    const abortedExecPromise = postMcp(sid, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "HOLD_UNTIL_ABORT" } },
    });
    await new Promise((r) => setTimeout(r, 30));
    // Trigger takeover #2 while browser_execute is in flight; also verify release during drain returns active:false
    const tk2Promise = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    const abortedExec = await abortedExecPromise;
    await tk2Promise;
    assert.equal(abortedExec.status, 409);
    assert.equal(sess.lastCompletedTakeover.takeoverId, firstId);
    assert.equal(
      sess.lastCompletedTakeover.acknowledged,
      false,
      "aborted browser_execute must NOT mark prior humanTakeover as acknowledged"
    );
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    holdExecResolve?.();

    // 3. Concurrent setTakeover(true) interrupted by setTakeover(false) during drain returns active:false without stale acquired event
    let slowCallDone = null;
    sess.inFlightCalls.add(new Promise((r) => { slowCallDone = r; }));
    streamEvents.length = 0;
    const acquirePromise = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    await new Promise((r) => setTimeout(r, 15));
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    slowCallDone();
    const acqRes = await acquirePromise;
    assert.equal(acqRes.active, false, "setTakeover(true) released mid-drain must return active:false");
    assert.ok(
      !streamEvents.some((e) => e.active === true),
      `must not emit stale notifyTakeover(true) after mid-drain release: ${JSON.stringify(streamEvents)}`
    );
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test(
  "Real Chromium TakeoverJournal DOM inspection: Shadow DOM, aria-labelledby, OTP, CSS-mask, JWT/PEM values, and non-interactive click text redaction",
  { skip: process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" ? "set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium DOM test" : false },
  async () => {
    const { chromium } = await import("playwright-core");
    const browser = await chromium.launch({
      headless: true,
      ...(process.env.CHROME_EXECUTABLE_PATH ? { executablePath: process.env.CHROME_EXECUTABLE_PATH } : {}),
    });
    try {
      const context = await browser.newContext({ viewport: { width: 800, height: 600 } });
      const page = await context.newPage();
      await page.setContent(`
        <!doctype html>
        <html>
          <body>
            <label for="cust">Customer Name</label>
            <input id="cust" type="text" />

            <span id="vn-lbl">Mã xác thực</span>
            <input id="vn-code" type="text" aria-labelledby="vn-lbl" />

            <input id="otp-box" type="text" inputmode="numeric" maxlength="6" name="code_box" />
            <input id="css-mask" type="text" name="plain_field" style="-webkit-text-security: disc" />
            <textarea id="notes" name="notes"></textarea>

            <div id="shadow-host" data-sensitive="1" name="secret_host"></div>
            <code id="api-key-display" style="display:inline-block;padding:8px">sk-live-SUPERSECRETKEY1234567890</code>
            <div id="rich-edit" contenteditable="true" style="padding:8px">Sensitive Draft Content</div>
            <button id="submit-btn" type="button">Submit Order</button>
            <input type="password" data-test-role="unnamed-pw" />
            <button id="toggle-pw-btn" type="button" onclick="const el = document.querySelector('[data-test-role=unnamed-pw]'); el.type = el.type === 'password' ? 'text' : 'password';">Show</button>
            <input type="password" data-test-role="pre-toggled-pw" />
            <button id="pre-toggle-pw-btn" type="button" onclick="const el = document.querySelector('[data-test-role=pre-toggled-pw]'); el.type = el.type === 'password' ? 'text' : 'password';">PreShow</button>
            <input type="text" data-test-role="unnamed-safe" />

            <script>
              const host = document.getElementById("shadow-host");
              const root = host.attachShadow({ mode: "open" });
              root.innerHTML = '<input id="inner-box" type="text" placeholder="Enter value" />';
            </script>
          </body>
        </html>
      `);

      const session = { id: "s-dom", context, activePageIndex: 0, activeStream: null };
      const journal = new TakeoverJournal({ takeoverId: 1, session });
      await journal.start();

      // 1. Safe non-secret input
      await page.fill("#cust", "Alice Nguyen");
      await page.focus("#cust");
      await journal.flushActiveInput(page);

      // 2. Vietnamese aria-labelledby secret
      await page.fill("#vn-code", "884422");
      await page.focus("#vn-code");
      await journal.flushActiveInput(page);

      // 3. Numeric OTP box (no "otp" in name/id)
      await page.fill("#otp-box", "918273");
      await page.focus("#otp-box");
      await journal.flushActiveInput(page);

      // 4. CSS -webkit-text-security masked input
      await page.fill("#css-mask", "CssMaskedPass1");
      await page.focus("#css-mask");
      await journal.flushActiveInput(page);

      // 5. JWT pasted into generic textarea (value-level secret detection)
      const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
      await page.fill("#notes", fakeJwt);
      await page.focus("#notes");
      await journal.flushActiveInput(page);

      // 6. Shadow DOM input inside [data-sensitive] host
      await page.evaluate(() => {
        const inner = document.getElementById("shadow-host").shadowRoot.getElementById("inner-box");
        inner.value = "ShadowSecret99";
        inner.focus();
      });
      await journal.flushActiveInput(page);

      // 7. Unnamed <input type="password"> toggled to type="text" via Show button must stay redacted via sticky WeakSet!
      await page.locator('[data-test-role="unnamed-pw"]').fill("UnnamedPw123!");
      await page.locator('[data-test-role="unnamed-pw"]').focus();
      await journal.flushActiveInput(page);
      await page.click("#toggle-pw-btn");
      await page.locator('[data-test-role="unnamed-pw"]').fill("UnnamedPwRevealed456!");
      await page.locator('[data-test-role="unnamed-pw"]').focus();
      await journal.flushActiveInput(page);

      // 7b. Unnamed <input type="password"> toggled BEFORE ever typing/focusing must STILL stay redacted (seeded on journal.start())!
      await page.click("#pre-toggle-pw-btn");
      await page.locator('[data-test-role="pre-toggled-pw"]').fill("PreToggledSecret99!");
      await page.locator('[data-test-role="pre-toggled-pw"]').focus();
      await journal.flushActiveInput(page);

      // 8. Separate unnamed <input type="text"> still records non-secret value cleanly (distinct elId)
      await page.locator('[data-test-role="unnamed-safe"]').fill("SafePlainNote");
      await page.locator('[data-test-role="unnamed-safe"]').focus();
      await journal.flushActiveInput(page);

      // 8b. Second tab/document input MUST NOT collide with first document's elId sequence!
      const secondPage = await context.newPage();
      await secondPage.setContent(`<!doctype html><html><body><input type="search" name="q" /></body></html>`);
      await secondPage.locator('input[name="q"]').fill("quarterly report");
      await secondPage.locator('input[name="q"]').focus();
      await journal.flushActiveInput(secondPage);
      await secondPage.close();

      // 9. Click on <code> displaying API key, click on [contenteditable], click on Submit button
      const codeBox = await page.locator("#api-key-display").boundingBox();
      journal.recordClickAt(page, codeBox.x + codeBox.width / 2, codeBox.y + codeBox.height / 2);
      const editBox = await page.locator("#rich-edit").boundingBox();
      journal.recordClickAt(page, editBox.x + editBox.width / 2, editBox.y + editBox.height / 2);
      const btnBox = await page.locator("#submit-btn").boundingBox();
      journal.recordClickAt(page, btnBox.x + btnBox.width / 2, btnBox.y + btnBox.height / 2);

      const record = await journal.finalize("released");
      const serialized = JSON.stringify(record);

      assert.equal(record.humanActions.inputs.length, 10);
      assert.equal(record.humanActions.inputs[0].valuePreview, "Alice Nguyen");
      assert.equal(record.humanActions.inputs[0].redacted, undefined);
      for (let i = 1; i < 8; i++) {
        assert.equal(record.humanActions.inputs[i].redacted, true, `input[${i}] (${record.humanActions.inputs[i].field}) must be redacted`);
        assert.equal(record.humanActions.inputs[i].valuePreview, undefined);
      }
      assert.equal(record.humanActions.inputs[8].redacted, undefined);
      assert.equal(record.humanActions.inputs[8].valuePreview, "SafePlainNote");
      assert.equal(record.humanActions.inputs[9].field, "q");
      assert.equal(record.humanActions.inputs[9].redacted, undefined);
      assert.equal(record.humanActions.inputs[9].valuePreview, "quarterly report");

      const btnClick = record.humanActions.clicks.find((c) => c.tag === "button");
      assert.equal(btnClick?.text, "Submit Order");
      for (const leak of [
        "884422",
        "918273",
        "CssMaskedPass1",
        fakeJwt,
        "ShadowSecret99",
        "SUPERSECRETKEY",
        "Sensitive Draft Content",
        "UnnamedPw123!",
        "UnnamedPwRevealed456!",
        "PreToggledSecret99!",
      ]) {
        assert.ok(!serialized.includes(leak), `secret/private text leaked into journal: ${leak}`);
      }
      await context.close();
    } finally {
      await browser.close();
    }
  }
);

test("P1-1: waitForTakeoverRelease timeout & caller abort overlapping journal.finalize() never lose summary or downloads", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-tk-p1-1-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = makeAdmission();

  let curUrl = "https://app.example.com/before";
  let titleDelayMs = 0;
  const mockPage = {
    url: () => curUrl,
    title: async () => {
      if (titleDelayMs > 0) await new Promise((r) => setTimeout(r, titleDelayMs));
      return "Step";
    },
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => curUrl }),
    on: () => {},
    off: () => {},
    evaluate: async () => null,
  };
  const mockPool = {
    acquireContext: async () => ({
      context: {
        pages: () => [mockPage],
        newPage: async () => mockPage,
        on: () => {},
        off: () => {},
        close: async () => {},
      },
      workerIndex: 0,
      release: async () => {},
    }),
  };

  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code" });
  const srv = await startHostHttp(host);

  const postMcp = async (sid, payload) => {
    const resp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
        ...(sid ? { "Mcp-Session-Id": sid } : {}),
      },
      body: JSON.stringify(payload),
    });
    return { status: resp.status, headers: resp.headers, json: await resp.json() };
  };

  try {
    const init = await postMcp(null, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    const sid = init.headers.get("mcp-session-id");
    await postMcp(sid, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return await browser.url();" } },
    });
    const sess = host.sessions.get(sid);

    // Scenario A: Chunk timeout fires while journal.finalize() is in progress -> must await finalize & return released!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    curUrl = "https://app.example.com/after-timeout-overlap";
    fs.writeFileSync(path.join(files.downloadsDir(sid), "overlap-timeout.txt"), "TIMEOUT_DL");
    const origFinalizeA = sess.takeover.journal.finalize.bind(sess.takeover.journal);
    sess.takeover.journal.finalize = async (reason) => {
      await new Promise((r) => setTimeout(r, 180));
      return await origFinalizeA(reason);
    };

    const waitTimeoutPromise = host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 250, stageDownloadsForMcp: false });
    await new Promise((r) => setTimeout(r, 160));
    const releasePromiseA = host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    const [waitOutA] = await Promise.all([waitTimeoutPromise, releasePromiseA]);
    assert.equal(waitOutA.status, "released", `expected released when timeout overlaps finalize, got ${JSON.stringify(waitOutA)}`);
    assert.equal(waitOutA.after.url, "https://app.example.com/after-timeout-overlap");
    assert.equal(waitOutA.humanActions.downloads.length, 1);
    assert.equal(waitOutA.humanActions.downloads[0].name, "overlap-timeout.txt");

    // Scenario B: Caller AbortSignal aborts while journal.finalize() is in progress -> record MUST remain unacknowledged!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    curUrl = "https://app.example.com/after-abort-overlap";
    fs.writeFileSync(path.join(files.downloadsDir(sid), "overlap-abort.txt"), "ABORT_DL");
    const origFinalizeB = sess.takeover.journal.finalize.bind(sess.takeover.journal);
    sess.takeover.journal.finalize = async (reason) => {
      await new Promise((r) => setTimeout(r, 160));
      return await origFinalizeB(reason);
    };

    const ac = new AbortController();
    const waitAbortPromise = host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 5_000, signal: ac.signal });
    await new Promise((r) => setTimeout(r, 20));
    const releasePromiseB = host.setTakeover(sid, "c1", { active: false, viewerId: "v1" });
    await new Promise((r) => setTimeout(r, 40));
    ac.abort();
    const [waitOutB] = await Promise.all([waitAbortPromise, releasePromiseB]);
    assert.equal(waitOutB.status, "aborted");
    assert.equal(sess.lastCompletedTakeover.acknowledged, false, "aborted waiter must NOT mark takeover acknowledged");

    // Next browser_execute MUST still receive both humanTakeover summary AND human download header!
    const recoveryExec = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'recovered';" } },
    });
    assert.equal(recoveryExec.status, 200);
    const recoveryData = JSON.parse(recoveryExec.json.result.content[0].text);
    assert.equal(recoveryData.humanTakeover?.after?.url, "https://app.example.com/after-abort-overlap");
    assert.ok(recoveryExec.headers.get("x-agbr-downloads"), "next browser_execute must carry recovered human download");
    assert.equal(sess.lastCompletedTakeover.acknowledged, true);

    // Scenario 3: Caller aborts while waitForTakeoverRelease is awaiting entry finalizingPromise -> must return aborted & leave acknowledged=false!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    const origFinalize3 = sess.takeover.journal.finalize.bind(sess.takeover.journal);
    sess.takeover.journal.finalize = async (reason) => {
      await new Promise((r) => setTimeout(r, 90));
      return origFinalize3(reason);
    };
    const rel3 = host.releaseTakeover(sess, "released");
    const entryAbort = new AbortController();
    const waitEntry = host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 5000, signal: entryAbort.signal });
    setTimeout(() => entryAbort.abort(), 20);
    const waitEntryRes = await waitEntry;
    await rel3;
    assert.equal(waitEntryRes.status, "aborted", "abort during entry finalizingPromise must return aborted");
    assert.equal(sess.lastCompletedTakeover.acknowledged, false, "abort during entry finalizingPromise must NOT acknowledge takeover");
    const recovered3 = await host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 1000 });
    assert.equal(recovered3.status, "released");
    assert.equal(recovered3.alreadyReleased, true);
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("P1-2: sensitive field boundaries/keywords, URL path/malformed base/title redaction, and stream.mjs pre-click flush ordering", async () => {
  // 1. Underscore & camelCase sensitive field regex variants + benign non-matches
  for (const fieldName of [
    "user_pin",
    "pinCode",
    "enterPin",
    "newPin",
    "confirmPin",
    "pinValue",
    "txPin",
    "ma_pin",
    "mã_xác_thực",
    "code_digit_1",
    "codeDigit1",
    "access_key",
    "accessKey",
    "ssh_key",
    "signing_key",
    "seed_phrase",
    "mnemonic",
  ]) {
    assert.equal(isSensitiveFieldMeta({ type: "text", name: fieldName }), true, `expected ${fieldName} to be redacted`);
  }
  for (const safeName of [
    "shipping_address",
    "shippingAddress",
    "pinned_items",
    "pinnedItems",
    "opinion",
    "opinionField",
    "mapping",
    "mappingKey",
    "digital_asset",
    "digitalAsset",
    "typing_speed",
  ]) {
    assert.equal(isSensitiveFieldMeta({ type: "text", name: safeName }), false, `expected ${safeName} NOT to be redacted`);
  }

  // 2. URL pathname segments, malformed URL base before ?, and non-URL titles
  const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
  const pathUrl = sanitizeUrlForSummary(`https://app.example.com/magic-login/${fakeJwt}/verify?tab=1`);
  assert.equal(pathUrl, "https://app.example.com/magic-login/[REDACTED]/verify?tab=1");
  assert.ok(!pathUrl.includes("eyJhbGciOi"));

  const encodedPathUrl = sanitizeUrlForSummary("https://app.example.com/cb/Bearer%20supersecrettoken123456");
  assert.equal(encodedPathUrl, "https://app.example.com/cb/[REDACTED]");

  const malformedBase = sanitizeUrlForSummary(`://broken-host/${fakeJwt}?ok=1&token=xyz`);
  assert.equal(malformedBase, "[redacted-url]?ok=1&token=[REDACTED]");
  assert.ok(!malformedBase.includes("eyJhbGciOi"));

  const mixedPercentMalformed = sanitizeUrlForSummary("bad-url/login/Bearer%20supersecrettoken123456/%ZZ?ok=1");
  assert.equal(mixedPercentMalformed, "[redacted-url]?ok=1");
  assert.ok(!mixedPercentMalformed.includes("supersecrettoken123456"));

  assert.equal(sanitizeTitleForSummary("Dashboard - ghp_1234567890abcdefghij123456"), "[redacted-title]");
  assert.equal(sanitizeTitleForSummary(`Magic Link ${fakeJwt}`), "[redacted-title]");
  assert.equal(
    sanitizeTitleForSummary("Login - https://app.example.com/cb?token=secret123456"),
    "Login - https://app.example.com/cb?token=[REDACTED]"
  );
  assert.equal(sanitizeTitleForSummary("Orders — Checkout"), "Orders — Checkout");

  const snap = await captureSessionPageSnapshot({
    context: {
      pages: () => [
        {
          url: () => `https://app.example.com/reset/${fakeJwt}`,
          title: async () => "Token ghp_1234567890abcdefghij123456",
          viewportSize: () => ({ width: 1280, height: 800 }),
          isClosed: () => false,
        },
      ],
    },
    activePageIndex: 0,
  });
  assert.equal(snap.url, "https://app.example.com/reset/[REDACTED]");
  assert.equal(snap.title, "[redacted-title]");

  // 3. stream.mjs pre-click flush runs strictly BEFORE mousePressed and keeps mouseReleased in FIFO order!
  const events = [];
  let textHandler = null;
  const mockClientWs = {
    closed: false,
    sendJson: () => {},
    sendBinary: () => {},
    close: () => {},
    onText: (fn) => { textHandler = fn; },
    onBinary: () => {},
    onDrain: () => {},
    onClose: () => {},
    bufferedAmount: () => 0,
  };
  const mockCdp = {
    on: () => {},
    off: () => {},
    detach: async () => {},
    send: async (method, params) => {
      if (method === "Input.dispatchMouseEvent") {
        events.push(`cdp:${params.type}`);
      }
      return {};
    },
  };
  const mockPage = {
    url: () => "https://app.example.com/",
    title: async () => "Test",
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    on: () => {},
    off: () => {},
  };
  const mockContext = {
    pages: () => [mockPage],
    on: () => {},
    off: () => {},
    newCDPSession: async () => mockCdp,
  };
  const mockJournal = {
    activeInputDirty: true,
    flushActiveInputBounded: async () => {
      events.push("flush:start");
      await new Promise((r) => setTimeout(r, 25));
      mockJournal.activeInputDirty = false;
      events.push("flush:done");
    },
    recordClickAt: () => {
      events.push("click:recorded");
    },
    noteInputActivity: () => {},
    recordToolbarNavigation: () => {},
  };

  const stream = attachSessionStream({
    clientWs: mockClientWs,
    context: mockContext,
    viewerId: "v-order",
    isTakeoverHeld: () => true,
    getTakeoverJournal: () => mockJournal,
  });
  await new Promise((r) => setTimeout(r, 25));
  try {
    textHandler(
      JSON.stringify({
        type: "cdp",
        method: "Input.dispatchMouseEvent",
        params: { type: "mousePressed", button: "left", x: 100, y: 100 },
      })
    );
    textHandler(
      JSON.stringify({
        type: "cdp",
        method: "Input.dispatchMouseEvent",
        params: { type: "mouseReleased", button: "left", x: 100, y: 100 },
      })
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.deepEqual(events, ["flush:start", "flush:done", "click:recorded", "cdp:mousePressed", "cdp:mouseReleased"]);
  } finally {
    stream.cleanup("done");
  }
});

test("P2-3, P2-5 & P2-9: concurrent setTakeover awaits journal.start(), finalize flushes CodeMode downloads, compactJsonPayload caps humanTakeover, and HTTP 413 restores takeover summary", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-tk-p2-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = makeAdmission();

  let titleResolve = null;
  let holdTitleOnce = false;
  let downloadListener = null;
  const mockPage = {
    url: () => "https://app.example.com/work",
    title: async () => {
      if (holdTitleOnce) {
        holdTitleOnce = false;
        await new Promise((r) => { titleResolve = r; });
      }
      return "Work Page";
    },
    viewportSize: () => ({ width: 1280, height: 800 }),
    isClosed: () => false,
    mainFrame: () => ({ url: () => "https://app.example.com/work" }),
    on: (ev, fn) => {
      if (ev === "download") downloadListener = fn;
    },
    off: () => {},
    evaluate: async () => null,
  };
  const mockPool = {
    acquireContext: async () => ({
      context: {
        pages: () => [mockPage],
        newPage: async () => mockPage,
        on: () => {},
        off: () => {},
        close: async () => {},
      },
      workerIndex: 0,
      release: async () => {},
    }),
  };

  // Use a tight maxResponseBytes so we can trigger HTTP 413 deterministically in P2-9 test.
  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code", maxResponseBytes: 4096 });
  const srv = await startHostHttp(host);

  const postMcp = async (sid, payload) => {
    const resp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
        ...(sid ? { "Mcp-Session-Id": sid } : {}),
      },
      body: JSON.stringify(payload),
    });
    return { status: resp.status, headers: resp.headers, json: await resp.json() };
  };

  try {
    const init = await postMcp(null, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    const sid = init.headers.get("mcp-session-id");
    await postMcp(sid, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return await browser.url();" } },
    });
    const sess = host.sessions.get(sid);
    const streamEvents = [];
    sess.activeStream = {
      activePageIndex: 0,
      notifyTakeover: (active, reason) => streamEvents.push({ active, reason }),
      cleanup: () => {},
    };

    // 1. P2-3: Concurrent same-viewer setTakeover(true) must await journal.start() before returning or notifying!
    holdTitleOnce = true;
    const tkFirst = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    await new Promise((r) => setTimeout(r, 20));
    let secondSettled = false;
    const tkSecond = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" }).then((r) => {
      secondSettled = true;
      return r;
    });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(secondSettled, false, "second concurrent setTakeover(true) must wait for journal.start() to finish");
    assert.equal(streamEvents.length, 0, "notifyTakeover(true) must not fire before journal.start() completes");
    titleResolve();
    const [res1, res2] = await Promise.all([tkFirst, tkSecond]);
    assert.equal(res1.active, true);
    assert.equal(res2.active, true);
    assert.ok(sess.takeover.journal.before?.url, "journal.before must be populated before setTakeover returns");

    // 2. P2-5: In-flight CodeModeSession download committed during Release is flushed before finalize() snapshots downloads!
    assert.ok(typeof downloadListener === "function", "CodeModeSession must bind page download listener");
    downloadListener({
      suggestedFilename: () => "human-invoice.pdf",
      saveAs: async (tmpPath) => {
        await new Promise((r) => setTimeout(r, 100));
        fs.writeFileSync(tmpPath, "PDF-BYTES");
      },
    });
    const relRec = await host.releaseTakeover(sess, "released");
    assert.equal(relRec.humanActions.downloads.length, 1, "finalize() must await in-flight download flush");
    assert.equal(relRec.humanActions.downloads[0].name, "human-invoice.pdf");

    // 3. P2-9 Part A: compactJsonPayload trims verbose humanTakeover arrays to stay within maxBytes while keeping core fields!
    const hugeTakeover = {
      takeoverId: 7,
      reason: "released",
      startedAt: "2026-12-08T10:00:00Z",
      releasedAt: "2026-12-08T10:00:15Z",
      durationMs: 15_000,
      before: { url: "https://app.example.com/start", title: "Start", tabCount: 1, activeTabIndex: 0 },
      after: {
        url: "https://app.example.com/done",
        title: "Done",
        tabCount: 8,
        activeTabIndex: 0,
        tabs: Array.from({ length: 8 }, (_, i) => ({
          index: i,
          url: `https://app.example.com/tab-${i}/${"x".repeat(60)}`,
          title: `Verbose Tab Title ${i} ${"y".repeat(40)}`,
        })),
      },
      humanActions: {
        navigations: Array.from({ length: 15 }, (_, i) => ({
          from: `https://app.example.com/p${i}`,
          to: `https://app.example.com/p${i + 1}`,
          source: "page",
        })),
        clicks: Array.from({ length: 20 }, (_, i) => ({ x: i, y: i, tag: "button", text: `Action Button ${i} ${"z".repeat(30)}` })),
        inputs: Array.from({ length: 20 }, (_, i) => ({
          tag: "input",
          type: "text",
          field: `Field ${i}`,
          valuePreview: "v".repeat(60),
        })),
        keys: Array.from({ length: 15 }, () => "Enter"),
        tabEvents: Array.from({ length: 15 }, (_, i) => ({ kind: "opened", url: `https://app.example.com/new-${i}` })),
        viewportChanged: null,
        downloads: [{ name: "human-invoice.pdf", remotePath: "/run/agbr-files/s/downloads/human-invoice.pdf", sizeBytes: 9, sha256: "abc" }],
        totalEvents: 85,
        summary: "User filled 20 fields, clicked 20 buttons, downloaded human-invoice.pdf (15.0s).",
      },
    };
    const compacted = compactJsonPayload(
      {
        result: "r".repeat(5000),
        logs: Array.from({ length: 20 }, (_, i) => `log-${i}-${"m".repeat(50)}`),
        url: "https://app.example.com/done",
        title: "Done",
        downloads: [],
        humanTakeover: hugeTakeover,
      },
      1024
    );
    assert.ok(Buffer.byteLength(compacted, "utf8") <= 1024, `compacted exceeded 1024 bytes: ${Buffer.byteLength(compacted, "utf8")}`);
    const parsedCompact = JSON.parse(compacted);
    assert.ok(parsedCompact.humanTakeover.humanActions.summary.includes("human-invoice.pdf"));
    assert.equal(parsedCompact.humanTakeover.before.url, "https://app.example.com/start");
    assert.equal(parsedCompact.humanTakeover.after.url, "https://app.example.com/done");
    assert.equal(parsedCompact.humanTakeover.humanActions.downloads[0].name, "human-invoice.pdf");
    assert.equal(hugeTakeover.humanActions.clicks.length, 20, "compactJsonPayload must not mutate caller humanTakeover");

    // 3b. Even with an abnormally long download path at minimum cap=1024, compactJsonPayload strictly stays <= 1024 bytes!
    const extremeDownloadTakeover = {
      ...hugeTakeover,
      before: { url: `https://app.example.com/${"a".repeat(200)}`, title: "Start", tabCount: 1, activeTabIndex: 0 },
      after: { url: `https://app.example.com/${"b".repeat(200)}`, title: "Done", tabCount: 1, activeTabIndex: 0 },
      humanActions: {
        ...hugeTakeover.humanActions,
        downloads: [
          {
            name: `invoice-${"x".repeat(160)}.pdf`,
            remotePath: `/run/agbr-files/sess/downloads/invoice-${"y".repeat(450)}.pdf`,
            sizeBytes: 999,
            sha256: "f".repeat(64),
          },
        ],
      },
    };
    const extremeCompacted = compactJsonPayload(
      {
        result: "r".repeat(5000),
        logs: [],
        url: `https://app.example.com/${"c".repeat(200)}`,
        title: "Extreme",
        downloads: [],
        humanTakeover: extremeDownloadTakeover,
      },
      1024
    );
    assert.ok(
      Buffer.byteLength(extremeCompacted, "utf8") <= 1024,
      `extreme compacted exceeded 1024 bytes: ${Buffer.byteLength(extremeCompacted, "utf8")}`
    );
    assert.equal(
      extremeDownloadTakeover.humanActions.downloads[0].sha256.length,
      64,
      "compactJsonPayload must not mutate download objects"
    );

    // 4. P2-9 Part B: HTTP 413 response_too_large restores lastCompletedTakeover.acknowledged=false and clears pendingTakeoverDownloads!
    // relRec from step 2 is currently unacknowledged and contains human-invoice.pdf!
    assert.equal(sess.lastCompletedTakeover.acknowledged, false);
    const tooBigRes = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'A'.repeat(6000);", maxBytes: 8192 } },
    });
    assert.equal(tooBigRes.status, 413);
    assert.equal(tooBigRes.json.error.data.code, "response_too_large");
    assert.equal(sess.lastCompletedTakeover.acknowledged, false, "HTTP 413 must restore lastCompletedTakeover.acknowledged=false");
    assert.equal(sess.pendingTakeoverDownloads, null, "HTTP 413 must clear pendingTakeoverDownloads so next call isn't polluted");

    // Follow-up smaller browser_execute now cleanly delivers humanTakeover + x-agbr-downloads once!
    const followUp = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'small';" } },
    });
    assert.equal(followUp.status, 200);
    const followData = JSON.parse(followUp.json.result.content[0].text);
    assert.ok(followData.humanTakeover, "follow-up browser_execute after 413 must still receive humanTakeover");
    assert.ok(followUp.headers.get("x-agbr-downloads"), "follow-up browser_execute after 413 must carry x-agbr-downloads");

    // 4b. HTTP 413 when takeover finalized *during* the browser_execute call also restores acknowledged=false & clears pendingTakeoverDownloads!
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    const origFin4b = sess.takeover.journal.finalize.bind(sess.takeover.journal);
    sess.takeover.journal.finalize = async (reason) => {
      await new Promise((r) => setTimeout(r, 70));
      const rec = await origFin4b(reason);
      rec.humanActions.downloads = [{ name: "mid-413.pdf", remotePath: "/run/agbr-files/s/mid-413.pdf", sizeBytes: 7, sha256: "abc" }];
      return rec;
    };
    const rel4b = host.releaseTakeover(sess, "released");
    const midTooBig = await postMcp(sid, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return 'B'.repeat(6000);", maxBytes: 8192 } },
    });
    await rel4b;
    assert.equal(midTooBig.status, 413);
    assert.equal(sess.lastCompletedTakeover.acknowledged, false, "413 for takeover finalized mid-call must restore acknowledged=false");
    assert.equal(sess.pendingTakeoverDownloads, null, "413 for takeover finalized mid-call must clear pendingTakeoverDownloads");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
