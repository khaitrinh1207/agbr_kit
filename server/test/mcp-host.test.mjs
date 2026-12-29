// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AdmissionController } from "../src/admission.mjs";
import { sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { WorkerPool } from "../src/pool.mjs";

async function startHostServer(mcpHost) {
  const server = http.createServer(async (req, res) => {
    try {
      const pathname = new URL(req.url || "/", "http://localhost").pathname;
      if (pathname === "/mcp" && req.method === "POST") {
        await mcpHost.handleMcpPost(req, res);
        return;
      }
      if (pathname === "/mcp" && req.method === "DELETE") {
        await mcpHost.handleMcpDelete(req, res);
        return;
      }
      res.writeHead(404);
      res.end();
    } catch (err) {
      sendStructuredError(res, err);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("McpHost enforces lazy acquisition, clientId isolation, fast-fail Takeover Lock, 10 MiB cap, and X-AGBR-Downloads", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mcp-host-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 5 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });

  let contextCreatedCount = 0;
  let capturedConfig = null;
  const mockPool = {
    acquireContext: async () => {
      contextCreatedCount += 1;
      return {
        context: { pages: () => [] },
        workerIndex: 0,
        release: async () => {},
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  // Mock transport + MCP server simulating initialize, tools/call, download creation, and oversized output.
  const host = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "classic",
    maxResponseBytes: 4096,
    takeoverIdleMs: 500,
    runCodeTimeoutMs: 120,
    createConnection: async (cfg, contextGetter) => {
      capturedConfig = cfg;
      return {
        connect: async (transport) => {
          transport._contextGetter = contextGetter;
          transport._outputDir = cfg.outputDir;
        },
        close: async () => {},
      };
    },
    createTransport: (sessionId) => ({
      handleRequest: async (_req, res, body) => {
        res.setHeader("Mcp-Session-Id", sessionId);
        res.setHeader("Content-Type", "application/json");
        if (body.method === "initialize") {
          res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26" } }));
          return;
        }
        if (body.method === "tools/call") {
          if (body.params?.name === "trigger_download") {
            fs.writeFileSync(path.join(files.downloadsDir(sessionId), "export.csv"), "k,v\n1,2\n");
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: "downloaded" }] } }));
            return;
          }
          if (body.params?.name === "huge_output") {
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { data: "X".repeat(5000) } }));
            return;
          }
          if (body.params?.name === "browser_run_code_unsafe") {
            await new Promise((r) => setTimeout(r, 400));
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
            return;
          }
          res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
          return;
        }
        res.statusCode = 202;
        res.end();
      },
      close: async () => {},
    }),
  });

  const srv = await startHostServer(host);
  try {
    // 1. Initialize creates session WITHOUT eagerly allocating a Chromium context
    const initResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initResp.status, 200);
    const sessionId = initResp.headers.get("mcp-session-id");
    assert.ok(sessionId);
    assert.equal(contextCreatedCount, 0);
    assert.equal(capturedConfig.browser.isolated, false);
    assert.equal(capturedConfig.filePaths, "absolute");
    assert.equal(capturedConfig.allowUnrestrictedFileAccess, true);
    assert.equal(capturedConfig.ignoreRoots, true);

    // 2. Cross-client hijack returns 403 session_forbidden
    const hijackResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-evil",
        "X-AGBR-Tunnel-Id": "tunnel-2",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "browser_click" } }),
    });
    assert.equal(hijackResp.status, 403);
    assert.equal((await hijackResp.json()).code, "session_forbidden");

    // 3. Download emits out-of-band X-AGBR-Downloads header
    const dlCall = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "trigger_download" } }),
    });
    assert.equal(dlCall.status, 200);
    const dlHdr = dlCall.headers.get("x-agbr-downloads");
    assert.ok(dlHdr, "expected X-AGBR-Downloads header");
    const parsedDl = JSON.parse(Buffer.from(dlHdr, "base64").toString("utf8"));
    assert.equal(parsedDl.length, 1);
    assert.equal(parsedDl[0].name, "export.csv");

    // 4. Oversized response returns 413 response_too_large
    const hugeCall = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "huge_output" } }),
    });
    assert.equal(hugeCall.status, 413);
    assert.equal((await hugeCall.json()).error.data.code, "response_too_large");

    // 5. Slow browser_run_code_unsafe hits 504 run_code_timeout
    const timeoutCall = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "browser_run_code_unsafe" } }),
    });
    assert.equal(timeoutCall.status, 504);
    assert.equal((await timeoutCall.json()).code, "run_code_timeout");

    // 6. Fast-fail Takeover Lock returns 409 human_takeover_active immediately
    const lockRes = await host.setTakeover(sessionId, "client-a", { active: true, viewerId: "v1" });
    assert.equal(lockRes.active, true);

    const lockedCall = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "browser_click" } }),
    });
    assert.equal(lockedCall.status, 409);
    assert.equal((await lockedCall.json()).error.data.code, "human_takeover_active");

    // Second viewer cannot hijack lock
    await assert.rejects(
      () => host.setTakeover(sessionId, "client-a", { active: true, viewerId: "v2" }),
      (err) => err.code === "human_takeover_active"
    );

    // Release unlocks immediately
    await host.setTakeover(sessionId, "client-a", { active: false, viewerId: "v1" });
    const unlockedCall = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sessionId,
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "browser_click" } }),
    });
    assert.equal(unlockedCall.status, 200);

    // 7. closeTunnelSessions closes only matching tunnelId
    const secondInit = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tunnel-2",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "initialize", params: {} }),
    });
    const secondSession = secondInit.headers.get("mcp-session-id");
    await host.closeTunnelSessions("tunnel-1");
    assert.throws(() => host.getSessionForClient(sessionId, "client-a"), (err) => err.code === "session_not_found");
    assert.equal(host.getSessionForClient(secondSession, "client-a").id, secondSession);
    assert.equal(fs.existsSync(files.sessionDir(sessionId)), false);
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Real @playwright/mcp integration: createConnection, browser_run_code_unsafe, and shared WorkerPool isolation", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 inside Playwright container to run real @playwright/mcp test");
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-real-mcp-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 4096 * 1024 * 1024, workingSetPct: 2.5 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const pool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    targetSessionsPerWorker: 4,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 60, // force packing both sessions onto 1 shared Chromium worker
  });
  await pool.start();

  const host = new McpHost({ admission, pool, files, toolMode: "classic" });
  const srv = await startHostServer(host);

  const postMcp = async ({ sessionId = null, clientId, tunnelId, payload }) => {
    const headers = {
      "Content-Type": "application/json",
      "X-AGBR-Client-Id": clientId,
      "X-AGBR-Tunnel-Id": tunnelId,
    };
    if (sessionId) headers["Mcp-Session-Id"] = sessionId;
    const resp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
    const text = await resp.text();
    return { status: resp.status, headers: resp.headers, json: text ? JSON.parse(text) : null };
  };

  try {
    // Initialize Session 1
    const firstInit = await postMcp({
      clientId: "dev-1",
      tunnelId: "tun-1",
      payload: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "test-agent", version: "1.0.0" },
        },
      },
    });
    assert.equal(firstInit.status, 200);
    const firstSession = firstInit.headers.get("mcp-session-id");
    assert.ok(firstSession);

    await postMcp({
      sessionId: firstSession,
      clientId: "dev-1",
      tunnelId: "tun-1",
      payload: { jsonrpc: "2.0", method: "notifications/initialized" },
    });

    // tools/list confirms browser_file_upload and browser_run_code_unsafe are exposed
    const firstTools = await postMcp({
      sessionId: firstSession,
      clientId: "dev-1",
      tunnelId: "tun-1",
      payload: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    });
    assert.equal(firstTools.status, 200);
    const toolNames = (firstTools.json.result?.tools || []).map((x) => x.name);
    assert.ok(toolNames.includes("browser_navigate"), `missing browser_navigate in ${toolNames}`);
    assert.ok(toolNames.includes("browser_file_upload"), `missing browser_file_upload in ${toolNames}`);
    assert.ok(
      toolNames.includes("browser_run_code_unsafe") || toolNames.includes("browser_run_code"),
      `missing run_code tool in ${toolNames}`
    );

    // Navigate Session 1 to a data URL
    const firstNav = await postMcp({
      sessionId: firstSession,
      clientId: "dev-1",
      tunnelId: "tun-1",
      payload: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "browser_navigate", arguments: { url: "data:text/html,<title>S1</title><h1>Session 1</h1>" } },
      },
    });
    assert.equal(firstNav.status, 200);
    assert.equal(firstNav.json.error, undefined);

    // Initialize Session 2 on same shared Chromium worker
    const secondInit = await postMcp({
      clientId: "dev-1",
      tunnelId: "tun-2",
      payload: {
        jsonrpc: "2.0",
        id: 10,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "test-agent-2", version: "1.0.0" },
        },
      },
    });
    const secondSession = secondInit.headers.get("mcp-session-id");
    await postMcp({
      sessionId: secondSession,
      clientId: "dev-1",
      tunnelId: "tun-2",
      payload: { jsonrpc: "2.0", method: "notifications/initialized" },
    });

    // Close Session 1 via DELETE /mcp — shared Chromium worker MUST stay alive for Session 2!
    const firstDelete = await fetch(`${srv.baseUrl}/mcp`, {
      method: "DELETE",
      headers: { "Mcp-Session-Id": firstSession, "X-AGBR-Client-Id": "dev-1" },
    });
    assert.equal(firstDelete.status, 204);
    assert.equal(fs.existsSync(files.sessionDir(firstSession)), false);

    // Session 2 still executes tools on the shared browser
    const secondNav = await postMcp({
      sessionId: secondSession,
      clientId: "dev-1",
      tunnelId: "tun-2",
      payload: {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "browser_navigate", arguments: { url: "data:text/html,<title>S2</title><h1>Session 2</h1>" } },
      },
    });
    assert.equal(secondNav.status, 200);
    assert.equal(secondNav.json.error, undefined);
    assert.equal(pool.stats().active, 1);
  } finally {
    await srv.close();
    await host.close();
    await pool.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost enforces Classic Mode file read/write confinement, MCP_ALLOW_MODE_OVERRIDE=false, and failed initialize cleanup", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mcp-sec-"));
  const files = new FileStagingStore({
    baseDir: tmpDir,
    maxFileBytes: 1024,
    maxSessionBytes: 1500,
    readFreeMiB: () => 4096,
  });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 50 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 2 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const mockPool = {
    acquireContext: async () => ({ context: { pages: () => [] }, release: async () => {} }),
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  let failInitOnce = true;
  const classicHost = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "classic",
    createConnection: async () => ({ connect: async () => {}, close: async () => {} }),
    createTransport: (sessionId) => ({
      handleRequest: async (_req, res, body) => {
        res.setHeader("Mcp-Session-Id", sessionId);
        res.setHeader("Content-Type", "application/json");
        if (body.method === "initialize" && failInitOnce) {
          failInitOnce = false;
          res.statusCode = 400;
          res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code: -32600, message: "bad init" } }));
          return;
        }
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
      },
      close: async () => {},
    }),
  });
  const lockedHost = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "code",
    allowModeOverride: false,
  });

  const srvClassic = await startHostServer(classicHost);
  const srvLocked = await startHostServer(lockedHost);
  try {
    // 1. Failed initialize cleans up session and omits Mcp-Session-Id
    const badInit = await fetch(`${srvClassic.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(badInit.status, 400);
    assert.equal(badInit.headers.get("mcp-session-id"), null);
    assert.equal(classicHost.sessions.size, 0);

    // 2. Classic Mode blocks unstaged browser_file_upload and escaping filename arguments (403)
    const okInit = await fetch(`${srvClassic.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: {} }),
    });
    const sid = okInit.headers.get("mcp-session-id");
    assert.ok(sid);

    const badRead = await fetch(`${srvClassic.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sid,
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "t1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "browser_file_upload", arguments: { paths: ["/etc/passwd"] } },
      }),
    });
    assert.equal(badRead.status, 403);
    assert.equal((await badRead.json()).error.data.code, "upload_outside_root");

    const badWrite = await fetch(`${srvClassic.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sid,
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "t1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "browser_take_screenshot", arguments: { filename: "../escape.png" } },
      }),
    });
    assert.equal(badWrite.status, 403);
    assert.equal((await badWrite.json()).error.data.code, "upload_outside_root");

    // 3. allowModeOverride: false rejects ?mode=classic on a Code Mode server with 403
    const deniedOverride = await fetch(`${srvLocked.baseUrl}/mcp?mode=classic`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t2" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "initialize", params: {} }),
    });
    assert.equal(deniedOverride.status, 403);
    assert.equal((await deniedOverride.json()).code, "session_forbidden");

    // 4. FileStagingStore.commitDownload enforces per-file 1024B and per-session 1500B quotas atomically
    const dl1 = await files.commitDownload(sid, "a.bin", async (p) => fs.writeFileSync(p, Buffer.alloc(900, 1)));
    assert.equal(dl1.name, "a.bin");
    await assert.rejects(
      () => files.commitDownload(sid, "b.bin", async (p) => fs.writeFileSync(p, Buffer.alloc(900, 2))),
      (err) => err.code === "session_quota_exceeded"
    );
  } finally {
    await srvClassic.close();
    await srvLocked.close();
    await classicHost.close();
    await lockedHost.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost reconciles tunnelLocalPorts on initialize, serializes permission toggles, and prunes orphaned entries", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mcp-lp-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 50 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 2 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });

  const acquiredFlags = [];
  const permEvents = [];
  let permInFlight = 0;
  let maxPermInFlight = 0;

  const mockPool = {
    acquireContext: async ({ allowLoopbackNetwork }) => {
      acquiredFlags.push(allowLoopbackNetwork);
      return {
        context: { pages: () => [], on: () => {}, off: () => {}, close: async () => {} },
        workerIndex: 0,
        setLoopbackPermission: async (granted) => {
          permInFlight += 1;
          maxPermInFlight = Math.max(maxPermInFlight, permInFlight);
          permEvents.push(`start:${granted}`);
          await new Promise((r) => setTimeout(r, granted ? 35 : 5));
          permEvents.push(`end:${granted}`);
          permInFlight -= 1;
          return true;
        },
        release: async () => {},
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  const host = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "code",
    sessionTtlMs: 25,
  });
  const srv = await startHostServer(host);

  try {
    // 1. Stale tunnelLocalPorts=true must NOT override authoritative initialize header (absent => false).
    await host.setTunnelLocalPorts("tun-stale", true);
    const initResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "tun-stale",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } },
      }),
    });
    assert.equal(initResp.status, 200);
    const sid = initResp.headers.get("mcp-session-id");

    // Materialize context -> must inherit allowLoopbackNetwork=false (not stale true).
    await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sid,
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "tun-stale",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "browser_execute", arguments: { code: "return (await browser.tabs()).length;" } },
      }),
    });
    assert.deepEqual(acquiredFlags, [false]);

    // 2. Concurrent setTunnelLocalPorts toggles serialize cleanly per session (no overlapping CDP sends).
    await Promise.all([
      host.setTunnelLocalPorts("tun-stale", true),
      host.setTunnelLocalPorts("tun-stale", false),
    ]);
    assert.equal(maxPermInFlight, 1, "per-session setLoopbackPermission calls must be serialized");
    assert.deepEqual(permEvents, ["start:true", "end:true", "start:false", "end:false"]);

    // 3. Transient CDP failure in setLoopbackPermission is retried once and succeeds.
    let failOnce = true;
    const activeSess = host.sessions.get(sid);
    const origSetPerm = activeSess.setLoopbackPermission;
    let retryAttempts = 0;
    activeSess.setLoopbackPermission = async (granted) => {
      retryAttempts += 1;
      if (failOnce) {
        failOnce = false;
        throw new Error("transient CDP disconnect");
      }
      return origSetPerm(granted);
    };
    await host.setTunnelLocalPorts("tun-stale", true);
    assert.equal(retryAttempts, 2, "expected one automatic retry after transient CDP error");

    // 4. Orphaned tunnelLocalPorts entries with no active sessions are pruned on reapExpiredSessions().
    await host.setTunnelLocalPorts("tun-orphan", true);
    assert.equal(host.tunnelLocalPorts.has("tun-orphan"), true);
    await new Promise((r) => setTimeout(r, 40));
    await host.reapExpiredSessions();
    assert.equal(host.sessions.size, 0);
    assert.equal(host.tunnelLocalPorts.size, 0, "orphaned tunnelLocalPorts entries must be pruned");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost protects in-flight initialize tunnel from reapExpiredSessions pruning concurrent localPorts updates", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mcphost-init-race-"));
  const files = new FileStagingStore({ baseDir: tmpDir });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 200 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 10 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });

  const acquiredFlags = [];
  const context = Object.assign(new EventEmitter(), { pages: () => [], close: async () => {} });
  const mockPool = {
    acquireContext: async ({ allowLoopbackNetwork }) => {
      acquiredFlags.push(allowLoopbackNetwork);
      return {
        context,
        workerIndex: 0,
        setLoopbackPermission: async () => true,
        release: async () => {},
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  let markConnStarted;
  const connStarted = new Promise((resolve) => {
    markConnStarted = resolve;
  });
  let finishConn;
  const connGate = new Promise((resolve) => {
    finishConn = resolve;
  });

  const host = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "classic",
    sessionTtlMs: 30_000,
    createConnection: async (_cfg, ensureContext) => {
      markConnStarted();
      await connGate;
      let boundTransport = null;
      return {
        connect: async (t) => {
          boundTransport = t;
          t.handleRequest = async (_req, res, body) => {
            if (body.method === "tools/call") {
              await ensureContext();
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
          };
        },
        close: async () => {
          await boundTransport?.close?.();
        },
      };
    },
  });
  const srv = await startHostServer(host);

  try {
    const initPromise = fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "tun-init-race",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } },
      }),
    });

    await connStarted;
    // While #createSession is suspended, enable localPorts and trigger reapExpiredSessions().
    await host.setTunnelLocalPorts("tun-init-race", true);
    await host.reapExpiredSessions();
    assert.equal(
      host.tunnelLocalPorts.get("tun-init-race"),
      true,
      "reapExpiredSessions must not prune tunnelLocalPorts for an in-flight initialize"
    );

    finishConn();
    const initResp = await initPromise;
    assert.equal(initResp.status, 200);
    const sid = initResp.headers.get("mcp-session-id");

    // Materialize context -> must observe allowLoopbackNetwork=true from concurrent update.
    const callResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sid,
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "tun-init-race",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "browser_snapshot", arguments: {} },
      }),
    });
    assert.equal(callResp.status, 200);
    assert.deepEqual(acquiredFlags, [true]);
    assert.equal(admission.snapshot().startingReservations, 1);
    context.emit("pageload", { url: () => "about:blank" });
    context.emit("pageload", { url: () => "https://closed.example/", isClosed: () => true });
    const session = host.getSessionForClient(sid, "c1");
    session.context = null;
    context.emit("pageload", { url: () => "https://stale.example/" });
    session.context = context;
    assert.equal(admission.snapshot().startingReservations, 1);
    context.emit("pageload", { url: () => "https://example.org/" });
    assert.equal(admission.snapshot().startingReservations, 0);
    assert.equal(admission.snapshot().activeSessions, 1);
    assert.equal(context.listenerCount("pageload"), 0);
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost supports agentName/sessionName (all paths + short-circuit setSessionName), viewer heartbeat pinning, emergency HD demotion/eviction, and non-blocking parallel listLiveSessions", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-mcphost-live-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  let fakeMemPct = 20;
  let fakeShmPct = 10;
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({
      workingSetBytes: Math.round((fakeMemPct / 100) * 2048 * 1024 * 1024),
      limitBytes: 2048 * 1024 * 1024,
      workingSetPct: fakeMemPct,
    }),
    readShmPct: () => fakeShmPct,
    readFilesFreeMiB: () => 4096,
  });

  let contextAcquires = 0;
  const hungPage = {
    url: () => "https://hung.example/",
    isClosed: () => false,
    title: () => new Promise(() => {}), // hangs forever!
    viewportSize: () => ({ width: 390, height: 844 }),
  };
  const mockPool = {
    acquireContext: async () => {
      contextAcquires += 1;
      return {
        context: { pages: () => [hungPage], on: () => {}, off: () => {}, close: async () => {} },
        workerIndex: 0,
        release: async () => {},
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  const host = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "code",
    sessionTtlMs: 60,
    viewerPinMaxMs: 500,
    viewerDecayGraceMs: 250,
  });
  const srv = await startHostServer(host);

  try {
    // 1. Initialize with ?session_name= & clientInfo -> captured without launching Chromium
    const initA = await fetch(`${srv.baseUrl}/mcp?session_name=checkout-flow`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "antigravity", version: "2.1" } },
      }),
    });
    assert.equal(initA.status, 200);
    const sidA = initA.headers.get("mcp-session-id");
    assert.equal(contextAcquires, 0);

    // 2. browser.setSessionName() MUST short-circuit BEFORE ensurePage() -> contextAcquires stays 0!
    const setNameRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": sidA,
        "X-AGBR-Client-Id": "c1",
        "X-AGBR-Tunnel-Id": "t1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `return await browser.setSessionName("renamed-via-sdk");` },
        },
      }),
    });
    assert.equal(setNameRes.status, 200);
    assert.equal(contextAcquires, 0, "browser.setSessionName must not eagerly spawn Chromium");

    // 3. browser_execute({ session_name }) updates label & idle renameSession works too
    const renameRes = host.renameSession(sidA, "c1", "renamed-idle");
    assert.equal(renameRes.sessionName, "renamed-idle");

    // 4. Initialize second session via _meta.sessionName
    const initB = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t2" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "claude-code", version: "1.0" },
          _meta: { sessionName: "oauth-fix" },
        },
      }),
    });
    const sidB = initB.headers.get("mcp-session-id");

    // Attach hung context to session A to test non-blocking parallel listLiveSessions
    const sessA = host.sessions.get(sidA);
    sessA.context = { pages: () => [hungPage] };
    let hdDemoted = false;
    sessA.activeStream = {
      activePageIndex: 0,
      isHd: () => !hdDemoted,
      demoteFromHd: () => {
        hdDemoted = true;
        return true;
      },
      cleanup: () => {},
      notifyTakeover: () => {},
    };

    const t0 = performance.now();
    const listDefault = await host.listLiveSessions("c1");
    const listMs = performance.now() - t0;
    assert.ok(listMs < 600, `listLiveSessions must not hang on stuck page.title(), took ${listMs}ms`);
    const itemA = listDefault.find((s) => s.id === sidA);
    assert.equal(itemA.sessionName, "renamed-idle");
    assert.equal(itemA.agentName, "antigravity");
    assert.equal(itemA.agentVersion, "2.1");
    assert.deepEqual(itemA.viewport, { width: 390, height: 844 });
    assert.equal(itemA.hdActive, true);
    assert.equal(
      listDefault.find((s) => s.id === sidB),
      undefined,
      "session without active browser context must be hidden from Live View"
    );

    // Optional includeIdle exposes idle metadata; attaching an open page makes sidB visible in Live View too.
    const listWithIdle = await host.listLiveSessions("c1", { includeIdle: true });
    const itemBIdle = listWithIdle.find((s) => s.id === sidB);
    assert.equal(itemBIdle.sessionName, "oauth-fix");
    assert.equal(itemBIdle.agentName, "claude-code");

    const sessB = host.sessions.get(sidB);
    let pageBClosed = false;
    sessB.context = {
      pages: () => [{ url: () => "https://oauth.example/", title: async () => "OAuth", isClosed: () => pageBClosed }],
    };
    const listWithBActive = await host.listLiveSessions("c1");
    const itemB = listWithBActive.find((s) => s.id === sidB);
    assert.equal(itemB.sessionName, "oauth-fix");
    assert.equal(itemB.agentName, "claude-code");
    // Closing all tabs hides sidB from Live View immediately.
    pageBClosed = true;
    assert.equal((await host.listLiveSessions("c1")).find((s) => s.id === sidB), undefined);
    sessB.context = null;

    // 5. Viewer heartbeat extends session A past normal 60ms TTL while unpinned session B expires
    const hb = host.heartbeatLiveSessions("c1", [sidA, "non-existent"]);
    assert.deepEqual(hb.extended, [sidA]);
    assert.deepEqual(hb.expired, ["non-existent"]);

    await new Promise((r) => setTimeout(r, 85));
    await host.reapExpiredSessions();
    assert.ok(host.sessions.has(sidA), "viewer-pinned session A must survive normal TTL");
    assert.equal(host.sessions.has(sidB), false, "unpinned session B must expire after TTL");

    // 6. Emergency RAM pressure (>=90%) demotes HD stream first and evicts passive viewer-pinned session past normal TTL
    fakeMemPct = 92;
    const press = await host.enforceResourcePressure(Date.now());
    assert.equal(press.demotedHd, 1);
    assert.equal(hdDemoted, true);
    assert.deepEqual(press.evicted, [sidA]);
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost Round 2: timezone/locale query validation, browser.resetContext (short-circuit, Live View suspend/rebind, admission reuse, failure cleanup), and Takeover exemption for browser_docs", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-host-r2-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  let slotAcquireCount = 0;
  let slotReleaseCount = 0;
  const admission = {
    acquireSlot: async () => {
      slotAcquireCount += 1;
      let released = false;
      return () => {
        if (!released) {
          released = true;
          slotReleaseCount += 1;
        }
      };
    },
    snapshot: () => ({ activeSessions: slotAcquireCount - slotReleaseCount, queuedSessions: 0, memoryWorkingSetPct: 10, effectiveMemoryPct: 10, shmPct: 5, filesFreeMiB: 4096 }),
    reserveGrowth: () => () => {},
    close: () => {},
  };

  const acquireCalls = [];
  const lifecycleEvents = [];
  let failNextAcquire = false;
  let ctxCounter = 0;
  let ctxReleaseCounter = 0;

  const mockPool = {
    acquireContext: async (opts) => {
      acquireCalls.push(opts);
      lifecycleEvents.push(`acquire:${opts.timezoneId || "default"}:${opts.locale || "default"}`);
      if (failNextAcquire) {
        failNextAcquire = false;
        throw new Error("simulated acquireContext failure");
      }
      const id = ++ctxCounter;
      const pages = [];
      const ctx = {
        id,
        on: () => {},
        off: () => {},
        pages: () => pages,
        newPage: async () => {
          const pg = {
            on: () => {},
            off: () => {},
            url: () => `https://ctx-${id}.example/`,
            title: async () => `Ctx ${id}`,
            isClosed: () => false,
            setViewportSize: async (vp) => {
              lifecycleEvents.push(`viewport:${id}:${vp.width}x${vp.height}`);
            },
          };
          pages.push(pg);
          return pg;
        },
      };
      let released = false;
      return {
        context: ctx,
        workerIndex: 0,
        setLoopbackPermission: async (enabled) => {
          lifecycleEvents.push(`loopback:${id}:${enabled}`);
        },
        release: async () => {
          if (!released) {
            released = true;
            ctxReleaseCounter += 1;
          }
          lifecycleEvents.push(`release:${id}`);
        },
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code" });
  const srv = await startHostServer(host);

  try {
    // 1. Invalid timezone / locale rejected with 400 on initialize (zero session leak)
    const badTz = await fetch(`${srv.baseUrl}/mcp?timezone=Mars/Olympus`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(badTz.status, 400);
    assert.equal(host.sessions.size, 0);

    const badLoc = await fetch(`${srv.baseUrl}/mcp?locale=bad!!!locale`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(badLoc.status, 400);
    assert.equal(host.sessions.size, 0);

    // 2. Valid ?timezone=&locale= stored on session and passed to pool.acquireContext
    const initOk = await fetch(`${srv.baseUrl}/mcp?timezone=Asia/Ho_Chi_Minh&locale=vi-VN`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(initOk.status, 200);
    const sid = initOk.headers.get("mcp-session-id");
    await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1", "Mcp-Session-Id": sid },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });

    const callTool = async (id, name, args) => {
      const r = await fetch(`${srv.baseUrl}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1", "Mcp-Session-Id": sid },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }),
      });
      return { status: r.status, json: await r.json(), downloads: r.headers.get("x-agbr-downloads") };
    };

    const staged = await files.commitDownload(sid, "remote.txt", p => fs.writeFileSync(p, "hello"));
    host.sessions.get(sid).codeModeSession.savedDownloads.push(staged);
    const remote = await callTool(71, "browser_execute", { remoteOnly: true, code: 'return browser.previewFile("remote.txt")' });
    assert.equal(remote.downloads, null);
    assert.equal(JSON.parse(remote.json.result.content[0].text).result.text, "hello");
    const failed = await callTool(72, "browser_execute", { remoteOnly: true, code: 'await browser.exportFile("remote.txt"); throw Error("stop")' });
    assert.equal(failed.downloads, null);
    const exported = await callTool(73, "browser_execute", { remoteOnly: true, code: 'return browser.exportFile("remote.txt")' });
    assert.equal(JSON.parse(Buffer.from(exported.downloads, "base64"))[0].name, "remote.txt");

    // 3. browser.resetContext BEFORE any browser call short-circuits without spawning Chromium!
    const preReset = await callTool(4, "browser_execute", {
      code: `return await browser.resetContext({ locale: "en-US" });`,
    });
    assert.equal(preReset.status, 200);
    const preParsed = JSON.parse(preReset.json.result.content[0].text);
    assert.deepEqual(preParsed.result, { ok: true, reset: false, timezoneId: "Asia/Ho_Chi_Minh", locale: "en-US" });
    assert.equal(acquireCalls.length, 0, "short-circuit resetContext must not acquire Chromium context");

    // 4. First real browser call spawns context 1 with Asia/Ho_Chi_Minh + en-US
    const firstUrl = await callTool(5, "browser_execute", { code: `return await browser.url();` });
    assert.equal(firstUrl.status, 200);
    assert.equal(acquireCalls.length, 1);
    assert.equal(acquireCalls[0].timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(acquireCalls[0].locale, "en-US");
    assert.equal(slotAcquireCount, 1);

    // Attach mock Live View stream to verify suspendForContextReset BEFORE releaseContext, and rebindContext AFTER page 0!
    const sess = host.sessions.get(sid);
    sess.activeStream = {
      activePageIndex: 0,
      suspendForContextReset: async () => { lifecycleEvents.push("stream:suspend"); },
      rebindContext: async (newCtx) => { lifecycleEvents.push(`stream:rebind:${newCtx.id}`); },
      cleanup: (reason) => { lifecycleEvents.push(`stream:cleanup:${reason}`); },
      notifyTakeover: () => {},
      notifyAgentAction: () => {},
    };

    lifecycleEvents.length = 0;
    const midReset = await callTool(6, "browser_execute", {
      code: `return await browser.resetContext({ locale: "ja-JP" });`,
    });
    assert.equal(midReset.status, 200);
    const midParsed = JSON.parse(midReset.json.result.content[0].text);
    assert.deepEqual(midParsed.result, { ok: true, reset: true, timezoneId: "Asia/Ho_Chi_Minh", locale: "ja-JP" });
    assert.equal(slotAcquireCount, 1, "resetContext must reuse existing admission slot");
    assert.equal(slotReleaseCount, 0, "resetContext must not release admission slot on success");
    assert.deepEqual(lifecycleEvents, [
      "stream:suspend",
      "release:1",
      "acquire:Asia/Ho_Chi_Minh:ja-JP",
      "viewport:2:1920x1080",
      "stream:rebind:2",
    ]);

    // 5. Passing null / "" resets timezoneId and locale back to server defaults
    const clearReset = await callTool(7, "browser_execute", {
      code: `return await browser.resetContext({ timezoneId: null, locale: "" });`,
    });
    assert.equal(clearReset.status, 200);
    const clearParsed = JSON.parse(clearReset.json.result.content[0].text);
    assert.deepEqual(clearParsed.result, { ok: true, reset: true, timezoneId: null, locale: null });
    assert.equal(acquireCalls.at(-1).timezoneId, "");
    assert.equal(acquireCalls.at(-1).locale, "");

    // 6. Takeover Lock fast-fails browser_execute with 409 (without mutating lastAction/HUD), while read-only browser_docs succeeds with 200!
    const pushedDuringTakeover = [];
    sess.activeStream.notifyAgentAction = (act) => pushedDuringTakeover.push(act);
    const prevAction = sess.lastAction;
    await host.setTakeover(sid, "c1", { active: true, viewerId: "v-1" });
    const blockedExec = await callTool(8, "browser_execute", { code: `return 1;` });
    assert.equal(blockedExec.status, 409);
    assert.equal(blockedExec.json.error.data.code, "human_takeover_active");
    assert.equal(pushedDuringTakeover.length, 0, "409-blocked call must not emit notifyAgentAction");
    assert.equal(sess.lastAction, prevAction, "409-blocked call must not overwrite session.lastAction");

    const allowedDocs = await callTool(9, "browser_docs", { topic: "storage" });
    assert.equal(allowedDocs.status, 200);
    assert.match(allowedDocs.json.result.content[0].text, /resetContext/);
    await host.setTakeover(sid, "c1", { active: false, viewerId: "v-1" });

    // 7. Concurrent resetContext + browser.url() (Promise.all) MUST NOT leak slots or contexts!
    const origAcquire = mockPool.acquireContext;
    mockPool.acquireContext = async (opts) => {
      await new Promise((r) => setTimeout(r, 25));
      return origAcquire(opts);
    };
    const slotsBeforeRace = slotAcquireCount;
    const raceRes = await callTool(10, "browser_execute", {
      code: `return await Promise.all([browser.resetContext({ timezoneId: "UTC" }), browser.url()]);`,
    });
    assert.equal(raceRes.status, 200);
    assert.notEqual(raceRes.json.result.isError, true, `unexpected error in concurrent resetContext+url: ${JSON.stringify(raceRes.json)}`);
    assert.equal(slotAcquireCount, slotsBeforeRace, "concurrent resetContext+url must not acquire a second admission slot");
    mockPool.acquireContext = origAcquire;

    // 8. When acquireContext throws during resetContext, admission slot and suspended stream clean up cleanly
    failNextAcquire = true;
    lifecycleEvents.length = 0;
    const failedReset = await callTool(11, "browser_execute", {
      code: `return await browser.resetContext({ timezoneId: "UTC" });`,
    });
    assert.equal(failedReset.status, 200);
    assert.equal(failedReset.json.result.isError, true);
    assert.equal(slotReleaseCount, 1, "failed resetContext must release admission slot");
    assert.ok(lifecycleEvents.includes("stream:cleanup:Context reset failed"));

    // Verify zero leaked admission slots or contexts after closeSession
    await host.closeSession(sid);
    assert.equal(slotAcquireCount - slotReleaseCount, 0, "expected 0 leaked admission slots after closeSession");
    assert.equal(ctxCounter, ctxReleaseCounter, "expected every created context to be released");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost applies server-wide defaultTimezoneId and defaultLocale and restores them on resetContext(null/empty)", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-host-tz-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = {
    acquireSlot: async () => () => {},
    snapshot: () => ({ activeSessions: 0, queuedSessions: 0, memoryWorkingSetPct: 10, effectiveMemoryPct: 10, shmPct: 5, filesFreeMiB: 4096 }),
    reserveGrowth: () => () => {},
    close: () => {},
  };
  const acquiredOpts = [];
  const mockPool = {
    acquireContext: async (opts) => {
      acquiredOpts.push(opts);
      const pages = [{ url: () => "about:blank", title: async () => "", on: () => {}, isClosed: () => false }];
      return {
        context: {
          pages: () => pages,
          newPage: async () => pages[0],
          on: () => {},
          off: () => {},
          close: async () => {},
        },
        workerIndex: 0,
        release: async () => {},
      };
    },
  };
  const host = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "code",
    defaultTimezoneId: "Asia/Ho_Chi_Minh",
    defaultLocale: "vi-VN",
  });
  const srv = await startHostServer(host);
  try {
    const rDefault = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } }),
    });
    assert.equal(rDefault.status, 200);
    const sDef = host.sessions.get(rDefault.headers.get("mcp-session-id"));
    assert.equal(sDef.timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(sDef.locale, "vi-VN");

    const rOverride = await fetch(`${srv.baseUrl}/mcp?timezone=UTC&locale=en-US`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } }),
    });
    assert.equal(rOverride.status, 200);
    const ovrSid = rOverride.headers.get("mcp-session-id");
    const sOvr = host.sessions.get(ovrSid);
    assert.equal(sOvr.timezoneId, "UTC");
    assert.equal(sOvr.locale, "en-US");

    // 1. resetContext({ timezoneId: null, locale: null }) BEFORE context materialization restores server defaults!
    const preResetResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": ovrSid,
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `return await browser.resetContext({ timezoneId: null, locale: null });` },
        },
      }),
    });
    assert.equal(preResetResp.status, 200);
    const preResetJson = await preResetResp.json();
    const preResetResult = JSON.parse(preResetJson.result.content[0].text).result;
    assert.equal(preResetResult.timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(preResetResult.locale, "vi-VN");
    assert.equal(sOvr.timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(sOvr.locale, "vi-VN");

    // 2. Materialize context with custom UTC/en-US, then resetContext({ timezoneId: "", locale: "" }) restores server defaults!
    const overrideResp = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": ovrSid,
        "x-agbr-client-id": "c1",
        "x-agbr-tunnel-id": "t1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `
              await browser.tabs();
              await browser.resetContext({ timezoneId: "UTC", locale: "en-US" });
              return await browser.resetContext({ timezoneId: "", locale: "" });
            `,
          },
        },
      }),
    });
    assert.equal(overrideResp.status, 200);
    const postResetJson = await overrideResp.json();
    const postResetResult = JSON.parse(postResetJson.result.content[0].text).result;
    assert.equal(postResetResult.timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(postResetResult.locale, "vi-VN");
    assert.equal(acquiredOpts.at(-1).timezoneId, "Asia/Ho_Chi_Minh");
    assert.equal(acquiredOpts.at(-1).locale, "vi-VN");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("McpHost setTakeover keeps takeover.ready=false until in-flight calls drain and journal.start() completes", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-host-tk-ready-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 10 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const mockPool = {
    acquireContext: async () => ({
      context: { pages: () => [], on: () => {}, off: () => {} },
      release: async () => {},
    }),
    stats: () => ({ warm: 1, active: 0, total: 1 }),
    close: async () => {},
  };
  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code" });
  const srv = await startHostServer(host);

  try {
    const init = await fetch(`${srv.baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1", "X-AGBR-Tunnel-Id": "t1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } }),
    });
    const sid = init.headers.get("mcp-session-id");
    const sess = host.sessions.get(sid);

    let finishInFlight;
    const inFlight = new Promise((resolve) => {
      finishInFlight = resolve;
    });
    sess.inFlightCalls.add(inFlight);

    const tkPromise = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sess.takeover.active, true, "takeover.active must claim lock immediately to reject new agent calls");
    assert.equal(sess.takeover.ready, false, "takeover.ready MUST remain false while in-flight call is still draining");

    finishInFlight();
    const res = await tkPromise;
    assert.equal(res.active, true);
    assert.equal(sess.takeover.ready, true, "takeover.ready must flip true only after drain and journal.start()");

    await host.releaseTakeover(sess, "released");
    assert.equal(sess.takeover.active, false);
    assert.equal(sess.takeover.ready, false);
    await host.consumePendingTakeoverSummary(sess);

    // Regression: closing session mid-setTakeover drain must immediately wake waitForAcquire waiters!
    const waitAcquirePromise = host.waitForTakeoverRelease(sid, "c1", { timeoutMs: 10_000, waitForAcquire: true });
    let finishInFlight2;
    const inFlight2 = new Promise((resolve) => {
      finishInFlight2 = resolve;
    });
    sess.inFlightCalls.add(inFlight2);
    const tkDrainPromise = host.setTakeover(sid, "c1", { active: true, viewerId: "v1" }).catch(() => null);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sess.takeover.active, true);
    assert.equal(sess.takeover.ready, false);

    const closeStart = performance.now();
    await host.closeSession(sid);
    finishInFlight2();
    const waitOutcome = await waitAcquirePromise;
    await tkDrainPromise;
    assert.equal(waitOutcome.status, "session_closed", `expected session_closed immediately, got ${JSON.stringify(waitOutcome)}`);
    assert.ok(performance.now() - closeStart < 1500, "closeSession during drain must wake acquireWaiters immediately");
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("emergency eviction follows the admission ceiling of large containers and shields Takeover longer", async (t) => {
  let snap;
  const admission = { snapshot: () => snap };
  const host = new McpHost({ admission, pool: {}, files: {}, toolMode: "code" });
  t.after(() => host.close());
  const idle = (takeover) => ({ id: "s", closed: false, inFlightCalls: new Set(), lastAgentActivityAt: 0,
    takeover: { active: takeover }, activeStream: null });
  host.closeSession = async (id) => { host.sessions.delete(id); };
  const evicts = async (values, { takeover = false, ceiling, fallback } = {}) => {
    admission.memoryAdmissionPct = fallback;
    snap = { queuedSessions: 0, memoryWorkingSetPct: 0, effectiveMemoryPct: 0, shmPct: 0,
      ...(ceiling === undefined ? {} : { thresholds: { memoryAdmissionPct: ceiling } }), ...values };
    host.sessions.clear();
    host.sessions.set("s", idle(takeover));
    return (await host.enforceResourcePressure(Date.now())).evicted.length === 1;
  };
  const at = (memoryWorkingSetPct, options) => evicts({ memoryWorkingSetPct }, options);

  // [ceiling, ordinary eviction threshold, Takeover eviction threshold]
  for (const [ceiling, ordinary, held] of [[80, 90, 95], [90, 90, 95], [95, 95, 97.5], [96, 96, 98]]) {
    assert.equal(await at(ordinary - 0.1, { ceiling }), false, `ceiling ${ceiling}: below ${ordinary}`);
    assert.equal(await at(ordinary, { ceiling }), true, `ceiling ${ceiling}: at ${ordinary}`);
    assert.equal(await at(held - 0.1, { ceiling, takeover: true }), false, `ceiling ${ceiling}: Takeover below ${held}`);
    assert.equal(await at(held, { ceiling, takeover: true }), true, `ceiling ${ceiling}: Takeover at ${held}`);
  }
  for (const mem of [90, 95]) assert.equal(await at(mem, { ceiling: 96 }), false);
  assert.equal(await at(97.5, { ceiling: 96, takeover: true }), false);

  // Without a ceiling in the snapshot: the controller's own, then 90.
  assert.equal(await at(95.9, { fallback: 96 }), false);
  assert.equal(await at(96, { fallback: 96 }), true);
  assert.equal(await at(89.9, {}), false);
  assert.equal(await at(90, {}), true);

  // SHM pressure and queued sessions keep their rules.
  assert.equal(await evicts({ shmPct: 80 }, { ceiling: 96 }), true);
  assert.equal(await evicts({ shmPct: 89 }, { ceiling: 96, takeover: true }), false);
  assert.equal(await evicts({ shmPct: 90 }, { ceiling: 96, takeover: true }), true);
  assert.equal(await evicts({ queuedSessions: 1, effectiveMemoryPct: 94 }, { ceiling: 95 }), false);
  assert.equal(await evicts({ queuedSessions: 1, effectiveMemoryPct: 95 }, { ceiling: 95 }), true);
});

test("emergency eviction uses the exact byte budget of automatic sizing and guesses nothing from an invalid reading", async (t) => {
  const GIB = 1024 ** 3;
  let snap;
  const host = new McpHost({ admission: { snapshot: () => snap }, pool: {}, files: {}, toolMode: "code" });
  t.after(() => host.close());
  host.closeSession = async (id) => { host.sessions.delete(id); };
  const pressure = async (memoryBudget, { takeover = false, shmPct = 0, queuedSessions = 0, pct }) => {
    snap = { memoryBudget, shmPct, queuedSessions, memoryWorkingSetPct: pct, effectiveMemoryPct: pct,
      thresholds: { memoryAdmissionPct: 50 } };
    host.sessions.clear();
    host.sessions.set("s", { id: "s", closed: false, inFlightCalls: new Set(), lastAgentActivityAt: 0,
      takeover: { active: takeover }, activeStream: { isHd: () => true, demoteFromHd: () => true } });
    return host.enforceResourcePressure(Date.now());
  };
  // Percentages are display only with a byte budget, so each call gets ones which point the other way.
  const check = async (expected, budget, options, label) => {
    const out = await pressure(budget, { ...options, pct: expected ? 0 : 100 });
    assert.equal(out.evicted.length === 1, expected, label);
  };
  const bytes = (limitBytes, ceilingBytes, workingSetBytes, effectiveBytes = workingSetBytes) =>
    ({ limitBytes, ceilingBytes, workingSetBytes, effectiveBytes });

  const anchors = [[3, 2.75], [7, 6.5], [14.5, 14], [30, 29], [62, 61], [94, 93], [254, 253]];
  for (const [limit, ceiling] of anchors.map((pair) => pair.map((gib) => gib * GIB))) {
    const mid = (limit + ceiling) / 2;
    const label = `${limit / GIB} GiB`;
    await check(false, bytes(limit, ceiling, ceiling - 1), {}, `${label}: 1 byte below the ceiling`);
    await check(true, bytes(limit, ceiling, ceiling), {}, `${label}: at the ceiling`);
    await check(false, bytes(limit, ceiling, mid - 1), { takeover: true }, `${label}: Takeover below midpoint`);
    await check(true, bytes(limit, ceiling, mid), { takeover: true }, `${label}: Takeover at midpoint`);
    const queued = { queuedSessions: 1 };
    await check(false, bytes(limit, ceiling, 0, ceiling - 1), queued, `${label}: queued below the ceiling`);
    await check(true, bytes(limit, ceiling, 0, ceiling), queued, `${label}: queued at the ceiling`);
  }

  // Sizes which are no multiple of a MiB, with a midpoint between two bytes.
  const odd = 3 * GIB + 3;
  const ceiling = 2816 * 1024 ** 2;
  await check(false, bytes(odd, ceiling, Math.floor((odd + ceiling) / 2)), { takeover: true }, "under midpoint");
  await check(true, bytes(odd, ceiling, Math.ceil((odd + ceiling) / 2)), { takeover: true }, "over midpoint");

  for (const [name, budget] of [["low", bytes(odd, ceiling, 0)], ["invalid", null]]) {
    await check(true, budget, { shmPct: 80 }, `${name}: SHM pressure`);
    await check(false, budget, { shmPct: 89, takeover: true }, `${name}: Takeover under SHM 89`);
    await check(true, budget, { shmPct: 90, takeover: true }, `${name}: Takeover under SHM 90`);
  }

  await check(false, null, {}, "invalid reading");
  await check(false, null, { queuedSessions: 1 }, "invalid reading with a queue");
  assert.equal((await pressure(null, { queuedSessions: 1, pct: 100 })).demotedHd, 1);
  assert.equal((await pressure(null, { pct: 100 })).demotedHd, 0);
});
