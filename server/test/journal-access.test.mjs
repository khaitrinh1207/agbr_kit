// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// End-to-end over the browser core's UDS routes: the headers below are the ones only the gateway can set.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AdmissionController } from "../src/admission.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { createBrowserServer } from "../src/index.mjs";
import { McpHost } from "../src/mcp-host.mjs";

const MARK = "OWNERMARKER-value";
const OWNER = "tunnel-owner";
const VIEWER = "tunnel-viewer";

async function withApp(fn, hostOptions = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-ja-"));
  const socketPath = path.join(tmpDir, "browser.sock");
  const filesDir = path.join(tmpDir, "files");
  const files = new FileStagingStore({ baseDir: filesDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir,
    readMemory: () => ({ workingSetBytes: 1, limitBytes: 2048 * 1024 * 1024, workingSetPct: 1 }),
    readShmPct: () => 1,
    readFilesFreeMiB: () => 4096,
  });
  const pool = {
    startVerified: async () => {},
    stats: () => ({ warm: 1, active: 1, max: 6, draining: 0, total: 1 }),
    acquireContext: async () => ({ context: { pages: () => [] }, release: async () => {} }),
    close: async () => {},
  };
  const mcpHost = new McpHost({
    admission, pool, files, toolMode: "classic",
    createConnection: async () => ({ connect: async () => {}, close: async () => {} }),
    createTransport: (sessionId) => ({
      handleRequest: async (_req, res, body) => {
        res.setHeader("Mcp-Session-Id", sessionId);
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }));
      },
      close: async () => {},
    }),
    ...hostOptions,
  });
  const app = createBrowserServer({ socketPath, filesBaseDir: filesDir, files, admission, pool, mcpHost });
  await app.start();

  const call = (reqPath, { body, clientId = "client-shared", tunnelId = VIEWER, method = "POST", headers = {} } = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request({
        socketPath, method, path: reqPath,
        headers: {
          "Content-Type": "application/json", "X-AGBR-Client-Id": clientId,
          ...(tunnelId ? { "X-AGBR-Tunnel-Id": tunnelId } : {}), ...headers,
        },
      }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode, headers: res.headers, text, json: text ? JSON.parse(text) : null });
        });
      });
      req.on("error", reject);
      if (body !== undefined) req.write(JSON.stringify(body));
      req.end();
    });

  async function openSession(tunnelId = OWNER) {
    const init = await call("/mcp?session_name=checkout", {
      tunnelId, body: { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    });
    const sid = init.headers["mcp-session-id"];
    const journal = mcpHost.sessions.get(sid).liveJournal;
    assert.ok(journal, "every session owns a live journal");
    const identity = { tabId: "t-aaaaaaaaaaaaaaaa", contextGeneration: 1 };
    journal.finishAction(journal.beginAction(identity, {
      action: "fill", label: "Package", value: MARK, field: { key: "d|f|e", formKey: "d|f" },
    }), "done", { verified: true });
    return sid;
  }

  const read = (sid, body = {}, opts = {}) => call(`/api/live/journal/${sid}`, { body, ...opts });
  const request = async (sid, opts = {}) =>
    (await call(`/api/live/journal-access/${sid}`, { body: { action: "request" }, ...opts })).json;
  const approve = (code, confirm, opts = {}) =>
    call("/api/live/journal-approve", { body: { code, confirm }, tunnelId: OWNER, ...opts });

  try {
    await fn({ call, mcpHost, openSession, read, request, approve });
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const assertViewer = (res, why) => {
  assert.equal(res.status, 200, why);
  assert.equal(res.json.access, "viewer", why);
  assert.ok(!res.text.includes(MARK), why);
  assert.equal(res.json.entries[0].label, "Package", why);
  assert.equal(res.headers["cache-control"], "no-store", why);
};

test("owner_only_even_with_shared_key: values need an approval over the session-creating tunnel", async () => {
  await withApp(async ({ openSession, read, request, approve, call }) => {
    const sid = await openSession();
    assertViewer(await read(sid), "no ticket");
    assertViewer(await read(sid, {}, { tunnelId: OWNER }), "the creating tunnel alone is not a viewer approval");

    const pending = await request(sid);
    assert.match(pending.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.ok(pending.ticket.length >= 32);
    assertViewer(await read(sid, { ticket: pending.ticket }), "pending is not approved");

    for (const [opts, why] of [
      [{ tunnelId: VIEWER }, "the viewer's own tunnel"],
      [{ tunnelId: "tunnel-stranger" }, "another machine with the same key"],
      [{ tunnelId: "" }, "no tunnel"],
      [{ clientId: "client-other" }, "another key on a forged tunnel id"],
    ]) {
      const denied = await approve(pending.code, true, opts);
      assert.equal(denied.status, 404, why);
      assert.ok(!denied.text.includes(sid), why);
    }
    assertViewer(await read(sid, { ticket: pending.ticket }), "still pending");

    const described = await approve(pending.code, false);
    assert.equal(described.status, 200);
    assert.deepEqual(described.json, { sessionId: sid, sessionName: "checkout", approved: false });
    assertViewer(await read(sid, { ticket: pending.ticket }), "describe never grants");

    assert.equal((await approve(pending.code.toLowerCase(), true)).json.approved, true);
    assert.equal((await approve(pending.code, true)).status, 404, "a code is single use");

    const owner = await read(sid, { ticket: pending.ticket });
    assert.equal(owner.json.access, "owner");
    assert.equal(owner.json.entries[0].value, MARK);
    assert.equal(owner.headers["cache-control"], "no-store");

    assertViewer(await read(sid), "shared key without the ticket");
    assertViewer(await read(sid, { ticket: pending.ticket.slice(1) + "x" }), "wrong ticket");
    assertViewer(await read(sid, { ticket: pending.ticket }, { tunnelId: "tunnel-stranger" }), "ticket replayed from another connection");
    assert.equal((await read(sid, { ticket: pending.ticket }, { clientId: "client-other" })).status, 403);

    // Public channels stay value-free.
    const sessions = await call("/api/live/sessions", { method: "GET" });
    assert.ok(!sessions.text.includes(MARK));
    assert.ok(Number(sessions.json.sessions[0]?.journalVersion ?? 1) >= 1);

    // Revocation between two pages.
    await call(`/api/live/journal-access/${sid}`, { body: { action: "revoke", ticket: pending.ticket } });
    assertViewer(await read(sid, { ticket: pending.ticket }), "revoked");
  });
});

test("journal access ends with the viewer connection, the session and the TTL, and never carries over", async () => {
  await withApp(async ({ openSession, read, request, approve, call, mcpHost }) => {
    const sid = await openSession();
    const pending = await request(sid);
    await approve(pending.code, true);
    assert.equal((await read(sid, { ticket: pending.ticket })).json.access, "owner");

    await call(`/internal/tunnels/${VIEWER}`, { method: "DELETE", tunnelId: "", clientId: "" });
    assertViewer(await read(sid, { ticket: pending.ticket }), "viewer tunnel closed");

    const second = await request(sid);
    await mcpHost.closeSession(sid);
    assert.equal((await approve(second.code, true)).status, 404);
    assert.equal((await read(sid, { ticket: pending.ticket })).status, 404);

    const reopened = await openSession();
    assertViewer(await read(reopened, { ticket: pending.ticket }), "same name, new session");
    assert.equal((await approve(second.code, true)).status, 404);
  });
});

test("an expired approval request cannot be approved, and HTTP sessions without a tunnel stay viewer only", async () => {
  await withApp(async ({ openSession, read, request, approve, mcpHost }) => {
    const sid = await openSession();
    const pending = await request(sid);
    mcpHost.journalAccess.now = () => Date.now() + 10 * 60_000;
    assert.equal((await approve(pending.code, true)).status, 404);
    assertViewer(await read(sid, { ticket: pending.ticket }), "expired");
    mcpHost.journalAccess.now = () => Date.now();

    // A Direct HTTP session carries a gateway-minted tunnel id that no connected client owns.
    const direct = await openSession("0b9c6a43-direct-virtual");
    const directRequest = await request(direct);
    assert.equal((await approve(directRequest.code, true)).status, 404);
    assertViewer(await read(direct, { ticket: directRequest.ticket }), "direct");
  });
});
