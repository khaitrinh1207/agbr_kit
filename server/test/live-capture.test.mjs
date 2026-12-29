// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Real Chromium, real MCP transport: what an agent declares and does, as the Live View receives it.
import assert from "node:assert/strict";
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

const PAGE = `data:text/html,${encodeURIComponent(`<title>Form</title>
<form aria-label="Watchlist"><label for="n">List name</label><input id="n">
<label for="p">Password</label><input id="p" type="password"><button type="button">Save watchlist</button></form>`)}`;

async function withHost(mode, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-capture-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 4096 * 1024 * 1024, workingSetPct: 2.5 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const pool = new WorkerPool({ warmWorkers: 1, maxWorkers: 1, shmReapIntervalMs: 0 });
  await pool.start();
  const host = new McpHost({ admission, pool, files, toolMode: mode });
  const server = http.createServer((req, res) => {
    host.handleMcpPost(req, res).catch((err) => sendStructuredError(res, err));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  let sessionId = "";
  let nextId = 1;
  const rpc = async (method, params) => {
    const resp = await fetch(`http://127.0.0.1:${server.address().port}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json", "X-AGBR-Client-Id": "dev-1", "X-AGBR-Tunnel-Id": "tun-1",
        ...(sessionId ? { "Mcp-Session-Id": sessionId } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }),
    });
    sessionId ||= resp.headers.get("mcp-session-id") || "";
    const text = await resp.text();
    return text ? JSON.parse(text) : null;
  };
  try {
    await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } });
    const session = () => host.sessions.get(sessionId);
    const journal = () => session().liveJournal.readPage(null, "owner").entries;
    const summary = async () => (await host.listLiveSessions("dev-1"))[0];
    const tool = async (name, args, meta) => rpc("tools/call", { name, arguments: args, ...(meta ? { _meta: meta } : {}) });
    await fn({ tool, journal, summary, session });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await host.close();
    await pool.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const skip = process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" && "set AGBR_RUN_CHROMIUM_TESTS=1 inside the Playwright container";

test("Code Mode: the declared model and each real action follow the tab that was acted on", { skip }, async () => {
  await withHost("code", async ({ tool, journal, summary }) => {
    const run = (code, args = {}, meta) => tool("browser_execute", { code, ...args }, meta);
    const first = await run(`await browser.goto(${JSON.stringify(PAGE)});
      await browser.fill("#n", "Backend tools");
      await browser.fill("#p", "PWMARKER");
      await browser.click({ role: "button", name: "Save watchlist" });
      return browser.value("#n");`, { model_id: "model-one" });
    assert.ok(!first.result.isError, JSON.stringify(first));
    await run(`await browser.newTab(); await browser.eval(() => 1); return 1;`, {}, { "agbr-kit/model-id": "model-two" });

    let live = await summary();
    assert.deepEqual(live.pages.map((p) => p.model?.modelId ?? null), ["model-one", "model-two"]);
    assert.equal(live.model.modelId, "model-two");
    assert.equal(live.model.state, "last");

    await run(`const [a] = await browser.tabs(); await browser.switchTab(a.tabId); await browser.click("#n"); return 1;`);
    live = await summary();
    assert.equal(live.pages[0].model.modelId, null, "an undeclared call shows Unknown model, not the old one");
    assert.equal(live.pages[1].model.modelId, "model-two");

    const conflict = await run(`await browser.fill("#n", "NEVER"); return 1;`, { model_id: "a" }, { "agbr-kit/model-id": "b" });
    assert.ok(conflict.result?.isError || conflict.error, JSON.stringify(conflict));

    const entries = journal();
    assert.ok(!entries.some((e) => e.value === "NEVER"), "a conflicting declaration is rejected before acting");
    assert.deepEqual(entries.slice(0, 4).map((e) => [e.action, e.label ?? null, e.state]), [
      ["goto", null, "done"],
      ["fill", "List name", "done"],
      ["fill", "Password", "done"],
      ["click", "Save watchlist", "done"],
    ]);
    assert.equal(entries[1].value, "Backend tools");
    assert.equal(entries[1].verified, true);
    assert.equal(entries[1].field.formName, "Watchlist");
    assert.ok(entries[2].withheld);
    assert.ok(!JSON.stringify(entries).includes("PWMARKER"));
    assert.ok(entries.some((e) => e.action === "script"));
    assert.ok(journal().length >= 7);
    assert.ok(live.journalVersion > 0);
  });
});

test("Classic: metadata declares the model and structured tools are journaled with field evidence", { skip }, async () => {
  await withHost("classic", async ({ tool, journal, summary }) => {
    const meta = { "agbr-kit/model-id": "classic-model" };
    const nav = await tool("browser_navigate", { url: PAGE }, meta);
    assert.ok(!nav.error && !nav.result.isError, JSON.stringify(nav));
    const snap = await tool("browser_snapshot", {}, meta);
    const text = JSON.stringify(snap.result);
    const refOf = (re) => re.exec(text)?.[1];
    const nameRef = refOf(/textbox \\?"List name\\?"[^\]]*\[ref=(e\d+)\]/);
    const passRef = refOf(/textbox \\?"Password\\?"[^\]]*\[ref=(e\d+)\]/);
    const buttonRef = refOf(/button \\?"Save watchlist\\?"[^\]]*\[ref=(e\d+)\]/);
    assert.ok(nameRef && passRef && buttonRef, text);

    await tool("browser_fill_form", { fields: [
      { name: "List name", type: "textbox", target: nameRef, value: "Classic list" },
      { name: "Password", type: "textbox", target: passRef, value: "PWMARKER" },
    ] }, meta);
    await tool("browser_click", { element: "AGENTTEXT", target: buttonRef }, meta);
    await tool("browser_evaluate", { function: "() => 'SCRIPTMARKER'" }, meta);

    const entries = journal();
    assert.deepEqual(entries.map((e) => [e.action, e.label ?? null]), [
      ["goto", null], ["fill", "List name"], ["fill", "Password"], ["click", "Save watchlist"], ["script", null],
    ]);
    assert.equal(entries[1].value, "Classic list");
    assert.equal(entries[1].verified, true);
    assert.ok(entries[2].withheld);
    const raw = JSON.stringify(entries);
    assert.ok(!raw.includes("PWMARKER") && !raw.includes("SCRIPTMARKER") && !raw.includes("AGENTTEXT"));
    assert.equal((await summary()).model.modelId, "classic-model");
  });
});
