// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import http from "node:http";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { spawnMCPClient } from "./mcp-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  const candidates = [
    process.env.PLAYWRIGHT_PKG,
    path.join(REPO_ROOT, "server", "node_modules", "playwright-core"),
    "/app/node_modules/playwright-core",
    "playwright-core",
  ].filter(Boolean);
  for (const mod of candidates) {
    try {
      return req(mod);
    } catch {
      /* try next */
    }
  }
  throw new Error(`Unable to resolve playwright-core from candidates: ${candidates.join(", ")}`);
}
const { chromium } = loadPlaywright();
const BIN = process.env.AGBR_BIN || path.join(REPO_ROOT, "bin", "agbr");
const PROFILES_FILE = process.env.AGBR_E2E_PROFILES_FILE || path.join(REPO_ROOT, ".run", "profiles.json");
const FIXTURE_HOST = process.env.AGBR_E2E_FIXTURE_HOST || "172.18.0.1";
const FIXTURE_PORT = Number(process.env.AGBR_E2E_FIXTURE_PORT || 0);

function startIMEFixtureServer() {
  const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Live UI IME Test</title></head>
<body style="font-family:sans-serif;padding:24px;">
  <h1>Takeover & Vietnamese IME Target</h1>
  <input id="vi-input" type="text" style="width:400px;height:40px;font-size:20px;" autofocus />
  <button id="target-btn" type="button">Target Button</button>
  <input id="file-input" type="file" onchange="document.getElementById('vi-input').focus()" />
  <span id="btn-clicks">0</span>
  <script>
    let c = 0;
    document.getElementById("target-btn").addEventListener("click", () => {
      c += 1;
      document.getElementById("btn-clicks").textContent = String(c);
    });
    document.getElementById("vi-input").focus();
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(FIXTURE_PORT, "0.0.0.0", () => resolve({ server, port: server.address().port }));
  });
}

function spawnMCP(opts = {}) {
  return spawnMCPClient({
    binPath: BIN,
    profile: "local",
    profilesFile: PROFILES_FILE,
    mode: opts.mode || "",
    clientName: "e2e-live-ui",
  });
}

function spawnUI() {
  const proc = spawn(BIN, ["ui", "--profile", "local", "--profiles-file", PROFILES_FILE, "--no-open"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
  const urlPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`agbr ui did not print URL: ${stderr}`)), 15000);
    const rl = readline.createInterface({ input: proc.stdout });
    rl.on("line", (line) => {
      const m = line.match(/(http:\/\/127\.0\.0\.1:\d+\/\?nonce=\S+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`agbr ui exited early (${code}): ${stderr}`));
    });
  });

  return {
    urlPromise,
    async close() {
      proc.kill("SIGTERM");
      await new Promise((r) => proc.on("exit", r));
    },
  };
}

test("E2E-6: Live View nonce->cookie, tab switch, fast-fail Takeover Lock, Vietnamese IME & detach", async () => {
  const { server, port } = await startIMEFixtureServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const mcp = spawnMCP({ mode: "classic" });
  const uiProc = spawnUI();
  let browser;

  try {
    await mcp.init();
    const nav = await mcp.callTool("browser_navigate", { url: fixtureUrl });
    assert.ok(!nav.error && !nav.result?.isError);
    assert.ok(JSON.stringify(nav).includes("Live UI IME Test"), `IME fixture did not load: ${JSON.stringify(nav)}`);

    // Focus #vi-input and also open a second tab to verify tab switching
    await mcp.callTool("browser_run_code_unsafe", {
      code: `async (page) => {
        await page.focus('#vi-input');
        const secondTab = await page.context().newPage();
        await secondTab.setContent('<title>Second Tab</title><h1>Tab Two</h1>');
        await page.bringToFront();
        return 'ready';
      }`,
    });

    const nonceUrl = await uiProc.urlPromise;

    browser = await chromium.launch({ headless: true });
    const ctx = await browser.newContext();
    const viewer = await ctx.newPage();

    // 1. Navigate to one-time ?nonce= URL -> redirects to / with HttpOnly SameSite=Strict cookie
    await viewer.goto(nonceUrl, { waitUntil: "domcontentloaded" });
    assert.ok(!viewer.url().includes("nonce="), `expected redirect stripping ?nonce=, got ${viewer.url()}`);

    const cookies = await ctx.cookies();
    const uiCookie = cookies.find((c) => c.name === "agbr_ui");
    assert.ok(uiCookie && uiCookie.httpOnly && uiCookie.sameSite === "Strict", `unexpected cookie: ${JSON.stringify(cookies)}`);

    // 2. Second use of the SAME ?nonce= URL must fail with 401
    const reuseResp = await fetch(nonceUrl, { redirect: "manual" });
    assert.equal(reuseResp.status, 401, "expected reused ?nonce= to return 401");

    // 3. Wait for live canvas frames and multi-tab strip
    await viewer.waitForSelector("#screen-canvas.visible", { timeout: 15000 });
    await viewer.waitForSelector(".tab-btn", { timeout: 10000 });
    const tabCount = await viewer.locator(".tab-btn").count();
    assert.ok(tabCount >= 2, `expected >= 2 tabs in tab strip, got ${tabCount}`);

    // Switch to tab 2 and back to tab 1
    await viewer.locator(".tab-btn").nth(1).click();
    await viewer.waitForTimeout(400);
    await viewer.locator(".tab-btn").nth(0).click();
    await viewer.waitForTimeout(400);

    // 4. Click Take Control -> verify agent tool call fast-fails with human_takeover_active
    await viewer.locator("#takeover-btn").locator("..").hover();
    await viewer.click("#takeover-btn");
    await viewer.waitForSelector("#takeover-banner.visible", { timeout: 10000 });

    const takeoverStartedAt = performance.now();
    const blockedCall = await mcp.callTool("browser_snapshot", {});
    const fastFailMs = performance.now() - takeoverStartedAt;
    assert.ok(
      JSON.stringify(blockedCall).includes("human_takeover_active"),
      `expected human_takeover_active during takeover, got ${JSON.stringify(blockedCall)}`
    );
    assert.ok(fastFailMs < 3000, `expected fast-fail during takeover, took ${fastFailMs}ms`);

    // 5. Vietnamese IME compositionend on hidden <textarea id="ime-proxy"> -> Input.insertText
    await viewer.evaluate(() => {
      const ta = document.getElementById("ime-proxy");
      ta.focus();
      ta.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
      ta.value = "Tiếng Việt";
      ta.dispatchEvent(new CompositionEvent("compositionend", { data: "Tiếng Việt" }));
    });
    await viewer.waitForTimeout(500);

    // 6. Click the SAME lit #takeover-btn inside the viewport dock to Release Control -> verify agent can read exact Vietnamese string
    assert.equal(await viewer.locator("#takeover-btn").getAttribute("aria-pressed"), "true");
    await viewer.locator("#takeover-btn").locator("..").hover();
    await viewer.click("#takeover-btn");
    await viewer.waitForSelector("#takeover-banner", { state: "hidden", timeout: 10000 });
    assert.equal(await viewer.locator("#takeover-btn").getAttribute("aria-pressed"), "false");

    const readBack = await mcp.callTool("browser_run_code_unsafe", {
      code: `async (page) => page.locator('#vi-input').inputValue()`,
    });
    assert.ok(
      JSON.stringify(readBack).includes("Tiếng Việt"),
      `expected 'Tiếng Việt' in remote #vi-input via IME Input.insertText, got ${JSON.stringify(readBack)}`
    );

    // 7. Close viewer -> verify session remains healthy and responsive after CDP detach
    await viewer.close();
    await new Promise((r) => setTimeout(r, 500));
    const afterDetach = await mcp.callTool("browser_snapshot", {});
    assert.ok(!afterDetach.error && !afterDetach.result?.isError, "agent session broken after viewer close");
  } finally {
    if (browser) await browser.close();
    await uiProc.close();
    await mcp.closeGraceful();
    server.close();
  }
});

test("E2E-11: Zero-terminal browser_live_view MCP tool, mid-script Code Mode Takeover abort, and Vietnamese IME", async () => {
  const { server, port } = await startIMEFixtureServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const mcp = spawnMCP({ mode: "code" });
  let browser;

  try {
    await mcp.init();

    // The fixture returns focus to the IME target after the human uploads a file.
    const nav = await mcp.callTool("browser_execute", {
      code: `
        await browser.goto(${JSON.stringify(fixtureUrl)});
        await browser.focus("#file-input");
        return await browser.title();
      `,
    });
    assert.ok(!nav.error && !nav.result?.isError, `Code Mode nav failed: ${JSON.stringify(nav)}`);

    // Trigger Live View directly via the client-local MCP tool `browser_live_view`
    const lvRes = await mcp.callTool("browser_live_view", { open: false });
    assert.ok(!lvRes.error && !lvRes.result?.isError, `browser_live_view failed: ${JSON.stringify(lvRes)}`);
    const lvText = lvRes.result.content[0].text;
    const urlMatch = lvText.match(/(http:\/\/127\.0\.0\.1:\d+\/\?nonce=[^\s#]+#session=[^\s]+)/);
    assert.ok(urlMatch, `expected ?nonce=...#session=... URL in browser_live_view output: ${lvText}`);
    const nonceUrl = urlMatch[1];

    browser = await chromium.launch({ headless: true });
    const ctx = await browser.newContext();
    const viewer = await ctx.newPage();

    await viewer.goto(nonceUrl, { waitUntil: "domcontentloaded" });
    await viewer.waitForSelector("#screen-canvas.visible", { timeout: 15000 });

    // Start a long-running browser_execute script, then click Take Control mid-flight
    const longExecPromise = mcp.callTool("browser_execute", {
      code: `await browser.sleep(8000); return "should-not-finish";`,
    });
    await viewer.waitForTimeout(250);

    const t0 = performance.now();
    await viewer.locator("#takeover-btn").locator("..").hover();
    await viewer.click("#takeover-btn");
    await viewer.waitForSelector("#takeover-banner.visible", { timeout: 10000 });
    const abortedRes = await longExecPromise;
    const abortMs = performance.now() - t0;

    assert.ok(
      JSON.stringify(abortedRes).includes("human_takeover_active"),
      `expected mid-script human_takeover_active, got ${JSON.stringify(abortedRes)}`
    );
    assert.ok(abortMs < 2000, `expected fast mid-script Takeover abort, took ${abortMs.toFixed(1)}ms`);

    const uploaded = viewer.waitForResponse(resp => resp.url().includes("/api/live/upload/"));
    await viewer.locator("#live-file-input").setInputFiles({
      name: "báo cáo.txt", mimeType: "text/plain", buffer: Buffer.from("fixture"),
    });
    const result = await (await uploaded).json();
    assert.equal(result.via, "focused-input");
    assert.equal(result.name, "báo cáo.txt");

    // Agent calls browser_wait_for_release while Takeover is held -> blocks until user clicks lit #takeover-btn to Release!
    const waitReleasePromise = mcp.callTool("browser_wait_for_release", { timeoutMs: 15000 });
    await viewer.waitForTimeout(150);

    // Vietnamese IME round-trip while Takeover is held
    await viewer.evaluate(() => {
      const ta = document.getElementById("ime-proxy");
      ta.focus();
      ta.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
      ta.value = "Tiếng Việt";
      ta.dispatchEvent(new CompositionEvent("compositionend", { data: "Tiếng Việt" }));
    });
    await viewer.waitForTimeout(500);

    // Toggle Release by clicking the lit #takeover-btn inside the viewport dock!
    assert.equal(await viewer.locator("#takeover-btn").getAttribute("aria-pressed"), "true");
    await viewer.locator("#takeover-btn").locator("..").hover();
    await viewer.click("#takeover-btn");
    await viewer.waitForSelector("#takeover-banner", { state: "hidden", timeout: 10000 });

    const waitRes = await waitReleasePromise;
    assert.ok(!waitRes.error && !waitRes.result?.isError, `browser_wait_for_release failed: ${JSON.stringify(waitRes)}`);
    const waitData = JSON.parse(waitRes.result.content[0].text);
    assert.equal(waitData.status, "released");
    assert.ok(
      JSON.stringify(waitData.humanActions || {}).includes("Tiếng Việt"),
      `expected Vietnamese IME text in humanActions summary, got ${JSON.stringify(waitData)}`
    );

    const readBack = await mcp.callTool("browser_execute", {
      code: `return await browser.value("#vi-input");`,
    });
    assert.ok(!readBack.error && !readBack.result?.isError);
    assert.equal(JSON.parse(readBack.result.content[0].text).result, "Tiếng Việt");
    const file = await mcp.callTool("browser_execute", {
      code: `return browser.eval(() => document.getElementById("file-input").files[0].name);`,
    });
    assert.equal(JSON.parse(file.result.content[0].text).result, "báo cáo.txt");
  } finally {
    if (browser) await browser.close();
    await mcp.closeGraceful();
    server.close();
  }
});
