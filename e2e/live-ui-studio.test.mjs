// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  CODEC_JPEG,
  CODEC_WEBP,
  MSG_TYPE_ACK,
  STREAM_MAGIC,
  acceptWebSocket,
  encodeBinaryScreencastWsFrame,
} from "../server/src/ws.mjs";
import { attachSessionStream } from "../server/src/stream.mjs";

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
      /* next */
    }
  }
  throw new Error(`Unable to resolve playwright-core from: ${candidates.join(", ")}`);
}

const { chromium } = loadPlaywright();
const LIVE_HTML = fs.readFileSync(path.join(REPO_ROOT, "internal", "ui", "assets", "live.html"), "utf8");
const LOGO_PNG = fs.readFileSync(path.join(REPO_ROOT, "internal", "ui", "assets", "logo-mark.png"));
const AGENT_LOGO_DIR = path.join(REPO_ROOT, "internal", "ui", "assets", "agents");

function serveStaticAsset(pathname, res) {
  if (pathname === "/assets/logo.png" || pathname === "/favicon.ico") {
    res.writeHead(200, { "Content-Type": "image/png" });
    res.end(LOGO_PNG);
    return true;
  }
  const file = /^\/assets\/agents\/([a-z0-9-]+\.(png|svg))$/.exec(pathname);
  if (!file || !fs.existsSync(path.join(AGENT_LOGO_DIR, file[1]))) return false;
  res.writeHead(200, { "Content-Type": file[2] === "svg" ? "image/svg+xml" : "image/png" });
  res.end(fs.readFileSync(path.join(AGENT_LOGO_DIR, file[1])));
  return true;
}

async function makeRealTestImageBytes(browser, width, height, color, format) {
  const page = await browser.newPage({ viewport: { width, height } });
  await page.setContent(`<!doctype html><html><body style="margin:0;background:${color};width:${width}px;height:${height}px;"></body></html>`);
  const dataUrl = await page.evaluate(({ w, h, c, fmt }) => {
    const cv = document.createElement("canvas");
    cv.width = w;
    cv.height = h;
    const ctx = cv.getContext("2d");
    ctx.fillStyle = c;
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(20, 20, Math.max(40, w - 40), 30);
    return cv.toDataURL(fmt === "webp" ? "image/webp" : "image/jpeg", 0.8);
  }, { w: width, h: height, c: color, fmt: format });
  await page.close();
  return Buffer.from(dataUrl.split(",")[1], "base64");
}

async function waitForClipboardText(page, expected, { trim = false, timeout = 5000 } = {}) {
  const deadline = Date.now() + timeout;
  let last = null;
  while (Date.now() < deadline) {
    last = await page.evaluate(() => navigator.clipboard.readText());
    const normalized = trim ? last.trim() : last;
    if (normalized === expected) return last;
    await page.waitForTimeout(40);
  }
  assert.equal(trim ? last?.trim() : last, expected, `clipboard did not reach expected value within ${timeout}ms`);
  return last;
}

async function chooseLayout(page, choice) {
  await page.click("#layout-popover-btn");
  await page.click(`#layout-popover [data-layout-choice="${choice}"]`);
}

async function launchTestChromium() {
  if (process.env.CHROME_EXECUTABLE_PATH) {
    return chromium.launch({ headless: true, executablePath: process.env.CHROME_EXECUTABLE_PATH });
  }
  try {
    return await chromium.launch({ headless: true });
  } catch {
    const cacheDir = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
    if (fs.existsSync(cacheDir)) {
      const shells = fs
        .readdirSync(cacheDir)
        .filter((d) => d.startsWith("chromium_headless_shell-"))
        .sort()
        .reverse();
      for (const dir of shells) {
        for (const archDir of ["chrome-headless-shell-mac-arm64", "chrome-headless-shell-mac-x64"]) {
          const bin = path.join(cacheDir, dir, archDir, "chrome-headless-shell");
          if (fs.existsSync(bin)) {
            return chromium.launch({ headless: true, executablePath: bin });
          }
        }
      }
    }
    return chromium.launch({ headless: true, channel: "chrome" });
  }
}

test("Live View Studio UI: CSP nonce, exact AR (0 black bars), Grid/Spotlight DnD, inline Hide, HD guardrail, Inspector Console/Network/Storage+Reveal, Takeover & Vietnamese IME", async () => {
  const browser = await launchTestChromium();

  const jpeg1280x800 = await makeRealTestImageBytes(browser, 1280, 800, "#3b82f6", "jpeg");
  const webp480x300 = await makeRealTestImageBytes(browser, 480, 300, "#06b6d4", "webp");
  const jpeg390x844 = await makeRealTestImageBytes(browser, 390, 844, "#a855f7", "jpeg");
  const webp222x480 = await makeRealTestImageBytes(browser, 222, 480, "#a855f7", "webp");

  const sessions = [
    {
      id: "sess-checkout",
      sessionName: "checkout-payment",
      agentName: "antigravity",
      agentVersion: "2.0",
      toolMode: "code",
      status: "running",
      running: true,
      lastAction: { name: "goto", detail: "https://app.example.com/checkout/payment/confirm", at: new Date().toISOString() },
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1800_000).toISOString(),
      viewerPinned: false,
      takeoverActive: false,
      hasContext: true,
      streamActive: false,
      hdActive: false,
      viewport: { width: 1280, height: 800 },
      pages: [
        { index: 0, url: "https://app.example.com/checkout", title: "Checkout" },
        { index: 1, url: "https://app.example.com/receipt", title: "Receipt" },
      ],
      activePageIndex: 0,
    },
    {
      id: "sess-oauth",
      sessionName: "oauth-fix",
      agentName: "claude-code",
      agentVersion: "1.0",
      toolMode: "code",
      status: "live",
      running: false,
      lastAction: { name: "click", at: new Date().toISOString() },
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1800_000).toISOString(),
      viewerPinned: false,
      takeoverActive: false,
      hasContext: true,
      streamActive: false,
      hdActive: false,
      viewport: { width: 1920, height: 1080 },
      pages: [{ index: 0, url: "https://auth.example.com/login", title: "SSO Login" }],
      activePageIndex: 0,
    },
    {
      id: "sess-mobile",
      sessionName: "mobile-qa",
      agentName: "cursor",
      agentVersion: "1.0",
      toolMode: "code",
      status: "live",
      running: false,
      lastAction: null,
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1800_000).toISOString(),
      viewerPinned: false,
      takeoverActive: false,
      hasContext: true,
      streamActive: false,
      hdActive: false,
      viewport: { width: 390, height: 844 },
      pages: [{ index: 0, url: "https://m.example.com/cart", title: "Mobile Cart" }],
      activePageIndex: 0,
    },
    {
      id: "sess-billing",
      sessionName: "billing-draft",
      agentName: "codex",
      agentVersion: "1.0",
      toolMode: "classic",
      status: "live",
      running: false,
      lastAction: null,
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1800_000).toISOString(),
      viewerPinned: false,
      takeoverActive: false,
      hasContext: true,
      streamActive: false,
      hdActive: false,
      viewport: { width: 1280, height: 800 },
      pages: [{ index: 0, url: "https://billing.example.com/invoices", title: "Invoices" }],
      activePageIndex: 0,
    },
    {
      id: "sess-idle",
      sessionName: "idle-draft",
      agentName: "codex",
      agentVersion: "1.0",
      toolMode: "classic",
      status: "idle",
      running: false,
      lastAction: null,
      createdAt: new Date().toISOString(),
      lastActiveAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1800_000).toISOString(),
      viewerPinned: false,
      takeoverActive: false,
      hasContext: false,
      streamActive: false,
      hdActive: false,
      viewport: { width: 1280, height: 800 },
      pages: [],
      activePageIndex: 0,
    },
  ];

  const wsConnectCounts = new Map();
  const wsConfigsBySession = new Map();
  const wsAllMsgTypesBySession = new Map();
  const wsAcksBySession = new Map();
  const wsClosedSessions = new Set();
  const cdpCalls = [];
  const heartbeatBatches = [];
  const renames = [];
  const viewportChanges = [];
  const activeWsBySession = new Map();
  let frameSeq = 1;

  function sendFrameForSession(sid, ws, cfg) {
    const s = sessions.find((x) => x.id === sid);
    const isPortrait = s.viewport.width < s.viewport.height;
    const isWebp = cfg.format === "webp";
    const imgBuf = isPortrait
      ? (isWebp ? webp222x480 : jpeg390x844)
      : (isWebp ? webp480x300 : jpeg1280x800);
    const seq = frameSeq++;
    const bin = encodeBinaryScreencastWsFrame({
      seq,
      flags: 0,
      codec: isWebp ? CODEC_WEBP : CODEC_JPEG,
      deviceWidth: s.viewport.width,
      deviceHeight: s.viewport.height,
      offsetTop: 0,
      pageScaleFactor: 1,
      sentAtMs: Date.now(),
      jpegBuf: imgBuf,
    });
    ws.sendRawFrame(bin);
    ws.sendJson({
      type: "telemetry",
      rttMs: 18,
      minRttMs: 12,
      fps: cfg.targetFps || 20,
      lastFrameBytes: imgBuf.length,
      inFlight: 1,
      windowSize: 2,
      quality: cfg.quality || 68,
      maxWidth: cfg.maxWidth || 1280,
      maxHeight: cfg.maxHeight || 800,
      targetFps: cfg.targetFps || 20,
      format: cfg.format || "jpeg",
      hd: Boolean(cfg.hd),
    });
  }

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      const html = LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(html);
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({
        sessions,
        health: {
          ok: true,
          protocolVersion: 1,
          serverVersion: "1.0.0",
          playwrightVersion: "1.66.0",
          toolMode: "code",
          workers: { active: 2, warm: 1, max: 6, draining: 0 },
          sessions: { active: 3, queued: 0 },
          memoryWorkingSetPct: 34.5,
          memoryUsedMiB: 1413,
          memoryLimitMiB: 4096,
          memorySource: "cgroup-v2",
          shmPct: 12.0,
          shmUsedMiB: 123,
          shmTotalMiB: 1024,
          cpuPct: 21.4,
          cpuCores: 4,
          loadAvg1m: 0.72,
          filesFreeMiB: 6144,
          uptimeSec: 7540,
          thresholds: { memoryAdmissionPct: 80, shmAdmissionPct: 80, minFilesFreeMiB: 1024, maxSessions: 0 },
        },
      }));
      return;
    }
    const readBody = async () => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    };
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      const body = await readBody();
      heartbeatBatches.push(body.sessionIds || []);
      for (const id of body.sessionIds || []) {
        const s = sessions.find((x) => x.id === id);
        if (s) s.viewerPinned = true;
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, extended: body.sessionIds || [], expired: [] }));
      return;
    }
    const renMatch = u.pathname.match(/^\/api\/live\/rename\/([^/]+)$/);
    if (req.method === "POST" && renMatch) {
      const sid = decodeURIComponent(renMatch[1]);
      const body = await readBody();
      const s = sessions.find((x) => x.id === sid);
      if (s) s.sessionName = body.sessionName;
      renames.push({ sid, sessionName: body.sessionName });
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, id: sid, sessionName: body.sessionName }));
      return;
    }
    const tkMatch = u.pathname.match(/^\/api\/live\/takeover\/([^/]+)$/);
    if (req.method === "POST" && tkMatch) {
      const sid = decodeURIComponent(tkMatch[1]);
      const body = await readBody();
      const s = sessions.find((x) => x.id === sid);
      if (s) s.takeoverActive = Boolean(body.active);
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ active: Boolean(body.active), expiresAt: new Date(Date.now() + 300_000).toISOString() }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url, "http://127.0.0.1");
    const m = u.pathname.match(/^\/api\/live\/stream\/([^/]+)$/);
    if (!m) { socket.destroy(); return; }
    const sid = decodeURIComponent(m[1]);
    const s = sessions.find((x) => x.id === sid);
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;

    wsConnectCounts.set(sid, (wsConnectCounts.get(sid) || 0) + 1);
    wsClosedSessions.delete(sid);
    activeWsBySession.set(sid, ws);
    if (!wsConfigsBySession.has(sid)) wsConfigsBySession.set(sid, []);
    if (!wsAllMsgTypesBySession.has(sid)) wsAllMsgTypesBySession.set(sid, []);
    if (!wsAcksBySession.has(sid)) wsAcksBySession.set(sid, []);

    ws.sendJson({
      type: "ready",
      pageIndex: s.activePageIndex,
      url: s.pages[0]?.url || "",
      pages: s.pages,
      viewport: s.viewport,
      viewerId: `viewer-${sid}`,
    });

    ws.onBinary((buf) => {
      if (buf.length >= 6 && buf[0] === STREAM_MAGIC && buf[1] === MSG_TYPE_ACK) {
        wsAcksBySession.get(sid).push(buf.readUInt32BE(2));
      }
    });

    ws.onText((txt) => {
      const msg = JSON.parse(txt);
      wsAllMsgTypesBySession.get(sid).push(msg.type);
      if (msg.type === "start" || msg.type === "reconfigure") {
        wsConfigsBySession.get(sid).push(msg);
        sendFrameForSession(sid, ws, msg);
        if (msg.enableLogs) {
          ws.sendJson({ type: "log", level: "error", isErr: true, source: "console", text: "Checkout taxRate TypeError", ts: Date.now() });
        }
        if (msg.enableNetwork) {
          ws.sendJson({
            type: "net",
            reqId: "req-422",
            method: "POST",
            url: "https://app.example.com/api/v2/pay",
            status: 422,
            statusText: "Unprocessable",
            resourceType: "XHR",
            durationMs: 145,
            encodedDataLength: 256,
            reqHeaders: { Authorization: "•••••••• (masked)" },
            resHeaders: { "Content-Type": "application/json" },
            hasPostData: true,
            postData: '{"coupon":"OLD"}',
            failed: true,
            ts: Date.now(),
          });
          ws.sendJson({ type: "netFinished", reqId: "req-422", encodedDataLength: 1024, durationMs: 160, ts: Date.now() });
        }
      } else if (msg.type === "getResponseBody") {
        ws.sendJson({ type: "responseBody", id: msg.id, reqId: msg.reqId, body: '{"error":"INVALID_COUPON"}', base64Encoded: false, truncated: false, error: null });
      } else if (msg.type === "getStorageSnapshot") {
        ws.sendJson({
          type: "storageSnapshot",
          id: msg.id,
          origin: "https://app.example.com",
          cookies: [
            { name: "agbr_session_id", value: null, masked: true, domain: ".example.com", path: "/", httpOnly: true, secure: true, sameSite: "Lax" },
            { name: "agbr_session_id", value: null, masked: true, domain: "app.example.com", path: "/checkout", httpOnly: true, secure: true, sameSite: "Strict" },
            { name: "ui_locale", value: "vi-VN", masked: false, domain: "app.example.com", path: "/", httpOnly: false, secure: false, sameSite: "Lax" },
          ],
          localStorage: [
            { key: "auth.token", value: null, masked: true },
            { key: "cart.step", value: "2", masked: false },
          ],
          sessionStorage: [],
          error: null,
        });
      } else if (msg.type === "revealStorageItem") {
        const val =
          msg.kind === "cookie"
            ? msg.domain === "app.example.com"
              ? "checkout_scoped_cookie_val"
              : "real_secret_cookie_val"
            : "real_jwt_token";
        ws.sendJson({
          type: "storageReveal",
          id: msg.id,
          kind: msg.kind,
          name: msg.name,
          domain: msg.domain || "",
          path: msg.path || "/",
          value: val,
          error: null,
        });
      } else if (msg.type === "setViewport") {
        viewportChanges.push({ sid, width: msg.width, height: msg.height });
        s.viewport = { width: msg.width, height: msg.height };
        ws.sendJson({ type: "viewportChanged", id: msg.id, width: msg.width, height: msg.height, error: null });
      } else if (msg.type === "cdp") {
        cdpCalls.push({ sid, ...msg });
      }
    });

    ws.onClose(() => {
      wsClosedSessions.add(sid);
      if (activeWsBySession.get(sid) === ws) activeWsBySession.delete(sid);
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  const consoleErrors = [];
  const pageErrors = [];

  try {
    // Live View follows the system theme; the theme toggle below starts from dark.
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    // This scenario drives the manual layouts (Focus, Spotlight, 2x2...), so start as a viewer who
    // already picked a layout by hand; auto layout is covered by the last test in this file.
    await context.addInitScript(() => localStorage.setItem("agbr-layout-auto", "0"));
    const page = await context.newPage();
    page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
    page.on("pageerror", (e) => pageErrors.push(String(e)));

    // 1. Open with #session=sess-checkout deep-link -> defaults to List/Focus mode with strict CSP nonce!
    await page.goto(`http://127.0.0.1:${port}/#session=sess-checkout`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#screen-canvas.visible", { timeout: 10000 });
    await page.waitForSelector(".tab-btn", { timeout: 5000 });

    // Idle session without browser context/pages (sess-idle) must stay hidden from Live View.
    assert.equal(await page.locator('.session-row[data-session-id="sess-idle"]').count(), 0, "idle session with no browser pages must not render in Live View");
    assert.equal(await page.locator(".session-row").count(), 4, "only active browser sessions must render in Live View sidebar");

    // Brand logo loaded (128x128), NO rainbow hairline, NO "/ Live View" subtitle, NO .focus-window-head, and NO #takeover-btn in topbar!
    const topbarState = await page.evaluate(() => {
      const img = document.querySelector(".brand img");
      const brandSub = document.querySelector(".brand-sub");
      const hairline = document.querySelector(".brand-hairline");
      const focusHead = document.querySelector(".focus-window-head");
      const topbarTakeover = document.querySelector(".topbar #takeover-btn");
      const focusWin = document.getElementById("focus-browser-window");
      const focusBorderW = parseFloat(getComputedStyle(focusWin).outlineWidth);
      const focusDockOpacity = parseFloat(getComputedStyle(document.getElementById("focus-dock")).opacity || "0");
      const runBadgeVisible = !document.getElementById("focus-run-badge").classList.contains("hidden");
      const runBadgeText = document.getElementById("focus-run-badge").textContent;
      return {
        logo: { complete: img.complete, w: img.naturalWidth, h: img.naturalHeight },
        hasBrandSub: Boolean(brandSub),
        hasHairline: Boolean(hairline),
        hasFocusHead: Boolean(focusHead),
        hasTopbarTakeover: Boolean(topbarTakeover),
        focusBorderW,
        focusDockOpacity,
        runBadgeVisible,
        runBadgeText,
        inScreenTakeover: Boolean(focusWin?.querySelector("#takeover-btn")),
        vpsWorkers: document.getElementById("tel-workers")?.textContent,
      };
    });
    assert.deepEqual(topbarState.logo, { complete: true, w: 128, h: 128 });
    assert.equal(topbarState.hasBrandSub, false, "navbar must not show '/ Live View' text");
    assert.equal(topbarState.hasHairline, false, "rainbow .brand-hairline must be removed");
    assert.equal(topbarState.hasFocusHead, false, "redundant .focus-window-head must be removed");
    assert.equal(topbarState.hasTopbarTakeover, false, "Take Control must live inside screen, not on top navbar");
    assert.equal(topbarState.inScreenTakeover, true, "Focus screen must host #takeover-btn inside its bordered frame");
    assert.ok(topbarState.focusBorderW >= 1, `Focus screen must have a visible border, got ${topbarState.focusBorderW}px`);
    assert.ok(topbarState.focusDockOpacity >= 0.85, `Focus dock must be softly visible without hover, got opacity=${topbarState.focusDockOpacity}`);
    assert.equal(topbarState.runBadgeVisible, true, "Running session must show top-left live Run badge");
    assert.ok(topbarState.runBadgeText.includes("goto"), `expected Run badge to show goto action, got ${topbarState.runBadgeText}`);
    assert.equal(topbarState.vpsWorkers, "2/6", "VPS pill must display Active/Max workers when max > 0");

    // Initial start MUST keep Inspector domains disabled (0% CDP overhead) + receive post-decode binary ACK!
    const initCfg = wsConfigsBySession.get("sess-checkout")[0];
    assert.equal(initCfg.enableLogs, false);
    assert.equal(initCfg.enableNetwork, false);
    assert.equal(initCfg.format, "jpeg");
    assert.equal(initCfg.quality, 68);
    assert.equal(initCfg.maxFrameBytes, 140 * 1024, "1280x800 Focus keeps the 140 KB frame budget");
    assert.ok(wsAcksBySession.get("sess-checkout").length >= 1, "expected post-decode binary ACK");

    // 2. Exact Aspect Ratio check (1280x800 = 1.6) & Zero black bars in Focus mode + Fit vs 100% Native Cap
    const focusRect = await page.locator("#screen-canvas").boundingBox();
    const focusAR = focusRect.width / focusRect.height;
    assert.ok(Math.abs(focusAR - 1.6) < 0.02, `expected 16:10 Focus canvas AR=1.6, got ${focusAR.toFixed(4)} (${focusRect.width}x${focusRect.height})`);
    assert.equal(viewportChanges.length, 0, "passive viewing must never auto-resize remote viewport");

    await page.click("#workspace-btn");
    await page.click("#scale-native-btn");
    assert.equal(await page.locator("#focus-stage.native-cap").count(), 1);
    await page.click("#workspace-btn");
    await page.click("#scale-fit-btn");
    assert.equal(await page.locator("#focus-stage.native-cap").count(), 0);

    // 3. Switch to portrait mobile-qa (390x844) in List/Focus mode -> exact portrait AR (0.462), zero stretching!
    await page.locator('.session-row[data-session-id="sess-mobile"]').click();
    await page.waitForSelector('#screen-canvas.visible[data-session-id="sess-mobile"]', { timeout: 5000 });
    const mobRect = await page.locator("#screen-canvas").boundingBox();
    const mobAR = mobRect.width / mobRect.height;
    assert.ok(Math.abs(mobAR - 390 / 844) < 0.03, `expected portrait AR ~0.462, got ${mobAR.toFixed(4)} (${mobRect.width}x${mobRect.height})`);

    // Focus back to checkout-payment
    await page.locator('.session-row[data-session-id="sess-checkout"]').click();
    await page.waitForSelector('#screen-canvas.visible[data-session-id="sess-checkout"]', { timeout: 5000 });

    // 4. Switch List -> Grid (Spotlight) -> keeps checkout WS open (0 reconnects!) and renders WebP Grid tiles + exact portrait tile AR!
    const checkoutConnectsBeforeGrid = wsConnectCounts.get("sess-checkout");
    await page.keyboard.press("Alt+2");
    await page.waitForSelector("#grid-stage.show.layout-spotlight", { timeout: 5000 });
    await page.waitForSelector('.tile[data-session-id="sess-mobile"] canvas.visible', { timeout: 5000 });
    assert.equal(wsConnectCounts.get("sess-checkout"), checkoutConnectsBeforeGrid, "List->Grid must not reconnect Focus WS");

    const oauthStart = wsConfigsBySession.get("sess-oauth").at(-1);
    assert.equal(oauthStart.format, "webp");
    assert.equal(oauthStart.quality, 40);
    assert.equal(oauthStart.targetFps, 4);

    const mobTileRect = await page.locator('.tile[data-session-id="sess-mobile"] canvas').boundingBox();
    const mobTileAR = mobTileRect.width / mobTileRect.height;
    assert.ok(Math.abs(mobTileAR - 390 / 844) < 0.03, `expected Grid portrait tile AR ~0.462, got ${mobTileAR.toFixed(4)}`);

    // Spotlight Primary must hug its exact full-bleed browser aspect ratio (zero vertical gap inside border!)
    // and every visible Grid tile must have a distinct border + its own in-screen Take Control button.
    const gridBorderMetrics = await page.evaluate(() => {
      const sp = document.querySelector(".spotlight-primary");
      const spCanvas = sp?.querySelector("canvas");
      const spTk = sp?.querySelector(".btn-takeover");
      const oauthTile = document.querySelector('.tile[data-session-id="sess-oauth"]');
      const oauthBorderW = oauthTile ? parseFloat(getComputedStyle(oauthTile).outlineWidth) : 0;
      const oauthTk = oauthTile?.querySelector(".btn-takeover");
      const oauthBadgesVisible = [...(oauthTile?.querySelectorAll(".tile-badges .live-badge:not(.hidden)") || [])].length;
      return {
        spHeightDiff: sp && spCanvas
          ? Math.abs(sp.getBoundingClientRect().height - (spCanvas.getBoundingClientRect().height + sp.querySelector(".browser-title").offsetHeight + 4))
          : 999,
        hasSpTk: Boolean(spTk),
        oauthBorderW,
        hasOauthTk: Boolean(oauthTk),
        oauthBadgesVisible,
      };
    });
    assert.ok(gridBorderMetrics.spHeightDiff <= 4, `Spotlight primary must hug full-bleed browser height with 0 vertical gap, diff=${gridBorderMetrics.spHeightDiff.toFixed(1)}px`);
    assert.equal(gridBorderMetrics.hasSpTk, true, "Spotlight primary must have in-screen Take Control button");
    assert.ok(gridBorderMetrics.oauthBorderW >= 1, `Grid tile must have a clear visible border, got ${gridBorderMetrics.oauthBorderW}px`);
    assert.equal(gridBorderMetrics.hasOauthTk, true, "Grid tile must have its own in-screen Control button");
    assert.equal(gridBorderMetrics.oauthBadgesVisible, 0, "Calm non-HD tile must keep top-left live badges empty");

    // Regression: portrait Grid tile chip & hover-revealed dock stay within bounds and sidebar running row never crushes the session name
    await page.locator('.tile[data-session-id="sess-mobile"]').hover();
    const layoutMetrics = await page.evaluate(() => {
      const mobTile = document.querySelector('.tile[data-session-id="sess-mobile"]');
      const mobRect = mobTile?.getBoundingClientRect();
      const mobChip = mobTile?.querySelector(".tile-chip")?.getBoundingClientRect();
      const mobDock = mobTile?.querySelector(".tile-dock")?.getBoundingClientRect();
      const runRow = document.querySelector('.session-row[data-session-id="sess-checkout"]');
      const runFoot = runRow?.querySelector(".session-info");
      const agentTag = runRow?.querySelector(".srow-name")?.getBoundingClientRect();
      return {
        mobChipW: mobChip ? Math.round(mobChip.width) : 0,
        mobDockFits: Boolean(mobRect && mobDock && mobDock.left >= mobRect.left - 1 && mobDock.right <= mobRect.right + 1),
        runFootOverflow: runFoot ? runFoot.scrollWidth > runFoot.clientWidth + 1 : true,
        agentTagW: agentTag ? Math.round(agentTag.width) : 0,
      };
    });
    assert.ok(layoutMetrics.mobChipW >= 60, `portrait tile identity chip should stay readable (>=60px), got ${layoutMetrics.mobChipW}px`);
    assert.equal(layoutMetrics.mobDockFits, true, "portrait tile hover dock must fit inside tile bounds");
    assert.equal(layoutMetrics.runFootOverflow, false, "sidebar running row footer must not overflow");
    assert.ok(layoutMetrics.agentTagW >= 50, `sidebar session name must remain readable (>=50px), got ${layoutMetrics.agentTagW}px`);

    // 5. Spotlight Focus promotion (hover secondary tile -> click Focus icon -> live reconfigure, 0 reconnects!)
    const oauthConnectsBefore = wsConnectCounts.get("sess-oauth");
    await page.locator('.tile[data-session-id="sess-oauth"]').hover();
    const oauth = page.locator('.tile[data-session-id="sess-oauth"]');
    await oauth.locator(".tile-dock").hover();
    assert.equal(await oauth.locator(".tile-dock button:visible").count(), 5, "Dock contains handle, takeover, HD, hide and upload");
    await oauth.locator(".session-tools").click();
    await page.locator('#session-tools button[aria-label="Focus screen"]').click();
    await page.waitForSelector('.spotlight-primary .spotlight-inner[data-session-id="sess-oauth"]', { timeout: 5000 });
    assert.equal(wsConnectCounts.get("sess-oauth"), oauthConnectsBefore, "Promoting tile to Spotlight must use live reconfigure with 0 reconnects");
    assert.equal(wsConfigsBySession.get("sess-oauth").at(-1).type, "reconfigure");
    assert.equal(wsConfigsBySession.get("sess-oauth").at(-1).quality, 68);
    // A 1920x1080 Focus frame has ~2x the pixels of 1280x800, so its byte budget scales with area
    // (140 KB * 2.025 = 283.5 KB) instead of forcing quality down to fit 140 KB.
    assert.equal(wsConfigsBySession.get("sess-oauth").at(-1).maxWidth, 1920);
    assert.equal(wsConfigsBySession.get("sess-oauth").at(-1).maxHeight, 1080);
    assert.equal(wsConfigsBySession.get("sess-oauth").at(-1).maxFrameBytes, Math.round(283.5 * 1024));

    // 5b. Drag-and-Drop via hover-revealed .tile-grip promotes checkout tile back into Spotlight Primary with 0 reconnects!
    const checkoutBeforeDnd = wsConnectCounts.get("sess-checkout");
    await page.locator('.tile[data-session-id="sess-checkout"]').hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .tile-grip').dragTo(page.locator(".spotlight-primary"));
    await page.waitForSelector('.spotlight-primary .spotlight-inner[data-session-id="sess-checkout"]', { timeout: 5000 });
    assert.equal(wsConnectCounts.get("sess-checkout"), checkoutBeforeDnd, "DnD promotion to Spotlight must keep WS open (0 reconnects)");

    // Promote oauth back for HD test consistency (hover secondary tile first!)
    await page.locator('.tile[data-session-id="sess-oauth"]').hover();
    await oauth.locator(".session-tools").click();
    await page.locator('#session-tools button[aria-label="Focus screen"]').click();
    await page.waitForSelector('.spotlight-primary .spotlight-inner[data-session-id="sess-oauth"]', { timeout: 5000 });

    // 6. Per-screen HD toggle + max-2 concurrent HD guardrail (3rd HD auto-demotes oldest non-focused HD tile)
    await page.locator(".spotlight-primary .btn-hd").locator("..").hover();
    await page.locator(".spotlight-primary .btn-hd").click(); // HD #1: oauth (focused)
    assert.equal((await page.locator(".spotlight-primary .btn-hd").textContent()).trim(), "HD", "Active HD button must render 'HD' (never 'HD · ON')");
    assert.equal(await page.locator(".spotlight-primary .btn-hd").getAttribute("aria-pressed"), "true");
    await page.locator('.tile[data-session-id="sess-checkout"]').hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-hd').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-hd').click(); // HD #2: checkout
    await page.locator('.tile[data-session-id="sess-mobile"]').hover();
    await page.locator('.tile[data-session-id="sess-mobile"] .btn-hd').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-mobile"] .btn-hd').click(); // HD #3: mobile -> demotes checkout!
    assert.equal(wsConfigsBySession.get("sess-mobile").at(-1).hd, true);
    assert.equal(wsConfigsBySession.get("sess-mobile").at(-1).quality, 85);
    assert.equal(wsConfigsBySession.get("sess-checkout").at(-1).hd, false, "3rd HD toggle must auto-demote oldest non-focused HD tile");
    assert.equal(await page.locator(".tile .btn-hd.active, .spotlight-primary .btn-hd.active").count(), 2);

    // 7. Inline Hide / Hidden: stops WS stream, removes tile from Grid, keeps row dimmed in sidebar with Hidden badge
    await page.locator('.tile[data-session-id="sess-mobile"]').hover();
    await page.locator('.tile[data-session-id="sess-mobile"] button[aria-label="Hide screen"]').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-mobile"] button[aria-label="Hide screen"]').click();
    await page.waitForTimeout(100);
    assert.equal(await page.locator('.tile[data-session-id="sess-mobile"]').count(), 0);
    assert.equal(wsClosedSessions.has("sess-mobile"), true, "Hide must close session WS stream");
    const mobileRow = page.locator('.session-row[data-session-id="sess-mobile"]');
    assert.ok(await mobileRow.evaluate((el) => el.classList.contains("is-hidden")));
    assert.equal(await mobileRow.locator(".state-hidden").textContent(), "Hidden");

    // Clicking hidden row restores live render immediately!
    await mobileRow.click();
    await page.waitForSelector('.spotlight-primary .spotlight-inner[data-session-id="sess-mobile"]', { timeout: 5000 });
    assert.equal(await mobileRow.evaluate((el) => el.classList.contains("is-hidden")), false);

    // Regression: unpinning the focused session in Spotlight promotes the next pinned session (no stale unpinned Spotlight)
    // and hiding all secondary tiles collapses the empty .spotlight-rail.
    await mobileRow.hover();
    await mobileRow.locator("button", { hasText: "Pinned" }).click();
    await page.waitForFunction(
      () => document.querySelector(".spotlight-primary .spotlight-inner")?.dataset?.sessionId !== "sess-mobile",
      null,
      { timeout: 5000 }
    );
    assert.equal(wsClosedSessions.has("sess-mobile"), true, "unpinned session stream must close cleanly");
    const oauthRow = page.locator('.session-row[data-session-id="sess-oauth"]');
    await oauthRow.hover();
    await oauthRow.locator("button", { hasText: "Pinned" }).click();
    const checkoutRow = page.locator('.session-row[data-session-id="sess-checkout"]');
    await checkoutRow.hover();
    await checkoutRow.locator("button", { hasText: "Pinned" }).click();
    // Only sess-billing remains pinned -> rail must hide when 0 secondary tiles exist
    assert.equal(await page.locator(".spotlight-rail.hidden").count(), 1, "empty .spotlight-rail should hide when only 1 tile is in Spotlight");
    // Re-pin all and re-focus mobile for remaining assertions
    await page.click("#layout-popover-btn");
    await page.click("#lp-pin-all");
    await mobileRow.click();
    await page.waitForSelector('.spotlight-primary .spotlight-inner[data-session-id="sess-mobile"]', { timeout: 5000 });

    // 8. Inline rename works on unselected session (sess-billing)
    const billingRow = page.locator('.session-row[data-session-id="sess-billing"]');
    await billingRow.hover();
    await billingRow.locator("button", { hasText: "Rename" }).click();
    const renameInput = billingRow.locator(".rename-input");
    await renameInput.fill("billing-pdf");
    await renameInput.press("Enter");
    await page.waitForTimeout(100);
    assert.ok(renames.some((r) => r.sid === "sess-billing" && r.sessionName === "billing-pdf"));

    // 9. Switch back Grid -> List while STAYING on focused session (sess-mobile):
    // Regression check: IntersectionObserver on hidden Grid tiles MUST NOT send { type: "stop" }!
    wsAllMsgTypesBySession.get("sess-mobile").length = 0;
    const mobileConnectsBeforeList = wsConnectCounts.get("sess-mobile");
    await page.keyboard.press("Alt+1");
    await page.waitForSelector('#screen-canvas.visible[data-session-id="sess-mobile"]', { timeout: 5000 });
    await page.waitForTimeout(250);
    assert.equal(wsConnectCounts.get("sess-mobile"), mobileConnectsBeforeList, "Grid->List must not reconnect focused WS");
    assert.equal(
      wsAllMsgTypesBySession.get("sess-mobile").includes("stop"),
      false,
      `Grid->List must not send stale IntersectionObserver stop to focused stream, got ${JSON.stringify(wsAllMsgTypesBySession.get("sess-mobile"))}`
    );

    // 9b. Switch to Grid 2x2: clicking passive tile focuses in-place without scrambling order,
    //     adjacent forward DnD reorder swaps cleanly, 3x3 portrait never clips, Auto 2-feed enforces 2x1,
    //     responsive 1024px Grid topbar (with visible VPS pill!) & footer never overflow/clip, and Takeover gives 0% canvas obstruction!
    await page.keyboard.press("Alt+2");
    await chooseLayout(page, "2x2");
    await page.waitForSelector("#grid-stage.show.layout-2x2", { timeout: 5000 });
    const orderBeforeClick = await page.evaluate(() => [...document.querySelectorAll("#grid-stage > .tile")].map((t) => t.dataset.sessionId));
    await page.locator(`#grid-stage > .tile[data-session-id="${orderBeforeClick[1]}"]`).click({ position: { x: 40, y: 120 } });
    const orderAfterClick = await page.evaluate(() => [...document.querySelectorAll("#grid-stage > .tile")].map((t) => t.dataset.sessionId));
    assert.deepEqual(orderAfterClick, orderBeforeClick, "Clicking a passive tile in 2x2 matrix must focus in-place without scrambling grid order");

    const orderBeforeSwap = orderAfterClick;
    await page.locator(`#grid-stage > .tile[data-session-id="${orderBeforeSwap[0]}"]`).hover();
    await page.locator(`#grid-stage > .tile[data-session-id="${orderBeforeSwap[0]}"] .tile-grip`).dragTo(
      page.locator(`#grid-stage > .tile[data-session-id="${orderBeforeSwap[1]}"]`)
    );
    const orderAfterSwap = await page.evaluate(() => [...document.querySelectorAll("#grid-stage > .tile")].map((t) => t.dataset.sessionId));
    assert.equal(orderAfterSwap[0], orderBeforeSwap[1], `forward adjacent DnD must swap tile 0 after tile 1: before=${orderBeforeSwap} after=${orderAfterSwap}`);
    assert.equal(orderAfterSwap[1], orderBeforeSwap[0], `forward adjacent DnD must place tile 0 at index 1: before=${orderBeforeSwap} after=${orderAfterSwap}`);

    // Verify 3x3 portrait tile never clips its cell height and compacts dock icons cleanly inside tile width
    await chooseLayout(page, "3x3");
    await page.waitForSelector("#grid-stage.show.layout-3x3", { timeout: 5000 });
    await page.locator('.tile[data-session-id="sess-mobile"]').hover();
    const portrait3x3 = await page.evaluate(() => {
      const stage = document.getElementById("grid-stage");
      const cellH = parseFloat(stage.style.getPropertyValue("--cell-h") || "0");
      const tile = document.querySelector('.tile[data-session-id="sess-mobile"]');
      const rect = tile.getBoundingClientRect();
      const cv = tile.querySelector("canvas").getBoundingClientRect();
      const dock = tile.querySelector(".tile-dock").getBoundingClientRect();
      return {
        cellH,
        tileH: rect.height,
        cvAR: cv.width / cv.height,
        dockFits: dock.left >= rect.left - 1 && dock.right <= rect.right + 1,
      };
    });
    assert.ok(portrait3x3.tileH <= portrait3x3.cellH + 2, `3x3 portrait tile must not clip cell height: tileH=${portrait3x3.tileH}, cellH=${portrait3x3.cellH}`);
    assert.ok(Math.abs(portrait3x3.cvAR - 390 / 844) < 0.04, `3x3 portrait canvas AR must stay intact, got ${portrait3x3.cvAR.toFixed(4)}`);
    assert.equal(portrait3x3.dockFits, true, "3x3 portrait compacted dock must fit cleanly inside tile width");

    // Verify Auto layout with 2 feeds enforces side-by-side 2x1 on widescreen stage
    await chooseLayout(page, "auto");
    await page.waitForSelector("#grid-stage.show.layout-auto", { timeout: 5000 });
    await page.locator('.tile[data-session-id="sess-mobile"]').hover();
    await page.locator('.tile[data-session-id="sess-mobile"] button[aria-label="Hide screen"]').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-mobile"] button[aria-label="Hide screen"]').click();
    await page.locator('.tile[data-session-id="sess-billing"]').hover();
    await page.locator('.tile[data-session-id="sess-billing"] button[aria-label="Hide screen"]').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-billing"] button[aria-label="Hide screen"]').click();
    await page.waitForTimeout(80);
    const auto2Cols = await page.evaluate(() => getComputedStyle(document.getElementById("grid-stage")).getPropertyValue("--grid-cols").trim());
    assert.equal(auto2Cols, "2", `Auto layout with 2 feeds on widescreen must enforce 2x1 side-by-side, got --grid-cols=${auto2Cols}`);

    // Test Layout Popover: Restore hidden sessions & switch back to 2x2
    await page.click("#layout-popover-btn");
    await page.waitForSelector("#layout-popover.open", { timeout: 5000 });
    assert.equal(await page.locator("#lp-hidden-badge").textContent(), "2");
    await page.click("#lp-restore-hidden");
    await page.waitForSelector("#layout-popover.open", { state: "hidden", timeout: 5000 });
    await chooseLayout(page, "2x2");
    await page.waitForSelector("#grid-stage.show.layout-2x2", { timeout: 5000 });
    assert.equal(await page.evaluate(() => localStorage.getItem("agbr-grid-layout")), "2x2", "Grid layout choice must persist in localStorage");

    // Test VPS Telemetry Popover + Drop HD action
    await page.locator('.tile[data-session-id="sess-checkout"]').hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-hd').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-hd').click();
    await page.click("#vps-telemetry-btn");
    await page.waitForSelector("#vps-popover.open", { timeout: 5000 });
    const vpsPopMetrics = await page.evaluate(() => {
      const pop = document.getElementById("vps-popover");
      const rect = pop.getBoundingClientRect();
      return {
        fitsViewport: rect.left >= 0 && rect.right <= window.innerWidth && rect.bottom <= window.innerHeight,
        runtime: document.getElementById("vps-pop-runtime")?.textContent || "",
        memText: document.getElementById("vps-mem-pct")?.textContent || "",
        cpuText: document.getElementById("vps-cpu-val")?.textContent || "",
        sparkPaths: document.querySelectorAll("#vps-mem-spark path").length,
        dropHdVisible: !document.getElementById("vps-foot-drop-hd").classList.contains("hidden"),
      };
    });
    assert.equal(vpsPopMetrics.fitsViewport, true, "VPS popover must stay clamped within viewport");
    assert.ok(vpsPopMetrics.runtime.includes("Code Mode") && vpsPopMetrics.runtime.includes("1.66.0"), `unexpected runtime badge: ${vpsPopMetrics.runtime}`);
    assert.ok(vpsPopMetrics.memText.includes("34.5%"), `unexpected mem pct: ${vpsPopMetrics.memText}`);
    assert.ok(vpsPopMetrics.cpuText.includes("21.4%"), `unexpected cpu pct: ${vpsPopMetrics.cpuText}`);
    assert.ok(vpsPopMetrics.sparkPaths >= 2, "VPS memory sparkline must render line & area even on cold start");
    assert.equal(vpsPopMetrics.dropHdVisible, true, "VPS popover must offer 1-click Drop HD when HD active");
    await page.click("#vps-foot-drop-hd");
    assert.equal(await page.locator(".tile .btn-hd.active, .spotlight-primary .btn-hd.active").count(), 0, "Drop HD must clear all active HD streams");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#vps-popover.open", { state: "hidden", timeout: 5000 });

    await page.setViewportSize({ width: 1024, height: 768 });
    await page.waitForTimeout(80);
    const narrowGridMetrics = await page.evaluate(() => {
      const tb = document.querySelector(".topbar");
      const ft = document.querySelector(".footer");
      const th = document.getElementById("theme-btn").getBoundingClientRect();
      const vps = document.getElementById("vps-telemetry-btn").getBoundingClientRect();
      return {
        topbarOverflow: tb.scrollWidth > tb.clientWidth + 1,
        themeClipped: th.right > tb.getBoundingClientRect().right + 1,
        vpsVisible: vps.width > 40 && vps.height > 20,
        footerOverflow: ft.scrollWidth > ft.clientWidth + 1,
      };
    });
    assert.equal(narrowGridMetrics.topbarOverflow, false, "1024px Grid topbar must not overflow horizontally");
    assert.equal(narrowGridMetrics.themeClipped, false, "1024px Grid theme button must remain visible");
    assert.equal(narrowGridMetrics.vpsVisible, true, "1024px Grid VPS telemetry pill must collapse cleanly and stay visible");
    assert.equal(narrowGridMetrics.footerOverflow, false, "1024px footer HUD must not overflow horizontally");
    await page.setViewportSize({ width: 1440, height: 900 });

    // Direct 1-click Take Control on a Grid tile upgrades to 20fps + keeps glowing toggle cursor button in .tile-dock (no .takeover-bar, no yellow corner Release button)!
    await page.locator('.tile[data-session-id="sess-checkout"]').hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-takeover').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .btn-takeover').click();
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    assert.equal(wsConfigsBySession.get("sess-checkout").at(-1).targetFps, 20, "Takeover in 2x2 Grid must immediately upgrade stream to 20fps");
    const tkToggleCheck = await page.evaluate(() => {
      const tile = document.querySelector('.tile[data-session-id="sess-checkout"]');
      const dock = tile.querySelector(".tile-dock");
      const tkBtn = dock.querySelector(".btn-takeover");
      const chipOp = parseFloat(getComputedStyle(tile.querySelector(".tile-chip")).opacity || "1");
      const dockOp = parseFloat(getComputedStyle(dock).opacity || "0");
      const scrimOp = parseFloat(getComputedStyle(tile.querySelector(".tile-scrim")).opacity || "1");
      const headerRow = document.getElementById("stage-header-row");
      const banner = document.getElementById("takeover-banner");
      return {
        hasLegacyBar: Boolean(tile.querySelector(".takeover-bar")),
        hasBannerReleaseBtn: Boolean(document.getElementById("banner-release-btn")),
        bannerMergedInHeader: headerRow.contains(banner) && headerRow.classList.contains("is-takeover"),
        chipOp, dockOp, scrimOp,
        pressed: tkBtn.getAttribute("aria-pressed"),
        tkBtnCount: tile.querySelectorAll(".btn-takeover").length,
      };
    });
    assert.equal(tkToggleCheck.hasLegacyBar, false, "Legacy external .takeover-bar must be removed");
    assert.equal(tkToggleCheck.hasBannerReleaseBtn, false, "Legacy corner #banner-release-btn must be removed");
    assert.equal(tkToggleCheck.bannerMergedInHeader, true, "Takeover status must merge inline into single .stage-header-row");
    assert.equal(tkToggleCheck.chipOp, 1, "Session name stays visible in the title during Takeover");
    assert.ok(tkToggleCheck.dockOp >= 0.85, `Floating toggle dock must stay visible during Takeover, got opacity=${tkToggleCheck.dockOp}`);
    assert.equal(tkToggleCheck.scrimOp, 0, "Bottom scrim must evacuate during Takeover");
    assert.equal(tkToggleCheck.pressed, "true", "Active Takeover button inside dock must be lit (aria-pressed=true)");
    assert.equal(tkToggleCheck.tkBtnCount, 1, "Must keep single Takeover toggle button per tile");

    // Escape closes an open popover even during Takeover without leaking Escape to remote CDP, restoring #ime-proxy focus!
    const cdpLenBeforePopEsc = cdpCalls.length;
    await page.click("#vps-telemetry-btn");
    await page.waitForSelector("#vps-popover.open", { timeout: 5000 });
    await page.keyboard.press("Escape");
    await page.waitForSelector("#vps-popover.open", { state: "hidden", timeout: 5000 });
    assert.equal(await page.evaluate(() => document.activeElement?.id), "ime-proxy", "Closing popover during Takeover via Escape must restore #ime-proxy focus");
    assert.equal(cdpCalls.length, cdpLenBeforePopEsc, "Escape closing a popover must not leak a CDP key event to the remote page");
    await page.click("#workspace-btn");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#workspace-actions", { state: "hidden", timeout: 2000 });
    await page.waitForFunction(() => document.activeElement?.id === "ime-proxy", null, { timeout: 2000 });
    assert.equal(cdpCalls.length, cdpLenBeforePopEsc, "Closing workspace tools must not send Escape to the remote page");

    // Clicking the SAME lit toggle cursor button inside .tile-dock releases Takeover cleanly
    await page.locator('.tile[data-session-id="sess-checkout"] .tile-dock .btn-takeover').locator("..").hover();
    await page.locator('.tile[data-session-id="sess-checkout"] .tile-dock .btn-takeover').click();
    await page.waitForSelector("#takeover-banner", { state: "hidden", timeout: 5000 });
    assert.equal(
      await page.locator('.tile[data-session-id="sess-checkout"] .tile-dock .btn-takeover').getAttribute("aria-pressed"),
      "false",
      "Takeover toggle button must clear aria-pressed after Release"
    );

    // Switch back to List/Focus on sess-checkout & test Collapsed-by-Default Inspector (Console, Network, Storage+Reveal+Copy)
    await page.keyboard.press("Alt+1");
    await page.locator('.session-row[data-session-id="sess-checkout"]').click();
    await page.waitForSelector('#screen-canvas.visible[data-session-id="sess-checkout"]', { timeout: 5000 });
    assert.equal(await page.locator("#inspector.open").count(), 0);

    // Open Inspector -> Console tab enables Runtime/Log & shows error badge
    await page.click("#inspect-btn");
    await page.waitForSelector("#inspector.open", { timeout: 5000 });
    await page.waitForSelector("#err-badge:not(.hidden)", { timeout: 5000 });
    assert.equal(wsConfigsBySession.get("sess-checkout").at(-1).enableLogs, true);
    assert.ok((await page.locator(".log-row").first().textContent()).includes("taxRate"));

    // Switch to Network tab -> enables Network while keeping Console logs active, shows 422 row with updated netFinished size, click loads response body
    await page.locator('.insp-tab[data-itab="network"]').click();
    await page.waitForSelector(".net-table tbody tr", { timeout: 5000 });
    assert.equal(wsConfigsBySession.get("sess-checkout").at(-1).enableNetwork, true);
    assert.equal(wsConfigsBySession.get("sess-checkout").at(-1).enableLogs, true);
    await page.locator(".net-table tbody tr").first().click();
    await page.waitForFunction(() => document.querySelector(".net-detail")?.textContent?.includes("INVALID_COUPON"), { timeout: 5000 });

    // Switch to Storage & Session -> displays server-masked cookies, Reveal fetches ONLY the clicked
    // domain/path cookie (no collision when two cookies share the same name), and Copy button appears.
    await page.locator('.insp-tab[data-itab="storage"]').click();
    await page.waitForSelector(".masked", { timeout: 5000 });
    assert.ok(!(await page.locator("#insp-body").textContent()).includes("real_secret_cookie_val"));
    await page.locator(".link-btn", { hasText: "Reveal" }).first().click();
    await page.waitForFunction(() => document.querySelector("#insp-body")?.textContent?.includes("real_secret_cookie_val"), { timeout: 5000 });
    const row1Text = await page.locator(".net-table tbody tr").nth(0).textContent();
    const row2Text = await page.locator(".net-table tbody tr").nth(1).textContent();
    assert.ok(row1Text.includes("real_secret_cookie_val"), `first cookie should reveal root secret, got: ${row1Text}`);
    assert.ok(!row2Text.includes("real_secret_cookie_val") && row2Text.includes("Reveal"), `second same-name cookie must stay masked until individually revealed, got: ${row2Text}`);
    await page.locator(".net-table tbody tr").nth(1).locator(".link-btn", { hasText: "Reveal" }).click();
    await page.waitForFunction(() => document.querySelector("#insp-body")?.textContent?.includes("checkout_scoped_cookie_val"), { timeout: 5000 });
    assert.ok((await page.locator(".link-btn", { hasText: "Copy" }).count()) >= 2, "expected Copy buttons for revealed storage items");

    // Regression: Session & Telemetry updates <pre id="insp-meta-pre"> in-place on telemetry ticks without destroying the DOM node
    await page.locator(".sub-pill", { hasText: "Session & Telemetry" }).click();
    await page.waitForSelector("#insp-meta-pre", { timeout: 5000 });
    await page.evaluate(() => { window.__metaPreRef = document.getElementById("insp-meta-pre"); });
    activeWsBySession.get("sess-checkout")?.sendJson({
      type: "telemetry", rttMs: 27, minRttMs: 12, fps: 19, lastFrameBytes: 42000,
      inFlight: 1, windowSize: 2, quality: 68, maxWidth: 1280, maxHeight: 800, targetFps: 20, format: "jpeg", hd: false,
    });
    await page.waitForFunction(() => document.getElementById("insp-meta-pre")?.textContent?.includes("27 ms server RTT"), null, { timeout: 5000 });
    assert.equal(await page.evaluate(() => document.getElementById("insp-meta-pre") === window.__metaPreRef), true, "telemetry tick must update #insp-meta-pre in place");
    await page.locator(".sub-pill", { hasText: "Cookies" }).click();

    // Regression: Dock Right keeps inspector-bar tabs single-line, close button strictly inside drawer, and stacks .net-split vertically
    await page.click("#dock-toggle-btn");
    await page.waitForSelector("#content-split.dock-right", { timeout: 5000 });
    const dockRightStorageMetrics = await page.evaluate(() => {
      const inspRect = document.getElementById("inspector").getBoundingClientRect();
      const closeRect = document.getElementById("close-inspector-btn").getBoundingClientRect();
      const bar = document.querySelector(".inspector-bar");
      const maxTabH = Math.max(...[...document.querySelectorAll(".insp-tab")].map((t) => Math.round(t.getBoundingClientRect().height)));
      return {
        closeFits: closeRect.right <= inspRect.right + 1,
        barOverflow: bar.scrollWidth > bar.clientWidth + 1,
        maxTabH,
      };
    });
    assert.equal(dockRightStorageMetrics.closeFits, true, "Dock-right Inspector close button must remain inside drawer bounds");
    assert.equal(dockRightStorageMetrics.barOverflow, false, "Dock-right Inspector tab bar must not overflow");
    assert.ok(dockRightStorageMetrics.maxTabH <= 40, `Dock-right Inspector tabs must stay single-line (<=40px), got ${dockRightStorageMetrics.maxTabH}px`);

    // Verify Dock-right Inspector also fits without bar overflow at narrow 1024px viewport
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.waitForTimeout(80);
    const narrowDockMetrics = await page.evaluate(() => {
      const inspRect = document.getElementById("inspector").getBoundingClientRect();
      const closeRect = document.getElementById("close-inspector-btn").getBoundingClientRect();
      const bar = document.querySelector(".inspector-bar");
      return {
        closeFits: closeRect.right <= inspRect.right + 1,
        barOverflow: bar.scrollWidth > bar.clientWidth + 1,
      };
    });
    assert.equal(narrowDockMetrics.closeFits, true, "1024px Dock-right Inspector close button must remain inside drawer bounds");
    assert.equal(narrowDockMetrics.barOverflow, false, "1024px Dock-right Inspector tab bar must not overflow");
    await page.setViewportSize({ width: 1440, height: 900 });

    await page.locator('.insp-tab[data-itab="network"]').click();
    await page.waitForSelector(".net-split", { timeout: 5000 });
    const netDir = await page.evaluate(() => getComputedStyle(document.querySelector(".net-split")).flexDirection);
    assert.equal(netDir, "column", "Dock-right Network split must stack vertically");
    await page.click("#dock-toggle-btn");

    // Close Inspector -> disables Runtime/Log/Network
    await page.click("#close-inspector-btn");
    await page.waitForSelector("#inspector", { state: "hidden", timeout: 5000 });
    const afterCloseCfg = wsConfigsBySession.get("sess-checkout").at(-1);
    assert.equal(afterCloseCfg.enableLogs, false);
    assert.equal(afterCloseCfg.enableNetwork, false);

    // 10. Takeover Lock, Takeover-Gated Viewport Preset Picker, and Vietnamese IME (#ime-proxy)
    assert.equal(await page.locator("#vp-preset-select").isDisabled(), true, "Viewport preset must be disabled during passive viewing");
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    assert.equal(await page.locator("#vp-preset-select").isDisabled(), false);

    await page.click("#workspace-btn");
    await page.selectOption("#vp-preset-select", "1440x900");
    await page.click("#workspace-btn");
    await page.waitForTimeout(100);
    assert.ok(viewportChanges.some((v) => v.sid === "sess-checkout" && v.width === 1440 && v.height === 900));
    assert.equal(await page.locator("#vp-current-opt").textContent(), "1440×900", "Viewport select default option must dynamically reflect live dimensions");

    // Verify Focus mode Takeover merges tabs + Takeover status into ONE single header row and lights up #takeover-btn inside #focus-dock (zero viewport jump!)
    const focusTkCheck = await page.evaluate(() => {
      const headerRow = document.getElementById("stage-header-row");
      const tabsRow = document.getElementById("tabs-row");
      const banner = document.getElementById("takeover-banner");
      const headerRect = headerRow.getBoundingClientRect();
      const tabsRect = tabsRow.getBoundingClientRect();
      const bannerRect = banner.getBoundingClientRect();
      const dock = document.getElementById("focus-dock");
      const tkBtn = document.getElementById("takeover-btn");
      return {
        sameSingleRow: Math.abs(tabsRect.top - bannerRect.top) <= 6 && headerRect.height <= 38,
        dockVisible: parseFloat(getComputedStyle(dock).opacity || "0") >= 0.85,
        chipHidden: parseFloat(getComputedStyle(document.getElementById("focus-chip")).opacity || "1") === 0,
        btnInDock: dock.contains(tkBtn),
        pressed: tkBtn.getAttribute("aria-pressed"),
      };
    });
    assert.equal(focusTkCheck.sameSingleRow, true, "Tabs and Takeover status must share one compact header row");
    assert.equal(focusTkCheck.dockVisible, true, "Focus floating dock must stay visible during Takeover");
    assert.equal(focusTkCheck.chipHidden, false, "Focus name remains visible above the controlled viewport");
    assert.equal(await page.locator("#focus-browser-window .browser-title #url-input:enabled").count(), 1);
    assert.equal(focusTkCheck.btnInDock, true, "Focus #takeover-btn must remain inside #focus-dock");
    assert.equal(focusTkCheck.pressed, "true", "Focus #takeover-btn must have aria-pressed=true when Takeover is active");

    await page.evaluate(() => {
      const ta = document.getElementById("ime-proxy");
      ta.focus();
      ta.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
      ta.value = "Tiếng Việt";
      ta.dispatchEvent(new CompositionEvent("compositionend", { data: "Tiếng Việt" }));
    });
    await page.waitForTimeout(100);
    assert.ok(
      cdpCalls.some((c) => c.sid === "sess-checkout" && c.method === "Input.insertText" && c.params?.text === "Tiếng Việt" && c.id === null),
      `expected fire-and-forget Input.insertText for Vietnamese IME, got ${JSON.stringify(cdpCalls)}`
    );

    // Click the SAME lit #takeover-btn inside #focus-dock again to release control!
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner", { state: "hidden", timeout: 5000 });
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-pressed"), "false");

    // 11. Real-time agentAction WS push renders detail via textContent (never HTML) and updates top-left live Run badge immediately
    const activeWs = activeWsBySession.get("sess-checkout");
    assert.ok(activeWs, "expected live WS connection for sess-checkout");
    activeWs.sendJson({
      type: "agentAction",
      name: "fill",
      detail: "https://shop.example/<img onerror=alert(1)>",
      at: new Date().toISOString(),
    });
    await page.waitForFunction(
      () => (document.getElementById("hud-activity")?.textContent || "").includes("https://shop.example/<img onerror=alert(1)>"),
      null,
      { timeout: 5000 }
    );
    const xssImgs = await page.evaluate(() => document.querySelectorAll("#hud-activity img").length);
    assert.equal(xssImgs, 0, "agentAction detail must render via textContent only");
    assert.ok((await page.locator("#focus-run-badge").textContent()).includes("Run · fill"), "agentAction WS push must immediately update screen Run badge");

    // Footer HUD non-overflow check at 1440px even with long lastAction.detail URL
    await page.click("#workspace-btn");
    const footerMetrics1440 = await page.evaluate(() => {
      const ft = document.querySelector(".footer");
      const ime = document.getElementById("ime-status").getBoundingClientRect();
      return {
        overflow: ft.scrollWidth > ft.clientWidth + 1,
        imeVisible: ime.right <= ft.getBoundingClientRect().right + 1,
      };
    });
    assert.equal(footerMetrics1440.overflow, false, "1440px footer HUD must not overflow with long lastAction.detail");
    assert.equal(footerMetrics1440.imeVisible, true, "1440px footer #ime-status must not be clipped");
    await page.click("#workspace-btn");

    // 12. Keyboard shortcuts Alt+2 (Grid) / Alt+1 (Focus), Focus-mode Layout popover jump, Light/Dark theme & Heartbeat check
    await page.keyboard.press("Alt+Digit2");
    await page.waitForSelector("#grid-stage.show", { timeout: 5000 });
    await page.keyboard.press("Alt+Digit1");
    await page.waitForSelector("#focus-stage:not(.hidden)", { timeout: 5000 });

    // Focus-mode [Layout ▾] trigger jumps directly to Spotlight Grid in 1 click, and double-clicking passive Spotlight Primary expands back to Focus
    await page.click("#layout-popover-btn");
    await page.waitForSelector("#layout-popover.open", { timeout: 5000 });
    await page.locator('#layout-popover [data-layout-choice="spotlight"]').click();
    await page.waitForSelector("#grid-stage.show.layout-spotlight", { timeout: 5000 });
    await page.locator(".spotlight-primary .spotlight-stage-box").dblclick({ position: { x: 80, y: 140 } });
    await page.waitForSelector("#focus-stage:not(.hidden)", { timeout: 5000 });

    await page.click("#theme-btn");
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "light");
    assert.ok(heartbeatBatches.length >= 1, "expected visibility-backed heartbeat POST");

    // 13. Zero console errors & zero uncaught page errors (proves strict CSP nonce + Worker + DOM code clean!)
    assert.deepEqual(consoleErrors, [], `unexpected browser console errors: ${consoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `unexpected uncaught page errors: ${pageErrors.join(" | ")}`);

    await context.close();

    // 13. Main-thread canvas fallback (when OffscreenCanvas transferControlToOffscreen is unavailable)
    const fbCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await fbCtx.addInitScript(() => localStorage.setItem("agbr-layout-auto", "0"));
    const fbPage = await fbCtx.newPage();
    const fbErrors = [];
    fbPage.on("console", (m) => { if (m.type() === "error") fbErrors.push(m.text()); });
    fbPage.on("pageerror", (e) => fbErrors.push(String(e)));
    await fbPage.addInitScript(() => {
      delete HTMLCanvasElement.prototype.transferControlToOffscreen;
    });
    await fbPage.goto(`http://127.0.0.1:${port}/#session=sess-checkout`, { waitUntil: "domcontentloaded" });
    await fbPage.waitForSelector("#screen-canvas.visible", { timeout: 10000 });
    const fbPixel = await fbPage.evaluate(() => {
      const c = document.getElementById("screen-canvas");
      const d = c.getContext("2d").getImageData(4, 4, 1, 1).data;
      return { w: c.width, h: c.height, r: d[0], g: d[1], b: d[2] };
    });
    assert.ok(fbPixel.w === 1280 && fbPixel.h === 800 && fbPixel.b > 200, `unexpected fallback canvas pixel: ${JSON.stringify(fbPixel)}`);
    assert.deepEqual(fbErrors, [], `unexpected fallback errors: ${fbErrors.join(" | ")}`);
    await fbCtx.close();
  } finally {
    await browser.close();
    server.close();
  }
});

test("Live View Studio edge cases: empty Grid centering, 3x3 portrait Takeover zero-clip, VPS pressure states & runtime non-truncation, Spotlight<->2x2 Takeover transitions, IME focus & 1024px pressure topbar", async () => {
  const browser = await launchTestChromium();
  const jpegLand = await makeRealTestImageBytes(browser, 1280, 800, "#2563eb", "jpeg");
  const jpegPort = await makeRealTestImageBytes(browser, 390, 844, "#9333ea", "jpeg");

  let sessions = [];
  let holdFirstPoll = true;
  let releaseFirstPoll = null;
  let simulateIdleClosed = false;
  let idlePollCountAfterClosed = 0;
  let healthPayload = {
    ok: true,
    protocolVersion: 1,
    serverVersion: "1.0.0",
    playwrightVersion: "1.66.0",
    toolMode: "code",
    workers: { active: 2, warm: 1, max: 6, draining: 1 },
    sessions: { active: 4, queued: 0 },
    memoryWorkingSetPct: 68.0,
    memoryUsedMiB: 2785,
    memoryLimitMiB: 4096,
    memorySource: "cgroup-v2",
    shmPct: 18.0,
    shmUsedMiB: 184,
    shmTotalMiB: 1024,
    cpuPct: 82.5,
    cpuCores: 4,
    loadAvg1m: 1.9,
    uptimeSec: 3600,
    thresholds: { memoryAdmissionPct: 80, shmAdmissionPct: 80, minFilesFreeMiB: 1024, maxSessions: 12 },
  };
  let seq = 1;

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      const html = LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(html);
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      if (holdFirstPoll) {
        await new Promise((resolve) => { releaseFirstPoll = resolve; });
        holdFirstPoll = false;
      }
      if (simulateIdleClosed) {
        idlePollCountAfterClosed += 1;
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({
          sessions: [],
          idleClosed: true,
          reason: "idle_timeout",
          idleTimeoutSec: 300,
          message: "Live View closed after 5m with no active agent sessions. Call browser_live_view to open a new console.",
        }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ sessions, health: healthPayload }));
      return;
    }
    if (req.method === "POST" && u.pathname.startsWith("/api/live/takeover/")) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ active: Boolean(body.active), expiresAt: new Date(Date.now() + 300_000).toISOString() }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, extended: [], expired: [] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url, "http://127.0.0.1");
    const m = u.pathname.match(/^\/api\/live\/stream\/([^/]+)$/);
    if (!m) { socket.destroy(); return; }
    const sid = decodeURIComponent(m[1]);
    const s = sessions.find((x) => x.id === sid);
    const ws = acceptWebSocket(req, socket, head);
    if (!ws || !s) return;
    ws.sendJson({ type: "ready", pageIndex: 0, url: "https://example.com", pages: s.pages, viewport: s.viewport, viewerId: `v-${sid}` });
    ws.onText((txt) => {
      const msg = JSON.parse(txt);
      if (msg.type === "start" || msg.type === "reconfigure") {
        const isPort = s.viewport.width < s.viewport.height;
        ws.sendRawFrame(encodeBinaryScreencastWsFrame({
          seq: seq++,
          flags: 0,
          codec: CODEC_JPEG,
          deviceWidth: s.viewport.width,
          deviceHeight: s.viewport.height,
          offsetTop: 0,
          pageScaleFactor: 1,
          sentAtMs: Date.now(),
          jpegBuf: isPort ? jpegPort : jpegLand,
        }));
        if (msg.enableLogs) {
          for (let i = 0; i < 12; i++) {
            ws.sendJson({ type: "log", level: "error", isErr: true, text: `err ${i}` });
          }
        }
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const consoleErrors = [];
  const pageErrors = [];

  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
    page.on("pageerror", (e) => pageErrors.push(String(e)));

    // 1. Cold-start loading state before first /api/live/sessions completes must stay muted (never critical/red!)
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#vps-telemetry-btn.state-loading", { timeout: 5000 });
    assert.equal(await page.locator("#vps-telemetry-btn.state-critical").count(), 0, "loading state must never flash red/critical");
    releaseFirstPoll();

    // 2. Warn state with omitted filesFreeMiB must NOT trigger false disk critical alert
    await page.waitForSelector("#vps-telemetry-btn.state-warn", { timeout: 5000 });
    await page.click("#vps-telemetry-btn");
    await page.waitForSelector("#vps-popover.open", { timeout: 5000 });
    const warnCheck = await page.evaluate(() => {
      const rt = document.getElementById("vps-pop-runtime");
      return {
        status: document.getElementById("vps-pop-status").textContent,
        diskText: document.getElementById("vps-ops-disk").textContent,
        diagText: document.getElementById("vps-diag-msg").textContent,
        runtimeTruncated: rt.scrollWidth > rt.clientWidth + 1,
        cpuWarnClass: document.getElementById("vps-cpu-fill").classList.contains("is-warn"),
      };
    });
    assert.equal(warnCheck.status, "Elevated");
    assert.equal(warnCheck.diskText, "—", "omitted filesFreeMiB must display em-dash cleanly");
    assert.ok(!warnCheck.diagText.includes("disk"), `omitted filesFreeMiB must not trigger disk warning: ${warnCheck.diagText}`);
    assert.equal(warnCheck.runtimeTruncated, false, "VPS popover runtime string must not truncate");
    assert.equal(warnCheck.cpuWarnClass, true, "CPU >= 80% gauge must align with warn status");
    await page.keyboard.press("Escape");

    // 3. Empty Grid stage (0 sessions) must stay centered and unstretched in both Spotlight and 2x2
    await page.keyboard.press("Alt+2");
    await page.waitForSelector("#grid-stage.show.is-empty", { timeout: 5000 });
    for (const layout of ["spotlight", "2x2"]) {
      await chooseLayout(page, layout);
      const emptyBox = await page.evaluate(() => {
        const gs = document.getElementById("grid-stage").getBoundingClientRect();
        const hint = document.querySelector("#grid-stage .stage-hint").getBoundingClientRect();
        return {
          h: Math.round(hint.height),
          centerDiff: Math.abs((hint.x + hint.width / 2) - (gs.x + gs.width / 2)),
        };
      });
      assert.ok(emptyBox.h < 120, `empty Grid hint in ${layout} must not stretch vertically, got h=${emptyBox.h}`);
      assert.ok(emptyBox.centerDiff <= 4, `empty Grid hint in ${layout} must be centered, diff=${emptyBox.centerDiff.toFixed(1)}px`);
    }

    // 4. Populate 9 sessions (1 portrait 390x844) + Critical pressure payload (cpuPct: null + loadAvg1m fallback)
    sessions = Array.from({ length: 9 }, (_, i) => ({
      id: i === 2 ? "s-port" : `s-${i}`,
      sessionName: i === 2 ? "mobile-portrait" : `agent-sess-${i}`,
      agentName: "antigravity",
      status: "live",
      running: i === 0,
      hasContext: true,
      viewport: i === 2 ? { width: 390, height: 844 } : { width: 1280, height: 800 },
      pages: [{ index: 0, url: "https://example.com", title: "Demo" }],
      activePageIndex: 0,
    }));
    healthPayload = {
      ok: true,
      protocolVersion: 1,
      serverVersion: "1.0.0",
      playwrightVersion: "1.66.0",
      toolMode: "code",
      workers: { active: 5, warm: 1, max: 6, draining: 0 },
      sessions: { active: 9, queued: 3 },
      memoryWorkingSetPct: 86.2,
      memoryUsedMiB: 3530,
      memoryLimitMiB: 4096,
      memorySource: "cgroup-v2",
      shmPct: 84.5,
      shmUsedMiB: 865,
      shmTotalMiB: 1024,
      cpuPct: null,
      cpuCores: 4,
      loadAvg1m: 2.45,
      filesFreeMiB: 6144,
      uptimeSec: 7200,
      thresholds: { memoryAdmissionPct: 80, shmAdmissionPct: 80, minFilesFreeMiB: 1024, maxSessions: 12 },
    };
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#screen-canvas.visible", { timeout: 10000 });
    await page.keyboard.press("Alt+2");
    await page.click("#layout-popover-btn");
    await page.click("#lp-pin-all");
    await chooseLayout(page, "3x3");
    await page.waitForSelector('.tile[data-session-id="s-port"] canvas.visible', { timeout: 10000 });

    // Enable HD on 3x3 9-tile portrait and verify active Takeover floating toggle dock fits with zero clipping!
    await page.locator('.tile[data-session-id="s-port"]').hover();
    await page.locator('.tile[data-session-id="s-port"] .btn-hd').locator("..").hover();
    await page.locator('.tile[data-session-id="s-port"] .btn-hd').click();
    await page.locator('.tile[data-session-id="s-port"]').hover();
    await page.locator('.tile[data-session-id="s-port"] .btn-takeover').locator("..").hover();
    await page.locator('.tile[data-session-id="s-port"] .btn-takeover').click();
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    await page.locator('.tile[data-session-id="s-port"] .tile-dock').hover();
    const portTk = await page.evaluate(() => {
      const t = document.querySelector('.tile[data-session-id="s-port"]');
      const tr = t.getBoundingClientRect();
      const dock = t.querySelector(".tile-dock");
      const dr = dock.getBoundingClientRect();
      const hd = dock.querySelector(".btn-hd").getBoundingClientRect();
      const tk = dock.querySelector(".btn-takeover").getBoundingClientRect();
      return {
        dockFitsTile: dr.right <= tr.right + 1 && dr.left >= tr.left - 1,
        hdClipped: hd.right > dr.right + 1 || hd.left < dr.left - 1,
        tkClipped: tk.right > dr.right + 1 || tk.left < dr.left - 1,
        pressed: dock.querySelector(".btn-takeover").getAttribute("aria-pressed"),
      };
    });
    assert.equal(portTk.dockFitsTile, true, "3x3 9-tile portrait active Takeover dock must fit inside tile");
    assert.equal(portTk.hdClipped, false, "3x3 portrait active dock HD button must not clip");
    assert.equal(portTk.tkClipped, false, "3x3 portrait active dock Takeover toggle button must not clip");
    assert.equal(portTk.pressed, "true", "3x3 portrait active dock Takeover toggle must be lit");

    // 5. Critical VPS popover with cpuPct=null/loadAvg1m fallback + diagnosis banner Drop HD(1)
    await page.click("#vps-telemetry-btn");
    await page.waitForSelector("#vps-popover.open", { timeout: 5000 });
    const critCheck = await page.evaluate(() => {
      const rt = document.getElementById("vps-pop-runtime");
      return {
        pillCrit: document.getElementById("vps-telemetry-btn").classList.contains("state-critical"),
        queueChip: document.getElementById("tel-queue-chip").textContent,
        shmChip: document.getElementById("tel-shm-chip").textContent,
        cpuLabel: document.getElementById("vps-cpu-label").textContent,
        cpuVal: document.getElementById("vps-cpu-val").textContent,
        cpuTrackHidden: document.getElementById("vps-cpu-track").classList.contains("hidden"),
        diagVisible: !document.getElementById("vps-diag-banner").classList.contains("hidden"),
        diagDropVisible: !document.getElementById("vps-diag-drop-hd").classList.contains("hidden"),
        runtimeTruncated: rt.scrollWidth > rt.clientWidth + 1,
      };
    });
    assert.equal(critCheck.pillCrit, true);
    assert.equal(critCheck.queueChip, "+3q");
    assert.equal(critCheck.shmChip, "SHM 85%");
    assert.equal(critCheck.cpuLabel, "Host Load (1m)");
    assert.equal(critCheck.cpuVal, "2.45");
    assert.equal(critCheck.cpuTrackHidden, true, "loadAvg-only fallback must hide percentage gauge track");
    assert.equal(critCheck.diagVisible, true, "critical state must show diagnosis banner");
    assert.equal(critCheck.diagDropVisible, true, "diagnosis banner must show Drop HD when HD active");
    assert.equal(critCheck.runtimeTruncated, false, "VPS popover runtime must not truncate in critical state");
    await page.click("#vps-diag-drop-hd");
    assert.equal(await page.locator(".btn-hd.active").count(), 0, "diag Drop HD must clear all active HD streams");
    await page.keyboard.press("Escape");

    // 6. Spotlight <-> 2x2 <-> Spotlight while Takeover is held (on non-focused & focused tiles) + Layout popover IME focus restore
    await chooseLayout(page, "2x2");
    // Focus passive s-1 while s-port still holds Takeover
    await page.locator('.tile[data-session-id="s-1"]').click({ position: { x: 40, y: 120 } });
    await chooseLayout(page, "spotlight");
    const spNonFocusedTk = await page.evaluate(() => {
      const toastRect = document.getElementById("toast").getBoundingClientRect();
      const focusDock = document.querySelector(".spotlight-primary .tile-dock")?.getBoundingClientRect();
      const firstTab = document.querySelector("#tabs-row .tab-btn");
      return {
        tkIdCount: document.querySelectorAll("#takeover-btn").length,
        spHasTk: document.querySelector(".spotlight-primary")?.classList.contains("takeover-active"),
        railPortTk: Boolean(document.querySelector('.spotlight-rail .tile[data-session-id="s-port"].takeover-active .tile-dock .btn-takeover[aria-pressed="true"]')),
        firstTabRole: firstTab?.getAttribute("role"),
        firstTabTitle: firstTab?.querySelector(".tab-title")?.textContent || "",
        toastOverlapsDock: Boolean(
          focusDock &&
          toastRect.width > 0 &&
          !(toastRect.right <= focusDock.left || toastRect.left >= focusDock.right || toastRect.bottom <= focusDock.top || toastRect.top >= focusDock.bottom)
        ),
      };
    });
    assert.equal(spNonFocusedTk.tkIdCount, 1);
    assert.equal(spNonFocusedTk.spHasTk, false, "non-Takeover Spotlight primary must not inherit stale .takeover-active");
    assert.equal(spNonFocusedTk.railPortTk, true, "Takeover tile moved to rail must keep lit toggle button inside .tile-dock");
    assert.equal(spNonFocusedTk.firstTabRole, "tab", "Tab buttons must expose explicit ARIA role='tab'");
    assert.equal(spNonFocusedTk.firstTabTitle, "Demo", "Grid takeover header tabs must track active Takeover session (s-port)");
    assert.equal(spNonFocusedTk.toastOverlapsDock, false, "Centered toast must never overlap bottom-right .tile-dock");

    // Promote Takeover tile into Spotlight Primary, then pick 2x2 from #layout-popover -> IME focus restored!
    await page.locator('.session-row[data-session-id="s-port"]').click();
    await page.waitForSelector('.spotlight-primary.takeover-active .tile-dock .btn-takeover[aria-pressed="true"]', { timeout: 5000 });
    await page.click("#layout-popover-btn");
    await page.waitForSelector("#layout-popover.open", { timeout: 5000 });
    await page.locator('#layout-popover [data-layout-choice="2x2"]').click();
    await page.waitForSelector('#grid-stage.show.layout-2x2 .tile[data-session-id="s-port"].takeover-active .tile-dock .btn-takeover[aria-pressed="true"]', { timeout: 5000 });
    assert.equal(await page.evaluate(() => document.querySelectorAll("#takeover-btn").length), 1);
    assert.equal(await page.evaluate(() => document.activeElement?.id), "ime-proxy", "Selecting layout during Takeover must restore #ime-proxy focus");

    // 7. 1024x768 Spotlight topbar under worst-case critical pressure (+3q, SHM 85%, err-badge 12) must not overflow
    await page.locator('#grid-stage .tile[data-session-id="s-port"] .tile-dock .btn-takeover').locator("..").hover();
    await page.locator('#grid-stage .tile[data-session-id="s-port"] .tile-dock .btn-takeover').click();
    await page.waitForSelector("#takeover-banner", { state: "hidden", timeout: 5000 });
    await page.click("#inspect-btn");
    await page.waitForSelector("#err-badge:not(.hidden)", { timeout: 5000 });
    await chooseLayout(page, "spotlight");
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.waitForTimeout(80);
    const crit1024 = await page.evaluate(() => {
      const tb = document.querySelector(".topbar");
      const sidebar = document.getElementById("sidebar").getBoundingClientRect();
      const sbZone = document.getElementById("topbar-sidebar-zone").getBoundingClientRect();
      const brand = document.querySelector(".topbar .brand").getBoundingClientRect();
      const toggle = document.getElementById("toggle-sidebar-btn").getBoundingClientRect();
      const seg = document.getElementById("layout-popover-btn").getBoundingClientRect();
      const theme = document.getElementById("theme-btn").getBoundingClientRect();
      return {
        overflow: tb.scrollWidth > tb.clientWidth + 1,
        themeFits: theme.right <= tb.getBoundingClientRect().right + 1,
        orderOk: brand.right <= toggle.left + 1 && toggle.right <= seg.left + 1,
        seamAligned: Math.abs(sbZone.right - sidebar.right) <= 1,
        controlsOutsideSidebar: seg.left >= sidebar.right - 1,
      };
    });
    assert.equal(crit1024.overflow, false, "1024px Spotlight topbar under critical pressure + error badge must not overflow");
    assert.equal(crit1024.themeFits, true);
    assert.equal(crit1024.orderOk, true, "Topbar order must be Brand -> Toggle Sidebar -> View Mode controls");
    assert.equal(crit1024.seamAligned, true, "Topbar sidebar zone seam must align flush with sidebar border");
    assert.equal(crit1024.controlsOutsideSidebar, true, "Layout controls must stay strictly inside main stage lane (never encroach on sidebar)");

    // Collapsing sidebar shrinks topbar-sidebar-zone and updates aria-expanded cleanly
    await page.click("#toggle-sidebar-btn");
    assert.equal(await page.locator("#app-root").evaluate((el) => el.classList.contains("sidebar-collapsed")), true);
    assert.equal(await page.locator("#toggle-sidebar-btn").getAttribute("aria-expanded"), "false");
    await page.click("#toggle-sidebar-btn");
    assert.equal(await page.locator("#app-root").evaluate((el) => el.classList.contains("sidebar-collapsed")), false);
    assert.equal(await page.locator("#toggle-sidebar-btn").getAttribute("aria-expanded"), "true");

    // 8. Portrait Focus mode with Inspector open preserves accessible #takeover-btn aria-label when iconified
    await page.keyboard.press("Alt+1");
    await page.locator('.session-row[data-session-id="s-port"]').click();
    await page.waitForSelector('#screen-canvas.visible[data-session-id="s-port"]', { timeout: 5000 });
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-label"), "Take Control");
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-pressed"), "false");
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-label"), "Release Control");
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-pressed"), "true");
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner", { state: "hidden", timeout: 5000 });
    assert.equal(await page.locator("#takeover-btn").getAttribute("aria-pressed"), "false");

    // 9. Graceful idle-closed notice: when server signals idleClosed=true, UI shows calm neutral banner, hides Retry, and stops polling!
    simulateIdleClosed = true;
    await page.waitForSelector("#auth-banner.visible.is-idle", { timeout: 6000 });
    const idleUi = await page.evaluate(() => ({
      bannerText: document.getElementById("auth-banner-text").textContent,
      retryHidden: document.getElementById("retry-poll-btn").classList.contains("hidden"),
      stageHint: document.getElementById("stage-hint").textContent,
      pillLoading: document.getElementById("vps-telemetry-btn").classList.contains("state-loading"),
    }));
    assert.match(idleUi.bannerText, /Live View closed after 5m/);
    assert.equal(idleUi.retryHidden, true, "idle-closed notice must hide Retry button for closed ephemeral port");
    assert.match(idleUi.stageHint, /browser_live_view/);
    assert.equal(idleUi.pillLoading, true, "idle-closed VPS pill must stay calm neutral (not red critical)");
    const pollsAtClose = idlePollCountAfterClosed;
    await page.waitForTimeout(3400);
    assert.equal(idlePollCountAfterClosed, pollsAtClose, "UI must stop background polling immediately after idleClosed");

    assert.deepEqual(consoleErrors, [], `unexpected browser console errors: ${consoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `unexpected uncaught page errors: ${pageErrors.join(" | ")}`);
    await ctx.close();
  } finally {
    await browser.close();
    server.close();
  }
});

test("Live View UI regressions (P2-1, P2-8 & toast dedup): hidden tab pauses WS reconnect, stale non-empty sessions enter idle_closed after fetch errors, and takeover toast fires once", async () => {
  const browser = await launchTestChromium();
  const jpegLand = await makeRealTestImageBytes(browser, 1280, 800, "#2563eb", "jpeg");

  const sessions = [
    {
      id: "s-bg",
      sessionName: "bg-worker",
      agentName: "antigravity",
      status: "live",
      running: false,
      hasContext: true,
      viewport: { width: 1280, height: 800 },
      pages: [{ index: 0, url: "https://example.com", title: "Background Test" }],
      activePageIndex: 0,
    },
  ];
  let wsUpgrades = 0;
  let activeWs = null;
  let pollHits = 0;
  let seq = 1;

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      const html = LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(html);
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      pollHits += 1;
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ sessions, health: { ok: true, protocolVersion: 1, serverVersion: "1.0.0", playwrightVersion: "1.66.0", workers: { active: 1, warm: 0, max: 2 }, sessions: { active: 1, queued: 0 }, memoryWorkingSetPct: 20, shmPct: 5 } }));
      return;
    }
    if (req.method === "POST" && u.pathname.startsWith("/api/live/takeover/")) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      // Mirror real agbr-browser behavior: emit WS takeoverChanged BEFORE HTTP 200 response!
      if (activeWs && !activeWs.closed) {
        activeWs.sendJson({ type: "takeoverChanged", active: Boolean(body.active), reason: body.active ? "acquired" : "released" });
      }
      await new Promise((r) => setTimeout(r, 25));
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ active: Boolean(body.active), expiresAt: new Date(Date.now() + 300_000).toISOString() }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, extended: ["s-bg"], expired: [] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (!u.pathname.startsWith("/api/live/stream/")) { socket.destroy(); return; }
    wsUpgrades += 1;
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;
    activeWs = ws;
    ws.sendJson({ type: "ready", pageIndex: 0, url: "https://example.com", pages: sessions[0].pages, viewport: sessions[0].viewport, viewerId: "v-bg" });
    ws.onText((txt) => {
      const msg = JSON.parse(txt);
      if (msg.type === "start" || msg.type === "reconfigure") {
        ws.sendRawFrame(encodeBinaryScreencastWsFrame({
          seq: seq++,
          flags: 0,
          codec: CODEC_JPEG,
          deviceWidth: 1280,
          deviceHeight: 800,
          offsetTop: 0,
          pageScaleFactor: 1,
          sentAtMs: Date.now(),
          jpegBuf: jpegLand,
        }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#screen-canvas.visible", { timeout: 10000 });
    assert.equal(wsUpgrades, 1);

    // 1. Duplicate takeover toast suppression: clicking #takeover-btn with WS + HTTP responses must fire toast ONCE!
    await page.evaluate(() => {
      window.__agbrToasts = [];
      const el = document.getElementById("toast");
      new MutationObserver(() => {
        if (el.textContent) window.__agbrToasts.push(el.textContent);
      }).observe(el, { childList: true, characterData: true, subtree: true });
    });
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    await page.waitForTimeout(100);
    const acquireToasts = await page.evaluate(() => window.__agbrToasts.slice());
    assert.equal(acquireToasts.length, 1, `expected single toast on Takeover acquire, got: ${JSON.stringify(acquireToasts)}`);

    await page.evaluate(() => { window.__agbrToasts.length = 0; });
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner", { state: "hidden", timeout: 5000 });
    await page.waitForTimeout(100);
    const releaseToasts = await page.evaluate(() => window.__agbrToasts.slice());
    assert.equal(releaseToasts.length, 1, `expected single toast on Takeover release, got: ${JSON.stringify(releaseToasts)}`);

    // 2. P2-1: When tab is hidden (document.hidden=true), dropping WS must NOT schedule reconnect until tab becomes visible!
    await page.evaluate(() => {
      window.__agbrHidden = true;
      Object.defineProperty(document, "hidden", { configurable: true, get: () => window.__agbrHidden });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    activeWs.close(1001);
    await page.waitForTimeout(2500);
    assert.equal(wsUpgrades, 1, "hidden tab must NOT reconnect WebSocket in background");

    // Unhide tab -> WS reconnects immediately!
    await page.evaluate(() => {
      window.__agbrHidden = false;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await page.waitForFunction(() => document.querySelector("#screen-canvas.visible"), { timeout: 5000 });
    await page.waitForTimeout(200);
    assert.equal(wsUpgrades, 2, "unhiding tab must reconnect paused WebSocket stream");

    // 3. P2-8: With non-empty stale state.sessions, 5 consecutive fetch network errors must transition to idle_closed and stop polling!
    let abortedFetches = 0;
    await page.route("**/api/live/sessions", (route) => {
      abortedFetches += 1;
      void route.abort("connectionrefused");
    });
    // Trigger 5 consecutive failed polls via the Retry button (which invokes pollSessions() directly).
    await page.evaluate(() => { document.getElementById("retry-poll-btn").click(); });
    await page.waitForSelector("#auth-banner.visible:not(.is-idle)", { timeout: 5000 });
    for (let i = 0; i < 4; i++) {
      await page.evaluate(() => {
        const btn = document.getElementById("retry-poll-btn");
        if (!btn.classList.contains("hidden")) btn.click();
      });
      await page.waitForTimeout(60);
    }
    await page.waitForSelector("#auth-banner.visible.is-idle", { timeout: 5000 });
    const retryHidden = await page.evaluate(() => document.getElementById("retry-poll-btn").classList.contains("hidden"));
    assert.equal(retryHidden, true, "idle_closed after consecutive fetch errors must hide Retry button");
    assert.match(
      await page.locator("#session-list .empty-note").textContent(),
      /closed after inactivity/i,
      "sidebar empty note must reflect idle_closed state"
    );
    await page.keyboard.press("Alt+2");
    assert.match(
      await page.locator("#grid-stage .stage-hint").textContent(),
      /closed after inactivity/i,
      "Grid empty hint must reflect idle_closed state"
    );
    const fetchesAtIdle = abortedFetches;
    const pollsAtIdle = pollHits;
    await page.waitForTimeout(3200);
    assert.equal(abortedFetches, fetchesAtIdle, "must stop polling after entering idle_closed from fetch errors");
    assert.equal(pollHits, pollsAtIdle);

    await ctx.close();
  } finally {
    await browser.close();
    server.close();
  }
});

test("Live View Wave 1 & user features: hide unused sessions, stable 502 reconnect, multi-click/drag/keys, and 2-way copy/paste", async () => {
  const browser = await launchTestChromium();
  const jpegLand = await makeRealTestImageBytes(browser, 1280, 800, "#0f766e", "jpeg");

  let sessions = [
    {
      id: "s-life",
      sessionName: "lazy-agent",
      agentName: "claude-code",
      status: "idle",
      running: false,
      hasContext: false,
      viewport: { width: 1280, height: 800 },
      pages: [],
      activePageIndex: 0,
    },
  ];
  let failSessionsWith502 = false;
  let dropPong = false;
  let stallNextUpgrade = false;
  const stalledSockets = [];
  let wsUpgrades = 0;
  let activeWs = null;
  let seq = 1;
  const cdpCalls = [];
  const clipboardPastes = [];
  const clipboardCopies = [];

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      const html = LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(html);
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      if (failSessionsWith502) {
        res.writeHead(502, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ error: { code: "upstream_unavailable", message: "tunnel reconnecting" } }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({
        sessions,
        health: {
          ok: true,
          protocolVersion: 1,
          serverVersion: "1.0.0",
          playwrightVersion: "1.66.0",
          workers: { active: 1, warm: 0, max: 2 },
          sessions: { active: sessions.filter((s) => s.hasContext).length, queued: 0 },
          memoryWorkingSetPct: 18,
          shmPct: 4,
        },
      }));
      return;
    }
    if (req.method === "POST" && u.pathname.startsWith("/api/live/takeover/")) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      const active = Boolean(body.active);
      if (activeWs && !activeWs.closed) {
        activeWs.sendJson({ type: "takeoverChanged", active, reason: active ? "acquired" : "released" });
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ active, expiresAt: new Date(Date.now() + 300_000).toISOString() }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, extended: ["s-life"], expired: [] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (!u.pathname.startsWith("/api/live/stream/")) { socket.destroy(); return; }
    wsUpgrades += 1;
    if (stallNextUpgrade) {
      stallNextUpgrade = false;
      stalledSockets.push(socket);
      return;
    }
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;
    activeWs = ws;
    ws.sendJson({
      type: "ready",
      pageIndex: 0,
      url: "https://app.example.com/form",
      pages: sessions[0]?.pages || [],
      viewport: { width: 1280, height: 800 },
      viewerId: `v-life-${wsUpgrades}`,
      capabilities: { ping: true, clipboard: true },
    });
    ws.onText((txt) => {
      const msg = JSON.parse(txt);
      if (msg.type === "ping") {
        if (!dropPong) {
          ws.sendJson({ type: "pong", ts: msg.ts });
        }
      } else if (msg.type === "start" || msg.type === "reconfigure") {
        ws.sendRawFrame(encodeBinaryScreencastWsFrame({
          seq: seq++,
          flags: 0,
          codec: CODEC_JPEG,
          deviceWidth: 1280,
          deviceHeight: 800,
          offsetTop: 0,
          pageScaleFactor: 1,
          sentAtMs: Date.now(),
          jpegBuf: jpegLand,
        }));
      } else if (msg.type === "cdp") {
        cdpCalls.push(msg);
      } else if (msg.type === "clipboardPaste") {
        clipboardPastes.push(msg.text);
        ws.sendJson({ type: "clipboardResult", id: msg.id, op: "paste", ok: true, error: null });
      } else if (msg.type === "clipboardCopy") {
        clipboardCopies.push({ id: msg.id, cut: Boolean(msg.cut) });
        const text = msg.cut ? "CUT-FROM-REMOTE-42" : "COPIED-FROM-REMOTE-99";
        ws.sendJson({ type: "clipboardData", id: msg.id, op: msg.cut ? "cut" : "copy", text, error: null });
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  const consoleErrors = [];
  const pageErrors = [];

  try {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin });
    const page = await ctx.newPage();
    page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
    page.on("pageerror", (e) => pageErrors.push(String(e)));

    // 1. Unused session (hasContext: false, pages: []) must stay hidden; deep-link waits until browser opens.
    await page.goto(`${origin}/#session=s-life`, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(250);
    assert.equal(await page.locator(".session-row").count(), 0, "unused agent session must not appear in Live View");
    assert.equal(wsUpgrades, 0, "unused agent session must not open a WebSocket stream");
    const emptyCopy = await page.evaluate(() => ({
      sidebar: document.querySelector("#session-list .empty-note")?.textContent || "",
      stage: document.getElementById("stage-hint")?.textContent || "",
    }));
    assert.match(emptyCopy.sidebar, /opens a browser page/i, `sidebar empty copy must clarify sessions appear when an agent opens a browser page: ${emptyCopy.sidebar}`);
    assert.match(emptyCopy.stage, /opens a browser page/i, `stage empty copy must clarify sessions appear when an agent opens a browser page: ${emptyCopy.stage}`);
    await page.keyboard.press("Alt+2");
    const gridEmptyCopy = await page.locator("#grid-stage .stage-hint").textContent();
    assert.match(gridEmptyCopy, /opens a browser page/i, `Grid empty copy must clarify sessions appear when an agent opens a browser page: ${gridEmptyCopy}`);
    await page.keyboard.press("Alt+1");

    // 2. Agent opens a browser page -> session appears and auto-focuses via #session=s-life!
    sessions = [
      {
        id: "s-life",
        sessionName: "lazy-agent",
        agentName: "claude-code",
        status: "live",
        running: false,
        hasContext: true,
        viewport: { width: 1280, height: 800 },
        pages: [{ index: 0, url: "https://app.example.com/form", title: "Form" }],
        activePageIndex: 0,
      },
    ];
    await page.waitForSelector('.session-row[data-session-id="s-life"]', { timeout: 6000 });
    await page.waitForSelector('#screen-canvas.visible[data-session-id="s-life"]', { timeout: 6000 });
    assert.equal(wsUpgrades, 1);

    // 3. Takeover: verify canvas touch-action, contextmenu suppression, IME focus indicator, multi-click, drag order & keys.
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#takeover-banner.visible", { timeout: 5000 });
    assert.equal(await page.locator("#ime-status").textContent(), "IME: ready");
    assert.equal(
      await page.evaluate(() => getComputedStyle(document.getElementById("screen-canvas")).touchAction),
      "none",
      "remote canvas must set touch-action: none so dragging never triggers browser touch gestures"
    );

    const ctxMenuPrevented = await page.evaluate(() => {
      const ev = new MouseEvent("contextmenu", { bubbles: true, cancelable: true, button: 2 });
      document.getElementById("screen-canvas").dispatchEvent(ev);
      return ev.defaultPrevented;
    });
    assert.equal(ctxMenuPrevented, true, "contextmenu must be suppressed on canvas during Takeover");

    // Blur #ime-proxy -> IME: unfocused, click canvas -> IME: ready
    await page.evaluate(() => document.getElementById("ime-proxy").blur());
    assert.equal(await page.locator("#ime-status").textContent(), "IME: unfocused");

    const box = await page.locator("#screen-canvas").boundingBox();
    const cx = box.x + 120;
    const cy = box.y + 120;
    cdpCalls.length = 0;

    // Triple-click at same coordinates -> clickCount 1, 2, 3
    await page.mouse.click(cx, cy);
    await page.mouse.click(cx, cy);
    await page.mouse.click(cx, cy);
    await page.waitForTimeout(80);
    assert.equal(await page.locator("#ime-status").textContent(), "IME: ready");
    const pressedCounts = cdpCalls
      .filter((c) => c.method === "Input.dispatchMouseEvent" && c.params?.type === "mousePressed")
      .map((c) => c.params.clickCount);
    assert.deepEqual(pressedCounts.slice(0, 3), [1, 2, 3], `expected clickCount [1,2,3], got ${JSON.stringify(pressedCounts)}`);

    // Fast mouse drag -> mousePressed -> mouseMoved(buttons:1, button:"left") -> mouseReleased in strict order!
    cdpCalls.length = 0;
    await page.mouse.move(cx + 80, cy + 40);
    await page.mouse.down();
    await page.mouse.move(cx + 220, cy + 40);
    await page.mouse.up();
    await page.waitForTimeout(80);
    const dragEvs = cdpCalls
      .filter((c) => c.method === "Input.dispatchMouseEvent")
      .map((c) => ({ type: c.params.type, button: c.params.button, buttons: c.params.buttons }));
    const pressIdx = dragEvs.findIndex((e) => e.type === "mousePressed");
    const moveHeldIdx = dragEvs.findIndex((e, idx) => idx > pressIdx && e.type === "mouseMoved" && e.buttons === 1 && e.button === "left");
    const releaseIdx = dragEvs.findIndex((e, idx) => idx > pressIdx && e.type === "mouseReleased");
    assert.ok(pressIdx >= 0 && moveHeldIdx > pressIdx && releaseIdx > moveHeldIdx, `expected ordered drag events, got ${JSON.stringify(dragEvs)}`);

    // Keyboard: F5, Insert, Space (text: " "), Enter (text: "\r"), SelectAll
    cdpCalls.length = 0;
    await page.evaluate(() => document.getElementById("ime-proxy").focus());
    await page.keyboard.press("F5");
    await page.keyboard.press("Insert");
    await page.keyboard.press("Space");
    await page.keyboard.press("Enter");
    const primaryMod = process.platform === "darwin" ? "Meta" : "Control";
    await page.keyboard.press(`${primaryMod}+a`);
    await page.waitForTimeout(80);
    assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.key === "F5" && c.params?.windowsVirtualKeyCode === 116));
    assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.key === "Insert" && c.params?.windowsVirtualKeyCode === 45));
    assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "keyDown" && c.params?.key === " " && c.params?.text === " "));
    assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "keyDown" && c.params?.key === "Enter" && c.params?.text === "\r"));
    assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.commands?.includes("SelectAll") && c.params?.modifiers === 2));

    // 4. 2-way Copy & Paste:
    // 4a. Local -> Remote Paste via #ime-proxy & stage document, while local #url-input paste stays local
    await page.evaluate(() => {
      const dt1 = new DataTransfer();
      dt1.setData("text/plain", "OTP-7788\nTiếng Việt");
      document.getElementById("ime-proxy").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt1, bubbles: true, cancelable: true }));

      const dt2 = new DataTransfer();
      dt2.setData("text/plain", "STAGE-PASTE-OK");
      document.getElementById("focus-stage").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt2, bubbles: true, cancelable: true }));

      const dtLocal = new DataTransfer();
      dtLocal.setData("text/plain", "https://local-only.example.com");
      document.getElementById("url-input").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dtLocal, bubbles: true, cancelable: true }));
    });
    await page.waitForTimeout(80);
    assert.deepEqual(clipboardPastes, ["OTP-7788\nTiếng Việt", "STAGE-PASTE-OK"], "remote paste must forward #ime-proxy and stage paste, ignoring local #url-input");

    // 4b. Remote -> Local Copy (primary+c) & Cut (primary+x) write directly into local browser clipboard!
    await page.evaluate(() => document.getElementById("ime-proxy").focus());
    await page.keyboard.press(`${primaryMod}+c`);
    await waitForClipboardText(page, "COPIED-FROM-REMOTE-99");
    assert.equal(clipboardCopies.at(-1)?.cut, false);

    await page.keyboard.press(`${primaryMod}+x`);
    await waitForClipboardText(page, "CUT-FROM-REMOTE-42");
    assert.equal(clipboardCopies.at(-1)?.cut, true);

    // 4b-2. Shifted primary shortcuts (Cmd/Ctrl+Shift+X / C / A) must NOT hijack as Cut/Copy/SelectAll!
    const copyCountBeforeShift = clipboardCopies.length;
    cdpCalls.length = 0;
    await page.keyboard.press(`${primaryMod}+Shift+x`);
    await page.keyboard.press(`${primaryMod}+Shift+c`);
    await page.keyboard.press(`${primaryMod}+Shift+a`);
    await page.waitForTimeout(80);
    assert.equal(clipboardCopies.length, copyCountBeforeShift, "primary+Shift+X/C must not trigger Cut/Copy clipboardCopy");
    assert.ok(
      cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "rawKeyDown" && c.params?.code === "KeyX" && c.params?.modifiers === 10 && !c.params?.commands),
      `expected primary+Shift+X to pass through with Ctrl+Shift modifiers and no Cut command: ${JSON.stringify(cdpCalls)}`
    );
    assert.ok(
      cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.type === "rawKeyDown" && c.params?.code === "KeyA" && c.params?.modifiers === 10 && !c.params?.commands),
      `expected primary+Shift+A to pass through without SelectAll command: ${JSON.stringify(cdpCalls)}`
    );

    // 4c. Server-pushed clipboardSync (e.g. clicking remote page's Copy button) syncs to local clipboard!
    activeWs.sendJson({ type: "clipboardSync", text: "SYNCED-FROM-BUTTON-55" });
    await waitForClipboardText(page, "SYNCED-FROM-BUTTON-55");

    // 5. Connection stability: upstream 502 + WS drop shows reconnecting banner (NOT idle_closed) and recovers automatically!
    failSessionsWith502 = true;
    activeWs.close(1011);
    await page.evaluate(() => document.getElementById("retry-poll-btn").click());
    await page.waitForSelector("#auth-banner.visible:not(.is-idle)", { timeout: 5000 });
    assert.ok((await page.locator("#auth-banner-text").textContent()).includes("502"));

    failSessionsWith502 = false;
    await page.evaluate(() => document.getElementById("retry-poll-btn").click());
    await page.waitForSelector("#auth-banner", { state: "hidden", timeout: 5000 });
    await page.waitForFunction(() => document.querySelector("#screen-canvas.visible"), null, { timeout: 5000 });
    assert.ok(wsUpgrades >= 2, `expected WS reconnect after upstream 502 recovery, wsUpgrades=${wsUpgrades}`);

    // 5b. Zombie WS liveness watchdog: when server stops answering ping (pong timeout), client closes zombie socket & reconnects!
    const upgradesBeforeZombie = wsUpgrades;
    dropPong = true;
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await page.waitForFunction(
      () => true,
      null,
      { timeout: 100 }
    );
    const zombieWaitDeadline = Date.now() + 12_000;
    while (wsUpgrades <= upgradesBeforeZombie && Date.now() < zombieWaitDeadline) {
      await page.waitForTimeout(200);
    }
    dropPong = false;
    assert.ok(wsUpgrades > upgradesBeforeZombie, `expected zombie WS pong-timeout to trigger automatic reconnect (before=${upgradesBeforeZombie}, after=${wsUpgrades})`);
    await page.waitForFunction(() => document.querySelector("#screen-canvas.visible"), null, { timeout: 5000 });

    // 5c. Stuck CONNECTING WebSocket (>1500ms without 101) must be replaced immediately when online/Retry fires!
    const upgradesBeforeStall = wsUpgrades;
    stallNextUpgrade = true;
    activeWs.close(1011);
    const stallDeadline = Date.now() + 5000;
    while (wsUpgrades <= upgradesBeforeStall && Date.now() < stallDeadline) {
      await page.waitForTimeout(50);
    }
    assert.equal(wsUpgrades, upgradesBeforeStall + 1, "expected reconnect attempt to enter stalled CONNECTING state");
    await page.waitForTimeout(1650);
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    const recoverDeadline = Date.now() + 5000;
    while (wsUpgrades <= upgradesBeforeStall + 1 && Date.now() < recoverDeadline) {
      await page.waitForTimeout(50);
    }
    assert.ok(wsUpgrades >= upgradesBeforeStall + 2, `expected kickDisconnectedStreams to replace stuck CONNECTING socket (upgrades=${wsUpgrades})`);
    await page.waitForFunction(() => document.querySelector("#screen-canvas.visible"), null, { timeout: 5000 });

    // 6. Agent closes all browser pages -> session disappears cleanly from Live View!
    sessions = [
      {
        id: "s-life",
        sessionName: "lazy-agent",
        agentName: "claude-code",
        status: "idle",
        running: false,
        hasContext: true,
        viewport: { width: 1280, height: 800 },
        pages: [],
        activePageIndex: 0,
      },
    ];
    await page.waitForFunction(() => document.querySelectorAll(".session-row").length === 0, null, { timeout: 6000 });

    const unexpectedConsoleErrors = consoleErrors.filter((m) => !m.includes("status of 502"));
    assert.deepEqual(unexpectedConsoleErrors, [], `unexpected browser console errors: ${unexpectedConsoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `unexpected uncaught page errors: ${pageErrors.join(" | ")}`);
    await ctx.close();
  } finally {
    for (const sock of stalledSockets) {
      try { sock.destroy(); } catch { /* ignore */ }
    }
    await browser.close();
    server.close();
  }
});

test("Live View real Chromium E2E: live.html <-> attachSessionStream <-> Chromium 2-way copy/paste, double-click, Space/Enter & Copy button sync", async () => {
  const remoteBrowser = await launchTestChromium();
  const viewerBrowser = await launchTestChromium();
  const remoteCtx = await remoteBrowser.newContext({ viewport: { width: 1280, height: 800 } });
  const remotePage = await remoteCtx.newPage();

  let takeoverHolder = null;
  let activeStream = null;

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      const html = LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(html);
      return;
    }
    if (u.pathname === "/remote-fixture") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(`<!doctype html>
<html>
<body style="margin:0;padding:0;background:#ffffff;font-family:monospace;">
  <textarea id="ta" style="position:fixed;left:40px;top:40px;width:440px;height:120px;font:20px monospace;padding:8px;"></textarea>
  <input id="otp" type="text" style="position:fixed;left:40px;top:190px;width:360px;height:44px;font:20px monospace;padding:6px;">
  <input id="pw" type="password" value="SecretPass123" style="position:fixed;left:420px;top:190px;width:220px;height:44px;font:20px monospace;padding:6px;">
  <input id="chk" type="checkbox" style="position:fixed;left:40px;top:260px;width:36px;height:36px;">
  <button id="copy-btn" type="button" style="position:fixed;left:40px;top:320px;width:240px;height:52px;font:18px sans-serif;">Copy Token</button>
  <div id="selectable" style="position:fixed;left:40px;top:410px;font:28px monospace;user-select:text;">AlphaWord BetaWord</div>
  <script>
    window.__pastedText = null;
    document.getElementById("otp").addEventListener("paste", (e) => {
      window.__pastedText = e.clipboardData ? e.clipboardData.getData("text/plain") : null;
    });
    document.getElementById("copy-btn").addEventListener("click", async () => {
      await navigator.clipboard.writeText("TOKEN-BTN-778899");
    });
  </script>
</body>
</html>`);
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({
        sessions: [
          {
            id: "s-real",
            sessionName: "real-chromium",
            agentName: "codex",
            status: "live",
            running: false,
            hasContext: true,
            takeoverActive: takeoverHolder !== null,
            viewport: { width: 1280, height: 800 },
            pages: [{ index: 0, url: remotePage.url(), title: "Remote Fixture" }],
            activePageIndex: 0,
          },
        ],
        health: {
          ok: true,
          protocolVersion: 1,
          serverVersion: "1.0.0",
          playwrightVersion: "1.66.0",
          workers: { active: 1, warm: 0, max: 2 },
          sessions: { active: 1, queued: 0 },
          memoryWorkingSetPct: 16,
          shmPct: 4,
        },
      }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/takeover/s-real") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      takeoverHolder = body.active ? (body.viewerId || activeStream?.viewerId || "v-real") : null;
      activeStream?.notifyTakeover(Boolean(body.active), body.active ? "acquired" : "released");
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ active: Boolean(body.active), expiresAt: new Date(Date.now() + 300_000).toISOString() }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, extended: ["s-real"], expired: [] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (u.pathname !== "/api/live/stream/s-real") {
      socket.destroy();
      return;
    }
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;
    activeStream = attachSessionStream({
      sessionId: "s-real",
      viewerId: "v-real",
      context: remoteCtx,
      clientWs: ws,
      initialPageIndex: 0,
      isTakeoverHeld: (viewerId) => takeoverHolder !== null && takeoverHolder === viewerId,
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  await remotePage.goto(`${origin}/remote-fixture`, { waitUntil: "domcontentloaded" });

  // Pre-grant notifications & loopback-network (mirroring --local-ports) to prove clipboard permissions stay 100% additive!
  const browserCdp = await remoteBrowser.newBrowserCDPSession();
  const { targetInfos } = await browserCdp.send("Target.getTargets");
  const remoteCtxId = targetInfos.find((t) => t.url === `${origin}/remote-fixture`)?.browserContextId;
  await browserCdp.send("Browser.setPermission", {
    permission: { name: "notifications" },
    setting: "granted",
    browserContextId: remoteCtxId,
  });
  let loopbackSupported = false;
  try {
    await browserCdp.send("Browser.setPermission", {
      permission: { name: "loopback-network" },
      setting: "granted",
      browserContextId: remoteCtxId,
    });
    loopbackSupported = true;
  } catch {
    loopbackSupported = false;
  }

  const viewerCtx = await viewerBrowser.newContext({ viewport: { width: 1440, height: 900 } });
  await viewerCtx.grantPermissions(["clipboard-read", "clipboard-write"], { origin });
  const viewerPage = await viewerCtx.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  viewerPage.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  viewerPage.on("pageerror", (e) => pageErrors.push(String(e)));

  async function remotePointOnCanvas(rx, ry) {
    const box = await viewerPage.locator("#screen-canvas").boundingBox();
    return {
      x: box.x + (rx / 1280) * box.width,
      y: box.y + (ry / 800) * box.height,
    };
  }

  try {
    await viewerPage.goto(`${origin}/#session=s-real`, { waitUntil: "domcontentloaded" });
    await viewerPage.waitForSelector('#screen-canvas.visible[data-session-id="s-real"]', { timeout: 10000 });
    await viewerPage.locator("#takeover-btn").locator("..").hover();
    await viewerPage.click("#takeover-btn");
    await viewerPage.waitForSelector("#takeover-banner.visible", { timeout: 5000 });

    const primaryMod = process.platform === "darwin" ? "Meta" : "Control";

    // 1. Click remote <textarea>, paste multi-line Vietnamese text from local Live View -> remote textarea receives it
    const taPt = await remotePointOnCanvas(150, 90);
    await viewerPage.mouse.click(taPt.x, taPt.y);
    await viewerPage.evaluate(() => {
      const dt = new DataTransfer();
      dt.setData("text/plain", "Line 1\nTiếng Việt");
      document.getElementById("ime-proxy").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    });
    await viewerPage.waitForTimeout(200);
    assert.equal(await remotePage.locator("#ta").inputValue(), "Line 1\nTiếng Việt");
    assert.equal(
      await remotePage.evaluate(() => navigator.clipboard.readText()),
      "Line 1\nTiếng Việt",
      "secure-context paste must populate remote Chromium clipboard via Browser.setPermission + native Paste"
    );

    // 2. SelectAll + Cut inside remote <textarea> -> text moves to viewer's REAL local clipboard & textarea clears!
    await viewerPage.evaluate(() => navigator.clipboard.writeText("BEFORE-CUT-SENTINEL"));
    await viewerPage.keyboard.press(`${primaryMod}+a`);
    await viewerPage.keyboard.press(`${primaryMod}+x`);
    await waitForClipboardText(viewerPage, "Line 1\nTiếng Việt");
    assert.equal(await remotePage.locator("#ta").inputValue(), "");

    // 3. Enter key inserts a real newline in <textarea>
    await viewerPage.keyboard.type("Top");
    await viewerPage.keyboard.press("Enter");
    await viewerPage.keyboard.type("Bottom");
    await viewerPage.waitForTimeout(150);
    assert.equal(await remotePage.locator("#ta").inputValue(), "Top\nBottom");

    // 4. Paste into #otp fires real DOM `paste` event (clipboardData) AND populates input
    const otpPt = await remotePointOnCanvas(150, 210);
    await viewerPage.mouse.click(otpPt.x, otpPt.y);
    await viewerPage.evaluate(() => {
      const dt = new DataTransfer();
      dt.setData("text/plain", "OTP-991122");
      document.getElementById("ime-proxy").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    });
    await viewerPage.waitForTimeout(200);
    assert.equal(await remotePage.evaluate(() => window.__pastedText), "OTP-991122");
    assert.equal(await remotePage.locator("#otp").inputValue(), "OTP-991122");

    // 5. Space key toggles focused checkbox (#chk)
    await remotePage.locator("#chk").focus();
    await viewerPage.evaluate(() => document.getElementById("ime-proxy").focus());
    assert.equal(await remotePage.locator("#chk").isChecked(), false);
    await viewerPage.keyboard.press("Space");
    await viewerPage.waitForTimeout(150);
    assert.equal(await remotePage.locator("#chk").isChecked(), true);

    // 6. Double-click selects "AlphaWord" in remote DOM, then primary+c copies it to local clipboard!
    const wordPt = await remotePointOnCanvas(95, 424);
    await viewerPage.mouse.click(wordPt.x, wordPt.y);
    await viewerPage.mouse.click(wordPt.x, wordPt.y);
    await viewerPage.waitForTimeout(100);
    await viewerPage.keyboard.press(`${primaryMod}+c`);
    await waitForClipboardText(viewerPage, "AlphaWord", { trim: true });

    // 6b. Mouse drag selects "BetaWord" in remote DOM, then primary+c copies it to local clipboard!
    const betaRect = await remotePage.evaluate(() => {
      const node = document.getElementById("selectable").firstChild;
      const range = document.createRange();
      const idx = node.textContent.indexOf("BetaWord");
      range.setStart(node, idx);
      range.setEnd(node, idx + "BetaWord".length);
      const r = range.getBoundingClientRect();
      return { left: r.left, right: r.right, midY: (r.top + r.bottom) / 2 };
    });
    const dragStart = await remotePointOnCanvas(betaRect.left + 2, betaRect.midY);
    const dragEnd = await remotePointOnCanvas(betaRect.right - 2, betaRect.midY);
    await viewerPage.mouse.move(dragStart.x, dragStart.y);
    await viewerPage.mouse.down();
    await viewerPage.mouse.move(dragEnd.x, dragEnd.y, { steps: 5 });
    await viewerPage.mouse.up();
    await viewerPage.waitForTimeout(100);
    await viewerPage.keyboard.press(`${primaryMod}+c`);
    await waitForClipboardText(viewerPage, "BetaWord", { trim: true });

    // 7. Clicking remote page's in-page "Copy Token" button syncs automatically to local clipboard!
    const btnPt = await remotePointOnCanvas(150, 345);
    await viewerPage.mouse.click(btnPt.x, btnPt.y);
    await waitForClipboardText(viewerPage, "TOKEN-BTN-778899");

    // 8. Verify additive clipboard permissions granted both read & write AND did NOT clobber notifications or loopback-network (--local-ports)!
    const permStates = await remotePage.evaluate(async (checkLoopback) => {
      const clipRead = (await navigator.permissions.query({ name: "clipboard-read" })).state;
      const clipWrite = (await navigator.permissions.query({ name: "clipboard-write" })).state;
      const notif = (await navigator.permissions.query({ name: "notifications" })).state;
      let loopback = null;
      if (checkLoopback) {
        try { loopback = (await navigator.permissions.query({ name: "loopback-network" })).state; } catch { loopback = null; }
      }
      return { clipRead, clipWrite, notif, loopback };
    }, loopbackSupported);
    assert.equal(permStates.clipRead, "granted", `expected clipboard-read granted: ${JSON.stringify(permStates)}`);
    assert.equal(permStates.clipWrite, "granted", `expected clipboard-write granted: ${JSON.stringify(permStates)}`);
    assert.equal(permStates.notif, "granted", `clipboard permission must NEVER revoke notifications: ${JSON.stringify(permStates)}`);
    if (loopbackSupported && permStates.loopback !== null) {
      assert.equal(permStates.loopback, "granted", `clipboard permission must NEVER revoke loopback-network (--local-ports): ${JSON.stringify(permStates)}`);
    }

    // 9. Pressing Copy on a password input must NOT overwrite local clipboard with stale remote clipboard!
    await viewerPage.evaluate(() => navigator.clipboard.writeText("LOCAL-CLIP-UNTOUCHED"));
    await remotePage.evaluate(() => {
      const pw = document.getElementById("pw");
      pw.focus();
      pw.select();
    });
    await viewerPage.evaluate(() => document.getElementById("ime-proxy").focus());
    await viewerPage.keyboard.press(`${primaryMod}+c`);
    await viewerPage.waitForTimeout(250);
    assert.equal(
      await viewerPage.evaluate(() => navigator.clipboard.readText()),
      "LOCAL-CLIP-UNTOUCHED",
      "Copy on password input must NOT leak stale remote clipboard into local clipboard"
    );

    // 10. Real non-secure plain HTTP origin (window.isSecureContext === false): 2-way paste & selection copy!
    await remoteCtx.route("http://plain-http.example/**", (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html; charset=utf-8",
        body: `<!doctype html><html><body style="margin:0;padding:0;background:#fff;">
          <textarea id="http-ta" style="position:fixed;left:40px;top:40px;width:440px;height:120px;font:20px monospace;"></textarea>
          <input id="http-in" type="text" value="PlainHttpSelection" style="position:fixed;left:40px;top:190px;width:360px;height:44px;font:20px monospace;">
          <script>
            window.__httpPasteEvent = null;
            document.getElementById("http-ta").addEventListener("paste", (e) => {
              window.__httpPasteEvent = e.clipboardData ? e.clipboardData.getData("text/plain") : null;
            });
          </script>
        </body></html>`,
      })
    );
    await remotePage.goto("http://plain-http.example/", { waitUntil: "domcontentloaded" });
    assert.equal(await remotePage.evaluate(() => window.isSecureContext), false, "expected real non-secure HTTP context");
    await remotePage.locator("#http-ta").focus();
    await viewerPage.evaluate(() => {
      const dt = new DataTransfer();
      dt.setData("text/plain", "HTTP Line 1\nTiếng Việt");
      document.getElementById("ime-proxy").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    });
    await viewerPage.waitForTimeout(250);
    assert.equal(await remotePage.evaluate(() => window.__httpPasteEvent), "HTTP Line 1\nTiếng Việt");
    assert.equal(await remotePage.locator("#http-ta").inputValue(), "HTTP Line 1\nTiếng Việt");

    // Non-secure HTTP selection copy -> local clipboard!
    await remotePage.evaluate(() => {
      const el = document.getElementById("http-in");
      el.focus();
      el.select();
    });
    await viewerPage.evaluate(() => document.getElementById("ime-proxy").focus());
    await viewerPage.keyboard.press(`${primaryMod}+c`);
    await waitForClipboardText(viewerPage, "PlainHttpSelection");

    assert.deepEqual(consoleErrors, [], `unexpected console errors: ${consoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `unexpected page errors: ${pageErrors.join(" | ")}`);
  } finally {
    await browserCdp.detach().catch(() => {});
    activeStream?.cleanup("test done");
    await viewerCtx.close();
    await remoteCtx.close();
    await viewerBrowser.close();
    await remoteBrowser.close();
    server.close();
  }
});

test("Live View Wave 3 Studio features: tabs +/-, Timeline tab, Network resHeaders/filter/cURL, shortcuts modal, PNG capture, upload & close session", async () => {
  const browser = await chromium.launch({ headless: true });
  const closedIds = [];
  const uploadedFiles = [];
  const wsActions = [];
  let sessions = [
    {
      id: "sess-w3",
      sessionName: "Wave 3 Studio",
      agentName: "antigravity",
      toolMode: "code",
      status: "live",
      running: false,
      takeoverActive: false,
      takeoverWaitActive: false,
      hasContext: true,
      viewport: { width: 1280, height: 800 },
      pages: [
        { index: 0, url: "https://app.test/home", title: "Home" },
        { index: 1, url: "https://app.test/settings", title: "Settings" },
      ],
      activePageIndex: 0,
    },
  ];
  const frameBytes = await makeRealTestImageBytes(browser, 1280, 800, "#102030", "jpeg");
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || "/", "http://127.0.0.1");
    if (u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", "w3-nonce"));
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ sessions, health: { ok: true, workers: { active: 1, warm: 1, max: 4 }, sessions: { active: sessions.length, queued: 0 }, memoryWorkingSetPct: 22, shmPct: 5, filesFreeMiB: 4096 } }));
      return;
    }
    if (u.pathname === "/api/live/heartbeat") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, extended: sessions.map((s) => s.id), expired: [] }));
      return;
    }
    if (u.pathname === "/api/live/takeover/sess-w3" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => { body += c; });
      req.on("end", () => {
        const parsed = JSON.parse(body || "{}");
        if (sessions[0]) sessions[0].takeoverActive = Boolean(parsed.active);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ active: Boolean(parsed.active) }));
      });
      return;
    }
    if (u.pathname === "/api/live/upload/sess-w3" && req.method === "POST") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        uploadedFiles.push({
          filename: req.headers["x-agbr-filename"],
          bytes: Buffer.concat(chunks).length,
        });
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, attached: true, via: "file-input", name: "demo.txt", sizeBytes: 5 }));
      });
      return;
    }
    if (u.pathname === "/api/live/close/sess-w3" && req.method === "POST") {
      closedIds.push("sess-w3");
      sessions = [];
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, id: "sess-w3" }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;
    ws.sendJson({
      type: "ready",
      pageIndex: 0,
      url: "https://app.test/home",
      pages: sessions[0]?.pages || [],
      viewport: { width: 1280, height: 800 },
      viewerId: "v-w3",
      capabilities: { ping: true, clipboard: true, tabs: true, capturePng: true, upload: true, timeline: true },
    });
    ws.onText((raw) => {
      const msg = JSON.parse(raw);
      wsActions.push(msg.type);
      if (msg.type === "start" || msg.type === "reconfigure") {
        ws.sendRawFrame(encodeBinaryScreencastWsFrame({
          seq: 1, flags: 0, codec: CODEC_JPEG,
          deviceWidth: 1280, deviceHeight: 800, offsetTop: 0, pageScaleFactor: 1,
          sentAtMs: Date.now(), base64Data: frameBytes.toString("base64"),
        }));
        if (msg.enableNetwork) {
          ws.sendJson({
            type: "net", reqId: "req-1", method: "GET", url: "https://app.test/api/orders",
            status: 200, statusText: "OK", resourceType: "Fetch", durationMs: 42, encodedDataLength: 512,
            reqHeaders: { accept: "application/json" }, resHeaders: { "content-type": "application/json", "x-trace": "t-9" },
            hasPostData: false, postData: "", failed: false, ts: Date.now(),
          });
        }
      } else if (msg.type === "newPage") {
        const nextPages = [...(sessions[0]?.pages || []), { index: 2, url: "about:blank", title: "New Tab" }];
        if (sessions[0]) sessions[0].pages = nextPages;
        ws.sendJson({ type: "pageCreated", id: msg.id, pageIndex: 2, pages: nextPages, error: null });
      } else if (msg.type === "closePage") {
        const nextPages = (sessions[0]?.pages || []).filter((p) => p.index !== msg.pageIndex).map((p, i) => ({ ...p, index: i }));
        if (sessions[0]) sessions[0].pages = nextPages;
        ws.sendJson({ type: "pageClosed", id: msg.id, remaining: nextPages.length, pages: nextPages, activePageIndex: 0, error: null });
      } else if (msg.type === "getTimeline") {
        ws.sendJson({
          type: "timelineSnapshot",
          id: msg.id,
          events: [
            { kind: "agent", name: "goto", detail: "https://app.test/home", at: new Date().toISOString() },
            { kind: "takeover", name: "takeover_released", summary: "Human clicked Submit", at: new Date().toISOString() },
          ],
        });
      } else if (msg.type === "capturePng") {
        ws.sendJson({ type: "pngCaptured", id: msg.id, data: frameBytes.toString("base64"), error: null });
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  try {
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#screen-canvas.visible", { timeout: 10_000 });

    // 1. Keyboard shortcuts modal (?) opens and closes with Esc
    await page.click("#workspace-btn");
    await page.locator("#shortcuts-btn").click();
    await page.waitForSelector("#shortcuts-modal.open");
    await page.keyboard.press("Escape");
    assert.equal(await page.locator("#shortcuts-modal.open").count(), 0);

    // 2. Open Inspector -> Network shows Response Headers & Copy as cURL, Timeline shows Agent + Human rows
    await page.locator("#inspect-btn").click();
    await page.locator('.insp-tab[data-itab="network"]').click();
    await page.waitForSelector(".net-table tbody tr");
    const netText = await page.locator(".net-detail").textContent();
    assert.ok(netText.includes("Response Headers"), "Network detail must display Response Headers");
    assert.ok(netText.includes("x-trace: t-9"), "Network detail must show response header values");
    assert.ok(netText.includes("Copy as cURL"), "Network detail must show Copy as cURL button");

    assert.equal(await page.locator('#inspector [data-itab="timeline"]').count(), 0);
    await page.locator("#journal-btn").click();
    await page.locator('#journal [data-jtab="technical"]').click();
    await page.waitForSelector(".tl-row");
    assert.ok(await page.evaluate(() => document.querySelector(".main").getBoundingClientRect().right <=
      document.querySelector("#journal").getBoundingClientRect().left), "Journal must not cover the browser or Console");
    assert.equal(await page.locator(".tl-row").count(), 2);
    assert.ok((await page.locator("#insp-timeline-list").textContent()).includes("Human clicked Submit"));
    await page.locator("#close-journal-btn").click();
    assert.equal(await page.locator("#inspector").isVisible(), true);
    await page.locator("#close-inspector-btn").click();

    // 3. PNG Capture button sends capturePng WS message
    await page.locator("#focus-browser-window .session-tools").click();
    await page.locator('#session-tools [data-action="png"]').click();
    await page.waitForTimeout(100);
    assert.ok(wsActions.includes("capturePng"), "PNG button must send capturePng over WS");

    // 4. Takeover enables + new tab, tab close, and Takeover file upload
    await page.locator("#takeover-btn").locator("..").hover();
    await page.locator("#takeover-btn").click();
    await page.waitForSelector("#new-tab-btn");
    assert.equal(await page.locator(".tab-btn").count(), 2);
    await page.locator("#new-tab-btn").click();
    await page.waitForFunction(() => document.querySelectorAll(".tab-btn").length === 3);
    assert.equal(await page.locator("#url-input").inputValue(), "about:blank");
    await page.keyboard.press("Alt+2");
    await page.waitForSelector("#grid-stage .browser-title #url-input:enabled");
    await page.keyboard.press("Alt+1");
    await page.waitForSelector("#focus-browser-window .browser-title #url-input:enabled");
    assert.equal(await page.locator("#url-input").inputValue(), "about:blank");
    await page.locator(".tab-btn").nth(2).locator(".tab-close").click();
    await page.waitForFunction(() => document.querySelectorAll(".tab-btn").length === 2);

    // Upload file via #live-file-input
    await page.locator("#live-file-input").setInputFiles({
      name: "report.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("hello"),
    });
    await page.waitForFunction(() => document.getElementById("toast")?.textContent?.includes("Uploaded"));
    assert.equal(uploadedFiles.length, 1);
    assert.equal(uploadedFiles[0].bytes, 5);

    // 5. Terminate session button in sidebar closes session cleanly
    await page.locator('.session-row[data-session-id="sess-w3"]').hover();
    await page.locator('.session-row[data-session-id="sess-w3"] .srow-act-close').click();
    await page.waitForFunction(() => document.querySelectorAll(".session-row").length === 0);
    assert.deepEqual(closedIds, ["sess-w3"]);
    assert.deepEqual(pageErrors, []);
  } finally {
    await ctx.close();
    await browser.close();
    server.close();
  }
});

// --- Auto layout: like a video call, the stage follows the number of live browsers ---

function makeAutoLayoutSession(id, agentName) {
  const now = new Date().toISOString();
  return {
    id,
    sessionName: id,
    agentName,
    toolMode: "code",
    status: "running",
    running: true,
    createdAt: now,
    lastActiveAt: now,
    expiresAt: new Date(Date.now() + 1800_000).toISOString(),
    viewerPinned: false,
    takeoverActive: false,
    hasContext: true,
    streamActive: false,
    hdActive: false,
    viewport: { width: 1920, height: 1080 },
    pages: [{ index: 0, url: `https://example.com/${id}`, title: id }],
    activePageIndex: 0,
  };
}

async function startAutoLayoutServer(sessions, jpeg, { handle, messages, connects, reply } = {}) {
  let seq = 1;
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (handle && await handle(req, res, u)) return;
    if (u.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; worker-src 'self' blob:; img-src 'self' blob: data:; connect-src 'self' ws://${req.headers.host}`,
      });
      res.end(LIVE_HTML.replaceAll("__AGBR_CSP_NONCE__", nonce));
      return;
    }
    if (serveStaticAsset(u.pathname, res)) return;
    if (u.pathname === "/api/live/sessions") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ sessions, health: { ok: true, protocolVersion: 1 } }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/api/live/heartbeat") {
      for await (const _ of req) { /* drain */ }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, extended: [], expired: [] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  server.on("upgrade", (req, socket, head) => {
    const m = new URL(req.url, "http://127.0.0.1").pathname.match(/^\/api\/live\/stream\/([^/]+)$/);
    const s = m && sessions.find((x) => x.id === decodeURIComponent(m[1]));
    if (!s) {
      socket.destroy();
      return;
    }
    const ws = acceptWebSocket(req, socket, head);
    if (!ws) return;
    connects?.set(s.id, (connects.get(s.id) || 0) + 1);
    ws.sendJson({ type: "ready", pageIndex: 0, url: s.pages[0].url, pages: s.pages, viewport: s.viewport, viewerId: `v-${s.id}` });
    ws.onText((txt) => {
      const msg = JSON.parse(txt);
      messages?.push({ sid: s.id, msg });
      reply?.(msg, ws);
      if (msg.type !== "start" && msg.type !== "reconfigure") return;
      ws.sendRawFrame(encodeBinaryScreencastWsFrame({
        seq: seq++,
        flags: 0,
        codec: CODEC_JPEG,
        deviceWidth: s.viewport.width,
        deviceHeight: s.viewport.height,
        offsetTop: 0,
        pageScaleFactor: 1,
        sentAtMs: Date.now(),
        jpegBuf: jpeg,
      }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, port: server.address().port };
}

// What the user sees: every visible browser screen (canvas) and its box.
async function visibleScreens(page) {
  return page.evaluate(() =>
    [...document.querySelectorAll("canvas")]
      .map((c) => {
        const r = c.getBoundingClientRect();
        const sid = c.closest("[data-session-id]")?.getAttribute("data-session-id") || "focus";
        const style = getComputedStyle(c);
        return { sid, w: Math.round(r.width), h: Math.round(r.height), x: Math.round(r.x), y: Math.round(r.y), shown: style.display !== "none" && style.visibility !== "hidden" };
      })
      .filter((s) => s.shown && s.w > 40 && s.h > 40)
  );
}

async function waitForScreens(page, count, timeoutMs = 9000) {
  const deadline = Date.now() + timeoutMs;
  let last = [];
  while (Date.now() < deadline) {
    last = await visibleScreens(page);
    if (last.length === count) return last;
    await page.waitForTimeout(250);
  }
  return last;
}

test("Live View 2x2 Takeover keeps the toast clear of docks and the tab strip free of inset shadows", async () => {
  const sessions = ["a", "b", "c", "d"].map(id => makeAutoLayoutSession(id, "codex"));
  const browser = await chromium.launch();
  const jpeg = await makeRealTestImageBytes(browser, 960, 540, "#2563eb", "jpeg");
  const { server, port } = await startAutoLayoutServer(sessions, jpeg);
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await page.route("**/api/live/takeover/*", route => route.fulfill({ json: route.request().postDataJSON() }));
    await page.goto(`http://127.0.0.1:${port}/`);
    assert.equal((await waitForScreens(page, 4)).length, 4);
    const tile = page.locator("#grid-stage > .tile").nth(2);
    const toggle = tile.locator(".btn-takeover");
    const issues = [];
    for (const [width, height, action] of [
      [1440, 900], [1280, 800], [1920, 1080], [1024, 768, "#theme-btn"],
      [820, 720], [1280, 800, "#journal-btn"], [1440, 900, "#inspect-btn"],
      [1024, 768, "#journal-btn"],
    ]) {
      await page.setViewportSize({ width, height });
      if (action) await page.click(action);
      await tile.hover();
      await tile.locator(".tile-dock").hover();
      await toggle.click();
      await page.mouse.move(5, 5);
      await page.waitForSelector("#stage-header-row.is-takeover");
      await tile.locator('.btn-takeover[aria-pressed="true"]').waitFor();
      await page.waitForTimeout(200);
      const result = await page.evaluate(() => {
        const row = document.getElementById("stage-header-row");
        const toast = document.querySelector(".toast.show").getBoundingClientRect();
        const docks = [...document.querySelectorAll(".tile-dock")].filter(dock =>
          dock.offsetWidth && Number(getComputedStyle(dock).opacity) > 0);
        const overlap = docks.some(dock => {
          const box = dock.getBoundingClientRect();
          return toast.left < box.right && toast.right > box.left && toast.top < box.bottom && toast.bottom > box.top;
        });
        return {
          overlap, shadow: getComputedStyle(row).boxShadow, theme: document.documentElement.dataset.theme,
          visible: docks.length > 0 && toast.width > 0 && toast.top >= 0 && toast.bottom <= innerHeight,
          centered: Math.abs(toast.left + toast.width / 2 - innerWidth / 2) < 1,
        };
      });
      if (result.overlap || result.shadow !== "none" || !result.visible || !result.centered) issues.push({ width, action, ...result });
      await tile.locator(".tile-dock").hover();
      await toggle.click();
      await page.waitForSelector("#stage-header-row.is-takeover", { state: "hidden" });
    }
    assert.deepEqual(issues, []);
  } finally {
    await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
});

test("Live View auto layout follows the number of live browsers like a video call; a hand-picked layout wins", async () => {
  const sessions = [makeAutoLayoutSession("sess-a", "claude-code")];
  const browser = await chromium.launch();
  const jpeg = await makeRealTestImageBytes(browser, 960, 540, "#2563eb", "jpeg");
  const { server, port } = await startAutoLayoutServer(sessions, jpeg);
  try {
    const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });

    const one = await waitForScreens(page, 1);
    assert.equal(one.length, 1, `1 live browser must show 1 screen, got ${JSON.stringify(one)}`);
    const soloWidth = one[0].w;

    // A second agent opens a browser: both appear as equal tiles side by side, without any click.
    sessions.push({ ...makeAutoLayoutSession("sess-b", "codex"), takeoverWaitActive: true });
    const two = await waitForScreens(page, 2);
    assert.equal(two.length, 2, `2 live browsers must show 2 screens, got ${JSON.stringify(two)}`);
    assert.ok(Math.abs(two[0].w - two[1].w) <= 4, `2 screens must be equal size, got ${JSON.stringify(two)}`);
    assert.ok(Math.abs(two[0].y - two[1].y) <= 4, `2 screens must sit side by side, got ${JSON.stringify(two)}`);
    assert.ok(two[0].w < soloWidth, "each tile must be smaller than the solo screen");

    // Third and fourth agents: every live browser keeps an equal tile.
    sessions.push(makeAutoLayoutSession("sess-c", "cursor"), makeAutoLayoutSession("sess-d", "antigravity"));
    const four = await waitForScreens(page, 4);
    const geometry = await page.evaluate(() => {
      const box = selector => document.querySelector(selector).getBoundingClientRect();
      return [
        box(".topbar").height, box("#sidebar").width, Math.round(box(".session-row").height),
        box(".tile .browser-title").height, box(".footer").height,
        Math.round(box(".tile + .tile").left - box(".tile").right),
      ];
    });
    assert.deepEqual(geometry, [60, 244, 64, 44, 0, 18], "Approved A workspace dimensions at 1600×900");
    for (const [width, expected] of [[1366, [13, 146, 217, 64, 295, 80, 501, 326]], [1024, [9, 146, 201, 64, 235, 149, 381, 258]]]) {
      await page.setViewportSize({ width, height: 768 });
      await page.waitForFunction(target => {
        const values = [".session-row", ".tile"].flatMap(selector => {
          const { x, y, width, height } = document.querySelector(selector).getBoundingClientRect();
          return [x, y, width, height];
        });
        return values.every((value, i) => Math.abs(value - target[i]) < 1);
      }, expected, { timeout: 3000 });
    }
    await page.setViewportSize({ width: 1600, height: 900 });
    const request = page.locator('.session-row[data-session-id="sess-b"] .state-label');
    assert.equal(await request.textContent(), "Needs input");
    assert.ok(await request.isVisible(), "Takeover requests must stay visible after the toast closes");
    assert.ok(await request.evaluate(el => el.scrollWidth <= el.clientWidth), "Needs input must fit in the sidebar");
    assert.equal(four.length, 4, `4 live browsers must show 4 screens, got ${JSON.stringify(four)}`);
    const widths = four.map((s) => s.w);
    assert.ok(Math.max(...widths) - Math.min(...widths) <= 4, `4 screens must be equal size, got ${JSON.stringify(four)}`);

    const order = selector => page.locator(selector).evaluateAll(nodes => nodes.map(node => node.dataset.sessionId));
    const tiles = "#grid-stage > .tile";
    const rows = "#session-list .session-row";
    const original = await order(tiles);
    const swapped = [original[3], original[1], original[2], original[0]];
    assert.equal(await page.locator(".tile .browser-title .copy-url").count(), 4);
    assert.equal(await page.locator(".session-row .stream-stats").count(), 4);
    await page.locator(rows).first().dragTo(page.locator(rows).last());
    assert.deepEqual(await order(tiles), swapped);
    assert.deepEqual(await order(rows), swapped);
    await page.locator(tiles).first().locator(".browser-title").dragTo(page.locator(tiles).last());
    assert.deepEqual(await order(tiles), original);
    assert.deepEqual(await order(rows), original);
    const first = page.locator(tiles).first();
    await first.locator(".session-tools").click();
    await page.waitForSelector("#session-tools[open]");
    await page.mouse.click(5, 5);
    assert.equal(await page.locator("#session-tools").isVisible(), false);
    await first.hover();
    const dock = first.locator(".tile-dock");
    assert.ok((await dock.boundingBox()).width <= 48);
    await dock.hover();
    await page.waitForFunction(() => document.querySelector(".tile .tile-dock").offsetWidth > 80);
    await page.mouse.move(5, 5);

    // Agents close their browsers: the layout shrinks back to one full screen.
    sessions.splice(1, 3);
    const back = await waitForScreens(page, 1);
    assert.equal(back.length, 1, `back to 1 live browser must show 1 screen, got ${JSON.stringify(back)}`);
    assert.ok(back[0].w >= soloWidth - 4, `the last browser must fill the stage again, got ${back[0].w} vs ${soloWidth}`);

    // A quick manual switch wins on this page: Focus stays on one screen while another agent joins...
    sessions.push(makeAutoLayoutSession("sess-e", "codex"));
    await waitForScreens(page, 2);
    await page.keyboard.press("Alt+1");
    await page.waitForTimeout(3500); // at least one more session poll
    const manual = await visibleScreens(page);
    assert.equal(manual.length, 1, `manual Focus must not be overridden by auto layout, got ${JSON.stringify(manual)}`);
    // ...and the layout button must not claim Auto is still on.
    await page.keyboard.press("Alt+2");
    assert.notEqual((await page.locator("#layout-popover-btn .pop-focus-label").textContent()).trim(), "Auto", "Auto must not look active after leaving auto layout");
    // A quick switch is not remembered: reopening Live View follows the live browsers again.
    await page.reload({ waitUntil: "domcontentloaded" });
    const reopened = await waitForScreens(page, 2);
    assert.equal(reopened.length, 2, `a quick Focus/Grid switch must not disable auto layout for later opens, got ${JSON.stringify(reopened)}`);

    // An explicit layout pick is remembered across opens: 2x2 stays put when another agent joins.
    await chooseLayout(page, "2x2");
    await page.reload({ waitUntil: "domcontentloaded" });
    await waitForScreens(page, 2);
    sessions.push(makeAutoLayoutSession("sess-f", "cursor"));
    await page.waitForTimeout(3500);
    const kept = await visibleScreens(page);
    assert.ok(kept.length < 3, `an explicit 2x2 pick must not be overridden by auto layout, got ${JSON.stringify(kept)}`);
    // Picking Auto turns it back on.
    await page.keyboard.press("Alt+2");
    await chooseLayout(page, "auto");
    const resumed = await waitForScreens(page, 3);
    assert.equal(resumed.length, 3, `picking Auto must resume following live browsers, got ${JSON.stringify(resumed)}`);
    const stage = await page.locator("#grid-stage").boundingBox();
    const last = await page.locator("#grid-stage > .tile").last().boundingBox();
    assert.ok(Math.abs(last.x + last.width / 2 - stage.x - stage.width / 2) < 1, "Auto centers the incomplete last row");
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Live View marks each session with the logo of its agent, not with its place in the list", async () => {
  // MCP clientInfo names, in the spelling the clients send, plus unknown and missing ones.
  const expected = [
    ["claude-code", "Claude Code"],
    ["codex-mcp-client", "Codex"],
    ["claude-ai", "Claude"],
    ["cursor-vscode", "Cursor"],
    ["Visual Studio Code", "VS Code"],
    ["antigravity-client", "Antigravity"],
    ["opencode", "OpenCode"],
    ["Zed", "Zed"],
    ["authorized-bot", "authorized-bot"],
    ["unknown", "Unknown agent"],
    ["Claude-Code", "Claude Code"],
    ["openclaude", "OpenClaude"],
    ["github-copilot-developer", "GitHub Copilot"],
  ];
  // The table in live.html and the bundled files must not drift apart.
  const listed = [...new Set([...LIVE_HTML.matchAll(/"([a-z0-9-]+\.(?:png|svg))"/g)].map((m) => m[1]))].sort();
  assert.deepEqual(listed, fs.readdirSync(AGENT_LOGO_DIR).sort());
  const sessions = expected.map(([name], i) => makeAutoLayoutSession(`sess-${i}`, name));
  const browser = await launchTestChromium();
  const jpeg = await makeRealTestImageBytes(browser, 960, 540, "#2563eb", "jpeg");
  const { server, port } = await startAutoLayoutServer(sessions, jpeg);
  try {
    const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
    await page.waitForFunction((n) => document.querySelectorAll(".session-row .agent-mark").length === n, expected.length);
    const readMarks = () => page.evaluate(() => Object.fromEntries([...document.querySelectorAll(".session-row")].map((row) => {
      const mark = row.querySelector(".agent-mark");
      return [row.dataset.sessionId, { label: mark.title, logo: mark.innerHTML }];
    })));
    const marks = await readMarks();
    assert.deepEqual(expected.map((_, i) => marks[`sess-${i}`].label), expected.map(([, label]) => label));
    assert.deepEqual(marks["sess-10"], marks["sess-0"], "two sessions of one agent share its logo");
    assert.equal(marks["sess-8"].logo, marks["sess-9"].logo, "unknown agents share the neutral mark");
    const files = expected.map((_, i) => /[a-z0-9-]+\.(?:png|svg)/.exec(marks[`sess-${i}`].logo)?.[0]);
    assert.deepEqual(files, [
      "claude.svg", "codex.svg", "claude.svg", "cursor.png", "vscode.svg", "antigravity.png", "opencode.svg", "zed.svg",
      undefined, undefined, "claude.svg", "openclaude.png", "copilot.svg",
    ]);
    await page.waitForFunction(() => [...document.querySelectorAll(".agent-mark img")].every((img) => img.complete && img.naturalWidth > 0));

    const titled = await page.locator(".tile").evaluateAll((tiles) => tiles.map((tile) => [
      tile.dataset.sessionId, tile.querySelector(".browser-title .agent-mark").innerHTML,
    ]));
    assert.ok(titled.length > 0);
    for (const [id, logo] of titled) assert.equal(logo, marks[id].logo, `title bar and sidebar agree for ${id}`);

    // The first session closes: the others move up and keep their logo.
    sessions.shift();
    await page.waitForFunction(() => !document.querySelector('.session-row[data-session-id="sess-0"]'), null, { timeout: 9000 });
    const { "sess-0": _closed, ...kept } = marks;
    assert.deepEqual(await readMarks(), kept);
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Live View auto-reattaches to replacement session by sessionName across tunnel reconnect and dead hash", async () => {
  const sOther = makeAutoLayoutSession("sess-other", "other-agent");
  sOther.sessionName = "other-agent";
  const sWatched = makeAutoLayoutSession("sess-old-1", "antigravity");
  sWatched.sessionName = "milestone-qa";
  const sessions = [sOther, sWatched];

  const browser = await chromium.launch();
  const jpeg = await makeRealTestImageBytes(browser, 960, 540, "#059669", "jpeg");
  const { server, port } = await startAutoLayoutServer(sessions, jpeg);
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    // 1. Open with #session=sess-old-1&name=milestone-qa and switch to Focus mode on milestone-qa.
    await page.goto(`http://127.0.0.1:${port}/#session=sess-old-1&name=milestone-qa`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('.session-row[data-session-id="sess-old-1"].focused', { timeout: 6000 });
    await page.keyboard.press("Alt+1");
    await page.waitForSelector('.session-row[data-session-id="sess-old-1"].focused', { timeout: 3000 });

    // 2. Simulate tunnel_closed: sess-old-1 vanishes while other-agent stays live.
    sessions.splice(1, 1);
    await page.waitForFunction(() => !document.querySelector('.session-row[data-session-id="sess-old-1"]'), { timeout: 6000 });

    // 3. Reconnect spawns replacement UUID sess-new-2 with the SAME sessionName ("milestone-qa").
    const sReplacement = makeAutoLayoutSession("sess-new-2", "antigravity");
    sReplacement.sessionName = "milestone-qa";
    sessions.push(sReplacement);

    // Live View MUST automatically re-attach focus to sess-new-2 and update location.hash!
    await page.waitForSelector('.session-row[data-session-id="sess-new-2"].focused', { timeout: 7000 });
    const updatedHash = await page.evaluate(() => location.hash);
    assert.match(updatedHash, /session=sess-new-2/, `expected hash updated to replacement session, got ${updatedHash}`);

    // 4. Opening a stale link (#session=dead-uuid&name=milestone-qa) directly must fall back to matching sessionName.
    await page.goto(`http://127.0.0.1:${port}/#session=dead-uuid&name=milestone-qa`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('.session-row[data-session-id="sess-new-2"].focused', { timeout: 6000 });
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

// --- Approved Live View: one layout entry, dock order, tile menu, compact sidebar, models, journal ---

const LONG_MODEL_ID = "vendor/model-name-with-a-very-long-identifier@2026-12-29:thinking-high-preview";

async function withApprovedLiveView(sessions, { viewport = { width: 1440, height: 900 }, handle, screens, colorScheme = "dark", reply } = {}, run) {
  const browser = await launchTestChromium();
  const messages = [];
  const connects = new Map();
  let server;
  try {
    const jpeg = await makeRealTestImageBytes(browser, 960, 540, "#2563eb", "jpeg");
    const started = await startAutoLayoutServer(sessions, jpeg, { handle, messages, connects, reply });
    server = started.server;
    const context = await browser.newContext({ viewport, colorScheme });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    await page.route("**/api/live/takeover/*", (route) => route.fulfill({ json: route.request().postDataJSON() }));
    await page.goto(`http://127.0.0.1:${started.port}/`, { waitUntil: "domcontentloaded" });
    const expected = screens ?? sessions.length;
    if (expected) assert.equal((await waitForScreens(page, expected)).length, expected);
    await run(page, { messages, connects });
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
    if (server) await new Promise((resolve) => server.close(resolve));
  }
}

async function eventually(check, label, timeoutMs = 6000) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > until) assert.fail(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

async function readJson(req) {
  let body = "";
  for await (const chunk of req) body += chunk;
  return body ? JSON.parse(body) : {};
}

function sendJsonBody(res, status, payload) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(payload));
}

test("Live View workspace_has_one_layout_entry: layouts live beside the title, the ⋯ menu keeps view settings only", async () => {
  const sessions = ["sess-a", "sess-b"].map((id) => makeAutoLayoutSession(id, "codex"));
  await withApprovedLiveView(sessions, {}, async (page) => {
    const title = await page.locator(".live-title").boundingBox();
    const layout = await page.locator("#layout-popover-btn").boundingBox();
    const more = await page.locator("#workspace-btn").boundingBox();
    assert.ok(layout.x >= title.x + title.width && layout.x - (title.x + title.width) < 40, "layout button sits next to Live View");
    assert.ok(more.x + more.width > 1440 - 40, "⋯ stays at the top right");

    await page.click("#workspace-btn");
    const menu = page.locator("#workspace-actions");
    assert.equal(await menu.locator("[data-grid], #mode-list-btn, #mode-grid-btn, #pin-all-btn").count(), 0, "no second layout group");
    for (const sel of ["#scale-fit-btn", "#scale-native-btn", "#vp-preset-select", "#ws-notify-btn", "#shortcuts-btn", "#hud-stream"]) {
      assert.equal(await menu.locator(sel).isVisible(), true, `${sel} in the ⋯ menu`);
    }
    for (const sel of ["#upload-file-btn", "#screenshot-png-btn", "#record-webm-btn", "#fullscreen-btn"]) {
      assert.equal(await page.locator(sel).isVisible(), false, `${sel} belongs to the tile, not the ⋯ menu`);
    }
    assert.match(await page.locator("#ws-target").textContent(), /sess-a/);
    assert.match(await page.locator("#vp-reason").textContent(), /Take control of sess-a/);
    await page.keyboard.press("Escape");

    await page.click("#layout-popover-btn");
    const pop = page.locator("#layout-popover");
    assert.deepEqual(
      await pop.locator("[data-layout-choice]").evaluateAll((nodes) => nodes.map((n) => n.dataset.layoutChoice)),
      ["focus", "spotlight", "2x2", "3x3", "auto"]);
    for (const sel of ["#lp-pin-all", "#lp-restore-hidden", "#lp-reset-order"]) assert.equal(await pop.locator(sel).count(), 1, sel);
    assert.equal(await pop.locator("#lp-toggle-notify, #lp-toggle-sidebar").count(), 0);
    await pop.locator('[data-layout-choice="focus"]').click();
    assert.equal((await waitForScreens(page, 1)).length, 1);
    await page.keyboard.press("Alt+2");
    assert.equal((await waitForScreens(page, 2)).length, 2, "Alt+2 still switches to Grid");
    await page.keyboard.press("Alt+1");
    assert.equal((await waitForScreens(page, 1)).length, 1, "Alt+1 still switches to Focus");
  });
});

const DOCK_ORDER = ["move", "upload", "hide", "hd", "takeover"];
const DOCK_CLASSES = [["dock-handle", "move"], ["dock-upload", "upload"], ["dock-btn-hide", "hide"], ["btn-hd", "hd"], ["btn-takeover", "takeover"]];

const dockButtons = (dock) => dock.evaluate((el, classes) => [...el.querySelectorAll("button")].filter((b) => b.offsetWidth).map((b) => ({
  name: classes.find(([cls]) => b.classList.contains(cls))?.[1] || "?",
  x: Math.round(b.getBoundingClientRect().x),
  disabled: b.disabled,
  lit: b.getAttribute("aria-pressed") === "true",
})), DOCK_CLASSES);

const focusedDockButton = (page) => page.evaluate((classes) =>
  classes.find(([cls]) => document.activeElement?.classList.contains(cls))?.[1] || document.activeElement?.tagName, DOCK_CLASSES);

async function assertDock(page, host, label) {
  const dock = host.locator(".tile-dock");
  await host.hover();
  await dock.hover();
  const buttons = await eventually(async () => {
    const seen = await dockButtons(dock);
    return seen.length === 5 ? seen : null;
  }, `${label}: five dock buttons`);
  assert.deepEqual(buttons.map((b) => b.name), DOCK_ORDER, `${label}: DOM order`);
  assert.deepEqual([...buttons].sort((a, b) => a.x - b.x).map((b) => b.name), DOCK_ORDER, `${label}: left to right`);
  assert.equal(buttons[1].disabled, true, `${label}: Upload is off without Takeover`);
  await dock.locator(".dock-handle").focus();
  const tabbed = [];
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press("Tab");
    tabbed.push(await focusedDockButton(page));
  }
  assert.deepEqual(tabbed, ["hide", "hd", "takeover"], `${label}: Tab follows the visual order`);
  await page.evaluate(() => document.activeElement.blur());

  await dock.hover();
  await dock.locator(".btn-takeover").click();
  await dock.locator('.btn-takeover[aria-pressed="true"]').waitFor();
  await dock.hover();
  const held = await eventually(async () => {
    const seen = await dockButtons(dock);
    return seen.length === 3 ? seen : null;
  }, `${label}: three dock buttons in Takeover`);
  assert.deepEqual([...held].sort((a, b) => a.x - b.x).map((b) => b.name), ["upload", "hd", "takeover"], `${label}: Release is rightmost`);
  assert.equal(held.find((b) => b.name === "upload").disabled, false, `${label}: Upload lights up in Takeover`);
  assert.equal(held.find((b) => b.name === "takeover").lit, true);
  await dock.locator(".btn-takeover").click();
  // The released dock collapses back to its handle, so the button is only attached.
  await dock.locator('.btn-takeover[aria-pressed="false"]').waitFor({ state: "attached" });
  await page.mouse.move(5, 5);
}

test("Live View dock_order_matches_keyboard: Move → Upload → Hide → HD → Takeover in Grid and Focus", async () => {
  const sessions = ["sess-a", "sess-b"].map((id) => makeAutoLayoutSession(id, "codex"));
  await withApprovedLiveView(sessions, {}, async (page) => {
    await assertDock(page, page.locator('#grid-stage .tile[data-session-id="sess-b"]'), "Grid");
    await page.keyboard.press("Alt+1");
    await waitForScreens(page, 1);
    await assertDock(page, page.locator("#focus-browser-window"), "Focus");
  });
});

test("Live View context_targets_clicked_session: the tile menu acts on the clicked browser only", async () => {
  const sessions = ["sess-a", "sess-b"].map((id) => makeAutoLayoutSession(id, "codex"));
  const closed = [];
  const handle = async (req, res, u) => {
    const close = u.pathname.match(/^\/api\/live\/close\/([^/]+)$/);
    if (!close) return false;
    await readJson(req);
    closed.push(close[1]);
    sendJsonBody(res, 200, { ok: true });
    return true;
  };
  await withApprovedLiveView(sessions, { handle }, async (page, { messages, connects }) => {
    const tileA = page.locator('#grid-stage .tile[data-session-id="sess-a"]');
    const tileB = page.locator('#grid-stage .tile[data-session-id="sess-b"]');
    const menu = page.locator("#session-tools");
    const order = () => page.locator("#grid-stage > .tile").evaluateAll((n) => n.map((x) => x.dataset.sessionId));
    const item = (action) => menu.locator(`[data-action="${action}"]`);
    const before = { order: await order(), a: connects.get("sess-a"), b: connects.get("sess-b") };

    await tileB.locator("canvas").click({ button: "right", position: { x: 60, y: 90 } });
    await menu.waitFor({ state: "visible" });
    assert.match(await menu.textContent(), /sess-b/);
    assert.deepEqual(
      await menu.locator('[role="menuitem"]').evaluateAll((n) => n.map((x) => x.dataset.action)),
      ["takeover", "journal", "copy-url", "spotlight", "expand", "hd", "png", "hide", "fullscreen", "record", "network", "storage", "end"]);
    const canvasBox = await tileB.locator("canvas").boundingBox();
    const menuBox = await menu.boundingBox();
    assert.ok(Math.abs(menuBox.x - (canvasBox.x + 60)) < 260, "menu opens beside the pointer");
    assert.ok(menuBox.x >= 0 && menuBox.y >= 0 && menuBox.x + menuBox.width <= 1440 && menuBox.y + menuBox.height <= 900);
    await item("png").click();
    await eventually(() => messages.some((m) => m.sid === "sess-b" && m.msg.type === "capturePng"), "capturePng on sess-b");
    assert.equal(messages.filter((m) => m.sid === "sess-a" && m.msg.type === "capturePng").length, 0);
    assert.equal(await menu.isVisible(), false);
    assert.deepEqual(await order(), before.order, "no layout change");
    assert.deepEqual([connects.get("sess-a"), connects.get("sess-b")], [before.a, before.b], "no reconnect");
    assert.equal(await page.locator('.session-row[data-session-id="sess-a"].focused').count(), 1, "sess-a stays selected");

    // Keyboard: Shift+F10 opens, arrows move, Esc restores focus; click outside closes.
    await tileB.focus();
    await page.keyboard.press("Shift+F10");
    await menu.waitFor({ state: "visible" });
    const current = () => page.evaluate(() => document.activeElement?.dataset?.action || "");
    assert.equal(await current(), "takeover");
    await page.keyboard.press("ArrowDown");
    assert.equal(await current(), "journal");
    await page.keyboard.press("ArrowUp");
    await page.keyboard.press("ArrowUp");
    assert.equal(await current(), "end", "arrows wrap");
    await page.keyboard.press("Escape");
    assert.equal(await menu.isVisible(), false);
    assert.equal(await page.evaluate(() => document.activeElement?.dataset?.sessionId), "sess-b", "focus returns to the tile");
    await tileB.locator(".session-tools").click();
    await menu.waitFor({ state: "visible" });
    await page.mouse.click(5, 5);
    assert.equal(await menu.isVisible(), false);

    // Native menus outside the tiles are untouched.
    assert.equal(await page.evaluate(() => {
      const ev = new MouseEvent("contextmenu", { bubbles: true, cancelable: true });
      document.getElementById("search-input").dispatchEvent(ev);
      return ev.defaultPrevented;
    }), false);

    // End session asks first.
    await tileB.locator(".session-tools").click();
    await item("end").click();
    await item("confirm-end").waitFor();
    assert.equal(closed.length, 0);
    await item("cancel-end").click();
    assert.equal(closed.length, 0);

    // A refused takeover keeps the tile and the rights as they were.
    await page.unroute("**/api/live/takeover/*");
    await page.route("**/api/live/takeover/*", (route) => route.fulfill({ status: 409, json: {} }));
    await tileB.locator("canvas").click({ button: "right", position: { x: 40, y: 60 } });
    await item("takeover").click();
    await page.waitForFunction(() => document.querySelector(".toast.show")?.textContent.includes("Takeover failed"));
    assert.equal(await page.locator('.btn-takeover[aria-pressed="true"]').count(), 0);
    assert.deepEqual(await order(), before.order);
    await page.unroute("**/api/live/takeover/*");
    await page.route("**/api/live/takeover/*", (route) => route.fulfill({ json: route.request().postDataJSON() }));

    // During Takeover right-click on the canvas goes to the remote page once.
    await tileA.hover();
    await tileA.locator(".tile-dock").hover();
    await tileA.locator(".btn-takeover").click();
    await tileA.locator('.btn-takeover[aria-pressed="true"]').waitFor();
    await page.waitForTimeout(300);
    const rightPresses = () => messages.filter((m) => m.sid === "sess-a" && m.msg.method === "Input.dispatchMouseEvent"
      && m.msg.params.type === "mousePressed" && m.msg.params.button === "right").length;
    await tileA.locator("canvas").click({ button: "right", position: { x: 80, y: 80 } });
    await eventually(() => rightPresses() === 1, "one remote right click");
    assert.equal(await menu.isVisible(), false);
    await tileA.locator(".browser-title").click({ button: "right", position: { x: 20, y: 10 } });
    await menu.waitFor({ state: "visible" });
    assert.match(await item("takeover").textContent(), /Release/);
    assert.equal(rightPresses(), 1);
    await page.keyboard.press("Escape");
    await tileB.locator("canvas").click({ button: "right", position: { x: 40, y: 60 } });
    await menu.waitFor({ state: "visible" });
    for (const action of ["takeover", "journal", "expand", "png", "record", "network", "end"]) {
      assert.equal(await item(action).isDisabled(), true, `${action} is locked while sess-a is held`);
    }

    // The menu closes when its session goes away.
    sessions.splice(1, 1);
    await menu.waitFor({ state: "hidden", timeout: 8000 });
  });
});

test("Live View compact_session_rows_follow_theme: 64px rows, aligned text, only the list scrolls", async () => {
  const models = ["claude-sonnet-5-6", "gpt-5", LONG_MODEL_ID, null];
  const sessions = Array.from({ length: 11 }, (_, i) => {
    const s = makeAutoLayoutSession(`session-${i + 1}-with-a-long-name`, i % 2 ? "codex" : "claude-code");
    const modelId = models[i % 4];
    const model = { modelId, running: 0, state: modelId ? "last" : "none" };
    s.pages = [{ ...s.pages[0], tabId: `t-${i}`, model }];
    s.model = model;
    s.running = i % 2 === 0;
    return s;
  });
  for (const [width, height, sidebar] of [[1440, 900, 244], [1024, 768, 220]]) {
    await withApprovedLiveView(sessions, { viewport: { width, height }, screens: 0 }, async (page) => {
      await page.waitForFunction(() => document.querySelectorAll(".session-row").length === 11);
      const thumbs = [];
      for (const theme of ["dark", "light"]) {
        if (theme === "light") await page.evaluate(() => document.getElementById("theme-btn").click());
        assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme);
        await page.waitForTimeout(250);
        const rows = await page.evaluate(() => [...document.querySelectorAll(".session-row")].map((row) => {
          const left = (el) => {
            const node = document.createTreeWalker(el, NodeFilter.SHOW_TEXT).nextNode();
            const range = document.createRange();
            range.setStart(node, 0);
            range.setEnd(node, 1);
            return range.getBoundingClientRect().x;
          };
          const q = (sel) => row.querySelector(sel);
          const logo = q(".agent-mark").getBoundingClientRect();
          const dot = q(".srow-dot").getBoundingClientRect();
          const status = q(".state-label").getBoundingClientRect();
          return {
            h: row.getBoundingClientRect().height,
            lefts: [left(q(".srow-name")), left(q(".agent-model")), left(q(".state-label"))],
            logo: [logo.width, logo.height],
            dotToStatus: Math.abs(dot.y + dot.height / 2 - (status.y + status.height / 2)),
            dotToLogo: Math.abs(dot.x + dot.width / 2 - (logo.x + logo.width / 2)),
            overflow: row.scrollWidth > row.clientWidth + 1,
          };
        }));
        for (const row of rows) {
          assert.ok(Math.abs(row.h - 64) <= 0.5, `${width}/${theme}: row height ${row.h}`);
          assert.ok(Math.max(...row.lefts) - Math.min(...row.lefts) <= 1, `${width}/${theme}: text edges ${row.lefts}`);
          assert.deepEqual(row.logo, [18, 18]);
          assert.ok(row.dotToStatus <= 1 && row.dotToLogo <= 1, `${width}/${theme}: dot ${row.dotToStatus}/${row.dotToLogo}`);
          assert.equal(row.overflow, false);
        }
        const list = await page.evaluate(() => {
          const el = document.getElementById("session-list");
          const style = getComputedStyle(el);
          const bar = document.getElementById("sidebar");
          const items = el.querySelectorAll(".session-row");
          return {
            sidebar: bar.getBoundingClientRect().width, thin: style.scrollbarWidth, colors: style.scrollbarColor,
            overflowX: el.scrollWidth > el.clientWidth, sidebarScrolls: bar.scrollHeight > bar.clientHeight + 1,
            eightRows: items[7].getBoundingClientRect().bottom - items[0].getBoundingClientRect().top,
          };
        });
        assert.equal(list.sidebar, sidebar, "sidebar width is unchanged");
        assert.equal(list.thin, "thin");
        assert.match(list.colors, /rgba\(0, 0, 0, 0\)$/, "transparent track");
        assert.equal(list.overflowX, false);
        assert.equal(list.sidebarScrolls, false);
        assert.ok(list.eightRows <= 560, `eight rows fit in 560px, needed ${list.eightRows}`);
        thumbs.push(list.colors);
      }
      assert.notEqual(thumbs[0], thumbs[1], "scrollbar thumb follows the theme");

      // Stats updates and a theme change keep the scroll position and the focused row.
      await page.locator(".session-row").last().focus();
      const scrolled = await page.evaluate(() => {
        const el = document.getElementById("session-list");
        el.scrollTop = el.scrollHeight;
        document.getElementById("theme-btn").click();
        return el.scrollTop;
      });
      await page.waitForTimeout(3500);
      assert.deepEqual(await page.evaluate(() => ({
        top: document.getElementById("session-list").scrollTop,
        focused: document.activeElement?.dataset?.sessionId,
      })), { top: scrolled, focused: "session-11-with-a-long-name" });
      await page.keyboard.press("Enter");
      await page.waitForSelector('.session-row[data-session-id="session-11-with-a-long-name"].focused');
    });
  }
});

test("Live View follows the system theme until a theme is picked", async () => {
  const sessions = [makeAutoLayoutSession("sess-a", "codex")];
  await withApprovedLiveView(sessions, { colorScheme: "light" }, async (page) => {
    const theme = () => page.evaluate(() => document.documentElement.dataset.theme);
    assert.equal(await theme(), "light");
    await page.emulateMedia({ colorScheme: "dark" });
    await eventually(async () => (await theme()) === "dark", "system dark");
    await page.evaluate(() => document.getElementById("theme-btn").click());
    assert.equal(await theme(), "light");
    await page.emulateMedia({ colorScheme: "light" });
    await page.emulateMedia({ colorScheme: "dark" });
    await page.waitForTimeout(150);
    assert.equal(await theme(), "light", "an explicit pick wins over the system");
  });
});

test("Live View model_is_shown_per_tab: declared, last, unknown and human control", async () => {
  const running = { modelId: "claude-sonnet-5-6", running: 1, state: "running" };
  const sessionA = makeAutoLayoutSession("sess-a", "claude-code");
  sessionA.pages = [
    { index: 0, tabId: "t-1", url: "https://example.com/packages", title: "Packages", model: running },
    { index: 1, tabId: "t-2", url: "https://example.com/docs", title: "Docs", model: { modelId: null, running: 0, state: "none" } },
  ];
  const sessionB = makeAutoLayoutSession("sess-b", "codex");
  sessionB.pages = [{ index: 0, tabId: "t-9", url: "https://example.com/inbox", title: "Inbox", model: { modelId: LONG_MODEL_ID, running: 0, state: "last" } }];
  await withApprovedLiveView([sessionA, sessionB], {}, async (page) => {
    const row = (id) => page.locator(`.session-row[data-session-id="${id}"]`);
    const model = (id) => row(id).locator(".agent-model");
    await eventually(async () => (await model("sess-a").textContent()) === "claude-sonnet-5-6", "running model");
    assert.equal(await model("sess-b").textContent(), `Last · ${LONG_MODEL_ID}`);
    assert.equal(await model("sess-b").getAttribute("title"), `Last · ${LONG_MODEL_ID}`);
    assert.ok((await row("sess-b").getAttribute("aria-label")).includes(LONG_MODEL_ID));
    assert.equal(await row("sess-b").evaluate((el) => el.scrollWidth <= el.clientWidth + 1), true);

    await page.keyboard.press("Alt+1");
    await waitForScreens(page, 1);
    assert.deepEqual(await page.locator(".tab-btn .tab-model").allTextContents(), ["claude-sonnet-5-6", "Unknown model"]);
    assert.equal(await page.locator(".tab-btn .tab-model").nth(1).evaluate((el) => el.scrollWidth <= el.clientWidth), true, "Unknown model is shown whole");
    assert.ok((await page.locator(".tab-btn").first().getAttribute("aria-label")).includes("claude-sonnet-5-6"));

    running.state = "last";
    running.running = 0;
    await eventually(async () => (await model("sess-a").textContent()) === "Last · claude-sonnet-5-6", "last model", 8000);

    await page.locator("#takeover-btn").locator("..").hover();
    await page.locator("#takeover-btn").click();
    await eventually(async () => (await row("sess-a").locator(".state-label").textContent()) === "You", "You");
    assert.equal(await model("sess-a").textContent(), "Last · claude-sonnet-5-6");
    assert.equal(await model("sess-b").textContent(), `Last · ${LONG_MODEL_ID}`, "another session keeps its own model");
  });
});

function journalFixture() {
  const at = (s) => `2026-12-29T10:24:${String(s % 60).padStart(2, "0")}.000Z`;
  const entry = (seq, action, extra = {}) => ({ seq, at: at(seq), tabId: "t-1", contextGeneration: 1, action, state: "done", verified: false, ...extra });
  const field = (key, formKey, formName) => ({ field: { key, formKey, ...(formName ? { formName } : {}) } });
  return [
    entry(1, "goto", { url: "https://example.com/packages" }),
    entry(2, "fill", { label: "Search", value: "nodejs-search", ...field("s", "") }),
    entry(3, "click", { label: "Create watchlist", menuPath: ["Packages", "Tools", "Actions"] }),
    entry(4, "fill", { label: "Package", value: "left-pad-package", ...field("p", "w", "Watchlist") }),
    entry(5, "fill", { label: "List name", value: "Dev tools list", ...field("n", "w", "Watchlist") }),
    entry(6, "fill", { label: "List name", value: "Ghi chú tiếng Việt\ndòng hai", previousValue: "Dev tools list", ...field("n", "w", "Watchlist") }),
    entry(7, "fill", { label: "API key", withheld: "sensitive", ...field("k", "w", "Watchlist") }),
    entry(8, "click", { label: "Save watchlist", state: "unknown" }),
    entry(9, "script"),
  ];
}

const maskEntry = ({ value, previousValue, ...rest }) => (value === undefined && previousValue === undefined ? rest : { ...rest, masked: true });

// A stand-in for the server's journal routes. `owners` holds approved tickets.
function journalServer(journals) {
  const owners = new Set();
  const calls = [];
  const handle = async (req, res, u) => {
    const match = u.pathname.match(/^\/api\/live\/(journal|journal-access)\/([^/]+)$/);
    if (!match || req.method !== "POST") return false;
    const body = await readJson(req);
    const sid = decodeURIComponent(match[2]);
    calls.push({ route: match[1], sid, body, url: req.url });
    const journal = journals[sid] || { entries: [] };
    if (match[1] === "journal-access") {
      sendJsonBody(res, 200, body.action === "request"
        ? { code: "ABCD-2345", ticket: `ticket-${sid}`, expiresAt: new Date(Date.now() + 120_000).toISOString() }
        : { ok: true });
      return true;
    }
    if (journal.delay) await new Promise((resolve) => setTimeout(resolve, journal.delay));
    if (journal.status) {
      sendJsonBody(res, journal.status, { code: "NOPE" });
      return true;
    }
    const access = owners.has(body.ticket) ? "owner" : "viewer";
    const older = journal.entries.filter((e) => !body.cursor || e.seq < body.cursor);
    const slice = older.slice(-50);
    sendJsonBody(res, 200, {
      access, entries: access === "owner" ? slice : slice.map(maskEntry),
      nextCursor: older.length > slice.length ? slice[0].seq : null,
      version: journal.version || 1, lost: journal.lost || null,
    });
    return true;
  };
  return { handle, owners, calls };
}

function journalSession(id) {
  const s = makeAutoLayoutSession(id, "claude-code");
  s.pages = [{ ...s.pages[0], tabId: "t-1", model: { modelId: "claude-sonnet-5-6", running: 0, state: "last" } }];
  s.journalVersion = 1;
  return s;
}

test("Live View journal_actions_and_fields: readable steps, fields, masked values and owner unlock", async () => {
  const sessions = [journalSession("sess-a")];
  const api = journalServer({ "sess-a": { entries: journalFixture() } });
  await withApprovedLiveView(sessions, { handle: api.handle }, async (page) => {
    await page.click("#journal-btn");
    const journal = page.locator("#journal");
    const entries = page.locator("#journal-entries .jr-entry");
    await entries.first().waitFor();
    assert.equal(await journal.locator('[data-jtab="actions"]').getAttribute("aria-selected"), "true");
    assert.deepEqual(await journal.locator("#journal-entries .jr-num").allTextContents(), ["1", "2", "3", "4", "5", "6"]);
    assert.equal(await page.locator("#journal-new").isVisible(), false, "no new-steps button while the latest step is in view");
    let texts = await entries.allTextContents();
    assert.match(texts[0], /Open page.*example\.com\/packages/s);
    assert.match(texts[1], /Search/);
    assert.match(texts[2], /Create watchlist.*Packages › Tools › Actions/s);
    assert.match(texts[3], /Watchlist.*3 fields · 1 edit · 1 redacted/s);
    assert.match(texts[4], /Save watchlist.*Unknown result/s);
    assert.match(texts[5], /Run JavaScript.*No page action details/s);
    assert.match(await page.locator("#journal-model").textContent(), /Last · claude-sonnet-5-6/);
    assert.match(await page.locator("#journal-note").textContent(), /Values hidden/);
    await journal.locator(".jr-entry details > summary").click();
    for (const secret of ["nodejs-search", "left-pad-package", "Dev tools list", "tiếng Việt"]) {
      assert.equal((await journal.textContent()).includes(secret), false, `viewer must not see ${secret}`);
    }
    assert.match(await journal.textContent(), /Hidden/);
    assert.match(await journal.textContent(), /Redacted at source/);

    await page.click("#journal-unlock");
    await page.locator("#journal-code").waitFor();
    assert.match(await page.locator("#journal-code").textContent(), /agbr journal approve ABCD-2345/);
    assert.equal(await page.locator("#journal-unlock").isVisible(), false, "Show values waits while a code is pending");
    api.owners.add("ticket-sess-a");
    await eventually(async () => (await journal.textContent()).includes("nodejs-search"), "owner values", 8000);
    assert.match(await page.locator("#journal-note").textContent(), /Only in this session.*deleted automatically/i);
    assert.equal(await journal.locator(".jr-entry details").getAttribute("open"), "", "the open group stays open");
    texts = await entries.allTextContents();
    assert.match(texts[3], /Ghi chú tiếng Việt\ndòng hai.*Previously: Dev tools list/s);
    assert.equal(api.calls.some((c) => c.url.includes("ticket-")), false, "the ticket never travels in a URL");

    await journal.locator('[data-jtab="fields"]').click();
    const fields = await page.locator("#journal-entries").textContent();
    assert.match(fields, /Search.*nodejs-search/s);
    assert.match(fields, /Package.*left-pad-package/s);
    assert.match(fields, /API key.*Redacted at source/s);
    assert.match(fields, /Edit history · List name/);
    await journal.locator('[data-jtab="technical"]').click();
    assert.equal(await page.locator("#insp-timeline-list").isVisible(), true);
    assert.equal(await page.locator("#journal-entries").isVisible(), false);

    await page.click("#close-journal-btn");
    assert.equal(await journal.isVisible(), false);
    assert.equal((await page.locator("#journal-entries").textContent()).trim(), "");
    const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
    for (const secret of ["nodejs-search", "Dev tools list", "ticket-sess-a"]) assert.equal(stored.includes(secret), false);
  });
});

test("Live View journal_rejects_late_page: session switches, paging, scroll position and states", async () => {
  const many = Array.from({ length: 201 }, (_, i) => ({
    seq: i + 1, at: "2026-12-29T10:00:00.000Z", tabId: "t-1", contextGeneration: 1,
    action: "click", state: "done", verified: false, label: `B step ${i + 1}`,
  }));
  const journals = {
    "sess-a": { delay: 1500, entries: [{ seq: 1, at: "2026-12-29T10:00:00.000Z", tabId: "t-1", action: "click", state: "done", label: "A late step" }] },
    "sess-b": { entries: many },
  };
  const sessions = [journalSession("sess-a"), journalSession("sess-b")];
  const api = journalServer(journals);
  await withApprovedLiveView(sessions, { handle: api.handle }, async (page) => {
    await page.click("#journal-btn");
    await eventually(() => api.calls.some((c) => c.sid === "sess-a"), "request for sess-a");
    await page.locator('.session-row[data-session-id="sess-b"]').click();
    const list = page.locator("#journal-entries");
    await eventually(async () => (await list.textContent()).includes("B step 201"), "sess-b page");
    await page.waitForTimeout(1800);
    assert.equal((await list.textContent()).includes("A late step"), false, "late response for another session is dropped");
    assert.equal(await list.locator(".jr-entry").count(), 50);

    // Scrolled up: keep the position and flag new steps instead of jumping.
    await list.evaluate((el) => { el.scrollTop = 0; });
    await page.click("#journal-older");
    await eventually(async () => (await list.locator(".jr-entry").count()) === 100, "older page");
    assert.equal(api.calls.at(-1).body.cursor, 152);
    const anchored = await list.evaluate((el) => {
      el.scrollTop = 200;
      return el.scrollTop;
    });
    journals["sess-b"].entries = [...many, { ...many[0], seq: 202, label: "B step 202" }];
    journals["sess-b"].version = 2;
    sessions[1].journalVersion = 2;
    await page.locator("#journal-new").waitFor({ state: "visible", timeout: 8000 });
    assert.equal(await list.evaluate((el) => el.scrollTop), anchored);
    await page.click("#journal-new");
    assert.equal(await list.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight < 2), true);

    const state = async (patch, version, pattern) => {
      Object.assign(journals["sess-b"], { status: 0, lost: null }, patch);
      journals["sess-b"].version = version;
      sessions[1].journalVersion = version;
      await eventually(async () => pattern.test(await page.locator("#journal").textContent()), String(pattern), 9000);
    };
    await state({ lost: { count: 3, throughSeq: 3 } }, 3, /3 earlier steps were dropped/);
    await state({ status: 500 }, 4, /Disconnected/);
    assert.equal((await list.textContent()).includes("B step"), false, "a lost connection clears the copy");
    await state({ status: 403 }, 5, /no longer have access/);
    await state({ status: 0, entries: [] }, 6, /No agent actions recorded yet/);
  });
});

test("Live View toolbar_memory_refusal_is_shown: a navigation refused for memory raises a toast, other errors stay silent", async () => {
  const refusal = "Container memory would exceed the admission ceiling (75%); navigation rejected";
  let error = { code: "memory_limit_reached", message: refusal };
  const reply = (msg, ws) => {
    if (msg.type !== "cdp" || msg.id === null || msg.id === undefined) return;
    const history = msg.method === "Page.getNavigationHistory";
    ws.sendJson({
      type: "cdpResult",
      id: msg.id,
      result: history ? { currentIndex: 1, entries: [{ id: 1 }, { id: 2 }, { id: 3 }] } : null,
      error: history ? null : error,
    });
  };
  await withApprovedLiveView([makeAutoLayoutSession("a", "codex")], { reply }, async (page, { messages }) => {
    await page.locator("#takeover-btn").locator("..").hover();
    await page.click("#takeover-btn");
    await page.waitForSelector("#reload-btn:enabled");
    const toast = page.locator(".toast");
    const clearToast = () => toast.evaluate((el) => { el.textContent = ""; });
    const actions = [
      ["Page.reload", () => page.click("#reload-btn")],
      ["Page.navigateToHistoryEntry", () => page.click("#back-btn")],
      ["Page.navigateToHistoryEntry", () => page.click("#forward-btn")],
      ["Page.navigate", async () => {
        await page.fill("#url-input", "https://example.test/next");
        await page.press("#url-input", "Enter");
      }],
    ];
    for (const [method, act] of actions) {
      await clearToast();
      await act();
      await eventually(async () => (await toast.textContent()) === refusal, `${method} refusal toast`, 3000);
    }

    error = { code: "human_takeover_active", message: "Take control before dispatching input" };
    await clearToast();
    await page.click("#reload-btn");
    await eventually(() => messages.filter(({ msg }) => msg.method === "Page.reload").length === 2, "second reload");
    await page.waitForTimeout(200);
    assert.equal(await toast.textContent(), "");
  });
});
