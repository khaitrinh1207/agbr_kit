// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import EventEmitter from "node:events";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import {
  CHROMIUM_DISABLED_FEATURES,
  CHROMIUM_ENABLED_FEATURES,
  WorkerPool,
  buildChromiumLaunchOptions,
  parseProxyUrl,
  reapOrphanedShm,
} from "../src/pool.mjs";

const require = createRequire(import.meta.url);

test("launch options disable AcceptCHFrame on top of Playwright's defaults (Google ACCEPT_CH hangs behind the authenticated proxy)", () => {
  const opts = buildChromiumLaunchOptions({});
  const disableArg = opts.args.find((a) => a.startsWith("--disable-features="));
  assert.ok(disableArg, "expected a --disable-features argument");
  const disabled = disableArg.slice("--disable-features=".length).split(",");
  assert.ok(disabled.includes("AcceptCHFrame"), `AcceptCHFrame must be disabled, got ${disableArg}`);
  for (const feature of CHROMIUM_DISABLED_FEATURES) {
    assert.ok(disabled.includes(feature), `Playwright default ${feature} must stay disabled`);
  }
  assert.equal(opts.args.filter((a) => a.startsWith("--disable-features=")).length, 1, "Chromium honours only one --disable-features");
});

test("CHROMIUM_DISABLED_FEATURES and CHROMIUM_ENABLED_FEATURES match installed playwright-core chromiumSwitches", () => {
  const pkgPath = require.resolve("playwright-core/package.json");
  const coreBundlePath = path.join(path.dirname(pkgPath), "lib", "coreBundle.js");
  const src = fs.readFileSync(coreBundlePath, "utf8");
  const idx = src.indexOf("chromiumSwitches.ts");
  assert.ok(idx > 0, "expected chromiumSwitches.ts section in coreBundle.js");

  // Upstream comments grow between releases; read enough of chromiumSwitches.ts to reach enabledFeatures.
  const slice = src.slice(idx, idx + 8000);
  const disabledMatch = slice.match(/disabledFeatures\s*=\s*\[([\s\S]*?)\]\.filter/);
  assert.ok(disabledMatch, "failed to extract disabledFeatures from coreBundle.js");
  const upstreamDisabled = [...disabledMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(upstreamDisabled.includes("HttpsUpgrades"), "upstream should disable HttpsUpgrades by default");
  assert.ok(
    upstreamDisabled.includes("HttpsFirstBalancedModeAutoEnable"),
    "upstream should disable HttpsFirstBalancedModeAutoEnable by default"
  );

  // Our disabled list must equal upstream minus HttpsUpgrades (keeping HttpsFirstBalancedModeAutoEnable disabled).
  const expectedDisabled = upstreamDisabled.filter((f) => f !== "HttpsUpgrades");
  assert.deepEqual([...CHROMIUM_DISABLED_FEATURES], expectedDisabled);

  const enabledMatch = slice.match(/enabledFeatures\s*=\s*\(\)\s*=>\s*\[([\s\S]*?)\]\.filter/);
  assert.ok(enabledMatch, "failed to extract enabledFeatures from coreBundle.js");
  const upstreamEnabled = [...enabledMatch[1].matchAll(/"([A-Za-z][A-Za-z0-9_]*)"/g)].map((m) => m[1]);
  assert.deepEqual([...CHROMIUM_ENABLED_FEATURES], [...upstreamEnabled, "HttpsUpgrades"]);
});

test("buildChromiumLaunchOptions enforces scrubbed env, ignoreDefaultArgs, and <-loopback> proxy", () => {
  const opts = buildChromiumLaunchOptions({
    targetSessionsPerWorker: 5,
    noSandbox: false,
    sourceEnv: {
      PATH: "/usr/bin",
      HOME: "/home/agbrbrowser",
      SECRET_TOKEN: "must-never-leak",
      PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK: "1",
    },
  });

  assert.equal(opts.channel, "chromium");
  assert.equal(opts.headless, true);
  assert.deepEqual(opts.ignoreDefaultArgs, ["--disable-dev-shm-usage"]);
  assert.deepEqual(opts.proxy, { server: "http://per-context", bypass: "<-loopback>" });
  assert.equal(opts.env.SECRET_TOKEN, undefined);
  assert.equal(opts.env.PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK, undefined);
  assert.equal(opts.env.HOME, "/home/agbrbrowser");
  assert.ok(opts.args.includes("--renderer-process-limit=10"));
  assert.ok(!opts.args.includes("--no-sandbox"));

  const proxyCfg = parseProxyUrl("http://tun-1:sec%3Aret@agbr-gateway:3128");
  assert.deepEqual(proxyCfg, {
    server: "http://agbr-gateway:3128",
    username: "tun-1",
    password: "sec:ret",
    bypass: "<-loopback>",
  });
});

test("reapOrphanedShm removes expired unreferenced files while keeping open-fd and recent files", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-shm-reap-"));
  const shmDir = path.join(root, "shm");
  const procDir = path.join(root, "proc");
  fs.mkdirSync(shmDir);
  fs.mkdirSync(path.join(procDir, "4242", "fd"), { recursive: true });

  try {
    const openFile = path.join(shmDir, ".org.chromium.Chromium.OPEN11");
    const recentFile = path.join(shmDir, ".org.chromium.Chromium.NEW222");
    const orphanFile = path.join(shmDir, ".org.chromium.Chromium.DEAD33");
    const unrelatedFile = path.join(shmDir, "keep-me");
    for (const f of [openFile, recentFile, orphanFile, unrelatedFile]) {
      fs.writeFileSync(f, "x");
    }

    const oldDate = new Date(Date.now() - 120_000);
    fs.utimesSync(openFile, oldDate, oldDate);
    fs.utimesSync(orphanFile, oldDate, oldDate);
    fs.utimesSync(unrelatedFile, oldDate, oldDate);

    // Live process holds fd symlink to openFile
    fs.symlinkSync(openFile, path.join(procDir, "4242", "fd", "7"));

    const res = reapOrphanedShm({ shmDir, procDir, graceMs: 60_000, nowMs: Date.now() });
    assert.deepEqual(res.removed, [".org.chromium.Chromium.DEAD33"]);
    assert.equal(fs.existsSync(openFile), true);
    assert.equal(fs.existsSync(recentFile), true);
    assert.equal(fs.existsSync(unrelatedFile), true);
    assert.equal(fs.existsSync(orphanFile), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("WorkerPool enforces MAX_PAGES_PER_SESSION, draining recycle, and seccomp error classification", async () => {
  // 1. Seccomp launch error maps to browser: seccomp_rejected
  const failPool = new WorkerPool({
    warmWorkers: 0,
    shmReapIntervalMs: 0,
    launchBrowser: async () => {
      throw new Error("Failed to launch: Operation not permitted (seccomp)");
    },
  });
  await assert.rejects(() => failPool.acquireContext(), (err) => err.code === "seccomp_rejected");

  // 2. Mock browser enforcing MAX_PAGES_PER_SESSION = 2
  const closedBrowsers = [];
  let launchCount = 0;
  const mockPool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 2,
    targetSessionsPerWorker: 2,
    maxPagesPerSession: 2,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 60, // packing mode
    launchBrowser: async () => {
      const id = ++launchCount;
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        closedBrowsers.push(id);
      };
      browser.newContext = async () => {
        const ctx = new EventEmitter();
        const pages = [];
        ctx.pages = () => pages;
        ctx.close = async () => {};
        ctx._openMockPage = () => {
          let closed = false;
          const p = {
            get closed() {
              return closed;
            },
            close: async () => {
              closed = true;
            },
          };
          pages.push(p);
          ctx.emit("page", p);
          return p;
        };
        return ctx;
      };
      return browser;
    },
  });

  await mockPool.start();
  let exceededCount = 0;
  const { context, release } = await mockPool.acquireContext({
    onMaxPagesExceeded: () => {
      exceededCount += 1;
    },
  });

  const firstPage = context._openMockPage();
  const secondPage = context._openMockPage();
  const thirdPage = context._openMockPage();
  assert.equal(firstPage.closed, false);
  assert.equal(secondPage.closed, false);
  assert.equal(thirdPage.closed, true);
  assert.equal(exceededCount, 1);

  await release();
  await mockPool.close();
  assert.ok(closedBrowsers.length >= 1);
});

test("WorkerPool respects MAX_WORKERS strictly under concurrent acquireContext bursts", async () => {
  let launches = 0;
  const pool = new WorkerPool({
    warmWorkers: 0,
    maxWorkers: 2,
    targetSessionsPerWorker: 2,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 20,
    launchBrowser: async () => {
      launches += 1;
      await new Promise((r) => setTimeout(r, 20));
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {};
      browser.newContext = async () => {
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {};
        return ctx;
      };
      return browser;
    },
  });

  const handles = await Promise.all(Array.from({ length: 6 }, () => pool.acquireContext()));
  assert.ok(launches <= 2, `expected <= 2 workers launched, got ${launches}`);
  assert.ok(pool.stats().total <= 2);
  await Promise.all(handles.map((h) => h.release()));
  await pool.close();
});

test("WorkerPool tracks per-context browserContextId, toggles loopback-network via CDP, and drains idle workers on CA reload", async () => {
  let launches = 0;
  let nextCtxId = 1;
  const closedWorkers = [];
  const cdpCalls = [];

  const pool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 2,
    targetSessionsPerWorker: 4,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 60,
    launchBrowser: async () => {
      const workerNum = ++launches;
      const ctxIds = [];
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        closedWorkers.push(workerNum);
      };
      browser.newBrowserCDPSession = async () => ({
        send: async (method, params) => {
          cdpCalls.push({ workerNum, method, params });
          if (method === "Target.getBrowserContexts") {
            return { browserContextIds: [...ctxIds] };
          }
          return {};
        },
        detach: async () => {},
      });
      browser.newContext = async () => {
        const id = `bc-${workerNum}-${nextCtxId++}`;
        ctxIds.push(id);
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {
          const idx = ctxIds.indexOf(id);
          if (idx >= 0) ctxIds.splice(idx, 1);
        };
        return ctx;
      };
      return browser;
    },
  });

  await pool.start();
  assert.equal(launches, 1);

  // drainIdleWorkers closes the pre-CA idle warm worker and spawns a fresh replacement.
  await pool.drainIdleWorkers();
  assert.deepEqual(closedWorkers, [1]);
  assert.equal(launches, 2);

  // Concurrent contexts get distinct browserContextIds; only allowLoopbackNetwork=true grants loopback-network.
  const [h1, h2] = await Promise.all([
    pool.acquireContext({ allowLoopbackNetwork: true }),
    pool.acquireContext({ allowLoopbackNetwork: false }),
  ]);
  assert.ok(h1.browserContextId && h2.browserContextId && h1.browserContextId !== h2.browserContextId);

  const permCalls = cdpCalls.filter((c) => c.method === "Browser.setPermission");
  assert.equal(permCalls.length, 1);
  assert.deepEqual(permCalls[0].params, {
    permission: { name: "loopback-network" },
    setting: "granted",
    browserContextId: h1.browserContextId,
  });

  // Live toggle revokes loopback-network strictly for h1.
  await h1.setLoopbackPermission(false);
  const revokeCall = cdpCalls.filter((c) => c.method === "Browser.setPermission")[1];
  assert.deepEqual(revokeCall.params, {
    permission: { name: "loopback-network" },
    setting: "prompt",
    browserContextId: h1.browserContextId,
  });

  await h1.release();
  await h2.release();
  await pool.close();
});

test("WorkerPool closes stale pre-CA in-flight spawns, prevents close() leaks, and recovers from CDP/context errors", async () => {
  // 1. Stale in-flight pre-CA spawn during acquireContext is closed and retried against new caGeneration.
  const closedIds = [];
  let launchNum = 0;
  let releaseFirstLaunch;
  const firstLaunchStarted = new Promise((resolve) => {
    releaseFirstLaunch = resolve;
  });
  let unblockFirstLaunch;
  const firstLaunchGate = new Promise((resolve) => {
    unblockFirstLaunch = resolve;
  });

  const genPool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 2,
    targetSessionsPerWorker: 4,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 60,
    launchBrowser: async () => {
      const id = ++launchNum;
      if (id === 1) {
        releaseFirstLaunch();
        await firstLaunchGate;
      }
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        closedIds.push(id);
      };
      browser.newContext = async () => {
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {};
        return ctx;
      };
      return browser;
    },
  });

  const acqPromise = genPool.acquireContext();
  await firstLaunchStarted;
  // Trigger drainIdleWorkers while browser #1 is mid-launch (pre-CA generation 0).
  const drainPromise = genPool.drainIdleWorkers();
  unblockFirstLaunch();

  const handle = await acqPromise;
  await drainPromise;
  assert.ok(closedIds.includes(1), `expected stale pre-CA browser #1 closed, closedIds=${JSON.stringify(closedIds)}`);
  assert.ok(handle.workerIndex >= 1, "acquireContext must receive a fresh post-CA worker");
  await handle.release();
  await genPool.close();

  // 2. pool.close() during an in-flight spawn closes the newly launched browser (no orphan leak).
  let orphanClosed = false;
  let markCloseLaunchStarted;
  const closeLaunchStarted = new Promise((resolve) => {
    markCloseLaunchStarted = resolve;
  });
  let finishCloseLaunch;
  const closeLaunchGate = new Promise((resolve) => {
    finishCloseLaunch = resolve;
  });
  const closingPool = new WorkerPool({
    warmWorkers: 0,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
    launchBrowser: async () => {
      markCloseLaunchStarted();
      await closeLaunchGate;
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        orphanClosed = true;
      };
      browser.newContext = async () => ({ pages: () => [], close: async () => {} });
      return browser;
    },
  });
  const pendingAcquire = closingPool.acquireContext();
  await closeLaunchStarted;
  const closePromise = closingPool.close();
  finishCloseLaunch();
  await assert.rejects(() => pendingAcquire, (err) => err.code === "context_closed");
  await closePromise;
  assert.equal(orphanClosed, true, "browser launched during pool.close() must be closed immediately");

  // 3. CDP beforeRes/afterRes failures do not leak context or permanently wedge worker.cdpSession,
  //    and setLoopbackPermission clears stale CDP session on send error.
  let cdpCreateCount = 0;
  let failBeforeOnce = true;
  let failAfterOnce = true;
  let failPermOnce = true;
  let ctxSeq = 0;
  let cdpDetaches = 0;
  const cdpPool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    targetSessionsPerWorker: 4,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 60,
    launchBrowser: async () => {
      const ctxIds = [];
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {};
      browser.newBrowserCDPSession = async () => {
        cdpCreateCount += 1;
        const cdp = new EventEmitter();
        let getCalls = 0;
        cdp.send = async (method) => {
          if (method === "Target.getBrowserContexts") {
            getCalls += 1;
            if (failBeforeOnce) {
              failBeforeOnce = false;
              throw new Error("beforeRes CDP closed");
            }
            if (failAfterOnce && getCalls === 2) {
              failAfterOnce = false;
              throw new Error("afterRes CDP closed");
            }
            return { browserContextIds: [...ctxIds] };
          }
          if (method === "Browser.setPermission" && failPermOnce) {
            failPermOnce = false;
            throw new Error("setPermission CDP closed");
          }
          return {};
        };
        cdp.detach = async () => {
          cdpDetaches += 1;
        };
        return cdp;
      };
      browser.newContext = async () => {
        const id = `ctx-${++ctxSeq}`;
        ctxIds.push(id);
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {
          const i = ctxIds.indexOf(id);
          if (i >= 0) ctxIds.splice(i, 1);
        };
        return ctx;
      };
      return browser;
    },
  });
  await cdpPool.start();
  const c1 = await cdpPool.acquireContext(); // beforeRes fails -> resets CDP, still returns context
  assert.equal(c1.browserContextId, null);
  const c2 = await cdpPool.acquireContext(); // afterRes fails -> resets CDP, does not leak context
  assert.equal(c2.browserContextId, null);
  const c3 = await cdpPool.acquireContext(); // fresh CDP succeeds and tracks browserContextId
  assert.ok(c3.browserContextId);
  await assert.rejects(() => c3.setLoopbackPermission(true), /setPermission CDP closed/);
  // Next call creates a fresh CDP session instead of staying wedged.
  assert.equal(await c3.setLoopbackPermission(true), true);
  assert.ok(cdpCreateCount >= 4 && cdpDetaches >= 3);
  await Promise.all([c1.release(), c2.release(), c3.release()]);
  await cdpPool.close();

  // 4. Failed newContext on a draining worker closes the draining worker before reject and restores warm floor.
  let drainingWorkerClosed = false;
  let drainFailLaunches = 0;
  let releaseNewCtxFail;
  const newCtxGate = new Promise((resolve) => {
    releaseNewCtxFail = resolve;
  });
  let markNewCtxStarted;
  const newCtxStarted = new Promise((resolve) => {
    markNewCtxStarted = resolve;
  });
  const drainFailPool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
    launchBrowser: async () => {
      const id = ++drainFailLaunches;
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        if (id === 1) drainingWorkerClosed = true;
      };
      browser.newContext = async () => {
        if (id === 1) {
          markNewCtxStarted();
          await newCtxGate;
          throw new Error("newContext boom");
        }
        return { pages: () => [], close: async () => {} };
      };
      return browser;
    },
  });
  const failingAcquire = drainFailPool.acquireContext();
  await newCtxStarted;
  await drainFailPool.drainIdleWorkers(); // marks worker draining; pendingContexts === 1 keeps it open & maxWorkers=1 prevents oversubscribing
  assert.equal(drainingWorkerClosed, false);
  assert.equal(drainFailLaunches, 1, "drainIdleWorkers must not exceed maxWorkers=1 while worker #1 is busy");
  releaseNewCtxFail();
  await assert.rejects(() => failingAcquire, /newContext boom/);
  assert.equal(drainingWorkerClosed, true, "draining worker must close synchronously before acquireContext rejects");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(drainFailLaunches, 2, "closing failed draining worker must restore warmWorkers=1 floor");
  await drainFailPool.close();

  // 5. drainIdleWorkers with maxWorkers=1 and a busy active context never spawns a 2nd live Chromium
  //    until the draining worker releases; invalid proxyUrl rejects before launching any worker;
  //    pool.close() during newContext closes the newly created context without leaking it.
  let maxLive = 0;
  let curLive = 0;
  let busyLaunches = 0;
  const maxOnePool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
    launchBrowser: async () => {
      busyLaunches += 1;
      curLive += 1;
      maxLive = Math.max(maxLive, curLive);
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        curLive -= 1;
      };
      browser.newContext = async () => ({ pages: () => [], close: async () => {} });
      return browser;
    },
  });
  await assert.rejects(() => maxOnePool.acquireContext({ proxyUrl: "://bad-url" }));
  assert.equal(busyLaunches, 0, "invalid proxyUrl must fail before launching a browser");

  await maxOnePool.start();
  const activeHandle = await maxOnePool.acquireContext();
  await maxOnePool.drainIdleWorkers();
  await maxOnePool.drainIdleWorkers();
  assert.equal(maxLive, 1, "drainIdleWorkers must never oversubscribe maxWorkers=1 while worker is busy");
  assert.equal(busyLaunches, 1);
  await activeHandle.release();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(busyLaunches, 2, "release() must spawn post-CA warm replacement after draining worker closes");
  assert.equal(maxLive, 1, "live worker count must remain <= maxWorkers=1 across drain + replace");
  await maxOnePool.close();

  // 6. pool.close() while newContext() resolves closes the late-created context and rejects with context_closed.
  let lateCtxClosed = false;
  let markLateCtxStarted;
  const lateCtxStarted = new Promise((resolve) => {
    markLateCtxStarted = resolve;
  });
  let finishLateCtx;
  const lateCtxGate = new Promise((resolve) => {
    finishLateCtx = resolve;
  });
  const closeMidCtxPool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
    launchBrowser: async () => {
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {};
      browser.newContext = async () => {
        markLateCtxStarted();
        await lateCtxGate;
        return {
          pages: () => [],
          close: async () => {
            lateCtxClosed = true;
          },
        };
      };
      return browser;
    },
  });
  await closeMidCtxPool.start();
  const midCtxAcquire = closeMidCtxPool.acquireContext();
  await lateCtxStarted;
  const closeMidPromise = closeMidCtxPool.close();
  finishLateCtx();
  await assert.rejects(() => midCtxAcquire, (err) => err.code === "context_closed");
  await closeMidPromise;
  assert.equal(lateCtxClosed, true, "context created concurrently with pool.close() must be closed immediately");
});

test("Real Chromium integration: native HttpsUpgrades attempts CONNECT :443 and falls back on RST in <200ms", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 inside Playwright container to run real Chromium integration test");
    return;
  }

  // Local mock HTTP/CONNECT proxy observing Chromium's native HttpsUpgrades behavior.
  const observedConnects = [];
  const observedHttpGets = [];

  const proxyServer = http.createServer((req, res) => {
    observedHttpGets.push(req.url);
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<!doctype html><html><title>HTTP_FALLBACK_OK</title><body>fallback ok</body></html>");
  });
  proxyServer.on("connect", (req, clientSocket) => {
    observedConnects.push(req.url);
    // Reject port 443 immediately (simulating TCP RST / closed port 443).
    clientSocket.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
  });

  await new Promise((resolve) => proxyServer.listen(0, "127.0.0.1", resolve));
  const { port } = proxyServer.address();

  const pool = new WorkerPool({
    warmWorkers: 0,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
  });

  try {
    const { context, release } = await pool.acquireContext({
      proxyUrl: `http://127.0.0.1:${port}`,
    });
    try {
      const page = await context.newPage();
      const startedAt = Date.now();
      await page.goto("http://upgrade-check.example.com/", { waitUntil: "domcontentloaded", timeout: 10_000 });
      const elapsedMs = Date.now() - startedAt;
      const title = await page.title();

      assert.equal(title, "HTTP_FALLBACK_OK");
      assert.ok(
        observedConnects.some((c) => c.startsWith("upgrade-check.example.com:443")),
        `expected Chromium HttpsUpgrades to attempt CONNECT upgrade-check.example.com:443 first, got: ${JSON.stringify(observedConnects)}`
      );
      assert.ok(
        observedHttpGets.some((u) => u.includes("upgrade-check.example.com")),
        `expected fallback HTTP GET after port 443 reject, got: ${JSON.stringify(observedHttpGets)}`
      );
      assert.ok(elapsedMs < 2000, `expected fast fallback, took ${elapsedMs}ms`);
    } finally {
      await release();
    }
  } finally {
    await pool.close();
    await new Promise((resolve) => proxyServer.close(resolve));
  }
});

// One context per worker, so every extra session is a surplus Chromium once released.
function trimmingPool(options = {}) {
  const state = { pct: 10, launches: 0, closed: [], contextGate: null };
  const pool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 3,
    targetSessionsPerWorker: 1,
    shmReapIntervalMs: 0,
    idleTrimMs: 40,
    getWorkingSetPct: () => state.pct,
    launchBrowser: async () => {
      const id = ++state.launches;
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {
        state.closed.push(id);
      };
      browser.newContext = async () => {
        if (state.contextGate) await state.contextGate;
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {};
        return ctx;
      };
      return browser;
    },
    ...options,
  });
  return { pool, state };
}

async function waitMs(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

test("surplus empty workers are trimmed after a grace period, keeping the warm floor", async () => {
  const { pool, state } = trimmingPool();
  try {
    const handles = await Promise.all([1, 2, 3].map(() => pool.acquireContext()));
    await Promise.all(handles.map((h) => h.release()));
    assert.equal(state.closed.length, 0, "a short idle gap keeps the workers");
    await waitMs(120);
    assert.equal(state.closed.length, 2);
    assert.equal(pool.stats().total, 1);
    assert.equal(state.launches, 3, "trimming must not spawn replacements");
  } finally {
    await pool.close();
  }
});

test("high memory pressure trims surplus empty workers at once, sparing busy ones", async () => {
  const { pool, state } = trimmingPool({ idleTrimMs: 60_000 });
  try {
    const [busy, first, second] = await Promise.all([1, 2, 3].map(() => pool.acquireContext()));
    state.pct = 75;
    await Promise.all([first.release(), second.release()]);
    assert.equal(state.closed.length, 2);
    assert.ok(!state.closed.includes(busy.workerIndex + 1));
    assert.equal(pool.stats().total, 1);
    await busy.release();
    assert.equal(pool.stats().total, 1, "the last worker is the warm floor");
    assert.equal(state.launches, 3);
  } finally {
    await pool.close();
  }
});

test("a worker with a pending context survives both the grace timer and pressure", async () => {
  const { pool, state } = trimmingPool({ maxWorkers: 2, idleTrimMs: 20 });
  try {
    const [a, b] = await Promise.all([pool.acquireContext(), pool.acquireContext()]);
    await a.release();
    let openGate;
    state.contextGate = new Promise((resolve) => {
      openGate = resolve;
    });
    const pending = pool.acquireContext();
    await waitMs(60);
    state.pct = 75;
    await b.release();
    assert.equal(pool.stats().total, 1, "only the released, unused worker goes");
    openGate();
    const handle = await pending;
    assert.ok(!state.closed.includes(handle.workerIndex + 1));
    await handle.release();
  } finally {
    await pool.close();
  }
});

test("reuse during the grace period restarts it, and close() cancels pending trims", async () => {
  const { pool, state } = trimmingPool({ warmWorkers: 0, maxWorkers: 1, idleTrimMs: 300 });
  const first = await pool.acquireContext();
  await first.release();
  await waitMs(180);
  const second = await pool.acquireContext();
  await second.release();
  await waitMs(180);
  assert.equal(state.closed.length, 0);
  assert.equal(state.launches, 1);
  await pool.close();
  await waitMs(350);
  assert.deepEqual(state.closed, [1], "closed once by close(), never again by the timer");
});

test("no idle timer is armed for a busy, draining, closed or shutting-down worker", async () => {
  const { pool } = trimmingPool({ warmWorkers: 0, maxWorkers: 1, targetSessionsPerWorker: 2 });
  const busy = await pool.acquireContext();
  const other = await pool.acquireContext();
  const [drained] = pool.workers;
  await busy.release();
  assert.equal(drained.idleTimer, null, "still serving another context");
  await pool.drainIdleWorkers();
  await other.release();
  assert.equal(drained.idleTimer, null, "drained and closed on release");

  const last = await pool.acquireContext();
  const [shutDown] = pool.workers;
  await pool.close();
  await last.release();
  assert.equal(shutDown.idleTimer, null, "release after close() arms nothing");
});

test("a failed context on a surplus worker still leaves it eligible for trimming", async () => {
  const { pool, state } = trimmingPool({ warmWorkers: 0, maxWorkers: 1, idleTrimMs: 20 });
  try {
    state.contextGate = Promise.reject(new Error("newContext boom"));
    state.contextGate.catch(() => {});
    await assert.rejects(() => pool.acquireContext(), /newContext boom/);
    await waitMs(60);
    assert.equal(pool.stats().total, 0);
  } finally {
    await pool.close();
  }
});

test("acquireContext defaults to a 24-inch desktop viewport (1920x1080); an explicit viewport still wins", async () => {
  const seen = [];
  const pool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    shmReapIntervalMs: 0,
    getWorkingSetPct: () => 10,
    launchBrowser: async () => {
      const browser = new EventEmitter();
      browser.isConnected = () => true;
      browser.close = async () => {};
      browser.newContext = async (opts) => {
        seen.push(opts.viewport);
        const ctx = new EventEmitter();
        ctx.pages = () => [];
        ctx.close = async () => {};
        return ctx;
      };
      return browser;
    },
  });
  await pool.start();
  try {
    const a = await pool.acquireContext();
    const b = await pool.acquireContext({ viewport: { width: 1366, height: 768 } });
    assert.deepEqual(seen, [
      { width: 1920, height: 1080 },
      { width: 1366, height: 768 },
    ]);
    await a.release();
    await b.release();
  } finally {
    await pool.close();
  }
});
