// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { chromium, devices } from "playwright-core";
import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";
import { DEFAULT_VIEWPORT, parseNonNegativeInt, parsePositiveInt } from "./utils.mjs";

// Exact Playwright 1.66.0 default disabled features minus HttpsUpgrades
// (keeping HttpsFirstBalancedModeAutoEnable disabled). Verified against coreBundle.js in pool.test.mjs.
export const CHROMIUM_DISABLED_FEATURES = Object.freeze([
  "AvoidUnnecessaryBeforeUnloadCheckSync",
  "DestroyProfileOnBrowserClose",
  "HttpsFirstBalancedModeAutoEnable",
  "LensOverlay",
  "MediaRouter",
  "PaintHolding",
  "SuppressFullscreenFromUnfocusedView",
  "ThirdPartyStoragePartitioning",
  "AvoidCorsURLLoaderRestartOnRedirect",
  "TcpPortRandomizationWin",
  "OptimizationHints",
  "NetworkTimeServiceQuerying",
  "AimEnabled",
  "PreconnectToSearch",
  "msForceBrowserSignIn",
  "msEdgeUpdateLaunchServicesPreferredVersion",
]);

// WORKAROUND: microsoft/playwright#40194. Google's HTTP/2 ACCEPT_CH frame makes Chromium restart a request after
// proxy authentication, and Playwright never continues that second Fetch pause, so every Google and YouTube
// navigation hangs behind the per-tunnel authenticated split proxy. Disabling AcceptCHFrame avoids the restart.
// Side effect: the first request to a site that asks for client hints at connection time omits Sec-CH-UA-* details.
export const AGBR_DISABLED_FEATURES = Object.freeze(["AcceptCHFrame"]);

export const CHROMIUM_ENABLED_FEATURES = Object.freeze([
  "CDPScreenshotNewSurface",
  "SkipListAccountsWithoutGaiaCookies",
  "HttpsUpgrades",
]);

// A surplus empty Chromium lives this long for reuse, or not at all once the working set is this high.
const DEFAULT_IDLE_TRIM_MS = 10_000;
const TRIM_PRESSURE_PCT = 70;

const SCRUBBED_ENV_KEYS = [
  "PATH",
  "HOME",
  "TZ",
  "LANG",
  "LC_ALL",
  "XDG_DATA_HOME",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "PLAYWRIGHT_BROWSERS_PATH",
];

export function buildScrubbedEnv(sourceEnv = process.env) {
  const out = {};
  for (const key of SCRUBBED_ENV_KEYS) {
    if (sourceEnv[key] !== undefined && sourceEnv[key] !== "") {
      out[key] = sourceEnv[key];
    }
  }
  return out;
}

export function buildChromiumLaunchOptions({
  targetSessionsPerWorker = 4,
  noSandbox = false,
  sourceEnv = process.env,
  extraArgs = [],
} = {}) {
  if (!noSandbox && extraArgs.some(arg => /^--no-sandbox(?:=|$)/.test(arg))) throw new TypeError("Chromium arguments conflict with sandbox policy");
  const rendererLimit = Math.max(8, targetSessionsPerWorker * 2);
  const args = [
    `--disable-features=${[...CHROMIUM_DISABLED_FEATURES, ...AGBR_DISABLED_FEATURES].join(",")}`,
    `--enable-features=${CHROMIUM_ENABLED_FEATURES.join(",")}`,
    `--renderer-process-limit=${rendererLimit}`,
    "--js-flags=--max-old-space-size=384",
    ...extraArgs,
  ];
  if (noSandbox) {
    args.push("--no-sandbox");
  }
  return {
    channel: "chromium",
    headless: true,
    // Playwright otherwise adds --no-sandbox to the effective command line.
    chromiumSandbox: !noSandbox,
    ignoreDefaultArgs: ["--disable-dev-shm-usage"],
    proxy: {
      server: "http://per-context",
      bypass: "<-loopback>",
    },
    env: buildScrubbedEnv(sourceEnv),
    args,
  };
}

export function parseProxyUrl(rawProxyUrl) {
  if (!rawProxyUrl) return undefined;
  const parsed = new URL(rawProxyUrl);
  const proxy = {
    server: `${parsed.protocol}//${parsed.host}`,
    bypass: "<-loopback>",
  };
  if (parsed.username) proxy.username = decodeURIComponent(parsed.username);
  if (parsed.password) proxy.password = decodeURIComponent(parsed.password);
  return proxy;
}

export function raiseChildOomScoreAdj(pid, score = 600, procDir = "/proc") {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    fs.writeFileSync(`${procDir}/${pid}/oom_score_adj`, String(score));
    return true;
  } catch {
    return false;
  }
}

// Unlinks orphaned /dev/shm/.org.chromium.Chromium.* files not held open under /proc/*/fd/*.
export function reapOrphanedShm({
  shmDir = "/dev/shm",
  procDir = "/proc",
  graceMs = 60_000,
  nowMs = Date.now(),
} = {}) {
  let entries;
  try {
    entries = fs.readdirSync(shmDir);
  } catch {
    return { scanned: 0, removed: [] };
  }
  const candidates = entries.filter((name) => name.startsWith(".org.chromium.Chromium."));
  if (candidates.length === 0) return { scanned: 0, removed: [] };

  const openPaths = new Set();
  let procEntries = [];
  try {
    procEntries = fs.readdirSync(procDir);
  } catch {
    procEntries = [];
  }
  for (const pid of procEntries) {
    if (!/^\d+$/.test(pid)) continue;
    const fdDir = path.join(procDir, pid, "fd");
    let fds;
    try {
      fds = fs.readdirSync(fdDir);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const target = fs.readlinkSync(path.join(fdDir, fd));
        const cleanTarget = target.endsWith(" (deleted)") ? target.slice(0, -10) : target;
        if (cleanTarget.startsWith(shmDir)) {
          openPaths.add(cleanTarget);
        }
      } catch {
        /* ignore vanished fd */
      }
    }
  }

  const removed = [];
  for (const name of candidates) {
    const fullPath = path.join(shmDir, name);
    if (openPaths.has(fullPath)) continue;
    try {
      const st = fs.lstatSync(fullPath);
      if (!st.isFile()) continue;
      if (nowMs - st.mtimeMs < graceMs) continue;
      fs.unlinkSync(fullPath);
      removed.push(name);
    } catch {
      /* ignore race */
    }
  }
  return { scanned: candidates.length, removed };
}

function sanitizeContextPermissions(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    const name = String(item || "").trim();
    if (!name) continue;
    if (name.toLowerCase() === "loopback-network") {
      throw new TypeError("Permission 'loopback-network' is managed by server --local-ports policy");
    }
    if (!seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }
  return out;
}

function normalizeContextViewport(vp) {
  if (vp === null) return null;
  if (!vp || typeof vp !== "object" || Array.isArray(vp)) return undefined;
  const w = Number(vp.width);
  const h = Number(vp.height);
  if (!Number.isFinite(w) || !Number.isFinite(h)) {
    throw new TypeError("viewport requires finite numeric width and height");
  }
  return {
    width: Math.min(3840, Math.max(320, Math.round(w))),
    height: Math.min(2160, Math.max(240, Math.round(h))),
  };
}

function normalizeContextGeolocation(geo) {
  if (geo === null || geo === undefined) return undefined;
  if (typeof geo !== "object" || Array.isArray(geo)) {
    throw new TypeError("geolocation must be an object with latitude and longitude");
  }
  const latitude = Number(geo.latitude);
  const longitude = Number(geo.longitude);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) {
    throw new TypeError("geolocation.latitude must be between -90 and 90");
  }
  if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    throw new TypeError("geolocation.longitude must be between -180 and 180");
  }
  const out = { latitude, longitude };
  if (geo.accuracy !== undefined && geo.accuracy !== null) {
    const acc = Number(geo.accuracy);
    if (!Number.isFinite(acc) || acc < 0) {
      throw new TypeError("geolocation.accuracy must be a non-negative finite number");
    }
    out.accuracy = acc;
  }
  return out;
}

const VALID_COLOR_SCHEMES = new Set(["light", "dark", "no-preference"]);

export class WorkerPool {
  constructor(options = {}) {
    this.warmWorkers = parseNonNegativeInt(options.warmWorkers ?? process.env.WARM_WORKERS, 1);
    this.maxWorkers = Math.max(
      1,
      this.warmWorkers,
      parsePositiveInt(options.maxWorkers ?? process.env.MAX_WORKERS, 6)
    );
    this.targetSessionsPerWorker = parsePositiveInt(
      options.targetSessionsPerWorker ?? process.env.TARGET_SESSIONS_PER_WORKER,
      4
    );
    this.maxPagesPerSession = parsePositiveInt(
      options.maxPagesPerSession ?? process.env.MAX_PAGES_PER_SESSION,
      8
    );
    this.recycleAgeMs = parsePositiveInt(
      options.recycleAgeMs ?? process.env.WORKER_RECYCLE_AGE_MS,
      45 * 60_000
    );
    this.noSandbox =
      options.noSandbox !== undefined
        ? Boolean(options.noSandbox)
        : String(process.env.CHROMIUM_NO_SANDBOX || "").toLowerCase() === "true";
    this.getWorkingSetPct = options.getWorkingSetPct || (() => 0);
    this.idleTrimMs = parsePositiveInt(options.idleTrimMs, DEFAULT_IDLE_TRIM_MS);
    this.launchBrowser = options.launchBrowser || ((launchOpts) => chromium.launch(launchOpts));
    this.shmReapIntervalMs = parsePositiveInt(options.shmReapIntervalMs, 60_000);
    this.shmDir = options.shmDir || "/dev/shm";
    this.procDir = options.procDir || "/proc";

    this.workers = [];
    this.inFlightSpawns = 0;
    this.pendingSpawns = [];
    this.caGeneration = 0;
    this.nextWorkerIndex = 0;
    this.closed = false;
    this.shmTimer = null;
  }

  #healthyWorkerCount() {
    return this.workers.filter((w) => !w.closed && !w.draining).length;
  }

  #liveWorkerCount() {
    return this.workers.filter((w) => !w.closed).length;
  }

  #maybeMaintainWarmFloor() {
    const warmTarget = Math.min(this.warmWorkers, this.maxWorkers);
    if (
      !this.closed &&
      this.#healthyWorkerCount() + this.inFlightSpawns < warmTarget &&
      this.#liveWorkerCount() + this.inFlightSpawns < this.maxWorkers
    ) {
      this.#spawnWorker().catch(() => {});
    }
  }

  async start() {
    if (this.closed) return;
    if (!this.shmTimer && this.shmReapIntervalMs > 0) {
      this.shmTimer = setInterval(() => {
        reapOrphanedShm({ shmDir: this.shmDir, procDir: this.procDir });
      }, this.shmReapIntervalMs);
      this.shmTimer.unref?.();
    }
    const warmTarget = Math.min(this.warmWorkers, this.maxWorkers);
    while (
      !this.closed &&
      this.#healthyWorkerCount() + this.inFlightSpawns < warmTarget &&
      this.#liveWorkerCount() + this.inFlightSpawns < this.maxWorkers
    ) {
      await this.#spawnWorker();
    }
  }

  // Startup only. Probe an offline isolated renderer; never launch from a health poll.
  async startVerified() {
    if (this.noSandbox) throw Object.assign(new Error("Chromium sandbox disabled"), { reason: "sandbox_disabled" });
    if (process.platform !== "linux") throw Object.assign(new Error("Linux sandbox probe unavailable"), { reason: "sandbox_not_tested" });
    try {
      await this.start();
      const worker = this.workers[0] || await this.#spawnWorker();
      if (!worker) throw new Error("Worker pool unavailable");
      let timer, stage = "sandbox_unverified";
      try {
        const probe = async () => {
          const ctx = await worker.browser.newContext({ offline: true, serviceWorkers: "block", locale: "en-US" });
          const page = await ctx.newPage();
          await page.goto("chrome://sandbox/", { waitUntil: "load", timeout: 5000 });
          if (page.url() !== "chrome://sandbox/" ||
              (await page.locator("#evaluation").innerText({ timeout: 5000 })).trim() !== "You are adequately sandboxed.") {
            throw new Error("Chromium did not confirm sandbox status");
          }
          stage = "renderer_failed";
          await page.goto("data:text/html,<title>agbr-readiness</title>", { waitUntil: "load", timeout: 5000 });
          if (await page.title() !== "agbr-readiness") throw new Error("Renderer fixture failed");
          await ctx.close();
        };
        await Promise.race([probe(), new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error("Renderer preflight deadline exceeded")), 10000);
        })]);
      } catch (error) {
        throw Object.assign(error, { reason: stage });
      } finally { clearTimeout(timer); }
      if (!this.warmWorkers) await this.#closeWorker(worker);
    } catch (err) { await this.close(); throw err; }
  }

  stats() {
    const active = this.#healthyWorkerCount();
    const draining = this.workers.filter((w) => !w.closed && w.draining).length;
    return {
      warm: this.warmWorkers,
      active,
      max: this.maxWorkers,
      draining,
      total: this.workers.length,
    };
  }

  async #spawnWorker({ reservePending = false } = {}) {
    this.inFlightSpawns += 1;
    let resolveSpawn;
    const spawnGate = new Promise((resolve) => {
      resolveSpawn = resolve;
    });
    const spawnEntry = { gen: this.caGeneration, promise: spawnGate };
    this.pendingSpawns.push(spawnEntry);

    try {
      while (true) {
        if (this.closed) {
          if (reservePending) {
            throw new StructuredError({
              layer: LAYERS.BROWSER,
              code: ERROR_CODES.CONTEXT_CLOSED,
              message: "WorkerPool is closed",
              httpStatus: 503,
            });
          }
          return null;
        }

        const spawnGen = this.caGeneration;
        spawnEntry.gen = spawnGen;
        const index = this.nextWorkerIndex++;
        const launchOpts = buildChromiumLaunchOptions({
          targetSessionsPerWorker: this.targetSessionsPerWorker,
          noSandbox: this.noSandbox,
        });

        let browser;
        try {
          browser = await this.launchBrowser(launchOpts);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          // A generic zygote/namespace failure is not proof of seccomp rejection.
          const isSeccomp = /(?:operation not permitted \(seccomp\)|seccomp (?:denied|rejected)|blocked by seccomp)/i.test(msg);
          const failure = new StructuredError({
            layer: LAYERS.BROWSER,
            code: isSeccomp ? ERROR_CODES.SECCOMP_REJECTED : ERROR_CODES.WORKER_LAUNCH_FAILED,
            message: `Failed to launch Chromium worker: ${msg}`,
            remediation: "Inspect browser logs, supported host namespace/container security settings and resource availability; do not disable sandboxing",
            httpStatus: 503,
          });
          if (/namespace sandbox|no usable sandbox/i.test(msg)) failure.reason = "sandbox_launch_failed";
          throw failure;
        }

        if (this.closed) {
          try {
            await browser.close();
          } catch {
            /* ignore */
          }
          if (reservePending) {
            throw new StructuredError({
              layer: LAYERS.BROWSER,
              code: ERROR_CODES.CONTEXT_CLOSED,
              message: "WorkerPool closed while launching Chromium worker",
              httpStatus: 503,
            });
          }
          return null;
        }

        if (spawnGen < this.caGeneration) {
          try {
            await browser.close();
          } catch {
            /* ignore */
          }
          if (!reservePending) {
            return null;
          }
          continue;
        }

        const proc = typeof browser.process === "function" ? browser.process() : null;
        if (proc?.pid) {
          raiseChildOomScoreAdj(proc.pid, 600, this.procDir);
        }

        const worker = {
          index,
          browser,
          createdAt: Date.now(),
          totalSessions: 0,
          activeContexts: 0,
          pendingContexts: reservePending ? 1 : 0,
          recycleAfterSessions: 40 + (index % 8) * 5,
          draining: false,
          closed: false,
          cdpSession: null,
          cdpPromise: null,
          idleTimer: null,
          contextCreateChain: Promise.resolve(),
        };
        browser.on?.("disconnected", () => {
          clearTimeout(worker.idleTimer);
          worker.closed = true;
          worker.draining = true;
          worker.cdpSession = null;
          this.workers = this.workers.filter((w) => w !== worker);
        });
        this.workers.push(worker);
        return worker;
      }
    } finally {
      this.inFlightSpawns = Math.max(0, this.inFlightSpawns - 1);
      this.pendingSpawns = this.pendingSpawns.filter((entry) => entry !== spawnEntry);
      resolveSpawn();
    }
  }

  #markExpiredWorkers() {
    const now = Date.now();
    for (const w of this.workers) {
      if (w.closed || w.draining) continue;
      if (w.totalSessions >= w.recycleAfterSessions || now - w.createdAt >= this.recycleAgeMs) {
        w.draining = true;
        if (w.activeContexts + w.pendingContexts === 0) {
          void this.#closeWorker(w);
        }
      }
    }
  }

  async #closeWorker(worker) {
    if (worker.closed) return;
    worker.closed = true;
    worker.draining = true;
    clearTimeout(worker.idleTimer);
    this.workers = this.workers.filter((w) => w !== worker);
    if (worker.cdpSession) {
      try {
        await worker.cdpSession.detach?.();
      } catch {
        /* ignore */
      }
      worker.cdpSession = null;
    }
    try {
      await worker.browser.close();
    } catch {
      /* ignore */
    }
  }

  // Surplus means healthy, with no active or pending context, and above the warm floor.
  #isSurplusIdle(worker) {
    return (
      !this.closed &&
      !worker.closed &&
      !worker.draining &&
      worker.activeContexts + worker.pendingContexts === 0 &&
      this.#healthyWorkerCount() > Math.min(this.warmWorkers, this.maxWorkers)
    );
  }

  // Called when `worker` may have just emptied: trim now under memory pressure, otherwise after a grace period.
  async #trimIdleWorkers(worker) {
    if (this.getWorkingSetPct() >= TRIM_PRESSURE_PCT) {
      const closing = [];
      // #closeWorker unlists synchronously, so each check sees the floor left by the previous one.
      for (const candidate of this.workers) {
        if (this.#isSurplusIdle(candidate)) closing.push(this.#closeWorker(candidate));
      }
      await Promise.all(closing);
      return;
    }
    clearTimeout(worker.idleTimer);
    worker.idleTimer = null;
    // A later release arms a busy worker; a closed, draining or shutting-down one never needs a timer.
    if (this.closed || worker.closed || worker.draining || worker.activeContexts + worker.pendingContexts > 0) return;
    worker.idleTimer = setTimeout(() => {
      if (this.#isSurplusIdle(worker)) void this.#closeWorker(worker);
    }, this.idleTrimMs);
    worker.idleTimer.unref?.();
  }

  async #ensureWorkerCdpSession(worker) {
    if (worker.closed || typeof worker.browser.newBrowserCDPSession !== "function") {
      return null;
    }
    if (worker.cdpSession) return worker.cdpSession;
    if (!worker.cdpPromise) {
      worker.cdpPromise = worker.browser
        .newBrowserCDPSession()
        .then(async (cdp) => {
          if (worker.closed) {
            await cdp?.detach?.().catch(() => {});
            return null;
          }
          cdp.on?.("close", () => {
            if (worker.cdpSession === cdp) {
              worker.cdpSession = null;
            }
          });
          worker.cdpSession = cdp;
          return cdp;
        })
        .catch(() => null)
        .finally(() => {
          worker.cdpPromise = null;
        });
    }
    return worker.cdpPromise;
  }

  async #createTrackedContext(worker, contextOptions) {
    const next = worker.contextCreateChain.then(async () => {
      let browserCdp = await this.#ensureWorkerCdpSession(worker);
      if (!browserCdp) {
        const context = await worker.browser.newContext(contextOptions);
        return { context, browserContextId: null };
      }

      let beforeSet = null;
      try {
        const beforeRes = await browserCdp.send("Target.getBrowserContexts");
        beforeSet = new Set(beforeRes?.browserContextIds || []);
      } catch {
        if (worker.cdpSession === browserCdp) {
          worker.cdpSession = null;
        }
        await browserCdp.detach?.().catch(() => {});
        browserCdp = null;
      }

      const context = await worker.browser.newContext(contextOptions);
      if (!browserCdp || !beforeSet) {
        return { context, browserContextId: null };
      }

      try {
        const afterRes = await browserCdp.send("Target.getBrowserContexts");
        const created = (afterRes?.browserContextIds || []).filter((id) => !beforeSet.has(id));
        return { context, browserContextId: created.length === 1 ? created[0] : null };
      } catch {
        if (worker.cdpSession === browserCdp) {
          worker.cdpSession = null;
        }
        await browserCdp.detach?.().catch(() => {});
        return { context, browserContextId: null };
      }
    });
    worker.contextCreateChain = next.catch(() => {});
    return next;
  }

  // Drains existing workers after NSS trust store updates so new sessions launch fresh processes.
  async drainIdleWorkers() {
    if (this.closed) return;
    this.caGeneration += 1;
    const toClose = [];
    for (const w of this.workers) {
      if (w.closed) continue;
      w.draining = true;
      if (w.activeContexts + w.pendingContexts === 0) {
        toClose.push(w);
      }
    }
    await Promise.allSettled(toClose.map((w) => this.#closeWorker(w)));
    const warmTarget = Math.min(this.warmWorkers, this.maxWorkers);
    while (!this.closed) {
      const healthyCount = this.#healthyWorkerCount();
      if (healthyCount >= warmTarget) break;
      if (
        healthyCount + this.inFlightSpawns < warmTarget &&
        this.#liveWorkerCount() + this.inFlightSpawns < this.maxWorkers
      ) {
        await this.#spawnWorker();
        continue;
      }
      const staleSpawns = this.pendingSpawns.filter((s) => s.gen < this.caGeneration);
      if (staleSpawns.length > 0) {
        await Promise.race(staleSpawns.map((s) => s.promise));
        continue;
      }
      break;
    }
  }

  async #selectWorker() {
    while (true) {
      if (this.closed) {
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "WorkerPool is closed",
          httpStatus: 503,
        });
      }
      this.#markExpiredWorkers();
      const healthy = this.workers.filter(
        (w) => !w.closed && !w.draining && (typeof w.browser.isConnected !== "function" || w.browser.isConnected())
      );
      const loadOf = (w) => w.activeContexts + w.pendingContexts;
      const workingSetPct = this.getWorkingSetPct();

      // Below 55% RAM working set, prefer an existing idle worker for lower tab contention.
      if (workingSetPct < 55) {
        const idle = healthy.find((w) => loadOf(w) === 0);
        if (idle) {
          idle.pendingContexts += 1;
          return idle;
        }
      }

      // Pack onto the least-loaded worker under TARGET_SESSIONS_PER_WORKER.
      healthy.sort((a, b) => loadOf(a) - loadOf(b));
      const underTarget = healthy.find((w) => loadOf(w) < this.targetSessionsPerWorker);
      if (underTarget) {
        underTarget.pendingContexts += 1;
        return underTarget;
      }

      // Enforce MAX_WORKERS strictly including draining workers and in-flight spawns.
      if (this.#liveWorkerCount() + this.inFlightSpawns < this.maxWorkers) {
        return this.#spawnWorker({ reservePending: true });
      }
      if (healthy.length > 0) {
        healthy[0].pendingContexts += 1;
        return healthy[0];
      }
      if (this.pendingSpawns.length > 0) {
        await Promise.race(this.pendingSpawns.map((s) => s.promise));
        continue;
      }
      // All live workers are draining; spawn one replacement so new sessions never deadlock.
      return this.#spawnWorker({ reservePending: true });
    }
  }

  async acquireContext({
    proxyUrl = "",
    allowLoopbackNetwork = false,
    timezoneId = "",
    locale = "",
    storageState = undefined,
    device = "",
    viewport = undefined,
    userAgent = "",
    isMobile = undefined,
    hasTouch = undefined,
    deviceScaleFactor = undefined,
    colorScheme = "",
    geolocation = undefined,
    permissions = undefined,
    onMaxPagesExceeded = null,
  } = {}) {
    if (this.closed) {
      throw new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "WorkerPool is closed",
        httpStatus: 503,
      });
    }

    const contextOptions = {
      acceptDownloads: true,
      viewport: { ...DEFAULT_VIEWPORT },
    };
    if (device) {
      const preset = devices[String(device)];
      if (!preset) {
        throw new Error(
          `Unknown device preset "${device}" (examples: "iPhone 15", "Pixel 7", "iPad Pro 11", "Desktop Chrome")`
        );
      }
      const { defaultBrowserType: _ignoredBrowserType, ...deviceOpts } = preset;
      Object.assign(contextOptions, deviceOpts);
    }
    const normViewport = normalizeContextViewport(viewport);
    if (normViewport !== undefined) contextOptions.viewport = normViewport;
    if (userAgent) contextOptions.userAgent = String(userAgent);
    if (typeof isMobile === "boolean") contextOptions.isMobile = isMobile;
    if (typeof hasTouch === "boolean") contextOptions.hasTouch = hasTouch;
    if (deviceScaleFactor !== undefined && deviceScaleFactor !== null) {
      const dsf = Number(deviceScaleFactor);
      if (!Number.isFinite(dsf) || dsf <= 0 || dsf > 4) {
        throw new TypeError("deviceScaleFactor must be a finite number in (0, 4]");
      }
      contextOptions.deviceScaleFactor = dsf;
    }
    if (colorScheme) {
      const cs = String(colorScheme).trim().toLowerCase();
      if (!VALID_COLOR_SCHEMES.has(cs)) {
        throw new TypeError(`Invalid colorScheme "${colorScheme}" (expected light, dark, or no-preference)`);
      }
      contextOptions.colorScheme = cs;
    }
    const normGeo = normalizeContextGeolocation(geolocation);
    if (normGeo) contextOptions.geolocation = normGeo;
    const cleanPerms = sanitizeContextPermissions(permissions);
    if (cleanPerms.length > 0) contextOptions.permissions = cleanPerms;
    if (storageState && typeof storageState === "object") {
      contextOptions.storageState = storageState;
    }
    if (timezoneId) contextOptions.timezoneId = timezoneId;
    if (locale) contextOptions.locale = locale;
    const proxy = parseProxyUrl(proxyUrl);
    if (proxy) contextOptions.proxy = proxy;

    const worker = await this.#selectWorker();
    let context;
    let browserContextId = null;
    try {
      const created = await this.#createTrackedContext(worker, contextOptions);
      if (this.closed || worker.closed) {
        await created.context?.close?.().catch(() => {});
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "WorkerPool closed during context creation",
          httpStatus: 503,
        });
      }
      context = created.context;
      browserContextId = created.browserContextId;
      worker.activeContexts += 1;
      worker.totalSessions += 1;
    } finally {
      worker.pendingContexts = Math.max(0, worker.pendingContexts - 1);
      if (!context && worker.draining && worker.activeContexts + worker.pendingContexts === 0) {
        await this.#closeWorker(worker);
        this.#maybeMaintainWarmFloor();
      } else if (!context) {
        await this.#trimIdleWorkers(worker);
      }
    }

    let released = false;
    const setLoopbackPermission = async (granted) => {
      if (released || worker.closed || !browserContextId) return false;
      const browserCdp = await this.#ensureWorkerCdpSession(worker);
      if (!browserCdp) return false;
      try {
        await browserCdp.send("Browser.setPermission", {
          permission: { name: "loopback-network" },
          setting: granted ? "granted" : "prompt",
          browserContextId,
        });
        return true;
      } catch (err) {
        if (worker.cdpSession === browserCdp) {
          worker.cdpSession = null;
        }
        await browserCdp.detach?.().catch(() => {});
        throw err;
      }
    };

    if (allowLoopbackNetwork) {
      try {
        await setLoopbackPermission(true);
      } catch (err) {
        console.error("[agbr-browser] warning: failed granting loopback-network permission:", err);
      }
    }

    const enforceMaxPages = (page) => {
      try {
        const pages = context.pages();
        if (pages.length > this.maxPagesPerSession) {
          onMaxPagesExceeded?.(page, pages.length);
          void page.close().catch(() => {});
        }
      } catch {
        /* ignore */
      }
    };
    context.on?.("page", enforceMaxPages);

    const release = async () => {
      if (released) return;
      released = true;
      context.off?.("page", enforceMaxPages);
      try {
        await context.close();
      } catch {
        /* ignore */
      }
      worker.activeContexts = Math.max(0, worker.activeContexts - 1);
      if (worker.draining && worker.activeContexts + worker.pendingContexts === 0) {
        await this.#closeWorker(worker);
      }
      await this.#trimIdleWorkers(worker);
      // Keep warm floor alive without exceeding maxWorkers if pool isn't shutting down.
      this.#maybeMaintainWarmFloor();
    };

    return { context, workerIndex: worker.index, browserContextId, setLoopbackPermission, release };
  }

  async close() {
    this.closed = true;
    if (this.shmTimer) {
      clearInterval(this.shmTimer);
      this.shmTimer = null;
    }
    const copy = [...this.workers];
    this.workers = [];
    await Promise.allSettled(copy.map((w) => this.#closeWorker(w)));
    if (this.pendingSpawns.length > 0) {
      await Promise.allSettled(this.pendingSpawns.map((s) => s.promise));
    }
  }
}
