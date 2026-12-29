// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { ERROR_CODES } from "./errors.mjs";
import { DEFAULT_VIEWPORT, maskSensitivePostData, maskSensitiveUrl } from "./utils.mjs";
import {
  CODEC_JPEG,
  CODEC_WEBP,
  FRAME_HEADER_BYTES,
  MSG_TYPE_ACK,
  MSG_TYPE_FRAME,
  SOCKET_HIGH_WATER_BYTES,
  STREAM_MAGIC,
  WS_CLOSE,
  acceptWebSocket,
  clampInt,
  encodeBinaryScreencastWsFrame,
  encodeWsFrame,
  exactBase64ByteLength,
} from "./ws.mjs";

export {
  CODEC_JPEG,
  CODEC_WEBP,
  FRAME_HEADER_BYTES,
  MSG_TYPE_ACK,
  MSG_TYPE_FRAME,
  STREAM_MAGIC,
  acceptWebSocket,
  encodeBinaryScreencastWsFrame,
  encodeWsFrame,
};

export const ALLOWED_CDP_METHODS = new Set([
  "Input.dispatchMouseEvent",
  "Input.dispatchKeyEvent",
  "Input.insertText",
  "Page.navigate",
  "Page.reload",
  "Page.getNavigationHistory",
  "Page.navigateToHistoryEntry",
]);

const READ_ONLY_CDP_METHODS = new Set(["Page.getNavigationHistory"]);

const RTT_WINDOW_MS = 30_000;
const ADAPTATION_HYSTERESIS_MS = 3_000;
const INPUT_ACTIVITY_THROTTLE_MS = 1_000;
const TELEMETRY_INTERVAL_MS = 1_500;
const DOM_STORAGE_TIMEOUT_MS = 2_000;
const MAX_RESPONSE_BODY_BYTES = 128 * 1024;
const MAX_NET_CACHE = 200;
const MAX_CLIPBOARD_BYTES = 1024 * 1024;
const CLIPBOARD_TIMEOUT_MS = 1_500;
const POST_CLICK_CLIPBOARD_SYNC_DELAY_MS = 180;
const grantedClipboardOrigins = new WeakMap();
const cachedBrowserContextIds = new WeakMap();

const SENSITIVE_KEY_RE = /(?:token|secret|auth|jwt|session|sid|key|pass|cred|csrf|xsrf)/i;
const SENSITIVE_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;

function normalizeFormat(raw, fallback = "jpeg") {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "webp" || s === "jpeg") return s;
  return fallback;
}

function sniffBase64Codec(encodedFrame, fallbackFormat = "jpeg") {
  if (typeof encodedFrame === "string") {
    if (encodedFrame.startsWith("UklGR")) return CODEC_WEBP;
    if (encodedFrame.startsWith("/9j/")) return CODEC_JPEG;
  }
  return fallbackFormat === "webp" ? CODEC_WEBP : CODEC_JPEG;
}

function maskSensitiveHeaders(headers) {
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (count >= 40) break;
    count += 1;
    const key = String(k).slice(0, 80);
    if (SENSITIVE_HEADER_RE.test(key) || SENSITIVE_KEY_RE.test(key)) {
      out[key] = "•••••••• (masked)";
    } else {
      out[key] = String(v ?? "").slice(0, 256);
    }
  }
  return out;
}

function isSensitiveStorageKey(key) {
  return SENSITIVE_KEY_RE.test(String(key || ""));
}

function withTimeout(promise, ms, fallback = null) {
  let timer = null;
  return Promise.race([
    promise,
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(fallback), ms);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function parseHttpOrigin(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ""));
    if (u.protocol === "http:" || u.protocol === "https:") {
      return u.origin;
    }
  } catch {
    /* ignore non-URL */
  }
  return "";
}

/**
 * Attaches an on-demand binary screencast stream directly to a Playwright BrowserContext
 * via context.newCDPSession(page) without any fake WebSocket shim or open TCP CDP port.
 */
export function attachSessionStream({
  clientWs,
  context,
  viewerId,
  initialPageIndex = 0,
  isTakeoverHeld = () => true,
  captureWrite = null,
  describeTab = null,
  onTakeoverControl = null,
  onInputActivity = null,
  onDispose = null,
  getTakeoverJournal = null,
  getActionHistory = null,
  reserveGrowth = null,
  initialFrameFallbackMs = 150,
}) {
  let disposed = false;
  let suspended = false;
  let attachGeneration = 0;
  let screencastGen = 0;
  let domStorageUsers = 0;
  let domStorageEnablePromise = null;
  let cdpSession = null;
  let activePage = null;
  let activePageIndex = 0;
  let followTarget = null;
  let cdpListeners = [];
  let pageCloseListener = null;
  let pageFileChooserListener = null;
  let pendingFileChooser = null;
  const pageTitles = new WeakMap();
  const bgPageCloseListeners = new Map();

  let started = false;
  let screencastActive = false;
  let supportsExtendedScreencast = true;
  let cfg = {
    requestedQuality: 68,
    activeQuality: 68,
    requestedMaxWidth: 1280,
    requestedMaxHeight: 800,
    activeMaxWidth: 1280,
    activeMaxHeight: 800,
    targetFps: 20,
    maxFrameBytes: 140 * 1024,
    format: "jpeg",
    hd: false,
    binary: true,
    enableLogs: false,
    enableNetwork: false,
  };
  let domainsEnabled = { page: false, runtime: false, log: false, network: false };
  const inflightRequests = new Map();

  let sentSeq = 0;
  let ackedSeq = 0;
  let pageFramesSent = 0;
  let lastSentAt = 0;
  let lastPacedAt = 0;
  let inputWakePending = false;
  let lastWheelAt = 0;
  let lastInputActivityAt = 0;

  let ewmaRttMs = 60;
  let minRttMs = 0;
  let rttSamples = [];
  const sentAtBySeq = new Map();
  let recentSentTimes = [];
  let lastFrameBytes = 0;

  let lastSentEncoded = "";
  let latestFrame = null;
  let pendingChromiumAckId = null;
  let paceTimer = null;
  let windowGuardTimer = null;
  let initialFrameTimer = null;
  let telemetryTimer = null;
  let clipboardSyncTimer = null;
  let clipboardSyncSeq = 0;
  let lastRemoteClipboardText = "";
  let clipboardSeeded = false;
  let lastCdpInputPromise = Promise.resolve();
  let initialScreenshotPending = false;
  let consecutiveSmallFrames = 0;
  let lastQualityAdjustAt = 0;

  function openPages() {
    if (!context || typeof context.pages !== "function") return [];
    return context.pages().filter((p) => typeof p.isClosed !== "function" || !p.isClosed());
  }

  function describePages() {
    return openPages().map((page, idx) => ({
      index: idx,
      ...(describeTab ? describeTab(page) : {}),
      url: typeof page.url === "function" ? page.url() : "",
      title: pageTitles.get(page) || "",
    }));
  }

  function refreshPageTitle(page) {
    if (!page || typeof page.title !== "function" || page.isClosed?.()) return;
    void withTimeout(page.title().catch(() => ""), 600, "").then((t) => {
      if (disposed || suspended || page.isClosed?.()) return;
      const clean = String(t || "").slice(0, 128);
      if (clean && pageTitles.get(page) !== clean) {
        pageTitles.set(page, clean);
        if (!clientWs.closed) {
          clientWs.sendJson({
            type: "pagesChanged",
            pages: describePages(),
            activePageIndex,
          });
        }
      }
    });
  }

  function trackBackgroundPage(page) {
    if (!page || bgPageCloseListeners.has(page)) return;
    const onBgClose = () => {
      bgPageCloseListeners.delete(page);
      if (pendingFileChooser?.page === page) pendingFileChooser = null;
      if (disposed || suspended || page === activePage) return;
      const remaining = openPages();
      const idx = activePage ? remaining.indexOf(activePage) : -1;
      if (idx >= 0) {
        activePageIndex = idx;
      } else if (remaining.length > 0) {
        activePageIndex = Math.min(activePageIndex, remaining.length - 1);
      }
      if (!clientWs.closed) {
        clientWs.sendJson({
          type: "pagesChanged",
          pages: describePages(),
          activePageIndex,
        });
      }
    };
    bgPageCloseListeners.set(page, onBgClose);
    page.on?.("close", onBgClose);
    refreshPageTitle(page);
  }

  function clearBackgroundPageListeners() {
    for (const [pg, fn] of bgPageCloseListeners.entries()) {
      pg.off?.("close", fn);
    }
    bgPageCloseListeners.clear();
  }

  function isGridTier() {
    return cfg.targetFps <= 6 || cfg.requestedMaxWidth <= 640;
  }

  function minIntervalMs() {
    return Math.max(33, Math.round(1000 / cfg.targetFps));
  }

  function maxInFlightWindow() {
    if (isGridTier()) return 1;
    const estRtt = minRttMs > 0 ? Math.min(ewmaRttMs, minRttMs * 1.5 + 30) : ewmaRttMs;
    const bdp = Math.ceil((estRtt / 1000) * cfg.targetFps) + 1;
    return clampInt(bdp, { min: 2, max: 3, fallback: 2 });
  }

  function isBackpressured() {
    if (clientWs.closed) return true;
    if (clientWs.bufferedAmount >= SOCKET_HIGH_WATER_BYTES) return true;
    if (sentSeq - ackedSeq >= maxInFlightWindow()) return true;
    return false;
  }

  function notifyInputActivityThrottled() {
    if (!onInputActivity) return;
    const now = Date.now();
    if (lastInputActivityAt === 0 || now - lastInputActivityAt >= INPUT_ACTIVITY_THROTTLE_MS) {
      lastInputActivityAt = now;
      onInputActivity();
    }
  }

  function sendCdp(method, params = {}, clientReplyId = null) {
    if (disposed || !cdpSession) return Promise.resolve(null);
    const p = cdpSession
      .send(method, params)
      .then((result) => {
        if (!disposed && clientReplyId !== null && clientReplyId !== undefined) {
          clientWs.sendJson({
            type: "cdpResult",
            id: clientReplyId,
            result: result ?? null,
            error: null,
          });
        }
        return result;
      })
      .catch((err) => {
        if (!disposed && clientReplyId !== null && clientReplyId !== undefined) {
          clientWs.sendJson({
            type: "cdpResult",
            id: clientReplyId,
            result: null,
            error: { message: err instanceof Error ? err.message : String(err) },
          });
        }
        return null;
      });
    if (method.startsWith("Input.")) {
      lastCdpInputPromise = p.then(() => {}, () => {});
    }
    return p;
  }

  // 1-LATEST-ACK pacing: send at most ONE screencastFrameAck for the most recent held frame.
  function flushPendingChromiumAck() {
    if (pendingChromiumAckId === null) return;
    const sid = pendingChromiumAckId;
    pendingChromiumAckId = null;
    void sendCdp("Page.screencastFrameAck", { sessionId: sid });
  }

  function cancelPostClickClipboardSync() {
    clipboardSyncSeq += 1;
    if (clipboardSyncTimer) {
      clearTimeout(clipboardSyncTimer);
      clipboardSyncTimer = null;
    }
  }

  function clearTimers() {
    if (paceTimer) {
      clearTimeout(paceTimer);
      paceTimer = null;
    }
    if (windowGuardTimer) {
      clearTimeout(windowGuardTimer);
      windowGuardTimer = null;
    }
    if (initialFrameTimer) {
      clearTimeout(initialFrameTimer);
      initialFrameTimer = null;
    }
    cancelPostClickClipboardSync();
  }

  function stopTelemetryTimer() {
    if (telemetryTimer) {
      clearInterval(telemetryTimer);
      telemetryTimer = null;
    }
  }

  function computeServerFps(now = Date.now()) {
    const cutoff = now - 2000;
    while (recentSentTimes.length > 0 && recentSentTimes[0] < cutoff) {
      recentSentTimes.shift();
    }
    if (recentSentTimes.length < 2) return recentSentTimes.length;
    const spanSec = Math.max(0.5, (now - recentSentTimes[0]) / 1000);
    return Math.round(recentSentTimes.length / spanSec);
  }

  function getTelemetry() {
    const now = Date.now();
    return {
      rttMs: Math.round(ewmaRttMs),
      minRttMs: Math.round(minRttMs),
      fps: computeServerFps(now),
      lastFrameBytes,
      inFlight: Math.max(0, sentSeq - ackedSeq),
      windowSize: maxInFlightWindow(),
      quality: cfg.activeQuality,
      maxWidth: cfg.activeMaxWidth,
      maxHeight: cfg.activeMaxHeight,
      targetFps: cfg.targetFps,
      format: cfg.format,
      hd: cfg.hd,
    };
  }

  function ensureTelemetryTimer() {
    if (telemetryTimer || disposed) return;
    telemetryTimer = setInterval(() => {
      if (disposed || clientWs.closed || !started) return;
      clientWs.sendJson({ type: "telemetry", ...getTelemetry() });
    }, TELEMETRY_INTERVAL_MS);
    telemetryTimer.unref?.();
  }

  function armInitialFrameFallback() {
    if (initialFrameTimer) {
      clearTimeout(initialFrameTimer);
      initialFrameTimer = null;
    }
    if (disposed || !started || pageFramesSent > 0) return;
    const myGen = attachGeneration;
    const myScGen = screencastGen;
    initialFrameTimer = setTimeout(() => {
      initialFrameTimer = null;
      if (
        disposed ||
        !started ||
        !cdpSession ||
        clientWs.closed ||
        pageFramesSent > 0 ||
        initialScreenshotPending ||
        myGen !== attachGeneration ||
        myScGen !== screencastGen
      ) {
        return;
      }
      initialScreenshotPending = true;
      void captureFallbackFrame(myGen, myScGen);
    }, initialFrameFallbackMs);
    initialFrameTimer.unref?.();
  }

  async function captureFallbackFrame(myGen, myScGen) {
    try {
      const session = cdpSession;
      if (!session || disposed || myGen !== attachGeneration || myScGen !== screencastGen) return;

      let layout = null;
      try {
        layout = await session.send("Page.getLayoutMetrics", {});
      } catch {
        layout = null;
      }
      if (disposed || !started || myGen !== attachGeneration || myScGen !== screencastGen || pageFramesSent > 0) return;

      const vv = layout?.cssVisualViewport || layout?.visualViewport || layout?.cssLayoutViewport || null;
      const vpW = clampInt(vv?.clientWidth, { min: 160, max: 3840, fallback: 0 });
      const vpH = clampInt(vv?.clientHeight, { min: 100, max: 2160, fallback: 0 });
      const shotParams = {
        format: cfg.format,
        quality: cfg.activeQuality,
      };
      let meta = null;
      if (vpW > 0 && vpH > 0) {
        const pageX = Number.isFinite(Number(vv?.pageX)) ? Math.max(0, Number(vv.pageX)) : 0;
        const pageY = Number.isFinite(Number(vv?.pageY)) ? Math.max(0, Number(vv.pageY)) : 0;
        const scale = Math.min(1, cfg.activeMaxWidth / vpW, cfg.activeMaxHeight / vpH);
        shotParams.clip = {
          x: pageX,
          y: pageY,
          width: vpW,
          height: vpH,
          scale: Math.max(0.1, scale),
        };
        meta = {
          deviceWidth: vpW,
          deviceHeight: vpH,
          offsetTop: 0,
          pageScaleFactor: Number(vv?.scale) || 1,
        };
      }

      const res = await sendCdp("Page.captureScreenshot", shotParams);
      if (
        !disposed &&
        started &&
        myGen === attachGeneration &&
        myScGen === screencastGen &&
        pageFramesSent === 0 &&
        res &&
        typeof res.data === "string" &&
        res.data.length > 0
      ) {
        latestFrame = { encodedFrame: res.data, meta };
        tryFlushFrame();
      }
    } finally {
      if (myScGen === screencastGen) {
        initialScreenshotPending = false;
      }
    }
  }

  function armWindowGuard() {
    if (windowGuardTimer || disposed) return;
    windowGuardTimer = setTimeout(() => {
      windowGuardTimer = null;
      if (disposed || clientWs.closed) return;
      if (sentSeq - ackedSeq >= maxInFlightWindow()) {
        ackedSeq = Math.max(ackedSeq, sentSeq - maxInFlightWindow() + 1);
      }
      tryFlushFrame();
    }, 550);
    windowGuardTimer.unref?.();
  }

  function applyScreencastParams(nextCfg) {
    screencastGen += 1;
    latestFrame = null;
    lastSentEncoded = "";
    initialScreenshotPending = false;
    const session = cdpSession;
    if (!session) return;
    if (screencastActive) {
      flushPendingChromiumAck();
      void sendCdp("Page.stopScreencast");
    }
    screencastActive = true;

    const baseParams = {
      format: nextCfg.format,
      quality: nextCfg.activeQuality,
      maxWidth: nextCfg.activeMaxWidth,
      maxHeight: nextCfg.activeMaxHeight,
      everyNthFrame: 1,
    };
    const startParams = supportsExtendedScreencast
      ? { ...baseParams, maxFramesInFlight: 1, sendLastFrame: true }
      : baseParams;

    void session.send("Page.startScreencast", startParams).catch(() => {
      if (disposed || cdpSession !== session || !supportsExtendedScreencast) return;
      supportsExtendedScreencast = false;
      void sendCdp("Page.startScreencast", baseParams);
    });
    armInitialFrameFallback();
  }

  function enableRequiredDomains() {
    if (!cdpSession) return;
    if (!domainsEnabled.page) {
      domainsEnabled.page = true;
      void sendCdp("Page.enable");
    }

    // Strictly gate Runtime & Log behind cfg.enableLogs (0% CDP overhead while Inspector is closed).
    if (cfg.enableLogs && !domainsEnabled.runtime) {
      domainsEnabled.runtime = true;
      void sendCdp("Runtime.enable");
    } else if (!cfg.enableLogs && domainsEnabled.runtime) {
      domainsEnabled.runtime = false;
      void sendCdp("Runtime.disable");
    }

    if (cfg.enableLogs && !domainsEnabled.log) {
      domainsEnabled.log = true;
      void sendCdp("Log.enable");
    } else if (!cfg.enableLogs && domainsEnabled.log) {
      domainsEnabled.log = false;
      void sendCdp("Log.disable");
    }

    // Strictly gate Network behind cfg.enableNetwork with bounded CDP buffers.
    if (cfg.enableNetwork && !domainsEnabled.network) {
      domainsEnabled.network = true;
      void sendCdp("Network.enable", {
        maxTotalBufferSize: 8 * 1024 * 1024,
        maxResourceBufferSize: 256 * 1024,
        maxPostDataSize: 32 * 1024,
      });
    } else if (!cfg.enableNetwork && domainsEnabled.network) {
      domainsEnabled.network = false;
      inflightRequests.clear();
      void sendCdp("Network.disable");
    }
  }

  function maybeAdjustQuality(rawBytes) {
    const now = Date.now();
    if (cfg.maxFrameBytes > 0 && rawBytes > cfg.maxFrameBytes) {
      consecutiveSmallFrames = 0;
      if (now - lastQualityAdjustAt >= ADAPTATION_HYSTERESIS_MS) {
        const ratio = rawBytes / cfg.maxFrameBytes;
        let changed = false;
        const minQ = cfg.hd ? 55 : 22;
        if (cfg.activeQuality > minQ) {
          const drop = Math.max(10, Math.min(30, Math.round(20 * Math.log2(ratio + 0.5) + 6)));
          const nextQ = Math.max(minQ, cfg.activeQuality - drop);
          if (nextQ !== cfg.activeQuality) {
            cfg.activeQuality = nextQ;
            changed = true;
          }
        }
        if ((ratio > 1.55 || cfg.activeQuality <= minQ) && cfg.activeMaxWidth > 240) {
          const scale = Math.max(0.6, Math.min(0.85, Math.sqrt(0.75 / ratio)));
          const nextW = Math.max(240, Math.round(cfg.activeMaxWidth * scale));
          const nextH = Math.max(150, Math.round(cfg.activeMaxHeight * scale));
          if (nextW !== cfg.activeMaxWidth || nextH !== cfg.activeMaxHeight) {
            cfg.activeMaxWidth = nextW;
            cfg.activeMaxHeight = nextH;
            changed = true;
          }
        }
        if (changed) {
          lastQualityAdjustAt = now;
          applyScreencastParams(cfg);
        }
      }
      return true;
    }

    const queuingDelayMs = minRttMs > 0 ? ewmaRttMs - minRttMs : 0;
    const minQueueQuality = cfg.hd ? 65 : 38;
    if (queuingDelayMs > 220 && rawBytes > 36_000 && cfg.activeQuality > minQueueQuality) {
      consecutiveSmallFrames = 0;
      if (now - lastQualityAdjustAt >= ADAPTATION_HYSTERESIS_MS) {
        cfg.activeQuality = Math.max(minQueueQuality, cfg.activeQuality - 10);
        lastQualityAdjustAt = now;
        applyScreencastParams(cfg);
      }
      return false;
    }

    const sizeHeadroom = cfg.maxFrameBytes <= 0 || rawBytes <= cfg.maxFrameBytes * 0.6;
    if (
      sizeHeadroom &&
      queuingDelayMs < 100 &&
      (cfg.activeQuality < cfg.requestedQuality || cfg.activeMaxWidth < cfg.requestedMaxWidth)
    ) {
      consecutiveSmallFrames += 1;
      if (consecutiveSmallFrames >= 20 && now - lastQualityAdjustAt >= ADAPTATION_HYSTERESIS_MS) {
        consecutiveSmallFrames = 0;
        if (cfg.activeMaxWidth < cfg.requestedMaxWidth) {
          cfg.activeMaxWidth = Math.min(cfg.requestedMaxWidth, Math.round(cfg.activeMaxWidth * 1.15));
          cfg.activeMaxHeight = Math.min(cfg.requestedMaxHeight, Math.round(cfg.activeMaxHeight * 1.15));
        } else {
          cfg.activeQuality = Math.min(cfg.requestedQuality, cfg.activeQuality + 6);
        }
        lastQualityAdjustAt = now;
        applyScreencastParams(cfg);
      }
    } else {
      consecutiveSmallFrames = 0;
    }
    return false;
  }

  function schedulePaceCheck(delayMs) {
    if (paceTimer || disposed) return;
    paceTimer = setTimeout(() => {
      paceTimer = null;
      tryFlushFrame();
    }, Math.max(1, delayMs));
    paceTimer.unref?.();
  }

  function tryFlushFrame() {
    if (disposed || clientWs.closed) return;
    const now = Date.now();
    const baseInterval = minIntervalMs();
    const effectiveInterval = inputWakePending ? Math.max(25, Math.round(baseInterval * 0.5)) : baseInterval;
    const elapsed = now - lastPacedAt;

    if (!latestFrame) {
      if (pendingChromiumAckId !== null && !isBackpressured()) {
        if (isGridTier() && pageFramesSent > 0 && elapsed < effectiveInterval) {
          schedulePaceCheck(effectiveInterval - elapsed);
        } else {
          flushPendingChromiumAck();
        }
      }
      return;
    }
    if (isBackpressured()) {
      armWindowGuard();
      return;
    }

    if (elapsed < effectiveInterval) {
      schedulePaceCheck(effectiveInterval - elapsed);
      return;
    }

    const frame = latestFrame;
    latestFrame = null;
    if (paceTimer) {
      clearTimeout(paceTimer);
      paceTimer = null;
    }

    // Length-first dedup fast path: O(1) length check avoids hashing or full scans on changing frames.
    if (
      frame.encodedFrame.length === lastSentEncoded.length &&
      frame.encodedFrame === lastSentEncoded &&
      now - lastSentAt < 2000
    ) {
      if (isGridTier()) {
        lastPacedAt = now;
        if (pendingChromiumAckId !== null && !isBackpressured()) {
          schedulePaceCheck(baseInterval);
        }
      } else if (!isBackpressured()) {
        flushPendingChromiumAck();
      }
      return;
    }

    const rawBytes = exactBase64ByteLength(frame.encodedFrame);
    // Drop only truly pathological frames once at least one frame has painted; normal slightly-oversized
    // frames still render immediately while maybeAdjustQuality lowers quality for subsequent frames
    // (avoiding 3-second hysteresis freezes or permanent blank screens on rich static pages).
    const hardDropLimit = cfg.maxFrameBytes > 0 ? Math.max(cfg.maxFrameBytes * 2, 512 * 1024) : 0;
    if (pageFramesSent > 0 && hardDropLimit > 0 && rawBytes > hardDropLimit) {
      maybeAdjustQuality(rawBytes);
      if (isGridTier()) {
        lastPacedAt = now;
        if (pendingChromiumAckId !== null && !isBackpressured()) {
          schedulePaceCheck(baseInterval);
        }
      } else if (!isBackpressured()) {
        flushPendingChromiumAck();
      }
      return;
    }

    lastSentEncoded = frame.encodedFrame;
    lastSentAt = now;
    lastPacedAt = now;
    lastFrameBytes = rawBytes;
    inputWakePending = false;
    sentSeq += 1;
    pageFramesSent += 1;
    recentSentTimes.push(now);
    if (recentSentTimes.length > 120) recentSentTimes.shift();

    sentAtBySeq.set(sentSeq, now);
    if (sentAtBySeq.size > 64) {
      const oldestKey = sentAtBySeq.keys().next().value;
      sentAtBySeq.delete(oldestKey);
    }

    const meta = frame.meta || {};
    const codec = sniffBase64Codec(frame.encodedFrame, cfg.format);
    if (cfg.binary) {
      const wsFrame = encodeBinaryScreencastWsFrame({
        seq: sentSeq,
        flags: cfg.activeQuality < cfg.requestedQuality || cfg.activeMaxWidth < cfg.requestedMaxWidth ? 1 : 0,
        codec,
        deviceWidth: meta.deviceWidth ?? 1280,
        deviceHeight: meta.deviceHeight ?? 800,
        offsetTop: meta.offsetTop ?? 0,
        pageScaleFactor: meta.pageScaleFactor ?? 1,
        sentAtMs: now,
        base64Data: frame.encodedFrame,
      });
      clientWs.sendRawFrame(wsFrame);
    } else {
      clientWs.sendJson({
        type: "frame",
        seq: sentSeq,
        codec,
        data: frame.encodedFrame,
        meta: {
          deviceWidth: meta.deviceWidth ?? 1280,
          deviceHeight: meta.deviceHeight ?? 800,
          offsetTop: meta.offsetTop ?? 0,
          pageScaleFactor: meta.pageScaleFactor ?? 1,
        },
        sentAtMs: now,
      });
    }

    maybeAdjustQuality(rawBytes);

    if (!isBackpressured()) {
      if (isGridTier() && pendingChromiumAckId !== null) {
        schedulePaceCheck(baseInterval);
      } else {
        flushPendingChromiumAck();
      }
    } else {
      armWindowGuard();
    }
  }

  function handleClientAck(seq) {
    const n = Number(seq);
    if (!Number.isFinite(n) || n <= ackedSeq) return;
    ackedSeq = Math.min(sentSeq, n);
    const sentAt = sentAtBySeq.get(ackedSeq);
    if (sentAt !== undefined) {
      const now = Date.now();
      const sample = Math.max(2, Math.min(2000, now - sentAt));
      ewmaRttMs = ewmaRttMs * 0.75 + sample * 0.25;
      rttSamples.push({ ts: now, rtt: sample });
      const cutoff = now - RTT_WINDOW_MS;
      while (rttSamples.length > 0 && rttSamples[0].ts < cutoff) {
        rttSamples.shift();
      }
      let nextMin = sample;
      for (const s of rttSamples) {
        if (s.rtt < nextMin) nextMin = s.rtt;
      }
      minRttMs = nextMin;
      for (const k of sentAtBySeq.keys()) {
        if (k <= ackedSeq) sentAtBySeq.delete(k);
        else break;
      }
    }
    if (windowGuardTimer && sentSeq - ackedSeq < maxInFlightWindow()) {
      clearTimeout(windowGuardTimer);
      windowGuardTimer = null;
    }
    tryFlushFrame();
  }

  function updateConfigFromMsg(msg) {
    const reqQuality = clampInt(msg.quality, { min: 25, max: 90, fallback: cfg.requestedQuality });
    const reqWidth = clampInt(msg.maxWidth, { min: 160, max: 1920, fallback: cfg.requestedMaxWidth });
    const reqHeight = clampInt(msg.maxHeight, { min: 100, max: 1200, fallback: cfg.requestedMaxHeight });
    const reqFormat = normalizeFormat(msg.format, cfg.format);
    const reqHd = msg.hd !== undefined ? Boolean(msg.hd) : cfg.hd;
    cfg = {
      requestedQuality: reqQuality,
      activeQuality: reqQuality,
      requestedMaxWidth: reqWidth,
      requestedMaxHeight: reqHeight,
      activeMaxWidth: reqWidth,
      activeMaxHeight: reqHeight,
      targetFps: clampInt(msg.targetFps, { min: 1, max: 30, fallback: cfg.targetFps }),
      maxFrameBytes: clampInt(msg.maxFrameBytes, { min: 0, max: 512 * 1024, fallback: cfg.maxFrameBytes }),
      format: reqFormat,
      hd: reqHd,
      binary: msg.binary !== undefined ? Boolean(msg.binary) : cfg.binary,
      enableLogs: msg.enableLogs !== undefined ? Boolean(msg.enableLogs) : cfg.enableLogs,
      enableNetwork: msg.enableNetwork !== undefined ? Boolean(msg.enableNetwork) : cfg.enableNetwork,
    };
    consecutiveSmallFrames = 0;
  }

  async function handleGetResponseBody(msg) {
    const replyId = msg.id ?? null;
    const reqId = String(msg.reqId || "").trim();
    if (!reqId || !cdpSession || !cfg.enableNetwork) {
      clientWs.sendJson({
        type: "responseBody",
        id: replyId,
        reqId,
        body: "",
        base64Encoded: false,
        truncated: false,
        error: "Network inspection is not active",
      });
      return;
    }
    try {
      const res = await withTimeout(
        cdpSession.send("Network.getResponseBody", { requestId: reqId }),
        DOM_STORAGE_TIMEOUT_MS,
        null
      );
      if (disposed || clientWs.closed) return;
      if (!res || typeof res.body !== "string") {
        clientWs.sendJson({
          type: "responseBody",
          id: replyId,
          reqId,
          body: "",
          base64Encoded: false,
          truncated: false,
          error: "Response body unavailable (evicted from CDP buffer or empty)",
        });
        return;
      }
      const rawBuf = Buffer.from(res.body, "utf8");
      const truncated = rawBuf.length > MAX_RESPONSE_BODY_BYTES;
      const body = truncated ? rawBuf.subarray(0, MAX_RESPONSE_BODY_BYTES).toString("utf8") : res.body;
      clientWs.sendJson({
        type: "responseBody",
        id: replyId,
        reqId,
        body,
        base64Encoded: Boolean(res.base64Encoded),
        truncated,
        error: null,
      });
    } catch (err) {
      if (disposed || clientWs.closed) return;
      clientWs.sendJson({
        type: "responseBody",
        id: replyId,
        reqId,
        body: "",
        base64Encoded: false,
        truncated: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  async function withDomStorageDomain(fn) {
    const session = cdpSession;
    if (!session || disposed) return null;
    if (domStorageUsers === 0 || !domStorageEnablePromise) {
      domStorageEnablePromise = withTimeout(session.send("DOMStorage.enable", {}), DOM_STORAGE_TIMEOUT_MS, null);
    }
    domStorageUsers += 1;
    try {
      await domStorageEnablePromise;
      if (disposed || cdpSession !== session) return null;
      return await fn(session);
    } finally {
      domStorageUsers = Math.max(0, domStorageUsers - 1);
      if (domStorageUsers === 0) {
        domStorageEnablePromise = null;
        if (!disposed && cdpSession === session) {
          void session.send("DOMStorage.disable", {}).catch(() => {});
        }
      }
    }
  }

  async function readDomStorageEntriesWithSession(session, origin, isLocalStorage) {
    if (!origin || !session || disposed) return [];
    try {
      const res = await withTimeout(
        session.send("DOMStorage.getDOMStorageItems", {
          storageId: { securityOrigin: origin, isLocalStorage },
        }),
        DOM_STORAGE_TIMEOUT_MS,
        null
      );
      const entries = Array.isArray(res?.entries) ? res.entries : [];
      return entries.slice(0, 200);
    } catch {
      return [];
    }
  }

  async function readDomStorageEntries(origin, isLocalStorage) {
    if (!origin || !cdpSession || disposed) return [];
    return (
      (await withDomStorageDomain((session) =>
        readDomStorageEntriesWithSession(session, origin, isLocalStorage)
      )) || []
    );
  }

  async function handleGetStorageSnapshot(msg) {
    const replyId = msg.id ?? null;
    if (!activePage || !context) {
      clientWs.sendJson({
        type: "storageSnapshot",
        id: replyId,
        origin: "",
        cookies: [],
        localStorage: [],
        sessionStorage: [],
        error: "No active page",
      });
      return;
    }
    const pageUrl = typeof activePage.url === "function" ? activePage.url() : "";
    const origin = parseHttpOrigin(pageUrl);

    let rawCookies = [];
    try {
      if (typeof context.cookies === "function") {
        rawCookies = (await withTimeout(context.cookies(pageUrl && origin ? [pageUrl] : undefined), DOM_STORAGE_TIMEOUT_MS, [])) || [];
      }
    } catch {
      rawCookies = [];
    }

    const cookies = rawCookies.slice(0, 200).map((c) => {
      const masked = Boolean(c.httpOnly) || isSensitiveStorageKey(c.name);
      return {
        name: String(c.name || ""),
        value: masked ? null : String(c.value ?? "").slice(0, 512),
        masked,
        domain: String(c.domain || ""),
        path: String(c.path || "/"),
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: String(c.sameSite || ""),
      };
    });

    let rawLocal = [];
    let rawSession = [];
    if (origin) {
      const pair = await withDomStorageDomain(async (session) =>
        Promise.all([
          readDomStorageEntriesWithSession(session, origin, true),
          readDomStorageEntriesWithSession(session, origin, false),
        ])
      );
      if (pair) [rawLocal, rawSession] = pair;
    }
    if (disposed || clientWs.closed) return;

    const mapKv = (entries) =>
      entries.map(([k, v]) => {
        const key = String(k ?? "");
        const masked = isSensitiveStorageKey(key);
        return {
          key,
          value: masked ? null : String(v ?? "").slice(0, 1024),
          masked,
        };
      });

    clientWs.sendJson({
      type: "storageSnapshot",
      id: replyId,
      origin,
      cookies,
      localStorage: mapKv(rawLocal),
      sessionStorage: mapKv(rawSession),
      error: null,
    });
  }

  async function handleRevealStorageItem(msg) {
    const replyId = msg.id ?? null;
    const kind = String(msg.kind || "");
    const name = String(msg.name || "");
    if (!activePage || !context || !name) {
      clientWs.sendJson({ type: "storageReveal", id: replyId, kind, name, value: null, error: "Invalid request" });
      return;
    }
    const pageUrl = typeof activePage.url === "function" ? activePage.url() : "";
    const origin = parseHttpOrigin(pageUrl);

    try {
      if (kind === "cookie") {
        const list =
          (typeof context.cookies === "function"
            ? await withTimeout(context.cookies(pageUrl && origin ? [pageUrl] : undefined), DOM_STORAGE_TIMEOUT_MS, [])
            : []) || [];
        const match = list.find(
          (c) =>
            c.name === name &&
            (!msg.domain || c.domain === msg.domain) &&
            (!msg.path || c.path === msg.path)
        );
        if (!disposed && !clientWs.closed) {
          clientWs.sendJson({
            type: "storageReveal",
            id: replyId,
            kind,
            name,
            domain: match ? String(match.domain || "") : String(msg.domain || ""),
            path: match ? String(match.path || "/") : String(msg.path || ""),
            value: match ? String(match.value ?? "") : null,
            error: match ? null : "Cookie not found",
          });
        }
        return;
      }
      if ((kind === "localStorage" || kind === "sessionStorage") && origin) {
        const entries = await readDomStorageEntries(origin, kind === "localStorage");
        const pair = entries.find(([k]) => String(k) === name);
        if (!disposed && !clientWs.closed) {
          clientWs.sendJson({
            type: "storageReveal",
            id: replyId,
            kind,
            name,
            value: pair ? String(pair[1] ?? "") : null,
            error: pair ? null : "Storage item not found",
          });
        }
        return;
      }
      clientWs.sendJson({ type: "storageReveal", id: replyId, kind, name, value: null, error: "Unsupported kind" });
    } catch (err) {
      if (!disposed && !clientWs.closed) {
        clientWs.sendJson({
          type: "storageReveal",
          id: replyId,
          kind,
          name,
          value: null,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  function captureStreamWrite(page = activePage) {
    // Capture before enqueueing, not when a later dispatch finally begins.
    const assertLocal = () => {
      if (disposed || suspended || !isTakeoverHeld(viewerId) ||
          activePage !== page || page?.isClosed?.()) {
        const error = new Error("Takeover or tab changed; action did not start");
        error.code = ERROR_CODES.HUMAN_TAKEOVER_ACTIVE;
        throw error;
      }
    };
    try {
      assertLocal();
      const guard = captureWrite?.(page);
      return {
        run: async operation => {
          assertLocal();
          if (!guard) return operation(assertLocal);
          return guard.run(assertCurrent => operation(() => { assertLocal(); assertCurrent(); }));
        },
      };
    } catch (error) {
      return { run: () => Promise.reject(error) };
    }
  }

  async function handleSetViewport(msg) {
    const replyId = msg.id ?? null;
    if (!isTakeoverHeld(viewerId)) {
      clientWs.sendJson({
        type: "viewportChanged",
        id: replyId,
        error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before changing viewport preset" },
      });
      return;
    }
    if (!activePage || typeof activePage.setViewportSize !== "function") {
      clientWs.sendJson({
        type: "viewportChanged",
        id: replyId,
        error: { message: "Active page does not support viewport resize" },
      });
      return;
    }
    const width = clampInt(msg.width, { min: 320, max: 3840, fallback: 1280 });
    const height = clampInt(msg.height, { min: 240, max: 2160, fallback: 800 });
    try {
      notifyInputActivityThrottled();
      const target = activePage;
      const guard = captureStreamWrite(target);
      const journal = getTakeoverJournal?.();
      await guard.run(async assertCurrent => {
        assertCurrent();
        await target.setViewportSize({ width, height });
        journal?.recordViewport(width, height);
      });
      if (!disposed && !clientWs.closed) {
        clientWs.sendJson({ type: "viewportChanged", id: replyId, width, height, error: null });
      }
    } catch (err) {
      if (!disposed && !clientWs.closed) {
        clientWs.sendJson({
          type: "viewportChanged",
          id: replyId,
          error: { message: err instanceof Error ? err.message : String(err) },
        });
      }
    }
  }

  async function detachCurrentCdp() {
    screencastGen += 1;
    domStorageUsers = 0;
    domStorageEnablePromise = null;
    clearTimers();
    initialScreenshotPending = false;
    latestFrame = null;
    lastSentEncoded = "";
    pendingChromiumAckId = null;
    inflightRequests.clear();
    domainsEnabled = { page: false, runtime: false, log: false, network: false };

    if (activePage && pageCloseListener) {
      activePage.off?.("close", pageCloseListener);
      pageCloseListener = null;
    }
    if (activePage && pageFileChooserListener) {
      activePage.off?.("filechooser", pageFileChooserListener);
      pageFileChooserListener = null;
    }
    pendingFileChooser = null;

    const prevSession = cdpSession;
    cdpSession = null;
    const prevListeners = cdpListeners;
    cdpListeners = [];
    const wasActive = screencastActive;
    screencastActive = false;

    if (prevSession) {
      for (const [evt, fn] of prevListeners) {
        prevSession.off?.(evt, fn);
      }
      if (wasActive) {
        await prevSession.send("Page.stopScreencast", {}).catch(() => {});
      }
      await prevSession.detach?.().catch(() => {});
    }
  }

  function bindCdpEvents(session) {
    const add = (evt, fn) => {
      session.on(evt, fn);
      cdpListeners.push([evt, fn]);
    };

    // 1. Page.screencastFrame
    add("Page.screencastFrame", (params) => {
      if (disposed || !params) return;
      if (initialFrameTimer) {
        clearTimeout(initialFrameTimer);
        initialFrameTimer = null;
      }
      const encodedFrame = String(params.data || "");
      const sessionId = Number(params.sessionId);
      // 1-LATEST-ACK: always track only the latest Chromium frame sessionId (never burst multiple ACKs).
      if (Number.isFinite(sessionId)) {
        pendingChromiumAckId = sessionId;
      }
      latestFrame = { encodedFrame, meta: params.metadata || null };
      tryFlushFrame();
    });

    // 2. Page.frameNavigated
    add("Page.frameNavigated", (params) => {
      if (disposed || !params?.frame || params.frame.parentId) return;
      clientWs.sendJson({ type: "navigated", url: String(params.frame.url || "") });
      if (activePage) refreshPageTitle(activePage);
    });

    // 3-5. Console / Exception / Log
    const forwardLog = (method, params) => {
      if (disposed || !cfg.enableLogs) return;
      const rawLevel =
        method === "Runtime.exceptionThrown"
          ? "error"
          : method === "Log.entryAdded"
          ? String(params?.entry?.level || "info").toLowerCase()
          : String(params?.type || "log").toLowerCase();
      const level =
        rawLevel === "error" || rawLevel === "assert"
          ? "error"
          : rawLevel === "warning" || rawLevel === "warn"
          ? "warn"
          : rawLevel === "info" || rawLevel === "debug"
          ? "info"
          : "log";
      const isErr = level === "error";
      const source =
        method === "Runtime.exceptionThrown"
          ? "exception"
          : method === "Log.entryAdded"
          ? "browser"
          : "console";
      const text =
        method === "Runtime.exceptionThrown"
          ? String(
              params?.exceptionDetails?.exception?.description ||
                params?.exceptionDetails?.text ||
                "Uncaught exception"
            )
          : method === "Log.entryAdded"
          ? String(params?.entry?.text || "")
          : (params?.args || []).map((a) => a?.value ?? a?.description ?? "").join(" ");
      if (text) {
        clientWs.sendJson({ type: "log", text: text.slice(0, 500), isErr, level, source, ts: Date.now() });
      }
    };
    add("Runtime.consoleAPICalled", (p) => forwardLog("Runtime.consoleAPICalled", p));
    add("Runtime.exceptionThrown", (p) => forwardLog("Runtime.exceptionThrown", p));
    add("Log.entryAdded", (p) => forwardLog("Log.entryAdded", p));

    // 6-9. Network events (redact sensitive query tokens, URL credentials, headers, and POST secrets)
    add("Network.requestWillBeSent", (params) => {
      if (disposed || !cfg.enableNetwork || !params?.requestId) return;
      const reqId = String(params.requestId);
      const reqObj = params.request || {};
      const url = String(reqObj.url || "");
      if (url.startsWith("data:") || url.startsWith("blob:")) return;
      const maskedUrl = maskSensitiveUrl(url).slice(0, 512);
      const rawPostData = typeof reqObj.postData === "string" ? reqObj.postData.slice(0, 4096) : "";
      inflightRequests.set(reqId, {
        method: String(reqObj.method || "GET").slice(0, 12),
        url: maskedUrl,
        resourceType: String(params.type || "Other").slice(0, 24),
        reqHeaders: maskSensitiveHeaders(reqObj.headers),
        hasPostData: Boolean(reqObj.hasPostData || reqObj.postData),
        postData: rawPostData ? maskSensitivePostData(rawPostData).slice(0, 4096) : "",
        startedAt: Date.now(),
      });
      if (inflightRequests.size > MAX_NET_CACHE) {
        inflightRequests.delete(inflightRequests.keys().next().value);
      }
    });

    add("Network.responseReceived", (params) => {
      if (disposed || !cfg.enableNetwork || !params?.requestId) return;
      const reqId = String(params.requestId);
      const prev = inflightRequests.get(reqId);
      const resp = params.response || {};
      const finalUrl = String(resp.url || prev?.url || "");
      if (!finalUrl || finalUrl.startsWith("data:") || finalUrl.startsWith("blob:")) {
        inflightRequests.delete(reqId);
        return;
      }
      const now = Date.now();
      const status = Number(resp.status || 0);
      clientWs.sendJson({
        type: "net",
        reqId,
        method: prev?.method || "GET",
        url: maskSensitiveUrl(finalUrl).slice(0, 512),
        status,
        statusText: String(resp.statusText || "").slice(0, 48),
        resourceType: String(params.type || prev?.resourceType || "Other").slice(0, 24),
        durationMs: prev ? Math.max(0, now - prev.startedAt) : 0,
        encodedDataLength: Number(resp.encodedDataLength || 0),
        reqHeaders: prev?.reqHeaders || {},
        resHeaders: maskSensitiveHeaders(resp.headers),
        hasPostData: Boolean(prev?.hasPostData),
        postData: prev?.postData || "",
        failed: status >= 400 || status === 0,
        errorText: null,
        ts: now,
      });
    });

    add("Network.loadingFinished", (params) => {
      if (disposed || !cfg.enableNetwork || !params?.requestId) return;
      const reqId = String(params.requestId);
      const prev = inflightRequests.get(reqId);
      inflightRequests.delete(reqId);
      const now = Date.now();
      clientWs.sendJson({
        type: "netFinished",
        reqId,
        encodedDataLength: Number(params.encodedDataLength || 0),
        durationMs: prev ? Math.max(0, now - prev.startedAt) : 0,
        ts: now,
      });
    });

    add("Network.loadingFailed", (params) => {
      if (disposed || !cfg.enableNetwork || !params?.requestId) return;
      const reqId = String(params.requestId);
      const prev = inflightRequests.get(reqId);
      inflightRequests.delete(reqId);
      if (!prev?.url) return;
      const now = Date.now();
      clientWs.sendJson({
        type: "net",
        reqId,
        method: prev.method || "GET",
        url: maskSensitiveUrl(String(prev.url)).slice(0, 512),
        status: 0,
        statusText: "",
        resourceType: String(params.type || prev.resourceType || "Other").slice(0, 24),
        durationMs: Math.max(0, now - prev.startedAt),
        encodedDataLength: 0,
        reqHeaders: prev.reqHeaders || {},
        resHeaders: {},
        hasPostData: Boolean(prev.hasPostData),
        postData: prev.postData || "",
        failed: true,
        errorText: String(params.errorText || "Network error").slice(0, 120),
        ts: now,
      });
    });
  }

  // One reservation per allocation; operation() resolves true only when it really succeeded.
  async function grow(kind, initial, operation) {
    const release = reserveGrowth?.(kind, initial);
    let succeeded = false;
    try {
      succeeded = await operation();
    } finally {
      if (succeeded) release?.(true);
      else release?.();
    }
  }

  async function attachToPage(requestedIndex, pinnedPage = undefined) {
    if (disposed || suspended) return;
    const pages = openPages();
    for (const p of pages) trackBackgroundPage(p);
    if (pages.length === 0) {
      cleanup("No open pages in session");
      return;
    }
    const targetPage = pinnedPage ?? pages[Math.max(0, Math.min(pages.length - 1, Number(requestedIndex) || 0))];
    const myGen = ++attachGeneration;
    pageFramesSent = 0;
    await detachCurrentCdp();
    if (disposed || suspended || myGen !== attachGeneration) return;
    if (!openPages().includes(targetPage)) return;
    let session;
    try {
      session = await context.newCDPSession(targetPage);
    } catch {
      if (myGen === attachGeneration && !suspended) cleanup("Failed to attach CDPSession");
      return;
    }
    const currentIndex = openPages().indexOf(targetPage);
    if (disposed || suspended || myGen !== attachGeneration || currentIndex < 0) {
      await session.detach?.().catch(() => {});
      return;
    }
    activePage = targetPage;
    activePageIndex = currentIndex;
    cdpSession = session;
    supportsExtendedScreencast = true;
    bindCdpEvents(session);

    pageFileChooserListener = (chooser) => {
      if (disposed || suspended) return;
      pendingFileChooser = { chooser, page: targetPage };
      if (!clientWs.closed) {
        clientWs.sendJson({
          type: "fileChooserOpened",
          multiple: Boolean(chooser?.isMultiple?.()),
        });
      }
    };
    activePage.on?.("filechooser", pageFileChooserListener);

    pageCloseListener = () => {
      if (disposed || suspended) return;
      const remaining = openPages();
      if (remaining.length === 0) {
        cleanup("Active page closed");
        return;
      }
      const nextIdx = Math.min(activePageIndex, remaining.length - 1);
      void attachToPage(nextIdx).then(() => {
        if (!disposed && !suspended) {
          clientWs.sendJson({
            type: "pagesChanged",
            pages: describePages(),
            activePageIndex,
          });
        }
      });
    };
    activePage.on?.("close", pageCloseListener);

    const vp = typeof activePage.viewportSize === "function" ? activePage.viewportSize() : null;
    if (typeof activePage.title === "function") {
      const quickTitle = await withTimeout(activePage.title().catch(() => ""), 200, "");
      if (quickTitle) pageTitles.set(activePage, String(quickTitle).slice(0, 128));
    }
    if (disposed || suspended || myGen !== attachGeneration) return;
    clientWs.sendJson({
      type: "ready",
      pageIndex: activePageIndex,
      url: typeof activePage.url === "function" ? activePage.url() : "",
      pages: describePages(),
      viewport: vp || { ...DEFAULT_VIEWPORT },
      viewerId,
      capabilities: { ping: true, clipboard: true, tabs: true, capturePng: true, upload: true, timeline: true },
    });
    if (started) {
      enableRequiredDomains();
      applyScreencastParams(cfg);
      ensureTelemetryTimer();
    }
  }

  const onContextPage = (newPg) => {
    if (disposed || suspended) return;
    if (newPg) trackBackgroundPage(newPg);
    clientWs.sendJson({
      type: "pagesChanged",
      pages: describePages(),
      activePageIndex,
    });
  };
  context?.on?.("page", onContextPage);

  // Detaches context/page/CDP listeners before a browser context reset WITHOUT closing clientWs.
  async function suspendForContextReset() {
    if (disposed) return;
    suspended = true;
    attachGeneration += 1;
    context?.off?.("page", onContextPage);
    clearBackgroundPageListeners();
    await detachCurrentCdp();
    activePage = null;
    activePageIndex = 0;
    context = null;
  }

  // Re-attaches the live stream to a freshly created BrowserContext after page 0 is ready.
  async function rebindContext(newContext) {
    if (disposed || !newContext) return;
    context = newContext;
    suspended = false;
    context?.on?.("page", onContextPage);
    await attachToPage(0);
  }

  function cleanup(reason = "closed") {
    if (disposed) return;
    disposed = true;
    stopTelemetryTimer();
    context?.off?.("page", onContextPage);
    clearBackgroundPageListeners();
    sentAtBySeq.clear();
    rttSamples = [];
    void detachCurrentCdp();
    if (!clientWs.closed) {
      clientWs.sendJson({ type: "closed", reason });
      clientWs.close(WS_CLOSE.NORMAL);
    }
    onDispose?.(reason);
  }

  function demoteFromHd(reason = "resource_pressure") {
    if (disposed || !cfg.hd) return false;
    cfg.hd = false;
    cfg.requestedQuality = 68;
    cfg.activeQuality = 68;
    cfg.requestedMaxWidth = Math.min(cfg.requestedMaxWidth, 1280);
    cfg.activeMaxWidth = cfg.requestedMaxWidth;
    cfg.requestedMaxHeight = Math.min(cfg.requestedMaxHeight, 800);
    cfg.activeMaxHeight = cfg.requestedMaxHeight;
    cfg.targetFps = Math.min(cfg.targetFps, 16);
    cfg.maxFrameBytes = 140 * 1024;
    if (started && cdpSession) {
      applyScreencastParams(cfg);
    }
    if (!clientWs.closed) {
      clientWs.sendJson({ type: "hdDemoted", reason });
    }
    return true;
  }

  const PRE_CLICK_FLUSH_MS = 60;
  let cdpDispatchChain = null;

  async function resolveBrowserContextId() {
    if (!context || !cdpSession) return "";
    const cached = cachedBrowserContextIds.get(context);
    if (typeof cached === "string") return cached;
    try {
      const info = await withTimeout(cdpSession.send("Target.getTargetInfo"), CLIPBOARD_TIMEOUT_MS, null);
      const ctxId = typeof info?.targetInfo?.browserContextId === "string" ? info.targetInfo.browserContextId : "";
      if (ctxId) {
        cachedBrowserContextIds.set(context, ctxId);
      }
      return ctxId;
    } catch {
      return "";
    }
  }

  async function ensureClipboardPermissions(origin, assertCurrent = () => {}) {
    if (!origin || !context || !cdpSession) return false;
    let origins = grantedClipboardOrigins.get(context);
    if (!origins) {
      origins = new Set();
      grantedClipboardOrigins.set(context, origins);
    }
    if (origins.has(origin)) return true;
    try {
      // Use additive CDP Browser.setPermission (never Browser.grantPermissions / context.grantPermissions,
      // which rejects all other origin permissions including loopback-network for --local-ports).
      // Grant both sanitized (allowWithoutSanitization: false, checked by navigator.clipboard.writeText)
      // and unsanitized clipboard-write alongside clipboard-read.
      const browserContextId = await resolveBrowserContextId();
      assertCurrent();
      const currentCdp = cdpSession;
      if (!currentCdp) return false;
      const base = browserContextId ? { origin, browserContextId } : { origin };
      // Retain the raw context mutation until every permission RPC settles.
      const results = await Promise.allSettled([
          currentCdp.send("Browser.setPermission", {
            permission: { name: "clipboard-read", allowWithoutSanitization: true },
            setting: "granted",
            ...base,
          }),
          currentCdp.send("Browser.setPermission", {
            permission: { name: "clipboard-write", allowWithoutSanitization: false },
            setting: "granted",
            ...base,
          }),
          currentCdp.send("Browser.setPermission", {
            permission: { name: "clipboard-write", allowWithoutSanitization: true },
            setting: "granted",
            ...base,
          }),
        ]);
      if (results.some(r => r.status === "rejected")) return false;
      origins.add(origin);
      return true;
    } catch {
      return false;
    }
  }

  async function readRemoteSelection(page) {
    if (!page || typeof page.evaluate !== "function") return { text: "", isPassword: false };
    try {
      const res = await withTimeout(
        page.evaluate(() => {
          let win = window;
          let doc = document;
          let el = doc.activeElement;
          while (el) {
            if (el.shadowRoot && el.shadowRoot.activeElement) {
              el = el.shadowRoot.activeElement;
              continue;
            }
            if (el.tagName === "IFRAME") {
              try {
                if (el.contentWindow && el.contentDocument) {
                  win = el.contentWindow;
                  doc = el.contentDocument;
                  el = doc.activeElement;
                  continue;
                }
              } catch {
                break;
              }
            }
            break;
          }
          if (el && (el.tagName === "TEXTAREA" || el.tagName === "INPUT")) {
            const type = String(el.type || "").toLowerCase();
            if (type === "password") return { text: "", isPassword: true };
            if (typeof el.selectionStart === "number" && typeof el.selectionEnd === "number" && el.selectionEnd > el.selectionStart) {
              return { text: String(el.value || "").slice(el.selectionStart, el.selectionEnd), isPassword: false };
            }
          }
          const sel = win.getSelection?.();
          return { text: sel ? String(sel.toString() || "") : "", isPassword: false };
        }),
        800,
        { text: "", isPassword: false }
      );
      if (typeof res === "string") return { text: res, isPassword: false };
      return {
        text: typeof res?.text === "string" ? res.text : "",
        isPassword: Boolean(res?.isPassword),
      };
    } catch {
      return { text: "", isPassword: false };
    }
  }

  async function readRemoteClipboard(page, origin, assertCurrent = () => {}) {
    if (!origin || !page || typeof page.evaluate !== "function") return null;
    await ensureClipboardPermissions(origin, assertCurrent);
    try {
      assertCurrent();
      const val = await withTimeout(
        page.evaluate(async () => {
          if (!window.isSecureContext || !navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
            return null;
          }
          return await navigator.clipboard.readText();
        }),
        CLIPBOARD_TIMEOUT_MS,
        null
      );
      return typeof val === "string" ? val : null;
    } catch {
      return null;
    }
  }

  async function writeRemoteClipboard(page, origin, text, assertCurrent = () => {}) {
    if (!origin || !page || typeof page.evaluate !== "function") return false;
    await ensureClipboardPermissions(origin, assertCurrent);
    try {
      assertCurrent();
      const ok = await page.evaluate(async (value) => {
          if (!window.isSecureContext || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
            return false;
          }
          await navigator.clipboard.writeText(value);
          return true;
        }, text);
      return Boolean(ok);
    } catch {
      return false;
    }
  }

  function schedulePostClickClipboardSync() {
    cancelPostClickClipboardSync();
    if (disposed || suspended || !isTakeoverHeld(viewerId)) return;
    const targetPage = activePage;
    const pageUrl = typeof targetPage?.url === "function" ? targetPage.url() : "";
    const origin = parseHttpOrigin(pageUrl);
    if (!origin || typeof targetPage?.evaluate !== "function") return;
    const seq = clipboardSyncSeq;
    const guard = captureStreamWrite(targetPage);
    clipboardSyncTimer = setTimeout(() => {
      clipboardSyncTimer = null;
      if (seq !== clipboardSyncSeq || disposed || suspended || activePage !== targetPage || !isTakeoverHeld(viewerId) || clientWs.closed) return;
      void guard.run(async assertCurrent => {
        const clipText = await readRemoteClipboard(targetPage, origin, assertCurrent);
        assertCurrent();
        if (seq !== clipboardSyncSeq || disposed || suspended || activePage !== targetPage || !isTakeoverHeld(viewerId) || clientWs.closed) return;
        if (typeof clipText === "string" && clipText.length > 0 && clipText !== lastRemoteClipboardText) {
          lastRemoteClipboardText = clipText;
          clipboardSeeded = true;
          clientWs.sendJson({ type: "clipboardSync", text: clipText });
        }
      }).catch(() => {});
    }, POST_CLICK_CLIPBOARD_SYNC_DELAY_MS);
    clipboardSyncTimer.unref?.();
  }

  function handleClipboardPaste(msg) {
    const replyId = msg.id ?? null;
    if (!isTakeoverHeld(viewerId)) {
      if (replyId !== null) {
        clientWs.sendJson({
          type: "clipboardResult",
          id: replyId,
          op: "paste",
          ok: false,
          error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before pasting" },
        });
      }
      return;
    }
    const text = typeof msg.text === "string" ? msg.text : "";
    if (!text) {
      if (replyId !== null) {
        clientWs.sendJson({ type: "clipboardResult", id: replyId, op: "paste", ok: true, error: null });
      }
      return;
    }
    if (Buffer.byteLength(text, "utf8") > MAX_CLIPBOARD_BYTES) {
      if (replyId !== null) {
        clientWs.sendJson({
          type: "clipboardResult",
          id: replyId,
          op: "paste",
          ok: false,
          error: { message: "Clipboard payload exceeds 1 MiB limit" },
        });
      }
      return;
    }
    inputWakePending = true;
    notifyInputActivityThrottled();
    cancelPostClickClipboardSync();
    const guard = captureStreamWrite();
    enqueueCdpDispatch(() => guard.run(async assertCurrent => {
      if (disposed || clientWs.closed) return;
      if (!isTakeoverHeld(viewerId)) {
        if (replyId !== null) {
          clientWs.sendJson({
            type: "clipboardResult",
            id: replyId,
            op: "paste",
            ok: false,
            error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before pasting" },
          });
        }
        return;
      }
      await lastCdpInputPromise;
      assertCurrent();
      cancelPostClickClipboardSync();
      if (disposed || clientWs.closed || !isTakeoverHeld(viewerId)) return;
      const targetPage = activePage;
      getTakeoverJournal?.()?.noteInputActivity(targetPage, { method: "Input.insertText" });
      const pageUrl = typeof targetPage?.url === "function" ? targetPage.url() : "";
      const origin = parseHttpOrigin(pageUrl);
      const wroteClip = await writeRemoteClipboard(targetPage, origin, text, assertCurrent);
      if (disposed || clientWs.closed || !isTakeoverHeld(viewerId)) return;
      assertCurrent();
      if (wroteClip) {
        lastRemoteClipboardText = text;
        clipboardSeeded = true;
        assertCurrent();
        await sendCdp("Input.dispatchKeyEvent", {
          type: "rawKeyDown",
          key: "v",
          code: "KeyV",
          windowsVirtualKeyCode: 86,
          modifiers: 2,
          commands: ["Paste"],
        });
        assertCurrent();
        await sendCdp("Input.dispatchKeyEvent", {
          type: "keyUp",
          key: "v",
          code: "KeyV",
          windowsVirtualKeyCode: 86,
          modifiers: 2,
        });
      } else {
        let handled = false;
        if (targetPage && typeof targetPage.evaluate === "function") {
          try {
            assertCurrent();
            handled = Boolean(
              await targetPage.evaluate((value) => {
                  let doc = document;
                  let el = doc.activeElement;
                  while (el) {
                    if (el.shadowRoot && el.shadowRoot.activeElement) {
                      el = el.shadowRoot.activeElement;
                      continue;
                    }
                    if (el.tagName === "IFRAME") {
                      try {
                        if (el.contentDocument && el.contentDocument.activeElement) {
                          doc = el.contentDocument;
                          el = doc.activeElement;
                          continue;
                        }
                      } catch {
                        break;
                      }
                    }
                    break;
                  }
                  const target = el || doc.body || doc.documentElement;
                  if (!target || typeof ClipboardEvent !== "function" || typeof DataTransfer !== "function") {
                    return false;
                  }
                  const dt = new DataTransfer();
                  dt.setData("text/plain", value);
                  const ev = new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt });
                  return !target.dispatchEvent(ev);
                }, text)
            );
          } catch {
            handled = false;
          }
        }
        if (!handled && !disposed && isTakeoverHeld(viewerId)) {
          assertCurrent();
          await sendCdp("Input.insertText", { text });
        }
      }
      if (!disposed && !clientWs.closed && replyId !== null) {
        clientWs.sendJson({ type: "clipboardResult", id: replyId, op: "paste", ok: true, error: null });
      }
    }).catch(err => {
      if (replyId !== null && !disposed && !clientWs.closed) {
        clientWs.sendJson({ type: "clipboardResult", id: replyId, op: "paste", ok: false,
          error: { code: err.code || ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: err.message } });
      }
    }));
  }

  function handleClipboardCopy(msg) {
    const replyId = msg.id ?? null;
    const cut = Boolean(msg.cut);
    if (!isTakeoverHeld(viewerId)) {
      clientWs.sendJson({
        type: "clipboardData",
        id: replyId,
        op: cut ? "cut" : "copy",
        text: "",
        error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before copying" },
      });
      return;
    }
    inputWakePending = true;
    notifyInputActivityThrottled();
    cancelPostClickClipboardSync();
    const guard = captureStreamWrite();
    enqueueCdpDispatch(() => guard.run(async assertCurrent => {
      if (disposed || clientWs.closed) return;
      if (!isTakeoverHeld(viewerId)) {
        clientWs.sendJson({
          type: "clipboardData",
          id: replyId,
          op: cut ? "cut" : "copy",
          text: "",
          error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before copying" },
        });
        return;
      }
      await lastCdpInputPromise;
      assertCurrent();
      cancelPostClickClipboardSync();
      if (disposed || clientWs.closed || !isTakeoverHeld(viewerId)) return;
      const targetPage = activePage;
      const selInfo = await readRemoteSelection(targetPage);
      if (disposed || clientWs.closed || !isTakeoverHeld(viewerId)) return;
      const pageUrl = typeof targetPage?.url === "function" ? targetPage.url() : "";
      const origin = parseHttpOrigin(pageUrl);
      const beforeClip = origin ? await readRemoteClipboard(targetPage, origin, assertCurrent) : null;
      if (disposed || clientWs.closed || !isTakeoverHeld(viewerId)) return;
      const key = cut ? "x" : "c";
      const code = cut ? "KeyX" : "KeyC";
      const vk = cut ? 88 : 67;
      assertCurrent();
      await sendCdp("Input.dispatchKeyEvent", {
        type: "rawKeyDown",
        key,
        code,
        windowsVirtualKeyCode: vk,
        modifiers: 2,
        commands: [cut ? "Cut" : "Copy"],
      });
      assertCurrent();
      await sendCdp("Input.dispatchKeyEvent", {
        type: "keyUp",
        key,
        code,
        windowsVirtualKeyCode: vk,
        modifiers: 2,
      });
      if (cut) {
        getTakeoverJournal?.()?.noteInputActivity(targetPage, {
          method: "Input.dispatchKeyEvent",
          key: "x",
          modifiers: 2,
        });
      }
      const afterClip = origin ? await readRemoteClipboard(targetPage, origin, assertCurrent) : null;
      const clipChanged = typeof afterClip === "string" && afterClip !== beforeClip;
      let text = "";
      if (clipChanged) {
        text = afterClip;
      } else if (!selInfo.isPassword && selInfo.text.length > 0) {
        text = selInfo.text;
      }
      if (text) {
        lastRemoteClipboardText = text;
        clipboardSeeded = true;
      }
      if (!disposed && !clientWs.closed) {
        clientWs.sendJson({
          type: "clipboardData",
          id: replyId,
          op: cut ? "cut" : "copy",
          text,
          error: null,
        });
      }
    }).catch(err => {
      if (!disposed && !clientWs.closed) clientWs.sendJson({ type: "clipboardData",
        id: replyId, op: cut ? "cut" : "copy", text: "",
        error: { code: err.code || ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: err.message } });
    }));
  }

  function enqueueCdpDispatch(fn) {
    if (!cdpDispatchChain) {
      const res = fn();
      if (res && typeof res.then === "function") {
        const tail = res.catch(() => {});
        cdpDispatchChain = tail;
        void tail.finally(() => {
          if (cdpDispatchChain === tail) cdpDispatchChain = null;
        });
      }
      return;
    }
    const tail = cdpDispatchChain.then(fn, fn).catch(() => {});
    cdpDispatchChain = tail;
    void tail.finally(() => {
      if (cdpDispatchChain === tail) cdpDispatchChain = null;
    });
  }

  clientWs.onBinary((buf) => {
    if (disposed || buf.length < 6) return;
    if (buf[0] === STREAM_MAGIC && buf[1] === MSG_TYPE_ACK) {
      handleClientAck(buf.readUInt32BE(2));
    }
  });

  clientWs.onText((text) => {
    if (disposed) return;
    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "ack") {
      handleClientAck(msg.seq);
      return;
    }
    if (msg.type === "ping") {
      clientWs.sendJson({ type: "pong", ts: msg.ts ?? Date.now() });
      return;
    }
    if (msg.type === "clipboardPaste") {
      handleClipboardPaste(msg);
      return;
    }
    if (msg.type === "clipboardCopy") {
      handleClipboardCopy(msg);
      return;
    }
    if (msg.type === "selectPage") {
      if (!suspended) {
        if (isTakeoverHeld(viewerId)) {
          const journal = getTakeoverJournal?.();
          if (journal?.activeInputDirty && typeof journal.flushActiveInputBounded === "function") {
            void journal.flushActiveInputBounded(journal.lastInputPage || activePage, PRE_CLICK_FLUSH_MS);
          }
          const pages = openPages();
          const idx = Math.max(0, Math.min(pages.length - 1, Number(msg.pageIndex) || 0));
          const targetPg = pages[idx];
          journal?.recordTabEvent("switched", typeof targetPg?.url === "function" ? targetPg.url() : "", idx, targetPg);
        }
        void attachToPage(msg.pageIndex);
      }
      return;
    }
    if (msg.type === "takeover" && typeof msg.active === "boolean") {
      if (onTakeoverControl) {
        void Promise.resolve(onTakeoverControl(msg.active, viewerId)).catch(() => {});
      }
      return;
    }
    if (msg.type === "getResponseBody") {
      void handleGetResponseBody(msg);
      return;
    }
    if (msg.type === "getStorageSnapshot") {
      void handleGetStorageSnapshot(msg);
      return;
    }
    if (msg.type === "revealStorageItem") {
      void handleRevealStorageItem(msg);
      return;
    }
    if (msg.type === "setViewport") {
      void handleSetViewport(msg);
      return;
    }
    if (msg.type === "newPage") {
      void (async () => {
        const replyId = msg.id ?? null;
        if (!isTakeoverHeld(viewerId)) {
          clientWs.sendJson({
            type: "pageCreated",
            id: replyId,
            error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before opening a new tab" },
          });
          return;
        }
        if (!context || typeof context.newPage !== "function" || suspended) {
          clientWs.sendJson({ type: "pageCreated", id: replyId, error: { message: "Browser context unavailable" } });
          return;
        }
        try {
          notifyInputActivityThrottled();
          const guard = captureStreamWrite();
          await guard.run(assertCurrent => grow("tab", openPages().length === 0, async () => {
            const curVp = typeof activePage?.viewportSize === "function" ? activePage.viewportSize() : null;
            const targetContext = context;
            assertCurrent();
            const next = await targetContext.newPage();
            if (next.isClosed?.()) {
              clientWs.sendJson({
                type: "pageCreated",
                id: replyId,
                error: { code: ERROR_CODES.MAX_PAGES_EXCEEDED, message: "Maximum tabs per session reached" },
              });
              return false;
            }
            assertCurrent();
            await next.setViewportSize?.(curVp || { width: 1280, height: 800 }).catch(() => {});
            trackBackgroundPage(next);
            let loaded = true;
            if (typeof msg.url === "string" && /^https?:\/\//i.test(msg.url.trim())) {
              assertCurrent();
              await next.goto(msg.url.trim(), { waitUntil: "domcontentloaded", timeout: 15_000 })
                .catch(() => { loaded = false; });
            }
            const updated = openPages();
            const idx = updated.indexOf(next);
            assertCurrent();
            if (idx < 0) throw new Error("New tab closed before it could be selected");
            getTakeoverJournal?.()?.recordTabEvent("opened", typeof next.url === "function" ? next.url() : "", idx, next);
            await attachToPage(idx, next);
            if (!disposed && !clientWs.closed) {
              clientWs.sendJson({
                type: "pageCreated",
                id: replyId,
                pageIndex: activePageIndex,
                pages: describePages(),
                error: null,
              });
            }
            return loaded;
          }));
        } catch (err) {
          if (!disposed && !clientWs.closed) {
            clientWs.sendJson({
              type: "pageCreated",
              id: replyId,
              error: { ...(err?.code ? { code: err.code } : {}), message: err instanceof Error ? err.message : String(err) },
            });
          }
        }
      })();
      return;
    }
    if (msg.type === "closePage") {
      void (async () => {
        const replyId = msg.id ?? null;
        if (!isTakeoverHeld(viewerId)) {
          clientWs.sendJson({
            type: "pageClosed",
            id: replyId,
            error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before closing tabs" },
          });
          return;
        }
        const pages = openPages();
        if (pages.length <= 1) {
          clientWs.sendJson({
            type: "pageClosed",
            id: replyId,
            error: { message: "Cannot close the last open tab; terminate the session instead" },
          });
          return;
        }
        const idx = msg.pageIndex !== undefined && msg.pageIndex !== null ? Number(msg.pageIndex) : activePageIndex;
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          clientWs.sendJson({ type: "pageClosed", id: replyId, error: { message: "Invalid tab index" } });
          return;
        }
        try {
          notifyInputActivityThrottled();
          const target = pages[idx];
          const closedUrl = typeof target.url === "function" ? target.url() : "";
          const guard = captureStreamWrite();
          const journal = getTakeoverJournal?.();
          await guard.run(async assertCurrent => {
            assertCurrent();
            if (!openPages().includes(target)) throw new Error("Selected tab no longer exists");
            await target.close();
            journal?.recordTabEvent("closed", closedUrl, idx, target);
          });
          if (!disposed && !clientWs.closed) {
            clientWs.sendJson({
              type: "pageClosed",
              id: replyId,
              remaining: openPages().length,
              pages: describePages(),
              activePageIndex,
              error: null,
            });
          }
        } catch (err) {
          if (!disposed && !clientWs.closed) {
            clientWs.sendJson({
              type: "pageClosed",
              id: replyId,
              error: { message: err instanceof Error ? err.message : String(err) },
            });
          }
        }
      })();
      return;
    }
    if (msg.type === "capturePng") {
      void (async () => {
        const replyId = msg.id ?? null;
        if (!cdpSession || disposed) {
          clientWs.sendJson({ type: "pngCaptured", id: replyId, data: "", error: "No active page" });
          return;
        }
        try {
          const res = await withTimeout(
            cdpSession.send("Page.captureScreenshot", { format: "png" }),
            10_000,
            null
          );
          if (disposed || clientWs.closed) return;
          if (!res || typeof res.data !== "string" || !res.data) {
            clientWs.sendJson({ type: "pngCaptured", id: replyId, data: "", error: "PNG capture failed" });
            return;
          }
          clientWs.sendJson({ type: "pngCaptured", id: replyId, data: res.data, error: null });
        } catch (err) {
          if (!disposed && !clientWs.closed) {
            clientWs.sendJson({
              type: "pngCaptured",
              id: replyId,
              data: "",
              error: err instanceof Error ? err.message : String(err),
            });
          }
        }
      })();
      return;
    }
    if (msg.type === "getTimeline") {
      const replyId = msg.id ?? null;
      const events = typeof getActionHistory === "function" ? getActionHistory() : [];
      clientWs.sendJson({
        type: "timelineSnapshot",
        id: replyId,
        events: Array.isArray(events) ? events.slice(-200) : [],
      });
      return;
    }
    if (msg.type === "start" || msg.type === "reconfigure") {
      const prevQuality = cfg.requestedQuality;
      const prevWidth = cfg.requestedMaxWidth;
      const prevHeight = cfg.requestedMaxHeight;
      const prevFps = cfg.targetFps;
      const prevMaxBytes = cfg.maxFrameBytes;
      const prevFormat = cfg.format;
      const prevHd = cfg.hd;
      const prevBinary = cfg.binary;
      const wasActive = screencastActive;
      started = true;
      updateConfigFromMsg(msg);
      const videoParamsChanged =
        msg.type === "start" ||
        !wasActive ||
        cfg.requestedQuality !== prevQuality ||
        cfg.requestedMaxWidth !== prevWidth ||
        cfg.requestedMaxHeight !== prevHeight ||
        cfg.targetFps !== prevFps ||
        cfg.maxFrameBytes !== prevMaxBytes ||
        cfg.format !== prevFormat ||
        cfg.hd !== prevHd ||
        cfg.binary !== prevBinary;
      if (cdpSession) {
        enableRequiredDomains();
        if (videoParamsChanged) {
          // Reset sliding minRtt window on tier change so prior small Grid frames never sabotage HD.
          rttSamples = [];
          minRttMs = 0;
          ewmaRttMs = Math.min(ewmaRttMs, 100);
          pageFramesSent = 0;
          initialScreenshotPending = false;
          if (paceTimer) {
            clearTimeout(paceTimer);
            paceTimer = null;
          }
          lastPacedAt = 0;
          applyScreencastParams(cfg);
        }
        ensureTelemetryTimer();
      }
      return;
    }
    if (msg.type === "stop") {
      screencastGen += 1;
      started = false;
      screencastActive = false;
      initialScreenshotPending = false;
      latestFrame = null;
      lastSentEncoded = "";
      clearTimers();
      stopTelemetryTimer();
      flushPendingChromiumAck();
      void sendCdp("Page.stopScreencast");
      if (domainsEnabled.network) {
        domainsEnabled.network = false;
        cfg.enableNetwork = false;
        inflightRequests.clear();
        void sendCdp("Network.disable");
      }
      if (domainsEnabled.runtime) {
        domainsEnabled.runtime = false;
        cfg.enableLogs = false;
        void sendCdp("Runtime.disable");
      }
      if (domainsEnabled.log) {
        domainsEnabled.log = false;
        cfg.enableLogs = false;
        void sendCdp("Log.disable");
      }
      return;
    }
    if (msg.type === "cdp" && typeof msg.method === "string") {
      if (!ALLOWED_CDP_METHODS.has(msg.method)) return;
      if (!READ_ONLY_CDP_METHODS.has(msg.method) && !isTakeoverHeld(viewerId)) {
        if (msg.id !== null && msg.id !== undefined) {
          clientWs.sendJson({
            type: "cdpResult",
            id: msg.id,
            result: null,
            error: { code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, message: "Take control before dispatching input" },
          });
        }
        return;
      }
      const params = msg.params && typeof msg.params === "object" ? msg.params : {};
      if (
        msg.method === "Input.insertText" ||
        (msg.method === "Input.dispatchKeyEvent" && (params.type === "keyDown" || params.type === "rawKeyDown")) ||
        (msg.method === "Input.dispatchMouseEvent" &&
          (params.type === "mousePressed" || params.type === "mouseReleased"))
      ) {
        inputWakePending = true;
      } else if (msg.method === "Input.dispatchMouseEvent" && params.type === "mouseWheel") {
        const now = Date.now();
        if (now - lastWheelAt >= 200) inputWakePending = true;
        lastWheelAt = now;
      }
      const isReadOnly = READ_ONLY_CDP_METHODS.has(msg.method);
      if (!isReadOnly) {
        notifyInputActivityThrottled();
      }
      const isLeftPress =
        msg.method === "Input.dispatchMouseEvent" &&
        params.type === "mousePressed" &&
        (params.button === "left" || !params.button);
      const isLeftRelease =
        msg.method === "Input.dispatchMouseEvent" &&
        params.type === "mouseReleased" &&
        (params.button === "left" || !params.button);
      const isKeyDown =
        msg.method === "Input.dispatchKeyEvent" && (params.type === "keyDown" || params.type === "rawKeyDown");
      const isActivateKeyUp =
        msg.method === "Input.dispatchKeyEvent" &&
        params.type === "keyUp" &&
        (params.key === "Enter" || params.key === " ");
      const isToolbarNav =
        msg.method === "Page.navigate" ||
        msg.method === "Page.reload" ||
        msg.method === "Page.navigateToHistoryEntry";
      const isFocusChangingInput =
        !isReadOnly &&
        (isLeftPress || isToolbarNav || (isKeyDown && (params.key === "Tab" || params.key === "Enter")));

      const requestedPage = activePage;
      const guard = isReadOnly ? null : captureStreamWrite(requestedPage);
      enqueueCdpDispatch(() => {
        if (disposed) return;
        const rejectQueuedTakeover = err => {
          if (!disposed && msg.id !== null && msg.id !== undefined) {
            clientWs.sendJson({
              type: "cdpResult", id: msg.id, result: null,
              error: { code: err?.code || ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
                message: err?.message || "Takeover or tab changed before dispatch" },
            });
          }
        };
        if (isReadOnly) {
          if (activePage !== requestedPage) { rejectQueuedTakeover(); return; }
          void sendCdp(msg.method, params, msg.id ?? null);
          return;
        }
        const journal = getTakeoverJournal?.();
        const needsSeed = Boolean(isLeftPress && !clipboardSeeded && requestedPage);
        const needsFlush = Boolean(journal && isFocusChangingInput && journal.activeInputDirty &&
          typeof journal.flushActiveInputBounded === "function");
        const dispatch = async assertCurrent => {
          assertCurrent();
          if (needsSeed) {
            clipboardSeeded = true;
            const pageUrl = typeof requestedPage?.url === "function" ? requestedPage.url() : "";
            const origin = parseHttpOrigin(pageUrl);
            if (origin) {
              const val = await readRemoteClipboard(requestedPage, origin, assertCurrent);
              if (typeof val === "string" && !lastRemoteClipboardText) lastRemoteClipboardText = val;
            }
            assertCurrent();
          }
          if (needsFlush) {
            await journal.flushActiveInputBounded(requestedPage, PRE_CLICK_FLUSH_MS);
            assertCurrent();
          }
          if (journal) {
            if (isLeftPress) journal.recordClickAt(requestedPage, params.x, params.y);
            else if (msg.method === "Input.insertText" || isKeyDown) {
              journal.noteInputActivity(requestedPage, { method: msg.method, key: params.key, modifiers: params.modifiers });
            } else if (isToolbarNav) journal.recordToolbarNavigation(msg.method, params.url || "");
          }
          assertCurrent();
          const pending = sendCdp(msg.method, params, msg.id ?? null);
          if (isLeftRelease || isActivateKeyUp) schedulePostClickClipboardSync();
          // HTTP/WS control may change before this settles. The writer lease remains held.
          const result = await pending;
          return Boolean(result) && !result.errorText;
        };
        // Headroom is asked before the journal records a navigation: a refused one never happened.
        const raw = guard.run(isToolbarNav
          ? assertCurrent => grow("navigation", openPages().length <= 1, () => dispatch(assertCurrent))
          : dispatch).catch(rejectQueuedTakeover);
        if (needsSeed || needsFlush) return raw;
        // Normal CDP commands are sent synchronously in order; overlapping raw
        // sends share the same human epoch's writer lease until all have settled.
      });
    }
  });

  clientWs.onDrain(() => {
    if (!disposed) tryFlushFrame();
  });
  clientWs.onClose(() => cleanup("Client closed"));

  void attachToPage(initialPageIndex);

  return {
    cleanup,
    suspendForContextReset,
    rebindContext,
    demoteFromHd,
    isHd() {
      return Boolean(cfg.hd);
    },
    getTelemetry,
    notifyTakeover(active, reason = "") {
      if (!disposed && !clientWs.closed) {
        clientWs.sendJson({ type: "takeoverChanged", active, reason });
      }
    },
    notifyAgentAction(action) {
      if (!disposed && !clientWs.closed && action && typeof action === "object") {
        clientWs.sendJson({
          type: "agentAction",
          name: String(action.name || "").slice(0, 64),
          detail: action.detail ? String(action.detail).slice(0, 96) : "",
          at: String(action.at || new Date().toISOString()),
        });
      }
    },
    notifyTimelineEvent(event) {
      if (!disposed && !clientWs.closed && event && typeof event === "object") {
        clientWs.sendJson({
          type: "timelineEvent",
          event,
        });
      }
    },
    consumePendingFileChooser(expectedPage = undefined) {
      if (!pendingFileChooser || pendingFileChooser.page?.isClosed?.()) {
        pendingFileChooser = null;
        return null;
      }
      if (expectedPage !== undefined && pendingFileChooser.page !== expectedPage) return null;
      const out = pendingFileChooser;
      pendingFileChooser = null;
      return out;
    },
    // Moves the screencast to the tab the agent made active (newTab/switchTab/closeTab/waitForPopup),
    // unless a human holds Takeover, who then owns tab selection.
    followPage(requestedIndex, pinnedPage = undefined) {
      if (disposed || suspended || isTakeoverHeld(viewerId)) return Promise.resolve();
      const target = pinnedPage ?? openPages()[Number(requestedIndex)];
      // Compare with an in-flight follow first: activePage only changes once the CDP attach resolves.
      if (!target || target === (followTarget || activePage)) return Promise.resolve();
      followTarget = target;
      return attachToPage(requestedIndex, target).finally(() => {
        if (followTarget === target) followTarget = null;
      });
    },
    getActivePage() {
      return activePage && !activePage.isClosed?.() && openPages().includes(activePage) ? activePage : null;
    },
    get activePageIndex() {
      return openPages().indexOf(activePage);
    },
    get viewerId() {
      return viewerId;
    },
  };
}
