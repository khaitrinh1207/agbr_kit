// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import EventEmitter from "node:events";
import test from "node:test";
import {
  CODEC_JPEG,
  CODEC_WEBP,
  FRAME_HEADER_BYTES,
  MSG_TYPE_ACK,
  MSG_TYPE_FRAME,
  STREAM_MAGIC,
  acceptWebSocket,
  attachSessionStream,
  encodeBinaryScreencastWsFrame,
} from "../src/stream.mjs";

function makeMockClientWs() {
  const handlers = { text: [], binary: [], close: [], drain: [] };
  const sentJson = [];
  const sentRawFrames = [];
  let closed = false;
  return {
    sentJson,
    sentRawFrames,
    get closed() {
      return closed;
    },
    get bufferedAmount() {
      return 0;
    },
    sendJson(obj) {
      sentJson.push(obj);
      return true;
    },
    sendRawFrame(buf) {
      sentRawFrames.push(buf);
      return true;
    },
    close() {
      if (closed) return;
      closed = true;
      for (const fn of handlers.close) fn("closed");
    },
    onText(fn) {
      handlers.text.push(fn);
    },
    onBinary(fn) {
      handlers.binary.push(fn);
    },
    onClose(fn) {
      handlers.close.push(fn);
    },
    onDrain(fn) {
      handlers.drain.push(fn);
    },
    emitText(obj) {
      const s = JSON.stringify(obj);
      for (const fn of handlers.text) fn(s);
    },
    emitAck(seq) {
      const buf = Buffer.alloc(6);
      buf[0] = STREAM_MAGIC;
      buf[1] = MSG_TYPE_ACK;
      buf.writeUInt32BE(seq, 2);
      for (const fn of handlers.binary) fn(buf);
    },
  };
}

function makeMockCdpSession() {
  const ee = new EventEmitter();
  const sentCommands = [];
  let detached = false;
  return {
    sentCommands,
    get detached() {
      return detached;
    },
    on: (evt, fn) => ee.on(evt, fn),
    off: (evt, fn) => ee.off(evt, fn),
    emit: (evt, params) => ee.emit(evt, params),
    send: async (method, params = {}) => {
      sentCommands.push({ method, params });
      if (method === "Page.getNavigationHistory") {
        return { currentIndex: 0, entries: [{ id: 1, url: "https://example.com/" }] };
      }
      return {};
    },
    detach: async () => {
      detached = true;
    },
  };
}

test("encodeBinaryScreencastWsFrame packs 24-byte header and JPEG payload", () => {
  const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const frame = encodeBinaryScreencastWsFrame({
    seq: 7,
    flags: 1,
    deviceWidth: 1280,
    deviceHeight: 720,
    offsetTop: 0,
    pageScaleFactor: 1.5,
    sentAtMs: 1700000000000,
    jpegBuf: jpeg,
  });
  assert.equal(frame[0], 0x82); // FIN + binary
  assert.equal(frame[1], FRAME_HEADER_BYTES + jpeg.length);
  const h = 2;
  assert.equal(frame[h], STREAM_MAGIC);
  assert.equal(frame[h + 1], MSG_TYPE_FRAME);
  assert.equal(frame[h + 2], 1);
  assert.equal(frame.readUInt32BE(h + 4), 7);
  assert.equal(frame.readUInt16BE(h + 8), 1280);
  assert.equal(frame.readUInt16BE(h + 10), 720);
  assert.equal(frame.readUInt16BE(h + 14), 150);
  assert.deepEqual(frame.subarray(h + FRAME_HEADER_BYTES), jpeg);
});

test("attachSessionStream works directly over CDPSession with 8 events, multi-tab switch, Takeover gating, and IME", async () => {
  const cdpByPage = new Map();
  const makePage = (url) => {
    const p = new EventEmitter();
    p.url = () => url;
    p.isClosed = () => false;
    return p;
  };
  const primaryPage = makePage("https://tab0.example/");
  const secondaryPage = makePage("https://tab1.example/");
  const context = new EventEmitter();
  context.pages = () => [primaryPage, secondaryPage];
  context.newCDPSession = async (page) => {
    const s = makeMockCdpSession();
    cdpByPage.set(page, s);
    return s;
  };

  let takeoverHeld = false;
  let inputActivityCount = 0;
  const ws = makeMockClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "viewer-1",
    initialPageIndex: 0,
    isTakeoverHeld: () => takeoverHeld,
    onInputActivity: () => {
      inputActivityCount += 1;
    },
    initialFrameFallbackMs: 5000,
  });

  // Allow initial attachToPage microtask to finish.
  await new Promise((r) => setTimeout(r, 15));
  const primaryCdp = cdpByPage.get(primaryPage);
  assert.ok(primaryCdp, "expected CDPSession attached to primaryPage");
  assert.equal(ws.sentJson[0].type, "ready");
  assert.equal(ws.sentJson[0].pageIndex, 0);

  // Start screencast + enable network + logs
  ws.emitText({ type: "start", targetFps: 16, enableLogs: true, enableNetwork: true });
  assert.ok(primaryCdp.sentCommands.some((c) => c.method === "Page.startScreencast"));
  assert.ok(primaryCdp.sentCommands.some((c) => c.method === "Network.enable"));

  // Screencast frame emits binary frame + local ack; duplicate frame is deduplicated; passive frames never touch Takeover idle timer
  const frameBase64 = Buffer.from("jpeg-bytes-1").toString("base64");
  primaryCdp.emit("Page.screencastFrame", { sessionId: 11, data: frameBase64, metadata: { deviceWidth: 800, deviceHeight: 600 } });
  assert.equal(ws.sentRawFrames.length, 1);
  assert.equal(inputActivityCount, 0, "passive screencast frames must not reset Takeover idle timer");
  assert.ok(primaryCdp.sentCommands.some((c) => c.method === "Page.screencastFrameAck" && c.params.sessionId === 11));
  ws.emitAck(1);

  primaryCdp.emit("Page.screencastFrame", { sessionId: 12, data: frameBase64 });
  assert.equal(ws.sentRawFrames.length, 1, "identical frame should be deduplicated");

  // Navigation, console, exception, log, and network events
  primaryCdp.emit("Page.frameNavigated", { frame: { url: "https://tab0.example/next" } });
  primaryCdp.emit("Runtime.consoleAPICalled", { type: "warning", args: [{ value: "warn-msg" }] });
  primaryCdp.emit("Runtime.exceptionThrown", { exceptionDetails: { text: "boom" } });
  primaryCdp.emit("Log.entryAdded", { entry: { level: "error", text: "browser-err" } });
  primaryCdp.emit("Network.requestWillBeSent", { requestId: "req-ok", request: { method: "GET", url: "https://api.example/x" }, type: "Fetch" });
  primaryCdp.emit("Network.responseReceived", { requestId: "req-ok", response: { status: 200, statusText: "OK", url: "https://api.example/x" }, type: "Fetch" });
  primaryCdp.emit("Network.requestWillBeSent", { requestId: "req-fail", request: { method: "POST", url: "https://api.example/fail" }, type: "Fetch" });
  primaryCdp.emit("Network.loadingFailed", { requestId: "req-fail", errorText: "net::ERR_FAILED", type: "Fetch" });

  assert.ok(ws.sentJson.some((m) => m.type === "navigated" && m.url === "https://tab0.example/next"));
  assert.ok(ws.sentJson.some((m) => m.type === "log" && m.source === "console" && m.text === "warn-msg"));
  assert.ok(ws.sentJson.some((m) => m.type === "log" && m.source === "exception" && m.text === "boom"));
  assert.ok(ws.sentJson.some((m) => m.type === "log" && m.source === "browser" && m.text === "browser-err"));
  assert.ok(ws.sentJson.some((m) => m.type === "net" && m.reqId === "req-ok" && m.status === 200));
  assert.ok(ws.sentJson.some((m) => m.type === "net" && m.reqId === "req-fail" && m.failed === true));

  // Takeover gating: Input.insertText rejected before Take Control, accepted after Take Control
  ws.emitText({ type: "cdp", id: 99, method: "Input.insertText", params: { text: "Tiếng Việt" } });
  assert.ok(ws.sentJson.some((m) => m.type === "cdpResult" && m.id === 99 && m.error?.code === "human_takeover_active"));
  assert.ok(!primaryCdp.sentCommands.some((c) => c.method === "Input.insertText"));

  takeoverHeld = true;
  ws.emitText({ type: "cdp", id: 100, method: "Input.insertText", params: { text: "Tiếng Việt" } });
  assert.ok(primaryCdp.sentCommands.some((c) => c.method === "Input.insertText" && c.params.text === "Tiếng Việt"));
  assert.equal(inputActivityCount, 1, "active human input must update Takeover activity");

  // Multi-tab switch detaches primaryCdp and attaches secondaryCdp
  ws.emitText({ type: "selectPage", pageIndex: 1 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(primaryCdp.detached, true);
  assert.ok(primaryCdp.sentCommands.some((c) => c.method === "Page.stopScreencast"));
  const secondaryCdp = cdpByPage.get(secondaryPage);
  assert.ok(secondaryCdp, "expected CDPSession attached to secondaryPage");
  assert.equal(handle.activePageIndex, 1);

  // Viewer close detaches secondaryCdp immediately
  ws.close();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(secondaryCdp.detached, true);
});

test("Phase 1 streaming: zero-copy base64 WebP codec byte, 1-LATEST-ACK, strict domain gating, Storage redaction/reveal, viewport Takeover gating, fallback screenshot, and PONG watchdog", async () => {
  // 1. Zero-copy Base64 WS framing + codec wire byte [3]
  const rawWebp = Buffer.from("RIFFxxxxWEBPVP8 ");
  const webpFrame = encodeBinaryScreencastWsFrame({
    seq: 42,
    flags: 0,
    codec: CODEC_WEBP,
    deviceWidth: 480,
    deviceHeight: 300,
    offsetTop: 12,
    pageScaleFactor: 1,
    sentAtMs: 1700000001000,
    base64Data: rawWebp.toString("base64"),
  });
  const h = 2;
  assert.equal(webpFrame[h + 3], CODEC_WEBP);
  assert.equal(webpFrame.readUInt32BE(h + 4), 42);
  assert.equal(webpFrame.readInt16BE(h + 12), 12);
  assert.deepEqual(webpFrame.subarray(h + FRAME_HEADER_BYTES), rawWebp);

  // 2. Attach stream with mock CDP rejecting unknown Page.startScreencast params once -> verifies fallback
  let rejectedExtendedOnce = false;
  let lastViewport = { width: 1280, height: 800 };
  const cdpSent = [];
  const ee = new EventEmitter();
  const mockCdp = {
    on: (evt, fn) => ee.on(evt, fn),
    off: (evt, fn) => ee.off(evt, fn),
    emit: (evt, params) => ee.emit(evt, params),
    send: async (method, params = {}) => {
      cdpSent.push({ method, params });
      if (method === "Page.startScreencast" && "maxFramesInFlight" in params && !rejectedExtendedOnce) {
        rejectedExtendedOnce = true;
        throw new Error("Invalid parameters: maxFramesInFlight");
      }
      if (method === "Page.getLayoutMetrics") {
        return { cssVisualViewport: { pageX: 0, pageY: 240, clientWidth: 1280, clientHeight: 800, scale: 1 } };
      }
      if (method === "Page.captureScreenshot") {
        return { data: Buffer.from("fallback-jpeg-bytes").toString("base64") };
      }
      if (method === "Network.getResponseBody") {
        return { body: "A".repeat(140 * 1024), base64Encoded: false };
      }
      if (method === "DOMStorage.getDOMStorageItems") {
        if (params.storageId?.isLocalStorage) {
          return {
            entries: [
              ["theme", "dark"],
              ["auth.accessToken", "secret-jwt-123"],
            ],
          };
        }
        return { entries: [["csrf_nonce", "nonce-999"]] };
      }
      return {};
    },
    detach: async () => {},
  };

  const page = new EventEmitter();
  page.url = () => "https://app.example.com/checkout";
  page.isClosed = () => false;
  page.viewportSize = () => lastViewport;
  page.setViewportSize = async (vp) => {
    lastViewport = vp;
  };

  const context = new EventEmitter();
  context.pages = () => [page];
  context.newCDPSession = async () => mockCdp;
  context.cookies = async () => [
    { name: "agbr_sid", value: "sess-secret", domain: "app.example.com", path: "/", httpOnly: true, secure: true, sameSite: "Lax" },
    { name: "locale", value: "vi-VN", domain: "app.example.com", path: "/", httpOnly: false, secure: false, sameSite: "Lax" },
  ];

  let takeoverHeld = false;
  const ws = makeMockClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "v-phase1",
    initialPageIndex: 0,
    isTakeoverHeld: () => takeoverHeld,
    initialFrameFallbackMs: 30,
  });

  await new Promise((r) => setTimeout(r, 15));

  // Start in Grid tier (4 FPS WebP, enableLogs=false, enableNetwork=false) -> Runtime/Log/Network MUST NOT be enabled!
  ws.emitText({
    type: "start",
    format: "webp",
    quality: 40,
    maxWidth: 480,
    maxHeight: 480,
    targetFps: 4,
    maxFrameBytes: 35 * 1024,
    enableLogs: false,
    enableNetwork: false,
  });
  await new Promise((r) => setTimeout(r, 60));

  // Extended params rejected once -> gracefully fell back to base params with everyNthFrame: 1
  const startCalls = cdpSent.filter((c) => c.method === "Page.startScreencast");
  assert.ok(startCalls.length >= 2, `expected fallback Page.startScreencast retry, got ${startCalls.length}`);
  assert.equal(startCalls[0].params.everyNthFrame, 1);
  assert.equal(startCalls[0].params.maxFramesInFlight, 1);
  assert.equal(startCalls[1].params.maxFramesInFlight, undefined);

  // Strict domain gating: zero Runtime.enable / Log.enable / Network.enable while Inspector closed
  assert.equal(cdpSent.some((c) => c.method === "Runtime.enable"), false);
  assert.equal(cdpSent.some((c) => c.method === "Log.enable"), false);
  assert.equal(cdpSent.some((c) => c.method === "Network.enable"), false);

  // 150ms fallback screenshot fired with scroll-aware clip + downscale-only scale for Grid (480/1280 = 0.375)
  const capCalls = cdpSent.filter((c) => c.method === "Page.captureScreenshot");
  assert.equal(capCalls.length, 1);
  assert.equal(capCalls[0].params.clip.y, 240);
  assert.ok(capCalls[0].params.clip.scale <= 0.4, `expected Grid downscale clip, got ${capCalls[0].params.clip.scale}`);
  assert.equal(ws.sentRawFrames.length, 1);
  ws.emitAck(1);

  // 1-LATEST-ACK + Grid maxInFlightWindow=1: emit 3 rapid frames while Grid pace timer holds ->
  // sends latest frame (seq=2), holds Chromium ACK until client post-decode ACK(2), then emits ONLY ONE ACK (sessionId=23)!
  const acksBefore = cdpSent.filter((c) => c.method === "Page.screencastFrameAck").length;
  mockCdp.emit("Page.screencastFrame", { sessionId: 21, data: Buffer.from("frame-a").toString("base64") });
  mockCdp.emit("Page.screencastFrame", { sessionId: 22, data: Buffer.from("frame-b").toString("base64") });
  mockCdp.emit("Page.screencastFrame", { sessionId: 23, data: Buffer.from("frame-c").toString("base64") });
  await new Promise((r) => setTimeout(r, 280));
  assert.equal(ws.sentRawFrames.length, 2, "pace timer should flush latest frame-c as seq=2");
  assert.equal(
    cdpSent.filter((c) => c.method === "Page.screencastFrameAck").slice(acksBefore).length,
    0,
    "Grid window=1 must hold Chromium ACK until client ACKs seq=2"
  );
  ws.emitAck(2);
  await new Promise((r) => setTimeout(r, 280));
  const acksAfter = cdpSent.filter((c) => c.method === "Page.screencastFrameAck").slice(acksBefore);
  assert.equal(acksAfter.length, 1, `expected single 1-LATEST-ACK, got ${JSON.stringify(acksAfter)}`);
  assert.equal(acksAfter[0].params.sessionId, 23);

  // Enable Inspector Logs + Network -> verifies bounded buffers (8 MiB / 256 KiB / 32 KiB) & responseBody 128 KiB cap
  ws.emitText({ type: "reconfigure", enableLogs: true, enableNetwork: true, hd: true, quality: 85, maxWidth: 1920, maxHeight: 1200, targetFps: 24, format: "jpeg" });
  assert.equal(handle.isHd(), true);
  assert.equal(cdpSent.some((c) => c.method === "Runtime.enable"), true);
  assert.equal(cdpSent.some((c) => c.method === "Log.enable"), true);
  const netEnable = cdpSent.find((c) => c.method === "Network.enable");
  assert.equal(netEnable.params.maxTotalBufferSize, 8 * 1024 * 1024);
  assert.equal(netEnable.params.maxResourceBufferSize, 256 * 1024);
  assert.equal(netEnable.params.maxPostDataSize, 32 * 1024);

  ws.emitText({ type: "getResponseBody", id: 70, reqId: "r-big" });
  await new Promise((r) => setTimeout(r, 15));
  const bodyMsg = ws.sentJson.find((m) => m.type === "responseBody" && m.id === 70);
  assert.ok(bodyMsg && bodyMsg.truncated === true && Buffer.byteLength(bodyMsg.body, "utf8") === 128 * 1024);

  // Storage pull-on-demand redaction + reveal
  ws.emitText({ type: "getStorageSnapshot", id: 71 });
  await new Promise((r) => setTimeout(r, 20));
  const snapMsg = ws.sentJson.find((m) => m.type === "storageSnapshot" && m.id === 71);
  assert.ok(snapMsg);
  const sidCookie = snapMsg.cookies.find((c) => c.name === "agbr_sid");
  const locCookie = snapMsg.cookies.find((c) => c.name === "locale");
  assert.equal(sidCookie.masked, true);
  assert.equal(sidCookie.value, null, "HttpOnly cookie value must be server-redacted");
  assert.equal(locCookie.masked, false);
  assert.equal(locCookie.value, "vi-VN");
  const jwtItem = snapMsg.localStorage.find((i) => i.key === "auth.accessToken");
  assert.equal(jwtItem.masked, true);
  assert.equal(jwtItem.value, null);

  ws.emitText({ type: "revealStorageItem", id: 72, kind: "cookie", name: "agbr_sid", domain: "app.example.com", path: "/" });
  ws.emitText({ type: "revealStorageItem", id: 73, kind: "localStorage", name: "auth.accessToken" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(ws.sentJson.find((m) => m.id === 72)?.value, "sess-secret");
  assert.equal(ws.sentJson.find((m) => m.id === 72)?.domain, "app.example.com");
  assert.equal(ws.sentJson.find((m) => m.id === 72)?.path, "/");
  assert.equal(ws.sentJson.find((m) => m.id === 73)?.value, "secret-jwt-123");

  // Takeover-gated setViewport
  ws.emitText({ type: "setViewport", id: 74, width: 390, height: 844 });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(ws.sentJson.find((m) => m.id === 74)?.error?.code, "human_takeover_active");
  assert.equal(lastViewport.width, 1280);

  takeoverHeld = true;
  ws.emitText({ type: "setViewport", id: 75, width: 390, height: 844 });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(ws.sentJson.find((m) => m.id === 75)?.width, 390);
  assert.deepEqual(lastViewport, { width: 390, height: 844 });

  // Closing Inspector disables Runtime, Log, Network immediately
  ws.emitText({ type: "reconfigure", enableLogs: false, enableNetwork: false });
  assert.equal(cdpSent.some((c) => c.method === "Runtime.disable"), true);
  assert.equal(cdpSent.some((c) => c.method === "Log.disable"), true);
  assert.equal(cdpSent.some((c) => c.method === "Network.disable"), true);

  // HD demotion hook lowers HD cleanly
  assert.equal(handle.demoteFromHd("resource_pressure"), true);
  assert.equal(handle.isHd(), false);
  assert.ok(ws.sentJson.some((m) => m.type === "hdDemoted"));

  handle.cleanup("done");

  // 3. ws.mjs missed-PONG zombie watchdog closes silent socket after maxMissedPongs
  let destroyed = false;
  let closedReason = "";
  const mockSock = new EventEmitter();
  mockSock.writable = true;
  mockSock.destroyed = false;
  mockSock.writableLength = 0;
  mockSock.write = () => true;
  mockSock.end = () => {};
  mockSock.resume = () => {};
  mockSock.destroy = () => {
    destroyed = true;
    mockSock.destroyed = true;
  };
  const zombieWs = acceptWebSocket(
    { headers: { "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==" } },
    mockSock,
    Buffer.alloc(0),
    { pingIntervalMs: 15, maxMissedPongs: 2 }
  );
  zombieWs.onClose((r) => {
    closedReason = r;
  });
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(zombieWs.closed, true);
  assert.equal(destroyed, true);
  assert.equal(closedReason, "pong-timeout");
});

test("stream regression: DOMStorage refcount prevents disable race, reconfigure clears stale WebP/fallback & sniffs codec, and Grid dedup paces ACKs", async () => {
  let domStorageEnabled = false;
  let domEnableCount = 0;
  let domDisableCount = 0;
  const cdpCalls = [];

  class RaceCdp extends EventEmitter {
    async send(method, params = {}) {
      cdpCalls.push({ method, params });
      if (method === "DOMStorage.enable") {
        domEnableCount += 1;
        domStorageEnabled = true;
        return {};
      }
      if (method === "DOMStorage.disable") {
        domDisableCount += 1;
        domStorageEnabled = false;
        return {};
      }
      if (method === "DOMStorage.getDOMStorageItems") {
        if (!params.storageId?.isLocalStorage) {
          await new Promise((r) => setTimeout(r, 25));
        }
        if (!domStorageEnabled) {
          throw new Error("DOMStorage agent is not enabled");
        }
        return {
          entries: [[params.storageId?.isLocalStorage ? "lkey" : "skey", "secret-val"]],
        };
      }
      if (method === "Page.getLayoutMetrics") {
        return { cssVisualViewport: { clientWidth: 1280, clientHeight: 800, pageX: 0, pageY: 0, scale: 1 } };
      }
      if (method === "Page.captureScreenshot") {
        await new Promise((r) => setTimeout(r, 40));
        return { data: Buffer.from("RIFF\x10\x00\x00\x00WEBPstale-fallback").toString("base64") };
      }
      return {};
    }
    async detach() {}
  }

  const cdp = new RaceCdp();
  const page = new EventEmitter();
  page.url = () => "https://app.example.com/";
  page.isClosed = () => false;
  page.viewportSize = () => ({ width: 1280, height: 800 });

  const context = new EventEmitter();
  context.pages = () => [page];
  context.cookies = async () => [];
  context.newCDPSession = async () => cdp;

  const ws = makeMockClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "v-reg",
    initialFrameFallbackMs: 15,
  });
  await new Promise((r) => setTimeout(r, 15));

  // 1. Concurrent localStorage + sessionStorage snapshot shares ONE enable/disable cycle without dropping sessionStorage.
  ws.emitText({ type: "getStorageSnapshot", id: 101 });
  await new Promise((r) => setTimeout(r, 50));
  const snap = ws.sentJson.find((m) => m.type === "storageSnapshot" && m.id === 101);
  assert.ok(snap);
  assert.equal(snap.localStorage.length, 1);
  assert.equal(snap.sessionStorage.length, 1);
  assert.equal(domEnableCount, 1);
  assert.equal(domDisableCount, 1);

  // 2. Grid WebP -> Focus JPEG reconfigure clears stale latestFrame AND discards stale in-flight fallback screenshot!
  const webp1 = Buffer.from("RIFF\x10\x00\x00\x00WEBPframe1").toString("base64");
  const webp2 = Buffer.from("RIFF\x14\x00\x00\x00WEBPframe2-queued").toString("base64");
  const jpeg1 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]).toString("base64");

  ws.emitText({ type: "start", format: "webp", quality: 40, maxWidth: 480, maxHeight: 480, targetFps: 4, maxFrameBytes: 35000 });
  // Frame 1 flushed as WebP, Frame 2 held in latestFrame waiting on 250ms pace timer
  cdp.emit("Page.screencastFrame", { data: webp1, sessionId: 1, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  cdp.emit("Page.screencastFrame", { data: webp2, sessionId: 2, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  const rawCountBeforeReconf = ws.sentRawFrames.length;

  // Promote to Focus JPEG -> stale webp2 MUST be dropped, NOT flushed tagged as CODEC_JPEG!
  ws.emitText({ type: "reconfigure", format: "jpeg", quality: 68, maxWidth: 1280, maxHeight: 800, targetFps: 20, maxFrameBytes: 140000 });
  ws.emitAck(1);
  assert.equal(ws.sentRawFrames.length, rawCountBeforeReconf, "stale Grid WebP latestFrame must not flush after JPEG reconfigure");

  // Even if an in-flight CDP WebP frame arrives right after JPEG reconfigure, codec byte MUST sniff WebP accurately!
  cdp.emit("Page.screencastFrame", { data: webp2, sessionId: 3, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  const sniffedWebp = ws.sentRawFrames.at(-1);
  const wsHdrLen = (sniffedWebp[1] & 0x7f) < 126 ? 2 : (sniffedWebp[1] & 0x7f) === 126 ? 4 : 10;
  assert.equal(sniffedWebp[wsHdrLen + 3], CODEC_WEBP, "wire codec byte must sniff actual WebP bytes");

  await new Promise((r) => setTimeout(r, 60));
  cdp.emit("Page.screencastFrame", { data: jpeg1, sessionId: 4, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  const sniffedJpeg = ws.sentRawFrames.at(-1);
  const wsHdrLen2 = (sniffedJpeg[1] & 0x7f) < 126 ? 2 : (sniffedJpeg[1] & 0x7f) === 126 ? 4 : 10;
  assert.equal(sniffedJpeg[wsHdrLen2 + 3], CODEC_JPEG, "wire codec byte must sniff actual JPEG bytes");

  // 3. Grid dedup paces Chromium ACK instead of immediately bursting at 60 FPS!
  ws.emitText({ type: "reconfigure", format: "webp", quality: 40, maxWidth: 480, maxHeight: 480, targetFps: 4, maxFrameBytes: 35000 });
  ws.emitAck(3);
  cdp.emit("Page.screencastFrame", { data: webp1, sessionId: 10, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  ws.emitAck(4);
  await new Promise((r) => setTimeout(r, 270));
  const ackCountBeforeDedup = cdpCalls.filter((c) => c.method === "Page.screencastFrameAck").length;
  // Emit identical WebP frame -> deduped, must pace ACK for 250ms instead of sending immediately!
  cdp.emit("Page.screencastFrame", { data: webp1, sessionId: 11, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  assert.equal(
    cdpCalls.filter((c) => c.method === "Page.screencastFrameAck").length,
    ackCountBeforeDedup,
    "Grid deduped frame must pace Chromium ACK instead of bursting immediately"
  );
  await new Promise((r) => setTimeout(r, 270));
  assert.equal(
    cdpCalls.filter((c) => c.method === "Page.screencastFrameAck").length,
    ackCountBeforeDedup + 1,
    "Grid paced Chromium ACK should fire after interval"
  );

  // 4. Oversized initial/hysteresis frames render immediately while adapting quality downward (no 3s/permanent freeze);
  //    truly pathological >512 KiB frames are dropped once at least one frame has painted.
  ws.emitText({ type: "reconfigure", format: "jpeg", quality: 68, maxWidth: 1280, maxHeight: 800, targetFps: 20, maxFrameBytes: 140 * 1024 });
  const rawBeforeOversized = ws.sentRawFrames.length;
  const startsBeforeOversized = cdpCalls.filter((c) => c.method === "Page.startScreencast").length;
  const slightlyOver = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(155 * 1024, 0x41)]).toString("base64");
  const stillOverDuringHysteresis = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(148 * 1024, 0x42)]).toString("base64");
  const pathological = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(560 * 1024, 0x43)]).toString("base64");
  // Emit immediately (pageFramesSent === 0): clears fallback timer, renders frame 1, and triggers quality downscale!
  cdp.emit("Page.screencastFrame", { data: slightlyOver, sessionId: 30, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  assert.equal(ws.sentRawFrames.length, rawBeforeOversized + 1, "first slightly-oversized frame must render immediately (never freeze)");
  const startsAfterFirst = cdpCalls.filter((c) => c.method === "Page.startScreencast");
  assert.ok(startsAfterFirst.length > startsBeforeOversized, "oversized frame must still trigger quality downscale");
  assert.ok(startsAfterFirst.at(-1).params.quality < 68, "adapted screencast quality must decrease");
  ws.emitAck(ws.sentRawFrames.length);
  await new Promise((r) => setTimeout(r, 60));
  cdp.emit("Page.screencastFrame", { data: stillOverDuringHysteresis, sessionId: 31, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  assert.equal(ws.sentRawFrames.length, rawBeforeOversized + 2, "frame slightly over maxFrameBytes during 3s hysteresis must still render");
  ws.emitAck(ws.sentRawFrames.length);
  await new Promise((r) => setTimeout(r, 60));
  cdp.emit("Page.screencastFrame", { data: pathological, sessionId: 32, metadata: { deviceWidth: 1280, deviceHeight: 800 } });
  assert.equal(ws.sentRawFrames.length, rawBeforeOversized + 2, "pathological >512 KiB frame after initial paint must be dropped");

  handle.cleanup("done");
});

test("attachSessionStream survives browser.resetContext via suspendForContextReset/rebindContext and emits notifyAgentAction", async () => {
  const cdpCalls = [];
  const makeFakeCdp = (label) => {
    const cdp = new EventEmitter();
    cdp.send = async (method, params) => {
      cdpCalls.push({ label, method, params });
      return {};
    };
    cdp.detach = async () => {
      cdpCalls.push({ label, method: "DETACH" });
    };
    return cdp;
  };

  const page1 = Object.assign(new EventEmitter(), {
    url: () => "https://old.example.com/",
    isClosed: () => false,
    viewportSize: () => ({ width: 1280, height: 800 }),
  });
  const ctx1 = Object.assign(new EventEmitter(), {
    pages: () => [page1],
    newCDPSession: async () => makeFakeCdp("ctx1"),
  });

  const page2 = Object.assign(new EventEmitter(), {
    url: () => "https://new.example.com/",
    isClosed: () => false,
    viewportSize: () => ({ width: 1280, height: 800 }),
  });
  const ctx2 = Object.assign(new EventEmitter(), {
    pages: () => [page2],
    newCDPSession: async () => makeFakeCdp("ctx2"),
  });

  const ws = makeMockClientWs();
  let disposed = false;
  const handle = attachSessionStream({
    clientWs: ws,
    context: ctx1,
    viewerId: "v-reset",
    onDispose: () => { disposed = true; },
  });
  await new Promise((r) => setTimeout(r, 20));
  ws.emitText({ type: "start", format: "jpeg", quality: 68, maxWidth: 1280, maxHeight: 800, targetFps: 15 });
  await new Promise((r) => setTimeout(r, 20));

  // Suspend BEFORE closing old context/page -> clientWs MUST remain open!
  await handle.suspendForContextReset();
  page1.emit("close");
  ctx1.emit("page", page1);
  assert.equal(ws.closed, false, "clientWs must remain open during suspendForContextReset");
  assert.equal(disposed, false, "stream must not dispose during suspendForContextReset");

  // Rebind to new context -> attaches ctx2 CDP, emits ready with new URL, and restarts screencast!
  await handle.rebindContext(ctx2);
  await new Promise((r) => setTimeout(r, 20));
  const readyMsgs = ws.sentJson.filter((m) => m.type === "ready");
  assert.equal(readyMsgs.length, 2);
  assert.equal(readyMsgs[1].url, "https://new.example.com/");
  assert.ok(cdpCalls.some((c) => c.label === "ctx2" && c.method === "Page.startScreencast"));

  // Real-time agentAction WS push
  handle.notifyAgentAction({ name: "goto", detail: "https://new.example.com/checkout", at: "2026-12-09T00:00:00Z" });
  const actMsg = ws.sentJson.find((m) => m.type === "agentAction");
  assert.deepEqual(actMsg, {
    type: "agentAction",
    name: "goto",
    detail: "https://new.example.com/checkout",
    at: "2026-12-09T00:00:00Z",
  });

  handle.cleanup("done");
});

test("attachSessionStream masks network URL/postData secrets, answers ping/pong, and supports Takeover-gated 2-way clipboard", async () => {
  let remoteClipboard = "";
  let remoteSelection = "selected-from-page";
  let selectionIsPassword = false;
  let customCopyValue = null;
  let isSecure = true;
  const grantedPerms = [];

  const cdpCalls = [];
  const cdp = new EventEmitter();
  cdp.send = async (method, params) => {
    cdpCalls.push({ method, params });
    if (method === "Target.getTargetInfo") {
      return { targetInfo: { browserContextId: "ctx-1" } };
    }
    if (
      method === "Input.dispatchKeyEvent" &&
      (params?.commands?.includes("Copy") || params?.commands?.includes("Cut"))
    ) {
      if (customCopyValue !== null) {
        remoteClipboard = customCopyValue;
      } else if (!selectionIsPassword && remoteSelection) {
        remoteClipboard = remoteSelection;
      }
    }
    return {};
  };
  cdp.detach = async () => {};

  const page = Object.assign(new EventEmitter(), {
    url: () => (isSecure ? "https://app.example/dashboard" : "http://10.0.0.5/form"),
    isClosed: () => false,
    viewportSize: () => ({ width: 1280, height: 800 }),
    evaluate: async (fn, arg) => {
      const src = String(fn);
      if (src.includes("clipboard.writeText")) {
        if (!isSecure) return false;
        remoteClipboard = String(arg);
        return true;
      }
      if (src.includes("clipboard.readText")) {
        return isSecure ? remoteClipboard : null;
      }
      if (src.includes("ClipboardEvent")) {
        return false; // fall through to Input.insertText on plain HTTP
      }
      if (src.includes("getSelection")) {
        return { text: selectionIsPassword ? "" : remoteSelection, isPassword: selectionIsPassword };
      }
      return null;
    },
  });

  const ctx = Object.assign(new EventEmitter(), {
    pages: () => [page],
    newCDPSession: async () => cdp,
    grantPermissions: async (perms, opts) => {
      grantedPerms.push({ perms, opts });
    },
  });

  const ws = makeMockClientWs();
  let takeoverHeld = false;
  const handle = attachSessionStream({
    clientWs: ws,
    context: ctx,
    viewerId: "v-clip",
    isTakeoverHeld: () => takeoverHeld,
  });
  await new Promise((r) => setTimeout(r, 20));

  // 1. ready advertises capabilities.ping & capabilities.clipboard; ping -> pong works.
  const ready = ws.sentJson.find((m) => m.type === "ready");
  assert.equal(ready.capabilities?.ping, true);
  assert.equal(ready.capabilities?.clipboard, true);
  ws.emitText({ type: "ping", ts: 12345 });
  assert.ok(ws.sentJson.some((m) => m.type === "pong" && m.ts === 12345));

  // 2. Network Inspector masks sensitive query/hash tokens AND JSON / form-urlencoded postData secrets!
  ws.emitText({ type: "start", enableNetwork: true });
  cdp.emit("Network.requestWillBeSent", {
    requestId: "r-json",
    type: "Fetch",
    request: {
      method: "POST",
      url: "https://api.example/login?token=TOK_SECRET&tab=1#access_token=HASH_SECRET",
      headers: { Authorization: "Bearer secret-hdr" },
      hasPostData: true,
      postData: JSON.stringify({ user: "alice", password: "MY_PASSWORD_99", newPassword: "NEW_PASS_88", otp: "654321", access_token: "ACC_99" }),
    },
  });
  cdp.emit("Network.responseReceived", {
    requestId: "r-json",
    type: "Fetch",
    response: { url: "https://api.example/login?token=TOK_SECRET&tab=1#access_token=HASH_SECRET", status: 200, statusText: "OK", headers: {} },
  });
  const netJson = ws.sentJson.find((m) => m.type === "net" && m.reqId === "r-json");
  assert.ok(!netJson.url.includes("TOK_SECRET"), `net URL leaked token: ${netJson.url}`);
  assert.ok(!netJson.url.includes("HASH_SECRET"), `net URL leaked hash token: ${netJson.url}`);
  assert.ok(!netJson.postData.includes("MY_PASSWORD_99"), `net JSON postData leaked password: ${netJson.postData}`);
  assert.ok(!netJson.postData.includes("NEW_PASS_88"), `net JSON postData leaked newPassword: ${netJson.postData}`);
  assert.ok(!netJson.postData.includes("654321"), `net JSON postData leaked otp: ${netJson.postData}`);
  assert.ok(!netJson.postData.includes("ACC_99"), `net JSON postData leaked access_token: ${netJson.postData}`);
  assert.ok(netJson.postData.includes("alice"));

  cdp.emit("Network.requestWillBeSent", {
    requestId: "r-form",
    type: "XHR",
    request: {
      method: "POST",
      url: "https://api.example/form",
      headers: {},
      hasPostData: true,
      postData: "username=bob&password=FORM_PASS_42&csrf_token=CSRF_99",
    },
  });
  cdp.emit("Network.loadingFailed", {
    requestId: "r-form",
    type: "XHR",
    errorText: "net::ERR_FAILED",
  });
  const netForm = ws.sentJson.find((m) => m.type === "net" && m.reqId === "r-form");
  assert.ok(!netForm.postData.includes("FORM_PASS_42"), `form postData leaked password: ${netForm.postData}`);
  assert.ok(!netForm.postData.includes("CSRF_99"), `form postData leaked csrf_token: ${netForm.postData}`);
  assert.ok(netForm.postData.includes("username=bob"));

  // 3. Clipboard ops are rejected when Takeover is NOT held!
  ws.emitText({ type: "clipboardPaste", id: 1, text: "nope" });
  ws.emitText({ type: "clipboardCopy", id: 2, cut: false });
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardResult" && m.id === 1 && m.ok === false && m.error?.code === "human_takeover_active"));
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardData" && m.id === 2 && m.error?.code === "human_takeover_active"));

  // 4. Takeover active -> Paste uses additive CDP Browser.setPermission (NEVER destructive context.grantPermissions)!
  takeoverHeld = true;
  ws.emitText({ type: "clipboardPaste", id: 3, text: "Xin chào\nOTP 123456" });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(remoteClipboard, "Xin chào\nOTP 123456");
  assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.commands?.includes("Paste")));
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardResult" && m.id === 3 && m.ok === true));
  assert.equal(grantedPerms.length, 0, "must never call destructive context.grantPermissions");
  assert.ok(
    cdpCalls.some((c) => c.method === "Browser.setPermission" && c.params?.permission?.name === "clipboard-read" && c.params?.browserContextId === "ctx-1"),
    "must grant clipboard-read additively via Browser.setPermission"
  );
  assert.ok(
    cdpCalls.some((c) => c.method === "Browser.setPermission" && c.params?.permission?.name === "clipboard-write" && c.params?.permission?.allowWithoutSanitization === false && c.params?.browserContextId === "ctx-1"),
    "must grant sanitized clipboard-write (allowWithoutSanitization: false) via Browser.setPermission"
  );
  assert.ok(
    cdpCalls.some((c) => c.method === "Browser.setPermission" && c.params?.permission?.name === "clipboard-write" && c.params?.permission?.allowWithoutSanitization === true && c.params?.browserContextId === "ctx-1"),
    "must grant unsanitized clipboard-write via Browser.setPermission"
  );

  // 5. Copy on password field or empty selection must NOT leak previously pasted secret!
  selectionIsPassword = true;
  remoteSelection = "";
  ws.emitText({ type: "clipboardCopy", id: 40, cut: false });
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(
    ws.sentJson.some((m) => m.type === "clipboardData" && m.id === 40 && m.text === ""),
    `expected empty copy result on password field without leaking previous clipboard, got ${JSON.stringify(ws.sentJson.find((m) => m.id === 40))}`
  );

  // 5b. Custom JS copy handler (e.g. canvas/editor with empty DOM selection) updates clipboard -> returned accurately!
  selectionIsPassword = false;
  remoteSelection = "";
  customCopyValue = "COPIED_FROM_CUSTOM_EDITOR";
  ws.emitText({ type: "clipboardCopy", id: 4, cut: false });
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(cdpCalls.some((c) => c.method === "Input.dispatchKeyEvent" && c.params?.commands?.includes("Copy")));
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardData" && m.id === 4 && m.text === "COPIED_FROM_CUSTOM_EDITOR"));

  // 6. Plain HTTP fallback: Paste uses Input.insertText & Copy falls back to DOM selection!
  customCopyValue = null;
  remoteSelection = "selected-from-page";
  isSecure = false;
  ws.emitText({ type: "clipboardPaste", id: 5, text: "plain-http-paste" });
  ws.emitText({ type: "clipboardCopy", id: 6, cut: true });
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(cdpCalls.some((c) => c.method === "Input.insertText" && c.params?.text === "plain-http-paste"));
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardData" && m.id === 6 && m.op === "cut" && m.text === "selected-from-page"));

  // 7. Post-click remote clipboard change syncs automatically via clipboardSync!
  isSecure = true;
  remoteClipboard = "BTN_COPIED_API_KEY";
  ws.emitText({ type: "cdp", method: "Input.dispatchMouseEvent", params: { type: "mouseReleased", x: 100, y: 100, button: "left" } });
  await new Promise((r) => setTimeout(r, 250));
  assert.ok(ws.sentJson.some((m) => m.type === "clipboardSync" && m.text === "BTN_COPIED_API_KEY"));

  // 8. Explicit clipboardPaste immediately after mouseReleased cancels pending post-click sync so pasted text never echoes back!
  const syncCountBeforePaste = ws.sentJson.filter((m) => m.type === "clipboardSync").length;
  ws.emitText({ type: "cdp", method: "Input.dispatchMouseEvent", params: { type: "mouseReleased", x: 120, y: 120, button: "left" } });
  ws.emitText({ type: "clipboardPaste", id: 7, text: "PASTED-WITHOUT-ECHO" });
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(
    ws.sentJson.filter((m) => m.type === "clipboardSync").length,
    syncCountBeforePaste,
    "clipboardPaste right after click must cancel post-click clipboardSync timer and never echo pasted text back"
  );

  handle.cleanup("done");
});

test("Wave 3 stream: newPage/closePage Takeover gating, capturePng, timeline snapshot/events, background tab close, and full-URL cookies", async () => {
  let takeoverHeld = false;
  let lastCookieUrls = null;
  const makeMockPage = (urlStr, titleStr) => {
    const evs = new Map();
    let closed = false;
    return {
      url: () => urlStr,
      title: async () => titleStr,
      isClosed: () => closed,
      viewportSize: () => ({ width: 1280, height: 800 }),
      setViewportSize: async () => {},
      on: (e, fn) => {
        const arr = evs.get(e) || [];
        arr.push(fn);
        evs.set(e, arr);
      },
      off: (e, fn) => {
        const arr = evs.get(e) || [];
        evs.set(e, arr.filter((x) => x !== fn));
      },
      close: async () => {
        closed = true;
        for (const fn of [...(evs.get("close") || [])]) fn();
      },
    };
  };

  const p0 = makeMockPage("https://app.test/sub/path", "Sub Page");
  const pages = [p0];
  const ctxEvs = new Map();
  const cdp = new EventEmitter();
  cdp.send = async (method, params) => {
    if (method === "Page.captureScreenshot" && params?.format === "png") {
      return { data: Buffer.from("FAKE_PNG").toString("base64") };
    }
    return {};
  };
  cdp.detach = async () => {};
  const context = {
    pages: () => pages.filter((p) => !p.isClosed()),
    on: (e, fn) => {
      const arr = ctxEvs.get(e) || [];
      arr.push(fn);
      ctxEvs.set(e, arr);
    },
    off: (e, fn) => {
      const arr = ctxEvs.get(e) || [];
      ctxEvs.set(e, arr.filter((x) => x !== fn));
    },
    newPage: async () => {
      const next = makeMockPage("about:blank", "New Tab");
      pages.push(next);
      for (const fn of ctxEvs.get("page") || []) fn(next);
      return next;
    },
    cookies: async (urls) => {
      lastCookieUrls = urls;
      return [{ name: "sid", value: "x", domain: "app.test", path: "/sub", httpOnly: true, secure: true }];
    },
    newCDPSession: async () => cdp,
  };

  const history = [{ kind: "agent", name: "goto", detail: "https://app.test/sub/path", at: "2026-01-01T00:00:00Z" }];
  const ws = makeMockClientWs();
  const handle = attachSessionStream({
    clientWs: ws,
    context,
    viewerId: "v-w3",
    isTakeoverHeld: () => takeoverHeld,
    getActionHistory: () => history,
    initialFrameFallbackMs: 60_000,
  });
  await new Promise((r) => setTimeout(r, 30));

  // 1. Storage snapshot queries full pageUrl (not truncated origin) so path-scoped cookies work!
  ws.emitText({ type: "getStorageSnapshot", id: 10 });
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(lastCookieUrls, ["https://app.test/sub/path"]);

  // 2. capturePng & getTimeline work in read-only mode
  ws.emitText({ type: "capturePng", id: 11 });
  ws.emitText({ type: "getTimeline", id: 12 });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(ws.sentJson.some((m) => m.type === "pngCaptured" && m.id === 11 && m.data === Buffer.from("FAKE_PNG").toString("base64")));
  const tl = ws.sentJson.find((m) => m.type === "timelineSnapshot" && m.id === 12);
  assert.equal(tl?.events?.length, 1);
  handle.notifyTimelineEvent({ kind: "takeover", name: "takeover_acquired", at: "2026-01-01T00:00:05Z" });
  assert.ok(ws.sentJson.some((m) => m.type === "timelineEvent" && m.event?.name === "takeover_acquired"));

  // 3. newPage / closePage rejected when Takeover is not held
  ws.emitText({ type: "newPage", id: 13 });
  ws.emitText({ type: "closePage", id: 14, pageIndex: 0 });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(ws.sentJson.some((m) => m.type === "pageCreated" && m.id === 13 && m.error?.code === "human_takeover_active"));
  assert.ok(ws.sentJson.some((m) => m.type === "pageClosed" && m.id === 14 && m.error?.code === "human_takeover_active"));

  // 4. Takeover held: cannot close last remaining tab, CAN open new tab, CAN close background tab
  takeoverHeld = true;
  ws.emitText({ type: "closePage", id: 15, pageIndex: 0 });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(ws.sentJson.some((m) => m.type === "pageClosed" && m.id === 15 && /last open tab/i.test(m.error?.message || "")));

  ws.emitText({ type: "newPage", id: 16 });
  await new Promise((r) => setTimeout(r, 30));
  const created = ws.sentJson.find((m) => m.type === "pageCreated" && m.id === 16);
  assert.equal(created?.error, null);
  assert.equal(created?.pages?.length, 2);

  // Closing background tab 0 emits pagesChanged and preserves remaining tab
  ws.emitText({ type: "closePage", id: 17, pageIndex: 0 });
  await new Promise((r) => setTimeout(r, 30));
  const closedMsg = ws.sentJson.find((m) => m.type === "pageClosed" && m.id === 17);
  assert.equal(closedMsg?.error, null);
  assert.equal(closedMsg?.remaining, 1);

  handle.cleanup("done");
});
