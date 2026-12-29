// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { acquireExecuteLease } from "./codemode/writer-lease.mjs";
import { toolBudget, openWriterFence, observeRawOperation, untilAbort } from "./codemode/execution-lifetime.mjs";
import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import EventEmitter from "node:events";
import path from "node:path";
import playwrightMcp from "@playwright/mcp";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { DiagnosticTiming } from "./diagnostic-timing.mjs";
import { EXECUTION_PHASES, CodeModeExecutor } from "./codemode/executor.mjs";
import { createCodeModeServer } from "./codemode/server.mjs";
import { ERROR_CODES, LAYERS, StructuredError, sendJsonResponse } from "./errors.mjs";
import { TakeoverJournal, captureSessionPageSnapshot } from "./takeover-journal.mjs";
import { resolveActiveTab, tabIdentity, openSessionPages, beginTabModel, declaredModelId, tabModel } from "./session-tabs.mjs";
import { JournalAccess, LiveJournalStore, beginClassicAction } from "./live-journal.mjs";
import { executeLeaseHeld, waitForExecuteLeaseIdle } from "./codemode/writer-lease.mjs";
import {
  BROWSER_VIRTUAL_ORIGIN,
  DEFAULT_VIEWPORT,
  MAX_AGENT_FIELD_LEN,
  parsePositiveInt,
  readJsonBody,
  sanitizeLabel,
  sanitizeSessionName,
  validateLocale,
  validateTimezoneId,
} from "./utils.mjs";

const { createConnection: defaultCreateConnection } = playwrightMcp;

export const MAX_MCP_REQUEST_BYTES = 2 * 1024 * 1024;
export const MAX_MCP_RESPONSE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_SESSION_TTL_MS = 30 * 60_000;
export const DEFAULT_VIEWER_PIN_MAX_MS = 4 * 60 * 60_000;
export const DEFAULT_VIEWER_DECAY_GRACE_MS = 5 * 60_000;
export const DEFAULT_RUN_CODE_TIMEOUT_MS = 60_000;
export const DEFAULT_TAKEOVER_IDLE_MS = 5 * 60_000;
export const TAKEOVER_DRAIN_WAIT_MS = 5_000;
export const DEFAULT_TOOL_MODE = "code";
const PAGE_TITLE_TIMEOUT_MS = 200;
const MAX_HEARTBEAT_BATCH = 64;
const JSON_RPC_SERVER_ERROR = -32000;
const DEFAULT_TAKEOVER_WAIT_MS = 45_000;
const MIN_TAKEOVER_WAIT_MS = 250;
const MAX_TAKEOVER_WAIT_MS = 300_000;
const CLOSE_FINALIZE_WAIT_MS = 300;
const TAKEOVER_NOT_GRANTED = Symbol("takeover_not_granted");
const TAKEOVER_REMEDIATION =
  "Human took control of this session. Immediately call browser_wait_for_release to wait until the user releases control and receive a summary of what they did, then resume automatically.";

const CLASSIC_NAVIGATION_TOOLS = new Set(["browser_navigate", "browser_navigate_back", "browser_navigate_forward", "browser_reload"]);

// What a Classic call is about to allocate in a running context, judged before it runs. Clicks,
// popups and browser_run_code_unsafe cannot be told apart from reads, so they are not gated here.
function classicGrowthKind(params, openPages) {
  const name = String(params?.name || "");
  const action = params?.arguments?.action;
  if (name === "browser_tabs") {
    if (action === "new") return "tab";
    if (action !== "list") return null;
  } else if (CLASSIC_NAVIGATION_TOOLS.has(name)) {
    return "navigation";
  }
  // With no tab open, the tool opens one before doing anything else.
  return openPages === 0 && name !== "browser_close" ? "tab" : null;
}

// RAM pressure in one snapshot. Automatic sizing gives a byte budget, which is null while the
// reading is invalid: nothing is evicted on unknown data. Without a budget the percentages rule.
function memoryPressure(snap, controllerPct) {
  const budget = snap.memoryBudget;
  if (budget === null) return { emergency: false, overCeiling: false, evictTakeover: false };
  if (budget) {
    const { limitBytes, ceilingBytes, workingSetBytes, effectiveBytes } = budget;
    return {
      emergency: workingSetBytes >= ceilingBytes,
      overCeiling: effectiveBytes >= ceilingBytes,
      // The midpoint between ceiling and limit, compared without rounding.
      evictTakeover: 2 * workingSetBytes >= ceilingBytes + limitBytes,
    };
  }
  // Large containers may admit above 90%; being within that ceiling is not an emergency.
  const admissionPct = [snap.thresholds?.memoryAdmissionPct, controllerPct].find(Number.isFinite) ?? 90;
  const emergencyPct = Math.max(90, admissionPct);
  const takeoverEvictPct = Math.max(95, emergencyPct + (100 - emergencyPct) / 2);
  return {
    emergency: snap.memoryWorkingSetPct >= emergencyPct,
    overCeiling: snap.effectiveMemoryPct >= admissionPct,
    evictTakeover: snap.memoryWorkingSetPct >= takeoverEvictPct,
  };
}

function typedToolError(err) {
  return { isError: true, content: [{ type: "text", text: JSON.stringify(err.toJSON()) }] };
}

// How a Classic tool result reads in the journal: a timeout may still have acted on the page.
function classicOutcome(result, signal) {
  if (signal.aborted) return "unknown";
  if (!result?.isError) return "done";
  const text = (result.content || []).map((part) => part?.text || "").join("\n");
  return /timeout|timed out/i.test(text) ? "unknown" : "error";
}

function toPublicTakeoverRecord(rec) {
  if (!rec) return null;
  return {
    takeoverId: rec.takeoverId,
    reason: rec.reason,
    startedAt: rec.startedAt,
    releasedAt: rec.releasedAt,
    durationMs: rec.durationMs,
    before: rec.before,
    after: rec.after,
    humanActions: rec.humanActions,
  };
}

function normalizeToolMode(raw, fallback = DEFAULT_TOOL_MODE) {
  const mode = String(raw || "").trim().toLowerCase();
  if (mode === "code" || mode === "classic") return mode;
  return fallback;
}

// Gateway overwrites trusted scope header; resolve actual browser mode once.
function assertModeAllowed(req, mode) {
  const allowed = String(req.headers["x-agbr-allowed-modes"] || "").split(",").map(v => v.trim());
  if (req.headers["x-agbr-allowed-modes"] !== undefined && !allowed.includes(mode)) {
    throw new StructuredError({ layer: LAYERS.AUTH, code: ERROR_CODES.SESSION_FORBIDDEN, httpStatus: 403,
      message: `Connect key is not permitted to use MCP mode "${mode}"`, remediation: "Select an allowed MCP mode or update the key scope" });
  }
}

class BufferedHttpResponse extends EventEmitter {
  constructor(maxBytes) {
    super();
    this.maxBytes=maxBytes;
    this.oversized=false;
    this.statusCode = 200;
    this.headers = new Map();
    this.headersSent = false;
    this.writableEnded = false;
    this.chunks = [];
    this.totalBytes = 0;
    this.donePromise = new Promise((resolve) => {
      this._resolveDone = resolve;
    });
  }

  setHeader(name, value) {
    this.headers.set(String(name).toLowerCase(), value);
  }

  getHeader(name) {
    return this.headers.get(String(name).toLowerCase());
  }

  hasHeader(name) {
    return this.headers.has(String(name).toLowerCase());
  }

  removeHeader(name) {
    this.headers.delete(String(name).toLowerCase());
  }

  writeHead(statusCode, reasonOrHeaders, maybeHeaders) {
    this.statusCode = statusCode;
    const hdrs = typeof reasonOrHeaders === "object" && reasonOrHeaders !== null ? reasonOrHeaders : maybeHeaders;
    if (hdrs) {
      for (const [k, v] of Object.entries(hdrs)) {
        this.setHeader(k, v);
      }
    }
    this.headersSent = true;
    return this;
  }

  flushHeaders() {
    this.headersSent = true;
  }

  write(chunk, encoding) {
    if (this.writableEnded) return false;
    if(this.oversized)return true;
    const bytes=typeof chunk==="string"?Buffer.byteLength(chunk,encoding||"utf8"):chunk.byteLength;
    if(bytes>this.maxBytes-this.totalBytes){
      this.oversized=true;this.chunks.length=0;this.totalBytes=0;
      return true;
    }
    const buf=Buffer.isBuffer(chunk)?chunk:chunk instanceof Uint8Array
      ?Buffer.from(chunk.buffer,chunk.byteOffset,chunk.byteLength):Buffer.from(String(chunk),encoding||"utf8");
    this.chunks.push(buf);this.totalBytes+=buf.length;
    return true;
  }

  end(chunk, encoding, cb) {
    if (typeof chunk === "function") {
      cb = chunk;
      chunk = undefined;
    } else if (typeof encoding === "function") {
      cb = encoding;
      encoding = undefined;
    }
    if (chunk !== undefined && chunk !== null) {
      this.write(chunk, encoding);
    }
    this.headersSent = true;
    this.writableEnded = true;
    this.emit("finish");
    this.emit("close");
    this._resolveDone();
    cb?.();
    return this;
  }

  bodyBuffer() {
    return Buffer.concat(this.chunks, this.totalBytes);
  }
}

function runCodeTimeoutForCall(body, baseTimeoutMs) {
  if (!body || body.method !== "tools/call") return 0;
  const name = body.params?.name;
  // Independent transport backstop; code and metadata share one budget.
  if(name==="browser_execute")return toolBudget(body.params.arguments?.timeoutMs,baseTimeoutMs)+250;
  if (name === "browser_run_code_unsafe" || name === "browser_run_code") return baseTimeoutMs;
  return 0;
}

function parseBoolEnv(raw, fallback) {
  const val = String(raw ?? "").trim().toLowerCase();
  if (!val) return fallback;
  if (val === "false" || val === "0" || val === "no") return false;
  if (val === "true" || val === "1" || val === "yes") return true;
  return fallback;
}

function formatSafeToolCallAction(toolName, args, nowIso) {
  const name = sanitizeLabel(toolName, 64);
  let detail = "";
  if (args && typeof args === "object") {
    if (toolName === "browser_navigate" && typeof args.url === "string") {
      try {
        const u = new URL(args.url.trim());
        if (u.protocol === "http:" || u.protocol === "https:") {
          detail = sanitizeLabel(`${u.origin}${u.pathname}`, 96);
        }
      } catch {
        /* ignore */
      }
    } else if (toolName === "browser_click") {
      if (typeof args.element === "string" && args.element.trim()) {
        detail = sanitizeLabel(args.element, 64);
      } else if (typeof args.ref === "string" && args.ref.trim()) {
        detail = sanitizeLabel(`ref:${args.ref}`, 32);
      }
    }
  }
  return {
    name,
    ...(detail ? { detail } : {}),
    at: nowIso,
  };
}

function makeJsonRpcError(id, structuredErr) {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: {
      code: JSON_RPC_SERVER_ERROR,
      message: structuredErr.message,
      data: structuredErr.toJSON(),
    },
  };
}

// Native JS SDK preserves an application RPC error only on a 2xx response.
// Both flags must be enabled; default HTTP status codes remain unchanged.
function sendExecuteError(res,body,session,err,receipt=null){
  const payload=makeJsonRpcError(body.id,err);
  const structured=body.params?.name==="browser_execute"&&body.params?.arguments?.actionReceipt===true&&
    body.params?._meta?.["agbr-kit/structured-errors"]===true;
  if(receipt)payload.error.data.actionReceipt=receipt.snapshot();
  if(structured)payload.error.data.httpStatus=err.httpStatus;
  sendJsonResponse(res,{statusCode:structured?200:err.httpStatus,payload,headers:{"Mcp-Session-Id":session.id}});
}

function watchStartup(session) {
  const { context, releaseSlot } = session;
  const done = releaseSlot?.startupDone;
  if (!done || done.aborted || !context.on) return;
  const onLoad = (page) => {
    if (session.closed || context !== session.context || page.isClosed?.()) return;
    if (/^https?:\/\//i.test(page.url())) releaseSlot.finishStartup();
  };
  const detach = () => {
    context.off("pageload", onLoad);
    context.off("close", detach);
    done.removeEventListener("abort", detach);
  };
  context.on("pageload", onLoad);
  context.on("close", detach);
  done.addEventListener("abort", detach, { once: true });
}

export class McpHost {
  constructor({
    admission,
    pool,
    files,
    actionJournal = null,
    createConnection = defaultCreateConnection,
    createTransport = null,
    toolMode = normalizeToolMode(process.env.MCP_TOOL_MODE, DEFAULT_TOOL_MODE),
    allowModeOverride = parseBoolEnv(process.env.MCP_ALLOW_MODE_OVERRIDE, true),
    codeExecutor = null,
    sessionTtlMs = parsePositiveInt(process.env.SESSION_TTL_MS, DEFAULT_SESSION_TTL_MS),
    viewerPinMaxMs = parsePositiveInt(process.env.VIEWER_PIN_MAX_MS, DEFAULT_VIEWER_PIN_MAX_MS),
    viewerDecayGraceMs = parsePositiveInt(process.env.VIEWER_DECAY_GRACE_MS, DEFAULT_VIEWER_DECAY_GRACE_MS),
    runCodeTimeoutMs = parsePositiveInt(process.env.RUN_CODE_TIMEOUT_MS, DEFAULT_RUN_CODE_TIMEOUT_MS),
    takeoverIdleMs = parsePositiveInt(process.env.TAKEOVER_IDLE_MS, DEFAULT_TAKEOVER_IDLE_MS),
    maxResponseBytes = parsePositiveInt(process.env.MAX_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_BYTES),
    defaultTimezoneId = process.env.DEFAULT_TIMEZONE || "",
    defaultLocale = process.env.DEFAULT_LOCALE || "",
  }) {
    this.admission = admission;
    this.pool = pool;
    this.files = files;
    this.actionJournal = actionJournal;
    this.createConnection = createConnection;
    this.toolMode = normalizeToolMode(toolMode, DEFAULT_TOOL_MODE);
    this.allowModeOverride = Boolean(allowModeOverride);
    this.diagnosticTiming=process.env.AGBR_DIAGNOSTIC_TIMING==="1"?new DiagnosticTiming([
      "admissionWait","admissionWaitFailed","contextAcquire","contextAcquireFailed","contextRelease","contextReleaseFailed"
    ]):null;
    this.diagnosticEpoch=this.diagnosticTiming?crypto.randomUUID():null;
    this.unstartedExecutorTimings=this.diagnosticTiming?new DiagnosticTiming(EXECUTION_PHASES):null;
    this.codeExecutor = codeExecutor;
    this.ownsCodeExecutor = !codeExecutor;
    this.requestSignalStore = new AsyncLocalStorage();
    this.createTransport =
      createTransport ||
      ((sessionId) =>
        new StreamableHTTPServerTransport({
          sessionIdGenerator: () => sessionId,
          enableJsonResponse: true,
        }));
    this.sessionTtlMs = sessionTtlMs;
    this.viewerPinMaxMs = viewerPinMaxMs;
    this.viewerDecayGraceMs = viewerDecayGraceMs;
    this.runCodeTimeoutMs = runCodeTimeoutMs;
    this.takeoverIdleMs = takeoverIdleMs;
    this.maxResponseBytes = maxResponseBytes;
    this.defaultTimezoneId = "";
    this.defaultLocale = "";
    if (String(defaultTimezoneId || "").trim()) {
      try {
        this.defaultTimezoneId = validateTimezoneId(defaultTimezoneId);
      } catch (err) {
        process.stderr.write(`[mcp-host] warning: ignoring invalid DEFAULT_TIMEZONE: ${err.message}\n`);
      }
    }
    if (String(defaultLocale || "").trim()) {
      try {
        this.defaultLocale = validateLocale(defaultLocale);
      } catch (err) {
        process.stderr.write(`[mcp-host] warning: ignoring invalid DEFAULT_LOCALE: ${err.message}\n`);
      }
    }

    this.sessions = new Map();
    this.liveJournals = new LiveJournalStore();
    this.journalAccess = new JournalAccess();
    this.tunnelLocalPorts = new Map();
    this.initializingTunnels = new Map();
    this.initializingSessions = new Map();
    this.closed = false;
    this.pageTitleCache = new WeakMap();
    this.ttlTimer = setInterval(() => {
      void this.reapExpiredSessions();
    }, 15_000);
    this.ttlTimer.unref?.();
  }

  getSessionForClient(sessionId, clientId) {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed) {
      throw new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: "session_not_found",
        message: `MCP session not found: ${sessionId}`,
        httpStatus: 404,
      });
    }
    if (!clientId || session.clientId !== clientId) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: "session_forbidden",
        message: "Session does not belong to caller clientId",
        httpStatus: 403,
      });
    }
    return session;
  }

  #enqueueLoopbackPermission(session, enabled) {
    const run = async () => {
      if (session.closed || !session.setLoopbackPermission) return;
      try {
        await session.setLoopbackPermission(Boolean(enabled));
      } catch (firstErr) {
        if (session.closed || !session.setLoopbackPermission) return;
        try {
          // WorkerPool resets stale worker.cdpSession on send error; one retry recovers cleanly.
          await session.setLoopbackPermission(Boolean(enabled));
        } catch (retryErr) {
          console.error(
            `[agbr-browser] warning: failed setting loopback-network=${Boolean(enabled)} for session ${session.id}:`,
            retryErr || firstErr
          );
        }
      }
    };
    const next = session.permChain.then(run, run);
    session.permChain = next.catch(() => {});
    return next;
  }

  #getRequestContext() {
    const store = this.requestSignalStore.getStore();
    return store && typeof store === "object" && "signal" in store ? store : null;
  }

  #getRequestSignal() {
    const store = this.requestSignalStore.getStore();
    if (!store) return null;
    return typeof store === "object" && "signal" in store ? store.signal : store;
  }

  #recordRequestAckedTakeover(takeoverId) {
    const ctx = this.#getRequestContext();
    if (ctx && takeoverId !== undefined && takeoverId !== null) {
      ctx.ackedTakeoverId = takeoverId;
    }
  }

  restoreUnacknowledgedTakeover(session, takeoverId) {
    if (!session || takeoverId === undefined || takeoverId === null) return false;
    const rec = session.lastCompletedTakeover;
    if (!rec || rec.takeoverId !== takeoverId || !rec.acknowledged) return false;
    if (typeof rec._waiterConsumers === "number" && rec._waiterConsumers > 1) {
      rec._waiterConsumers -= 1;
      return false;
    }
    rec._waiterConsumers = 0;
    rec.acknowledged = false;
    session.pendingTakeoverDownloads = null;
    return true;
  }

  restoreUnacknowledgedTakeoverForClient(sessionId, clientId, takeoverId) {
    try {
      const session = this.getSessionForClient(sessionId, clientId);
      return this.restoreUnacknowledgedTakeover(session, takeoverId);
    } catch {
      return false;
    }
  }

  async #ensureContext(session) {
    if (session.closed) {
      throw new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "Session is already closed",
        httpStatus: 404,
      });
    }
    if (session.context) return session.context;
    if (session.contextPromise) return session.contextPromise;

    const reqSignal = this.#getRequestSignal();
    const signal = reqSignal
      ? AbortSignal.any([session.abortController.signal, reqSignal])
      : session.abortController.signal;

    session.contextPromise = (async () => {
      const diag=this.diagnosticTiming, admissionAt=diag?performance.now():0;
      let releaseSlot;
      try{releaseSlot=await this.admission.acquireSlot(signal);}
      catch(err){if(diag)diag.record("admissionWaitFailed",admissionAt,performance.now());throw err;}
      if(diag)diag.record("admissionWait",admissionAt,performance.now());
      if (session.closed) {
        releaseSlot();
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Session closed while waiting for admission slot",
          httpStatus: 404,
        });
      }
      try {
        const allowLoopback = Boolean(this.tunnelLocalPorts.get(session.tunnelId) ?? session.hasLocalPorts);
        const cfg = session.contextConfig || {};
        const pendingStorageState = cfg.storageState;
        const contextAt=diag?performance.now():0;
        let acquired;
        try{
          acquired = await this.pool.acquireContext({
            proxyUrl: session.proxyUrl,
            allowLoopbackNetwork: allowLoopback,
            timezoneId: session.timezoneId || "",
            locale: session.locale || "",
            storageState: pendingStorageState,
            device: cfg.device || "",
            viewport: cfg.viewport,
            userAgent: cfg.userAgent || "",
            isMobile: cfg.isMobile,
            hasTouch: cfg.hasTouch,
            deviceScaleFactor: cfg.deviceScaleFactor,
            colorScheme: cfg.colorScheme || "",
            geolocation: cfg.geolocation,
            permissions: cfg.permissions,
          });
        }catch(err){if(diag)diag.record("contextAcquireFailed",contextAt,performance.now());throw err;}
        if(diag)diag.record("contextAcquire",contextAt,performance.now());
        // Consume one-shot storageState immediately so credentials/cookies are not retained in heap.
        if (session.contextConfig && Object.prototype.hasOwnProperty.call(session.contextConfig, "storageState")) {
          delete session.contextConfig.storageState;
        }
        if (session.closed) {
          await acquired.release();
          releaseSlot();
          throw new StructuredError({
            layer: LAYERS.BROWSER,
            code: ERROR_CODES.CONTEXT_CLOSED,
            message: "Session closed during context acquisition",
            httpStatus: 404,
          });
        }
        session.releaseSlot = releaseSlot;
        session.releaseContext = acquired.release;
        session.setLoopbackPermission = acquired.setLoopbackPermission || null;
        session.context = acquired.context;
        watchStartup(session);
        const latestAllow = Boolean(this.tunnelLocalPorts.get(session.tunnelId) ?? session.hasLocalPorts);
        if (latestAllow !== allowLoopback && session.setLoopbackPermission) {
          await this.#enqueueLoopbackPermission(session, latestAllow);
        }
        return session.context;
      } catch (err) {
        releaseSlot();
        throw err;
      }
    })();

    try {
      return await session.contextPromise;
    } catch (err) {
      session.contextPromise = null;
      throw err;
    }
  }

  // Headroom for growth inside an already admitted session; throws memory_limit_reached. `initial`
  // marks the session's first page, which a still active startup reservation already pays for.
  // `owner` lets the core drop the headroom when the session ends.
  #reserveGrowth(session, kind, initial) {
    const owner = session.releaseSlot;
    return this.admission.reserveGrowth({ owner, startup: initial ? owner : undefined, kind });
  }

  #reserveClassicGrowth(session, params) {
    // A context which does not exist yet is admitted by its own session slot.
    if (!session.context) return null;
    const open = openSessionPages(session.context).length;
    const kind = classicGrowthKind(params, open);
    return kind ? this.#reserveGrowth(session, kind, open <= (kind === "tab" ? 0 : 1)) : null;
  }

  async reapplyLoopbackPermission(session) {
    if (!session || session.closed || !session.setLoopbackPermission) return;
    const allow = Boolean(this.tunnelLocalPorts.get(session.tunnelId) ?? session.hasLocalPorts);
    if (allow) {
      await this.#enqueueLoopbackPermission(session, true);
    }
  }

  recordAction(session, entry) {
    if (!session || !entry || typeof entry !== "object") return;
    if (!Array.isArray(session.actionHistory)) {
      session.actionHistory = [];
    }
    const item = {
      kind: entry.kind === "takeover" ? "takeover" : "agent",
      name: sanitizeLabel(entry.name || "", 64),
      ...(entry.detail ? { detail: sanitizeLabel(entry.detail, 128) } : {}),
      ...(entry.summary ? { summary: sanitizeLabel(entry.summary, 240) } : {}),
      at: String(entry.at || new Date().toISOString()),
    };
    session.actionHistory.push(item);
    if (session.actionHistory.length > 200) {
      session.actionHistory.shift();
    }
    session.activeStream?.notifyTimelineEvent?.(item);
    if (item.kind === "takeover" && session.liveJournal) {
      // Only the hand-over is journaled; what the person does while holding control is not.
      const marker = session.liveJournal.beginAction({ tabId: null }, { action: item.name });
      session.liveJournal.finishAction(marker, "done");
    }
    if (item.kind === "takeover") {
      try { this.actionJournal?.bind(session.clientId, session.id)?.observe(item.name); } catch { /* best effort */ }
    }
  }

  // The page Classic tools act on, following @playwright/mcp's own current-tab rule.
  #classicPage(session) {
    const pages = openSessionPages(session.context);
    let index = pages.indexOf(session.classicPage);
    if (index < 0) {
      index = Math.min(session.classicPageIndex ?? 0, pages.length - 1);
      session.classicPage = pages[index];
    }
    session.classicPageIndex = Math.max(index, 0);
    return session.classicPage;
  }

  // Declares the model and journals a Classic call. An invalid model ID rejects the call unrun.
  async #beginClassicCapture(session, params) {
    const modelId = declaredModelId(params);
    const tool = String(params?.name || "");
    const args = params?.arguments || {};
    const tabChange = tool === "browser_tabs" && (args.action === "new" || args.action === "select");
    const tabRead = tool === "browser_tabs" && !tabChange;
    const before = this.#classicPage(session);
    const identity = (page) => tabIdentity(session, session.context, page);
    // The very first call has no page yet; it appears while the tool runs.
    const page = before ?? {
      url: () => this.#classicPage(session)?.url() ?? "",
      locator: (target) => this.#classicPage(session).locator(target),
    };
    const startedOn = before ? identity(before) : { tabId: null, contextGeneration: 0 };
    let finishModel = before && !tabChange && !tabRead ? beginTabModel(session, startedOn, modelId) : null;
    const finishJournal = await beginClassicAction({ journal: session.liveJournal, identity: startedOn, tool, args, page });
    return async (outcome) => {
      if (tabChange && outcome === "done") {
        const pages = openSessionPages(session.context);
        session.classicPage = args.action === "new" ? pages.at(-1) : pages[args.index];
      }
      const after = this.#classicPage(session);
      const acted = after && (tabChange || !before) ? identity(after) : null;
      if (acted && !tabRead) finishModel = beginTabModel(session, acted, modelId);
      finishModel?.();
      await finishJournal(outcome, acted ? { tabId: acted.tabId, url: after.url() } : undefined);
    };
  }

  requestJournalAccess(sessionId, clientId, tunnelId) {
    const session = this.getSessionForClient(sessionId, clientId);
    return this.journalAccess.request(session, tunnelId);
  }

  // Only the connection that created the session can approve a viewer; the answer for everyone
  // else does not say whether the code exists.
  approveJournalAccess(code, clientId, tunnelId, confirm) {
    const session = this.journalAccess.approve(code, {
      clientId, tunnelId, confirm, findSession: (id) => this.sessions.get(id),
    });
    if (!session) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: ERROR_CODES.SESSION_NOT_FOUND,
        message: "Unknown or expired approval code for this connection",
        httpStatus: 404,
      });
    }
    return { sessionId: session.id, sessionName: session.sessionName || "", approved: Boolean(confirm) };
  }

  readLiveJournal(sessionId, clientId, tunnelId, { cursor = null, ticket } = {}) {
    const session = this.getSessionForClient(sessionId, clientId);
    const access = this.journalAccess.access(session, ticket, tunnelId);
    return { access, ...session.liveJournal.readPage(cursor, access) };
  }

  revokeJournalAccess(sessionId, clientId, ticket) {
    this.journalAccess.revoke(this.getSessionForClient(sessionId, clientId).id, ticket);
  }

  // Internal only; existing authorized live-session lookup is the ownership boundary.
  // Closed sessions and other principals never gain read access through this method.
  async readActionJournal(sessionId, clientId, options = {}) {
    const session = this.getSessionForClient(sessionId, clientId);
    if (!this.actionJournal) return [];
    return this.actionJournal.read(session.clientId, session.id, options);
  }

  codeModeStats() {
    const stats=this.codeExecutor&&typeof this.codeExecutor.stats==="function"?this.codeExecutor.stats():{total:0,idle:0,queued:0};
    if(this.diagnosticTiming){
      stats.diagnosticEpoch=this.diagnosticEpoch;
      const contexts=new Set();
      for(const session of this.sessions.values())if(!session.closed&&session.context?.pages?.().some(p=>!p.isClosed?.()))contexts.add(session.context);
      stats.readyContexts=contexts.size;
      stats.timings={...(stats.timings||this.unstartedExecutorTimings.snapshot()),...this.diagnosticTiming.snapshot()};
    }
    return stats;
  }

  async resetSessionContext(
    session,
    {
      timezoneId = "",
      locale = "",
      storageState = undefined,
      device = undefined,
      viewport = undefined,
      userAgent = undefined,
      isMobile = undefined,
      hasTouch = undefined,
      deviceScaleFactor = undefined,
      colorScheme = undefined,
      geolocation = undefined,
      permissions = undefined,
      flushDownloads = null,
      onContextReplaced = null,
      ensureInitialPage = null,
    } = {}
  ) {
    const resolvedTimezoneId = timezoneId || this.defaultTimezoneId || "";
    const resolvedLocale = locale || this.defaultLocale || "";
    const applyContextConfig = () => {
      const nextCfg = { ...(session.contextConfig || {}) };
      if (device !== undefined) {
        if (device === null || device === "") {
          delete nextCfg.device;
        } else {
          nextCfg.device = String(device);
        }
      }
      if (viewport !== undefined) {
        if (viewport === null) delete nextCfg.viewport;
        else nextCfg.viewport = viewport;
      }
      if (userAgent !== undefined) {
        if (userAgent === null || userAgent === "") delete nextCfg.userAgent;
        else nextCfg.userAgent = String(userAgent);
      }
      if (isMobile !== undefined) {
        if (isMobile === null) delete nextCfg.isMobile;
        else nextCfg.isMobile = Boolean(isMobile);
      }
      if (hasTouch !== undefined) {
        if (hasTouch === null) delete nextCfg.hasTouch;
        else nextCfg.hasTouch = Boolean(hasTouch);
      }
      if (deviceScaleFactor !== undefined) {
        if (deviceScaleFactor === null) delete nextCfg.deviceScaleFactor;
        else nextCfg.deviceScaleFactor = deviceScaleFactor;
      }
      if (colorScheme !== undefined) {
        if (colorScheme === null || colorScheme === "") delete nextCfg.colorScheme;
        else nextCfg.colorScheme = String(colorScheme);
      }
      if (geolocation !== undefined) {
        if (geolocation === null) delete nextCfg.geolocation;
        else nextCfg.geolocation = geolocation;
      }
      if (permissions !== undefined) {
        if (permissions === null) delete nextCfg.permissions;
        else nextCfg.permissions = permissions;
      }
      if (storageState !== undefined && storageState !== null) {
        nextCfg.storageState = storageState;
      } else {
        delete nextCfg.storageState;
      }
      session.contextConfig = nextCfg;
      return nextCfg;
    };

    // Serialize concurrent resetSessionContext calls so two resets never race on context/slot teardown.
    while (session.resetInFlight) {
      await session.resetInFlight.catch(() => {});
    }
    if (session.closed) {
      throw new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "Browser session is closed",
        httpStatus: 404,
      });
    }
    if (session.contextPromise && !session.context) {
      await session.contextPromise.catch(() => {});
    }
    if (session.closed) {
      throw new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "Browser session is closed",
        httpStatus: 404,
      });
    }
    if (!session.context) {
      session.timezoneId = resolvedTimezoneId;
      session.locale = resolvedLocale;
      const cfg = applyContextConfig();
      return {
        ok: true,
        reset: false,
        timezoneId: resolvedTimezoneId || null,
        locale: resolvedLocale || null,
        ...(cfg.device ? { device: cfg.device } : {}),
        ...(cfg.colorScheme ? { colorScheme: cfg.colorScheme } : {}),
      };
    }

    // Admit the replacement before anything of the old context is torn down.
    const releaseGrowth = this.#reserveGrowth(session, "reset", openSessionPages(session.context).length <= 1);

    let resolveGate;
    let rejectGate;
    const resetGate = new Promise((resolve, reject) => {
      resolveGate = resolve;
      rejectGate = reject;
    });
    // Prevent unhandled rejection if no concurrent caller awaits session.contextPromise during a failed reset.
    resetGate.catch(() => {});

    const runReset = async () => {
      if (flushDownloads) {
        await flushDownloads();
      }
      await session.permChain;

      // Suspend active Live View stream BEFORE closing the old BrowserContext so clientWs stays open.
      const activeStream = session.activeStream;
      if (activeStream?.suspendForContextReset) {
        await activeStream.suspendForContextReset();
      }

      // Install resetGate as session.contextPromise BEFORE clearing session.context so concurrent
      // #ensureContext() callers wait for the reset instead of acquiring a duplicate slot/context.
      const oldRelease = session.releaseContext;
      session.contextPromise = resetGate;
      session.context = null;
      session.releaseContext = null;
      session.setLoopbackPermission = null;
      if (oldRelease) {
        await oldRelease().catch(() => {});
      }

      session.timezoneId = resolvedTimezoneId;
      session.locale = resolvedLocale;
      const cfg = applyContextConfig();

      if (session.closed) {
        session.contextPromise = null;
        if (session.releaseSlot) {
          session.releaseSlot();
          session.releaseSlot = null;
        }
        activeStream?.cleanup?.("Session closed");
        const closedErr = new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Session closed during context reset",
          httpStatus: 404,
        });
        rejectGate(closedErr);
        throw closedErr;
      }

      const allowLoopback = Boolean(this.tunnelLocalPorts.get(session.tunnelId) ?? session.hasLocalPorts);
      let acquired;
      try {
        const pendingStorageState = cfg.storageState;
        acquired = await this.pool.acquireContext({
          proxyUrl: session.proxyUrl,
          allowLoopbackNetwork: allowLoopback,
          timezoneId: session.timezoneId || "",
          locale: session.locale || "",
          storageState: pendingStorageState,
          device: cfg.device || "",
          viewport: cfg.viewport,
          userAgent: cfg.userAgent || "",
          isMobile: cfg.isMobile,
          hasTouch: cfg.hasTouch,
          deviceScaleFactor: cfg.deviceScaleFactor,
          colorScheme: cfg.colorScheme || "",
          geolocation: cfg.geolocation,
          permissions: cfg.permissions,
        });
        if (session.contextConfig && Object.prototype.hasOwnProperty.call(session.contextConfig, "storageState")) {
          delete session.contextConfig.storageState;
        }
      } catch (err) {
        // Release the admission slot on failure because session.context is now null; next ensureContext acquires cleanly.
        session.contextPromise = null;
        if (session.releaseSlot) {
          session.releaseSlot();
          session.releaseSlot = null;
        }
        if (session.activeStream === activeStream && activeStream) {
          activeStream.cleanup("Context reset failed");
        }
        rejectGate(err);
        throw err;
      }

      if (session.closed) {
        session.contextPromise = null;
        await acquired.release().catch(() => {});
        if (session.releaseSlot) {
          session.releaseSlot();
          session.releaseSlot = null;
        }
        activeStream?.cleanup?.("Session closed");
        const closedErr = new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Session closed during context reset",
          httpStatus: 404,
        });
        rejectGate(closedErr);
        throw closedErr;
      }

      session.context = acquired.context;
      watchStartup(session);
      session.releaseContext = acquired.release;
      session.setLoopbackPermission = acquired.setLoopbackPermission || null;

      const latestAllow = Boolean(this.tunnelLocalPorts.get(session.tunnelId) ?? session.hasLocalPorts);
      if (latestAllow !== allowLoopback && session.setLoopbackPermission) {
        await this.#enqueueLoopbackPermission(session, latestAllow);
      }

      onContextReplaced?.();
      try {
        if (ensureInitialPage) {
          await ensureInitialPage();
        }
        if (!session.closed && session.activeStream === activeStream && activeStream?.rebindContext) {
          await activeStream.rebindContext(session.context);
        }
      } catch (err) {
        if (session.activeStream === activeStream && activeStream) {
          activeStream.cleanup("Context reset failed");
        }
        session.contextPromise = Promise.resolve(session.context);
        resolveGate(session.context);
        throw err;
      }

      session.contextPromise = Promise.resolve(session.context);
      resolveGate(session.context);

      return {
        ok: true,
        reset: true,
        timezoneId: session.timezoneId || null,
        locale: session.locale || null,
        ...(cfg.device ? { device: cfg.device } : {}),
        ...(cfg.colorScheme ? { colorScheme: cfg.colorScheme } : {}),
      };
    };

    const p = runReset();
    session.resetInFlight = p;
    let replaced = false;
    try {
      const out = await p;
      replaced = true;
      return out;
    } finally {
      if (replaced) releaseGrowth(true);
      else releaseGrowth();
      if (session.resetInFlight === p) {
        session.resetInFlight = null;
      }
    }
  }

  #getCodeExecutor() {
    if (!this.codeExecutor) {
      this.codeExecutor = new CodeModeExecutor({diagnostics:Boolean(this.diagnosticTiming)});
      this.ownsCodeExecutor = true;
    }
    return this.codeExecutor;
  }

  async #createSession({
    clientId,
    tunnelId,
    proxyUrl,
    hasLocalPorts = false,
    toolMode = this.toolMode,
    sessionName = "",
    agentName = "",
    agentVersion = "",
    timezoneId = "",
    locale = "",
  }) {
    if (!clientId || !tunnelId) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: "key_missing",
        message: "Missing trusted X-AGBR-Client-Id or X-AGBR-Tunnel-Id header",
        httpStatus: 401,
      });
    }

    if (this.closed) throw new StructuredError({ layer: LAYERS.BROWSER, code: ERROR_CODES.CONTEXT_CLOSED, message: "MCP host is closed", httpStatus: 503 });
    const initialHasLocalPorts = Boolean(hasLocalPorts);
    if (initialHasLocalPorts) {
      this.tunnelLocalPorts.set(tunnelId, true);
    } else {
      this.tunnelLocalPorts.delete(tunnelId);
    }

    const id = crypto.randomUUID();
    const now = Date.now();
    const resolvedMode = toolMode;

    const session = {
      id,
      clientId,
      tunnelId,
      proxyUrl: proxyUrl || "",
      hasLocalPorts: initialHasLocalPorts,
      toolMode: resolvedMode,
      sessionName: sanitizeSessionName(sessionName),
      agentName: sanitizeLabel(agentName, MAX_AGENT_FIELD_LEN) || "unknown",
      agentVersion: sanitizeLabel(agentVersion, MAX_AGENT_FIELD_LEN),
      timezoneId: timezoneId || "",
      locale: locale || "",
      contextConfig: {},
      createdAt: new Date(now).toISOString(),
      lastActiveAt: new Date(now).toISOString(),
      lastAgentActivityAt: now,
      lastAction: null,
      actionHistory: [],
      expiresAt: now + this.sessionTtlMs,
      viewerPinStartedAt: 0,
      lastViewerHeartbeatAt: 0,
      viewerPinned: false,
      closed: false,
      context: null,
      contextPromise: null,
      resetInFlight: null,
      releaseSlot: null,
      releaseContext: null,
      setLoopbackPermission: null,
      permChain: Promise.resolve(),
      abortController: new AbortController(),
      takeoverAbort: new AbortController(),
      activePageIndex: 0,
      inFlightCalls: new Set(),
      activeStream: null,
      takeover: {
        active: false,
        ready: false,
        viewerId: null,
        expiresAt: 0,
        timer: null,
        seq: 0,
        journal: null,
        finalizingPromise: null,
        releaseWaiters: new Set(),
        acquireWaiters: new Set(),
      },
      lastCompletedTakeover: null,
      pendingTakeoverDownloads: null,
      flushDownloads: null,
      transport: null,
      mcpServer: null,
      liveJournal: this.liveJournals.create(),
    };
    // Code Mode and Live View ask for headroom through the session they already hold.
    session.reserveGrowth = (kind, initial) => this.#reserveGrowth(session, kind, initial);

    let finishInit;
    const pending = { session, cancelled: false, done: new Promise(resolve => { finishInit = resolve; }) };
    this.initializingSessions.set(id, pending);
    this.initializingTunnels.set(tunnelId, (this.initializingTunnels.get(tunnelId) || 0) + 1);
    let committed = false;
    try {
      this.files.initSessionDir(id);
      const userConfig = {
        browser: { isolated: false },
        outputDir: this.files.downloadsDir(id),
        filePaths: "absolute",
        allowUnrestrictedFileAccess: true,
        ignoreRoots: true,
        timeouts: {
          action: 15_000,
          navigation: 60_000,
          idle: 0,
        },
      };

      // Capture this exact transport for cancellation hooks in the integrated candidate.
      const transport = this.createTransport(id);
      session.transport = transport;
      const onProtocolCancel=requestId=>{
        const ctx=this.#getRequestContext();
        if(!ctx||requestId===undefined)return null;
        return ()=>{
          if(ctx.cancelReplyIssued)return;
          ctx.cancelReplyIssued=true;
          ctx.protocolCancelled=true;
          if(session.closed||session.transport!==transport||typeof transport?.send!=="function")return;
          void Promise.resolve().then(()=>{
            if(session.closed||session.transport!==transport)return;
            return transport.send({jsonrpc:"2.0",id:requestId,error:{code:-32000,message:"Request cancelled"}});
          }).catch(()=>{});
        };
      };
      const mcpServer =
        resolvedMode === "code"
          ? createCodeModeServer({
              session,
              ensureContext: () => this.#ensureContext(session),
              resetContext: (opts) => this.resetSessionContext(session, opts),
              files: this.files,
              executor: this.#getCodeExecutor(),
              getRequestSignal: () => this.#getRequestSignal(),
              onProtocolCancel,
              registerActionReceipt:receipt=>{
                const ctx=this.#getRequestContext();
                if(ctx)ctx.receipt=receipt;
              },
              registerExports: entries => {
                const ctx = this.#getRequestContext();
                if (ctx) ctx.exports = entries;
              },
              runCodeTimeoutMs: this.runCodeTimeoutMs,
              defaultTimezoneId: this.defaultTimezoneId,
              defaultLocale: this.defaultLocale,
              reapplyLoopbackPermission: () => this.reapplyLoopbackPermission(session),
              recordAction: (entry) => this.recordAction(session, entry),
              journalBegin: this.actionJournal?.bind(session.clientId, session.id)?.begin || null,
              waitForTakeoverRelease: (opts) =>
                this.waitForTakeoverRelease(session.id, session.clientId, {
                  ...opts,
                  signal: this.#getRequestSignal(),
                  stageDownloadsForMcp: true,
                }),
              peekPendingTakeoverSummary: () => this.peekPendingTakeoverSummary(session),
              ackPendingTakeoverSummary: (takeoverId) =>
                this.acknowledgePendingTakeoverSummary(session, takeoverId, { stageDownloadsForNextMcp: true }),
              consumePendingTakeoverSummary: () => this.consumePendingTakeoverSummary(session),
            })
          : await this.createConnection(userConfig, () => this.#ensureContext(session).catch((err) => {
              // @playwright/mcp flattens this into text; keep it to restore the typed error.
              const ctx = this.#getRequestContext();
              if (ctx && err instanceof StructuredError) ctx.contextError = err;
              throw err;
            }));
      session.mcpServer = mcpServer;
      if(resolvedMode==="classic"){
        // Pinned Playwright MCP returns a Server with its validated handler
        // already registered; no public getter exists. Preserve validation
        // and observe raw handler completion even if transport suppresses reply.
        const handlers=mcpServer._requestHandlers,original=handlers?.get("tools/call");
        if(typeof original==="function"){
          handlers.set("tools/call",async(request,extra)=>{
            const ctx=this.#getRequestContext();
            if(!ctx?.classicSignal)throw Error("Classic request has no writer lease");
            const cancel=onProtocolCancel(extra?.requestId??request.id);
            if(cancel)extra?.signal?.addEventListener("abort",cancel,{once:true});
            try{
              if(extra?.signal?.aborted)cancel?.();
              const signal=extra?.signal?AbortSignal.any([ctx.classicSignal,extra.signal]):ctx.classicSignal;
              signal.throwIfAborted();
              const settle=await this.#beginClassicCapture(session,request.params);
              let releaseGrowth;
              try {
                releaseGrowth = this.#reserveClassicGrowth(session, request.params);
              } catch (err) {
                await settle("error");
                if (err instanceof StructuredError) return typedToolError(err);
                throw err;
              }
              let result;
              try {
                result = await observeRawOperation(original(request, { ...extra, signal }), ctx.classicSignal);
              } catch (err) {
                releaseGrowth?.();
                await settle(signal.aborted ? "unknown" : "error");
                throw err;
              }
              if (!result?.isError) releaseGrowth?.(true);
              else releaseGrowth?.();
              if (result?.isError && ctx.contextError) result = typedToolError(ctx.contextError);
              await settle(classicOutcome(result, signal));
              return result;
            }finally{if(cancel)extra?.signal?.removeEventListener("abort",cancel);}
          });
          session.classicTracksHandler=true;
        }else if(this.createConnection===defaultCreateConnection){
          throw Error("Unsupported Classic MCP adapter: tools/call handler unavailable");
        }
      }
      if (pending.cancelled || this.closed) throw new Error("Session initialization cancelled");
      await mcpServer.connect(transport);
      if (pending.cancelled || this.closed) throw new StructuredError({
        layer: LAYERS.BROWSER, code: ERROR_CODES.CONTEXT_CLOSED, message: "Session initialization cancelled", httpStatus: 503,
      });
      if (this.tunnelLocalPorts.has(tunnelId)) {
        session.hasLocalPorts = Boolean(this.tunnelLocalPorts.get(tunnelId));
      }
      this.sessions.set(id, session);
      committed = true;
      return session;
    } finally {
      try { if (!committed) await this.#disposeSession(session); } finally {
        this.initializingSessions.delete(id);
        const remaining = (this.initializingTunnels.get(tunnelId) || 1) - 1;
        if (remaining <= 0) {
          this.initializingTunnels.delete(tunnelId);
        } else {
          this.initializingTunnels.set(tunnelId, remaining);
        }
        if (!committed && remaining <= 0 && ![...this.sessions.values()].some(s => s.tunnelId === tunnelId)) this.tunnelLocalPorts.delete(tunnelId);
        finishInit();
      }
    }
  }

  async #resolveSessionForPost(req, body) {
    const clientId = String(req.headers["x-agbr-client-id"] || "").trim();
    const tunnelId = String(req.headers["x-agbr-tunnel-id"] || "").trim();
    const proxyUrl = String(req.headers["x-agbr-proxy-url"] || "").trim();
    const hasLocalPorts = String(req.headers["x-agbr-has-local-ports"] || "").trim() === "1";
    const incomingSessionId = String(req.headers["mcp-session-id"] || "").trim();

    if (!incomingSessionId) {
      if (body.method !== "initialize") {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.SESSION_NOT_FOUND,
          message: "Missing Mcp-Session-Id header on non-initialize request",
          httpStatus: 400,
        });
      }
      const reqUrl = new URL(req.url || "/mcp", BROWSER_VIRTUAL_ORIGIN);
      const rawQueryMode = reqUrl.searchParams.get("mode");
      const explicitMode = String(rawQueryMode || "").trim().toLowerCase();
      if (explicitMode && explicitMode !== "code" && explicitMode !== "classic") {
        throw new StructuredError({ layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "Unsupported MCP mode; use code or classic", httpStatus: 400 });
      }
      const requestedMode = explicitMode || this.toolMode;
      assertModeAllowed(req, requestedMode);
      if (rawQueryMode && !this.allowModeOverride && requestedMode !== this.toolMode) {
        throw new StructuredError({
          layer: LAYERS.AUTH,
          code: ERROR_CODES.SESSION_FORBIDDEN,
          message: `Per-session ?mode=${requestedMode} override is disabled (server locked to ${this.toolMode})`,
          remediation: "Set MCP_ALLOW_MODE_OVERRIDE=true on the server or omit --mode",
          httpStatus: 403,
        });
      }
      const rawQueryName =
        reqUrl.searchParams.get("session_name") || reqUrl.searchParams.get("sessionName") || "";
      const rawTimezone =
        reqUrl.searchParams.get("timezone") || reqUrl.searchParams.get("timezoneId") || "";
      const rawLocale = reqUrl.searchParams.get("locale") || "";
      const timezoneId = validateTimezoneId(rawTimezone) || this.defaultTimezoneId;
      const locale = validateLocale(rawLocale) || this.defaultLocale;
      const metaName =
        body.params?._meta?.sessionName || body.params?._meta?.session_name || "";
      const clientInfo = body.params?.clientInfo && typeof body.params.clientInfo === "object"
        ? body.params.clientInfo
        : {};
      return {
        session: await this.#createSession({
          clientId,
          tunnelId,
          proxyUrl,
          hasLocalPorts,
          toolMode: requestedMode,
          sessionName: rawQueryName || metaName,
          agentName: clientInfo.name || "",
          agentVersion: clientInfo.version || "",
          timezoneId,
          locale,
        }),
        created: true,
      };
    }
    const session = this.getSessionForClient(incomingSessionId, clientId);
    assertModeAllowed(req, session.toolMode);
    return { session, created: false };
  }

  #enforceClassicToolConfinement(session, body) {
    if (session.toolMode !== "classic" || body.method !== "tools/call") return;
    const toolName = String(body.params?.name || "");
    const args = body.params?.arguments;
    if (!args || typeof args !== "object") return;

    // 1. Confine browser_file_upload strictly to files staged for this session.
    if (toolName === "browser_file_upload" && Array.isArray(args.paths) && args.paths.length > 0) {
      const resolved = args.paths.map((p) => this.files.resolveStagedUpload(session.id, p));
      args.paths = resolved.map((e) => e.remotePath);
    }

    // 2. Confine filename/path save arguments strictly to basenames inside this session's downloadsDir.
    const downloadsRoot = this.files.downloadsDir(session.id);
    for (const key of ["filename", "path"]) {
      if (typeof args[key] !== "string" || args[key].trim() === "") continue;
      const raw = args[key].trim();
      const base = path.basename(raw);
      const resolved = path.resolve(downloadsRoot, raw);
      if (
        raw.includes("\0") ||
        raw.includes("/") ||
        raw.includes("\\") ||
        base === "." ||
        base === ".." ||
        base !== raw ||
        !resolved.startsWith(downloadsRoot + path.sep)
      ) {
        throw new StructuredError({
          layer: LAYERS.SANDBOX,
          code: ERROR_CODES.UPLOAD_OUTSIDE_ROOT,
          message: `Classic tool ${toolName} argument ${key} escapes session downloads directory`,
          remediation: "Use a plain filename without directory separators (e.g. 'screenshot.png')",
          httpStatus: 403,
        });
      }
    }
  }

  async #executeWithOptionalTimeout(body, runPromise) {
    const limitMs = runCodeTimeoutForCall(body, this.runCodeTimeoutMs);
    if (limitMs <= 0) {
      await runPromise;
      return;
    }
    const toolName = body.params?.name || "browser_run_code_unsafe";
    let timeoutHandle = null;
    try {
      await Promise.race([
        runPromise,
        new Promise((_, reject) => {
          timeoutHandle = setTimeout(() => {
            reject(
              new StructuredError({
                layer: LAYERS.PLAYWRIGHT_MCP,
                code: ERROR_CODES.RUN_CODE_TIMEOUT,
                message: `${toolName} exceeded timeout (${limitMs}ms)`,
                remediation: "Break long scripts into smaller async steps or raise RUN_CODE_TIMEOUT_MS",
                httpStatus: 504,
              })
            );
          }, limitMs);
          timeoutHandle.unref?.();
        }),
      ]);
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
    }
  }

  async handleMcpPost(req, res) {
    const body = await readJsonBody(req, { maxBytes: MAX_MCP_REQUEST_BYTES, emptyValue: null });
    if (!body || typeof body !== "object") {
      throw new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.TOOL_EXECUTION_FAILED,
        message: "Empty JSON-RPC body on POST /mcp",
        httpStatus: 400,
      });
    }

    const { session, created } = await this.#resolveSessionForPost(req, body);
    if (created && (res.destroyed || res.writableEnded)) { await this.closeSession(session.id); return; }
    const now = Date.now();
    session.lastActiveAt = new Date(now).toISOString();
    session.lastAgentActivityAt = now;
    session.viewerPinStartedAt = 0;
    session.expiresAt = Math.max(session.expiresAt, now + this.sessionTtlMs);
    if(session.toolMode==="classic"&&body.method==="notifications/cancelled"){
      const call=session.classicActiveCall;
      if(call&&call.id===body.params?.requestId)call.cancel();
      // Native SDK gets the notification too.
    }
    const isToolCall=body.method==="tools/call";
    const toolName=isToolCall?String(body.params?.name||""):"";
    const classic=session.toolMode==="classic"&&isToolCall;
    const isTakeoverExemptCall=!classic&&isToolCall&&(toolName==="browser_docs"||toolName==="browser_wait_for_release");

    // Fast-fail mutating tools/call while Takeover Lock is active (exempt read-only browser_docs & browser_wait_for_release).
    if (isToolCall && !isTakeoverExemptCall && session.takeover.active) {
      const lockErr = new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
        message: "Interactive takeover is active on this session",
        remediation: TAKEOVER_REMEDIATION,
        httpStatus: 409,
      });
      sendExecuteError(res,body,session,lockErr);
      return;
    }

    // Classic reads may lazy allocate or switch current pages; serialize
    // tools/call without queuing, not tools/list or notifications.
    let releaseClassic,closeClassic,ownedClassic,classicClock;
    if(classic){
      try{releaseClassic=acquireExecuteLease(session);}
      catch(err){sendExecuteError(res,body,session,err);return;}
    }
    const takeoverSignalAtStart = isToolCall && !isTakeoverExemptCall ? session.takeoverAbort.signal : null;
    const reqAbort = new AbortController();
    const reqCtx = { signal: reqAbort.signal, ackedTakeoverId: null };
    if(classic){
      reqCtx.classicSignal=AbortSignal.any([session.abortController.signal,takeoverSignalAtStart,reqAbort.signal]);
      reqCtx.signal=reqCtx.classicSignal;
      closeClassic=openWriterFence(reqCtx.classicSignal,releaseClassic);
      ownedClassic={id:body.id,cancel:()=>{reqCtx.protocolCancelled=true;reqAbort.abort(new StructuredError({
        layer:LAYERS.TRANSPORT,code:ERROR_CODES.TOOL_EXECUTION_FAILED,httpStatus:499,message:"Classic request cancelled"
      }));}};
      session.classicActiveCall=ownedClassic;
      const limit=runCodeTimeoutForCall(body,this.runCodeTimeoutMs);
      if(limit>0){
        classicClock=setTimeout(()=>reqAbort.abort(new StructuredError({
          layer:LAYERS.PLAYWRIGHT_MCP,code:ERROR_CODES.RUN_CODE_TIMEOUT,httpStatus:504,
          message:`${toolName} exceeded timeout (${limit}ms)`,remediation:"Inspect browser state before retrying; work may already have taken effect."
        })),limit);classicClock.unref?.();
      }
    }
    try{
      if (isToolCall && !isTakeoverExemptCall && toolName) {
        const action = formatSafeToolCallAction(toolName, body.params?.arguments, new Date(now).toISOString());
        session.lastAction = action;
        session.activeStream?.notifyAgentAction?.(action);
      }

      try {
        this.#enforceClassicToolConfinement(session, body);
      } catch (err) {
        const se =
          err instanceof StructuredError
            ? err
            : new StructuredError({
                layer: LAYERS.SANDBOX,
                code: ERROR_CODES.UPLOAD_OUTSIDE_ROOT,
                message: err instanceof Error ? err.message : String(err),
                httpStatus: 403,
              });
        sendJsonResponse(res, {
          statusCode: se.httpStatus || 403,
          payload: makeJsonRpcError(body.id, se),
          headers: { "Mcp-Session-Id": session.id },
        });
        return;
      }

      // StreamableHTTPServerTransport checks Accept for both json and event-stream even in JSON mode.
      const accept = String(req.headers.accept || "");
      if (!accept.includes("application/json") || !accept.includes("text/event-stream")) {
        req.headers.accept = "application/json, text/event-stream";
      }

      const restoreUnackedTakeoverIfNeeded = () => {
        if (reqCtx.ackedTakeoverId !== null) {
          this.restoreUnacknowledgedTakeover(session, reqCtx.ackedTakeoverId);
        }
      };
      const onResClose = () => {
        if (!res.writableFinished) {
          if(created)void this.closeSession(session.id).catch(()=>{});
          reqAbort.abort(
            new StructuredError({
              layer: LAYERS.TRANSPORT,
              code: ERROR_CODES.TOOL_EXECUTION_FAILED,
              message: "Client disconnected before MCP response completed",
              httpStatus: 499,
            })
          );
        }
      };
      if(created&&(res.destroyed||req.aborted)){await this.closeSession(session.id);return;}
      res.once?.("close",onResClose);
      if(created)res.once?.("finish",()=>res.off?.("close",onResClose));


      let beforeDownloads;
      try{
        const remoteOnly = !classic && toolName === "browser_execute" && body.params?.arguments?.remoteOnly === true;
        const snapshot=isToolCall&&!isTakeoverExemptCall&&!remoteOnly?this.files.snapshotDownloadsDir(session.id):null;
        beforeDownloads=classic?await untilAbort(snapshot,reqCtx.classicSignal):await snapshot;
        if(classic){
          if(res.destroyed||req.aborted)reqAbort.abort(Error("Classic request disconnected"));
          reqCtx.classicSignal.throwIfAborted();
        }
      }catch(err){
        if(!created)res.off?.("close",onResClose);
        if(reqCtx.protocolCancelled&&!res.destroyed){res.writeHead(204);res.end();return;}
        if(classic&&(res.destroyed||req.aborted))return;
        if(classic&&takeoverSignalAtStart.aborted){sendExecuteError(res,body,session,takeoverSignalAtStart.reason);return;}
        throw err;
      }
      const bufRes = new BufferedHttpResponse(this.maxResponseBytes);
      const runPromise = this.requestSignalStore.run(reqCtx, async () => {
        await session.transport.handleRequest(req, bufRes, body);
        await bufRes.donePromise;
      });
      if(classic&&!session.classicTracksHandler)observeRawOperation(runPromise,reqCtx.classicSignal);
      const settledCall = isToolCall && !isTakeoverExemptCall ? runPromise.catch(() => {}) : null;
      if (settledCall) session.inFlightCalls.add(settledCall);

      try {
        if(classic)await untilAbort(runPromise,reqCtx.classicSignal);
        else await this.#executeWithOptionalTimeout(body,runPromise);
      } catch (err) {
        restoreUnackedTakeoverIfNeeded();
        if (created) {
          await this.closeSession(session.id);
        }
        if(classic){
          if(reqCtx.protocolCancelled){if(!res.destroyed&&!res.writableEnded){res.writeHead(204);res.end();}return;}
          if(res.destroyed||req.aborted)return;
          if(takeoverSignalAtStart.aborted){sendExecuteError(res,body,session,takeoverSignalAtStart.reason);return;}
        }
        if(err instanceof StructuredError&&err.code===ERROR_CODES.RUN_CODE_TIMEOUT){
          reqAbort.abort(err);
          if(reqCtx.receipt){sendExecuteError(res,body,session,err,reqCtx.receipt);return;}
        }
        throw err;
      } finally {
        if(!created)res.off?.("close",onResClose);
        if (settledCall) session.inFlightCalls.delete(settledCall);
      }

      if(reqCtx.protocolCancelled){
        restoreUnackedTakeoverIfNeeded();
        if(!res.destroyed&&!res.writableEnded){res.writeHead(204);res.end();}
        return;
      }
      if(created&&bufRes.oversized){
        await this.closeSession(session.id);
        const err=new StructuredError({layer:LAYERS.PLAYWRIGHT_MCP,code:ERROR_CODES.RESPONSE_TOO_LARGE,
          message:"MCP initialize response exceeds the configured limit",httpStatus:413});
        sendJsonResponse(res,{statusCode:413,payload:makeJsonRpcError(body.id,err)});return;
      }
      if (created && bufRes.statusCode >= 400) {
        await this.closeSession(session.id);
        const errBuf = bufRes.bodyBuffer();
        const errHeaders = {};
        for (const [k, v] of bufRes.headers.entries()) {
          if (k.toLowerCase() !== "mcp-session-id") errHeaders[k] = v;
        }
        errHeaders["content-length"] = errBuf.length;
        res.writeHead(bufRes.statusCode, errHeaders);
        res.end(errBuf);
        return;
      }

      if (isToolCall && !isTakeoverExemptCall && takeoverSignalAtStart?.aborted) {
        // Restore pending humanTakeover summary if this call was aborted before its response could be delivered.
        restoreUnackedTakeoverIfNeeded();
        const lockErr =
          takeoverSignalAtStart.reason instanceof StructuredError
            ? takeoverSignalAtStart.reason
            : new StructuredError({
                layer: LAYERS.PLAYWRIGHT_MCP,
                code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
                message: "Interactive takeover interrupted the active tool call",
                remediation: TAKEOVER_REMEDIATION,
                httpStatus: 409,
              });
        sendExecuteError(res,body,session,lockErr,reqCtx.receipt);
        return;
      }

      await this.#writeMcpResponse(res, {
        session,
        body,
        bufRes,
        isToolCall,
        beforeDownloads,
        exports: reqCtx.exports,
        receipt:reqCtx.receipt,
        onUndelivered: restoreUnackedTakeoverIfNeeded,
      });
    }finally{
      if(ownedClassic&&session.classicActiveCall===ownedClassic)session.classicActiveCall=null;
      if(classicClock)clearTimeout(classicClock);
      if(closeClassic){reqAbort.abort();closeClassic();}
      else releaseClassic?.();
    }
  }

  async #writeMcpResponse(res, { session, body, bufRes, isToolCall, beforeDownloads, exports, receipt=null, onUndelivered = null }) {
    if (res.destroyed || res.writableEnded) {
      onUndelivered?.();
      return;
    }
    if(bufRes.oversized) {
      onUndelivered?.();
      const capErr = new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.RESPONSE_TOO_LARGE,
        message: `MCP response exceeds limit (${this.maxResponseBytes} bytes)`,
        remediation: "Inspect current state before retrying: actions may already have taken effect. Request a smaller result in a separate read-only call.",
        httpStatus: 413,
      });
      sendExecuteError(res,body,session,capErr,receipt);
      return;
    }
    const responseBuf=bufRes.bodyBuffer();

    const outHeaders = {};
    for (const [k, v] of bufRes.headers.entries()) {
      outHeaders[k] = v;
    }
    if (!outHeaders["mcp-session-id"]) {
      outHeaders["mcp-session-id"] = session.id;
    }

    if (session.toolMode === "code" && body.params?.name === "browser_execute" && body.params.arguments?.remoteOnly === true) {
      if (exports?.length) outHeaders["x-agbr-downloads"] = Buffer.from(JSON.stringify(exports)).toString("base64");
    } else if (isToolCall && (beforeDownloads || session.pendingTakeoverDownloads)) {
      const merged = [];
      const seenRemote = new Set();
      if (Array.isArray(session.pendingTakeoverDownloads)) {
        for (const d of session.pendingTakeoverDownloads) {
          if (d?.remotePath && !seenRemote.has(d.remotePath)) {
            seenRemote.add(d.remotePath);
            merged.push(d);
          }
        }
        session.pendingTakeoverDownloads = null;
      }
      if (beforeDownloads) {
        const newDownloads = await this.files.snapshotNewDownloads(session.id, beforeDownloads);
        for (const d of newDownloads) {
          if (d?.remotePath && !seenRemote.has(d.remotePath)) {
            seenRemote.add(d.remotePath);
            merged.push(d);
          }
        }
      }
      if (merged.length > 0) {
        outHeaders["x-agbr-downloads"] = Buffer.from(JSON.stringify(merged), "utf8").toString("base64");
      }
    }

    outHeaders["content-length"] = responseBuf.length;
    res.writeHead(bufRes.statusCode, outHeaders);
    res.end(responseBuf);
  }

  async handleMcpDelete(req, res) {
    const clientId = String(req.headers["x-agbr-client-id"] || "").trim();
    const sessionId = String(req.headers["mcp-session-id"] || "").trim();
    const session = this.getSessionForClient(sessionId, clientId);
    await this.closeSession(session.id);
    res.writeHead(204);
    res.end();
  }

  async setTakeover(sessionId, clientId, { active, viewerId }) {
    const session = this.getSessionForClient(sessionId, clientId);
    const cleanViewer = String(viewerId || "").trim() || "default-viewer";

    if (active) {
      if (session.takeover.active && session.takeover.viewerId && session.takeover.viewerId !== cleanViewer) {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
          message: "Another viewer already holds Takeover Lock on this session",
          httpStatus: 409,
        });
      }
      if (session.takeover.active && session.takeover.ready) {
        this.#armTakeoverTimer(session, cleanViewer);
        return { active: true, expiresAt: new Date(session.takeover.expiresAt).toISOString() };
      }
      // Claim Takeover Lock immediately so new agent calls fast-fail, but keep takeover.ready=false
      // until inFlightCalls have drained and TakeoverJournal has captured its initial snapshot.
      const wasActive = session.takeover.active;
      const wasReady = session.takeover.ready;
      this.#armTakeoverTimer(session, cleanViewer);
      let journal = session.takeover.journal;
      if (!wasActive || !journal) {
        session.takeover.ready = false;
        session.takeover.seq += 1;
        journal = new TakeoverJournal({
          takeoverId: session.takeover.seq,
          session,
          files: this.files,
        });
        session.takeover.journal = journal;
      } else if (!wasReady) {
        session.takeover.ready = false;
      }
      if (session.takeoverAbort && !session.takeoverAbort.signal.aborted) {
        session.takeoverAbort.abort(
          new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
            message: "Interactive takeover interrupted the active browser_execute script",
            remediation: TAKEOVER_REMEDIATION,
            httpStatus: 409,
          })
        );
      }
      // An HTTP response can settle before a raw browser promise does. Do not grant
      // human control while that writer still holds the underlying operation lease.
      let drainTimer;
      let drained;
      try {
        drained = await Promise.race([
          Promise.all([
            Promise.allSettled([...session.inFlightCalls]).then(() => true),
            waitForExecuteLeaseIdle(session, TAKEOVER_DRAIN_WAIT_MS),
          ]).then(parts => parts.every(Boolean)),
          new Promise(resolve => {
            drainTimer = setTimeout(resolve, TAKEOVER_DRAIN_WAIT_MS, false);
            drainTimer.unref?.();
          }),
        ]);
      } finally {
        if (drainTimer) clearTimeout(drainTimer);
      }
      if (session.closed) {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.SESSION_NOT_FOUND,
          message: `MCP session closed: ${sessionId}`,
          httpStatus: 404,
        });
      }
      if (!session.takeover.active || session.takeover.journal !== journal) {
        return { active: false, expiresAt: "" };
      }
      if (!drained || executeLeaseHeld(session)) {
        await this.releaseTakeover(session, "writer_busy");
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.SESSION_BUSY, httpStatus: 409,
          message: "Previous browser writer is still settling; takeover was not granted.",
          remediation: "Retry Take Control after the existing operation settles.",
        });
      }
      if (session.takeover.finalizingPromise) await session.takeover.finalizingPromise.catch(() => {});
      if (!session.takeover.active || session.takeover.journal !== journal) return { active: false, expiresAt: "" };
      await journal.start();
      if (session.closed) {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.SESSION_NOT_FOUND,
          message: `MCP session closed: ${sessionId}`,
          httpStatus: 404,
        });
      }
      if (!session.takeover.active || session.takeover.journal !== journal) {
        return { active: false, expiresAt: "" };
      }
      if (session.takeover.ready) return { active: true, expiresAt: new Date(session.takeover.expiresAt).toISOString() };
      session.takeover.ready = true;
      for (const wake of session.takeover.acquireWaiters) {
        wake(true);
      }
      session.takeover.acquireWaiters.clear();
      this.recordAction(session, {
        kind: "takeover",
        name: "takeover_acquired",
        detail: "Human took control",
        at: new Date().toISOString(),
      });
      session.activeStream?.notifyTakeover(true, "acquired");
      return {
        active: true,
        expiresAt: new Date(session.takeover.expiresAt).toISOString(),
      };
    }

    if (session.takeover.active && session.takeover.viewerId && session.takeover.viewerId !== cleanViewer) {
      throw new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
        message: "Cannot release Takeover Lock held by another viewer",
        httpStatus: 409,
      });
    }
    await this.releaseTakeover(session, "released");
    return { active: false, expiresAt: "" };
  }

  #armTakeoverTimer(session, viewerId) {
    if (session.takeover.timer) {
      clearTimeout(session.takeover.timer);
      session.takeover.timer = null;
    }
    session.takeover.active = true;
    session.takeover.viewerId = viewerId;
    session.takeover.expiresAt = Date.now() + this.takeoverIdleMs;
    session.takeover.timer = setTimeout(() => {
      void this.releaseTakeover(session, "idle_timeout");
    }, this.takeoverIdleMs);
    session.takeover.timer.unref?.();
  }

  touchTakeover(session) {
    if (!session.takeover.active || !session.takeover.viewerId) return;
    this.#armTakeoverTimer(session, session.takeover.viewerId);
  }

  async releaseTakeover(session, reason = "released") {
    if (session.takeover.timer) {
      clearTimeout(session.takeover.timer);
      session.takeover.timer = null;
    }
    const wasActive = session.takeover.active;
    const wasReady = session.takeover.ready;
    const frozenPage = resolveActiveTab(session, session.context, { human: true }).page;
    const releaseSeq = session.takeover.seq;
    const journal = session.takeover.journal;
    journal?.freezePage?.(frozenPage);
    const waiters = [...session.takeover.releaseWaiters];
    session.takeover.releaseWaiters.clear();
    session.takeover.active = false;
    session.takeover.ready = false;
    session.takeover.viewerId = null;
    session.takeover.expiresAt = 0;
    session.takeover.journal = null;
    session.takeoverAbort = new AbortController();

    if (session.closed) {
      for (const wake of session.takeover.acquireWaiters) wake(false);
      session.takeover.acquireWaiters.clear();
    }

    if (!wasActive) {
      if (session.closed) {
        for (const wake of waiters) wake(null);
        if (session.takeover.finalizingPromise) {
          let closeTimer = null;
          try {
            await Promise.race([
              session.takeover.finalizingPromise.catch(() => {}),
              new Promise((resolve) => {
                closeTimer = setTimeout(resolve, CLOSE_FINALIZE_WAIT_MS);
                closeTimer.unref?.();
              }),
            ]);
          } finally {
            if (closeTimer) clearTimeout(closeTimer);
          }
        }
      }
      return null;
    }

    session.activeStream?.notifyTakeover(false, reason);
    if (!wasReady) {
      // A declined/interrupted claim isn't a completed human takeover.
      journal?.discard?.();
      const denial = { kind: TAKEOVER_NOT_GRANTED,
        ...(reason === "writer_busy" ? { code: ERROR_CODES.SESSION_BUSY } : {}) };
      for (const wake of waiters) wake(session.closed ? null : denial);
      return null;
    }

    const prevFinalizing = session.takeover.finalizingPromise;
    const finalizePromise = (async () => {
      if (prevFinalizing) {
        await prevFinalizing.catch(() => {});
      }
      let record = null;
      if (journal) {
        try {
          record = await journal.finalize(reason);
        } catch {
          record = null;
        }
      }
      if (!record) {
        const after = await captureSessionPageSnapshot(session, { human: true, frozenPage });
        const nowIso = new Date().toISOString();
        record = {
          takeoverId: releaseSeq,
          reason: String(reason || "released"),
          startedAt: nowIso,
          releasedAt: nowIso,
          durationMs: 0,
          before: { url: after.url, title: after.title, tabCount: after.tabCount, activeTabIndex: after.activeTabIndex, tabId: after.tabId, contextGeneration: after.contextGeneration },
          after,
          humanActions: {
            navigations: [],
            clicks: [],
            inputs: [],
            keys: [],
            tabEvents: [],
            viewportChanged: null,
            downloads: [],
            totalEvents: 0,
            summary: `User released control (${reason}).`,
          },
          acknowledged: false,
        };
      }
      if (!session.lastCompletedTakeover || record.takeoverId >= session.lastCompletedTakeover.takeoverId) {
        session.lastCompletedTakeover = record;
      }
      this.recordAction(session, {
        kind: "takeover",
        name: "takeover_released",
        detail: String(reason || "released"),
        summary: record.humanActions?.summary || "",
        at: record.releasedAt || new Date().toISOString(),
      });
      if (waiters.length > 0) {
        let consumedCount = 0;
        for (const wake of waiters) {
          try {
            if (wake(record) === true) {
              consumedCount += 1;
            }
          } catch {
            /* ignore waiter callback error */
          }
        }
        if (consumedCount > 0) {
          record._waiterConsumers = consumedCount;
          record.acknowledged = true;
        }
      }
      return record;
    })();

    session.takeover.finalizingPromise = finalizePromise;
    try {
      return await finalizePromise;
    } finally {
      if (session.takeover.finalizingPromise === finalizePromise) {
        session.takeover.finalizingPromise = null;
      }
    }
  }

  async peekPendingTakeoverSummary(session) {
    if (!session) return null;
    if (session.takeover.finalizingPromise) {
      await session.takeover.finalizingPromise.catch(() => {});
    }
    const rec = session.lastCompletedTakeover;
    if (!rec || rec.acknowledged) return null;
    return toPublicTakeoverRecord(rec);
  }

  acknowledgePendingTakeoverSummary(session, takeoverId, { stageDownloadsForNextMcp = true } = {}) {
    if (!session) return false;
    const rec = session.lastCompletedTakeover;
    if (!rec || rec.acknowledged) return false;
    if (takeoverId !== undefined && takeoverId !== null && rec.takeoverId !== takeoverId) {
      return false;
    }
    rec.acknowledged = true;
    rec._waiterConsumers = 1;
    this.#recordRequestAckedTakeover(rec.takeoverId);
    if (stageDownloadsForNextMcp && Array.isArray(rec.humanActions?.downloads) && rec.humanActions.downloads.length > 0) {
      session.pendingTakeoverDownloads = rec.humanActions.downloads;
    }
    return true;
  }

  async consumePendingTakeoverSummary(session, { stageDownloadsForNextMcp = true, signal = null } = {}) {
    if (!session) return null;
    if (session.takeover.finalizingPromise) {
      await session.takeover.finalizingPromise.catch(() => {});
    }
    if (session.closed || signal?.aborted) return null;
    const rec = session.lastCompletedTakeover;
    if (!rec || rec.acknowledged) return null;
    rec.acknowledged = true;
    rec._waiterConsumers = 1;
    this.#recordRequestAckedTakeover(rec.takeoverId);
    if (stageDownloadsForNextMcp && Array.isArray(rec.humanActions?.downloads) && rec.humanActions.downloads.length > 0) {
      session.pendingTakeoverDownloads = rec.humanActions.downloads;
    }
    return toPublicTakeoverRecord(rec);
  }

  #applyTakeoverWaitDownloads(session, record, stageDownloadsForMcp) {
    const dls = record?.humanActions?.downloads;
    if (stageDownloadsForMcp) {
      if (Array.isArray(dls) && dls.length > 0) {
        session.pendingTakeoverDownloads = dls;
      }
    } else {
      session.pendingTakeoverDownloads = null;
    }
  }

  async waitForTakeoverRelease(
    sessionId,
    clientId,
    { timeoutMs = DEFAULT_TAKEOVER_WAIT_MS, waitForAcquire = false, signal = null, stageDownloadsForMcp = false } = {}
  ) {
    const session = this.getSessionForClient(sessionId, clientId);
    const touchSessionTtl = () => {
      const now = Date.now();
      session.lastActiveAt = new Date(now).toISOString();
      session.expiresAt = Math.max(session.expiresAt, now + this.sessionTtlMs);
    };
    touchSessionTtl();
    const parsedTimeout = Number(timeoutMs);
    const effectiveTimeoutMs = Number.isFinite(parsedTimeout)
      ? Math.max(MIN_TAKEOVER_WAIT_MS, Math.min(MAX_TAKEOVER_WAIT_MS, Math.round(parsedTimeout)))
      : DEFAULT_TAKEOVER_WAIT_MS;
    const deadlineAt = Date.now() + effectiveTimeoutMs;
    const startedAt = Date.now();

    if (session.takeover.finalizingPromise) {
      await session.takeover.finalizingPromise.catch(() => {});
      touchSessionTtl();
    }
    if (session.closed) {
      return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
    }
    if (signal?.aborted) {
      return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
    }

    if (!session.takeover.active) {
      const pending = await this.consumePendingTakeoverSummary(session, { stageDownloadsForNextMcp: false, signal });
      if (pending) {
        this.#applyTakeoverWaitDownloads(session, pending, stageDownloadsForMcp);
        return {
          status: "released",
          alreadyReleased: true,
          ...pending,
          note: "User already released Takeover Control. Review humanActions and call browser.snapshot({ interactive: true, viewport: true }) or browser.find(text) if you need fresh element refs before continuing.",
        };
      }
      if (session.closed) {
        return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
      }
      if (signal?.aborted) {
        return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
      }
      if (!session.takeover.active) {
        if (!waitForAcquire) {
          return {
            status: "idle",
            active: false,
            message: "No active human takeover on this session.",
            currentPage: await captureSessionPageSnapshot(session),
          };
        }

        const acquired = await new Promise((resolve) => {
          if (session.takeover.active) {
            resolve(true);
            return;
          }
          if (session.closed || signal?.aborted) {
            resolve(false);
            return;
          }
          const remaining = Math.max(1, deadlineAt - Date.now());
          const onWake = (val) => {
            cleanup();
            resolve(Boolean(val));
          };
          const onAbort = () => {
            cleanup();
            resolve(false);
          };
          const timer = setTimeout(() => {
            cleanup();
            resolve(false);
          }, remaining);
          timer.unref?.();
          const cleanup = () => {
            clearTimeout(timer);
            session.takeover.acquireWaiters.delete(onWake);
            session.abortController.signal.removeEventListener("abort", onAbort);
            signal?.removeEventListener?.("abort", onAbort);
          };
          session.takeover.acquireWaiters.add(onWake);
          session.abortController.signal.addEventListener("abort", onAbort, { once: true });
          signal?.addEventListener?.("abort", onAbort, { once: true });
        });

        touchSessionTtl();
        if (session.closed) {
          return { status: "session_closed", active: false, message: "Browser session closed while waiting." };
        }
        if (signal?.aborted) {
          return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
        }
        if (!acquired && !session.takeover.active) {
          if (session.takeover.finalizingPromise) {
            await session.takeover.finalizingPromise.catch(() => {});
          }
          touchSessionTtl();
          if (session.closed) {
            return { status: "session_closed", active: false, message: "Browser session closed while waiting." };
          }
          if (signal?.aborted) {
            return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
          }
          const pendingAfter = await this.consumePendingTakeoverSummary(session, { stageDownloadsForNextMcp: false, signal });
          if (pendingAfter) {
            this.#applyTakeoverWaitDownloads(session, pendingAfter, stageDownloadsForMcp);
            return {
              status: "released",
              alreadyReleased: true,
              ...pendingAfter,
              note: "User already released Takeover Control. Review humanActions and call browser.snapshot({ interactive: true, viewport: true }) or browser.find(text) if you need fresh element refs before continuing.",
            };
          }
          if (!session.takeover.active) {
            return {
              status: "waiting_for_user",
              active: false,
              elapsedMs: Date.now() - startedAt,
              message: "User has not clicked Take Control yet. Call browser_wait_for_release again if you are still waiting for manual input.",
            };
          }
        }
      }
    }

    // Takeover is active: block cleanly until Release, timeout, session close, or caller abort.
    const remainingMs = Math.max(1, deadlineAt - Date.now());
    const outcome = await new Promise((resolve) => {
      if (!session.takeover.active) {
        resolve({ kind: "released_fast" });
        return;
      }
      if (session.closed) {
        resolve({ kind: "session_closed" });
        return;
      }
      if (signal?.aborted) {
        resolve({ kind: "aborted" });
        return;
      }
      let settled = false;
      const onRelease = (record) => {
        if (settled || signal?.aborted || session.closed) return false;
        settled = true;
        cleanup();
        const denied = record?.kind === TAKEOVER_NOT_GRANTED;
        resolve(denied
          ? { kind: "takeover_not_granted", code: record.code }
          : { kind: record ? "released" : "session_closed", record });
        return Boolean(record && !denied);
      };
      const onSessionAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ kind: "session_closed" });
      };
      const onCallerAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ kind: "aborted" });
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ kind: "timeout" });
      }, remainingMs);
      timer.unref?.();
      const cleanup = () => {
        clearTimeout(timer);
        session.takeover.releaseWaiters.delete(onRelease);
        session.abortController.signal.removeEventListener("abort", onSessionAbort);
        signal?.removeEventListener?.("abort", onCallerAbort);
      };
      session.takeover.releaseWaiters.add(onRelease);
      session.abortController.signal.addEventListener("abort", onSessionAbort, { once: true });
      signal?.addEventListener?.("abort", onCallerAbort, { once: true });
    });

    touchSessionTtl();
    if (outcome.kind === "released_fast") {
      if (session.takeover.finalizingPromise) {
        await session.takeover.finalizingPromise.catch(() => {});
        touchSessionTtl();
      }
      if (session.closed) {
        return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
      }
      if (signal?.aborted) {
        return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
      }
      const pending = await this.consumePendingTakeoverSummary(session, { stageDownloadsForNextMcp: false, signal });
      if (pending) {
        this.#applyTakeoverWaitDownloads(session, pending, stageDownloadsForMcp);
        return {
          status: "released",
          ...pending,
          note: "Human released Takeover Control. Review humanActions and call browser.snapshot({ interactive: true, viewport: true }) or browser.find(text) if you need fresh element refs before continuing.",
        };
      }
      if (session.closed) {
        return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
      }
      if (signal?.aborted) {
        return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
      }
      if (session.takeover.active) {
        return {
          status: session.takeover.ready ? "still_active" : "takeover_pending",
          active: Boolean(session.takeover.ready),
          elapsedMs: Date.now() - startedAt,
          remainingIdleMs: Math.max(0, (session.takeover.expiresAt || 0) - Date.now()),
          message: session.takeover.ready
            ? "Human is still in Takeover mode. Call browser_wait_for_release again to keep waiting without polling browser_execute."
            : "A Takeover claim is pending; human control has not been granted. Keep waiting until it is granted/released or declined.",
        };
      }
      return {
        status: "idle",
        active: false,
        message: "Takeover control is no longer active.",
        currentPage: await captureSessionPageSnapshot(session),
      };
    }
    if (outcome.kind === "takeover_not_granted") {
      return { status: "takeover_not_granted", active: false,
        ...(outcome.code ? { code: outcome.code } : {}),
        message: "Takeover claim ended before control was granted; the session remains open." };
    }
    if (outcome.kind === "released" && outcome.record) {
      if (session.closed) {
        this.restoreUnacknowledgedTakeover(session, outcome.record.takeoverId);
        return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
      }
      if (signal?.aborted) {
        this.restoreUnacknowledgedTakeover(session, outcome.record.takeoverId);
        return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
      }
      this.#recordRequestAckedTakeover(outcome.record.takeoverId);
      const pub = toPublicTakeoverRecord(outcome.record);
      this.#applyTakeoverWaitDownloads(session, pub, stageDownloadsForMcp);
      return {
        status: "released",
        ...pub,
        note: "Human released Takeover Control. Review humanActions and call browser.snapshot({ interactive: true, viewport: true }) or browser.find(text) if you need fresh element refs before continuing.",
      };
    }
    if (outcome.kind === "session_closed") {
      return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
    }
    if (outcome.kind === "aborted") {
      return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
    }
    // If Release began right as the chunk timer fired, await finalization and consume/return the released record.
    if (!session.takeover.active || session.takeover.finalizingPromise) {
      if (session.takeover.finalizingPromise) {
        await session.takeover.finalizingPromise.catch(() => {});
      }
      touchSessionTtl();
      if (session.closed) {
        return { status: "session_closed", active: false, message: "Browser session closed while waiting for release." };
      }
      if (signal?.aborted) {
        return { status: "aborted", active: Boolean(session.takeover.active), message: "Wait canceled by caller." };
      }
      const pending = await this.consumePendingTakeoverSummary(session, { stageDownloadsForNextMcp: false, signal });
      if (pending) {
        this.#applyTakeoverWaitDownloads(session, pending, stageDownloadsForMcp);
        return {
          status: "released",
          ...pending,
          note: "Human released Takeover Control. Review humanActions and call browser.snapshot({ interactive: true, viewport: true }) or browser.find(text) if you need fresh element refs before continuing.",
        };
      }
      if (!session.takeover.active) {
        return {
          status: "idle",
          active: false,
          message: "Takeover control is no longer active.",
          currentPage: await captureSessionPageSnapshot(session),
        };
      }
    }
    return {
      status: session.takeover.ready ? "still_active" : "takeover_pending",
      active: Boolean(session.takeover.ready),
      elapsedMs: Date.now() - startedAt,
      remainingIdleMs: Math.max(0, (session.takeover.expiresAt || 0) - Date.now()),
      message: session.takeover.ready
            ? "Human is still in Takeover mode. Call browser_wait_for_release again to keep waiting without polling browser_execute."
            : "A Takeover claim is pending; human control has not been granted. Keep waiting until it is granted/released or declined.",
    };
  }

  renameSession(sessionId, clientId, rawSessionName) {
    const session = this.getSessionForClient(sessionId, clientId);
    session.sessionName = sanitizeSessionName(rawSessionName);
    return {
      ok: true,
      id: session.id,
      sessionName: session.sessionName,
    };
  }

  async closeLiveSession(sessionId, clientId) {
    const session = this.getSessionForClient(sessionId, clientId);
    await this.closeSession(session.id);
    return {
      ok: true,
      id: session.id,
    };
  }

  heartbeatLiveSessions(clientId, rawSessionIds) {
    if (!clientId) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: ERROR_CODES.KEY_MISSING,
        message: "Missing X-AGBR-Client-Id header",
        httpStatus: 401,
      });
    }
    const ids = Array.isArray(rawSessionIds) ? rawSessionIds : [];
    const seen = new Set();
    const extended = [];
    const expired = [];
    const now = Date.now();

    for (const rawId of ids) {
      if (seen.size >= MAX_HEARTBEAT_BATCH) break;
      const sid = String(rawId || "").trim();
      if (!sid || seen.has(sid)) continue;
      seen.add(sid);

      const session = this.sessions.get(sid);
      if (!session || session.closed || session.clientId !== clientId) {
        expired.push(sid);
        continue;
      }

      const pinStart = session.viewerPinStartedAt || now;
      if (!session.takeover.active && now - pinStart >= this.viewerPinMaxMs) {
        session.viewerPinned = false;
        expired.push(sid);
        continue;
      }

      session.viewerPinStartedAt = pinStart;
      session.lastViewerHeartbeatAt = now;
      session.viewerPinned = true;
      const maxDeadline = session.takeover.active
        ? Math.max(pinStart + this.viewerPinMaxMs, now + this.viewerDecayGraceMs)
        : pinStart + this.viewerPinMaxMs;
      const nextGrace = Math.min(maxDeadline, now + this.viewerDecayGraceMs);
      session.expiresAt = Math.max(session.expiresAt, nextGrace);
      extended.push(sid);
    }

    return { ok: true, extended, expired };
  }

  async #readPageTitleFast(page) {
    if (!page || typeof page.title !== "function") return "";
    const cached = this.pageTitleCache.get(page) || "";
    let timer = null;
    try {
      const title = await Promise.race([
        page.title().catch(() => cached),
        new Promise((resolve) => {
          timer = setTimeout(() => resolve(cached), PAGE_TITLE_TIMEOUT_MS);
          timer.unref?.();
        }),
      ]);
      const clean = String(title || "");
      if (clean) this.pageTitleCache.set(page, clean);
      return clean;
    } catch {
      return cached;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  #isBrowserActiveForLiveView(session, openPageCount) {
    if (session.resetInFlight) return true;
    if (!session.context) return false;
    return openPageCount > 0 || session.inFlightCalls.size > 0 || session.takeover.active;
  }

  async listLiveSessions(clientId, { includeIdle = false } = {}) {
    const matching = [];
    for (const session of this.sessions.values()) {
      if (!session.closed && session.clientId === clientId) {
        matching.push(session);
      }
    }

    const now = Date.now();
    const pinFreshWindowMs = Math.max(1_000, Math.min(this.viewerDecayGraceMs, 90_000));

    const results = await Promise.all(
      matching.map(async (session) => {
        let pages = [];
        let viewport = { ...DEFAULT_VIEWPORT };
        let active = resolveActiveTab(session, session.context, { human: Boolean(session.takeover.active) });
        if (session.context && typeof session.context.pages === "function") {
          const open = openSessionPages(session.context);
          active = resolveActiveTab(session, session.context, { pages: open, human: Boolean(session.takeover.active) });
          pages = await Promise.all(
            open.map(async (pg, i) => {
              const identity = tabIdentity(session, session.context, pg);
              return {
                index: i,
                ...identity,
                url: typeof pg.url === "function" ? pg.url() : "",
                title: await this.#readPageTitleFast(pg),
                model: tabModel(session, identity),
              };
            })
          );
          const activePg = active.page;
          const vp = activePg && typeof activePg.viewportSize === "function" ? activePg.viewportSize() : null;
          if (vp && vp.width > 0 && vp.height > 0) {
            viewport = { width: vp.width, height: vp.height };
          }
        }

        if (!includeIdle && !this.#isBrowserActiveForLiveView(session, pages.length)) {
          return null;
        }

        const isPinned = Boolean(
          session.viewerPinned &&
            session.lastViewerHeartbeatAt > 0 &&
            now - session.lastViewerHeartbeatAt <= pinFreshWindowMs
        );
        const running = session.inFlightCalls.size > 0;
        const status = session.takeover.active
          ? "takeover"
          : running
          ? "running"
          : session.context && pages.length > 0
          ? "live"
          : "idle";

        return {
          id: session.id,
          sessionName: session.sessionName || "",
          agentName: session.agentName || "unknown",
          agentVersion: session.agentVersion || "",
          toolMode: session.toolMode,
          status,
          running,
          lastAction: session.lastAction,
          createdAt: session.createdAt,
          lastActiveAt: session.lastActiveAt,
          expiresAt: new Date(session.expiresAt).toISOString(),
          viewerPinned: isPinned,
          viewerPinnedUntil:
            isPinned && session.viewerPinStartedAt > 0
              ? new Date(session.viewerPinStartedAt + this.viewerPinMaxMs).toISOString()
              : "",
          takeoverActive: session.takeover.active,
          takeoverWaitActive: session.takeover.acquireWaiters.size > 0,
          hasContext: Boolean(session.context || session.resetInFlight),
          streamActive: Boolean(session.activeStream),
          hdActive: Boolean(session.activeStream?.isHd?.()),
          viewport,
          pages,
          activePageIndex: active.index,
          tabId: active.page ? active.tabId : null,
          contextGeneration: active.contextGeneration,
          model: tabModel(session, active.page ? active : null),
          journalVersion: session.liveJournal?.version ?? 0,
        };
      })
    );
    return results.filter(Boolean);
  }

  async closeSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed) return;
    this.sessions.delete(sessionId);
    await this.#disposeSession(session);
  }

  async #disposeSession(session) {
    session.closed = true;
    session.abortController?.abort(
      new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "Browser session closed",
        httpStatus: 404,
      })
    );

    await this.releaseTakeover(session, "session_closed");
    session.liveJournal?.dispose();
    this.journalAccess.dropSession(session.id);
    if (session.activeStream) {
      session.activeStream.cleanup("Session closed");
      session.activeStream = null;
    }
    try {
      await session.transport?.close?.();
    } catch {
      /* ignore */
    }
    try {
      await session.mcpServer?.close?.();
    } catch {
      /* ignore */
    }
    if (session.releaseContext) {
      const diag=this.diagnosticTiming,releaseAt=diag?performance.now():0;
      try{await session.releaseContext();if(diag)diag.record("contextRelease",releaseAt,performance.now());}
      catch{if(diag)diag.record("contextReleaseFailed",releaseAt,performance.now());}
      session.releaseContext = null;
    }
    if (session.releaseSlot) {
      session.releaseSlot();
      session.releaseSlot = null;
    }
    await session.contextPromise?.catch(() => {});
    await this.files.removeSessionDir(session.id).catch(() => {});
  }

  async setTunnelLocalPorts(tunnelId, hasLocalPorts) {
    const enabled = Boolean(hasLocalPorts);
    this.tunnelLocalPorts.set(tunnelId, enabled);
    const updates = [];
    for (const session of this.sessions.values()) {
      if (session.tunnelId === tunnelId && !session.closed) {
        session.hasLocalPorts = enabled;
        if (session.setLoopbackPermission) {
          updates.push(this.#enqueueLoopbackPermission(session, enabled));
        }
      }
    }
    await Promise.allSettled(updates);
  }

  async closeTunnelSessions(tunnelId) {
    this.journalAccess.dropViewer(tunnelId);
    this.tunnelLocalPorts.delete(tunnelId);
    const pending = [...this.initializingSessions.values()].filter(p => p.session.tunnelId === tunnelId);
    for (const init of pending) { init.cancelled = true; init.session.abortController.abort(); }
    const targets = [];
    for (const session of this.sessions.values()) {
      if (session.tunnelId === tunnelId) targets.push(session.id);
    }
    await Promise.allSettled([...targets.map(id => this.closeSession(id)), ...pending.map(p => p.done)]);
  }

  // Dual-trigger cgroup/SHM emergency safety net: demotes HD streams first, then evicts only
  // passive viewer-pinned sessions past agent idle TTL (protecting active Takeover sessions last).
  async enforceResourcePressure(now = Date.now()) {
    const snap = this.admission.snapshot();
    const memory = memoryPressure(snap, this.admission.memoryAdmissionPct);
    const underWaitPressure = snap.queuedSessions > 0;
    const underMemEmergency = memory.emergency;
    const underShmEmergency = snap.shmPct >= 80;
    if (!underWaitPressure && !underMemEmergency && !underShmEmergency) {
      return { demotedHd: 0, evicted: [] };
    }

    let demotedHd = 0;
    for (const session of this.sessions.values()) {
      if (!session.closed && session.activeStream?.isHd?.()) {
        if (session.activeStream.demoteFromHd("resource_pressure")) {
          demotedHd += 1;
        }
      }
    }

    const evicted = [];
    const mustEvict =
      underMemEmergency ||
      underShmEmergency ||
      (underWaitPressure && memory.overCeiling);
    if (!mustEvict) {
      return { demotedHd, evicted };
    }

    const candidates = [];
    for (const session of this.sessions.values()) {
      if (session.closed || session.inFlightCalls.size > 0) continue;
      const pastNormalTtl = now >= session.lastAgentActivityAt + this.sessionTtlMs;
      if (!pastNormalTtl) continue;
      if (session.takeover.active && !memory.evictTakeover && snap.shmPct < 90) continue;
      candidates.push(session);
    }

    // Evict non-Takeover passive-view sessions before ever touching an active Takeover session.
    candidates.sort((a, b) => {
      if (a.takeover.active !== b.takeover.active) return a.takeover.active ? 1 : -1;
      return a.lastAgentActivityAt - b.lastAgentActivityAt;
    });

    if (candidates.length > 0) {
      const victim = candidates[0];
      await this.closeSession(victim.id);
      evicted.push(victim.id);
    }
    return { demotedHd, evicted };
  }

  async reapExpiredSessions() {
    const now = Date.now();
    const expired = [];
    for (const session of this.sessions.values()) {
      if (!session.closed && now >= session.expiresAt) {
        expired.push(session.id);
      }
    }
    await Promise.allSettled(expired.map((id) => this.closeSession(id)));
    await this.enforceResourcePressure(now);

    const activeTunnels = new Set(this.initializingTunnels.keys());
    for (const session of this.sessions.values()) {
      if (!session.closed) {
        activeTunnels.add(session.tunnelId);
      }
    }
    for (const tunnelId of this.tunnelLocalPorts.keys()) {
      if (!activeTunnels.has(tunnelId)) {
        this.tunnelLocalPorts.delete(tunnelId);
      }
    }
  }

  async close() {
    this.closed = true;
    const pending = [...this.initializingSessions.values()];
    for (const init of pending) { init.cancelled = true; init.session.abortController.abort(); }
    clearInterval(this.ttlTimer);
    this.tunnelLocalPorts.clear();
    const ids = [...this.sessions.keys()];
    await Promise.allSettled([...ids.map(id => this.closeSession(id)), ...pending.map(p => p.done)]);
    if (this.ownsCodeExecutor && this.codeExecutor) {
      await this.codeExecutor.close();
      this.codeExecutor = null;
    }
  }
}
