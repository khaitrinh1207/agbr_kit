// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fsp from "node:fs/promises";
import path from "node:path";
import { ERROR_CODES, LAYERS, StructuredError } from "../errors.mjs";
import {
  maskSensitiveText,
  maskSensitiveUrl,
  sanitizeLabel,
  sanitizeSessionName,
  validateLocale,
  validateTimezoneId,
} from "../utils.mjs";

export { maskSensitiveText, maskSensitiveUrl };

const MAX_LOG_RING = 200;
const MAX_WS_CONNS_PER_PAGE = 50;
const MAX_WS_FRAMES_PER_CONN = 100;
const MAX_WS_PREVIEW_CHARS = 512;
const MAX_LOG_TEXT_CHARS = 500;
const MAX_ATTACHED_IMAGES = 3;
const MAX_SLEEP_MS = 10_000;
const MAX_REGEXP_SOURCE_LEN = 512;
const DEFAULT_ACTION_TIMEOUT_MS = 15_000;
const DEFAULT_NAV_TIMEOUT_MS = 60_000;
const DEFAULT_TEXT_CAP = 32_000;
const DEFAULT_VIEWPORT = { width: 1280, height: 800 };

const VALID_REGEXP_FLAGS_RE = /^[gimsuvy]*$/;
const VALID_WAIT_UNTIL = new Set(["commit", "domcontentloaded", "load", "networkidle"]);
const VALID_SCROLL_POSITIONS = new Set(["center", "nearest", "start", "end"]);

const MIME_TO_EXT = Object.freeze({
  "application/pdf": ".pdf",
  "application/json": ".json",
  "text/csv": ".csv",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
  "application/vnd.ms-excel": ".xls",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
  "application/zip": ".zip",
  "application/xml": ".xml",
  "text/xml": ".xml",
  "text/html": ".html",
  "text/plain": ".txt",
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/webp": ".webp",
  "image/svg+xml": ".svg",
  "application/octet-stream": ".bin",
});

export const SDK_METHODS = Object.freeze([
  "goto",
  "reload",
  "back",
  "forward",
  "url",
  "title",
  "setViewport",
  "snapshot",
  "text",
  "html",
  "value",
  "attr",
  "count",
  "isVisible",
  "screenshot",
  "click",
  "fill",
  "type",
  "select",
  "check",
  "hover",
  "press",
  "scroll",
  "setInputFiles",
  "waitFor",
  "waitForLoadState",
  "waitForURL",
  "waitForResponse",
  "waitForText",
  "waitForDownload",
  "saveResponseBody",
  "sleep",
  "eval",
  "tabs",
  "newTab",
  "switchTab",
  "closeTab",
  "console",
  "network",
  "websockets",
  "cookies",
  "clearCookies",
  "handleDialog",
  "downloads",
  "setSessionName",
  "resetContext",
]);

function asObj(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function clampNumber(value, min, max, fallback) {
  if (value === null || value === undefined || value === "") return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function pushRing(arr, item, maxLen = MAX_LOG_RING) {
  arr.push(item);
  if (arr.length > maxLen) {
    arr.shift();
  }
}

function isSerializedRegExp(val) {
  return Boolean(val && typeof val === "object" && !Array.isArray(val) && val.__bbType === "RegExp");
}

function isPatternLike(val) {
  return typeof val === "string" || val instanceof RegExp || isSerializedRegExp(val);
}

export function revivePattern(val) {
  if (val instanceof RegExp) {
    if (val.source.length > MAX_REGEXP_SOURCE_LEN) {
      throw new TypeError(`RegExp pattern exceeds ${MAX_REGEXP_SOURCE_LEN} characters`);
    }
    const safeFlags = val.flags.replace(/[gy]/g, "");
    return new RegExp(val.source, safeFlags);
  }
  if (!isSerializedRegExp(val)) return val;
  if (typeof val.source !== "string" || typeof val.flags !== "string") {
    throw new TypeError("Invalid serialized RegExp: source and flags must be strings");
  }
  if (val.source.length > MAX_REGEXP_SOURCE_LEN) {
    throw new TypeError(`RegExp pattern exceeds ${MAX_REGEXP_SOURCE_LEN} characters`);
  }
  if (!VALID_REGEXP_FLAGS_RE.test(val.flags)) {
    throw new TypeError(`Invalid RegExp flags: "${val.flags}"`);
  }
  const safeFlags = val.flags.replace(/[gy]/g, "");
  try {
    return new RegExp(val.source, safeFlags);
  } catch (err) {
    throw new TypeError(`Invalid RegExp /${val.source}/${safeFlags}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function inferFilenameFromResponse(resp, explicitFilename) {
  if (typeof explicitFilename === "string" && explicitFilename.trim()) {
    return explicitFilename.trim();
  }
  const headers = typeof resp.headers === "function" ? resp.headers() : {};
  const cd = String(headers["content-disposition"] || "");
  if (cd) {
    const extMatch = cd.match(/filename\*\s*=\s*(?:UTF-8|utf-8|ISO-8859-1|iso-8859-1)?'[^']*'([^;\r\n]+)/i);
    if (extMatch && extMatch[1]) {
      const cleaned = extMatch[1].trim().replace(/^"|"$/g, "");
      try {
        const decoded = decodeURIComponent(cleaned).trim();
        if (decoded) return decoded;
      } catch {
        if (cleaned) return cleaned;
      }
    }
    const plainMatch = cd.match(/filename\s*=\s*(?:"([^"\r\n]+)"|([^;\s\r\n]+))/i);
    const plainName = (plainMatch?.[1] || plainMatch?.[2] || "").trim();
    if (plainName) return plainName;
  }

  let base = "response";
  try {
    const parsed = new URL(String(resp.url?.() || ""));
    const rawBase = path.posix.basename(parsed.pathname || "");
    if (rawBase && rawBase !== "/" && rawBase !== "." && rawBase !== "..") {
      try {
        base = decodeURIComponent(rawBase);
      } catch {
        base = rawBase;
      }
    }
  } catch {
    /* keep default basename */
  }

  const hasExt = path.posix.extname(base).length > 1;
  if (!hasExt) {
    const contentType = String(headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    const mimeExt = MIME_TO_EXT[contentType] || "";
    if (mimeExt) {
      base = `${base.replace(/\.+$/, "")}${mimeExt}`;
    }
  }
  return base || "response";
}

function summarizeTargetForHud(target, depth = 0) {
  if (depth > 3 || !target) return "";
  if (typeof target === "string") {
    return sanitizeLabel(target, 64);
  }
  if (typeof target !== "object" || Array.isArray(target)) return "";
  if (typeof target.frame === "string" && target.target) {
    const inner = summarizeTargetForHud(target.target, depth + 1);
    return sanitizeLabel(inner ? `${target.frame} > ${inner}` : target.frame, 64);
  }
  if (typeof target.ref === "string" && target.ref) {
    return sanitizeLabel(`ref:${target.ref}`, 32);
  }
  if (typeof target.role === "string" && target.role) {
    const nameStr = typeof target.name === "string" ? ` "${target.name}"` : "";
    return sanitizeLabel(`${target.role}${nameStr}`, 64);
  }
  if (typeof target.text === "string" && target.text) {
    return sanitizeLabel(`"${target.text}"`, 64);
  }
  if (typeof target.label === "string" && target.label) {
    return sanitizeLabel(target.label, 64);
  }
  if (typeof target.testId === "string" && target.testId) {
    return sanitizeLabel(target.testId, 64);
  }
  return "";
}

// Strict allowlist for Live View HUD action detail: never exposes secrets from fill/type/eval/cookies/handleDialog.
export function formatSafeActionDetail(method, args) {
  if (method === "goto") {
    const raw = String(args?.[0] || "").trim();
    if (!raw) return "";
    try {
      const u = new URL(raw);
      if (u.protocol === "http:" || u.protocol === "https:") {
        return sanitizeLabel(`${u.origin}${u.pathname}`, 96);
      }
    } catch {
      /* ignore non-URL */
    }
    return "";
  }
  if (method === "click") {
    return summarizeTargetForHud(args?.[0]);
  }
  return "";
}

function resolveTargetLocator(root, target) {
  if (typeof target === "string") {
    return root.locator(target);
  }
  if (!target || typeof target !== "object") {
    throw new Error("Target must be a selector string or structured locator object");
  }
  if (typeof target.frame === "string" && target.frame) {
    const inner = target.target;
    if (!inner) throw new Error("Frame target requires an inner `target`");
    return resolveTargetLocator(root.frameLocator(target.frame), inner);
  }

  let locator;
  if (typeof target.ref === "string" && target.ref) {
    locator = root.locator(`aria-ref=${target.ref}`);
  } else if (typeof target.role === "string" && target.role) {
    const roleOpts = {};
    if (target.name !== undefined && target.name !== null) {
      roleOpts.name = revivePattern(target.name);
    }
    if (target.exact !== undefined && target.exact !== null) roleOpts.exact = Boolean(target.exact);
    locator = root.getByRole(target.role, roleOpts);
  } else if (isPatternLike(target.label)) {
    locator = root.getByLabel(revivePattern(target.label), { exact: Boolean(target.exact) });
  } else if (isPatternLike(target.placeholder)) {
    locator = root.getByPlaceholder(revivePattern(target.placeholder), { exact: Boolean(target.exact) });
  } else if (isPatternLike(target.testId)) {
    locator = root.getByTestId(revivePattern(target.testId));
  } else if (isPatternLike(target.text)) {
    locator = root.getByText(revivePattern(target.text), { exact: Boolean(target.exact) });
  } else {
    throw new Error("Unsupported target descriptor; expected selector string, ref, role, label, placeholder, testId, text, or frame");
  }

  if (typeof target.nth === "number" && Number.isFinite(target.nth)) {
    return locator.nth(Math.trunc(target.nth));
  }
  return locator;
}

function buildUrlResponseMatcher(rawPattern, opts = {}) {
  const pattern = revivePattern(rawPattern);
  if (!(pattern instanceof RegExp) && (typeof pattern !== "string" || !pattern)) {
    throw new TypeError("URL pattern must be a non-empty string or RegExp");
  }
  const wantMethod = opts.method ? String(opts.method).trim().toUpperCase() : "";
  const hasStatus = opts.status !== undefined && opts.status !== null;
  const wantStatus = hasStatus ? Number(opts.status) : null;

  return (resp) => {
    const reqMethod = String(resp.request?.()?.method?.() || "GET").toUpperCase();
    if (wantMethod) {
      if (reqMethod !== wantMethod) return false;
    } else if (reqMethod === "OPTIONS") {
      return false;
    }
    const url = String(resp.url?.() || "");
    const urlMatches =
      pattern instanceof RegExp
        ? ((pattern.lastIndex = 0), pattern.test(url))
        : url.includes(pattern);
    if (!urlMatches) return false;
    if (hasStatus && resp.status?.() !== wantStatus) return false;
    return true;
  };
}

function parseTabIndex(raw) {
  const val =
    raw !== null && typeof raw === "object" && !Array.isArray(raw) && Object.prototype.hasOwnProperty.call(raw, "index")
      ? raw.index
      : raw;
  if (typeof val === "number") return Number.isInteger(val) ? val : NaN;
  if (typeof val === "string" && /^\s*-?\d+\s*$/.test(val)) return Number(val.trim());
  return NaN;
}

export class CodeModeSession {
  constructor({ session, ensureContext, resetContext = null, files, defaultTimezoneId = "", defaultLocale = "" }) {
    this.session = session;
    this.ensureContext = ensureContext;
    this.resetContextFn = resetContext;
    this.files = files;
    this.defaultTimezoneId = defaultTimezoneId || "";
    this.defaultLocale = defaultLocale || "";

    this.activePageIndex = 0;
    this.contextBound = false;
    this.attachedPages = new WeakSet();
    this.pendingFileChooser = null;
    this.nextDialogAction = null;
    this.downloadTasks = new WeakMap();
    this.pendingDownloads = new Set();
    this.savedDownloads = [];
    this.currentCallDownloads = null;
    this.pageConsoleLogs = new WeakMap();
    this.pageNetworkLogs = new WeakMap();
    this.pageWsLogs = new WeakMap();
  }

  #setActivePageIndex(idx) {
    this.activePageIndex = idx;
    this.session.activePageIndex = idx;
  }

  #resetStateForNewContext() {
    this.contextBound = false;
    this.pendingFileChooser = null;
    this.nextDialogAction = null;
    this.#setActivePageIndex(0);
  }

  beginCallDownloads() {
    const bucket = [];
    this.currentCallDownloads = bucket;
    return bucket;
  }

  endCallDownloads(bucket) {
    if (this.currentCallDownloads === bucket) {
      this.currentCallDownloads = null;
    }
    return bucket || [];
  }

  #recordSavedDownload(entry) {
    pushRing(this.savedDownloads, entry, MAX_LOG_RING);
    if (this.currentCallDownloads) {
      this.currentCallDownloads.push(entry);
    }
  }

  #abortError(signal) {
    if (this.session.closed) {
      return new StructuredError({
        layer: LAYERS.BROWSER,
        code: ERROR_CODES.CONTEXT_CLOSED,
        message: "Browser session is closed",
        httpStatus: 404,
      });
    }
    if (this.session.takeover?.active) {
      return new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
        message: "Interactive takeover is active on this session",
        remediation:
          "Human took control of this session. Immediately call browser_wait_for_release to wait until the user releases control and receive a summary of what they did, then resume automatically.",
        httpStatus: 409,
      });
    }
    if (signal?.reason instanceof StructuredError) {
      return signal.reason;
    }
    return new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: typeof signal?.reason === "string" && signal.reason ? signal.reason : "Operation aborted",
      httpStatus: 499,
    });
  }

  #assertOperational(signal) {
    if (this.session.closed || this.session.takeover?.active || signal?.aborted) {
      throw this.#abortError(signal);
    }
  }

  async #raceAbort(promise, signal, onAbort = null) {
    if (!signal) return promise;
    if (signal.aborted) {
      Promise.resolve(promise).catch(() => {});
      try {
        onAbort?.();
      } catch {
        /* ignore */
      }
      throw this.#abortError(signal);
    }
    let onAbortEvent = null;
    try {
      return await Promise.race([
        promise,
        new Promise((_, reject) => {
          onAbortEvent = () => {
            Promise.resolve(promise).catch(() => {});
            try {
              onAbort?.();
            } catch {
              /* ignore */
            }
            reject(this.#abortError(signal));
          };
          signal.addEventListener("abort", onAbortEvent, { once: true });
        }),
      ]);
    } finally {
      if (onAbortEvent) {
        signal.removeEventListener("abort", onAbortEvent);
      }
    }
  }

  async #waitLocatorAbortable(loc, state, totalTimeoutMs, signal) {
    if (!signal || typeof loc?.waitFor !== "function") return totalTimeoutMs;
    const deadline = Date.now() + totalTimeoutMs;
    const chunkMs = 250;
    let lastTimeoutErr = null;
    while (true) {
      this.#assertOperational(signal);
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw lastTimeoutErr || new Error(`Timeout ${totalTimeoutMs}ms exceeded`);
      }
      const stepMs = Math.min(chunkMs, remaining);
      try {
        await this.#raceAbort(loc.waitFor({ state, timeout: stepMs }), signal);
        this.#assertOperational(signal);
        return Math.max(100, deadline - Date.now());
      } catch (err) {
        if (err instanceof StructuredError || signal.aborted) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        const isTimeout = err?.name === "TimeoutError" || /Timeout\s+\d+ms\s+exceeded/i.test(msg);
        if (!isTimeout || Date.now() >= deadline) {
          throw err;
        }
        lastTimeoutErr = err;
      }
    }
  }

  #bindPage(page) {
    if (!page || this.attachedPages.has(page)) return;
    this.attachedPages.add(page);

    const consoleArr = [];
    const networkArr = [];
    const wsArr = [];
    this.pageConsoleLogs.set(page, consoleArr);
    this.pageNetworkLogs.set(page, networkArr);
    this.pageWsLogs.set(page, wsArr);

    page.on?.("console", (msg) => {
      pushRing(consoleArr, {
        level: String(msg.type?.() || "log"),
        text: String(msg.text?.() || "").slice(0, MAX_LOG_TEXT_CHARS),
        ts: Date.now(),
      });
    });
    page.on?.("pageerror", (err) => {
      pushRing(consoleArr, {
        level: "error",
        text: String(err?.message || err || "Page error").slice(0, MAX_LOG_TEXT_CHARS),
        ts: Date.now(),
      });
    });
    page.on?.("response", (resp) => {
      const req = resp.request?.();
      pushRing(networkArr, {
        method: String(req?.method?.() || "GET"),
        url: maskSensitiveUrl(String(resp.url?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        status: Number(resp.status?.() || 0),
        ok: Boolean(resp.ok?.()),
        ts: Date.now(),
      });
    });
    page.on?.("requestfailed", (req) => {
      pushRing(networkArr, {
        method: String(req.method?.() || "GET"),
        url: maskSensitiveUrl(String(req.url?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        status: 0,
        ok: false,
        error: String(req.failure?.()?.errorText || "Request failed").slice(0, 160),
        ts: Date.now(),
      });
    });
    page.on?.("websocket", (ws) => {
      const record = {
        url: maskSensitiveUrl(String(ws.url?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        closed: false,
        openedAt: Date.now(),
        closedAt: null,
        error: null,
        totalFramesSent: 0,
        totalFramesReceived: 0,
        frames: [],
      };
      pushRing(wsArr, record, MAX_WS_CONNS_PER_PAGE);

      const pushWsFrame = (dir, payload) => {
        if (dir === "sent") record.totalFramesSent += 1;
        else record.totalFramesReceived += 1;
        const ts = Date.now();
        if (Buffer.isBuffer(payload) || payload instanceof Uint8Array) {
          const sizeBytes = payload.byteLength;
          pushRing(
            record.frames,
            { dir, isBinary: true, sizeBytes, textPreview: `<binary ${sizeBytes} bytes>`, ts },
            MAX_WS_FRAMES_PER_CONN
          );
          return;
        }
        const text = String(payload ?? "");
        const sizeBytes = Buffer.byteLength(text, "utf8");
        const masked = maskSensitiveText(text.slice(0, MAX_WS_PREVIEW_CHARS * 4)).slice(0, MAX_WS_PREVIEW_CHARS);
        pushRing(
          record.frames,
          { dir, isBinary: false, sizeBytes, textPreview: masked, ts },
          MAX_WS_FRAMES_PER_CONN
        );
      };

      ws.on?.("framesent", (evt) => pushWsFrame("sent", evt?.payload));
      ws.on?.("framereceived", (evt) => pushWsFrame("received", evt?.payload));
      ws.on?.("close", () => {
        record.closed = true;
        record.closedAt = Date.now();
      });
      ws.on?.("socketerror", (errText) => {
        record.error = String(errText || "WebSocket error").slice(0, 160);
      });
    });
    page.on?.("filechooser", (chooser) => {
      this.pendingFileChooser = { chooser, page };
    });
    page.on?.("framenavigated", (frame) => {
      if (frame === page.mainFrame?.() && this.pendingFileChooser?.page === page) {
        this.pendingFileChooser = null;
      }
    });
    page.on?.("close", () => {
      if (this.pendingFileChooser?.page === page) {
        this.pendingFileChooser = null;
      }
      this.pageConsoleLogs.delete(page);
      this.pageNetworkLogs.delete(page);
      this.pageWsLogs.delete(page);
    });
    page.on?.("dialog", async (dialog) => {
      const rule = this.nextDialogAction;
      this.nextDialogAction = null;
      try {
        if (rule?.action === "accept") {
          await dialog.accept(rule.promptText);
        } else {
          await dialog.dismiss();
        }
      } catch {
        /* ignore already handled dialog */
      }
    });
    page.on?.("download", (dl) => {
      void this.#trackDownload(dl).catch(() => {});
    });
  }

  #trackDownload(download) {
    let task = this.downloadTasks.get(download);
    if (!task) {
      task = this.#saveDownload(download);
      this.downloadTasks.set(download, task);
      const settled = task.catch(() => null);
      this.pendingDownloads.add(settled);
      void settled.finally(() => this.pendingDownloads.delete(settled));
    }
    return task;
  }

  async #saveDownload(download) {
    const entry = await this.files.commitDownload(
      this.session.id,
      download.suggestedFilename?.() || "download",
      (tmpPath) => download.saveAs(tmpPath)
    );
    this.#recordSavedDownload(entry);
    return entry;
  }

  async flushDownloads(timeoutMs = 10_000) {
    if (this.pendingDownloads.size === 0) return;
    let timer = null;
    try {
      await Promise.race([
        Promise.allSettled([...this.pendingDownloads]),
        new Promise((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref?.();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  #openPages(context) {
    if (!context || typeof context.pages !== "function") return [];
    return context.pages().filter((p) => typeof p.isClosed !== "function" || !p.isClosed());
  }

  #selectLogPages(pages, tabOpt) {
    if (tabOpt === "all") {
      return pages.map((pg, idx) => ({ pg, tabIndex: idx }));
    }
    if (typeof tabOpt === "number" || (typeof tabOpt === "string" && /^\d+$/.test(tabOpt.trim()))) {
      const idx = Number(tabOpt);
      if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
        throw new Error(`Tab index ${tabOpt} out of range (0..${Math.max(0, pages.length - 1)})`);
      }
      return [{ pg: pages[idx], tabIndex: idx }];
    }
    if (tabOpt !== undefined && tabOpt !== null && tabOpt !== "" && tabOpt !== "current") {
      throw new TypeError(`Invalid tab filter "${tabOpt}" (expected "current", "all", or tab index)`);
    }
    const idx = Math.min(this.activePageIndex, Math.max(0, pages.length - 1));
    return pages[idx] ? [{ pg: pages[idx], tabIndex: idx }] : [];
  }

  async ensurePage() {
    const context = await this.ensureContext();
    if (!this.contextBound && typeof context.on === "function") {
      this.contextBound = true;
      context.on("page", (p) => this.#bindPage(p));
    }
    let pages = this.#openPages(context);
    for (const p of pages) this.#bindPage(p);
    if (pages.length === 0) {
      const page = await context.newPage();
      await page.setViewportSize?.(DEFAULT_VIEWPORT).catch(() => {});
      this.#bindPage(page);
      pages = [page];
      this.#setActivePageIndex(0);
    }
    if (this.activePageIndex >= pages.length) {
      this.#setActivePageIndex(pages.length - 1);
    }
    return { context, page: pages[this.activePageIndex], pages };
  }

  async attachFiles({ pathsOrHandles, target = null, stageOnly = false }) {
    const resolvedEntries = pathsOrHandles.map((item) => this.files.resolveStagedUpload(this.session.id, item));
    const handles = resolvedEntries.map((e) => e.handleId);
    if (stageOnly) {
      return { uploadHandles: handles, stagedCount: handles.length };
    }
    const realPaths = resolvedEntries.map((e) => e.remotePath);
    const { page } = await this.ensurePage();
    if (target) {
      const loc = resolveTargetLocator(page, target);
      await loc.setInputFiles(realPaths, { timeout: DEFAULT_ACTION_TIMEOUT_MS });
      return { attached: realPaths.length, uploadHandles: handles };
    }
    if (this.pendingFileChooser && !this.pendingFileChooser.page.isClosed?.()) {
      const chooser = this.pendingFileChooser.chooser;
      this.pendingFileChooser = null;
      await chooser.setFiles(realPaths);
      return { attached: realPaths.length, uploadHandles: handles };
    }
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "No active file chooser and no target locator provided",
      remediation: "Pass `target` (e.g. '#file-input') or `stageOnly: true` to browser_file_upload, or click the file input first",
      httpStatus: 400,
    });
  }

  async currentPageSummary() {
    if (!this.session.context) return { url: "", title: "" };
    const pages = this.#openPages(this.session.context);
    if (pages.length === 0) return { url: "", title: "" };
    const page = pages[Math.min(this.activePageIndex, pages.length - 1)];
    let title = "";
    try {
      title = await page.title();
    } catch {
      title = "";
    }
    return { url: typeof page.url === "function" ? page.url() : "", title };
  }

  async dispatch(method, args, execCtx) {
    this.#assertOperational(execCtx.signal);
    const detail = formatSafeActionDetail(method, args);
    const action = {
      name: sanitizeLabel(method, 64),
      ...(detail ? { detail } : {}),
      at: new Date().toISOString(),
    };
    this.session.lastAction = action;
    this.session.activeStream?.notifyAgentAction?.(action);

    // Short-circuit metadata-only calls BEFORE ensurePage() so they never eagerly spawn Chromium.
    if (method === "setSessionName") {
      const nextName = sanitizeSessionName(args[0]);
      this.session.sessionName = nextName;
      return { sessionName: nextName };
    }

    if (method === "resetContext") {
      const opts = asObj(args[0]);
      const hasTz = Object.prototype.hasOwnProperty.call(opts, "timezoneId") && opts.timezoneId !== undefined;
      const hasLoc = Object.prototype.hasOwnProperty.call(opts, "locale") && opts.locale !== undefined;
      const nextTz = hasTz
        ? opts.timezoneId === null || opts.timezoneId === ""
          ? this.defaultTimezoneId
          : validateTimezoneId(opts.timezoneId) || this.defaultTimezoneId
        : this.session.timezoneId || "";
      const nextLoc = hasLoc
        ? opts.locale === null || opts.locale === ""
          ? this.defaultLocale
          : validateLocale(opts.locale) || this.defaultLocale
        : this.session.locale || "";

      if (!this.session.context && !this.session.contextPromise) {
        this.session.timezoneId = nextTz;
        this.session.locale = nextLoc;
        return { ok: true, reset: false, timezoneId: nextTz || null, locale: nextLoc || null };
      }
      if (!this.resetContextFn) {
        throw new Error("resetContext is not supported in this host configuration");
      }
      return await this.resetContextFn({
        timezoneId: nextTz,
        locale: nextLoc,
        flushDownloads: () => this.flushDownloads(),
        onContextReplaced: () => this.#resetStateForNewContext(),
        ensureInitialPage: () => this.ensurePage(),
      });
    }

    const { context, page, pages } = await this.#raceAbort(this.ensurePage(), execCtx.signal);
    this.#assertOperational(execCtx.signal);
    const signal = execCtx.signal;
    const stopPageLoad = () => {
      page.evaluate?.(() => window.stop()).catch(() => {});
    };

    return this.#raceAbort(this.#dispatchOnPage(method, args, execCtx, { context, page, pages, signal, stopPageLoad }), signal);
  }

  async #dispatchOnPage(method, args, execCtx, { context, page, pages, signal, stopPageLoad }) {
    switch (method) {
      case "goto": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        const resp = await this.#raceAbort(
          page.goto(String(args[0]), {
            waitUntil: opts.waitUntil || "domcontentloaded",
            timeout,
          }),
          signal,
          stopPageLoad
        );
        const title = await page.title().catch(() => "");
        return { url: page.url(), status: resp ? resp.status() : null, title };
      }
      case "reload": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        await this.#raceAbort(
          page.reload({ waitUntil: opts.waitUntil || "domcontentloaded", timeout }),
          signal,
          stopPageLoad
        );
        return { url: page.url(), title: await page.title().catch(() => "") };
      }
      case "back":
        await this.#raceAbort(page.goBack({ timeout: DEFAULT_NAV_TIMEOUT_MS }), signal, stopPageLoad);
        return { url: page.url() };
      case "forward":
        await this.#raceAbort(page.goForward({ timeout: DEFAULT_NAV_TIMEOUT_MS }), signal, stopPageLoad);
        return { url: page.url() };
      case "url":
        return page.url();
      case "title":
        return page.title();
      case "setViewport": {
        const width = clampNumber(args[0], 320, 3840, 1280);
        const height = clampNumber(args[1], 240, 2160, 800);
        await page.setViewportSize({ width, height });
        return { width, height };
      }
      case "snapshot": {
        const opts = asObj(args[0]);
        const maxChars = clampNumber(opts.maxChars, 500, 128_000, DEFAULT_TEXT_CAP);
        const loc = opts.selector ? resolveTargetLocator(page, opts.selector) : page.locator("body").first();
        let snap;
        try {
          snap = await loc.ariaSnapshot({ mode: "ai", timeout: DEFAULT_ACTION_TIMEOUT_MS });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!/unknown.*mode|unexpected.*mode|invalid.*mode/i.test(msg)) {
            throw err;
          }
          snap = await loc.ariaSnapshot({ timeout: DEFAULT_ACTION_TIMEOUT_MS });
        }
        return snap.length > maxChars ? `${snap.slice(0, maxChars)}\n... [truncated]` : snap;
      }
      case "text": {
        const opts = asObj(args[1]);
        const maxChars = clampNumber(opts.maxChars, 100, 128_000, DEFAULT_TEXT_CAP);
        const loc = args[0] ? resolveTargetLocator(page, args[0]) : page.locator("body").first();
        const raw = String((await loc.innerText({ timeout: DEFAULT_ACTION_TIMEOUT_MS })) || "");
        return raw.length > maxChars ? `${raw.slice(0, maxChars)}... [truncated]` : raw;
      }
      case "html": {
        const opts = asObj(args[1]);
        const maxChars = clampNumber(opts.maxChars, 100, 128_000, DEFAULT_TEXT_CAP);
        const loc = args[0] ? resolveTargetLocator(page, args[0]) : page.locator("html").first();
        const raw = String((await loc.innerHTML({ timeout: DEFAULT_ACTION_TIMEOUT_MS })) || "");
        return raw.length > maxChars ? `${raw.slice(0, maxChars)}... [truncated]` : raw;
      }
      case "value":
        return resolveTargetLocator(page, args[0]).inputValue({ timeout: DEFAULT_ACTION_TIMEOUT_MS });
      case "attr":
        return resolveTargetLocator(page, args[0]).getAttribute(String(args[1] || ""), {
          timeout: DEFAULT_ACTION_TIMEOUT_MS,
        });
      case "count":
        return resolveTargetLocator(page, args[0]).count();
      case "isVisible":
        return resolveTargetLocator(page, args[0]).isVisible();
      case "screenshot": {
        const opts = asObj(args[0]);
        const attach = opts.attach !== false;
        // Reserve image slot synchronously so concurrent Promise.all calls cannot bypass MAX_ATTACHED_IMAGES.
        if (attach) {
          if (execCtx.reservedImages >= MAX_ATTACHED_IMAGES) {
            throw new Error(`Maximum ${MAX_ATTACHED_IMAGES} screenshots per browser_execute call exceeded`);
          }
          execCtx.reservedImages += 1;
        }
        const quality = clampNumber(opts.quality, 20, 95, 70);
        const shotOpts = { type: "jpeg", quality, fullPage: Boolean(opts.fullPage) };
        let buf;
        try {
          buf = await this.#raceAbort(
            opts.target
              ? resolveTargetLocator(page, opts.target).screenshot(shotOpts)
              : page.screenshot(shotOpts),
            signal
          );
        } catch (err) {
          if (attach) execCtx.reservedImages -= 1;
          throw err;
        }
        let index = -1;
        if (attach) {
          index = execCtx.attachedImages.length;
          execCtx.attachedImages.push({
            type: "image",
            data: buf.toString("base64"),
            mimeType: "image/jpeg",
          });
        }
        return { attached: attach, index, bytes: buf.length };
      }
      case "click": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, opts.force ? "attached" : "visible", timeout, signal);
        await this.#raceAbort(
          loc.click({
            button: opts.button || "left",
            clickCount: clampNumber(opts.clickCount, 1, 3, 1),
            force: Boolean(opts.force),
            timeout: Math.max(100, rem),
          }),
          signal
        );
        return { ok: true };
      }
      case "fill": {
        const opts = asObj(args[2]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", timeout, signal);
        await this.#raceAbort(
          loc.fill(String(args[1] ?? ""), {
            timeout: Math.max(100, rem),
          }),
          signal
        );
        return { ok: true };
      }
      case "type": {
        const opts = asObj(args[2]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", timeout, signal);
        await this.#raceAbort(
          loc.pressSequentially(String(args[1] ?? ""), {
            delay: clampNumber(opts.delay, 0, 200, 0),
            timeout: Math.max(100, rem),
          }),
          signal
        );
        return { ok: true };
      }
      case "select": {
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "attached", DEFAULT_ACTION_TIMEOUT_MS, signal);
        return this.#raceAbort(loc.selectOption(args[1], { timeout: Math.max(100, rem) }), signal);
      }
      case "check": {
        const checked = args[1] === null || args[1] === undefined ? true : Boolean(args[1]);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", DEFAULT_ACTION_TIMEOUT_MS, signal);
        await this.#raceAbort(loc.setChecked(checked, { timeout: Math.max(100, rem) }), signal);
        return { ok: true };
      }
      case "hover": {
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", DEFAULT_ACTION_TIMEOUT_MS, signal);
        await this.#raceAbort(loc.hover({ timeout: Math.max(100, rem) }), signal);
        return { ok: true };
      }
      case "press": {
        const [key, target] = args;
        if (target) {
          const loc = resolveTargetLocator(page, target);
          const rem = await this.#waitLocatorAbortable(loc, "visible", DEFAULT_ACTION_TIMEOUT_MS, signal);
          await this.#raceAbort(loc.press(String(key), { timeout: Math.max(100, rem) }), signal);
        } else {
          await this.#raceAbort(page.keyboard.press(String(key)), signal);
        }
        return { ok: true };
      }
      case "scroll": {
        const opts = asObj(args[0]);
        if (opts.target) {
          const block = opts.block === undefined || opts.block === null ? "center" : String(opts.block);
          const inline = opts.inline === undefined || opts.inline === null ? "nearest" : String(opts.inline);
          if (!VALID_SCROLL_POSITIONS.has(block)) {
            throw new TypeError(`Invalid scroll block "${block}" (expected center, nearest, start, or end)`);
          }
          if (!VALID_SCROLL_POSITIONS.has(inline)) {
            throw new TypeError(`Invalid scroll inline "${inline}" (expected center, nearest, start, or end)`);
          }
          const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
          const loc = resolveTargetLocator(page, opts.target);
          await loc.evaluate(
            (el, arg) => {
              if (typeof el.scrollIntoView === "function") {
                el.scrollIntoView(arg);
              }
            },
            { block, inline, behavior: "instant" },
            { timeout }
          );
        } else {
          const x = Number(opts.x ?? 0);
          const y = Number(opts.y ?? 0);
          if (!Number.isFinite(x) || !Number.isFinite(y)) {
            throw new TypeError("scroll x and y coordinates must be finite numbers");
          }
          await page.mouse.wheel(x, y);
        }
        return { ok: true };
      }
      case "setInputFiles": {
        const [target, uploadHandles] = args;
        if (!Array.isArray(uploadHandles)) {
          throw new Error("setInputFiles requires an array of uploadHandles from browser_file_upload");
        }
        const entries = uploadHandles.map((h) => this.files.resolveStagedUpload(this.session.id, h));
        const loc = resolveTargetLocator(page, target);
        const rem = await this.#waitLocatorAbortable(loc, "attached", DEFAULT_ACTION_TIMEOUT_MS, signal);
        await this.#raceAbort(
          loc.setInputFiles(
            entries.map((e) => e.remotePath),
            { timeout: Math.max(100, rem) }
          ),
          signal
        );
        return { attached: entries.length };
      }
      case "waitFor": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const state = opts.state || "visible";
        const loc = resolveTargetLocator(page, args[0]);
        if (signal && typeof loc?.waitFor === "function") {
          await this.#waitLocatorAbortable(loc, state, timeout, signal);
        } else {
          await loc.waitFor({ state, timeout });
        }
        return { ok: true };
      }
      case "waitForLoadState": {
        const state = args[0] || "domcontentloaded";
        const opts = asObj(args[1]);
        await page.waitForLoadState(state, {
          timeout: clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS),
        });
        return { ok: true };
      }
      case "waitForURL": {
        const pattern = revivePattern(args[0]);
        if (!(pattern instanceof RegExp) && (typeof pattern !== "string" || !pattern)) {
          throw new TypeError("waitForURL requires a non-empty string or RegExp pattern");
        }
        const opts = asObj(args[1]);
        const waitUntil =
          opts.waitUntil === undefined || opts.waitUntil === null ? "domcontentloaded" : String(opts.waitUntil);
        if (!VALID_WAIT_UNTIL.has(waitUntil)) {
          throw new TypeError(
            `Invalid waitUntil "${waitUntil}" (expected commit, domcontentloaded, load, or networkidle)`
          );
        }
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);

        let matcher;
        let isSingleStarGlob = false;
        if (pattern instanceof RegExp) {
          matcher = (u) => {
            pattern.lastIndex = 0;
            return pattern.test(u.href);
          };
        } else if (
          pattern.includes("*") ||
          /\{[^}]*,[^}]*\}/.test(pattern) ||
          /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(pattern)
        ) {
          matcher = pattern;
          isSingleStarGlob = /(?<!\*)\*(?!\*)/.test(pattern);
        } else {
          matcher = (u) => u.href.includes(pattern);
        }

        try {
          await page.waitForURL(matcher, { timeout, waitUntil });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (isSingleStarGlob && /timeout/i.test(msg)) {
            throw new Error(
              `${msg} (Hint: single '*' in URL globs does not cross '/'; use '**' for multi-segment paths, a plain substring, or a RegExp)`
            );
          }
          throw err;
        }
        return { url: page.url() };
      }
      case "waitForResponse": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const predicate = buildUrlResponseMatcher(args[0], opts);
        const resp = await page.waitForResponse(predicate, { timeout });
        const bodyPreview = await resp.text().then((t) => t.slice(0, 4096)).catch(() => "");
        return {
          url: resp.url(),
          status: resp.status(),
          contentType: resp.headers()["content-type"] || "",
          bodyPreview,
        };
      }
      case "saveResponseBody": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const predicate = buildUrlResponseMatcher(args[0], opts);
        const resp = await this.#raceAbort(page.waitForResponse(predicate, { timeout }), signal);
        this.#assertOperational(signal);
        const headers = typeof resp.headers === "function" ? resp.headers() : {};
        const maxBytes = this.files.maxFileBytes;
        const cl = Number(headers["content-length"]);
        if (Number.isFinite(cl) && cl > maxBytes) {
          throw new StructuredError({
            layer: LAYERS.SANDBOX,
            code: ERROR_CODES.FILE_TOO_LARGE,
            message: `Response body (${cl} bytes) exceeds maximum size of ${Math.floor(maxBytes / (1024 * 1024))} MiB`,
            remediation: "Download responses of 50 MiB or smaller",
            httpStatus: 413,
          });
        }
        const bodyBuf = await this.#raceAbort(resp.body(), signal);
        this.#assertOperational(signal);
        if (bodyBuf.length > maxBytes) {
          throw new StructuredError({
            layer: LAYERS.SANDBOX,
            code: ERROR_CODES.FILE_TOO_LARGE,
            message: `Response body (${bodyBuf.length} bytes) exceeds maximum size of ${Math.floor(maxBytes / (1024 * 1024))} MiB`,
            remediation: "Download responses of 50 MiB or smaller",
            httpStatus: 413,
          });
        }
        const suggestedName = inferFilenameFromResponse(resp, opts.filename);
        const entry = await this.files.commitDownload(this.session.id, suggestedName, (tmpPath) =>
          fsp.writeFile(tmpPath, bodyBuf, { mode: 0o600 })
        );
        this.#recordSavedDownload(entry);
        return {
          ...entry,
          url: resp.url(),
          status: resp.status(),
          contentType: headers["content-type"] || "",
        };
      }
      case "waitForText": {
        const pattern = revivePattern(args[0]);
        if (!(pattern instanceof RegExp) && (typeof pattern !== "string" || !pattern)) {
          throw new TypeError("waitForText requires a non-empty string or RegExp");
        }
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = page.getByText(pattern, { exact: Boolean(opts.exact) }).first();
        if (signal && typeof loc?.waitFor === "function") {
          await this.#waitLocatorAbortable(loc, "visible", timeout, signal);
        } else {
          await loc.waitFor({ state: "visible", timeout });
        }
        return { ok: true };
      }
      case "waitForDownload": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const dl = await this.#raceAbort(page.waitForEvent("download", { timeout }), signal);
        this.#assertOperational(signal);
        return await this.#raceAbort(this.#trackDownload(dl), signal);
      }
      case "sleep": {
        const rawInput = args[0];
        const rawNum = rawInput === null || rawInput === undefined || rawInput === "" ? NaN : Number(rawInput);
        const actualMs = clampNumber(rawInput, 0, MAX_SLEEP_MS, 200);
        const clamped = Number.isFinite(rawNum) && (Math.round(rawNum) > MAX_SLEEP_MS || Math.round(rawNum) < 0);
        if (execCtx.signal?.aborted) {
          this.#assertOperational(execCtx.signal);
        }
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            execCtx.signal?.removeEventListener("abort", onAbort);
            resolve();
          }, actualMs);
          const onAbort = () => {
            clearTimeout(timer);
            reject(
              execCtx.signal?.reason instanceof StructuredError
                ? execCtx.signal.reason
                : new Error("sleep aborted")
            );
          };
          execCtx.signal?.addEventListener("abort", onAbort, { once: true });
        });
        return {
          ok: true,
          actualMs,
          ...(clamped
            ? {
                clamped: true,
                warning: `sleep(${Math.round(rawNum)}ms) clamped to ${actualMs}ms (max ${MAX_SLEEP_MS}ms); prefer waitFor/waitForResponse/waitForURL for longer waits`,
              }
            : {}),
        };
      }
      case "eval": {
        const [fnOrExpr, arg] = args;
        const expr = String(fnOrExpr || "")
          .trim()
          .replace(/;(\s*(?:\/\/[^\n]*\s*|\/\*[\s\S]*?\*\/\s*)*)$/, "$1");
        if (!expr) return null;
        const callArg = args.length >= 2 ? (arg === undefined ? "undefined" : JSON.stringify(arg)) : "";
        // Evaluate via Playwright's string expression path (CDP Runtime.evaluate) so strict page CSP without 'unsafe-eval' never blocks it.
        const script = `(() => {\n  const __bbTarget = (\n${expr}\n  );\n  return typeof __bbTarget === "function" ? __bbTarget(${callArg}) : __bbTarget;\n})()`;
        return page.evaluate(script);
      }
      case "tabs": {
        const out = [];
        for (let i = 0; i < pages.length; i += 1) {
          out.push({
            index: i,
            url: pages[i].url(),
            title: await pages[i].title().catch(() => ""),
            active: i === this.activePageIndex,
          });
        }
        return out;
      }
      case "newTab": {
        const [rawUrl] = args;
        const next = await context.newPage();
        if (next.isClosed?.()) {
          throw new Error("Unable to open new tab (MAX_PAGES_PER_SESSION limit reached)");
        }
        await next.setViewportSize?.(DEFAULT_VIEWPORT).catch(() => {});
        this.#bindPage(next);
        if (rawUrl) {
          await next.goto(String(rawUrl), { waitUntil: "domcontentloaded", timeout: DEFAULT_NAV_TIMEOUT_MS });
        }
        const updatedPages = this.#openPages(context);
        const idx = updatedPages.indexOf(next);
        if (idx >= 0) this.#setActivePageIndex(idx);
        return { index: this.activePageIndex, url: next.url() };
      }
      case "switchTab": {
        const rawTab = args[0];
        const idx = parseTabIndex(rawTab);
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          throw new Error(`Tab index ${rawTab && typeof rawTab === "object" ? JSON.stringify(rawTab) : rawTab} out of range (0..${pages.length - 1})`);
        }
        this.#setActivePageIndex(idx);
        await pages[idx].bringToFront?.().catch(() => {});
        return { index: idx, url: pages[idx].url(), title: await pages[idx].title().catch(() => "") };
      }
      case "closeTab": {
        const rawTab = args[0];
        const idx = rawTab === undefined || rawTab === null ? this.activePageIndex : parseTabIndex(rawTab);
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          throw new Error(`Tab index ${rawTab && typeof rawTab === "object" ? JSON.stringify(rawTab) : rawTab} out of range`);
        }
        await pages[idx].close();
        const remaining = this.#openPages(context);
        this.#setActivePageIndex(Math.max(0, Math.min(this.activePageIndex, remaining.length - 1)));
        return { remaining: remaining.length };
      }
      case "console": {
        const opts = asObj(args[0]);
        const limit = clampNumber(opts.limit, 1, MAX_LOG_RING, 50);
        const selected = this.#selectLogPages(pages, opts.tab);
        let items = [];
        for (const { pg, tabIndex } of selected) {
          const buf = this.pageConsoleLogs.get(pg) || [];
          for (const entry of buf) {
            items.push({ ...entry, tabIndex });
          }
        }
        if (selected.length > 1) {
          items.sort((a, b) => a.ts - b.ts);
        }
        if (opts.level) items = items.filter((e) => e.level === String(opts.level));
        return items.slice(-limit);
      }
      case "network": {
        const opts = asObj(args[0]);
        const limit = clampNumber(opts.limit, 1, MAX_LOG_RING, 50);
        const selected = this.#selectLogPages(pages, opts.tab);
        let items = [];
        for (const { pg, tabIndex } of selected) {
          const buf = this.pageNetworkLogs.get(pg) || [];
          for (const entry of buf) {
            items.push({ ...entry, tabIndex });
          }
        }
        if (selected.length > 1) {
          items.sort((a, b) => a.ts - b.ts);
        }
        if (opts.statusMin !== undefined && opts.statusMin !== null) {
          items = items.filter((e) => e.status >= Number(opts.statusMin));
        }
        if (opts.urlIncludes) items = items.filter((e) => e.url.includes(String(opts.urlIncludes)));
        if (opts.failedOnly) items = items.filter((e) => !e.ok);
        return items.slice(-limit);
      }
      case "websockets": {
        const opts = asObj(args[0]);
        const limit = clampNumber(opts.limit, 1, MAX_WS_CONNS_PER_PAGE * Math.max(1, pages.length), 50);
        const includeFrames = opts.includeFrames !== false;
        const frameLimit = clampNumber(opts.frameLimit, 1, MAX_WS_FRAMES_PER_CONN, 20);
        const selected = this.#selectLogPages(pages, opts.tab);
        let items = [];
        for (const { pg, tabIndex } of selected) {
          const buf = this.pageWsLogs.get(pg) || [];
          for (const ws of buf) {
            if (opts.urlIncludes && !ws.url.includes(String(opts.urlIncludes))) continue;
            const summary = {
              tabIndex,
              url: ws.url,
              closed: ws.closed,
              openedAt: ws.openedAt,
              closedAt: ws.closedAt,
              ...(ws.error ? { error: ws.error } : {}),
              totalFramesSent: ws.totalFramesSent,
              totalFramesReceived: ws.totalFramesReceived,
            };
            if (includeFrames) {
              summary.frames = ws.frames.slice(-frameLimit);
            }
            items.push(summary);
          }
        }
        if (selected.length > 1) {
          items.sort((a, b) => a.openedAt - b.openedAt);
        }
        return items.slice(-limit);
      }
      case "cookies":
        return context.cookies(Array.isArray(args[0]) ? args[0] : undefined);
      case "clearCookies":
        await context.clearCookies();
        return { ok: true };
      case "handleDialog":
        this.nextDialogAction = { action: args[0] === "accept" ? "accept" : "dismiss", promptText: args[1] };
        return { ok: true };
      case "downloads":
        return [...this.savedDownloads];
      default:
        throw new Error(`Unknown browser SDK method: ${method}`);
    }
  }
}
