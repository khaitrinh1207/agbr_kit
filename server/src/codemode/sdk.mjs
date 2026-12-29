// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { observeRawOperation } from "./execution-lifetime.mjs";
import fsp from "node:fs/promises";
import path from "node:path";
import { ERROR_CODES, LAYERS, StructuredError } from "../errors.mjs";
import { openSessionPages, resolveActiveTab, setActiveTab, stableTabTarget, tabGone, tabIdentity, beginTabModel } from "../session-tabs.mjs";
import { beginSdkAction } from "../live-journal.mjs";
import {
  DEFAULT_VIEWPORT,
  maskSensitiveText,
  maskSensitiveUrl,
  sanitizeLabel,
  sanitizeSessionName,
  validateLocale,
  validateTimezoneId,
} from "../utils.mjs";
import { classifyChallenge, isChallengePopupFrame } from "./challenge.mjs";
import { analyzeFingerprint, collectFingerprintFacts } from "./fingerprint.mjs";
import {
  DEFAULT_MAX_ITEMS,
  describeEntry,
  diffElementStates,
  elementStateMap,
  findElements,
  flattenAriaTree,
  formatElements,
  rankCandidates,
  rankLinks,
  scoreLinks,
} from "./snapshot-tools.mjs";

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
const CHALLENGE_TITLE_TIMEOUT_MS = 500;
const FINGERPRINT_TIMEOUT_MS = 3_000;
const DEFAULT_TEXT_CAP = 32_000;
const OBSERVE_SETTLE_MS = 1_000;
const OBSERVE_GRACE_MS = 150;
const OBSERVE_NAV_SETTLE_MS = 5_000;
const OBSERVE_MAX_ITEMS = 60;
const OBSERVE_MAX_CHARS = 8_000;
const CANDIDATE_PROBE_MS = 1_000;
// Private RPC of browser.steps(), deliberately absent from SDK_METHODS.
const STEPS_WAIT_METHOD = "stepsWaitText";
// INVARIANT: a step stays verifiable for 300ms plus the cost of five re-reads, so slow pages keep their window.
const STEP_WAIT_MS = 300;
const STEP_WAIT_READS = 5;
const STEP_POLL_MIN_MS = 5;
const STEP_POLL_MAX_MS = 10;
const MAX_CALL_LOG_LINES = 3;
const WAIT_FOR_ABSENCE_STATES = new Set(["hidden", "detached"]);
const MAX_SNAPSHOT_ITEMS = 5_000;
const MAX_READ_QUERIES = 8;
const STATE_CHANGING_WORDS = new RegExp(
  "(?<!\\p{L})(?:(?:log|sign)[\\s_-]?(?:out|off)|delete|remove|revoke|reset|unsubscribe|deactivate|cancel|check[\\s_-]?out|buy|purchase|pay" +
    "|xóa|xoá|hủy|huỷ|đăng xuất|thanh toán|mua)(?!\\p{L})",
  "gu"
);
const MAX_LINK_URL_CHARS = 2_048;
const VALID_OBSERVE_MODES =new Set([true, "diff", "interactive"]);
// Index of the options argument for actions that accept { observe }.
const OBSERVE_OPTS_INDEX = Object.freeze({ goto: 1, click: 1, dblclick: 1, fill: 2, type: 2 });
// Index of the target argument for calls whose locator timeouts get closest-match candidates.
const TARGET_ARG_INDEX = Object.freeze({
  click: 0,
  dblclick: 0,
  fill: 0,
  type: 0,
  clear: 0,
  focus: 0,
  select: 0,
  check: 0,
  hover: 0,
  press: 1,
  setInputFiles: 0,
  waitFor: 0,
  text: 0,
  value: 0,
});
// Calls that take their target inside an options argument: [argument index, option name].
const TARGET_OPTION = Object.freeze({
  read: [0, "selector"],
  snapshot: [0, "selector"],
  find: [1, "selector"],
  links: [1, "selector"],
  openLink: [1, "selector"],
  screenshot: [0, "target"],
  scroll: [0, "target"],
});
// Calls that do not operate the active tab, so they do not say which model is driving it.
const UNTABBED_METHODS = new Set([
  "tabs", "newTab", "switchTab", "closeTab", "sleep", "downloads", "previewFile", "exportFile", "setSessionName",
  "resetContext", "cookies", "addCookies", "clearCookies", "storageState", "console", "network", "websockets",
  "dialogs", "clearDiagnostics", "handleDialog", "mockRoute", "abortRoute", "modifyRoute", "unroute", "routes",
  "setExtraHTTPHeaders", "setOffline", "setGeolocation", "grantPermissions", "clearPermissions",
]);
// Calls that load a new document in the active tab.
const NAVIGATION_METHODS = new Set(["goto", "openLink", "reload", "back", "forward"]);
// The host already admitted this allocation as part of a larger one.
const GROWTH_COVERED = Object.freeze({ reserve() {}, settle() {} });
// Input that a page may already have acted on; an error later in the script must not make an agent send it again.
const INPUT_ACTIONS = new Set([
  "click", "dblclick", "fill", "type", "clear", "select", "check", "press", "dragAndDrop", "mouseClick", "setInputFiles",
]);
const POINTER_ACTIONS = new Set(["click", "dblclick", "check", "dragAndDrop"]);
const INPUT_REJECTED_RE =
  /strict mode violation|Element is not (?:an?|visible)\b|Cannot type text|Input of type|Malformed value|Unknown key|Not a checkbox|Node is not|Non-multiple/;
const MAX_LISTED_MATCHES = 8;

const VALID_REGEXP_FLAGS_RE = /^[gimsuvy]*$/;
const VALID_WAIT_UNTIL = new Set(["commit", "domcontentloaded", "load", "networkidle"]);
const VALID_SCROLL_POSITIONS = new Set(["center", "nearest", "start", "end"]);
const VALID_MODIFIERS = new Set(["Alt", "Control", "ControlOrMeta", "Meta", "Shift"]);
const VALID_ABORT_ERRORS = new Set([
  "aborted",
  "accessdenied",
  "addressunreachable",
  "blockedbyclient",
  "blockedbyresponse",
  "connectionaborted",
  "connectionclosed",
  "connectionfailed",
  "connectionrefused",
  "connectionreset",
  "internetdisconnected",
  "namenotresolved",
  "timedout",
  "failed",
]);
const VALID_COLOR_SCHEMES = new Set(["light", "dark", "no-preference"]);
const VALID_REDUCED_MOTION = new Set(["reduce", "no-preference"]);
const VALID_FORCED_COLORS = new Set(["active", "none"]);
const VALID_MEDIA_TYPES = new Set(["screen", "print"]);
const MAX_ACTIVE_ROUTES = 50;
const MAX_DIALOG_QUEUE = 50;
const MAX_ROUTE_DELAY_MS = 10_000;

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
  "detectChallenge",
  "fingerprint",
  "setViewport",
  "snapshot",
  "find",
  "read",
  "links",
  "openLink",
  "text",
  "html",
  "value",
  "attr",
  "allTexts",
  "allAttrs",
  "boundingBox",
  "count",
  "isVisible",
  "isChecked",
  "isDisabled",
  "isEditable",
  "screenshot",
  "pdf",
  "startTracing",
  "stopTracing",
  "click",
  "dblclick",
  "fill",
  "type",
  "clear",
  "focus",
  "select",
  "check",
  "hover",
  "press",
  "scroll",
  "dragAndDrop",
  "mouseClick",
  "mouseMove",
  "setInputFiles",
  "waitFor",
  "waitForLoadState",
  "waitForURL",
  "waitForResponse",
  "waitForText",
  "waitForPopup",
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
  "dialogs",
  "clearDiagnostics",
  "metrics",
  "cookies",
  "addCookies",
  "clearCookies",
  "storageState",
  "mockRoute",
  "abortRoute",
  "modifyRoute",
  "unroute",
  "routes",
  "setExtraHTTPHeaders",
  "setOffline",
  "emulateMedia",
  "setGeolocation",
  "grantPermissions",
  "clearPermissions",
  "clipboardRead",
  "clipboardWrite",
  "handleDialog",
  "downloads",
  "previewFile",
  "exportFile",
  "setSessionName",
  "resetContext",
]);

function asObj(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

const SCREENSHOT_OPTIONS = ["target", "fullPage", "format", "quality", "attach", "save", "mask", "timeout"];

function validateScreenshotOptions(opts) {
  const unknown = Object.keys(opts).filter(key => !SCREENSHOT_OPTIONS.includes(key));
  if (!unknown.length) return;
  const names = unknown.sort().join(", ").slice(0, 200).replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, "?");
  throw new TypeError(`Unknown screenshot options: ${names}. Valid options: ${SCREENSHOT_OPTIONS.join(", ")}`);
}

// Runs inside the target frame. Follow the composed tree once, replacing hosts and slots in place.
function readOpenShadowText(root, maxChars) {
  let text = "";
  let separator = "";
  const range = document.createRange();
  const stack = [root];
  const lineBreak = () => { if (text) separator = "\n"; };
  while (stack.length && text.length <= maxChars) {
    const node = stack.pop();
    if (node === null) {
      lineBreak();
      continue;
    }
    if (node.nodeType === Node.TEXT_NODE) {
      const style = getComputedStyle(node.assignedSlot || node.parentElement || node.getRootNode().host);
      if (style.visibility !== "visible") continue;
      range.selectNodeContents(node);
      if (!range.getClientRects().length) continue;
      const raw = node.data;
      const preserve = /^(pre|pre-wrap|break-spaces)$/.test(style.whiteSpace);
      const value = preserve ? raw : raw.replace(/[\t\n\r ]+/g, " ");
      if (!preserve && text && !separator && value.startsWith(" ")) separator = " ";
      const part = preserve ? value : value.trim();
      if (part) {
        text += separator + part.slice(0, maxChars + 1 - text.length);
        separator = "";
      }
      if (!preserve && text && !separator && value.endsWith(" ")) separator = " ";
      continue;
    }
    if (node.nodeType !== Node.ELEMENT_NODE || node.matches("script,style,template,input,textarea")) continue;
    const style = getComputedStyle(node);
    if (style.display === "none" || style.contentVisibility === "hidden") continue;
    if (node.localName === "br") {
      if (style.visibility === "visible") lineBreak();
      continue;
    }
    if (!style.display.startsWith("inline") && style.display !== "contents") {
      lineBreak();
      stack.push(null);
    }
    const children = node instanceof HTMLSlotElement
      ? node.assignedNodes({ flatten: true })
      : (node.shadowRoot || node).childNodes;
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
  }
  return text;
}

function observeModeOf(method, args) {
  const index = OBSERVE_OPTS_INDEX[method];
  if (index === undefined) return null;
  const mode = asObj(args[index]).observe;
  if (mode === undefined || mode === null || mode === false) return null;
  if (!VALID_OBSERVE_MODES.has(mode)) {
    throw new TypeError('observe must be true, "diff" or "interactive"');
  }
  return mode;
}

function readQueries(query) {
  const list = Array.isArray(query) ? query : query === undefined || query === null || query === "" ? [] : [query];
  const valid = Array.isArray(query)
    ? list.length >= 1 && list.length <= MAX_READ_QUERIES && list.every((q) => typeof q === "string" && q.trim())
    : typeof query !== "object" || query === null;
  if (!valid) throw new TypeError(`read({ query }) takes a string or an array of 1–${MAX_READ_QUERIES} non-empty strings`);
  return list.map((q) => String(q).trim()).filter(Boolean);
}

// openLink() follows a fuzzy match, so it never picks a link that names an action the goal did not ask for.
function changesState(link, goal) {
  let url = link.url;
  try {
    url = decodeURIComponent(url);
  } catch {
    // A malformed escape: check the raw URL.
  }
  const plain = (text) => text.normalize("NFC").replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2").toLowerCase();
  const joined = (text) => text.replace(/[\s_-]+/g, "");
  const asked = joined(plain(goal));
  return (plain(`${link.text} ${url}`).match(STATE_CHANGING_WORDS) || []).some((verb) => !asked.includes(joined(verb)));
}

function missTimeoutOf(opts) {
  return clampNumber(opts.missTimeout, 0, DEFAULT_NAV_TIMEOUT_MS, 0);
}

function truncateWithHint(text, maxChars) {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, maxChars)}\n... [truncated ${text.length - maxChars} chars — use find(), snapshot({ interactive: true, viewport: true }) or snapshot({ selector })]`;
}

// First line of a Playwright error plus the last call-log steps, which carry the actual cause
// (for example "<div> intercepts pointer events" or "element is not enabled").
function playwrightReason(message) {
  const lines = String(message || "").split("\n");
  const logStart = lines.findIndex((line) => /^\s*Call log:/i.test(line));
  const steps =
    logStart === -1
      ? []
      : lines
          .slice(logStart + 1)
          .map((line) => line.trim())
          .filter(Boolean)
          .slice(-MAX_CALL_LOG_LINES);
  return maskSensitiveText([lines[0], ...steps].join(" | "));
}

// Runs in the page's main frame. Markers that do not depend on the page language (see classifyChallenge).
const PAGE_MARKER_SCRIPT = `(() => ({
  cloudflareChallenge: typeof window._cf_chl_opt === "object" && window._cf_chl_opt !== null,
  duckduckgoAnomaly: /(^|\\.)duckduckgo\\.com$/.test(location.hostname) && !!document.querySelector('form[action*="/anomaly.js"]'),
}))()`;

function isLocatorTimeout(err) {
  return err?.name === "TimeoutError" || /Timeout \d+ms exceeded/i.test(String(err?.message || ""));
}

// True only when Playwright shows that it gave up before the input reached the page. Any doubt counts as sent.
function inputRejected(method, err) {
  const [head, log = ""] = String(err?.message || "").split(/Call log:/i);
  if (INPUT_REJECTED_RE.test(head)) return true;
  if (!isLocatorTimeout(err)) return false;
  // The line start matters: "waiting for getByText('performing ...')" quotes the agent's own target.
  const steps = log.split("\n").map((line) => line.replace(/^[\s-]*(?:\d+ × )?/, ""));
  if (POINTER_ACTIONS.has(method)) return !steps.some((step) => step.startsWith("performing "));
  const lastState = steps.findLast((step) => /^(?:element is|did not find)\b/.test(step)) ?? "";
  return /^(?:element is (?:not|inert|outside|inside)\b|did not find)/.test(lastState);
}

// Playwright quotes typed text in its call log.
function hideTypedText(err, method, args) {
  const typed = method === "press" ? args[0] : method === "fill" || method === "type" ? args[1] : "";
  const text = String(typed ?? "");
  if (!text || !(err instanceof Error)) return;
  err.message = err.message.replaceAll(`("${text}")`, '("…")');
  if (method !== "press" && text.length >= 4) err.message = err.message.replaceAll(text, "…");
}

async function withinMs(promise, ms, fallback) {
  let timer = null;
  try {
    return await Promise.race([
      Promise.resolve(promise).catch(() => fallback),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
        timer.unref?.();
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function clampNumber(value, min, max, fallback) {
  if (value === null || value === undefined || value === "") return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

// setViewport(width, height) or Playwright's setViewport({ width, height }); no args keeps the 1920x1080 default.
// A size that cannot be read throws, so a typo never silently resets the viewport.
function parseViewportArgs(args) {
  if (args.length === 0 || args.every((a) => a === undefined)) return { ...DEFAULT_VIEWPORT };
  const [first, second] = args;
  const fromObject = first !== null && typeof first === "object";
  const rawWidth = fromObject ? first.width : first;
  const rawHeight = fromObject ? first.height : second;
  const readable = (v) => (typeof v === "number" || (typeof v === "string" && v.trim() !== "")) && Number.isFinite(Number(v));
  if (!readable(rawWidth) || !readable(rawHeight)) {
    throw new TypeError(
      `setViewport expects (width, height) or ({ width, height }) with numbers, got ${JSON.stringify(args).slice(0, 120)}`
    );
  }
  return {
    width: clampNumber(rawWidth, 320, 3840, DEFAULT_VIEWPORT.width),
    height: clampNumber(rawHeight, 240, 2160, DEFAULT_VIEWPORT.height),
  };
}

// Pages inherit the context viewport (resetContext({ viewport }) or the pool default); only a
// viewport-less context falls back to 1920x1080.
async function applyViewportIfMissing(page, fallback = DEFAULT_VIEWPORT) {
  const current = typeof page?.viewportSize === "function" ? page.viewportSize() : null;
  if (current) return;
  await page?.setViewportSize?.(fallback).catch(() => {});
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
  if (target.frame) {
    const { frame, target: nested, ...own } = target;
    const outer = summarizeTargetForHud(frame, depth + 1);
    const inner = summarizeTargetForHud(nested ?? own, depth + 1);
    return sanitizeLabel(outer && inner ? `${outer} > ${inner}` : inner || outer, 64);
  }
  if (target.within && target.target) {
    const outer = summarizeTargetForHud(target.within, depth + 1);
    const inner = summarizeTargetForHud(target.target, depth + 1);
    return sanitizeLabel(outer && inner ? `${outer} >> ${inner}` : inner || outer, 64);
  }
  const selector = target.selector || target.css;
  if (typeof selector === "string" && selector) {
    return sanitizeLabel(selector, 64);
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

// Ignoring a frame that cannot be used would silently read or click the outer page instead.
function frameSelector(frame) {
  const selector = typeof frame === "string" ? frame : frame?.selector || frame?.css;
  if (typeof selector === "string" && selector.trim()) return selector.trim();
  throw new Error('frame must be the selector of the iframe, e.g. { frame: "#editor", target: "body" }');
}

function resolveTargetLocator(root, target, depth = 0) {
  if (depth > 8) {
    throw new Error("Target nesting exceeds maximum depth (8)");
  }
  if (typeof target === "string") {
    return root.locator(target);
  }
  if (!target || typeof target !== "object") {
    throw new Error("Target must be a selector string or structured locator object");
  }
  if (target.frame !== undefined && target.frame !== null) {
    const { frame, target: nested, ...own } = target;
    const frameRoot = root.frameLocator(frameSelector(frame));
    if (!nested) {
      if (!Object.keys(own).length) throw new Error("Frame target requires an inner `target`");
      return resolveTargetLocator(frameRoot, own, depth + 1);
    }
    const loc = resolveTargetLocator(frameRoot, nested, depth + 1);
    return typeof own.nth === "number" && Number.isFinite(own.nth) ? loc.nth(Math.trunc(own.nth)) : loc;
  }
  if (target.within !== undefined && target.within !== null) {
    const inner = target.target;
    if (!inner) throw new Error("Scoped `within` target requires an inner `target`");
    const parentLoc = resolveTargetLocator(root, target.within, depth + 1);
    let scoped = resolveTargetLocator(parentLoc, inner, depth + 1);
    if (typeof target.nth === "number" && Number.isFinite(target.nth)) {
      scoped = scoped.nth(Math.trunc(target.nth));
    }
    return scoped;
  }

  let locator;
  const selector = target.selector || target.css;
  if (typeof selector === "string" && selector) {
    locator = root.locator(selector);
  } else if (typeof target.ref === "string" && target.ref) {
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
    throw new Error(
      "Unsupported target descriptor; expected selector string, ref, role, label, placeholder, testId, text, selector, within, or frame. " +
        'Examples: "#id", { css: "#id" }, { role: "button", name: "Save" }, { text: "Total" }'
    );
  }

  const filterOpts = {};
  let hasFilter = false;
  if (target.hasText !== undefined && target.hasText !== null) {
    filterOpts.hasText = revivePattern(target.hasText);
    hasFilter = true;
  }
  if (target.hasNotText !== undefined && target.hasNotText !== null) {
    filterOpts.hasNotText = revivePattern(target.hasNotText);
    hasFilter = true;
  }
  if (target.has !== undefined && target.has !== null) {
    filterOpts.has = resolveTargetLocator(root, target.has, depth + 1);
    hasFilter = true;
  }
  if (target.hasNot !== undefined && target.hasNot !== null) {
    filterOpts.hasNot = resolveTargetLocator(root, target.hasNot, depth + 1);
    hasFilter = true;
  }
  if (hasFilter && typeof locator.filter === "function") {
    locator = locator.filter(filterOpts);
  }

  if (typeof target.nth === "number" && Number.isFinite(target.nth)) {
    return locator.nth(Math.trunc(target.nth));
  }
  return locator;
}

// The part of the page that read(), snapshot(), find() and links() look at.
function scopeLocator(page, opts) {
  const scope = opts.selector || opts.css;
  return scope ? resolveTargetLocator(page, scope) : page.locator("body").first();
}

function normalizeModifiers(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  const out = [];
  for (const m of raw) {
    const s = String(m || "").trim();
    if (!VALID_MODIFIERS.has(s)) {
      throw new TypeError(`Invalid modifier "${s}" (expected Alt, Control, ControlOrMeta, Meta, or Shift)`);
    }
    if (!out.includes(s)) out.push(s);
  }
  return out.length > 0 ? out : undefined;
}

function normalizePosition(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const x = Number(raw.x);
  const y = Number(raw.y);
  if (!Number.isFinite(x) || !Number.isFinite(y)) {
    throw new TypeError("position requires finite numeric x and y");
  }
  return { x, y };
}

function compileRouteMatcher(rawPattern) {
  const revived = revivePattern(rawPattern);
  if (revived instanceof RegExp) {
    return {
      matcher: revived,
      label: revived.toString(),
    };
  }
  if (typeof revived !== "string" || !revived.trim()) {
    throw new TypeError("Route pattern must be a non-empty string or RegExp");
  }
  const str = revived.trim();
  if (str.includes("*") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(str)) {
    return { matcher: str, label: str };
  }
  return {
    matcher: (url) => url.href.includes(str),
    label: str,
  };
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
  constructor({
    session,
    ensureContext,
    resetContext = null,
    files,
    defaultTimezoneId = "",
    defaultLocale = "",
    reapplyLoopbackPermission = null,
    recordAction = null,
    journalBegin = null,
  }) {
    this.session = session;
    this.ensureContext = ensureContext;
    this.resetContextFn = resetContext;
    this.files = files;
    this.defaultTimezoneId = defaultTimezoneId || "";
    this.defaultLocale = defaultLocale || "";
    this.reapplyLoopbackPermission = reapplyLoopbackPermission;
    this.recordAction = recordAction;
    this.journalBegin = journalBegin;

    this.activePageIndex = session.activePageIndex ?? 0;
    this.contextBound = false;
    this.attachedPages = new WeakSet();
    this.pendingFileChooser = null;
    this.dialogActionQueue = [];
    this.downloadTasks = new WeakMap();
    this.pendingDownloads = new Set();
    this.savedDownloads = [];
    this.currentCallDownloads = null;
    this.pageConsoleLogs = new WeakMap();
    this.pageNetworkLogs = new WeakMap();
    this.pageWsLogs = new WeakMap();
    this.pageDialogLogs = new WeakMap();
    this.requestStartTimes = new WeakMap();
    this.activeRoutes = [];
    this.nextRouteId = 1;
    this.tracingActive = false;
    // Last compact element state per page, the baseline for snapshot({ diff }) and observe: "diff".
    this.lastElementStates = new WeakMap();
  }

  #setActivePage(context, page, pages = this.#openPages(context)) {
    const { index } = setActiveTab(this.session, context, page, pages);
    this.activePageIndex = index;
    const stream = this.session.activeStream;
    if (page && index >= 0 && stream?.followPage) {
      // Capture Page identity before the asynchronous CDP attachment.
      void Promise.resolve().then(() => stream.followPage(index, page)).catch(() => {});
    }
  }

  #resetStateForNewContext() {
    this.contextBound = false;
    this.pendingFileChooser = null;
    this.dialogActionQueue = [];
    this.activeRoutes = [];
    this.tracingActive = false;
    this.activePageIndex = this.session.activePageIndex = 0;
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

  async #titleWithin(page,ms,strict=false) {
    const timeout=()=>new StructuredError({layer:LAYERS.PLAYWRIGHT_MCP,code:ERROR_CODES.RUN_CODE_TIMEOUT,
      httpStatus:504,message:"Page title was unavailable within the read deadline"});
    if(ms<=0){if(strict)throw timeout();return "";}
    let timer;
    try{
      const read=Promise.resolve().then(()=>page.title());
      return await Promise.race([strict?read:read.catch(()=>""),new Promise((resolve,reject)=>{
        timer=setTimeout(()=>strict?reject(timeout()):resolve(""),ms);timer.unref?.();
      })]);
    }finally{clearTimeout(timer);}
  }

  async #visiblePopupFrameUrls(frames) {
    const popups = frames.filter((f) => isChallengePopupFrame(f.url())).slice(0, 4);
    if (popups.length === 0) return [];
    const probe = Promise.all(
      popups.map(async (f) => {
        try {
          const el = await f.frameElement();
          return (await el.isVisible()) ? f.url() : null;
        } catch {
          return null;
        }
      })
    );
    let timer = null;
    try {
      const urls = await Promise.race([
        probe,
        new Promise((resolve) => {
          timer = setTimeout(() => resolve([]), CHALLENGE_TITLE_TIMEOUT_MS);
          timer.unref?.();
        }),
      ]);
      return urls.filter(Boolean);
    } finally {
      clearTimeout(timer);
    }
  }

  // A blocking challenge page often never reaches the requested load state; report it as a challenge, not a bare
  // timeout. urlBefore (goto only): a goto that never left the previous page must not report that page's challenge.
  async #navigateOrChallenge(page, navigation, { signal, stopPageLoad, urlBefore = null, deadline }) {
    try {
      return await this.#raceAbort(navigation, signal, stopPageLoad);
    } catch (err) {
      if (signal?.aborted || !isLocatorTimeout(err)) throw err;
      if (urlBefore !== null && page.url() === urlBefore) throw err;
      const title=await this.#titleWithin(page,Math.min(CHALLENGE_TITLE_TIMEOUT_MS,deadline-performance.now()));
      this.#assertOperational(signal);
      const budget=deadline-performance.now();
      const challenge=budget>0?await withinMs(this.#readChallenge(page,title),budget,null):null;
      if (!challenge?.blocking) throw err;
      return { url: page.url(), title, challenge, timedOut: true };
    }
  }

  async #pageMarkers(page) {
    if (typeof page.evaluate !== "function") return null;
    return withinMs(
      page.evaluate(PAGE_MARKER_SCRIPT).catch(() => null),
      CHALLENGE_TITLE_TIMEOUT_MS,
      null
    );
  }

  async #readChallenge(page, title, resp = null) {
    let frames = [];
    try {
      frames = typeof page.frames === "function" ? page.frames() : [];
    } catch {
      frames = [];
    }
    let cfMitigated = "";
    try {
      cfMitigated = resp && typeof resp.headers === "function" ? resp.headers()["cf-mitigated"] || "" : "";
    } catch {
      cfMitigated = "";
    }
    return classifyChallenge({
      url: page.url(),
      title,
      cfMitigated,
      pageMarkers: await this.#pageMarkers(page),
      frameUrls: frames.map((f) => f.url()),
      visibleChallengeFrameUrls: await this.#visiblePopupFrameUrls(frames),
    });
  }

  async #raceAbort(promise, signal, onAbort = null) {
    observeRawOperation(promise,signal);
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

  async #waitLocatorAbortable(loc, state, totalTimeoutMs, signal, missTimeoutMs = 0) {
    if ((!signal && !missTimeoutMs) || typeof loc?.waitFor !== "function") return totalTimeoutMs;
    const startedAt = Date.now();
    const deadline = startedAt + totalTimeoutMs;
    const chunkMs = 250;
    const waitTimeout = (cause) => {
      // The last polling slice can be only a few milliseconds. Keep its call log,
      // but report the locator's full budget to the agent.
      const message = `Timeout ${totalTimeoutMs}ms exceeded`;
      const detail = String(cause?.message || "");
      const error = new Error(
        /^.*?Timeout\s+\d+ms\s+exceeded/i.test(detail)
          ? detail.replace(/Timeout\s+\d+ms\s+exceeded/i, message)
          : [message, detail].filter(Boolean).join(": "),
        { cause }
      );
      error.name = "TimeoutError";
      return error;
    };
    let lastTimeoutErr = null;
    while (true) {
      this.#assertOperational(signal);
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw waitTimeout(lastTimeoutErr);
      }
      const stepMs = Math.min(chunkMs, remaining);
      try {
        await this.#raceAbort(loc.waitFor({ state, timeout: stepMs }), signal);
        this.#assertOperational(signal);
        return Math.max(100, deadline - Date.now());
      } catch (err) {
        if (err instanceof StructuredError || signal?.aborted) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        const isTimeout = err?.name === "TimeoutError" || /Timeout\s+\d+ms\s+exceeded/i.test(msg);
        if (!isTimeout) throw err;
        if (Date.now() >= deadline) throw waitTimeout(err);
        lastTimeoutErr = err;
        if (missTimeoutMs && Date.now() - startedAt >= missTimeoutMs && (await loc.count().catch(() => 1)) === 0) {
          const missing = new Error(`Timeout ${missTimeoutMs}ms exceeded (missTimeout): no element matched`);
          missing.name = "TimeoutError";
          throw missing;
        }
      }
    }
  }

  #bindPage(page) {
    if (!page || this.attachedPages.has(page)) return;
    this.attachedPages.add(page);
    // Chromium keeps crashed targets open. Retire only this Page so its stable
    // handle goes stale; never replay an action or select a sibling on crash.
    page.on?.("crash", () => {
      void page.close().catch(() => {});
    });

    const consoleArr = [];
    const networkArr = [];
    const wsArr = [];
    const dialogArr = [];
    this.pageConsoleLogs.set(page, consoleArr);
    this.pageNetworkLogs.set(page, networkArr);
    this.pageWsLogs.set(page, wsArr);
    this.pageDialogLogs.set(page, dialogArr);

    page.on?.("console", (msg) => {
      const loc = typeof msg.location === "function" ? msg.location() : null;
      const hasLoc = Boolean(loc && loc.url);
      pushRing(consoleArr, {
        level: String(msg.type?.() || "log"),
        text: String(msg.text?.() || "").slice(0, MAX_LOG_TEXT_CHARS),
        ...(hasLoc
          ? {
              location: {
                url: maskSensitiveUrl(String(loc.url)).slice(0, 256),
                lineNumber: Number(loc.lineNumber || 0),
                columnNumber: Number(loc.columnNumber || 0),
              },
            }
          : {}),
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
    page.on?.("request", (req) => {
      this.requestStartTimes.set(req, Date.now());
    });
    page.on?.("response", (resp) => {
      const req = resp.request?.();
      const now = Date.now();
      const startedAt = req ? this.requestStartTimes.get(req) : undefined;
      if (req) this.requestStartTimes.delete(req);
      const headers = typeof resp.headers === "function" ? resp.headers() : {};
      const contentType = String(headers["content-type"] || "").split(";")[0].trim().slice(0, 96);
      pushRing(networkArr, {
        method: String(req?.method?.() || "GET"),
        url: maskSensitiveUrl(String(resp.url?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        status: Number(resp.status?.() || 0),
        ok: Boolean(resp.ok?.()),
        resourceType: String(req?.resourceType?.() || ""),
        ...(contentType ? { contentType } : {}),
        durationMs: typeof startedAt === "number" ? Math.max(0, now - startedAt) : 0,
        ts: now,
      });
    });
    page.on?.("requestfailed", (req) => {
      const now = Date.now();
      const startedAt = this.requestStartTimes.get(req);
      this.requestStartTimes.delete(req);
      pushRing(networkArr, {
        method: String(req.method?.() || "GET"),
        url: maskSensitiveUrl(String(req.url?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        status: 0,
        ok: false,
        resourceType: String(req.resourceType?.() || ""),
        durationMs: typeof startedAt === "number" ? Math.max(0, now - startedAt) : 0,
        error: String(req.failure?.()?.errorText || "Request failed").slice(0, 160),
        ts: now,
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
      this.pageDialogLogs.delete(page);
    });
    page.on?.("dialog", async (dialog) => {
      const rule = this.dialogActionQueue.length > 0 ? this.dialogActionQueue.shift() : null;
      const handledAction = rule?.action === "accept" ? "accept" : "dismiss";
      pushRing(dialogArr, {
        type: String(dialog.type?.() || "alert"),
        message: maskSensitiveText(String(dialog.message?.() || "")).slice(0, MAX_LOG_TEXT_CHARS),
        defaultValue: maskSensitiveText(String(dialog.defaultValue?.() || "")).slice(0, 200),
        action: handledAction,
        ts: Date.now(),
      });
      try {
        if (handledAction === "accept") {
          await dialog.accept(rule?.promptText);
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
    return openSessionPages(context);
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
    const idx = this.activePageIndex;
    return pages[idx] ? [{ pg: pages[idx], tabIndex: idx }] : [];
  }

  // One allocation, one reservation: reserve() asks the host once, before anything is created, and
  // throws memory_limit_reached. Sessions built without a host have no budget to ask.
  #growthScope(kind) {
    let release = null;
    return {
      reserve: (openPages) => {
        release ??= this.session.reserveGrowth?.(kind, openPages <= (kind === "tab" ? 0 : 1)) ?? null;
      },
      settle: (ok) => {
        // Only real success keeps settling headroom.
        if (ok) release?.(true);
        else release?.();
        release = null;
      },
    };
  }

  // `growth` is the scope of a caller which also loads a document into the implicit first page.
  async ensurePage({ method = "", tabArg, signal, growth = null } = {}) {
    const context = await this.ensureContext();
    this.#assertOperational(signal);
    if (!this.contextBound && typeof context.on === "function") {
      this.contextBound = true;
      context.on("page", (p) => this.#bindPage(p));
    }
    let pages = this.#openPages(context);
    for (const p of pages) this.#bindPage(p);
    const tabManagement = ["tabs", "switchTab", "closeTab", "newTab"].includes(method);
    let active = resolveActiveTab(this.session, context, { pages });
    // Validate a stable handle before a new page could be created.
    if (method === "switchTab" || method === "closeTab") {
      stableTabTarget(this.session, context, pages, tabArg);
    }
    // newTab creates its own page, so an implicit one here would be a second, blank tab.
    if (pages.length === 0 && (
      (!active.stale && !tabManagement) ||
      (method === "switchTab" && parseTabIndex(tabArg) === 0)
    )) {
      const own = growth ? null : this.#growthScope("tab");
      (growth ?? own).reserve(0);
      let opened = false;
      try {
        const page = await context.newPage();
        this.#assertOperational(signal);
        await applyViewportIfMissing(page);
        this.#assertOperational(signal);
        this.#bindPage(page);
        pages = this.#openPages(context);
        if (!pages.includes(page)) throw tabGone();
        this.#setActivePage(context, page, pages);
        active = resolveActiveTab(this.session, context, { pages });
        opened = true;
      } finally {
        own?.settle(opened);
      }
    }
    this.activePageIndex = active.index;
    if (!active.page && !tabManagement) throw tabGone();
    return { context, page: active.page, pages };
  }

  async attachFiles({ pathsOrHandles, target = null, stageOnly = false, signal }) {
    const resolvedEntries = pathsOrHandles.map((item) => this.files.resolveStagedUpload(this.session.id, item));
    const handles = resolvedEntries.map((e) => e.handleId);
    if (stageOnly) {
      return { uploadHandles: handles, stagedCount: handles.length };
    }
    const realPaths = resolvedEntries.map((e) => e.remotePath);
    const { context, page } = await this.ensurePage({ signal });
    this.#assertOperational(signal);
    // Journaled as a count; file names and paths stay out of it.
    const attach = async (run) => {
      const settle = await this.#beginLiveHooks("setInputFiles", [target ?? undefined, realPaths], {}, { context, page });
      try {
        this.#assertOperational(signal);
        await run();
      } catch (err) {
        await settle("error");
        throw err;
      }
      await settle("done");
      return { attached: realPaths.length, uploadHandles: handles };
    };
    if (target) {
      const loc = resolveTargetLocator(page, target);
      try {
        return await attach(() => loc.setInputFiles(realPaths, { timeout: DEFAULT_ACTION_TIMEOUT_MS }));
      } catch (err) {
        throw /strict mode violation/i.test(String(err?.message)) ? await this.#withMatches(err, "setInputFiles", [target], page, signal) : err;
      }
    }
    if (this.pendingFileChooser && !this.pendingFileChooser.page.isClosed?.()) {
      const chooser = this.pendingFileChooser.chooser;
      this.pendingFileChooser = null;
      return await attach(() => chooser.setFiles(realPaths));
    }
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "No active file chooser and no target locator provided",
      remediation: "Pass `target` (e.g. '#file-input') or `stageOnly: true` to browser_file_upload, or click the file input first",
      httpStatus: 400,
    });
  }

  async currentPageSummary(deadline=Infinity) {
    const active = resolveActiveTab(this.session, this.session.context);
    const page = active.page;
    if (!page) return { url: "", title: "", tabId: null, contextGeneration: active.contextGeneration, index: -1 };
    let title = "";
    try {
      title=await this.#titleWithin(page,Math.min(CHALLENGE_TITLE_TIMEOUT_MS,deadline-performance.now()));
    } catch {
      title = "";
    }
    const latest = resolveActiveTab(this.session, this.session.context);
    if (latest.page !== page || latest.contextGeneration !== active.contextGeneration || page.isClosed?.()) return { url: "", title: "", tabId: null, contextGeneration: latest.contextGeneration, index: -1 };
    return { url: typeof page.url === "function" ? page.url() : "", title,
      index: latest.index, tabId: latest.tabId, contextGeneration: latest.contextGeneration };
  }

  async dispatch(method, args, execCtx) {
    if (!this.journalBegin) return this.#dispatchOperation(method, args, execCtx);
    this.#assertOperational(execCtx.signal);
    let finish;
    try { finish = this.journalBegin(method === STEPS_WAIT_METHOD ? "text" : method); } catch { /* best-effort journal */ }
    try {
      const result = await this.#dispatchOperation(method, args, execCtx);
      try { finish?.(execCtx.signal?.aborted ? "unknown" : "returned"); } catch {}
      return result;
    } catch (error) {
      try { finish?.(execCtx.signal?.aborted || error.code === ERROR_CODES.RUN_CODE_TIMEOUT ? "unknown" : "error"); } catch {}
      throw error;
    }
  }

  async #previewImage(entry, execCtx, { region, maxEdge = 512 }) {
    if (!Number.isInteger(maxEdge) || maxEdge < 1 || maxEdge > 1024) throw Error("Invalid maxEdge (1-1024)");
    if (region !== undefined && (!region ||
      ![region.x, region.y, region.width, region.height].every(Number.isSafeInteger) ||
      region.x < 0 || region.y < 0 || region.width < 1 || region.height < 1)) throw Error("Invalid image region");
    if (entry.sizeBytes > 8 * 1024 * 1024) throw Error("Image exceeds the 8 MiB preview limit");
    if (execCtx.reservedImages >= MAX_ATTACHED_IMAGES) throw Error("Maximum image attachments reached");
    if (this.previewActive) throw Error("Wait for the active image preview");
    this.previewActive = true;
    execCtx.reservedImages++;
    let isolated;
    const growth = this.#growthScope("preview");
    try {
      const context = await this.ensureContext();
      this.#assertOperational(execCtx.signal);
      // Never place the staged file in the website's DOM or run its scripts.
      const renderer = execCtx.previewRenderer;
      let page = renderer?.page;
      if (!page) {
        // Never the session's first page, so the startup reservation does not cover it.
        growth.reserve(Infinity);
        isolated = await context.browser().newContext({ offline: true, serviceWorkers: "block" });
        this.#assertOperational(execCtx.signal);
        if (renderer) renderer.context = isolated;
        page = await isolated.newPage();
        await page.setContent('<input type="file">');
        if (renderer) renderer.page = page;
      }
      await page.locator("input").setInputFiles(entry.remotePath);
      this.#assertOperational(execCtx.signal);
      const { width, height, data } = await page.evaluate(async ({ region, maxEdge }) => {
        const file = document.querySelector("input").files[0];
        const image = new Image();
        image.src = URL.createObjectURL(file);
        try { await image.decode(); } finally { URL.revokeObjectURL(image.src); }
        const { x, y, width, height } = region ?? { x: 0, y: 0, width: image.naturalWidth, height: image.naturalHeight };
        if (x + width > image.naturalWidth || y + height > image.naturalHeight) throw Error("Invalid image region");
        let scale = Math.min(1, maxEdge / Math.max(width, height));
        const canvas = document.createElement("canvas");
        for (;;) {
          canvas.width = Math.max(1, Math.round(width * scale));
          canvas.height = Math.max(1, Math.round(height * scale));
          const ctx = canvas.getContext("2d");
          ctx.fillStyle = "white";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(image, x, y, width, height, 0, 0, canvas.width, canvas.height);
          const data = canvas.toDataURL("image/jpeg", 0.65).split(",")[1];
          if (data.length <= 174760) return { width: canvas.width, height: canvas.height, data };
          scale *= 0.75;
        }
      }, { region, maxEdge });
      this.#assertOperational(execCtx.signal);
      const bytes = Buffer.byteLength(data, "base64");
      if (!bytes || bytes > 128 * 1024) throw Error("Thumbnail exceeds the preview budget");
      const index = execCtx.attachedImages.length;
      execCtx.attachedImages.push({ type: "image", mimeType: "image/jpeg", data });
      growth.settle(true);
      return { kind: "image", name: entry.name, sizeBytes: entry.sizeBytes, index, width, height, bytes };
    } catch (err) {
      execCtx.reservedImages--;
      throw err;
    } finally {
      growth.settle(false); // no-op once the preview succeeded
      if (isolated && isolated !== execCtx.previewRenderer?.context) await isolated.close().catch(() => {});
      this.previewActive = false;
    }
  }

  // CONTRACT: compares like text() then trim(), never sends input, and reads one tab only: the clicked one, else the active one.
  // INVARIANT: the window is 300ms plus the first five re-reads, so variable reads neither shrink it nor extend it forever.
  async #waitForStepText([target, expected, clicked], execCtx) {
    const { signal } = execCtx;
    const { context, page, pages } = (clicked && execCtx.clickedTab) ||
      await this.#raceAbort(this.ensurePage({ method: "text", signal }), signal);
    const read = async () => {
      this.#assertOperational(signal);
      if (page.isClosed?.()) throw tabGone();
      const text = await this.#dispatchWithCandidates("text", [target], execCtx, { context, page, pages, signal })
        .catch((err) => { throw page.isClosed?.() ? tabGone() : err; });
      this.#assertOperational(signal);
      return text.trim();
    };
    let text = await read();
    const start = performance.now();
    let windowMs = STEP_WAIT_MS;
    let rereads = 0;
    for (let delay = STEP_POLL_MIN_MS; text !== expected && performance.now() - start < windowMs;
      delay = Math.min(delay * 2, STEP_POLL_MAX_MS)) {
      await this.#raceAbort(new Promise((resolve) => setTimeout(resolve, delay)), signal);
      const readStart = performance.now();
      text = await read();
      if (rereads++ < STEP_WAIT_READS) windowMs += performance.now() - readStart;
    }
    return { matched: text === expected, text: text.slice(0, 120) };
  }

  async #dispatchOperation(method, args, execCtx) {
    this.#assertOperational(execCtx.signal);
    if (method === "screenshot") validateScreenshotOptions(asObj(args[0]));
    const shownMethod = method === STEPS_WAIT_METHOD ? "text" : method;
    const detail = formatSafeActionDetail(shownMethod, args);
    const action = {
      name: sanitizeLabel(shownMethod, 64),
      ...(detail ? { detail } : {}),
      at: new Date().toISOString(),
    };
    this.session.lastAction = action;
    this.recordAction?.({ kind: "agent", ...action });
    this.session.activeStream?.notifyAgentAction?.(action);
    if (method === STEPS_WAIT_METHOD) return this.#waitForStepText(args, execCtx);

    // Short-circuit metadata-only calls BEFORE ensurePage() so they never eagerly spawn Chromium.
    if (method === "previewFile" || method === "exportFile") {
      const entry = this.savedDownloads.find(item => item.name === args[0]);
      if (!entry) throw Error("Unknown session download. Check browser.downloads()");
      if (method === "exportFile") {
        if (!execCtx.exports) throw Error("Explicit export requires remoteOnly: true");
        if (execCtx.exports.size >= 8) throw Error("Maximum eight exports per call");
        execCtx.exports.set(entry.name, entry);
        return entry;
      }
      const preview = await this.files.readPreview(this.session.id, entry.name, asObj(args[1]), execCtx.signal);
      this.#assertOperational(execCtx.signal);
      return preview.kind === "image" ? this.#previewImage(entry, execCtx, asObj(args[1])) : preview;
    }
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

      const extraCtxOpts = {};
      for (const k of [
        "storageState",
        "device",
        "viewport",
        "userAgent",
        "isMobile",
        "hasTouch",
        "deviceScaleFactor",
        "colorScheme",
        "geolocation",
        "permissions",
      ]) {
        if (Object.prototype.hasOwnProperty.call(opts, k)) {
          extraCtxOpts[k] = opts[k];
        }
      }

      if (!this.session.context && !this.session.contextPromise) {
        if (this.resetContextFn) {
          return await this.resetContextFn({
            timezoneId: nextTz,
            locale: nextLoc,
            ...extraCtxOpts,
          });
        }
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
        ...extraCtxOpts,
        // The host calls this only once it has admitted the reset, so a refused one keeps the trace.
        flushDownloads: async () => {
          if (this.tracingActive && this.session.context?.tracing) {
            await this.session.context.tracing.stop().catch(() => {});
            this.tracingActive = false;
          }
          await this.flushDownloads();
        },
        onContextReplaced: () => this.#resetStateForNewContext(),
        ensureInitialPage: () => this.ensurePage({ growth: GROWTH_COVERED }),
      });
    }

    const growth = NAVIGATION_METHODS.has(method) ? this.#growthScope("navigation") : null;
    try {
      const result = await this.#dispatchInTab(method, args, execCtx, growth);
      growth?.settle(!result?.timedOut);
      return result;
    } finally {
      growth?.settle(false); // no-op once settled
    }
  }

  async #dispatchInTab(method, args, execCtx, growth) {
    const { context, page, pages } = await this.#raceAbort(
      // openLink reads the page before it loads anything, so an implicit page is billed as a tab.
      this.ensurePage({ method, tabArg: args[0], signal: execCtx.signal, growth: method === "openLink" ? null : growth }),
      execCtx.signal
    );
    this.#assertOperational(execCtx.signal);
    if (method === "click") execCtx.clickedTab = { context, page, pages };
    const signal = execCtx.signal;
    const stopPageLoad = () => {
      if(page.evaluate)observeRawOperation(page.evaluate(()=>window.stop()),signal).catch(()=>{});
    };

    const observeMode = observeModeOf(method, args);
    if (!observeMode) {
      return this.#dispatchWithCandidates(method, args, execCtx, { context, page, pages, signal, stopPageLoad, growth });
    }
    const before = await this.#raceAbort(this.#observeBefore(method, context, page, pages, observeMode, signal), signal);
    try {
      const result = await this.#dispatchWithCandidates(method, args, execCtx, { context, page, pages, signal, stopPageLoad, growth });
      const observed = await this.#raceAbort(this.#observeAfter(context, page, before, observeMode, signal), signal);
      this.#assertOperational(signal);
      return { ...observed, ...result };
    } finally {
      before.watch.dispose();
    }
  }

  async #dispatchWithCandidates(method, args, execCtx, pageCtx) {
    const action = INPUT_ACTIONS.has(method) && execCtx.actions
      ? { label: `${method} ${method === "press" ? "" : summarizeTargetForHud(args[0])}`.trim(), state: "waiting" }
      : null;
    if (action) execCtx.actions.push(action);
    let sent = false;
    const report = (state) => {
      if (state === "sent") sent = true;
      if (action) action.state = state;
    };
    const settle = await this.#beginLiveHooks(method, args, execCtx, pageCtx);
    try {
      this.#assertOperational(pageCtx.signal); // the hooks awaited: never send input after an abort
      const result = await this.#raceAbort(this.#dispatchOnPage(method, args, execCtx, { ...pageCtx, report }), pageCtx.signal);
      report("done");
      await settle(result?.timedOut ? "unknown" : "done", result);
      return result;
    } catch (err) {
      if (pageCtx.signal?.aborted) void settle("unknown");
      else {
        const mayHaveRun = !inputRejected(method, err) &&
          (sent || isLocatorTimeout(err) || err?.code === ERROR_CODES.RUN_CODE_TIMEOUT);
        await settle(mayHaveRun ? "unknown" : "error");
      }
      if (action?.state === "sent" && !pageCtx.signal?.aborted && inputRejected(method, err)) report("waiting");
      hideTypedText(err, method, args);
      if (/strict mode violation/i.test(String(err?.message))) {
        throw await this.#withMatches(err, method, args, pageCtx.page, pageCtx.signal);
      }
      throw await this.#withCandidates(err, method, args, pageCtx.page, pageCtx.signal);
    }
  }

  // Live View: which model is on this tab, and what it did there. Never changes what the call returns.
  async #beginLiveHooks(method, args, execCtx, { context, page }) {
    let identity, finishModel, finishJournal;
    try {
      identity = tabIdentity(this.session, context, page);
      finishModel = UNTABBED_METHODS.has(method) ? null : beginTabModel(this.session, identity, execCtx.modelId);
      finishJournal = await beginSdkAction({
        journal: this.session.liveJournal, identity, method, args, page,
        locate: (target) => resolveTargetLocator(page, target),
      });
    } catch {
      return async () => { finishModel?.(); };
    }
    return async (outcome, result) => {
      // A tab the call opened or switched to is the one this model is now operating.
      if ((method === "newTab" || method === "switchTab") && result?.tabId) {
        beginTabModel(this.session, result, execCtx.modelId)();
      }
      finishModel?.();
      await finishJournal(outcome, result);
    };
  }

  // The call stays refused, because picking one match silently could be wrong, but the agent sees what it matched.
  async #withMatches(err, method, args, page, signal) {
    if (signal?.aborted || this.session.takeover?.active) return err;
    const [index, option] = TARGET_OPTION[method] ?? [];
    const opts = asObj(args[index]);
    const targets = option ? [option === "selector" ? opts.selector || opts.css : opts[option]] : method === "dragAndDrop" ? args.slice(0, 2) : [args[TARGET_ARG_INDEX[method] ?? 0]];
    const attrName = method === "attr" ? String(args[1] || "") : "";
    for (const target of targets) {
      let probe;
      try {
        probe = resolveTargetLocator(page, target).evaluateAll((els, { attrName, max }) => ({
          total: els.length,
          values: els.slice(0, max).map((el) => {
            // Never list what someone typed into a field.
            const field = el.matches("input,textarea,select") || el.isContentEditable;
            const text = attrName && !(field && attrName.toLowerCase() === "value")
              ? el.getAttribute(attrName)
              : (field ? "" : el.innerText) || el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.title || el.alt || el.name || el.id;
            const hidden = el.checkVisibility({ visibilityProperty: true }) ? "" : " (hidden)";
            return `${hidden}: ${String(text || `<${el.localName}>`).replace(/\s+/g, " ").trim().slice(0, 80)}`;
          }),
        }), { attrName, max: MAX_LISTED_MATCHES });
      } catch {
        continue;
      }
      const matches = await withinMs(probe, CANDIDATE_PROBE_MS, null);
      if (!(matches?.total > 1) && target.frame) {
        const selector = frameSelector(target.frame);
        const frames = await withinMs(page.locator(selector).count(), CANDIDATE_PROBE_MS, 0);
        if (frames > 1) {
          return new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.TOOL_EXECUTION_FAILED,
            message: `frame ${sanitizeLabel(selector, 64)} matches ${frames} iframes but ${method}() needs one.`,
            remediation: `Pick one in the frame selector, e.g. frame: ${JSON.stringify(`${selector} >> nth=0`)}.`,
            httpStatus: 400,
          });
        }
      }
      if (!(matches?.total > 1)) continue;
      const list = matches.values.map((value, nth) => `nth ${nth}${value}`).join("; ");
      const more = matches.total > matches.values.length ? `; +${matches.total - matches.values.length} more` : "";
      const pick = typeof target === "string"
        ? `Pass one, e.g. { selector: ${JSON.stringify(target)}, nth: 0 }`
        : "Add nth to the target, e.g. nth: 0";
      const all = method === "text" ? "; browser.allTexts(target) returns every text" : method === "attr" ? "; browser.allAttrs(target, name) returns every value" : "";
      return new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.TOOL_EXECUTION_FAILED,
        message: `${summarizeTargetForHud(target) || "Target"} matches multiple elements (${matches.total}) but ${method}() needs one. ${list}${more}`,
        remediation: `${pick}, or use a narrower target${all}.`,
        httpStatus: 400,
      });
    }
    return err;
  }

  // Listens from before the action so navigations and popups that start after it returns are still seen.
  #watchActivity(context, page) {
    const mainFrame = typeof page.mainFrame === "function" ? page.mainFrame() : null;
    const watch = { navigating: false, newPages: [] };
    let markActivity;
    let markSettled;
    watch.activity = new Promise((resolve) => {
      markActivity = resolve;
    });
    watch.settled = new Promise((resolve) => {
      markSettled = resolve;
    });
    let navRequest = null;
    const onRequest = (req) => {
      if (req.isNavigationRequest?.() && req.frame?.() === mainFrame) {
        navRequest = req;
        watch.navigating = true;
        markActivity();
      }
    };
    const onRequestEnd = (req) => {
      if (req === navRequest) markSettled();
    };
    const onFrameNavigated = (frame) => {
      if (frame !== mainFrame) return;
      watch.navigating = true;
      markActivity();
      markSettled();
    };
    const onPage = (newPage) => {
      watch.newPages.push(newPage);
      markActivity();
    };
    page.on?.("request", onRequest);
    page.on?.("requestfinished", onRequestEnd);
    page.on?.("requestfailed", onRequestEnd);
    page.on?.("framenavigated", onFrameNavigated);
    context.on?.("page", onPage);
    watch.dispose = () => {
      page.off?.("request", onRequest);
      page.off?.("requestfinished", onRequestEnd);
      page.off?.("requestfailed", onRequestEnd);
      page.off?.("framenavigated", onFrameNavigated);
      context.off?.("page", onPage);
    };
    return watch;
  }

  #viewportOf(page) {
    return (typeof page.viewportSize === "function" && page.viewportSize()) || DEFAULT_VIEWPORT;
  }

  async #ariaEntries(root, { boxes = false, depth = 0, signal = null, timeout = DEFAULT_ACTION_TIMEOUT_MS, flags = true } = {}) {
    const tree = await root.ariaSnapshotJSON({
      mode: "ai",
      timeout,
      ...(boxes ? { boxes: true } : {}),
      ...(depth ? { depth } : {}),
      ...(signal ? { signal } : {}),
    });
    const entries = flattenAriaTree(tree);
    // ARIA snapshots omit native readonly. Resolve by ref, never by label or DOM order.
    if (flags && typeof root.page === "function" && timeout > CANDIDATE_PROBE_MS) {
      const controls = entries.filter(e => ["textbox", "searchbox", "combobox", "spinbutton"].includes(e.role)
        && !e.flags.includes("disabled")).slice(0, 32);
      await Promise.all(controls.map(async entry => {
        const flags = await root.page().locator("aria-ref=" + entry.ref).evaluate(el => {
          const result = [];
          const readonly = el.readOnly || el.getAttribute("aria-readonly") === "true";
          if (el.required) result.push("required");
          if (readonly) result.push("readonly");
          else if (!el.matches(":disabled") && (el.matches("input, textarea") || el.isContentEditable)) result.push("editable");
          return result;
        }, undefined, { timeout: 300 }).catch(() => []);
        for (const flag of flags) if (!entry.flags.includes(flag)) entry.flags.push(flag);
      }));
    }
    return entries;
  }

  #pageLinks(root, { wholeDocument = false } = {}) {
    return root.evaluate((target, { maxLinks, maxUrl, wholeDocument }) => {
      const el = wholeDocument ? target.ownerDocument.body : target;
      const clean = (s, max) => String(s || "").replace(/\s+/g, " ").trim().slice(0, max);
      const links = [];
      let section = "";
      for (const node of el.querySelectorAll("a[href],h1,h2,h3,h4,h5,h6,[role=heading]")) {
        if (links.length >= maxLinks) break;
        if (!node.checkVisibility({ visibilityProperty: true })) continue;
        if (!node.matches("a")) {
          section = clean(node.innerText, 60);
          continue;
        }
        const text = clean(node.innerText || node.getAttribute("aria-label") || node.title || node.querySelector("img[alt]")?.alt, 120);
        if (text && /^https?:$/.test(node.protocol) && node.href.length <= maxUrl) links.push({ text, url: node.href, section });
      }
      return links;
    }, { maxLinks: MAX_SNAPSHOT_ITEMS, maxUrl: MAX_LINK_URL_CHARS, wholeDocument }, { timeout: DEFAULT_ACTION_TIMEOUT_MS });
  }

  async #snapshotElements(page, root, opts, depth, signal) {
    const entries = await this.#ariaEntries(root, { boxes: Boolean(opts.viewport), depth, signal });
    if (!opts.selector && !opts.css && !depth) {
      this.lastElementStates.set(page, { url: page.url(), map: elementStateMap(entries) });
    }
    return formatElements(entries, {
      viewport: opts.viewport ? this.#viewportOf(page) : null,
      collapse: opts.collapse !== false,
      maxItems: clampNumber(opts.maxItems, 1, MAX_SNAPSHOT_ITEMS, DEFAULT_MAX_ITEMS),
    });
  }

  async #snapshotDiff(page, signal) {
    const entries = await this.#ariaEntries(page.locator("body").first(), { boxes: true, signal });
    const current = { url: page.url(), map: elementStateMap(entries) };
    const previous = this.lastElementStates.get(page);
    this.lastElementStates.set(page, current);
    if (!previous || previous.url !== current.url) {
      const header = previous
        ? `# page changed to ${maskSensitiveUrl(current.url)}; interactive elements in view:`
        : "# no previous snapshot for this tab; interactive elements in view:";
      return `${header}\n${formatElements(entries, { viewport: this.#viewportOf(page) })}`;
    }
    const diff = diffElementStates(previous.map, current.map);
    if (diff.lines.length === 0) return "# no changes since the last snapshot";
    return `# diff: +${diff.added} ~${diff.changed} -${diff.removed}\n${diff.lines.join("\n")}`;
  }

  async #observeBefore(method, context, page, pages, mode, signal) {
    const states =
      mode === "diff" && method !== "goto"
        ? elementStateMap(await this.#ariaEntries(page.locator("body").first(), { signal }))
        : null;
    return {
      url: page.url(),
      pages: new Set(pages),
      dialogCount: (this.pageDialogLogs.get(page) || []).length,
      states,
      watch: this.#watchActivity(context, page),
    };
  }

  async #settleAfterAction(page, before) {
    const { watch } = before;
    const twoFrames = page.evaluate(
      () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))
    );
    await withinMs(twoFrames, OBSERVE_SETTLE_MS, false);
    if (!watch.navigating && watch.newPages.length === 0) {
      await withinMs(watch.activity, OBSERVE_GRACE_MS, false);
    }
    if (watch.navigating || page.url() !== before.url) {
      await withinMs(watch.settled, OBSERVE_NAV_SETTLE_MS, false);
      await withinMs(page.waitForLoadState("domcontentloaded", { timeout: OBSERVE_NAV_SETTLE_MS }), OBSERVE_NAV_SETTLE_MS, null);
    }
  }

  async #newTabSince(context, before) {
    const openPages = this.#openPages(context);
    const fresh = [...before.watch.newPages, ...openPages].find((p) => !before.pages.has(p) && openPages.includes(p));
    if (!fresh) return null;
    await withinMs(fresh.waitForLoadState?.("domcontentloaded", { timeout: OBSERVE_NAV_SETTLE_MS }), OBSERVE_NAV_SETTLE_MS, null);
    return { index: this.#openPages(context).indexOf(fresh), ...tabIdentity(this.session, context, fresh), url: fresh.url() };
  }

  async #observeAfter(context, page, before, mode, signal) {
    await this.#settleAfterAction(page, before);
    const url = page.url();
    const out = { url, title: await this.#titleWithin(page, CHALLENGE_TITLE_TIMEOUT_MS), navigated: url !== before.url };
    const newTab = await this.#newTabSince(context, before);
    if (newTab) out.newTab = newTab;
    const dialogs = this.pageDialogLogs.get(page) || [];
    if (dialogs.length > before.dialogCount) {
      const last = dialogs[dialogs.length - 1];
      out.dialog = { type: last.type, message: last.message, action: last.action };
    }
    if (mode === true) return out;

    const entries = await this.#ariaEntries(page.locator("body").first(), { boxes: true, signal });
    const states = elementStateMap(entries);
    this.lastElementStates.set(page, { url, map: states });
    if (mode === "interactive" || out.navigated || !before.states) {
      const elements = formatElements(entries, { viewport: this.#viewportOf(page), maxItems: OBSERVE_MAX_ITEMS });
      out.elements = truncateWithHint(elements, OBSERVE_MAX_CHARS);
      return out;
    }
    const diff = diffElementStates(before.states, states);
    out.changes = diff.lines.length ? truncateWithHint(diff.lines.join("\n"), OBSERVE_MAX_CHARS) : "(no changes)";
    return out;
  }

  async #withCandidates(err, method, args, page, signal) {
    const target = args[TARGET_ARG_INDEX[method]];
    if (!target || err instanceof StructuredError || signal?.aborted || this.session.takeover?.active) return err;
    if (!isLocatorTimeout(err)) return err;
    if (method === "waitFor" && WAIT_FOR_ABSENCE_STATES.has(asObj(args[1]).state)) return err;
    let matched = -1;
    try {
      matched = await withinMs(resolveTargetLocator(page, target).count(), CANDIDATE_PROBE_MS, -1);
    } catch {
      return err;
    }
    const probe = this.#ariaEntries(page.locator("body").first(), { signal, timeout: CANDIDATE_PROBE_MS });
    const outside = /element is outside (?:of )?the viewport/i.test(err.message);
    const candidates = rankCandidates(await withinMs(probe, CANDIDATE_PROBE_MS, []), target).map((entry) => {
      const line = describeEntry(entry);
      if (!outside) return line;
      // Only include landmark roles. Ancestor names may contain user data.
      const landmark = entry.path.split(" > ").map((part) => part.split(" ")[0])
        .findLast((role) => ["main", "navigation", "form", "dialog", "complementary"].includes(role));
      return landmark ? `${line} [${landmark}]` : line;
    });
    const desc = summarizeTargetForHud(target) || "target";
    if (matched === 0 && target.ref) {
      return new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.TOOL_EXECUTION_FAILED, httpStatus: 400,
        message: "Stale or missing ref. Refresh the snapshot and confirm the intended target before retrying.",
        remediation: "Use browser.find() or browser.snapshot({ interactive: true }); do not reuse the old ref.",
      });
    }
    const reason = playwrightReason(err.message);
    const summary =
      matched === 0
        ? `Target not found: ${desc} (no element matched). ${reason}`
        : matched > 0
          ? `Target matched ${matched} element(s) but was not actionable (hidden, covered, disabled or detached): ${desc}. ${reason}`
          : reason;
    const message = candidates.length ? `${summary}\nCandidates (retry with { ref }): ${candidates.join("; ")}` : summary;
    return new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message,
      remediation: outside
        ? "The target is outside the viewport. Check the intended region with browser.find(), then retry its unique ref or scope the target with within. Open a collapsed menu before clicking its items."
        : matched > 0
          ? "The element exists but is not actionable: wait until it is enabled or visible, scroll it into view, close overlays, or target one element with { nth } or { ref }."
          : 'Retry with { ref: "eN" } from Candidates, or call browser.find(text) / browser.snapshot({ interactive: true, viewport: true }). Pass { missTimeout } for elements that may be absent.',
      httpStatus: 400,
    });
  }

  #inputSessions = new WeakMap();

  async #tryTextInsert(context, page, loc, target, value, signal, timeout, report) {
    // Frame locators, refs, rich controls and replacements keep Playwright semantics.
    if (typeof target !== "string" || !/^#[A-Za-z_][\w-]*$/.test(target) || !value ||
        /[\r\n]/.test(value) || !context.newCDPSession || !loc.evaluate) return false;
    let cdp = this.#inputSessions.get(page);
    if (!cdp) {
      cdp = await context.newCDPSession(page).catch(() => null);
      if (!cdp) return false;
      this.#inputSessions.set(page, cdp);
      cdp.once("close", () => this.#inputSessions.delete(page));
    }
    this.#assertOperational(signal);
    const status = await loc.evaluate(el => {
      if (el.ownerDocument.defaultView !== window.top || el.getRootNode() !== document ||
          !el.matches("input,textarea") || !["text", "search", "textarea"].includes(el.type) ||
          el.value || el.matches(":disabled,:read-only") || el.closest("[inert]") ||
          el.hasAttribute("autocomplete") || el.hasAttribute("maxlength")) return "native";
      el.scrollIntoView({ block: "nearest", behavior: "instant" });
      const b = el.getBoundingClientRect();
      if (document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2) !== el) return "covered";
      el.focus();
      return el.isConnected && document.activeElement === el && !el.value ? "ready" : "lost";
    }, undefined, { timeout });
    if (status === "native") return false;
    if (status === "covered") throw new Error("Input covered by an overlay. Inspect the page before filling.");
    if (status !== "ready") throw new Error("Input lost focus or changed before insertion. Refresh the form.");
    this.#assertOperational(signal);
    // Never replay an insert after dispatch, even if the transport fails.
    report("sent");
    await this.#raceAbort(cdp.send("Input.insertText", { text: value }), signal);
    return true;
  }

  async #guardModal(loc, signal, timeout) {
    if (typeof loc.evaluate !== "function") return;
    const blocked = await this.#raceAbort(loc.evaluate(el => {
      const selector = "dialog:modal, [role=dialog][aria-modal=true], [role=alertdialog][aria-modal=true]";
      const modals = Array.from(el.ownerDocument.querySelectorAll(selector)).filter(node => {
        const style = getComputedStyle(node);
        if (!node.getClientRects().length || style.visibility !== "visible" ||
            node.closest('[inert], [aria-hidden="true"]')) return false;
        // Closed fixed drawers may still have a layout box just beyond the viewport.
        // Native modal dialogs keep the document inert regardless of geometry.
        if (style.position !== "fixed" || node.matches("dialog:modal")) return true;
        const rect = node.getBoundingClientRect();
        return rect.right > 0 && rect.bottom > 0 && rect.left < innerWidth && rect.top < innerHeight;
      });
      const active = modals.filter(modal => !modals.some(other => other !== modal && modal.contains(other)));
      return active.length > 0 && !active.some(modal => modal.contains(el));
    }, undefined, { timeout }), signal);
    this.#assertOperational(signal);
    if (blocked) throw new Error("Blocked by a modal. Inspect the dialog and resolve it before retrying the target.");
  }

  // report("sent") goes right before each call that sends input, so a failure can tell "never sent" from "may have run".
  async #dispatchOnPage(method, args, execCtx, { context, page, pages, signal, stopPageLoad, growth, report = () => {} }) {
    switch (method) {
      case "goto": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        const urlBefore = page.url();
        const deadline=Math.min(execCtx.deadline??Infinity,performance.now()+timeout);
        growth?.reserve(pages.length);
        const nav = page.goto(String(args[0]), { waitUntil: opts.waitUntil || "domcontentloaded", timeout });
        const resp = await this.#navigateOrChallenge(page, nav, { signal, stopPageLoad, urlBefore, deadline });
        if (resp?.timedOut) return { ...resp, status: null };
        const title=await this.#titleWithin(page,Math.min(CHALLENGE_TITLE_TIMEOUT_MS,deadline-performance.now()));
        this.#assertOperational(signal);
        const budget=deadline-performance.now();
        const challenge=budget>0?await withinMs(this.#readChallenge(page,title,resp),budget,null):null;
        return { url: page.url(), status: resp ? resp.status() : null, title, ...(challenge ? { challenge } : {}) };
      }
      case "reload": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        const deadline=Math.min(execCtx.deadline??Infinity,performance.now()+timeout);
        growth?.reserve(pages.length);
        const nav = page.reload({ waitUntil: opts.waitUntil || "domcontentloaded", timeout });
        const resp = await this.#navigateOrChallenge(page, nav, { signal, stopPageLoad, deadline });
        if (resp?.timedOut) return resp;
        const title=await this.#titleWithin(page,Math.min(CHALLENGE_TITLE_TIMEOUT_MS,deadline-performance.now()));
        this.#assertOperational(signal);
        const budget=deadline-performance.now();
        const challenge=budget>0?await withinMs(this.#readChallenge(page,title,resp),budget,null):null;
        return { url: page.url(), title, ...(challenge ? { challenge } : {}) };
      }
      case "detectChallenge":
        return this.#readChallenge(page, await this.#titleWithin(page, CHALLENGE_TITLE_TIMEOUT_MS));
      case "fingerprint": {
        let timer = null;
        const pending = Promise.resolve().then(() => page.evaluate(collectFingerprintFacts));
        try {
          const facts = await Promise.race([
            pending,
            new Promise((_, reject) => {
              timer = setTimeout(
                () => reject(new Error(`fingerprint: page did not respond within ${FINGERPRINT_TIMEOUT_MS}ms`)),
                FINGERPRINT_TIMEOUT_MS
              );
              timer.unref?.();
            }),
          ]);
          return analyzeFingerprint(facts);
        } finally {
          clearTimeout(timer);
          pending.catch(() => {});
        }
      }
      case "back": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        const waitUntil = VALID_WAIT_UNTIL.has(opts.waitUntil) ? opts.waitUntil : "domcontentloaded";
        growth?.reserve(pages.length);
        await this.#raceAbort(page.goBack({ waitUntil, timeout }), signal, stopPageLoad);
        return { url: page.url() };
      }
      case "forward": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_NAV_TIMEOUT_MS);
        const waitUntil = VALID_WAIT_UNTIL.has(opts.waitUntil) ? opts.waitUntil : "domcontentloaded";
        growth?.reserve(pages.length);
        await this.#raceAbort(page.goForward({ waitUntil, timeout }), signal, stopPageLoad);
        return { url: page.url() };
      }
      case "url":
        return page.url();
      case "title":
        return this.#titleWithin(page,Math.min(CHALLENGE_TITLE_TIMEOUT_MS,(execCtx.deadline??Infinity)-performance.now()),true);
      case "setViewport": {
        const { width, height } = parseViewportArgs(args);
        await page.setViewportSize({ width, height });
        return { width, height };
      }
      case "snapshot": {
        const opts = asObj(args[0]);
        const maxChars = clampNumber(opts.maxChars, 500, 128_000, DEFAULT_TEXT_CAP);
        const depth = clampNumber(opts.depth, 0, 100, 0);
        if (opts.diff) {
          return truncateWithHint(await this.#snapshotDiff(page, signal), maxChars);
        }
        const loc = scopeLocator(page, opts);
        if (opts.interactive || opts.viewport) {
          return truncateWithHint(await this.#snapshotElements(page, loc, opts, depth, signal), maxChars);
        }
        const depthOpt = depth ? { depth } : {};
        let snap;
        try {
          snap = await loc.ariaSnapshot({ mode: "ai", timeout: DEFAULT_ACTION_TIMEOUT_MS, ...depthOpt });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!/unknown.*mode|unexpected.*mode|invalid.*mode/i.test(msg)) {
            throw err;
          }
          snap = await loc.ariaSnapshot({ timeout: DEFAULT_ACTION_TIMEOUT_MS, ...depthOpt });
        }
        return truncateWithHint(snap, maxChars);
      }
      case "find": {
        const query = args[0];
        const isQuery = (typeof query === "string" && query !== "") || query instanceof RegExp || isSerializedRegExp(query);
        if (!isQuery) {
          throw new TypeError("find(query) requires a non-empty string or RegExp");
        }
        const opts = asObj(args[1]);
        const root = scopeLocator(page, opts);
        return findElements(await this.#ariaEntries(root, { signal, flags: false }), revivePattern(query), {
          role: typeof opts.role === "string" ? opts.role : "",
          maxResults: opts.maxResults,
          offset: opts.offset,
          preferExact: opts.preferExact === true,
        });
      }
      case "read": {
        const opts = asObj(args[0]);
        const root = scopeLocator(page, opts);
        const heading = String(opts.heading ?? "").trim();
        const batch = Array.isArray(opts.query);
        const queries = readQueries(opts.query);
        const offset = !batch && Number.isSafeInteger(opts.offset) && opts.offset > 0 ? opts.offset : 0;
        const maxChars = Math.trunc(clampNumber(opts.maxChars, 100, 16000, batch ? 400 : 1200));
        // Slice in the renderer so a long manual never crosses the RPC boundary in full.
        const result = await root.evaluate((el, { heading, queries, batch, offset, maxChars }) => {
          const headings = [...el.querySelectorAll("h1,h2,h3,h4,h5,h6,[role=heading]")]
            .filter(h => h.getClientRects().length && !h.closest('nav,[role=navigation]'));
          const labels = () => headings.slice(0, 12).map(h => h.innerText.trim().slice(0, 80)).filter(Boolean);
          const miss = () => ({ found: false, text: "", nextOffset: null, source: "none", headings: labels() });
          let source = "page";
          let text;
          if (heading) {
            const key = heading.toLowerCase();
            const names = headings.map(h => h.innerText.slice(0, 300).trim().toLowerCase());
            // A trailing # or ¶ is usually a permalink, but "C#" is a name: try the full heading first.
            const matches = [name => name === key, name => name.replace(/[\s¶#]{1,3}$/u, "") === key, name => name.includes(key)];
            const title = headings[matches.map(match => names.findIndex(match)).find(at => at >= 0) ?? -1];
            if (title) {
              const level = h => Number(h.getAttribute("aria-level") || h.tagName[1]) || 2;
              const end = headings.slice(headings.indexOf(title) + 1).find(h => level(h) <= level(title));
              const range = document.createRange();
              range.selectNodeContents(el);
              range.setStartBefore(title);
              if (end) range.setEndBefore(end);
              const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
              walker.currentNode = title;
              const chunks = [];
              let block;
              for (let node = walker.nextNode(); node && range.intersectsNode(node); node = walker.nextNode()) {
                const parent = node.parentElement;
                if (!parent.getClientRects().length || getComputedStyle(parent).visibility !== "visible") continue;
                const current = parent.closest("p,div,li,pre,tr,h1,h2,h3,h4,h5,h6");
                if (block !== current) chunks.push("\n");
                chunks.push(node.data);
                block = current;
              }
              text = chunks.join("").trim();
              source = "heading";
            } else if (!queries.length) return miss();
          }
          text ??= el.innerText;
          // Words may be split by line breaks or repeated spaces in code blocks.
          const passage = query => {
            const words = query.split(/\s+/).map(word => word.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&"));
            const at = text.search(new RegExp(words.join("\\s+"), "iu"));
            return at < 0 ? null : text.slice(Math.max(0, at - Math.floor(maxChars / 4)));
          };
          if (batch) {
            const passages = queries.map(query => {
              const part = passage(query);
              return { query, found: part !== null, text: (part ?? "").slice(0, maxChars) };
            });
            const found = passages.every(p => p.found);
            return { found, source, passages, ...(found ? {} : { headings: labels() }) };
          }
          if (queries.length) {
            text = passage(queries[0]);
            if (text === null) return miss();
            if (source === "page") source = "query";
          }
          if (offset >= text.length) return miss();
          const end = offset + maxChars;
          return { found: true, source, text: text.slice(offset, end), nextOffset: end < text.length ? end : null };
        }, { heading, queries, batch, offset, maxChars }, { timeout: DEFAULT_ACTION_TIMEOUT_MS });
        if (result.found) return result;
        const missing = result.passages ? result.passages.filter((p) => !p.found).map((p) => p.query) : [heading, ...queries];
        const links = rankLinks(await this.#pageLinks(root, { wholeDocument: true }).catch(() => []), missing.join(" "), { maxResults: 3 });
        return links.length ? { ...result, links } : result;
      }
      case "links": {
        const goal = args[0] ?? "";
        if (typeof goal !== "string") throw new TypeError("links(goal?) takes a string such as \"installation guide\"");
        const opts = asObj(args[1]);
        const root = scopeLocator(page, opts);
        return rankLinks(await this.#pageLinks(root), goal, { maxResults: opts.maxResults });
      }
      case "openLink": {
        const goal = typeof args[0] === "string" ? args[0].trim() : "";
        if (!goal) throw new TypeError("openLink(goal) requires a non-empty string");
        const opts = asObj(args[1]);
        const root = scopeLocator(page, opts);
        const ranked = scoreLinks(await this.#pageLinks(root), goal);
        const matches = ranked.filter((item) => item.covers).map((item) => item.link);
        const [link, ...others] = matches.filter((item) => !changesState(item, goal));
        if (!link) {
          const closest = (matches.length ? matches : ranked.map((item) => item.link)).slice(0, 5)
            .map(({ text, url }) => (url.length > 300 ? text : `${text} (${url})`)).join("; ");
          throw new Error(matches.length
            ? `${closest} looks state-changing; name that action in the goal to follow it`
            : `No link matches "${goal.slice(0, 80)}". ${closest ? `Closest: ${closest}` : "No related links on this page"}`);
        }
        this.#assertOperational(signal);
        const nav = await this.#dispatchOnPage("goto", [link.url, opts], execCtx, { context, page, pages, signal, stopPageLoad, growth });
        const alternatives = others.slice(0, 3).map(({ text, url }) => ({ text, url }));
        return { ...nav, link, ...(alternatives.length ? { alternatives } : {}) };
      }
      case "text": {
        const opts = asObj(args[1]);
        if (opts.pierce !== undefined && typeof opts.pierce !== "boolean") {
          throw new TypeError("text option pierce must be a boolean");
        }
        const maxChars = clampNumber(opts.maxChars, 100, 128_000, DEFAULT_TEXT_CAP);
        const loc = args[0] ? resolveTargetLocator(page, args[0]) : page.locator("body").first();
        const timeout = DEFAULT_ACTION_TIMEOUT_MS;
        const raw = opts.pierce
          ? await loc.evaluate(readOpenShadowText, maxChars, { timeout })
          : String((await loc.innerText({ timeout })) || "");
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
      case "allTexts": {
        const opts = asObj(args[1]);
        const maxItems = clampNumber(opts.maxItems, 1, 1000, 500);
        const maxChars = clampNumber(opts.maxChars, 100, 128_000, DEFAULT_TEXT_CAP);
        const loc = resolveTargetLocator(page, args[0]);
        const raw = await loc.allInnerTexts();
        const out = [];
        let total = 0;
        for (let i = 0; i < Math.min(raw.length, maxItems); i += 1) {
          const item = String(raw[i] ?? "");
          if (total + item.length > maxChars) {
            const rem = Math.max(0, maxChars - total);
            if (rem > 0) out.push(`${item.slice(0, rem)}... [truncated]`);
            break;
          }
          out.push(item);
          total += item.length;
        }
        return out;
      }
      case "allAttrs": {
        const attrName = String(args[1] || "").trim();
        if (!attrName) throw new TypeError("allAttrs requires a non-empty attribute name");
        const opts = asObj(args[2]);
        const maxItems = clampNumber(opts.maxItems, 1, 1000, 500);
        const loc = resolveTargetLocator(page, args[0]);
        const vals = await loc.evaluateAll(
          (els, arg) => els.slice(0, arg.maxItems).map((el) => el.getAttribute(arg.attrName)),
          { attrName, maxItems }
        );
        return vals;
      }
      case "boundingBox": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        return resolveTargetLocator(page, args[0]).boundingBox({ timeout });
      }
      case "count":
        return resolveTargetLocator(page, args[0]).count();
      case "isVisible":
        return resolveTargetLocator(page, args[0]).isVisible();
      case "isChecked": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        return resolveTargetLocator(page, args[0]).isChecked({ timeout });
      }
      case "isDisabled": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        return resolveTargetLocator(page, args[0]).isDisabled({ timeout });
      }
      case "isEditable": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        return resolveTargetLocator(page, args[0]).isEditable({ timeout });
      }
      case "screenshot": {
        const opts = asObj(args[0]);
        const attach = opts.attach !== false;
        const format = String(opts.format || "jpeg").trim().toLowerCase() === "png" ? "png" : "jpeg";
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        // Reserve image slot synchronously so concurrent Promise.all calls cannot bypass MAX_ATTACHED_IMAGES.
        if (attach) {
          if (execCtx.reservedImages >= MAX_ATTACHED_IMAGES) {
            throw new Error(`Maximum ${MAX_ATTACHED_IMAGES} screenshots per browser_execute call exceeded`);
          }
          execCtx.reservedImages += 1;
        }
        const shotOpts = {
          type: format,
          fullPage: Boolean(opts.fullPage),
          timeout,
        };
        if (format === "jpeg") {
          shotOpts.quality = clampNumber(opts.quality, 20, 95, 70);
        }
        if (Array.isArray(opts.mask) && opts.mask.length > 0) {
          shotOpts.mask = opts.mask.slice(0, 20).map((t) => resolveTargetLocator(page, t));
        }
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
            mimeType: format === "png" ? "image/png" : "image/jpeg",
          });
        }
        let savedDownload = null;
        if (opts.save) {
          if (buf.length > this.files.maxFileBytes) {
            throw new StructuredError({
              layer: LAYERS.SANDBOX,
              code: ERROR_CODES.FILE_TOO_LARGE,
              message: `Screenshot (${buf.length} bytes) exceeds maximum file size`,
              httpStatus: 413,
            });
          }
          const ext = format === "png" ? ".png" : ".jpg";
          const suggested =
            typeof opts.save === "string" && opts.save.trim()
              ? opts.save.trim()
              : `screenshot-${Date.now()}${ext}`;
          savedDownload = await this.files.commitDownload(this.session.id, suggested, (tmpPath) =>
            fsp.writeFile(tmpPath, buf, { mode: 0o600 })
          );
          this.#recordSavedDownload(savedDownload);
        }
        return {
          attached: attach,
          index,
          bytes: buf.length,
          format,
          ...(savedDownload ? { download: savedDownload } : {}),
        };
      }
      case "pdf": {
        const opts = asObj(args[0]);
        if (typeof page.pdf !== "function") {
          throw new Error("page.pdf() is not supported by this browser driver");
        }
        const pdfOpts = {
          printBackground: opts.printBackground !== false,
          landscape: Boolean(opts.landscape),
          preferCSSPageSize: Boolean(opts.preferCSSPageSize),
        };
        if (typeof opts.format === "string" && opts.format.trim()) pdfOpts.format = opts.format.trim();
        if (opts.width !== undefined && opts.width !== null) pdfOpts.width = opts.width;
        if (opts.height !== undefined && opts.height !== null) pdfOpts.height = opts.height;
        if (opts.scale !== undefined && opts.scale !== null) {
          const s = Number(opts.scale);
          if (!Number.isFinite(s) || s < 0.1 || s > 2) {
            throw new TypeError("pdf scale must be between 0.1 and 2");
          }
          pdfOpts.scale = s;
        }
        if (typeof opts.pageRanges === "string" && opts.pageRanges.trim()) {
          pdfOpts.pageRanges = opts.pageRanges.trim();
        }
        if (opts.margin && typeof opts.margin === "object" && !Array.isArray(opts.margin)) {
          const margin = {};
          for (const side of ["top", "right", "bottom", "left"]) {
            if (opts.margin[side] !== undefined && opts.margin[side] !== null) {
              margin[side] = opts.margin[side];
            }
          }
          if (Object.keys(margin).length > 0) pdfOpts.margin = margin;
        }
        const buf = await this.#raceAbort(page.pdf(pdfOpts), signal);
        this.#assertOperational(signal);
        if (buf.length > this.files.maxFileBytes) {
          throw new StructuredError({
            layer: LAYERS.SANDBOX,
            code: ERROR_CODES.FILE_TOO_LARGE,
            message: `PDF (${buf.length} bytes) exceeds maximum file size`,
            httpStatus: 413,
          });
        }
        const rawName = typeof opts.filename === "string" && opts.filename.trim() ? opts.filename.trim() : `page-${Date.now()}.pdf`;
        const filename = rawName.toLowerCase().endsWith(".pdf") ? rawName : `${rawName}.pdf`;
        const entry = await this.files.commitDownload(this.session.id, filename, (tmpPath) =>
          fsp.writeFile(tmpPath, buf, { mode: 0o600 })
        );
        this.#recordSavedDownload(entry);
        return { ...entry, format: pdfOpts.format || "Letter" };
      }
      case "startTracing": {
        const opts = asObj(args[0]);
        if (!context.tracing || typeof context.tracing.start !== "function") {
          throw new Error("Tracing is not supported by this browser context");
        }
        if (this.tracingActive) {
          throw new Error("Tracing is already active; call browser.stopTracing() first");
        }
        await context.tracing.start({
          screenshots: opts.screenshots !== false,
          snapshots: opts.snapshots !== false,
          sources: Boolean(opts.sources),
          ...(typeof opts.title === "string" && opts.title.trim() ? { title: opts.title.trim().slice(0, 128) } : {}),
        });
        this.tracingActive = true;
        return { ok: true, active: true };
      }
      case "stopTracing": {
        const opts = asObj(args[0]);
        if (!this.tracingActive || !context.tracing || typeof context.tracing.stop !== "function") {
          throw new Error("Tracing is not active; call browser.startTracing() first");
        }
        const rawName =
          typeof opts.filename === "string" && opts.filename.trim() ? opts.filename.trim() : `trace-${Date.now()}.zip`;
        const filename = rawName.toLowerCase().endsWith(".zip") ? rawName : `${rawName}.zip`;
        try {
          const entry = await this.files.commitDownload(this.session.id, filename, (tmpPath) =>
            context.tracing.stop({ path: tmpPath })
          );
          this.tracingActive = false;
          this.#recordSavedDownload(entry);
          return entry;
        } catch (err) {
          this.tracingActive = false;
          await context.tracing.stop().catch(() => {});
          throw err;
        }
      }
      case "click": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, opts.force ? "attached" : "visible", timeout, signal, missTimeoutOf(opts));
        await this.#guardModal(loc, signal, rem);
        const clickOpts = {
          button: opts.button || "left",
          clickCount: clampNumber(opts.clickCount, 1, 3, 1),
          force: Boolean(opts.force),
          timeout: Math.max(100, rem),
        };
        const modifiers = normalizeModifiers(opts.modifiers);
        if (modifiers) clickOpts.modifiers = modifiers;
        const position = normalizePosition(opts.position);
        if (position) clickOpts.position = position;
        if (opts.delay !== undefined && opts.delay !== null) {
          clickOpts.delay = clampNumber(opts.delay, 0, 2000, 0);
        }
        report("sent");
        await this.#raceAbort(loc.click(clickOpts), signal);
        return { ok: true };
      }
      case "dblclick": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, opts.force ? "attached" : "visible", timeout, signal, missTimeoutOf(opts));
        await this.#guardModal(loc, signal, rem);
        const dblOpts = {
          button: opts.button || "left",
          force: Boolean(opts.force),
          timeout: Math.max(100, rem),
        };
        const modifiers = normalizeModifiers(opts.modifiers);
        if (modifiers) dblOpts.modifiers = modifiers;
        const position = normalizePosition(opts.position);
        if (position) dblOpts.position = position;
        if (opts.delay !== undefined && opts.delay !== null) {
          dblOpts.delay = clampNumber(opts.delay, 0, 2000, 0);
        }
        report("sent");
        await this.#raceAbort(loc.dblclick(dblOpts), signal);
        return { ok: true };
      }
      case "fill": {
        const opts = asObj(args[2]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", timeout, signal, missTimeoutOf(opts));
        await this.#guardModal(loc, signal, rem);
        const value = String(args[1] ?? "");
        if (!(await this.#tryTextInsert(context, page, loc, args[0], value, signal, rem, report))) {
          this.#assertOperational(signal);
          report("sent");
          await this.#raceAbort(loc.fill(value, { timeout: rem }), signal);
        }
        report("done");
        this.#assertOperational(signal);
        if (typeof loc.evaluate === "function") {
          const matched = await this.#raceAbort(loc.evaluate((el, expected) => {
            if (!el.matches('textarea,input:is([type=text],[type=search],[type=email],[type=tel],[type=url],:not([type]))')) return true;
            return el.value === expected.replace(/\r\n?/g, "\n");
          }, value, { timeout: Math.min(rem, 500) }), signal).catch((err) => {
            if (signal?.aborted) throw err;
            throw new Error("The field was filled and is now gone, so its value cannot be verified. Check the page before retrying.");
          });
          if (!matched) throw new Error("Fill value mismatch. Verify the form state before retrying; the field may have formatted the input.");
        }
        return { ok: true };
      }
      case "type": {
        const opts = asObj(args[2]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", timeout, signal, missTimeoutOf(opts));
        report("sent");
        await this.#raceAbort(
          loc.pressSequentially(String(args[1] ?? ""), {
            delay: clampNumber(opts.delay, 0, 200, 0),
            timeout: Math.max(100, rem),
          }),
          signal
        );
        return { ok: true };
      }
      case "clear": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, opts.force ? "attached" : "visible", timeout, signal, missTimeoutOf(opts));
        report("sent");
        await this.#raceAbort(loc.clear({ force: Boolean(opts.force), timeout: Math.max(100, rem) }), signal);
        return { ok: true };
      }
      case "focus": {
        const opts = asObj(args[1]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", timeout, signal, missTimeoutOf(opts));
        await this.#raceAbort(loc.focus({ timeout: Math.max(100, rem) }), signal);
        return { ok: true };
      }
      case "select": {
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "attached", DEFAULT_ACTION_TIMEOUT_MS, signal);
        report("sent");
        return this.#raceAbort(loc.selectOption(args[1], { timeout: Math.max(100, rem) }), signal);
      }
      case "check": {
        const checked = args[1] === null || args[1] === undefined ? true : Boolean(args[1]);
        const loc = resolveTargetLocator(page, args[0]);
        const rem = await this.#waitLocatorAbortable(loc, "visible", DEFAULT_ACTION_TIMEOUT_MS, signal);
        await this.#guardModal(loc, signal, rem);
        report("sent");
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
          report("sent");
          await this.#raceAbort(loc.press(String(key), { timeout: Math.max(100, rem) }), signal);
        } else {
          report("sent");
          await this.#raceAbort(page.keyboard.press(String(key)), signal);
        }
        return { ok: true };
      }
      case "scroll": {
        const opts = asObj(args[0]);
        if (opts.target) {
          const hasDelta =
            (opts.x !== undefined && opts.x !== null) || (opts.y !== undefined && opts.y !== null);
          const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
          const loc = resolveTargetLocator(page, opts.target);
          if (hasDelta) {
            const dx = Number(opts.x ?? 0);
            const dy = Number(opts.y ?? 0);
            if (!Number.isFinite(dx) || !Number.isFinite(dy)) {
              throw new TypeError("scroll x and y deltas must be finite numbers");
            }
            const pos = await loc.evaluate(
              (el, arg) => {
                if (typeof el.scrollBy === "function") {
                  el.scrollBy({ left: arg.dx, top: arg.dy, behavior: "instant" });
                } else {
                  el.scrollLeft = (el.scrollLeft || 0) + arg.dx;
                  el.scrollTop = (el.scrollTop || 0) + arg.dy;
                }
                return { scrollLeft: Number(el.scrollLeft || 0), scrollTop: Number(el.scrollTop || 0) };
              },
              { dx, dy },
              { timeout }
            );
            return { ok: true, ...pos };
          }
          const block = opts.block === undefined || opts.block === null ? "center" : String(opts.block);
          const inline = opts.inline === undefined || opts.inline === null ? "nearest" : String(opts.inline);
          if (!VALID_SCROLL_POSITIONS.has(block)) {
            throw new TypeError(`Invalid scroll block "${block}" (expected center, nearest, start, or end)`);
          }
          if (!VALID_SCROLL_POSITIONS.has(inline)) {
            throw new TypeError(`Invalid scroll inline "${inline}" (expected center, nearest, start, or end)`);
          }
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
      case "dragAndDrop": {
        const opts = asObj(args[2]);
        const timeout = clampNumber(opts.timeout, 500, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const sourceLoc = resolveTargetLocator(page, args[0]);
        const targetLoc = resolveTargetLocator(page, args[1]);
        const rem = await this.#waitLocatorAbortable(sourceLoc, opts.force ? "attached" : "visible", timeout, signal);
        const dragOpts = {
          force: Boolean(opts.force),
          timeout: Math.max(100, rem),
        };
        const sp = normalizePosition(opts.sourcePosition);
        if (sp) dragOpts.sourcePosition = sp;
        const tp = normalizePosition(opts.targetPosition);
        if (tp) dragOpts.targetPosition = tp;
        report("sent");
        await this.#raceAbort(sourceLoc.dragTo(targetLoc, dragOpts), signal);
        return { ok: true };
      }
      case "mouseClick": {
        const x = Number(args[0]);
        const y = Number(args[1]);
        if (!Number.isFinite(x) || !Number.isFinite(y)) {
          throw new TypeError("mouseClick requires finite numeric x and y coordinates");
        }
        const opts = asObj(args[2]);
        report("sent");
        await this.#raceAbort(
          page.mouse.click(x, y, {
            button: opts.button || "left",
            clickCount: clampNumber(opts.clickCount, 1, 3, 1),
            delay: clampNumber(opts.delay, 0, 2000, 0),
          }),
          signal
        );
        return { ok: true, x, y };
      }
      case "mouseMove": {
        const x = Number(args[0]);
        const y = Number(args[1]);
        if (!Number.isFinite(x) || !Number.isFinite(y)) {
          throw new TypeError("mouseMove requires finite numeric x and y coordinates");
        }
        const opts = asObj(args[2]);
        await this.#raceAbort(
          page.mouse.move(x, y, {
            steps: clampNumber(opts.steps, 1, 50, 1),
          }),
          signal
        );
        return { ok: true, x, y };
      }
      case "setInputFiles": {
        const [target, uploadHandles] = args;
        if (!Array.isArray(uploadHandles)) {
          throw new Error("setInputFiles requires an array of uploadHandles from browser_file_upload");
        }
        const entries = uploadHandles.map((h) => this.files.resolveStagedUpload(this.session.id, h));
        const loc = resolveTargetLocator(page, target);
        const rem = await this.#waitLocatorAbortable(loc, "attached", DEFAULT_ACTION_TIMEOUT_MS, signal);
        report("sent");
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
      case "waitForPopup": {
        const opts = asObj(args[0]);
        const timeout = clampNumber(opts.timeout, 200, DEFAULT_NAV_TIMEOUT_MS, DEFAULT_ACTION_TIMEOUT_MS);
        const popup = await this.#raceAbort(page.waitForEvent("popup", { timeout }), signal);
        this.#assertOperational(signal);
        this.#bindPage(popup);
        const updatedPages = this.#openPages(context);
        const idx = updatedPages.indexOf(popup);
        const switchTo = opts.switchTo !== false;
        if (switchTo && idx >= 0) {
          this.#setActivePage(context, popup, updatedPages);
          await popup.bringToFront?.().catch(() => {});
        }
        return {
          index: this.#openPages(context).indexOf(popup),
          ...tabIdentity(this.session, context, popup),
          url: popup.url(),
          title: await popup.title().catch(() => ""),
          switched: Boolean(switchTo && idx >= 0),
        };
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
        const [fnOrExpr, arg, rawOpts] = args;
        const opts = asObj(rawOpts);
        const expr = String(fnOrExpr || "")
          .trim()
          .replace(/;(\s*(?:\/\/[^\n]*\s*|\/\*[\s\S]*?\*\/\s*)*)$/, "$1");
        if (!expr) return null;
        const callArg = args.length >= 2 ? (arg === undefined ? "undefined" : JSON.stringify(arg)) : "";
        // Evaluate via Playwright's string expression path (CDP Runtime.evaluate) so strict page CSP without 'unsafe-eval' never blocks it.
        const script = `(() => {\n  const __bbTarget = (\n${expr}\n  );\n  return typeof __bbTarget === "function" ? __bbTarget(${callArg}) : __bbTarget;\n})()`;
        if (opts.frame !== undefined && opts.frame !== null) {
          const selector = frameSelector(opts.frame);
          const handle = await page.locator(selector).first().elementHandle({ timeout: DEFAULT_ACTION_TIMEOUT_MS });
          if (!handle) {
            throw new Error(`Frame element not found for selector "${selector}"`);
          }
          try {
            const frame = await handle.contentFrame();
            if (!frame) {
              throw new Error(`Element "${selector}" does not have an accessible contentFrame`);
            }
            return await frame.evaluate(script);
          } finally {
            await handle.dispose().catch(() => {});
          }
        }
        return page.evaluate(script);
      }
      case "tabs": {
        const out = [];
        for (let i = 0; i < pages.length; i += 1) {
          out.push({
            index: i,
            ...tabIdentity(this.session, context, pages[i]),
            url: pages[i].url(),
            title: await pages[i].title().catch(() => ""),
            active: pages[i] === page,
          });
        }
        return out;
      }
      case "newTab": {
        const [rawUrl] = args;
        const tabGrowth = this.#growthScope("tab");
        tabGrowth.reserve(pages.length);
        let opened = false;
        try {
          const next = await context.newPage();
          this.#assertOperational(signal);
          if (next.isClosed?.()) {
            throw new StructuredError({
              layer: LAYERS.BROWSER,
              code: ERROR_CODES.MAX_PAGES_EXCEEDED,
              message: "Unable to open new tab (MAX_PAGES_PER_SESSION limit reached)",
              remediation: "Close unused tabs with browser.closeTab(index) before opening another tab",
              httpStatus: 429,
            });
          }
          // Open at the active tab's size so a resized session keeps its viewport across tabs.
          const activeVp = typeof page?.viewportSize === "function" ? page.viewportSize() : null;
          if (activeVp) {
            await next.setViewportSize?.(activeVp).catch(() => {});
          } else {
            await applyViewportIfMissing(next);
          }
          this.#assertOperational(signal);
          this.#bindPage(next);
          if (rawUrl) {
            await next.goto(String(rawUrl), { waitUntil: "domcontentloaded", timeout: DEFAULT_NAV_TIMEOUT_MS });
            this.#assertOperational(signal);
          }
          const updatedPages = this.#openPages(context);
          const idx = updatedPages.indexOf(next);
          if (idx < 0) throw tabGone();
          this.#setActivePage(context, next, updatedPages);
          opened = true;
          return { index: idx, ...tabIdentity(this.session, context, next), url: next.url() };
        } finally {
          tabGrowth.settle(opened);
        }
      }
      case "switchTab": {
        const rawTab = args[0];
        const stable = stableTabTarget(this.session, context, pages, rawTab);
        const idx = stable ? pages.indexOf(stable) : parseTabIndex(rawTab);
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          throw new Error(`Tab index ${rawTab && typeof rawTab === "object" ? JSON.stringify(rawTab) : rawTab} out of range (0..${pages.length - 1})`);
        }
        const target = pages[idx];
        this.#setActivePage(context, target, pages);
        await target.bringToFront?.().catch(() => {});
        if (!this.#openPages(context).includes(target)) throw tabGone();
        return { index: this.#openPages(context).indexOf(target), ...tabIdentity(this.session, context, target), url: target.url(), title: await target.title().catch(() => "") };
      }
      case "closeTab": {
        const rawTab = args[0];
        const stable = stableTabTarget(this.session, context, pages, rawTab);
        const idx = stable ? pages.indexOf(stable) : rawTab === undefined || rawTab === null ? pages.indexOf(page) : parseTabIndex(rawTab);
        if (rawTab == null && !page) throw tabGone();
        if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
          throw new Error(`Tab index ${rawTab && typeof rawTab === "object" ? JSON.stringify(rawTab) : rawTab} out of range`);
        }
        const target = pages[idx];
        await target.close();
        const remaining = this.#openPages(context);
        // Only a deliberate active-tab close may select its adjacent successor.
        // Closing a sibling never changes the active Page identity.
        if (target === page) this.#setActivePage(context, remaining[Math.min(idx, remaining.length - 1)], remaining);
        else if (page && remaining.includes(page)) this.#setActivePage(context, page, remaining);
        else this.activePageIndex = this.session.activePageIndex = -1;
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
        if (opts.level) {
          const want = String(opts.level).toLowerCase() === "warn" ? "warning" : String(opts.level).toLowerCase();
          items = items.filter((e) => String(e.level || "").toLowerCase() === want);
        }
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
        if (opts.urlPattern !== undefined && opts.urlPattern !== null) {
          const pat = revivePattern(opts.urlPattern);
          if (pat instanceof RegExp) {
            items = items.filter((e) => {
              pat.lastIndex = 0;
              return pat.test(e.url);
            });
          } else if (typeof pat === "string" && pat) {
            items = items.filter((e) => e.url.includes(pat));
          }
        }
        if (opts.resourceType) {
          const wantTypes = Array.isArray(opts.resourceType)
            ? new Set(opts.resourceType.map((t) => String(t).trim().toLowerCase()))
            : new Set([String(opts.resourceType).trim().toLowerCase()]);
          items = items.filter((e) => wantTypes.has(String(e.resourceType || "").toLowerCase()));
        }
        if (opts.failedOnly) items = items.filter((e) => !e.ok);
        return items.slice(-limit);
      }
      case "dialogs": {
        const opts = asObj(args[0]);
        const limit = clampNumber(opts.limit, 1, MAX_LOG_RING, 50);
        const selected = this.#selectLogPages(pages, opts.tab);
        const items = [];
        for (const { pg, tabIndex } of selected) {
          const buf = this.pageDialogLogs.get(pg) || [];
          for (const entry of buf) {
            items.push({ ...entry, tabIndex });
          }
        }
        if (selected.length > 1) {
          items.sort((a, b) => a.ts - b.ts);
        }
        return items.slice(-limit);
      }
      case "clearDiagnostics": {
        const opts = asObj(args[0]);
        const hasSpecific =
          opts.console !== undefined ||
          opts.network !== undefined ||
          opts.websockets !== undefined ||
          opts.dialogs !== undefined;
        const clearConsole = hasSpecific ? Boolean(opts.console) : true;
        const clearNetwork = hasSpecific ? Boolean(opts.network) : true;
        const clearWs = hasSpecific ? Boolean(opts.websockets) : true;
        const clearDialogs = hasSpecific ? Boolean(opts.dialogs) : true;
        const selected = this.#selectLogPages(pages, opts.tab);
        for (const { pg } of selected) {
          if (clearConsole) {
            const arr = this.pageConsoleLogs.get(pg);
            if (arr) arr.length = 0;
          }
          if (clearNetwork) {
            const arr = this.pageNetworkLogs.get(pg);
            if (arr) arr.length = 0;
          }
          if (clearWs) {
            const arr = this.pageWsLogs.get(pg);
            if (arr) arr.length = 0;
          }
          if (clearDialogs) {
            const arr = this.pageDialogLogs.get(pg);
            if (arr) arr.length = 0;
          }
        }
        return { ok: true, cleared: { console: clearConsole, network: clearNetwork, websockets: clearWs, dialogs: clearDialogs } };
      }
      case "metrics": {
        const pageTiming = await page
          .evaluate(() => {
            const nav = performance.getEntriesByType?.("navigation")?.[0];
            const paints = performance.getEntriesByType?.("paint") || [];
            const fp = paints.find((p) => p.name === "first-paint");
            const fcp = paints.find((p) => p.name === "first-contentful-paint");
            return {
              url: location.href,
              domNodes: document.getElementsByTagName("*").length,
              domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
              loadMs: nav ? Math.round(nav.loadEventEnd) : null,
              ttfbMs: nav ? Math.round(nav.responseStart) : null,
              transferSize: nav && typeof nav.transferSize === "number" ? nav.transferSize : null,
              firstPaintMs: fp ? Math.round(fp.startTime) : null,
              firstContentfulPaintMs: fcp ? Math.round(fcp.startTime) : null,
            };
          })
          .catch(() => ({ url: page.url() }));

        let cdpMetrics = {};
        if (typeof context.newCDPSession === "function") {
          let cdp = null;
          try {
            cdp = await context.newCDPSession(page);
            await cdp.send("Performance.enable");
            const res = await cdp.send("Performance.getMetrics");
            const keep = new Set([
              "JSHeapUsedSize",
              "JSHeapTotalSize",
              "Nodes",
              "JSEventListeners",
              "Documents",
              "Frames",
              "LayoutCount",
              "RecalcStyleCount",
              "ScriptDuration",
              "TaskDuration",
            ]);
            for (const m of res?.metrics || []) {
              if (keep.has(m.name)) {
                cdpMetrics[m.name] = m.value;
              }
            }
          } catch {
            cdpMetrics = {};
          } finally {
            await cdp?.detach?.().catch(() => {});
          }
        }
        return { ...pageTiming, cdp: cdpMetrics };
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
      case "cookies": {
        const urls =
          typeof args[0] === "string" && args[0].trim()
            ? [args[0].trim()]
            : Array.isArray(args[0])
            ? args[0]
            : undefined;
        return context.cookies(urls);
      }
      case "addCookies": {
        const list = args[0];
        if (!Array.isArray(list) || list.length === 0) {
          throw new TypeError("addCookies requires a non-empty array of cookie objects");
        }
        if (list.length > 200) {
          throw new TypeError("addCookies accepts at most 200 cookies per call");
        }
        const cleaned = list.map((c, idx) => {
          if (!c || typeof c !== "object" || Array.isArray(c)) {
            throw new TypeError(`Cookie at index ${idx} must be an object`);
          }
          if (typeof c.name !== "string" || !c.name) {
            throw new TypeError(`Cookie at index ${idx} requires a non-empty string name`);
          }
          if (typeof c.value !== "string") {
            throw new TypeError(`Cookie at index ${idx} requires a string value`);
          }
          const hasUrl = typeof c.url === "string" && c.url.trim().length > 0;
          const hasDomain = typeof c.domain === "string" && c.domain.trim().length > 0;
          if (!hasUrl && !hasDomain) {
            throw new TypeError(`Cookie "${c.name}" requires either url or domain`);
          }
          const out = { name: c.name, value: c.value };
          if (hasUrl) {
            out.url = c.url.trim();
          } else {
            out.domain = c.domain.trim();
            out.path = typeof c.path === "string" && c.path ? c.path : "/";
          }
          if (typeof c.expires === "number" && Number.isFinite(c.expires)) out.expires = c.expires;
          if (typeof c.httpOnly === "boolean") out.httpOnly = c.httpOnly;
          if (typeof c.secure === "boolean") out.secure = c.secure;
          if (typeof c.sameSite === "string" && ["Strict", "Lax", "None"].includes(c.sameSite)) {
            out.sameSite = c.sameSite;
          }
          return out;
        });
        await context.addCookies(cleaned);
        return { added: cleaned.length };
      }
      case "clearCookies": {
        const rawFilter = args[0];
        if (rawFilter && typeof rawFilter === "object" && !Array.isArray(rawFilter)) {
          const filter = {};
          if (rawFilter.name !== undefined && rawFilter.name !== null) filter.name = revivePattern(rawFilter.name);
          if (rawFilter.domain !== undefined && rawFilter.domain !== null) filter.domain = revivePattern(rawFilter.domain);
          if (rawFilter.path !== undefined && rawFilter.path !== null) filter.path = revivePattern(rawFilter.path);
          await context.clearCookies(filter);
        } else {
          await context.clearCookies();
        }
        return { ok: true };
      }
      case "storageState": {
        if (typeof context.storageState !== "function") {
          throw new Error("storageState() is not supported by this browser context");
        }
        return await context.storageState();
      }
      case "mockRoute": {
        if (typeof context.route !== "function") {
          throw new Error("Route interception is not supported by this browser context");
        }
        if (this.activeRoutes.length >= MAX_ACTIVE_ROUTES) {
          throw new Error(`Maximum ${MAX_ACTIVE_ROUTES} active routes reached; call browser.unroute() first`);
        }
        const { matcher, label } = compileRouteMatcher(args[0]);
        const opts = asObj(args[1]);
        const status = clampNumber(opts.status, 100, 599, 200);
        const delayMs = clampNumber(opts.delayMs, 0, MAX_ROUTE_DELAY_MS, 0);
        const times =
          opts.times !== undefined && opts.times !== null ? clampNumber(opts.times, 1, 10_000, 1) : null;
        const headers = {};
        if (opts.headers && typeof opts.headers === "object" && !Array.isArray(opts.headers)) {
          for (const [k, v] of Object.entries(opts.headers)) {
            headers[String(k)] = String(v ?? "");
          }
        }
        let body;
        let contentType = typeof opts.contentType === "string" && opts.contentType.trim() ? opts.contentType.trim() : "";
        if (opts.json !== undefined) {
          body = JSON.stringify(opts.json);
          if (!contentType) contentType = "application/json; charset=utf-8";
        } else if (typeof opts.body === "string") {
          body = opts.body;
        } else if (opts.body !== undefined && opts.body !== null) {
          body = String(opts.body);
        } else {
          body = "";
        }
        const id = `route-${this.nextRouteId++}`;
        const entry = { id, kind: "mock", pattern: label, matcher, handler: null, hits: 0, times };
        const handler = async (route) => {
          if (entry.times !== null && entry.hits >= entry.times) {
            await route.fallback();
            return;
          }
          entry.hits += 1;
          if (delayMs > 0) {
            await new Promise((r) => setTimeout(r, delayMs));
          }
          const fulfillOpts = { status, body, headers };
          if (contentType) fulfillOpts.contentType = contentType;
          await route.fulfill(fulfillOpts);
          if (entry.times !== null && entry.hits >= entry.times) {
            const idx = this.activeRoutes.indexOf(entry);
            if (idx >= 0) this.activeRoutes.splice(idx, 1);
            await context.unroute(matcher, handler).catch(() => {});
          }
        };
        entry.handler = handler;
        await context.route(matcher, handler);
        this.activeRoutes.push(entry);
        return { id, kind: "mock", pattern: label };
      }
      case "abortRoute": {
        if (typeof context.route !== "function") {
          throw new Error("Route interception is not supported by this browser context");
        }
        if (this.activeRoutes.length >= MAX_ACTIVE_ROUTES) {
          throw new Error(`Maximum ${MAX_ACTIVE_ROUTES} active routes reached; call browser.unroute() first`);
        }
        const { matcher, label } = compileRouteMatcher(args[0]);
        const opts = asObj(args[1]);
        const errorCode = String(opts.errorCode || "failed").trim().toLowerCase();
        if (!VALID_ABORT_ERRORS.has(errorCode)) {
          throw new TypeError(`Invalid abortRoute errorCode "${opts.errorCode}"`);
        }
        const resourceTypes = Array.isArray(opts.resourceTypes) && opts.resourceTypes.length > 0
          ? new Set(opts.resourceTypes.map((r) => String(r).trim().toLowerCase()))
          : null;
        const id = `route-${this.nextRouteId++}`;
        const entry = { id, kind: "abort", pattern: label, matcher, handler: null, hits: 0, times: null };
        const handler = async (route) => {
          if (resourceTypes) {
            const rt = String(route.request?.()?.resourceType?.() || "").toLowerCase();
            if (!resourceTypes.has(rt)) {
              await route.fallback();
              return;
            }
          }
          entry.hits += 1;
          await route.abort(errorCode);
        };
        entry.handler = handler;
        await context.route(matcher, handler);
        this.activeRoutes.push(entry);
        return { id, kind: "abort", pattern: label, errorCode };
      }
      case "modifyRoute": {
        if (typeof context.route !== "function") {
          throw new Error("Route interception is not supported by this browser context");
        }
        if (this.activeRoutes.length >= MAX_ACTIVE_ROUTES) {
          throw new Error(`Maximum ${MAX_ACTIVE_ROUTES} active routes reached; call browser.unroute() first`);
        }
        const { matcher, label } = compileRouteMatcher(args[0]);
        const opts = asObj(args[1]);
        const addHeaders = {};
        if (opts.headers && typeof opts.headers === "object" && !Array.isArray(opts.headers)) {
          for (const [k, v] of Object.entries(opts.headers)) {
            addHeaders[String(k)] = String(v ?? "");
          }
        }
        const removeSet = new Set(
          Array.isArray(opts.removeHeaders) ? opts.removeHeaders.map((h) => String(h).trim().toLowerCase()) : []
        );
        const id = `route-${this.nextRouteId++}`;
        const entry = { id, kind: "modify", pattern: label, matcher, handler: null, hits: 0, times: null };
        const handler = async (route) => {
          entry.hits += 1;
          const orig = route.request?.()?.headers?.() || {};
          const merged = {};
          for (const [k, v] of Object.entries(orig)) {
            if (!removeSet.has(k.toLowerCase())) {
              merged[k] = v;
            }
          }
          for (const [k, v] of Object.entries(addHeaders)) {
            merged[k] = v;
          }
          await route.continue({ headers: merged });
        };
        entry.handler = handler;
        await context.route(matcher, handler);
        this.activeRoutes.push(entry);
        return { id, kind: "modify", pattern: label };
      }
      case "unroute": {
        const target = args[0];
        let toRemove;
        if (target === undefined || target === null || target === "") {
          toRemove = [...this.activeRoutes];
          this.activeRoutes = [];
        } else {
          const revived = revivePattern(target);
          const wantLabel = revived instanceof RegExp ? revived.toString() : String(revived).trim();
          toRemove = [];
          const keep = [];
          for (const entry of this.activeRoutes) {
            if (entry.id === wantLabel || entry.pattern === wantLabel) {
              toRemove.push(entry);
            } else {
              keep.push(entry);
            }
          }
          this.activeRoutes = keep;
        }
        for (const entry of toRemove) {
          await context.unroute?.(entry.matcher, entry.handler).catch(() => {});
        }
        return { removed: toRemove.length, remaining: this.activeRoutes.length };
      }
      case "routes": {
        return this.activeRoutes.map((r) => ({
          id: r.id,
          kind: r.kind,
          pattern: r.pattern,
          hits: r.hits,
          times: r.times,
        }));
      }
      case "setExtraHTTPHeaders": {
        const raw = args[0];
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          throw new TypeError("setExtraHTTPHeaders requires an object of header key/value strings");
        }
        const clean = {};
        const keys = Object.keys(raw);
        if (keys.length > 50) {
          throw new TypeError("setExtraHTTPHeaders accepts at most 50 headers");
        }
        for (const k of keys) {
          clean[String(k)] = String(raw[k] ?? "");
        }
        await context.setExtraHTTPHeaders(clean);
        return { ok: true, count: keys.length };
      }
      case "setOffline": {
        const offline = Boolean(args[0]);
        await context.setOffline(offline);
        return { ok: true, offline };
      }
      case "emulateMedia": {
        const opts = asObj(args[0]);
        const mediaOpts = {};
        if (Object.prototype.hasOwnProperty.call(opts, "colorScheme")) {
          if (opts.colorScheme === null) mediaOpts.colorScheme = null;
          else {
            const v = String(opts.colorScheme).trim().toLowerCase();
            if (!VALID_COLOR_SCHEMES.has(v)) throw new TypeError(`Invalid colorScheme "${opts.colorScheme}"`);
            mediaOpts.colorScheme = v;
          }
        }
        if (Object.prototype.hasOwnProperty.call(opts, "reducedMotion")) {
          if (opts.reducedMotion === null) mediaOpts.reducedMotion = null;
          else {
            const v = String(opts.reducedMotion).trim().toLowerCase();
            if (!VALID_REDUCED_MOTION.has(v)) throw new TypeError(`Invalid reducedMotion "${opts.reducedMotion}"`);
            mediaOpts.reducedMotion = v;
          }
        }
        if (Object.prototype.hasOwnProperty.call(opts, "forcedColors")) {
          if (opts.forcedColors === null) mediaOpts.forcedColors = null;
          else {
            const v = String(opts.forcedColors).trim().toLowerCase();
            if (!VALID_FORCED_COLORS.has(v)) throw new TypeError(`Invalid forcedColors "${opts.forcedColors}"`);
            mediaOpts.forcedColors = v;
          }
        }
        if (Object.prototype.hasOwnProperty.call(opts, "media")) {
          if (opts.media === null) mediaOpts.media = null;
          else {
            const v = String(opts.media).trim().toLowerCase();
            if (!VALID_MEDIA_TYPES.has(v)) throw new TypeError(`Invalid media "${opts.media}"`);
            mediaOpts.media = v;
          }
        }
        await page.emulateMedia(mediaOpts);
        return { ok: true, ...mediaOpts };
      }
      case "setGeolocation": {
        const raw = args[0];
        if (raw === null || raw === undefined) {
          await context.setGeolocation(null);
          return { ok: true, geolocation: null };
        }
        if (typeof raw !== "object" || Array.isArray(raw)) {
          throw new TypeError("setGeolocation requires { latitude, longitude, accuracy? } or null");
        }
        const latitude = Number(raw.latitude);
        const longitude = Number(raw.longitude);
        if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) {
          throw new TypeError("geolocation.latitude must be between -90 and 90");
        }
        if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
          throw new TypeError("geolocation.longitude must be between -180 and 180");
        }
        const geo = { latitude, longitude };
        if (raw.accuracy !== undefined && raw.accuracy !== null) {
          const acc = Number(raw.accuracy);
          if (!Number.isFinite(acc) || acc < 0) throw new TypeError("geolocation.accuracy must be >= 0");
          geo.accuracy = acc;
        }
        await context.setGeolocation(geo);
        return { ok: true, geolocation: geo };
      }
      case "grantPermissions": {
        const perms = args[0];
        if (!Array.isArray(perms) || perms.length === 0) {
          throw new TypeError("grantPermissions requires a non-empty array of permission names");
        }
        const clean = [];
        for (const p of perms) {
          const name = String(p || "").trim();
          if (!name) continue;
          if (name.toLowerCase() === "loopback-network") {
            throw new TypeError("Permission 'loopback-network' is managed by server --local-ports policy");
          }
          if (!clean.includes(name)) clean.push(name);
        }
        if (clean.length === 0) {
          throw new TypeError("grantPermissions requires at least one valid permission name");
        }
        const opts = asObj(args[1]);
        const grantOpts = typeof opts.origin === "string" && opts.origin.trim() ? { origin: opts.origin.trim() } : undefined;
        await context.grantPermissions(clean, grantOpts);
        // Preserve additive loopback-network permission whenever --local-ports is enabled on this tunnel.
        await this.reapplyLoopbackPermission?.();
        return { ok: true, permissions: clean };
      }
      case "clearPermissions": {
        await context.clearPermissions();
        await this.reapplyLoopbackPermission?.();
        return { ok: true };
      }
      case "clipboardRead": {
        const text = await this.#withAdditiveClipboardPermissions(context, page, () =>
          page.evaluate(async () => {
            if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
              throw new Error("navigator.clipboard.readText is unavailable (requires secure context or localhost)");
            }
            return await navigator.clipboard.readText();
          })
        );
        return { text: String(text ?? "") };
      }
      case "clipboardWrite": {
        const value = String(args[0] ?? "");
        if (Buffer.byteLength(value, "utf8") > 1024 * 1024) {
          throw new TypeError("clipboardWrite payload exceeds 1 MiB limit");
        }
        await this.#withAdditiveClipboardPermissions(context, page, () =>
          page.evaluate(async (txt) => {
            if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
              throw new Error("navigator.clipboard.writeText is unavailable (requires secure context or localhost)");
            }
            await navigator.clipboard.writeText(txt);
          }, value)
        );
        return { ok: true, bytes: Buffer.byteLength(value, "utf8") };
      }
      case "handleDialog": {
        const action = String(args[0] || "").trim().toLowerCase();
        if (action !== "accept" && action !== "dismiss") {
          throw new TypeError(`Invalid handleDialog action "${args[0]}" (expected "accept" or "dismiss")`);
        }
        if (this.dialogActionQueue.length >= MAX_DIALOG_QUEUE) {
          this.dialogActionQueue.shift();
        }
        this.dialogActionQueue.push({
          action,
          promptText: args[1] !== undefined && args[1] !== null ? String(args[1]) : undefined,
        });
        return { ok: true, queued: this.dialogActionQueue.length };
      }
      case "downloads":
        return [...this.savedDownloads];
      default:
        throw new Error(`Unknown browser SDK method: ${method}`);
    }
  }

  async #withAdditiveClipboardPermissions(context, page, fn) {
    let origin = "";
    try {
      const u = new URL(String(page.url?.() || ""));
      if (u.protocol === "http:" || u.protocol === "https:") origin = u.origin;
    } catch {
      origin = "";
    }
    if (!origin || typeof context.newCDPSession !== "function") {
      return await fn();
    }
    let cdp = null;
    try {
      cdp = await context.newCDPSession(page);
      const info = await cdp.send("Target.getTargetInfo").catch(() => null);
      const browserContextId = typeof info?.targetInfo?.browserContextId === "string" ? info.targetInfo.browserContextId : "";
      const base = browserContextId ? { origin, browserContextId } : { origin };
      await Promise.all([
        cdp.send("Browser.setPermission", {
          permission: { name: "clipboard-read", allowWithoutSanitization: true },
          setting: "granted",
          ...base,
        }),
        cdp.send("Browser.setPermission", {
          permission: { name: "clipboard-write", allowWithoutSanitization: false },
          setting: "granted",
          ...base,
        }),
        cdp.send("Browser.setPermission", {
          permission: { name: "clipboard-write", allowWithoutSanitization: true },
          setting: "granted",
          ...base,
        }),
      ]);
    } catch {
      /* ignore if browser driver does not support CDP Browser.setPermission */
    }
    try {
      return await fn();
    } finally {
      await cdp?.detach?.().catch(() => {});
    }
  }
}
