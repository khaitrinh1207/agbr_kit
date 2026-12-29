// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { openSessionPages, resolveActiveTab, tabIdentity } from "./session-tabs.mjs";

const SENSITIVE_FIELD_RE =
  /pass(word|wd|phrase|code)?|pwd|secret|token|otp|2fa|mfa|totp|(?:^|[^a-z])pin(?:$|[^a-z])|pin[_\s-]?(?:code|num(?:ber)?|pad|input)|(?:user|atm|card|bank|wallet|security|login|device|account|ma|mã)[_\s-]?pin|cvv|cvc|card|credit|ssn|tax|(?:api|private|access|ssh|signing|secret|encryption|master)[_\s-]?key|auth|bearer|credential|seed[_\s-]?phrase|recovery[_\s-]?phrase|mnemonic|(?:verification|security|sms|backup|recovery|confirm(?:ation)?)[_\s-]?code|digit[_\s-]?\d|mật\s*khẩu|mat\s*khau|mã[_\s-]*(?:xác[_\s-]*(?:thực|nhận)|bảo[_\s-]*mật|otp|pin)|ma[_\s-]*(?:xac[_\s-]*(?:thuc|nhan)|bao[_\s-]*mat|otp|pin)|số\s*thẻ|so\s*the/i;

const SENSITIVE_QUERY_KEY_RE =
  /(?:token|secret|auth|jwt|key|pass(?:word|wd)?|pwd|cred|session|sid|ticket|sig(?:nature)?|code|otp|nonce|csrf|xsrf|saml|bearer)/i;

export const SENSITIVE_VALUE_RE =
  /(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}|\bBearer\s+[A-Za-z0-9._~+/=-]{12,}|\bagbr_v\d+_[A-Za-z0-9_-]{8,}|\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{12,})/i;

const INSPECT_TIMEOUT_MS = 150;
const TITLE_TIMEOUT_MS = 150;
const DOWNLOAD_FLUSH_TIMEOUT_MS = 1_500;
const MAX_CLICKS = 20;
const MAX_INPUTS = 20;
const MAX_NAVIGATIONS = 15;
const MAX_KEYS = 15;
const MAX_TAB_EVENTS = 15;

function splitCamelCase(raw) {
  return String(raw || "").replace(/([a-z0-9])([A-Z])/g, "$1 $2");
}

function decodePercentLenient(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw.replace(/(?:%[0-9A-Fa-f]{2})+/g, (chunk) => {
      try {
        return decodeURIComponent(chunk);
      } catch {
        return chunk;
      }
    });
  }
}

function hasSensitiveValueRawOrDecoded(raw) {
  const s = String(raw || "");
  if (!s) return false;
  if (SENSITIVE_VALUE_RE.test(s)) return true;
  const decoded = decodePercentLenient(s);
  if (decoded !== s && SENSITIVE_VALUE_RE.test(decoded)) return true;
  return false;
}

function sanitizePathForSummary(rawPath) {
  const p = String(rawPath || "");
  if (!p) return "";
  const sanitized = p
    .split("/")
    .map((seg) => (seg && hasSensitiveValueRawOrDecoded(seg) ? "[REDACTED]" : seg))
    .join("/");
  if (hasSensitiveValueRawOrDecoded(sanitized)) {
    return "/[REDACTED]";
  }
  return sanitized;
}

export function sanitizeUrlForSummary(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  if (s.toLowerCase() === "about:blank") return "about:blank";
  try {
    const u = new URL(s);
    if (u.protocol === "about:") {
      const cleanAbout = `about:${u.pathname || ""}`;
      return hasSensitiveValueRawOrDecoded(cleanAbout) ? "about:[redacted]" : cleanAbout.slice(0, 64);
    }
    if (u.protocol === "data:" || u.protocol === "javascript:") {
      return `${u.protocol}//[redacted]`;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return `${u.protocol}//${u.host || ""}`.slice(0, 128);
    }
    const cleanPath = sanitizePathForSummary(u.pathname);
    const params = [];
    for (const [k, v] of u.searchParams.entries()) {
      const val = String(v);
      if (SENSITIVE_QUERY_KEY_RE.test(k) || hasSensitiveValueRawOrDecoded(val)) {
        params.push(`${k}=[REDACTED]`);
      } else {
        params.push(`${k}=${val.slice(0, 40)}`);
      }
    }
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    return `${u.origin}${cleanPath}${qs}`.slice(0, 256);
  } catch {
    const noHash = s.replace(/#.*$/, "");
    const qIdx = noHash.indexOf("?");
    if (qIdx === -1) {
      return hasSensitiveValueRawOrDecoded(noHash) ? "[redacted-url]" : noHash.slice(0, 160);
    }
    const rawBase = noHash.slice(0, qIdx);
    const base = hasSensitiveValueRawOrDecoded(rawBase) ? "[redacted-url]" : rawBase;
    const rawQs = noHash.slice(qIdx + 1);
    const masked = rawQs
      .split("&")
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf("=");
        if (eq === -1) {
          return SENSITIVE_QUERY_KEY_RE.test(pair) || hasSensitiveValueRawOrDecoded(pair)
            ? "[REDACTED]"
            : pair.slice(0, 40);
        }
        const k = pair.slice(0, eq);
        const v = pair.slice(eq + 1);
        if (SENSITIVE_QUERY_KEY_RE.test(k) || hasSensitiveValueRawOrDecoded(v)) {
          return `${k}=[REDACTED]`;
        }
        return `${k}=${v.slice(0, 40)}`;
      })
      .join("&");
    const combined = masked ? `${base}?${masked}` : base;
    return combined.slice(0, 160);
  }
}

export function sanitizeTitleForSummary(rawTitle) {
  const clean = String(rawTitle || "").trim();
  if (!clean) return "";
  if (/^https?:\/\//i.test(clean)) {
    return sanitizeUrlForSummary(clean).slice(0, 120);
  }
  const sanitizedEmbedded = clean.replace(/https?:\/\/[^\s"'<>]+/gi, (m) => sanitizeUrlForSummary(m));
  if (hasSensitiveValueRawOrDecoded(sanitizedEmbedded.slice(0, 2048))) {
    return "[redacted-title]";
  }
  return sanitizedEmbedded.slice(0, 120);
}

export function isSensitiveFieldMeta({
  type = "",
  autocomplete = "",
  name = "",
  id = "",
  ariaLabel = "",
  placeholder = "",
  label = "",
  testId = "",
  legend = "",
  inputMode = "",
  maxLength = -1,
  pattern = "",
  webkitTextSecurity = "",
  sensitiveAttr = false,
} = {}) {
  const t = String(type || "").toLowerCase();
  if (t === "password" || t === "hidden") return true;
  const ac = String(autocomplete || "").toLowerCase();
  if (/(password|one-time-code|cc-)/.test(ac)) return true;
  if (sensitiveAttr) return true;
  const wts = String(webkitTextSecurity || "").trim().toLowerCase();
  if (wts && wts !== "none") return true;
  const ml = Number(maxLength);
  const im = String(inputMode || "").trim().toLowerCase();
  const isNumericInput =
    im === "numeric" || t === "tel" || t === "number" || /\[0-9\]|\\d/.test(String(pattern || ""));
  if (Number.isFinite(ml) && ml === 1 && (t === "" || t === "text" || t === "tel" || t === "number")) {
    return true;
  }
  if (Number.isFinite(ml) && ml >= 1 && ml <= 8 && isNumericInput) {
    return true;
  }
  const combined = splitCamelCase(`${name} ${id} ${ariaLabel} ${placeholder} ${label} ${testId} ${legend}`);
  return SENSITIVE_FIELD_RE.test(combined);
}

function withTimeout(promise, ms, fallback = null) {
  let timer = null;
  return Promise.race([
    Promise.resolve(promise).catch(() => fallback),
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(fallback), ms);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function readPageTitleSafe(page) {
  if (!page || typeof page.title !== "function") return "";
  const title = await withTimeout(page.title(), TITLE_TIMEOUT_MS, "");
  return sanitizeTitleForSummary(title);
}

export async function captureSessionPageSnapshot(session, { human = Boolean(session?.takeover?.active), frozenPage = undefined } = {}) {
  const ctx = session?.context;
  const open = openSessionPages(ctx);
  const active = resolveActiveTab(session, ctx, { human, pages: open, frozenPage });
  const tabs = await Promise.all(open.map(async (pg, index) => ({
    index, ...tabIdentity(session, ctx, pg),
    url: sanitizeUrlForSummary(typeof pg.url === "function" ? pg.url() : ""),
    title: await readPageTitleSafe(pg),
  })));
  const activeTab = tabs[active.index] || { url: "", title: "", tabId: null };
  const vp = active.page?.viewportSize?.();
  return {
    url: activeTab.url, title: activeTab.title,
    tabCount: tabs.length, activeTabIndex: active.index,
    tabId: activeTab.tabId, contextGeneration: active.contextGeneration,
    viewport: vp && vp.width > 0 && vp.height > 0 ? { width: vp.width, height: vp.height } : null,
    tabs,
  };
}

// Seeds the sticky page-side WeakSet with existing password/sensitive inputs (including open Shadow DOM).
function seedSensitiveElementsInPage() {
  const SENSITIVE_SYM = Symbol.for("agbr.sensitiveElements");
  let sensitiveEls = globalThis[SENSITIVE_SYM];
  if (!(sensitiveEls instanceof WeakSet)) {
    sensitiveEls = new WeakSet();
    try {
      Object.defineProperty(globalThis, SENSITIVE_SYM, {
        value: sensitiveEls,
        writable: false,
        enumerable: false,
        configurable: false,
      });
    } catch {
      globalThis[SENSITIVE_SYM] = sensitiveEls;
    }
  }
  const selector =
    'input[type="password"],input[autocomplete*="password" i],input[autocomplete*="one-time-code" i],input[autocomplete*="cc-" i]';
  const roots = [document];
  let visitedRoots = 0;
  let scannedNodes = 0;
  while (roots.length > 0 && visitedRoots < 64) {
    const root = roots.shift();
    visitedRoots += 1;
    try {
      for (const el of root.querySelectorAll(selector)) {
        sensitiveEls.add(el);
      }
      if (scannedNodes < 2000) {
        const all = root.querySelectorAll("*");
        for (const node of all) {
          scannedNodes += 1;
          if (node.shadowRoot && roots.length < 64) {
            roots.push(node.shadowRoot);
          }
          if (scannedNodes >= 2000) break;
        }
      }
    } catch {
      /* ignore */
    }
  }
  return true;
}

// Runs inside the Chromium renderer so password/OTP/token values NEVER cross into Node memory.
function inspectPointInPage({ x, y, sensitiveSource, valueSecretSource }) {
  const sensitiveRe = new RegExp(sensitiveSource, "i");
  const valueSecretRe = new RegExp(valueSecretSource, "i");
  const SENSITIVE_SYM = Symbol.for("agbr.sensitiveElements");
  let sensitiveEls = globalThis[SENSITIVE_SYM];
  if (!(sensitiveEls instanceof WeakSet)) {
    sensitiveEls = new WeakSet();
    try {
      Object.defineProperty(globalThis, SENSITIVE_SYM, {
        value: sensitiveEls,
        writable: false,
        enumerable: false,
        configurable: false,
      });
    } catch {
      globalThis[SENSITIVE_SYM] = sensitiveEls;
    }
  }
  try {
    for (const pwEl of document.querySelectorAll('input[type="password"]')) {
      sensitiveEls.add(pwEl);
    }
  } catch {
    /* ignore */
  }
  const getByIdInRoot = (node, id) => {
    try {
      const root = node?.getRootNode?.();
      if (root && typeof root.getElementById === "function") {
        const hit = root.getElementById(id);
        if (hit) return hit;
      }
      return document.getElementById(id);
    } catch {
      return null;
    }
  };
  const getLabelText = (node) => {
    const parts = [];
    try {
      if (node.labels && node.labels.length > 0) {
        parts.push(
          Array.from(node.labels)
            .map((l) => (l.textContent || "").trim())
            .filter(Boolean)
            .join(" ")
        );
      }
      const labelledBy = node.getAttribute?.("aria-labelledby");
      if (labelledBy) {
        parts.push(
          labelledBy
            .split(/\s+/)
            .map((id) => (getByIdInRoot(node, id)?.textContent || "").trim())
            .filter(Boolean)
            .join(" ")
        );
      }
    } catch {
      /* ignore */
    }
    return parts.filter(Boolean).join(" ").slice(0, 80);
  };
  const getLegendText = (node) => {
    try {
      const legend = node?.closest?.("fieldset")?.querySelector?.(":scope > legend");
      return String(legend?.textContent || "").trim().slice(0, 80);
    } catch {
      return "";
    }
  };
  const hasSensitiveAncestor = (node) => {
    try {
      return Boolean(
        node?.hasAttribute?.("data-sensitive") ||
          node?.hasAttribute?.("data-private") ||
          node?.closest?.("[data-sensitive],[data-private]")
      );
    } catch {
      return false;
    }
  };

  let el = document.elementFromPoint(x, y);
  const hostHints = [];
  let hostSensitive = false;
  while (el && el.shadowRoot) {
    if (hasSensitiveAncestor(el)) hostSensitive = true;
    hostHints.push(
      String(el.getAttribute?.("name") || ""),
      String(el.id || ""),
      String(el.getAttribute?.("aria-label") || ""),
      String(el.getAttribute?.("placeholder") || ""),
      String(el.getAttribute?.("autocomplete") || ""),
      String(el.getAttribute?.("data-testid") || ""),
      getLabelText(el),
      getLegendText(el)
    );
    const inner = el.shadowRoot.elementFromPoint(x, y);
    if (!inner || inner === el) break;
    el = inner;
  }
  if (!el) return null;

  const clickableTextSelector =
    "button,a,label,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=option],[role=checkbox],[role=radio]";
  const clickableMatch = el.closest?.(clickableTextSelector) || null;
  const interactive =
    clickableMatch ||
    el.closest?.("input,textarea,select,[role=combobox],[contenteditable='true']") ||
    el;
  const tag = String(interactive.tagName || "").toLowerCase();
  const type = String(interactive.getAttribute?.("type") || interactive.type || "").toLowerCase();
  const role = String(interactive.getAttribute?.("role") || "").toLowerCase();
  const ariaLabel = String(interactive.getAttribute?.("aria-label") || "").trim().slice(0, 80);
  const placeholder = String(interactive.getAttribute?.("placeholder") || "").trim().slice(0, 80);
  const name = String(interactive.getAttribute?.("name") || "").trim().slice(0, 64);
  const id = String(interactive.id || "").trim().slice(0, 64);
  const testId = String(interactive.getAttribute?.("data-testid") || "").trim().slice(0, 64);
  const label = getLabelText(interactive);
  const legend = getLegendText(interactive);
  const ac = String(interactive.getAttribute?.("autocomplete") || "").toLowerCase();
  const sensitiveAttr = hostSensitive || hasSensitiveAncestor(interactive);
  const combinedHints = `${name} ${id} ${ariaLabel} ${placeholder} ${label} ${testId} ${legend} ${hostHints.join(" ")}`.replace(
    /([a-z0-9])([A-Z])/g,
    "$1 $2"
  );
  try {
    const root = interactive.getRootNode?.();
    if (root && root !== document && typeof root.querySelectorAll === "function") {
      for (const pwEl of root.querySelectorAll('input[type="password"]')) {
        sensitiveEls.add(pwEl);
      }
    }
  } catch {
    /* ignore */
  }
  const isSensitive =
    sensitiveEls.has(interactive) ||
    type === "password" ||
    type === "hidden" ||
    /(password|one-time-code|cc-)/.test(ac) ||
    sensitiveAttr ||
    sensitiveRe.test(combinedHints);
  if (isSensitive) {
    sensitiveEls.add(interactive);
  }

  let rawText = "";
  if (clickableMatch && !interactive.isContentEditable && !isSensitive) {
    const candidate = String(clickableMatch.innerText || clickableMatch.textContent || "")
      .replace(/\s+/g, " ")
      .trim();
    if (candidate && !valueSecretRe.test(candidate)) {
      rawText = candidate.slice(0, 64);
    }
  }
  const field = ariaLabel || label || placeholder || name || id || "";
  return {
    tag,
    type,
    role,
    text: rawText,
    field,
    isSensitive,
    href: tag === "a" ? String(interactive.href || "").slice(0, 256) : "",
  };
}

function inspectActiveInputInPage({ sensitiveSource, valueSecretSource }) {
  const sensitiveRe = new RegExp(sensitiveSource, "i");
  const valueSecretRe = new RegExp(valueSecretSource, "i");
  const SENSITIVE_SYM = Symbol.for("agbr.sensitiveElements");
  const INPUT_IDS_SYM = Symbol.for("agbr.inputElementIds");
  const INPUT_SEQ_SYM = Symbol.for("agbr.inputElementSeq");
  const INPUT_DOC_SYM = Symbol.for("agbr.inputDocId");
  let sensitiveEls = globalThis[SENSITIVE_SYM];
  if (!(sensitiveEls instanceof WeakSet)) {
    sensitiveEls = new WeakSet();
    try {
      Object.defineProperty(globalThis, SENSITIVE_SYM, {
        value: sensitiveEls,
        writable: false,
        enumerable: false,
        configurable: false,
      });
    } catch {
      globalThis[SENSITIVE_SYM] = sensitiveEls;
    }
  }
  let inputIds = globalThis[INPUT_IDS_SYM];
  if (!(inputIds instanceof WeakMap)) {
    inputIds = new WeakMap();
    try {
      Object.defineProperty(globalThis, INPUT_IDS_SYM, {
        value: inputIds,
        writable: false,
        enumerable: false,
        configurable: false,
      });
    } catch {
      globalThis[INPUT_IDS_SYM] = inputIds;
    }
  }
  let docId = globalThis[INPUT_DOC_SYM];
  if (typeof docId !== "string" || !docId) {
    docId =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
    try {
      Object.defineProperty(globalThis, INPUT_DOC_SYM, {
        value: docId,
        writable: false,
        enumerable: false,
        configurable: false,
      });
    } catch {
      globalThis[INPUT_DOC_SYM] = docId;
    }
  }
  const getElId = (node) => {
    let existing = inputIds.get(node);
    if (!existing) {
      const next = (Number(globalThis[INPUT_SEQ_SYM]) || 0) + 1;
      try {
        Object.defineProperty(globalThis, INPUT_SEQ_SYM, {
          value: next,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      } catch {
        globalThis[INPUT_SEQ_SYM] = next;
      }
      existing = `${docId}:${next}`;
      inputIds.set(node, existing);
    }
    return existing;
  };
  try {
    for (const pwEl of document.querySelectorAll('input[type="password"]')) {
      sensitiveEls.add(pwEl);
    }
  } catch {
    /* ignore */
  }
  const getByIdInRoot = (node, id) => {
    try {
      const root = node?.getRootNode?.();
      if (root && typeof root.getElementById === "function") {
        const hit = root.getElementById(id);
        if (hit) return hit;
      }
      return document.getElementById(id);
    } catch {
      return null;
    }
  };
  const getLabelText = (node) => {
    const parts = [];
    try {
      if (node.labels && node.labels.length > 0) {
        parts.push(
          Array.from(node.labels)
            .map((l) => (l.textContent || "").trim())
            .filter(Boolean)
            .join(" ")
        );
      }
      const labelledBy = node.getAttribute?.("aria-labelledby");
      if (labelledBy) {
        parts.push(
          labelledBy
            .split(/\s+/)
            .map((id) => (getByIdInRoot(node, id)?.textContent || "").trim())
            .filter(Boolean)
            .join(" ")
        );
      }
    } catch {
      /* ignore */
    }
    return parts.filter(Boolean).join(" ").slice(0, 80);
  };
  const getLegendText = (node) => {
    try {
      const legend = node?.closest?.("fieldset")?.querySelector?.(":scope > legend");
      return String(legend?.textContent || "").trim().slice(0, 80);
    } catch {
      return "";
    }
  };
  const hasSensitiveAncestor = (node) => {
    try {
      return Boolean(
        node?.hasAttribute?.("data-sensitive") ||
          node?.hasAttribute?.("data-private") ||
          node?.closest?.("[data-sensitive],[data-private]")
      );
    } catch {
      return false;
    }
  };

  let el = document.activeElement;
  const hostHints = [];
  let hostSensitive = false;
  let hostAc = "";
  let hostFieldFallback = "";
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    if (hasSensitiveAncestor(el)) hostSensitive = true;
    const hName = String(el.getAttribute?.("name") || "").trim();
    const hId = String(el.id || "").trim();
    const hAria = String(el.getAttribute?.("aria-label") || "").trim();
    const hPh = String(el.getAttribute?.("placeholder") || "").trim();
    const hAc = String(el.getAttribute?.("autocomplete") || "").toLowerCase();
    const hTest = String(el.getAttribute?.("data-testid") || "").trim();
    const hLabel = getLabelText(el);
    const hLegend = getLegendText(el);
    if (hAc) hostAc += ` ${hAc}`;
    if (!hostFieldFallback) hostFieldFallback = hAria || hLabel || hPh || hName || hId;
    hostHints.push(hName, hId, hAria, hPh, hTest, hLabel, hLegend);
    el = el.shadowRoot.activeElement;
  }
  if (!el || el === document.body || el === document.documentElement) return null;
  const tag = String(el.tagName || "").toLowerCase();
  const isEditable = tag === "input" || tag === "textarea" || tag === "select" || Boolean(el.isContentEditable);
  if (!isEditable) return null;

  const label = getLabelText(el);
  const legend = getLegendText(el);
  const type = String(el.getAttribute?.("type") || el.type || "").toLowerCase();
  const ariaLabel = String(el.getAttribute?.("aria-label") || "").trim().slice(0, 80);
  const placeholder = String(el.getAttribute?.("placeholder") || "").trim().slice(0, 80);
  const name = String(el.getAttribute?.("name") || "").trim().slice(0, 64);
  const id = String(el.id || "").trim().slice(0, 64);
  const testId = String(el.getAttribute?.("data-testid") || "").trim().slice(0, 64);
  const ac = `${String(el.getAttribute?.("autocomplete") || "").toLowerCase()} ${hostAc}`;
  const inputMode = String(el.getAttribute?.("inputmode") || el.inputMode || "").toLowerCase();
  const pattern = String(el.getAttribute?.("pattern") || "");
  const rawMaxLen = el.getAttribute?.("maxlength");
  const maxLength = rawMaxLen !== null && rawMaxLen !== undefined && rawMaxLen !== "" ? Number(rawMaxLen) : -1;
  let webkitTextSecurity = "";
  try {
    const cs = window.getComputedStyle?.(el);
    webkitTextSecurity = String(cs?.webkitTextSecurity || cs?.getPropertyValue?.("-webkit-text-security") || "").toLowerCase();
  } catch {
    /* ignore */
  }
  const sensitiveAttr = hostSensitive || hasSensitiveAncestor(el);
  const field = ariaLabel || label || placeholder || name || id || hostFieldFallback || tag;

  const isNumericInput = inputMode === "numeric" || type === "tel" || type === "number" || /\[0-9\]|\\d/.test(pattern);
  const isOtpBox =
    (Number.isFinite(maxLength) && maxLength === 1 && (type === "" || type === "text" || type === "tel" || type === "number")) ||
    (Number.isFinite(maxLength) && maxLength >= 1 && maxLength <= 8 && isNumericInput);

  const combinedHints = `${name} ${id} ${ariaLabel} ${placeholder} ${label} ${testId} ${legend} ${hostHints.join(" ")}`.replace(
    /([a-z0-9])([A-Z])/g,
    "$1 $2"
  );
  const elId = getElId(el);
  try {
    const root = el.getRootNode?.();
    if (root && root !== document && typeof root.querySelectorAll === "function") {
      for (const pwEl of root.querySelectorAll('input[type="password"]')) {
        sensitiveEls.add(pwEl);
      }
    }
  } catch {
    /* ignore */
  }
  const isSensitive =
    sensitiveEls.has(el) ||
    type === "password" ||
    type === "hidden" ||
    /(password|one-time-code|cc-)/.test(ac) ||
    (webkitTextSecurity && webkitTextSecurity !== "none") ||
    isOtpBox ||
    sensitiveAttr ||
    sensitiveRe.test(combinedHints);

  if (isSensitive) {
    sensitiveEls.add(el);
    return { tag, type: type || "text", field, redacted: true, elId };
  }

  let fullValue = "";
  if (tag === "select") {
    const opt = el.selectedOptions && el.selectedOptions[0];
    fullValue = String(opt?.textContent || el.value || "").trim();
  } else if (tag === "input" && (type === "checkbox" || type === "radio")) {
    fullValue = el.checked ? "checked" : "unchecked";
  } else if (el.isContentEditable) {
    fullValue = String(el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
  } else {
    fullValue = String(el.value || "").trim();
  }

  if (fullValue && valueSecretRe.test(fullValue.slice(0, 2048))) {
    sensitiveEls.add(el);
    return {
      tag,
      type: type || (el.isContentEditable ? "contenteditable" : "text"),
      field,
      redacted: true,
      elId,
    };
  }

  return {
    tag,
    type: type || (el.isContentEditable ? "contenteditable" : "text"),
    field,
    redacted: false,
    valuePreview: fullValue.slice(0, 80),
    elId,
  };
}

export class TakeoverJournal {
  constructor({ takeoverId, session, files = null }) {
    this.takeoverId = takeoverId;
    this.session = session;
    this.files = files;
    this.startedAtMs = Date.now();
    this.startedAt = new Date(this.startedAtMs).toISOString();
    this._started = false;
    this._startPromise = null;
    this.finalized = false;

    this.before = null;
    this.beforeDownloads = null;
    this.lastObservedUrl = "";
    this.activeInputDirty = false;
    this.lastInputPage = null;

    this.navigations = [];
    this.clicks = [];
    this.inputs = [];
    this.keys = [];
    this.tabEvents = [];
    this._seenTabEvents = new WeakMap();
    this._frozenPage = undefined;
    this.viewportChanged = null;
    this.totalEvents = 0;

    this._pendingOps = new Set();
    this._inputByElId = new Map();
    this._attachedContext = null;
    this._pageListeners = new Map();
    this._onContextPage = null;
  }

  start() {
    if (this._startPromise) return this._startPromise;
    if (this.finalized) return Promise.resolve();
    this._started = true;
    this._startPromise = (async () => {
      this.before = await captureSessionPageSnapshot(this.session, { human: true });
      if (this.finalized) return;
      this.lastObservedUrl = this.before.url || "";
      if (this.files && typeof this.files.snapshotDownloadsDir === "function") {
        try {
          this.beforeDownloads = await this.files.snapshotDownloadsDir(this.session.id);
        } catch {
          this.beforeDownloads = null;
        }
      }
      if (this.finalized) return;
      this.#attachContextListeners(this.session.context);
      await this.#seedSensitiveOnOpenPages();
    })();
    return this._startPromise;
  }

  #seedSensitiveOnPage(pg) {
    if (this.finalized || !pg || typeof pg.evaluate !== "function") return Promise.resolve();
    return this.#trackOp(withTimeout(pg.evaluate(seedSensitiveElementsInPage), INSPECT_TIMEOUT_MS, null));
  }

  async #seedSensitiveOnOpenPages() {
    const ctx = this.session?.context;
    if (!ctx || typeof ctx.pages !== "function") return;
    const open = ctx.pages().filter((p) => typeof p.isClosed !== "function" || !p.isClosed());
    if (open.length === 0) return;
    await Promise.all(open.map((pg) => this.#seedSensitiveOnPage(pg)));
  }

  #attachContextListeners(ctx) {
    if (!ctx || typeof ctx.on !== "function") return;
    this._attachedContext = ctx;
    const attachPage = (pg) => {
      if (!pg || typeof pg.on !== "function" || this._pageListeners.has(pg)) return;
      const onNav = (frame) => {
        if (this.finalized) return;
        try {
          if (typeof pg.mainFrame === "function" && frame && frame !== pg.mainFrame()) return;
          const rawUrl = typeof frame?.url === "function" ? frame.url() : typeof pg.url === "function" ? pg.url() : "";
          this.recordNavigation(rawUrl, "page");
          void this.#seedSensitiveOnPage(pg);
        } catch {
          /* ignore */
        }
      };
      const onDomReady = () => {
        if (this.finalized) return;
        void this.#seedSensitiveOnPage(pg);
      };
      const onClose = () => {
        if (this.finalized) return;
        this._pageListeners.delete(pg);
        this.recordTabEvent("closed", typeof pg.url === "function" ? pg.url() : "", undefined, pg);
      };
      pg.on("framenavigated", onNav);
      pg.on("domcontentloaded", onDomReady);
      pg.on("close", onClose);
      this._pageListeners.set(pg, { onNav, onDomReady, onClose });
    };

    const existing = typeof ctx.pages === "function" ? ctx.pages() : [];
    for (const pg of existing) {
      attachPage(pg);
    }

    this._onContextPage = (newPg) => {
      if (this.finalized) return;
      attachPage(newPg);
      this.recordTabEvent("opened", typeof newPg?.url === "function" ? newPg.url() : "", openSessionPages(ctx).indexOf(newPg), newPg);
      void this.#seedSensitiveOnPage(newPg);
    };
    ctx.on("page", this._onContextPage);
  }

  #detachListeners() {
    if (this._attachedContext && this._onContextPage && typeof this._attachedContext.off === "function") {
      this._attachedContext.off("page", this._onContextPage);
    }
    this._attachedContext = null;
    this._onContextPage = null;
    for (const [pg, listeners] of this._pageListeners.entries()) {
      try {
        pg.off?.("framenavigated", listeners.onNav);
        pg.off?.("domcontentloaded", listeners.onDomReady);
        pg.off?.("close", listeners.onClose);
      } catch {
        /* ignore */
      }
    }
    this._pageListeners.clear();
  }

  #trackOp(promise) {
    this._pendingOps.add(promise);
    promise.finally(() => this._pendingOps.delete(promise));
    return promise;
  }

  recordNavigation(rawUrl, source = "page") {
    if (this.finalized) return;
    const clean = sanitizeUrlForSummary(rawUrl);
    if (!clean || clean === "about:blank") return;
    if (clean === this.lastObservedUrl) return;
    const prev = this.lastObservedUrl;
    this.lastObservedUrl = clean;
    this.totalEvents += 1;
    if (this.navigations.length < MAX_NAVIGATIONS) {
      this.navigations.push({
        from: prev,
        to: clean,
        source,
      });
    }
  }

  recordToolbarNavigation(method, rawUrl = "") {
    if (this.finalized) return;
    if (this.activeInputDirty && this.lastInputPage) {
      void this.#trackOp(this.flushActiveInput(this.lastInputPage));
    }
    if (method === "Page.navigate" && rawUrl) {
      this.recordNavigation(rawUrl, "toolbar");
      return;
    }
    if (method === "Page.reload") {
      this.totalEvents += 1;
      if (this.navigations.length < MAX_NAVIGATIONS) {
        this.navigations.push({ from: this.lastObservedUrl, to: this.lastObservedUrl, source: "reload" });
      }
    }
  }

  recordTabEvent(kind, rawUrl = "", index = undefined, page = null) {
    if (this.finalized) return;
    if (page && (kind === "opened" || kind === "closed")) {
      let seen = this._seenTabEvents.get(page);
      if (!seen) { seen = new Set(); this._seenTabEvents.set(page, seen); }
      if (seen.has(kind)) return;
      seen.add(kind);
    }
    this.totalEvents += 1;
    if (this.tabEvents.length < MAX_TAB_EVENTS) {
      const entry = { kind, ...(page ? tabIdentity(this.session, this._attachedContext || this.session.context, page) : {}) };
      const clean = sanitizeUrlForSummary(rawUrl);
      if (clean) entry.url = clean;
      if (Number.isInteger(index)) entry.index = index;
      this.tabEvents.push(entry);
    }
  }

  recordViewport(width, height) {
    if (this.finalized) return;
    const w = Math.round(Number(width) || 0);
    const h = Math.round(Number(height) || 0);
    if (w > 0 && h > 0) {
      this.viewportChanged = { width: w, height: h };
      this.totalEvents += 1;
    }
  }

  recordClickAt(page, x, y) {
    if (this.finalized) return;
    const rx = Math.round(Number(x) || 0);
    const ry = Math.round(Number(y) || 0);
    this.totalEvents += 1;

    const op = (async () => {
      if (this.activeInputDirty && this.lastInputPage) {
        await this.flushActiveInput(this.lastInputPage);
      }
      if (this.finalized) return;
      let target = null;
      if (page && typeof page.evaluate === "function") {
        target = await withTimeout(
          page.evaluate(inspectPointInPage, {
            x: rx,
            y: ry,
            sensitiveSource: SENSITIVE_FIELD_RE.source,
            valueSecretSource: SENSITIVE_VALUE_RE.source,
          }),
          INSPECT_TIMEOUT_MS,
          null
        );
      }
      if (this.finalized || this.clicks.length >= MAX_CLICKS) return;
      const entry = { x: rx, y: ry };
      if (target && typeof target === "object") {
        if (target.tag) entry.tag = target.tag;
        if (target.role) entry.role = target.role;
        if (target.text && !target.isSensitive) entry.text = target.text;
        if (target.field) entry.field = target.field;
        if (target.isSensitive) entry.redacted = true;
        if (target.href && !target.isSensitive) {
          const cleanHref = sanitizeUrlForSummary(target.href);
          if (cleanHref) entry.href = cleanHref;
        }
      }
      this.clicks.push(entry);
    })();
    void this.#trackOp(op);
  }

  noteInputActivity(page, { method = "", key = "", modifiers = 0 } = {}) {
    if (this.finalized) return;
    this.lastInputPage = page || this.lastInputPage;

    const k = String(key || "");
    if (method === "Input.dispatchKeyEvent" && (k === "Enter" || k === "Escape")) {
      this.totalEvents += 1;
      if (this.keys.length < MAX_KEYS) {
        this.keys.push(k);
      }
      if (this.activeInputDirty && this.lastInputPage) {
        void this.#trackOp(this.flushActiveInput(this.lastInputPage));
      }
      return;
    }
    if (method === "Input.dispatchKeyEvent" && k === "Tab") {
      if (this.activeInputDirty && this.lastInputPage) {
        void this.#trackOp(this.flushActiveInput(this.lastInputPage));
      }
      return;
    }

    // Any text insertion, paste shortcut, or editing key marks the focused field dirty for settled capture.
    const isPaste = (modifiers & 2 || modifiers & 4) && k.toLowerCase() === "v";
    if (method === "Input.insertText" || isPaste || (method === "Input.dispatchKeyEvent" && (k.length === 1 || k === "Backspace" || k === "Delete"))) {
      this.activeInputDirty = true;
    }
  }

  flushActiveInputBounded(page, maxWaitMs = 60) {
    if (this.finalized || !this.activeInputDirty) return Promise.resolve();
    const targetPage = page || this.lastInputPage;
    if (!targetPage) {
      this.activeInputDirty = false;
      return Promise.resolve();
    }
    const op = this.#trackOp(this.flushActiveInput(targetPage));
    return withTimeout(op, maxWaitMs, null);
  }

  async flushActiveInput(page) {
    if (this.finalized) return;
    this.activeInputDirty = false;
    const targetPage = page || this.lastInputPage;
    if (!targetPage || typeof targetPage.evaluate !== "function") return;
    const meta = await withTimeout(
      targetPage.evaluate(inspectActiveInputInPage, {
        sensitiveSource: SENSITIVE_FIELD_RE.source,
        valueSecretSource: SENSITIVE_VALUE_RE.source,
      }),
      INSPECT_TIMEOUT_MS,
      null
    );
    if (this.finalized || !meta || typeof meta !== "object") return;
    this.#upsertInputRecord(meta);
  }

  #upsertInputRecord(meta) {
    const key = `${meta.tag}:${meta.type}:${meta.field}`;
    const hasSpecificField = Boolean(meta.field && meta.field !== meta.tag);
    const hasElId =
      (typeof meta.elId === "string" && meta.elId.length > 0) || (Number.isInteger(meta.elId) && meta.elId > 0);
    let existing = hasElId ? this._inputByElId.get(meta.elId) || null : null;
    if (!existing && (!hasElId || hasSpecificField)) {
      // Match across password<->text type toggles on the same named field so revealing a password never leaks its value.
      existing =
        this.inputs.find((item) => `${item.tag}:${item.type}:${item.field}` === key) ||
        (hasSpecificField
          ? this.inputs.find(
              (item) =>
                item.tag === meta.tag &&
                item.field === meta.field &&
                (item.redacted || meta.redacted || item.type === "password" || meta.type === "password")
            )
          : null);
    }
    if (existing) {
      if (hasElId) this._inputByElId.set(meta.elId, existing);
      if (meta.redacted || existing.redacted) {
        existing.redacted = true;
        delete existing.valuePreview;
      } else {
        existing.valuePreview = meta.valuePreview || "";
      }
      return;
    }
    if (this.inputs.length >= MAX_INPUTS) return;
    this.totalEvents += 1;
    const entry = {
      tag: meta.tag,
      type: meta.type,
      field: meta.field,
    };
    if (meta.redacted) {
      entry.redacted = true;
    } else {
      entry.valuePreview = meta.valuePreview || "";
    }
    this.inputs.push(entry);
    if (hasElId) this._inputByElId.set(meta.elId, entry);
  }

  #buildHumanSummary(durationMs, after, downloads) {
    const parts = [];
    if (this.inputs.length > 0) {
      const redactedCount = this.inputs.filter((i) => i.redacted).length;
      const suffix = redactedCount > 0 ? ` (${redactedCount} redacted)` : "";
      parts.push(`filled ${this.inputs.length} field${this.inputs.length === 1 ? "" : "s"}${suffix}`);
    }
    if (this.clicks.length > 0) {
      const named = this.clicks
        .map((c) => c.text || c.field || c.tag)
        .filter(Boolean)
        .slice(0, 3);
      if (named.length > 0) {
        const quoted = named.map((n) => `"${n}"`).join(", ");
        parts.push(`clicked ${quoted}${this.clicks.length > named.length ? ` (+${this.clicks.length - named.length} more)` : ""}`);
      } else {
        parts.push(`clicked ${this.clicks.length} time${this.clicks.length === 1 ? "" : "s"}`);
      }
    }
    if (this.keys.length > 0) {
      const uniqueKeys = [...new Set(this.keys)];
      parts.push(`pressed ${uniqueKeys.join("/")}`);
    }
    if (this.navigations.length > 0) {
      const lastNav = this.navigations[this.navigations.length - 1];
      if (lastNav.source === "reload") {
        parts.push("reloaded page");
      } else if (lastNav.to) {
        parts.push(`navigated to ${lastNav.to}`);
      }
    } else if (this.before?.url && after?.url && this.before.url !== after.url) {
      parts.push(`navigated to ${after.url}`);
    }
    if (this.tabEvents.length > 0) {
      parts.push(`${this.tabEvents.length} tab change${this.tabEvents.length === 1 ? "" : "s"}`);
    }
    if (this.viewportChanged) {
      parts.push(`resized viewport to ${this.viewportChanged.width}x${this.viewportChanged.height}`);
    }
    if (downloads.length > 0) {
      parts.push(`downloaded ${downloads.map((d) => d.name).join(", ")}`);
    }
    const secs = (durationMs / 1000).toFixed(1);
    if (parts.length === 0) {
      return `User inspected the page with no recorded input changes (${secs}s).`;
    }
    return `User ${parts.join(", ")} (${secs}s).`;
  }

  freezePage(page) {
    // Preserve the human's exact page even after takeover is cleared or the stream disconnects.
    this._frozenPage = page ?? null;
  }

  discard() {
    this.finalized = true;
    this.#detachListeners();
  }

  async finalize(reason = "released") {
    if (this.finalized) return null;
    if (this.activeInputDirty && this.lastInputPage) {
      await withTimeout(this.flushActiveInput(this.lastInputPage), INSPECT_TIMEOUT_MS, null);
    }
    if (this._pendingOps.size > 0) {
      await withTimeout(Promise.allSettled([...this._pendingOps]), 200, null);
    }
    this.finalized = true;
    this.#detachListeners();

    const releasedAtMs = Date.now();
    const durationMs = Math.max(0, releasedAtMs - this.startedAtMs);
    const after = await captureSessionPageSnapshot(this.session, { human: true, frozenPage: this._frozenPage });
    if (typeof this.session?.flushDownloads === "function") {
      await withTimeout(this.session.flushDownloads(DOWNLOAD_FLUSH_TIMEOUT_MS), DOWNLOAD_FLUSH_TIMEOUT_MS + 100, null);
    }
    let downloads = [];
    if (this.files && this.beforeDownloads && typeof this.files.snapshotNewDownloads === "function") {
      try {
        downloads = await this.files.snapshotNewDownloads(this.session.id, this.beforeDownloads);
      } catch {
        downloads = [];
      }
    }

    const beforeCompact = this.before
      ? {
          url: this.before.url,
          title: this.before.title,
          tabCount: this.before.tabCount,
          activeTabIndex: this.before.activeTabIndex,
          tabId: this.before.tabId, contextGeneration: this.before.contextGeneration,
        }
      : { url: "", title: "", tabCount: 0, activeTabIndex: 0 };

    return {
      takeoverId: this.takeoverId,
      reason: String(reason || "released"),
      startedAt: this.startedAt,
      releasedAt: new Date(releasedAtMs).toISOString(),
      durationMs,
      before: beforeCompact,
      after,
      humanActions: {
        navigations: this.navigations.map((n) => ({ ...n })),
        clicks: this.clicks.map((c) => ({ ...c })),
        inputs: this.inputs.map((i) => ({ ...i })),
        keys: [...this.keys],
        tabEvents: this.tabEvents.map((t) => ({ ...t })),
        viewportChanged: this.viewportChanged ? { ...this.viewportChanged } : null,
        downloads: Array.isArray(downloads) ? downloads.map((d) => ({ ...d })) : [],
        totalEvents: this.totalEvents,
        summary: this.#buildHumanSummary(durationMs, after, downloads),
      },
      acknowledged: false,
    };
  }
}
