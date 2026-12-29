// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// The Live View journal: what the agent did, in words a person can read. It lives in session RAM
// only and dies with the session. Field values are for the verified session owner; anything that
// looks sensitive or cannot be identified is never buffered for anyone.

import crypto from "node:crypto";
import { isSensitiveFieldMeta, SENSITIVE_VALUE_RE } from "./takeover-journal.mjs";

export const JOURNAL_PAGE_SIZE = 50;
export const JOURNAL_SESSION_BYTES = 2 * 1024 * 1024;
export const JOURNAL_GLOBAL_BYTES = 32 * 1024 * 1024;

const MAX_VALUE_BYTES = 64 * 1024;
const MAX_URL_LEN = 2048;
const MAX_LABEL_LEN = 200;
const PROBE_MS = 500;
const OUTCOMES = new Set(["done", "error", "unknown"]);
const SHORT_VALUE_LEN = 2; // this short, a value is echoed only where it stands as a whole token
const ECHO_HEAD_LEN = 24; // this much of a longer value on screen is an echo
const ECHO_CUT_LEN = 8; // and this much is enough where the text stops or is ellipsized inside it
const RETIRED_FORM_LEN = 64;
const MAX_RETIRED_FORMS = 5_000;
const HIDDEN_CHARS = "•••";
const WORD_CHAR_RE = /[\p{L}\p{N}]/u;

function clip(value, max) {
  return String(value ?? "").slice(0, max);
}

function lenientDecode(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function isCardNumber(raw) {
  if (!/^[\d\s-]{13,30}$/.test(raw)) return false;
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let n = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) n = n > 4 ? n * 2 - 9 : n * 2;
    sum += n;
  }
  return sum % 10 === 0;
}

// A long unbroken run of letters and digits: keys, tokens, hashes. Word slugs are not.
function isHighEntropy(raw) {
  if (raw.length < 32 || !/^[A-Za-z0-9+/=_.~%-]+$/.test(raw)) return false;
  if (!/[A-Za-z]/.test(raw) || !/\d/.test(raw)) return false;
  const parts = raw.split(/[-_.]/);
  return !(parts.length >= 4 && parts.every((part) => /^([a-z]+|\d+)$/i.test(part)));
}

function looksSecret(raw) {
  const s = String(raw ?? "");
  return SENSITIVE_VALUE_RE.test(s) || isCardNumber(s) || isHighEntropy(s);
}

const TOKEN_PARENT_RE = /^(reset|reset-password|password-reset|token|invite|invitation|verify|verification|confirm|magic|magic-link|activate|unsubscribe)$/i;

export function safeJournalUrl(raw) {
  let url;
  try {
    url = new URL(String(raw ?? ""));
  } catch {
    return "";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "";
  let previous = "";
  const segments = url.pathname.split("/").map((segment) => {
    const decoded = lenientDecode(segment);
    const risky = segment && (TOKEN_PARENT_RE.test(previous) || SENSITIVE_VALUE_RE.test(decoded) || isHighEntropy(decoded));
    previous = decoded;
    return risky ? "[redacted]" : segment;
  });
  return clip(url.origin + segments.join("/"), MAX_URL_LEN);
}

const capturedValues = (entry) => [entry.value, entry.previousValue].filter((v) => typeof v === "string");

const flatten = (text) => text.replace(/\s+/g, " ").toLowerCase();

// The ways one value can show up in page text. No string a viewer is shown is longer than a URL,
// so only that much of a value is ever compared.
function echoForms(value) {
  const head = value.trim().slice(0, MAX_URL_LEN).replace(/[\uD800-\uDBFF]$/, "");
  if (!head) return [];
  const short = [...head].length <= SHORT_VALUE_LEN;
  const plain = head.replace(/\s+/g, " ");
  const forms = [plain, plain.replaceAll(" ", "+")];
  try {
    for (const text of [head, plain]) forms.push(encodeURIComponent(text), encodeURI(text));
  } catch {
    /* lone surrogates cannot be URL encoded */
  }
  return forms.map((form) => ({ form: form.toLowerCase(), short }));
}

const standsAlone = (text, at, length) => !WORD_CHAR_RE.test(text[at - 1] || "") && !WORD_CHAR_RE.test(text[at + length] || "");

// Plain string search: a pattern built from a 64 KiB value is slow and can be too large to compile.
function echoes(text, { form, short }) {
  const head = short ? form : form.slice(0, ECHO_CUT_LEN);
  for (let at = text.indexOf(head); at !== -1; at = text.indexOf(head, at + 1)) {
    if (short) {
      if (standsAlone(text, at, form.length)) return true;
      continue;
    }
    let length = head.length;
    while (length < form.length && text[at + length] === form[length]) length += 1;
    const rest = text.slice(at + length);
    if (length === form.length || length >= ECHO_HEAD_LEN || !rest || rest.startsWith("…") || rest.startsWith("...")) return true;
  }
  return false;
}

// Page text (a label, a URL) can repeat what was typed; a viewer must not learn a value that way.
function scrub(text, needles) {
  let out = text;
  let low = out.toLowerCase();
  for (const { form, short, headOnly } of needles) {
    if (headOnly || low.length !== out.length) continue; // cannot cut cleanly: the check below hides it all
    let at = low.indexOf(form);
    while (at !== -1) {
      let next = at + 1;
      if (!short || standsAlone(low, at, form.length)) {
        out = out.slice(0, at) + HIDDEN_CHARS + out.slice(at + form.length);
        low = out.toLowerCase();
        next = at + HIDDEN_CHARS.length;
      }
      at = low.indexOf(form, next);
    }
  }
  const haystacks = [flatten(out), flatten(lenientDecode(out))];
  return needles.some((needle) => haystacks.some((haystack) => echoes(haystack, needle))) ? "[hidden]" : out;
}

function viewerEntry(record, needles, hideAll) {
  const entry = { ...record.entry };
  if (entry.value !== undefined || entry.previousValue !== undefined || entry.valueOmitted) entry.masked = true;
  delete entry.value;
  delete entry.previousValue;
  const hide = (text) => (hideAll ? "[hidden]" : scrub(text, needles));
  if (entry.label) entry.label = hide(entry.label);
  if (entry.url) entry.url = hide(entry.url);
  if (entry.menuPath) entry.menuPath = entry.menuPath.map(hide);
  if (entry.field) entry.field = { ...entry.field, ...(entry.field.formName ? { formName: hide(entry.field.formName) } : {}) };
  return entry;
}

export class LiveJournalStore {
  constructor({ perSessionBytes = JOURNAL_SESSION_BYTES, globalBytes = JOURNAL_GLOBAL_BYTES, pageSize = JOURNAL_PAGE_SIZE } = {}) {
    this.perSessionBytes = perSessionBytes;
    this.globalBytes = globalBytes;
    this.pageSize = pageSize;
    this.maxValueBytes = Math.min(MAX_VALUE_BYTES, Math.floor(perSessionBytes / 4));
    this.totalBytes = 0;
    this.journals = new Set();
  }

  create({ onChange } = {}) {
    const journal = new LiveJournal(this, onChange);
    this.journals.add(journal);
    return journal;
  }

  enforce(journal) {
    while (journal.records.length && journal.bytes > this.perSessionBytes) journal.evictOldest();
    while (this.totalBytes > this.globalBytes) {
      let largest = null;
      for (const candidate of this.journals) {
        if (candidate.records.length && (!largest || candidate.bytes > largest.bytes)) largest = candidate;
      }
      if (!largest) return;
      largest.evictOldest();
    }
  }
}

export class LiveJournal {
  constructor(store, onChange) {
    this.store = store;
    this.onChange = onChange;
    this.records = [];
    this.bytes = 0;
    this.nextSeq = 1;
    this.version = 0;
    this.lostCount = 0;
    this.lostThroughSeq = 0;
    this.disposed = false;
    // Heads of values that left the buffer, so that later page text still cannot repeat them.
    this.retired = new Map();
    this.retiredOverflow = false;
  }

  beginAction(identity, target = {}) {
    if (this.disposed) return 0;
    const entry = {
      seq: this.nextSeq++,
      at: new Date().toISOString(),
      tabId: identity?.tabId ?? null,
      contextGeneration: identity?.contextGeneration ?? 0,
      action: clip(target.action, 32),
      state: "running",
      verified: false,
    };
    this.#describe(entry, target);
    const record = { entry, bytes: 0 };
    this.records.push(record);
    if ("value" in target) this.#setValue(record, target.value);
    this.#changed(record);
    return entry.seq;
  }

  finishAction(seq, outcome, evidence = {}) {
    if (this.disposed) return;
    const record = this.records.findLast((r) => r.entry.seq === seq);
    if (!record || record.entry.state !== "running") return;
    const { entry } = record;
    entry.state = OUTCOMES.has(outcome) ? outcome : "unknown";
    if (evidence.tabId) entry.tabId = evidence.tabId;
    if (evidence.verified !== undefined) entry.verified = Boolean(evidence.verified);
    this.#describe(entry, evidence);
    if (entry.withheld) {
      delete entry.value;
      delete entry.previousValue;
    }
    if ("value" in evidence) this.#setValue(record, evidence.value);
    this.#changed(record);
  }

  #describe(entry, target) {
    if (target.label !== undefined) entry.label = clip(target.label, MAX_LABEL_LEN);
    if (target.url !== undefined) entry.url = clip(target.url, MAX_URL_LEN);
    if (target.key !== undefined) entry.key = clip(target.key, 40);
    if (target.count !== undefined) entry.count = Number(target.count) || 0;
    if (target.menuPath?.length) entry.menuPath = target.menuPath.slice(0, 6).map((item) => clip(item, 80));
    if (target.field) {
      entry.field = {
        key: clip(target.field.key, 80),
        formKey: clip(target.field.formKey, 80),
        ...(target.field.formName ? { formName: clip(target.field.formName, 80) } : {}),
      };
    }
    if ("withheld" in target) {
      if (target.withheld) entry.withheld = target.withheld;
      else delete entry.withheld;
    }
  }

  #setValue(record, value) {
    const { entry } = record;
    delete entry.value;
    delete entry.valueOmitted;
    delete entry.previousValue;
    if (value === undefined || value === null || entry.withheld) return;
    const text = String(value);
    if (looksSecret(text)) {
      entry.withheld = "sensitive";
      return;
    }
    if (Buffer.byteLength(text) > this.store.maxValueBytes) {
      entry.valueOmitted = "too_large";
      return;
    }
    entry.value = text;
    const previous = this.#previousValue(record);
    if (previous !== undefined) entry.previousValue = previous;
  }

  // Only the agent's own earlier result on the very same field counts. Anything that makes the
  // field's content uncertain since then ends the search instead of reaching further back.
  #previousValue(record) {
    const { entry } = record;
    if (!entry.field?.key) return undefined;
    for (let i = this.records.indexOf(record) - 1; i >= 0; i -= 1) {
      const older = this.records[i].entry;
      if (older.action.startsWith("takeover")) return undefined;
      if (older.tabId !== entry.tabId || older.field?.key !== entry.field.key || older.state === "error") continue;
      if (older.state !== "done" || (older.action === "type" && !older.verified)) return undefined;
      return older.value;
    }
    return undefined;
  }

  #changed(record) {
    const size = Buffer.byteLength(JSON.stringify(record.entry));
    this.bytes += size - record.bytes;
    this.store.totalBytes += size - record.bytes;
    record.bytes = size;
    this.version += 1;
    this.store.enforce(this);
    try {
      this.onChange?.(this.version);
    } catch {
      /* a listener never breaks an action */
    }
  }

  evictOldest() {
    const record = this.records.shift();
    if (!record) return;
    this.bytes -= record.bytes;
    this.store.totalBytes -= record.bytes;
    this.lostCount += 1;
    this.lostThroughSeq = record.entry.seq;
    for (const { form, short } of capturedValues(record.entry).flatMap(echoForms)) {
      const head = form.slice(0, RETIRED_FORM_LEN);
      if (this.retired.has(head)) continue;
      if (this.retired.size >= MAX_RETIRED_FORMS) this.retiredOverflow = true;
      else this.retired.set(head, { form: head, short, headOnly: head.length < form.length });
    }
  }

  readPage(cursor, access) {
    const before = Number.isInteger(cursor) ? this.records.findIndex((r) => r.entry.seq >= cursor) : -1;
    const end = before === -1 ? this.records.length : before;
    const start = Math.max(0, end - this.store.pageSize);
    const slice = this.records.slice(start, end);
    let entries;
    if (access === "owner") {
      entries = slice.map((record) => ({ ...record.entry }));
    } else {
      const values = new Set(this.records.flatMap((record) => capturedValues(record.entry)));
      const needles = new Map(this.retired);
      for (const needle of [...values].flatMap(echoForms)) needles.set(needle.form, needle);
      const all = [...needles.values()];
      entries = slice.map((record) => viewerEntry(record, all, this.retiredOverflow));
    }
    return {
      entries,
      nextCursor: start > 0 ? slice[0]?.entry.seq ?? null : null,
      version: this.version,
      lost: this.lostCount ? { count: this.lostCount, throughSeq: this.lostThroughSeq } : null,
    };
  }

  dispose() {
    if (this.disposed) return;
    this.disposed = true;
    this.store.totalBytes -= this.bytes;
    this.store.journals.delete(this);
    this.records = [];
    this.bytes = 0;
    this.retired.clear();
  }
}

// --- Owner access ------------------------------------------------------------

const CODE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ23456789";
const PENDING_TTL_MS = 2 * 60_000;
const GRANT_TTL_MS = 30 * 60_000;
const MAX_PENDING_PER_SESSION = 5;
const MAX_GRANTS_PER_SESSION = 10;

const hashTicket = (ticket) => crypto.createHash("sha256").update(String(ticket)).digest("hex");

function approvalCode() {
  const chars = Array.from({ length: 8 }, () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]);
  return `${chars.slice(0, 4).join("")}-${chars.slice(4).join("")}`;
}

function trimOldest(map, sessionId, keep) {
  const mine = [...map].filter(([, item]) => item.sessionId === sessionId).map(([key]) => key);
  for (const key of mine.slice(0, Math.max(0, mine.length - keep))) map.delete(key);
}

// A viewer asks for values and gets a code; only the connection that created the session may
// approve it (`agbr journal approve`). The grant is bound to that viewer's connection and ticket.
export class JournalAccess {
  constructor({ now = () => Date.now() } = {}) {
    this.now = now;
    this.pending = new Map(); // code -> request
    this.grants = new Map(); // ticket hash -> grant
  }

  #prune() {
    const now = this.now();
    for (const map of [this.pending, this.grants]) {
      for (const [key, item] of map) if (item.expiresAt <= now) map.delete(key);
    }
  }

  request(session, viewerTunnelId) {
    this.#prune();
    trimOldest(this.pending, session.id, MAX_PENDING_PER_SESSION - 1);
    let code = approvalCode();
    while (this.pending.has(code)) code = approvalCode();
    const ticket = crypto.randomBytes(32).toString("base64url");
    const expiresAt = this.now() + PENDING_TTL_MS;
    this.pending.set(code, {
      sessionId: session.id, clientId: session.clientId, viewerTunnelId,
      ticketHash: hashTicket(ticket), expiresAt,
    });
    return { code, ticket, expiresAt: new Date(expiresAt).toISOString() };
  }

  // Returns the session when the caller is its creating connection, otherwise null.
  approve(code, { clientId, tunnelId, confirm, findSession }) {
    this.#prune();
    const key = String(code ?? "").trim().toUpperCase();
    const request = this.pending.get(key);
    if (!request) return null;
    const session = findSession(request.sessionId);
    if (!session || session.closed || !tunnelId || session.tunnelId !== tunnelId || session.clientId !== clientId) return null;
    if (confirm) {
      this.pending.delete(key);
      trimOldest(this.grants, session.id, MAX_GRANTS_PER_SESSION - 1);
      this.grants.set(request.ticketHash, {
        sessionId: session.id, clientId: session.clientId,
        viewerTunnelId: request.viewerTunnelId, expiresAt: this.now() + GRANT_TTL_MS,
      });
    }
    return session;
  }

  access(session, ticket, viewerTunnelId) {
    this.#prune();
    if (typeof ticket !== "string" || !ticket || !viewerTunnelId) return "viewer";
    const grant = this.grants.get(hashTicket(ticket));
    if (!grant || grant.sessionId !== session.id || grant.clientId !== session.clientId || grant.viewerTunnelId !== viewerTunnelId) {
      return "viewer";
    }
    grant.expiresAt = this.now() + GRANT_TTL_MS;
    return "owner";
  }

  revoke(sessionId, ticket) {
    const hash = hashTicket(ticket);
    if (this.grants.get(hash)?.sessionId === sessionId) this.grants.delete(hash);
    for (const [code, request] of this.pending) {
      if (request.ticketHash === hash && request.sessionId === sessionId) this.pending.delete(code);
    }
  }

  #dropWhere(match) {
    for (const map of [this.pending, this.grants]) {
      for (const [key, item] of map) if (match(item)) map.delete(key);
    }
  }

  dropSession(sessionId) {
    this.#dropWhere((item) => item.sessionId === sessionId);
  }

  dropViewer(tunnelId) {
    this.#dropWhere((item) => item.viewerTunnelId === tunnelId);
  }
}

// --- Capture -----------------------------------------------------------------

// Runs in the page, on one element handle or on all matches of a selector; anything but exactly one element
// answers null. Returns names and attributes. With `check` it also answers whether the field holds what was
// sent, without returning its content (a select returns the labels of the chosen options).
function probeInPage(target, { field = false, check = null } = {}) {
  const matches = target?.nodeType ? [target] : target;
  if (matches.length !== 1) return null;
  const [element] = matches;
  const ACTIONABLE = "button,a[href],summary,input[type=button],input[type=submit],input[type=reset],input[type=image]," +
    ["button", "link", "menuitem", "menuitemcheckbox", "menuitemradio", "tab", "option", "checkbox", "radio", "switch", "treeitem"]
      .map((role) => `[role=${role}]`).join(",");
  let el = element.localName === "label" && element.control ? element.control : element;
  // A field action judges the field itself: the row or card around it says nothing about what it holds.
  if (!(field && (el.isContentEditable || el.matches("input,textarea,select")))) el = el.closest(ACTIONABLE) || el;

  const ID = Symbol.for("agbr.journalId");
  const idOf = (node) => {
    if (!node[ID]) {
      const [a, b] = crypto.getRandomValues(new Uint32Array(2));
      Object.defineProperty(node, ID, { value: a.toString(36) + b.toString(36) });
    }
    return node[ID];
  };
  const docId = idOf(el.ownerDocument.documentElement);
  const elId = idOf(el);

  // Read back in the same synchronous step as the identity and sensitivity it is judged by.
  let readback = null;
  if (check && (!check.elId || (check.docId === docId && check.elId === elId))) {
    if (check.kind === "select") {
      if (el.selectedOptions) readback = { labels: [...el.selectedOptions].map((o) => o.label) };
    } else if (check.kind === "check") {
      const checked = el.localName === "input" ? el.checked : el.getAttribute("aria-checked") === "true";
      readback = { ok: checked === check.expected };
    } else {
      const current = el.isContentEditable ? el.innerText.replace(/\n$/, "") : el.value;
      if (typeof current === "string") {
        readback = { ok: current.replace(/\r\n?/g, "\n") === check.expected.replace(/\r\n?/g, "\n") };
      }
    }
  }

  const clean = (text) => String(text || "").replace(/\s+/g, " ").trim().slice(0, 120);
  const textOf = (node) => {
    const copy = node.cloneNode(true);
    for (const inner of copy.querySelectorAll?.("input,select,textarea,[contenteditable],script,style") || []) inner.remove();
    return clean(copy.textContent);
  };
  const root = el.getRootNode();
  const byIds = (node, attr) => clean(String(node.getAttribute(attr) || "").split(/\s+/)
    .map((id) => id && (root.getElementById?.(id) ?? el.ownerDocument.getElementById(id)))
    .filter(Boolean).map(textOf).join(" "));
  const nameOf = (node) => byIds(node, "aria-labelledby") || clean(node.getAttribute("aria-label"));

  const isButtonInput = el.matches("input[type=button],input[type=submit],input[type=reset],input[type=image]");
  const isField = (el.matches("input,textarea,select") && !isButtonInput) || el.isContentEditable;
  let label = nameOf(el) || clean([...(el.labels || [])].map(textOf).join(" "));
  if (!label && !el.isContentEditable) {
    if (isButtonInput) label = clean(el.value || el.getAttribute("alt"));
    else if (!isField && el.matches(ACTIONABLE)) label = textOf(el);
  }
  label ||= clean(el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("alt") || (isField ? el.getAttribute("name") : ""));

  const form = el.closest("form,fieldset,[role=form],[role=group],[role=dialog]");
  const legend = form?.localName === "fieldset" ? form.querySelector(":scope > legend") : null;
  const formName = form ? nameOf(form) || (legend ? textOf(legend) : "") || clean(form.getAttribute("name")) : "";

  const menuPath = [];
  for (let node = el.parentNode; node; node = node.parentNode || node.host) {
    if (node.nodeType === 1 && node.getAttribute("role") === "menu") {
      const name = nameOf(node);
      if (name) menuPath.unshift(name);
    }
  }

  const fieldset = el.closest("fieldset");
  const fieldLegend = fieldset?.querySelector(":scope > legend");
  return {
    docId,
    elId,
    readback,
    formId: form ? idOf(form) : "-",
    label,
    formName,
    menuPath,
    visible: typeof el.checkVisibility !== "function" || el.checkVisibility({ visibilityProperty: true }),
    marked: Boolean(globalThis[Symbol.for("agbr.sensitiveElements")]?.has?.(el)) || Boolean(el.closest("[data-sensitive],[data-private]")),
    meta: {
      type: el.getAttribute("type") || "",
      autocomplete: el.getAttribute("autocomplete") || "",
      name: el.getAttribute("name") || "",
      id: el.id || "",
      ariaLabel: el.getAttribute("aria-label") || "",
      placeholder: el.getAttribute("placeholder") || "",
      label,
      testId: el.getAttribute("data-testid") || "",
      legend: fieldLegend ? textOf(fieldLegend) : "",
      inputMode: el.getAttribute("inputmode") || "",
      maxLength: typeof el.maxLength === "number" ? el.maxLength : -1,
      pattern: el.getAttribute("pattern") || "",
      webkitTextSecurity: getComputedStyle(el).webkitTextSecurity || "",
    },
  };
}

async function bounded(promise) {
  let timer = null;
  try {
    return await Promise.race([
      promise,
      new Promise((resolve) => {
        timer = setTimeout(resolve, PROBE_MS, null);
        timer.unref?.();
      }),
    ]);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Neither path waits for a match. evaluateAll() is one round trip, but it loses `aria-ref=` targets; those,
// and a locator whose selector cannot be read, go through element handles.
async function evaluateOnly(locator, fn, arg) {
  const selector = locator._selector;
  if (typeof selector === "string" && !selector.includes("aria-ref=")) return locator.evaluateAll(fn, arg);
  const handles = await locator.elementHandles();
  try {
    return handles.length === 1 ? await handles[0].evaluate(fn, arg) : null;
  } finally {
    for (const handle of handles) void handle.dispose().catch(() => {});
  }
}

async function evaluateTarget(locate, target, fn, arg) {
  if (target === undefined || target === null) return null;
  try {
    return await bounded(evaluateOnly(locate(target), fn, arg));
  } catch {
    return null;
  }
}

function describeElement(info) {
  if (!info) return { label: "", withheld: "unidentified" };
  const label = looksSecret(info.label) ? "" : info.label;
  const sensitive = info.marked || isSensitiveFieldMeta(info.meta);
  return {
    label,
    menuPath: info.menuPath,
    field: {
      key: `${info.docId}|${info.elId}`,
      formKey: `${info.docId}|${info.formId}`,
      formName: looksSecret(info.formName) ? "" : info.formName,
    },
    withheld: sensitive ? "sensitive" : !info.visible || !label ? "unidentified" : null,
  };
}

const FIELD_METHODS = new Set(["fill", "type", "select", "check", "clear"]);
const NAVIGATION_METHODS = new Set(["goto", "reload", "back", "forward", "openLink"]);
const TAB_ACTIONS = { switchTab: "tab_switch", closeTab: "tab_close" };
const SAFE_KEY_RE =
  /^(?:(?:Control|Meta|Alt|Shift|ControlOrMeta)\+)*(?:Enter|Tab|Escape|Backspace|Delete|Home|End|PageUp|PageDown|Arrow(?:Up|Down|Left|Right)|F\d{1,2})$|^(?:(?:Control|Meta|Alt|ControlOrMeta)\+)+(?:Shift\+)?[A-Za-z]$/;

const NOOP = async () => {};

const pageUrl = (page) => {
  try {
    return String(page?.url?.() ?? "");
  } catch {
    return "";
  }
};

async function startField({ journal, identity, method, args, page, locate }) {
  const target = args[0];
  const sent = method === "clear" ? "" : method === "check" ? (args[1] ?? true ? "checked" : "unchecked")
    : method === "select" ? undefined : String(args[1] ?? "");
  const urlBefore = pageUrl(page);
  const before = await evaluateTarget(locate, target, probeInPage, { field: true });
  const seen = describeElement(before);
  // No value while the action runs: the field can still turn out to be sensitive or be swapped.
  const seq = journal.beginAction(identity, { action: method, ...seen });
  return async (outcome) => {
    // An element that was not there before is only trusted if the document did not change under it.
    const trusted = Boolean(before) || pageUrl(page) === urlBefore;
    const kind = method === "select" ? "select" : method === "check" ? "check" : "text";
    const check = outcome === "done" && !(before && seen.withheld)
      ? { kind, expected: kind === "check" ? sent === "checked" : sent ?? "", docId: before?.docId ?? null, elId: before?.elId ?? null }
      : null;
    // One page call: identity, sensitivity and read-back describe the same element at the same instant.
    const after = trusted ? await evaluateTarget(locate, target, probeInPage, { field: true, check }) : null;
    const same = after && (!before || (after.docId === before.docId && after.elId === before.elId));
    if (!same) return journal.finishAction(seq, outcome, { withheld: seen.withheld || "unidentified" });
    const now = describeElement(after);
    const result = after.readback;
    // A field that merely got hidden by the action stays readable; one that turned sensitive does not.
    const evidence = !before ? now : now.withheld === "sensitive" ? { withheld: now.withheld } : {};
    if (!(before && seen.withheld) && !evidence.withheld) {
      if (sent !== undefined) evidence.value = sent;
      if (outcome === "done") {
        if (kind === "select" && result?.labels) {
          evidence.value = result.labels.join(", ");
          evidence.verified = true;
        } else {
          evidence.verified = Boolean(result?.ok);
        }
      }
    }
    journal.finishAction(seq, outcome, evidence);
  };
}

async function startPointer({ journal, identity, method, args, page, locate }, extra) {
  const target = method === "press" ? args[1] : args[0];
  const urlBefore = pageUrl(page);
  const before = await evaluateTarget(locate, target, probeInPage);
  const name = (info) => {
    if (!info) return {};
    const { label, menuPath } = describeElement(info);
    return { label, menuPath };
  };
  const seq = journal.beginAction(identity, { ...extra, ...name(before) });
  return async (outcome) => {
    const late = !before && target !== undefined && pageUrl(page) === urlBefore
      ? await evaluateTarget(locate, target, probeInPage) : null;
    journal.finishAction(seq, outcome, name(late));
  };
}

function startNavigation({ journal, identity, method, args, page }) {
  const action = method === "openLink" ? "goto" : method;
  const seq = journal.beginAction(identity, { action, ...(method === "goto" ? { url: safeJournalUrl(args[0]) } : {}) });
  return async (outcome) => {
    journal.finishAction(seq, outcome, outcome === "done" ? { url: safeJournalUrl(pageUrl(page)) } : {});
  };
}

function startTab({ journal, identity, method, args }) {
  const url = method === "newTab" && args[0] ? safeJournalUrl(args[0]) : "";
  const action = method === "newTab" ? (url ? "goto" : "tab_new") : TAB_ACTIONS[method];
  const seq = journal.beginAction(identity, { action, ...(url ? { url } : {}) });
  return async (outcome, result) => {
    journal.finishAction(seq, outcome, {
      ...(result?.tabId ? { tabId: result.tabId } : {}),
      ...(method !== "closeTab" && result?.url ? { url: safeJournalUrl(result.url) } : {}),
    });
  };
}

function startPlain({ journal, identity }, target) {
  const seq = journal.beginAction(identity, target);
  return async (outcome) => journal.finishAction(seq, outcome);
}

function start(context) {
  const { method, args } = context;
  if (FIELD_METHODS.has(method)) return startField(context);
  if (NAVIGATION_METHODS.has(method)) return startNavigation(context);
  if (method === "newTab" || TAB_ACTIONS[method]) return startTab(context);
  switch (method) {
    case "click":
    case "dblclick":
      return startPointer(context, { action: method });
    case "dragAndDrop":
      return startPointer(context, { action: "drag" });
    case "setInputFiles":
      return startPointer(context, { action: "upload", count: Array.isArray(args[1]) ? args[1].length : 0 });
    case "press": {
      const key = String(args[0] ?? "");
      return startPointer(context, { action: "press", ...(SAFE_KEY_RE.test(key) ? { key } : {}) });
    }
    case "mouseClick":
      return startPlain(context, { action: "mouse_click" });
    case "eval":
      return startPlain(context, { action: "script" });
    default:
      return NOOP; // reads and waits are technical detail, not journal actions
  }
}

// Journals one browser operation. The returned finish(outcome, result) settles it; neither step throws.
export async function beginSdkAction(context) {
  if (!context.journal) return NOOP;
  let finish;
  try {
    finish = await start(context);
  } catch {
    return NOOP;
  }
  return async (outcome, result) => {
    try {
      await finish(outcome, result);
    } catch {
      /* the journal never changes what the action returns */
    }
  };
}

// Classic (@playwright/mcp) tool calls, expressed as the same operations.
function classicOperations(tool, args) {
  switch (tool) {
    case "browser_navigate":
      return [["goto", [args.url]]];
    case "browser_navigate_back":
      return [["back", []]];
    case "browser_click":
      return [[args.doubleClick ? "dblclick" : "click", [args.target]]];
    case "browser_type":
      return [
        [args.slowly ? "type" : "fill", [args.target, args.text]],
        ...(args.submit ? [["press", ["Enter", args.target]]] : []),
      ];
    case "browser_fill_form":
      return (Array.isArray(args.fields) ? args.fields : []).map((field) => {
        if (field?.type === "checkbox" || field?.type === "radio") return ["check", [field.target, field.value === "true"]];
        if (field?.type === "combobox") return ["select", [field.target]];
        return ["fill", [field?.target, field?.value]];
      });
    case "browser_select_option":
      return [["select", [args.target]]];
    case "browser_press_key":
      return [["press", [args.key]]];
    case "browser_evaluate":
    case "browser_run_code_unsafe":
      return [["eval", []]];
    case "browser_file_upload":
      return [["setInputFiles", [undefined, args.paths]]];
    case "browser_drop":
      return [["setInputFiles", [args.target, args.paths]]];
    case "browser_drag":
      return [["dragAndDrop", [args.startTarget]]];
    case "browser_mouse_click_xy":
      return [["mouseClick", []]];
    case "browser_tabs": {
      const method = { new: "newTab", select: "switchTab", close: "closeTab" }[args.action];
      return method ? [[method, method === "newTab" ? [args.url] : []]] : [];
    }
    default:
      return [];
  }
}

export async function beginClassicAction({ journal, identity, tool, args, page }) {
  if (!journal) return NOOP;
  const locate = (target) => page.locator(/^(f\d+)?e\d+$/.test(target) ? `aria-ref=${target}` : target);
  const finishers = [];
  for (const [method, opArgs] of classicOperations(String(tool), args || {})) {
    finishers.push(await beginSdkAction({ journal, identity, method, args: opArgs, page, locate }));
  }
  return async (outcome, result) => {
    // One failed call with several fields: which of them were applied is not known.
    const each = outcome === "error" && finishers.length > 1 ? "unknown" : outcome;
    for (const finish of finishers) await finish(each, result);
  };
}
