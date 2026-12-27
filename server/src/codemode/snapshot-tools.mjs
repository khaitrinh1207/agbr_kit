// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Compact views over Playwright's ariaSnapshotJSON({ mode: "ai" }) tree: interactive element lists,
// search, ref-keyed state diffs and closest-match candidates. Input values are never emitted.

const INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "textbox",
  "searchbox",
  "checkbox",
  "radio",
  "combobox",
  "listbox",
  "option",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "tab",
  "switch",
  "slider",
  "spinbutton",
  "treeitem",
]);
// Roles whose text is the user's input (passwords, OTPs, typed values).
const VALUE_ROLES = new Set(["textbox", "searchbox", "combobox", "spinbutton", "slider"]);
const CONTEXT_ROLES = new Set(["heading"]);
const FLAG_STATES = ["disabled", "expanded", "selected", "pressed", "required", "invalid", "readonly"];
const COLLAPSE_KEEP = 3;
const MAX_TEXT_CHARS = 80;
const MAX_NAME_CHARS = 120;
const MAX_PATH_NAME_CHARS = 40;
const MAX_PATTERN_SOURCE = 512;
const MIN_TERM_LENGTH = 3;

export const DEFAULT_MAX_ITEMS = 200;
export const DEFAULT_MAX_DIFF_LINES = 40;
export const DEFAULT_MAX_CANDIDATES = 8;
export const DEFAULT_MAX_FIND_RESULTS = 10;
export const DEFAULT_MAX_LINKS = 8;
export const MAX_FIND_RESULTS = 50;

function isNode(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value) && typeof value.role === "string";
}

function clip(text, max = MAX_TEXT_CHARS) {
  const clean = String(text).replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

// insideValue: the node is, or sits inside, a control whose content is user input (rich-text editors).
function ownText(node, insideValue) {
  if (insideValue) return "";
  if (typeof node.text === "string") return clip(node.text);
  const strings = Array.isArray(node.children) ? node.children.filter((c) => typeof c === "string") : [];
  return strings.length ? clip(strings.join(" ")) : "";
}

function pathLabel(node) {
  if (typeof node.name === "string" && node.name) return `${node.role} ${JSON.stringify(clip(node.name, MAX_PATH_NAME_CHARS))}`;
  return node.role === "generic" || node.role === "none" ? "" : node.role;
}

export function flattenAriaTree(nodes) {
  const entries = [];
  const walk = (list, path, parentIsValue) => {
    if (!Array.isArray(list)) return;
    for (const node of list) {
      if (!isNode(node)) continue;
      const insideValue = parentIsValue || VALUE_ROLES.has(node.role);
      if (typeof node.ref === "string" && node.ref) {
        entries.push({
          ref: node.ref,
          role: node.role,
          name: typeof node.name === "string" ? clip(node.name, MAX_NAME_CHARS) : "",
          text: ownText(node, insideValue),
          checked: node.checked,
          level: node.level,
          flags: FLAG_STATES.filter((key) => node[key] === true),
          cursor: node.cursor,
          box: node.box,
          path: path.slice(-3).join(" > "),
        });
      }
      const label = pathLabel(node);
      walk(node.children, label ? [...path, label] : path, insideValue);
    }
  };
  walk(nodes, [], false);
  return entries;
}

function isInteractive(entry) {
  return INTERACTIVE_ROLES.has(entry.role) || (entry.cursor === "pointer" && Boolean(entry.name || entry.text));
}

function isListed(entry) {
  return isInteractive(entry) || CONTEXT_ROLES.has(entry.role) || (entry.role === "form" && Boolean(entry.name));
}

export function describeEntry(entry) {
  let line = `${entry.ref} ${entry.role}`;
  if (entry.name) line += ` ${JSON.stringify(entry.name)}`;
  if (entry.checked === true) line += " [checked]";
  else if (entry.checked === "mixed") line += " [checked=mixed]";
  for (const flag of entry.flags) line += ` [${flag}]`;
  if (entry.level) line += ` [level=${entry.level}]`;
  if (entry.text && !entry.name) line += `: ${entry.text}`;
  return line;
}

function inViewport(box, viewport) {
  if (!box) return true;
  return (
    box.width > 0 &&
    box.height > 0 &&
    box.x < viewport.width &&
    box.x + box.width > 0 &&
    box.y < viewport.height &&
    box.y + box.height > 0
  );
}

// Unlabeled controls (OTP boxes, bare inputs) are never grouped: each needs its own ref.
function groupKey(entry) {
  const label = entry.name || entry.text;
  return label ? `${entry.role}|${label.replace(/\d+/g, "{n}")}` : "";
}

function collapseRepeats(entries) {
  const totals = new Map();
  for (const entry of entries) {
    const key = groupKey(entry);
    if (key) totals.set(key, (totals.get(key) || 0) + 1);
  }
  const seen = new Map();
  const lines = [];
  for (const entry of entries) {
    const key = groupKey(entry);
    if (!key) {
      lines.push(describeEntry(entry));
      continue;
    }
    const index = seen.get(key) || 0;
    seen.set(key, index + 1);
    if (index >= COLLAPSE_KEEP) continue;
    lines.push(describeEntry(entry));
    const total = totals.get(key);
    if (index === COLLAPSE_KEEP - 1 && total > COLLAPSE_KEEP) {
      const [role, pattern] = key.split("|");
      lines.push(`… +${total - COLLAPSE_KEEP} more ${role}${pattern ? ` "${pattern}"` : ""}`);
    }
  }
  return lines;
}

function capElementLines(lines, maxItems) {
  const kept = [];
  let shown = 0;
  let hidden = 0;
  for (const line of lines) {
    const isSummary = line.startsWith("…");
    if (shown >= maxItems) {
      if (!isSummary) hidden += 1;
      continue;
    }
    kept.push(line);
    if (!isSummary) shown += 1;
  }
  if (hidden > 0) kept.push(`… +${hidden} more (raise maxItems or use find())`);
  return kept;
}

export function formatElements(entries, { viewport = null, collapse = true, maxItems = DEFAULT_MAX_ITEMS } = {}) {
  let listed = entries.filter(isListed);
  let outside = 0;
  if (viewport) {
    const visible = listed.filter((entry) => inViewport(entry.box, viewport));
    outside = listed.length - visible.length;
    listed = visible;
  }
  const lines = capElementLines(collapse ? collapseRepeats(listed) : listed.map(describeEntry), maxItems);
  if (outside > 0) lines.push(`… ${outside} more outside the viewport (use find() or scroll)`);
  return lines.join("\n");
}

function toRegExp(pattern) {
  if (pattern instanceof RegExp) return new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, ""));
  if (pattern && typeof pattern === "object" && pattern.__bbType === "RegExp") {
    const source = String(pattern.source ?? "");
    if (source.length > MAX_PATTERN_SOURCE) return null;
    try {
      return new RegExp(source, String(pattern.flags ?? "").replace(/[gy]/g, ""));
    } catch {
      return null;
    }
  }
  return null;
}

function textMatcher(query) {
  const re = toRegExp(query);
  if (re) return (value) => Boolean(value) && re.test(value);
  const needle = String(query ?? "").toLowerCase();
  return (value) => Boolean(value) && value.toLowerCase().includes(needle);
}

export function findElements(entries, query, { role = "", maxResults = DEFAULT_MAX_FIND_RESULTS, offset = 0, preferExact = false } = {}) {
  const matches = textMatcher(query);
  const hits = entries.filter((entry) => (!role || entry.role === role) && (matches(entry.name) || matches(entry.text)));
  if (preferExact && typeof query === "string") {
    const needle = query.trim().toLowerCase();
    const exact = e => (e.name || e.text || "").trim().toLowerCase() === needle;
    hits.sort((a, b) => Number(exact(b)) - Number(exact(a)));
  }
  const start = Number.isSafeInteger(offset) && offset > 0 ? offset : 0;
  const limit = Math.min(MAX_FIND_RESULTS, Math.max(1, Math.trunc(Number(maxResults)) || DEFAULT_MAX_FIND_RESULTS));
  return {
    total: hits.length,
    matches: hits.slice(start, start + limit).map((entry) => ({
      ref: entry.ref,
      role: entry.role,
      name: entry.name,
      ...(entry.text && !entry.name ? { text: entry.text } : {}),
      path: entry.path,
    })),
  };
}

// Function words say nothing about a goal, yet they are rare in link labels and would otherwise score high.
const GOAL_STOPWORDS = new Set(["a", "an", "and", "at", "by", "for", "from", "in", "into", "of", "on", "or", "the", "to", "with"]);
const UNSEGMENTED_SCRIPT = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}]/u;
const FULL_MATCH = 0.9;

// Version numbers ("2.5") and one-letter names with a symbol ("C++", "C#") stay whole.
function wordsOf(text) {
  return String(text).normalize("NFC").toLowerCase()
    .match(/\p{N}+(?:\.\p{N}+)+|(?<![\p{L}\p{M}\p{N}])\p{L}[+#]+|[\p{L}\p{M}\p{N}]+/gu) || [];
}

function goalTerms(goal) {
  const words = [...new Set(wordsOf(goal))];
  const terms = words.filter((word) => !GOAL_STOPWORDS.has(word));
  return terms.length ? terms : words;
}

// "table" ~ "tables", but not "new" ~ "news".
function isPluralPair(a, b) {
  const [short, long] = a.length < b.length ? [a, b] : [b, a];
  return short.length > MIN_TERM_LENGTH && long === `${short}s`;
}

// 1 exact, 0.9 plural, 0.6 longer form ("java" ~ "javascript"), 0.4 shared beginning ("querying" ~ "queries"), 0 none.
function termStrength(term, words) {
  if (words.includes(term)) return 1;
  if (words.some((word) => isPluralPair(term, word))) return FULL_MATCH;
  if (UNSEGMENTED_SCRIPT.test(term) && words.some((word) => word.includes(term))) return FULL_MATCH;
  if (term.length >= MIN_TERM_LENGTH && words.some((word) => word.startsWith(term))) return 0.6;
  return term.length >= 5 && words.some((word) => word.startsWith(term.slice(0, 4))) ? 0.4 : 0;
}

function urlWords(url) {
  try {
    return wordsOf(decodeURIComponent(new URL(url).pathname));
  } catch {
    return wordsOf(url);
  }
}

/** Links that match the goal, best first. `covers`: the label or URL path contains every goal word. */
export function scoreLinks(links, goal) {
  const terms = goalTerms(goal);
  const exactLabel = wordsOf(goal).join(" ");
  const items = links.map((link, index) => {
    const label = wordsOf(link.text);
    const [text, path, section] = [label, urlWords(link.url), wordsOf(link.section)].map((words) =>
      terms.map((term) => termStrength(term, words))
    );
    return {
      link,
      index,
      exact: exactLabel !== "" && label.join(" ") === exactLabel,
      covers: terms.length > 0 && terms.every((_, i) => Math.max(text[i], path[i]) >= FULL_MATCH),
      strengths: terms.map((_, i) => text[i] * 3 + path[i] + section[i] / 2),
    };
  });
  // Words found on few links identify the target; words on every link do not.
  const weights = terms.map((_, i) => 1 + Math.log((items.length + 1) / (items.filter((item) => item.strengths[i] > 0).length + 1)));
  const seenUrls = new Set();
  return items
    .map((item) => ({ ...item, score: item.strengths.reduce((sum, strength, i) => sum + strength * weights[i], 0) }))
    .filter((item) => terms.length === 0 || item.score > 0)
    .sort((a, b) => b.exact - a.exact || b.covers - a.covers || b.score - a.score
      || (terms.length ? a.link.text.length - b.link.text.length : 0) || a.index - b.index)
    .filter(({ link }) => !seenUrls.has(link.url) && seenUrls.add(link.url));
}

export function rankLinks(links, goal, { maxResults = DEFAULT_MAX_LINKS } = {}) {
  const limit = Math.min(MAX_FIND_RESULTS, Math.max(1, Math.trunc(Number(maxResults)) || DEFAULT_MAX_LINKS));
  return scoreLinks(links, goal).slice(0, limit).map((item) => item.link);
}

export function elementStateMap(entries) {
  const map = new Map();
  for (const entry of entries) {
    if (isListed(entry) || entry.name || entry.text) map.set(entry.ref, describeEntry(entry));
  }
  return map;
}

export function diffElementStates(prev, cur, { maxLines = DEFAULT_MAX_DIFF_LINES } = {}) {
  const added = [];
  const changed = [];
  const removed = [];
  for (const [ref, line] of cur) {
    if (!prev.has(ref)) added.push(`+ ${line}`);
    else if (prev.get(ref) !== line) changed.push(`~ ${line}`);
  }
  for (const [ref, line] of prev) {
    if (!cur.has(ref)) removed.push(`- ${line}`);
  }
  const all = [...added, ...changed, ...removed];
  const lines = all.slice(0, maxLines);
  if (all.length > maxLines) lines.push(`… +${all.length - maxLines} more changes`);
  return { added: added.length, removed: removed.length, changed: changed.length, lines };
}

function termsOf(text) {
  const stripped = String(text).replace(/^[a-z-]+=/i, "");
  return (stripped.match(/[\p{L}\p{N}]+/gu) || []).filter((t) => t.length >= MIN_TERM_LENGTH).map((t) => t.toLowerCase());
}

function targetHints(target) {
  if (typeof target === "string") return { role: "", patterns: [], terms: termsOf(target) };
  if (!target || typeof target !== "object") return { role: "", patterns: [], terms: [] };
  if (target.target && (target.frame || target.within)) return targetHints(target.target);
  const patterns = [];
  const terms = [];
  for (const key of ["name", "label", "placeholder", "text", "testId", "selector", "css", "hasText"]) {
    const value = target[key];
    const re = toRegExp(value);
    if (re) patterns.push(re);
    else if (typeof value === "string") terms.push(...termsOf(value));
  }
  return { role: typeof target.role === "string" ? target.role : "", patterns, terms };
}

function scoreCandidate(entry, { role, patterns, terms }) {
  const label = (entry.name || entry.text).toLowerCase();
  const words = label.match(/[\p{L}\p{N}]+/gu) || [];
  let score = role && entry.role === role ? 3 : 0;
  for (const re of patterns) {
    if (re.test(entry.name || entry.text)) score += 4;
  }
  for (const term of terms) {
    if (label.includes(term)) score += 4;
    else if (words.some((w) => w.length >= MIN_TERM_LENGTH && (term.includes(w) || w.startsWith(term.slice(0, 4))))) score += 2;
  }
  return score;
}

export function rankCandidates(entries, target, { limit = DEFAULT_MAX_CANDIDATES } = {}) {
  const pool = entries.filter(isInteractive);
  const hints = targetHints(target);
  const scored = pool
    .map((entry, index) => ({ entry, index, score: scoreCandidate(entry, hints) }))
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score || a.index - b.index);
  if (scored.length === 0) return pool.slice(0, limit);
  return scored.slice(0, limit).map((item) => item.entry);
}
