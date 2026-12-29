// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

export const BROWSER_EXECUTE_DESCRIPTION = `Run async JS/TS against remote Chromium. Batch browser calls; return compact data. browser_docs has signatures and rarer methods.
Targets: "css", {css,nth}, {ref}, {role,name}, {label}, {text}, {within,target}, {frame,target}. Match one element, or read many with allTexts. Prefer semantic targets.
Chain steps: await browser.openLink("Tutorial"); return browser.read({query:["CREATE TABLE"]})
Results are plain data. New tab: const p=browser.waitForPopup(); await browser.click(t); await p; // browser.* now acts on the new tab; p.title() fails
Forms: fill, read values back, stop if one differs, submit, then return browser.text("body",{pierce:true}).
If an error lists actionsAlreadyRun, check the page; never resend them.
browser methods:
- openLink(goal): follow the best link; links(goal): ranked [{text,url}]
- read({heading?,query?}): section or passages; a miss lists headings and links
- steps: verified batch
- goto, reload, back, url, title, setViewport, detectChallenge
- find, snapshot({interactive:true}), text, html, value, attr, allTexts, allAttrs, count, isVisible, isChecked, isDisabled
- click, fill, type, clear, select, check, hover, press, scroll, dragAndDrop, mouseClick
- waitFor, waitForLoadState, waitForURL, waitForText, waitForResponse, waitForPopup, waitForDownload, sleep, eval(fn,arg?,{frame?})
- screenshot, pdf, setInputFiles, downloads, previewFile, exportFile
- console, network, websockets, mockRoute, abortRoute
- tabs, newTab, switchTab, closeTab, cookies, storageState, handleDialog, emulateMedia, resetContext`;

const DOC_SECTIONS = Object.freeze({
  navigation: `// Topic: navigation
// Present only on human-verification pages. blocking: the page is covered/replaced. handoff: a person in Live View can pass it.
// handoff=true: wait a few seconds, re-check with detectChallenge(); if still there, browser_live_view({ open: true }) then
// browser_wait_for_release({ waitForAcquire: true }). blocking && !handoff (cloudflare_blocked = firewall block): stop and report.
// blocking=false: a widget is on the page; continue and re-check if a submit stalls. Never solve, bypass, or retry in a loop.
type Challenge = { kind: "cloudflare" | "cloudflare_blocked" | "duckduckgo" | "google_sorry" | "recaptcha" | "hcaptcha" | "turnstile"; blocking: boolean; handoff: boolean; hint: string };
// observe (see topic "interaction"): "interactive" or "diff" adds \`elements\`, the controls in view, so no snapshot is needed after goto.
// timedOut: the new page never reached waitUntil but a blocking challenge is showing; hand off instead of retrying the goto.
type Link = { text: string; url: string; section: string }; // section: the heading above the link
interface BrowserNav {
  goto(url: string, opts?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeout?: number; observe?: Observe }): Promise<{ url: string; status: number | null; title: string; challenge?: Challenge; timedOut?: true } & Partial<Observed>>;
  // Visible http(s) links, best match for the goal first (label, then URL path and section heading); page order without a goal.
  links(goal?: string, opts?: { selector?: Target; maxResults?: number }): Promise<Link[]>;
  // goto() the best link whose label or path contains every goal word (whole words or plurals), in the same tab.
  // Otherwise throws with the closest links; pick one and goto() its url.
  // Skips links that name a state change (delete, log out, buy...) unless the goal names it. alternatives: other full matches.
  openLink(goal: string, opts?: { selector?: Target; waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeout?: number }): Promise<{ url: string; status: number | null; title: string; link: Link; alternatives?: { text: string; url: string }[]; challenge?: Challenge; timedOut?: true }>;
  reload(opts?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeout?: number }): Promise<{ url: string; title: string; challenge?: Challenge; timedOut?: true }>;
  detectChallenge(): Promise<Challenge | null>; // Re-check the current page, e.g. after a click or form submit
  // Facts the page can see (UA, webdriver, languages, timezone, locale, WebGL renderer, screen) plus notes on config
  // inconsistencies to fix. The egress IP is not checked. Reports only; agbr-kit never masks automation signals.
  fingerprint(): Promise<{ facts: Record<string, unknown>; notes: { id: string; severity: "info" | "warn"; message: string; remediation?: string }[] }>;
  back(opts?: { waitUntil?: "commit" | "domcontentloaded" | "load" | "networkidle"; timeout?: number }): Promise<{ url: string }>;
  forward(opts?: { waitUntil?: "commit" | "domcontentloaded" | "load" | "networkidle"; timeout?: number }): Promise<{ url: string }>;
  url(): Promise<string>;
  title(): Promise<string>;
  // Contexts start at 1920x1080; setViewport() with no args resets to it.
  // Also accepts setViewport({ width, height }). New tabs open at the active tab's size;
  // resetContext({ viewport }) sets the size for every page of the fresh context.
  setViewport(width: number, height: number): Promise<{ width: number; height: number }>;
  setViewport(size: { width: number; height: number }): Promise<{ width: number; height: number }>;
}`,

  interaction: `// Topic: interaction
type TextPattern = string | RegExp;
type TargetFilter = { hasText?: TextPattern; hasNotText?: TextPattern; has?: Target; hasNot?: Target; nth?: number };
type Target =
  | string // CSS or Playwright selector (e.g. "#submit", "text=Save")
  | ({ selector: string } & TargetFilter) // { css: string } means the same
  | ({ ref: string } & TargetFilter) // Ref from browser.find() / snapshot() / observe / error Candidates, incl. cross-iframe refs like "f1e2"
  | ({ role: string; name?: TextPattern; exact?: boolean } & TargetFilter)
  | ({ label: TextPattern; exact?: boolean } & TargetFilter)
  | ({ placeholder: TextPattern; exact?: boolean } & TargetFilter)
  | ({ testId: TextPattern } & TargetFilter)
  | ({ text: TextPattern; exact?: boolean } & TargetFilter)
  | { within: Target; target: Target; nth?: number } // Chained scoping inside a container locator
  | { frame: string; target: Target; nth?: number }; // { frame: "#editor", css: "p" } means the same

type KeyModifier = "Alt" | "Control" | "ControlOrMeta" | "Meta" | "Shift";

// A target must match one element. Otherwise the call fails and lists the matches ("nth 0: ..."): add nth or narrow the target.
// When a script fails after input was sent, the error has actionsAlreadyRun, url and title. Those actions are not undone:
// check the page and continue from there instead of running the script again. Input sent by browser.eval() code is not listed.
// For duplicate controls, scope by the intended item before acting, e.g.
// await browser.click({ within: "main", target: { role: "button", name: "Add" } }, { observe: "diff" });
// Verify the item and quantity against the prior cart. A dispatched click alone proves no outcome.
// Stop the batch on uncertainty. Read fresh state before any retry, especially after a timeout or takeover.
// Use a targeted screenshot only when structured observations are insufficient. Discard stale coordinates.
// After a tab crash, inspect tabs() and explicitly switchTab or newTab. Never replay pending writes.
// observe: true -> url/title/navigated/newTab/dialog after a short settle window (~150-300 ms; navigations it sees
// are awaited to domcontentloaded); "diff" -> + \`changes\` since just before the action ("+ added", "~ changed",
// "- removed" lines, max 40), or \`elements\` when the page navigated; "interactive" -> + \`elements\`.
// Changes that happen later than the settle window are not included: waitForText/waitFor, then snapshot({ diff: true }).
// Element lines look like: e12 button "Sign in" [disabled]. Values of inputs and of role=textbox editors are never included.
// The Live View Journal lists each action for the person watching; typed values are shown only to the verified session
// owner and secret-looking ones are never kept. Declare your exact model ID as model_id on browser_execute; never guess.
type Observe = true | "diff" | "interactive";
type Observed = { ok: true; url: string; title: string; navigated: boolean; newTab?: { index: number; url: string }; dialog?: { type: string; message: string; action: string }; changes?: string; elements?: string };
// missTimeout: fail after this many ms when NO element matches (default: wait the full timeout, 15000 ms).
// On a locator timeout the error message adds: Candidates (retry with { ref }): e5 button "Sign in"; ...
type ActOpts = { timeout?: number; missTimeout?: number };

interface BrowserInteract {
  // Sequential, 1–32 tuples. Stops on first failure. Each underlying operation counts toward the RPC limit.
  // Click requires existing status text to change to the expected trimmed string. No automatic replay.
  // Optional final inspect returns text, or attaches a cropped screenshot for an empty region.
  steps(plan: (["fill" | "select" | "expect", Target, string] | ["check", Target, boolean] | ["click", Target, Target, string] | ["inspect", Target])[], opts?: { diff?: boolean }): Promise<{ verified: number; changes?: [number,string,string][]; text?: string; image?: number }>;
  click(target: Target, opts?: ActOpts & { observe?: Observe; button?: "left" | "right" | "middle"; clickCount?: number; modifiers?: KeyModifier[]; position?: { x: number; y: number }; delay?: number; force?: boolean }): Promise<{ ok: true } | Observed>;
  dblclick(target: Target, opts?: ActOpts & { observe?: Observe; button?: "left" | "right" | "middle"; modifiers?: KeyModifier[]; position?: { x: number; y: number }; delay?: number; force?: boolean }): Promise<{ ok: true } | Observed>;
  fill(target: Target, value: string, opts?: ActOpts & { observe?: Observe }): Promise<{ ok: true } | Observed>;
  type(target: Target, text: string, opts?: ActOpts & { observe?: Observe; delay?: number }): Promise<{ ok: true } | Observed>;
  clear(target: Target, opts?: ActOpts & { force?: boolean }): Promise<{ ok: true }>;
  focus(target: Target, opts?: ActOpts): Promise<{ ok: true }>;
  select(target: Target, values: string | string[]): Promise<string[]>;
  check(target: Target, checked?: boolean): Promise<{ ok: true }>;
  hover(target: Target): Promise<{ ok: true }>;
  press(key: string, target?: Target): Promise<{ ok: true }>;
  // Pass { target } alone to scrollIntoView; pass { target, x, y } to scrollBy inside a container; pass { x, y } to wheel-scroll the page.
  scroll(opts: {
    x?: number;
    y?: number;
    target?: Target;
    block?: "center" | "nearest" | "start" | "end";
    inline?: "center" | "nearest" | "start" | "end";
    timeout?: number;
  }): Promise<{ ok: true; scrollLeft?: number; scrollTop?: number }>;
  dragAndDrop(source: Target, target: Target, opts?: { force?: boolean; sourcePosition?: { x: number; y: number }; targetPosition?: { x: number; y: number }; timeout?: number }): Promise<{ ok: true }>;
  mouseClick(x: number, y: number, opts?: { button?: "left" | "right" | "middle"; clickCount?: number; delay?: number }): Promise<{ ok: true; x: number; y: number }>;
  mouseMove(x: number, y: number, opts?: { steps?: number }): Promise<{ ok: true; x: number; y: number }>;
  clipboardRead(): Promise<{ text: string }>;
  clipboardWrite(text: string): Promise<{ ok: true; bytes: number }>;
  waitFor(target: Target, opts?: { state?: "visible" | "hidden" | "attached" | "detached"; timeout?: number }): Promise<{ ok: true }>;
  waitForLoadState(state?: "load" | "domcontentloaded" | "networkidle", opts?: { timeout?: number }): Promise<{ ok: true }>;
  waitForURL(pattern: TextPattern, opts?: { timeout?: number; waitUntil?: "commit" | "domcontentloaded" | "load" | "networkidle" }): Promise<{ url: string }>;
  waitForText(text: TextPattern, opts?: { exact?: boolean; timeout?: number }): Promise<{ ok: true }>;
  waitForPopup(opts?: { timeout?: number; switchTo?: boolean }): Promise<{ index: number; tabId: string; contextGeneration: number; url: string; title: string; switched: boolean }>;
  sleep(ms: number): Promise<{ ok: true; actualMs: number; clamped?: true; warning?: string }>; // clamped <= 10000ms
}`,

  inspection: `// Topic: inspection
interface BrowserInspect {
  // Default: AI-mode YAML ARIA tree with [ref=eN], cut at maxChars (default 32000) with a hint line.
  // interactive: one line per control/heading (e12 button "Sign in" [checked]), repeated siblings collapsed
  //   (… +397 more button "View {n}"; collapse: false disables), never input values. viewport: only what is on screen.
  // diff: compares the whole page with this tab's baseline, set by the last snapshot({ diff }), unscoped
  //   snapshot({ interactive }) (no selector/depth), or observe "diff"/"interactive" ("+", "~", "-" lines).
  // Text inside an editable region WITHOUT role=textbox (bare contenteditable) shows like any page text, as in snapshot().
  snapshot(opts?: { selector?: Target; maxChars?: number; depth?: number; interactive?: boolean; viewport?: boolean; collapse?: boolean; maxItems?: number; diff?: boolean }): Promise<string>;
  // Search names and visible text (case-insensitive substring or RegExp); far cheaper than reading a full snapshot.
  find(query: string | RegExp, opts?: { role?: string; selector?: Target; maxResults?: number; offset?: number; preferExact?: boolean }): Promise<{ total: number; matches: Array<{ ref: string; role: string; name: string; text?: string; path: string }> }>;
  // Read a section or a passage. Missing heading with query falls back to page search. Reuse the same options with nextOffset.
  // A miss adds the page's headings and up to 3 matching links.
  read(opts?: { selector?: Target; heading?: string; query?: string; offset?: number; maxChars?: number }): Promise<{ found: boolean; source: "page" | "heading" | "query" | "none"; text: string; nextOffset: number | null; headings?: string[]; links?: Link[] }>;
  // 1-8 queries in one call. found: all of them matched. maxChars applies to each passage (default 400).
  read(opts: { query: string[]; selector?: Target; heading?: string; maxChars?: number }): Promise<{ found: boolean; source: "page" | "heading"; passages: { query: string; found: boolean; text: string }[]; headings?: string[]; links?: Link[] }>;
  // pierce: true includes visible text from open shadow roots and slots within the target. Default: native innerText.
  text(target?: Target, opts?: { maxChars?: number; pierce?: boolean }): Promise<string>;
  html(target?: Target, opts?: { maxChars?: number }): Promise<string>;
  value(target: Target): Promise<string>;
  attr(target: Target, name: string): Promise<string | null>;
  allTexts(target: Target, opts?: { maxItems?: number; maxChars?: number }): Promise<string[]>;
  allAttrs(target: Target, name: string, opts?: { maxItems?: number }): Promise<Array<string | null>>;
  boundingBox(target: Target, opts?: { timeout?: number }): Promise<{ x: number; y: number; width: number; height: number } | null>;
  count(target: Target): Promise<number>;
  isVisible(target: Target): Promise<boolean>;
  isChecked(target: Target, opts?: { timeout?: number }): Promise<boolean>;
  isDisabled(target: Target, opts?: { timeout?: number }): Promise<boolean>;
  isEditable(target: Target, opts?: { timeout?: number }): Promise<boolean>;
  // format="png" for lossless screenshots; save=true|"name.png" stages the image to --download-dir; mask hides dynamic locators.
  // Unknown options throw. Use target for a crop. For a thumbnail, set remoteOnly: true on browser_execute:
  // const shot = await browser.screenshot({save:true, attach:false}); return browser.previewFile(shot.download.name,{maxEdge:512});
  // mouseClick uses viewport coordinates. Do not use thumbnail pixels directly.
  screenshot(opts?: { target?: Target; fullPage?: boolean; format?: "jpeg" | "png"; quality?: number; attach?: boolean; save?: boolean | string; mask?: Target[]; timeout?: number }): Promise<{ attached: boolean; index: number; bytes: number; format: "jpeg" | "png"; download?: DownloadEntry }>;
  // Runs inside Chromium page renderer (or inside an iframe when opts.frame selector is provided), never Node.
  eval<A = unknown, R = unknown>(fnOrExpr: ((arg: A) => R | Promise<R>) | string, arg?: A, opts?: { frame?: string }): Promise<R>;
  metrics(): Promise<{ url: string; domNodes?: number; domContentLoadedMs?: number | null; loadMs?: number | null; ttfbMs?: number | null; transferSize?: number | null; firstPaintMs?: number | null; firstContentfulPaintMs?: number | null; cdp: Record<string, number> }>;
}`,

  frames: `// Topic: frames
// 1. Refs from browser.snapshot() already pierce iframes (e.g. { ref: "f1e2" }).
// 2. Or target explicitly with { frame: "iframe#checkout", target: { role: "button", name: /Pay/i } }.
//    Nested frames work recursively: { frame: "iframe.outer", target: { frame: "iframe.inner", target: "#btn" } }.
// 3. Evaluate JS inside an iframe: await browser.eval(() => document.title, undefined, { frame: "iframe#checkout" });`,

  network: `// Topic: network
type TabFilter = "current" | "all" | number;
interface BrowserNetwork {
  console(opts?: { level?: "error" | "warning" | "warn" | "log" | "info"; tab?: TabFilter; limit?: number }): Promise<Array<{ tabIndex: number; level: string; text: string; location?: { url: string; lineNumber: number; columnNumber: number }; ts: number }>>;
  network(opts?: { statusMin?: number; urlIncludes?: string; urlPattern?: string | RegExp; resourceType?: string | string[]; failedOnly?: boolean; tab?: TabFilter; limit?: number }): Promise<Array<{ tabIndex: number; method: string; url: string; status: number; ok: boolean; resourceType?: string; contentType?: string; durationMs?: number; error?: string; ts: number }>>;
  websockets(opts?: { urlIncludes?: string; tab?: TabFilter; limit?: number; frameLimit?: number; includeFrames?: boolean }): Promise<Array<{
    tabIndex: number; url: string; closed: boolean; openedAt: number; closedAt: number | null; error?: string;
    totalFramesSent: number; totalFramesReceived: number;
    frames?: Array<{ dir: "sent" | "received"; isBinary: boolean; sizeBytes: number; textPreview: string; ts: number }>;
  }>>;
  dialogs(opts?: { tab?: TabFilter; limit?: number }): Promise<Array<{ tabIndex: number; type: string; message: string; defaultValue: string; action: "accept" | "dismiss"; ts: number }>>;
  clearDiagnostics(opts?: { console?: boolean; network?: boolean; websockets?: boolean; dialogs?: boolean; tab?: TabFilter }): Promise<{ ok: true; cleared: Record<string, boolean> }>;
  // Declarative host-side route interception (applies across tabs; cleared on resetContext):
  mockRoute(pattern: string | RegExp, opts?: { status?: number; headers?: Record<string, string>; body?: string; json?: unknown; contentType?: string; delayMs?: number; times?: number }): Promise<{ id: string; kind: "mock"; pattern: string }>;
  abortRoute(pattern: string | RegExp, opts?: { errorCode?: string; resourceTypes?: string[] }): Promise<{ id: string; kind: "abort"; pattern: string; errorCode: string }>;
  modifyRoute(pattern: string | RegExp, opts?: { headers?: Record<string, string>; removeHeaders?: string[] }): Promise<{ id: string; kind: "modify"; pattern: string }>;
  unroute(patternOrId?: string | RegExp): Promise<{ removed: number; remaining: number }>;
  routes(): Promise<Array<{ id: string; kind: string; pattern: string; hits: number; times: number | null }>>;
  setExtraHTTPHeaders(headers: Record<string, string>): Promise<{ ok: true; count: number }>;
  setOffline(offline: boolean): Promise<{ ok: true; offline: boolean }>;
  // Skips CORS OPTIONS preflights by default unless opts.method === "OPTIONS".
  waitForResponse(urlPattern: string | RegExp, opts?: { method?: string; status?: number; timeout?: number }): Promise<{ url: string; status: number; contentType: string; bodyPreview: string }>;
  // Save binary/JSON/CSV/PDF API responses straight to downloads (see topic "files" for DownloadEntry & localPath details).
  saveResponseBody(urlPattern: string | RegExp, opts?: { filename?: string; method?: string; status?: number; timeout?: number }): Promise<DownloadEntry & { url: string; status: number; contentType: string }>;
}`,

  tabs: `// Topic: tabs
interface BrowserTabs {
  // Keep tabId (or the whole returned handle); indexes can shift when other tabs close.
  // A closed or foreign-context handle fails with tab_gone; call tabs() to inspect current tabs.
  tabs(): Promise<Array<{ index: number; tabId: string; contextGeneration: number; url: string; title: string; active: boolean }>>;
  newTab(url?: string): Promise<{ index: number; tabId: string; contextGeneration: number; url: string }>; // enforces MAX_PAGES_PER_SESSION
  switchTab(tab: number | string | { index: number } | { tabId: string; contextGeneration?: number }): Promise<{ index: number; tabId: string; contextGeneration: number; url: string; title: string }>;
  closeTab(tab?: number | string | { index: number } | { tabId: string; contextGeneration?: number }): Promise<{ remaining: number }>; // accepts index or object returned by newTab()
  waitForPopup(opts?: { timeout?: number; switchTo?: boolean }): Promise<{ index: number; tabId: string; contextGeneration: number; url: string; title: string; switched: boolean }>;
}`,

  files: `// Topic: files
// Upload workflow (preserves client os.OpenRoot upload jail):
//   Option A: Call browser_file_upload({ paths: ["invoice.pdf"], target: "#file-input" }) directly.
//   Both upload methods preserve the sanitized basename. Each upload has its own handle.
//   Option B: Call browser_file_upload({ paths: ["invoice.pdf"], stageOnly: true }) -> returns { uploadHandles: ["upload-..."] },
//             then inside browser_execute call: await browser.setInputFiles("#file-input", ["upload-..."]);
// Download & artifact workflow:
//   - Browser downloads, saveResponseBody(), pdf(), stopTracing(), and screenshot({ save: true }) stage files on the server
//     and transfer them automatically into --download-dir via stdio mcpbridge.
//   - Guest-vs-bridge boundary: return the download object whole from browser_execute (e.g. \`return dl;\`).
interface DownloadEntry {
  name: string;
  remotePath: string; // Rewritten to workstation local path by stdio bridge on tool output
  localPath?: string; // Added by stdio bridge on tool output (not available inside QuickJS or Direct HTTP)
  sizeBytes: number;
}
interface BrowserFiles {
  // Set remoteOnly:true on browser_execute to skip automatic client transfers for that call.
  // Pass the exact download name, never a path. Text offsets are UTF-8 bytes.
  // PDF: one 1-based page, optional whitespace table. DOCX: 1-based paragraph and count.
  // XLSX: sheet name and A1 range, up to 50 rows x 16 columns. Values are cached strings or null.
  previewFile(name: string, opts?: { page?: number; table?: boolean; paragraph?: number; count?: number; sheet?: string; range?: string; offset?: number; region?: { x: number; y: number; width: number; height: number }; maxEdge?: number }): Promise<{ name: string; sizeBytes: number; kind: "text" | "image" | "binary" | "docx" | "pdf" | "xlsx"; page?: number; paragraph?: number; paragraphs?: string[]; truncated?: boolean; sheet?: string; range?: string; rows?: (string | null)[][]; text?: string; nextOffset?: number | null; index?: number; width?: number; height?: number; bytes?: number }>;
  // Opt in to transferring this original on successful completion of a remoteOnly call.
  exportFile(name: string): Promise<DownloadEntry>;
  setInputFiles(target: Target, uploadHandles: string[]): Promise<{ attached: number }>;
  waitForDownload(opts?: { timeout?: number }): Promise<DownloadEntry>;
  saveResponseBody(urlPattern: string | RegExp, opts?: { filename?: string; method?: string; status?: number; timeout?: number }): Promise<DownloadEntry & { url: string; status: number; contentType: string }>;
  pdf(opts?: { format?: string; width?: string | number; height?: string | number; landscape?: boolean; printBackground?: boolean; margin?: { top?: string; right?: string; bottom?: string; left?: string }; scale?: number; pageRanges?: string; preferCSSPageSize?: boolean; filename?: string }): Promise<DownloadEntry & { format: string }>;
  startTracing(opts?: { screenshots?: boolean; snapshots?: boolean; sources?: boolean; title?: string }): Promise<{ ok: true; active: true }>;
  stopTracing(opts?: { filename?: string }): Promise<DownloadEntry>;
  downloads(): Promise<DownloadEntry[]>;
}`,

  storage: `// Topic: storage
interface BrowserStorage {
  cookies(urls?: string | string[]): Promise<Array<{ name: string; value: string; domain: string; path: string; httpOnly: boolean; secure: boolean }>>;
  addCookies(cookies: Array<{ name: string; value: string; url?: string; domain?: string; path?: string; expires?: number; httpOnly?: boolean; secure?: boolean; sameSite?: "Strict" | "Lax" | "None" }>): Promise<{ added: number }>;
  clearCookies(filter?: { name?: string | RegExp; domain?: string | RegExp; path?: string | RegExp }): Promise<{ ok: true }>;
  storageState(): Promise<{ cookies: unknown[]; origins: Array<{ origin: string; localStorage: Array<{ name: string; value: string }> }> }>;
  handleDialog(action: "accept" | "dismiss", promptText?: string): Promise<{ ok: true; queued: number }>;
  setSessionName(name: string): Promise<{ sessionName: string }>; // Metadata-only; does not launch Chromium
  // Recreate a fresh BrowserContext with optional timezoneId, locale, storageState, device preset, viewport, userAgent, colorScheme, geolocation, or permissions.
  // Preserves Live View connection and prior downloads; loopback-network remains server-managed.
  resetContext(opts?: {
    timezoneId?: string | null;
    locale?: string | null;
    storageState?: { cookies: unknown[]; origins?: unknown[] };
    device?: string | null;
    viewport?: { width: number; height: number } | null;
    userAgent?: string | null;
    isMobile?: boolean | null;
    hasTouch?: boolean | null;
    deviceScaleFactor?: number | null;
    colorScheme?: "light" | "dark" | "no-preference" | null;
    geolocation?: { latitude: number; longitude: number; accuracy?: number } | null;
    permissions?: string[] | null;
  }): Promise<{ ok: true; reset: boolean; timezoneId: string | null; locale: string | null; device?: string; colorScheme?: string }>;
}`,

  emulation: `// Topic: emulation
interface BrowserEmulation {
  emulateMedia(opts?: { colorScheme?: "light" | "dark" | "no-preference" | null; reducedMotion?: "reduce" | "no-preference" | null; forcedColors?: "active" | "none" | null; media?: "screen" | "print" | null }): Promise<{ ok: true }>;
  setGeolocation(coords: { latitude: number; longitude: number; accuracy?: number } | null): Promise<{ ok: true; geolocation: { latitude: number; longitude: number; accuracy?: number } | null }>;
  // Grants origin/context permissions while preserving server-managed loopback-network permission (--local-ports).
  grantPermissions(permissions: string[], opts?: { origin?: string }): Promise<{ ok: true; permissions: string[] }>;
  clearPermissions(): Promise<{ ok: true }>;
}`,
});

export const DOC_TOPICS = Object.freeze(["all", ...Object.keys(DOC_SECTIONS)]);

export function searchBrowserDocs({ query = "", topic = "all" } = {}) {
  const cleanTopic = String(topic || "all").trim().toLowerCase();
  const cleanQuery = String(query || "").trim().toLowerCase();

  if (cleanTopic !== "all" && DOC_SECTIONS[cleanTopic]) {
    return DOC_SECTIONS[cleanTopic];
  }
  if (!cleanQuery) {
    return Object.values(DOC_SECTIONS).join("\n\n");
  }

  const terms = cleanQuery.split(/\s+/).filter(Boolean);
  const matches = [];
  for (const [name, content] of Object.entries(DOC_SECTIONS)) {
    const haystack = `${name}\n${content}`.toLowerCase();
    if (terms.some((term) => haystack.includes(term))) {
      matches.push(content);
    }
  }
  if (matches.length === 0) {
    return `No browser_docs match for "${query}". Available topics: ${Object.keys(DOC_SECTIONS).join(", ")}.\n\n${DOC_SECTIONS.interaction}`;
  }
  return matches.join("\n\n");
}
