// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

export const BROWSER_EXECUTE_DESCRIPTION = `Run async JS/TS inside an isolated QuickJS-NG WASM sandbox against remote Chromium via the global \`browser\` SDK. Batch multi-step flows in ONE call and return only the compact data needed.

Target: CSS/Playwright selector string | { ref: "e2" } | { role, name?, exact?, nth? } | { label } | { placeholder } | { testId } | { text, exact? } | { frame, target } (RegExp supported in name/label/placeholder/testId/text)

Key methods on \`browser\`:
- Nav: goto(url,{waitUntil?,timeout?}), reload(), back(), forward(), url(), title(), setViewport(w,h)
- Inspect: snapshot({selector?,maxChars?}), text(target?), html(target?,{maxChars?}), value(target), attr(target,name), count(target), isVisible(target), screenshot({target?,fullPage?,quality?,attach?})
- Interact: click(target,{button?,clickCount?,force?}), fill(target,val), type(target,text), select(target,vals), check(target,checked?), hover(target), press(key,target?), scroll({x?,y?,target?,block?,inline?}), setInputFiles(target,uploadHandles)
- Wait/Eval: waitFor(target,{state?,timeout?}), waitForURL(pat,{timeout?,waitUntil?}), waitForText(pat,{exact?,timeout?}), waitForResponse(pat,{method?,status?,timeout?}), waitForDownload(opts?), saveResponseBody(pat,opts?), sleep(ms<=10000), eval(fn|expr,arg?)
- Tabs/Diag/State: tabs(), newTab(url?), switchTab(i), closeTab(i?), console({level?,tab?,limit?}), network({statusMin?,urlIncludes?,failedOnly?,tab?,limit?}), websockets({urlIncludes?,tab?,limit?,frameLimit?,includeFrames?}), cookies(), clearCookies(), handleDialog("accept"|"dismiss",prompt?), downloads(), setSessionName(name), resetContext({timezoneId?,locale?})

Call \`browser_docs\` for full TypeScript signatures & recipes. Use \`return <value>\` to return structured data.`;

const DOC_SECTIONS = Object.freeze({
  navigation: `// Topic: navigation
interface BrowserNav {
  goto(url: string, opts?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeout?: number }): Promise<{ url: string; status: number | null; title: string }>;
  reload(opts?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeout?: number }): Promise<{ url: string; title: string }>;
  back(): Promise<{ url: string }>;
  forward(): Promise<{ url: string }>;
  url(): Promise<string>;
  title(): Promise<string>;
  setViewport(width: number, height: number): Promise<{ width: number; height: number }>;
}`,

  interaction: `// Topic: interaction
type TextPattern = string | RegExp;
type Target =
  | string // CSS or Playwright selector (e.g. "#submit", "text=Save")
  | { ref: string } // Ref from browser.snapshot(), including cross-iframe refs like "f1e2"
  | { role: string; name?: TextPattern; exact?: boolean; nth?: number }
  | { label: TextPattern; exact?: boolean; nth?: number }
  | { placeholder: TextPattern; exact?: boolean; nth?: number }
  | { testId: TextPattern; nth?: number }
  | { text: TextPattern; exact?: boolean; nth?: number }
  | { frame: string; target: Target };

interface BrowserInteract {
  click(target: Target, opts?: { button?: "left" | "right" | "middle"; clickCount?: number; force?: boolean; timeout?: number }): Promise<{ ok: true }>;
  fill(target: Target, value: string, opts?: { timeout?: number }): Promise<{ ok: true }>;
  type(target: Target, text: string, opts?: { delay?: number; timeout?: number }): Promise<{ ok: true }>;
  select(target: Target, values: string | string[]): Promise<string[]>;
  check(target: Target, checked?: boolean): Promise<{ ok: true }>;
  hover(target: Target): Promise<{ ok: true }>;
  press(key: string, target?: Target): Promise<{ ok: true }>;
  scroll(opts: {
    x?: number;
    y?: number;
    target?: Target;
    block?: "center" | "nearest" | "start" | "end"; // default "center" when target is set
    inline?: "center" | "nearest" | "start" | "end"; // default "nearest" when target is set
    timeout?: number;
  }): Promise<{ ok: true }>;
  waitFor(target: Target, opts?: { state?: "visible" | "hidden" | "attached" | "detached"; timeout?: number }): Promise<{ ok: true }>;
  waitForLoadState(state?: "load" | "domcontentloaded" | "networkidle", opts?: { timeout?: number }): Promise<{ ok: true }>;
  // Plain schemeless string matches as URL substring; strings with *, {a,b}, or scheme use Playwright native URL matching; RegExp matches href.
  waitForURL(pattern: TextPattern, opts?: { timeout?: number; waitUntil?: "commit" | "domcontentloaded" | "load" | "networkidle" }): Promise<{ url: string }>;
  waitForText(text: TextPattern, opts?: { exact?: boolean; timeout?: number }): Promise<{ ok: true }>;
  sleep(ms: number): Promise<{ ok: true; actualMs: number; clamped?: true; warning?: string }>; // clamped <= 10000ms
}`,

  inspection: `// Topic: inspection
interface BrowserInspect {
  // Unscoped snapshot()/text()/html() use .first() so multi-<body> pages never trigger strict-mode errors.
  snapshot(opts?: { selector?: Target; maxChars?: number }): Promise<string>; // AI-mode YAML ARIA tree with [ref=eN]
  text(target?: Target, opts?: { maxChars?: number }): Promise<string>;
  html(target?: Target, opts?: { maxChars?: number }): Promise<string>;
  value(target: Target): Promise<string>;
  attr(target: Target, name: string): Promise<string | null>;
  count(target: Target): Promise<number>;
  isVisible(target: Target): Promise<boolean>;
  screenshot(opts?: { target?: Target; fullPage?: boolean; quality?: number; attach?: boolean }): Promise<{ attached: boolean; index: number; bytes: number }>;
  // Runs inside Chromium page renderer, never Node. Accepts plain/arrow functions directly or expression strings (native/bound/shorthand methods rejected).
  eval<A = unknown, R = unknown>(fnOrExpr: ((arg: A) => R | Promise<R>) | string, arg?: A): Promise<R>;
}`,

  frames: `// Topic: frames
// 1. Refs from browser.snapshot() already pierce iframes (e.g. { ref: "f1e2" }).
// 2. Or target explicitly with { frame: "iframe#checkout", target: { role: "button", name: /Pay/i } }.
//    Nested frames work recursively: { frame: "iframe.outer", target: { frame: "iframe.inner", target: "#btn" } }.`,

  network: `// Topic: network
type TabFilter = "current" | "all" | number;
interface BrowserNetwork {
  console(opts?: { level?: "error" | "warning" | "log" | "info"; tab?: TabFilter; limit?: number }): Promise<Array<{ tabIndex: number; level: string; text: string; ts: number }>>;
  network(opts?: { statusMin?: number; urlIncludes?: string; failedOnly?: boolean; tab?: TabFilter; limit?: number }): Promise<Array<{ tabIndex: number; method: string; url: string; status: number; ok: boolean; error?: string; ts: number }>>;
  websockets(opts?: { urlIncludes?: string; tab?: TabFilter; limit?: number; frameLimit?: number; includeFrames?: boolean }): Promise<Array<{
    tabIndex: number; url: string; closed: boolean; openedAt: number; closedAt: number | null; error?: string;
    totalFramesSent: number; totalFramesReceived: number;
    frames?: Array<{ dir: "sent" | "received"; isBinary: boolean; sizeBytes: number; textPreview: string; ts: number }>;
  }>>;
  // Skips CORS OPTIONS preflights by default unless opts.method === "OPTIONS".
  waitForResponse(urlPattern: string | RegExp, opts?: { method?: string; status?: number; timeout?: number }): Promise<{ url: string; status: number; contentType: string; bodyPreview: string }>;
  // Save binary/JSON/CSV/PDF API responses straight to downloads (see topic "files" for DownloadEntry & localPath details).
  saveResponseBody(urlPattern: string | RegExp, opts?: { filename?: string; method?: string; status?: number; timeout?: number }): Promise<DownloadEntry & { url: string; status: number; contentType: string }>;
}`,

  tabs: `// Topic: tabs
interface BrowserTabs {
  tabs(): Promise<Array<{ index: number; url: string; title: string; active: boolean }>>;
  newTab(url?: string): Promise<{ index: number; url: string }>; // enforces MAX_PAGES_PER_SESSION
  switchTab(index: number | { index: number }): Promise<{ index: number; url: string; title: string }>;
  closeTab(index?: number | { index: number }): Promise<{ remaining: number }>; // accepts index or object returned by newTab()
}`,

  files: `// Topic: files
// Upload workflow (preserves client os.OpenRoot upload jail):
//   Option A: Call browser_file_upload({ paths: ["invoice.pdf"], target: "#file-input" }) directly.
//   Option B: Call browser_file_upload({ paths: ["invoice.pdf"], stageOnly: true }) -> returns { uploadHandles: ["upload-..."] },
//             then inside browser_execute call: await browser.setInputFiles("#file-input", ["upload-..."]);
// Download & response-capture workflow:
//   - Browser downloads and browser.saveResponseBody() stage files on the server and transfer them automatically
//     into the workstation --download-dir via the stdio mcpbridge.
//   - Guest-vs-bridge boundary: return the download object whole from browser_execute (e.g. \`return dl;\`).
//     \`localPath\` is populated by the stdio bridge on tool output (alongside \`remotePath\` rewritten to the local path);
//     \`dl.localPath\` is NOT present inside QuickJS guest code or over Direct Streamable HTTP /mcp.
interface DownloadEntry {
  name: string;
  remotePath: string; // Rewritten to workstation local path by stdio bridge on tool output
  localPath?: string; // Added by stdio bridge on tool output (not available inside QuickJS or Direct HTTP)
  sizeBytes: number;
}
interface BrowserFiles {
  setInputFiles(target: Target, uploadHandles: string[]): Promise<{ attached: number }>;
  waitForDownload(opts?: { timeout?: number }): Promise<DownloadEntry>;
  // Capture binary/JSON/CSV/PDF API responses (incl. blob/fetch downloads) directly to the downloads store.
  saveResponseBody(urlPattern: string | RegExp, opts?: { filename?: string; method?: string; status?: number; timeout?: number }): Promise<DownloadEntry & { url: string; status: number; contentType: string }>;
  downloads(): Promise<DownloadEntry[]>;
}`,

  storage: `// Topic: storage
interface BrowserStorage {
  cookies(urls?: string[]): Promise<Array<{ name: string; value: string; domain: string; path: string; httpOnly: boolean; secure: boolean }>>;
  clearCookies(): Promise<{ ok: true }>;
  handleDialog(action: "accept" | "dismiss", promptText?: string): Promise<{ ok: true }>;
  setSessionName(name: string): Promise<{ sessionName: string }>; // Metadata-only; does not launch Chromium
  // Recreate a fresh BrowserContext (clears cookies/storage/tabs) with optional IANA timezoneId / BCP-47 locale; preserves Live View connection and prior downloads.
  // Omit fields to keep current settings; pass null or "" to reset back to server default.
  resetContext(opts?: { timezoneId?: string | null; locale?: string | null }): Promise<{ ok: true; reset: boolean; timezoneId: string | null; locale: string | null }>;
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
