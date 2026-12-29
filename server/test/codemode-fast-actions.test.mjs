// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";
import { CodeModeExecutor } from "../src/codemode/executor.mjs";
import { CodeModeSession, SDK_METHODS } from "../src/codemode/sdk.mjs";
import { FileStagingStore } from "../src/files.mjs";

const SKIP_REASON = "set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium fast-action tests";

const rows = Array.from({ length: 300 }, (_, i) => `<tr><td>INV-${i}</td><td><button>View ${i}</button></td></tr>`).join("");
const MAIN_PAGE = `<!doctype html><title>Fast Actions</title>
<h1>Account</h1>
<form onsubmit="return false">
  <label>Email <input id="email"></label>
  <label>Pass <input id="pass" type="password"></label>
  <label><input id="agree" type="checkbox"> Agree</label>
  <button id="signin" type="button" onclick="const a=document.createElement('div');a.setAttribute('role','alert');a.textContent='Signed in';document.body.prepend(a)">Sign in</button>
  <button type="button" disabled>Locked</button>
</form>
<a href="/next">Next page</a>
<div id="editor" role="textbox" aria-label="Message" contenteditable="true"><p>draft</p></div>
<button type="button" onclick="setTimeout(() => { location.href = '/next'; }, 60)">Delayed next</button>
<button type="button" onclick="setTimeout(() => window.open('/next'), 50)">Open popup</button>
<div style="position:relative;display:inline-block"><button type="button">Covered</button><div style="position:absolute;inset:0;background:#fff"></div></div>
<div id="card">Card</div>
<table>${rows}</table>`;

function startFixture() {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(req.url === "/next" ? `<!doctype html><title>Next</title><h1>Next</h1><button>Continue</button>` : MAIN_PAGE);
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve(srv)));
}

async function withHarness(t, fn) {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip(SKIP_REASON);
    return;
  }
  const srv = await startFixture();
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-fast-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const browser = await chromium.launch({ chromiumSandbox: true });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const session = {
    id: "s-fast",
    lastAction: null,
    activeStream: null,
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 60_000, screenshots: [] };
  const call = (method, ...args) => cm.dispatch(method, args, execCtx);
  try {
    await call("goto", baseUrl);
    await fn({ call, cm, execCtx, baseUrl, context });
  } finally {
    await browser.close();
    await new Promise((resolve) => srv.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test("text pierces visible open roots on request", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent("<h1>Light</h1><div id=host></div>");
    await page.locator("#host").evaluate(host => {
      host.attachShadow({ mode: "open" }).innerHTML = "<p>ShadowText</p>";
    });
    assert.equal(await call("text", "body"), "Light");
    assert.equal(await call("text", "body", { pierce: false }), "Light");
    assert.equal(await call("text", "body", { pierce: true }), "Light\nShadowText");
    assert.equal(await call("text", "#host", { pierce: true }), "ShadowText");
    assert.equal(await call("text", "h1", { pierce: true }), "Light");
    await assert.rejects(call("text", "body", { pierce: "yes" }), /pierce.*boolean/);
  });
});

test("pierced text respects scope slots and cap", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent('<div>Outside</div><section><span slot="x">Assigned</span>Unused</section>');
    await page.locator("section").evaluate(host => {
      const root = host.attachShadow({ mode: "open" });
      root.innerHTML = '<slot name="x">Skip</slot><br><slot name="y">Fallback</slot><div id="nested"></div>' +
        '<span hidden>Hidden</span><span style="visibility:hidden">Invisible</span><input value="Private">' +
        '<script type="text/plain">Script</script><style>div {color:blue}</style>';
      root.querySelector("#nested").attachShadow({ mode: "open" }).innerHTML = "<p>Deep <b>text</b>!</p>";
    });
    const read = (maxChars) => call("text", "section", { pierce: true, maxChars });
    assert.equal(await read(), "Assigned\nFallback\nDeep text!");
    await page.locator("section").evaluate(host => { host.shadowRoot.innerHTML = "Z".repeat(101); });
    assert.equal(await read(100), "Z".repeat(100) + "... [truncated]");
    await page.locator("section").evaluate(host => { host.shadowRoot.innerHTML = "Z".repeat(100); });
    assert.equal(await read(100), "Z".repeat(100));
    await page.locator("section").evaluate(host => { host.parentElement.style.display = "none"; });
    assert.equal(await read(), "");
  });
});

function fakeSession() {
  const page = { url: () => "about:blank", title: async () => "", on: () => {}, isClosed: () => false };
  const context = { pages: () => [page], newPage: async () => page, on: () => {} };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-fast-fake-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const session = { id: "s-fake", lastAction: null, activeStream: null, timezoneId: "", locale: "" };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 10_000, screenshots: [] };
  return { call: (method, ...args) => cm.dispatch(method, args, execCtx), cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }) };
}

test("find and observe reject malformed input before touching the page", async () => {
  const h = fakeSession();
  try {
    for (const empty of [undefined, null, ""]) {
      await assert.rejects(h.call("find", empty), /find\(query\) requires a non-empty string or RegExp/);
    }
    for (const bad of [{}, [], 42]) {
      await assert.rejects(h.call("find", bad), /find\(query\) requires a non-empty string or RegExp/);
    }
    for (const bad of ["full", 1, {}]) {
      await assert.rejects(h.call("click", "#x", { observe: bad }), /observe must be true, "diff" or "interactive"/);
    }
    assert.ok(SDK_METHODS.includes("find"), "find must be callable from guest scripts");
  } finally {
    h.cleanup();
  }
});

test("find returns refs that actions accept", async (t) => {
  await withHarness(t, async ({ call }) => {
    const found = await call("find", "Sign in", { role: "button" });
    assert.equal(found.total, 1);
    assert.match(found.matches[0].ref, /^e\d+$/);
    await call("click", { ref: found.matches[0].ref });
    assert.equal(await call("text", { role: "alert" }), "Signed in");

    const byRegExp = await call("find", { __bbType: "RegExp", source: "^View 12\\d$", flags: "" });
    assert.equal(byRegExp.total, 10);
    assert.equal(byRegExp.matches.length, 10);
  });
});

test("snapshot({ interactive }) lists controls without input values; viewport keeps it small", async (t) => {
  await withHarness(t, async ({ call }) => {
    await call("fill", { label: "Pass" }, "hunter2-secret");
    await call("check", "#agree");
    const list = await call("snapshot", { interactive: true });
    assert.match(list, /e\d+ textbox "Pass"/);
    assert.match(list, /e\d+ checkbox "Agree" \[checked\]/);
    assert.match(list, /e\d+ button "Locked" \[disabled\]/);
    assert.match(list, /\+297 more button "View \{n\}"/);
    assert.doesNotMatch(list, /hunter2-secret/);

    const inView = await call("snapshot", { interactive: true, viewport: true, collapse: false });
    assert.ok(inView.length < 4000, `viewport list too large: ${inView.length}`);
    assert.match(inView, /more outside the viewport/);
  });
});

test("snapshot() without new options is unchanged; truncation adds a hint", async (t) => {
  await withHarness(t, async ({ call, cm }) => {
    const { page } = await cm.ensurePage();
    const raw = await page.locator("body").first().ariaSnapshot({ mode: "ai" });
    const plain = await call("snapshot", { selector: "form" });
    assert.equal(plain, await page.locator("form").ariaSnapshot({ mode: "ai" }));

    const cut = await call("snapshot", { maxChars: 500 });
    assert.ok(raw.length > 500);
    assert.ok(cut.startsWith(raw.slice(0, 500)));
    assert.match(cut, /truncated \d+ chars.*find\(\).*interactive: true/s);

    const shallow = await call("snapshot", { depth: 1 });
    assert.ok(shallow.length < raw.length);
  });
});

test("snapshot({ diff }) returns only what changed since the last compact snapshot", async (t) => {
  await withHarness(t, async ({ call }) => {
    const first = await call("snapshot", { diff: true });
    assert.match(first, /^# no previous snapshot/m);
    await call("check", "#agree");
    await call("click", "#signin");
    const diff = await call("snapshot", { diff: true });
    assert.match(diff, /^# diff: \+1 ~1 -0/m);
    assert.match(diff, /^\+ e\d+ alert: Signed in$/m);
    assert.match(diff, /^~ e\d+ checkbox "Agree" \[checked\]$/m);
    assert.doesNotMatch(diff, /View 1/);
    assert.match(await call("snapshot", { diff: true }), /^# no changes/m);
  });
});

test("click({ observe }) reports the outcome without a separate snapshot", async (t) => {
  await withHarness(t, async ({ call, baseUrl }) => {
    const clicked = await call("click", "#signin", { observe: "diff" });
    assert.equal(clicked.ok, true);
    assert.equal(clicked.navigated, false);
    assert.equal(clicked.title, "Fast Actions");
    assert.match(clicked.changes, /^\+ e\d+ alert: Signed in$/m);

    const nav = await call("click", { role: "link", name: "Next page" }, { observe: "diff" });
    assert.equal(nav.navigated, true);
    assert.equal(nav.url, `${baseUrl}/next`);
    assert.match(nav.elements, /button "Continue"/);
    assert.equal(nav.changes, undefined);

    const plain = await call("click", { role: "button", name: "Continue" });
    assert.deepEqual(plain, { ok: true }, "without observe the result shape is unchanged");
  });
});

test("observe never reveals text typed into a rich-text editor", async (t) => {
  await withHarness(t, async ({ call }) => {
    const typed = await call("type", { role: "textbox", name: "Message" }, " SECRET-OTP", { observe: "diff" });
    assert.doesNotMatch(JSON.stringify(typed), /SECRET|draft/);
    assert.equal((await call("find", "SECRET")).total, 0);
    assert.doesNotMatch(await call("snapshot", { diff: true }), /SECRET/);
  });
});

test("observe catches navigations and popups that start shortly after the action", async (t) => {
  await withHarness(t, async ({ call, baseUrl }) => {
    const popup = await call("click", { role: "button", name: "Open popup" }, { observe: true });
    assert.equal(popup.newTab?.url, `${baseUrl}/next`);

    const nav = await call("click", { role: "button", name: "Delayed next" }, { observe: true });
    assert.equal(nav.navigated, true);
    assert.equal(nav.url, `${baseUrl}/next`);
    assert.equal(nav.title, "Next");
  });
});

test("waitFor hidden timeouts are not relabelled as missing or unactionable targets", async (t) => {
  await withHarness(t, async ({ call }) => {
    await assert.rejects(call("waitFor", "#card", { state: "hidden", timeout: 500 }), (err) => {
      assert.doesNotMatch(err.message, /not actionable|not found|Candidates/);
      return true;
    });
  });
});

test("an unactionable target keeps Playwright's reason", async (t) => {
  await withHarness(t, async ({ call }) => {
    await assert.rejects(call("click", { role: "button", name: "Covered" }, { timeout: 1500 }), (err) => {
      assert.match(err.message, /matched 1 element/);
      assert.match(err.message, /intercepts pointer events/);
      return true;
    });
  });
});

test("goto({ observe: 'interactive' }) returns the controls in view", async (t) => {
  await withHarness(t, async ({ call, baseUrl }) => {
    const res = await call("goto", `${baseUrl}/next`, { observe: "interactive" });
    assert.equal(res.title, "Next");
    assert.match(res.elements, /e\d+ button "Continue"/);
  });
});

test("detectChallenge reads real page markers: localized Cloudflare interstitial and DuckDuckGo bot check", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    await context.route("https://cf-interstitial.test/", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: `<html lang="vi"><head><title>Chờ một chút...</title></head><body><script>window._cf_chl_opt = { cType: "managed" };</script></body></html>`,
      })
    );
    await context.route("https://html.duckduckgo.com/html/?q=x", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: `<html><head><title>DuckDuckGo</title></head><body><form action="https://duckduckgo.com/anomaly.js?sv=html"><button>Submit</button></form></body></html>`,
      })
    );
    await context.route("https://plain.test/", (route) =>
      route.fulfill({ contentType: "text/html", body: `<html><head><title>Chờ một chút...</title></head><body>ok</body></html>` })
    );

    await call("goto", "https://cf-interstitial.test/");
    assert.equal((await call("detectChallenge"))?.kind, "cloudflare");
    await call("goto", "https://html.duckduckgo.com/html/?q=x");
    assert.equal((await call("detectChallenge"))?.kind, "duckduckgo");
    await call("goto", "https://plain.test/");
    assert.equal(await call("detectChallenge"), null);
  });
});

test("simple text uses CDP once, rich targets stay on Playwright and focus loss prevents typing", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent('<input id="plain"><input id="redirect" onfocus="document.querySelector(\'#other\').focus()"><input id="other">');
    const connect = context.newCDPSession.bind(context);
    let inserts = 0;
    context.newCDPSession = async (p) => {
      const cdp = await connect(p);
      const send = cdp.send.bind(cdp);
      cdp.send = (...args) => {
        if (args[0] === "Input.insertText") inserts++;
        return send(...args);
      };
      return cdp;
    };
    await call("fill", "#plain", "Hà Nội");
    assert.equal(inserts, 1);
    await call("fill", { selector: "#plain" }, "Edited");
    assert.equal(await call("value", "#plain"), "Edited");
    await assert.rejects(call("fill", "#redirect", "wrong"), /focus/i);
    assert.equal(await call("value", "#other"), "");
    assert.equal(inserts, 1);
  });
});

test("interactive state includes readonly, required, invalid and editable without values", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    await context.pages()[0].setContent(`<input aria-label="Fixed" readonly value="PRIVATE">
      <input aria-label="New" required aria-invalid="true"><input aria-label="Locked" disabled>`);
    const snap = await call("snapshot", { interactive: true });
    assert.match(snap, /"Fixed" .*\[readonly\]/);
    assert.match(snap, /"New" .*\[required\].*\[invalid\].*\[editable\]/);
    assert.doesNotMatch(snap, /PRIVATE|"Locked".*\[editable\]/);
    await context.pages()[0].locator("input").first().evaluate(el => el.readOnly = false);
    assert.match(await call("snapshot", { diff: true }), /"Fixed" .*\[editable\]/);
  });
});

test("remote preview pages UTF-8 without exposing other sessions or loading Chromium", async (t) => {
  const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-preview-"));
  t.after(() => fs.rmSync(baseDir, { recursive: true, force: true }));
  const files = new FileStagingStore({ baseDir, readFreeMiB: () => 4096 });
  const session = { id: "preview-a" };
  const cm = new CodeModeSession({ session, files, ensureContext: () => assert.fail("unexpected browser") });
  const call = (name, opts) => cm.dispatch("previewFile", [name, opts], { signal: new AbortController().signal });
  const data = "x".repeat(4095) + "😀Hà Nội";
  const entry = await files.commitDownload(session.id, "a.txt", p => fs.writeFileSync(p, data));
  cm.savedDownloads.push(entry);
  const first = await call("a.txt");
  assert.equal(first.nextOffset, 4095);
  const last = await call("a.txt", { offset: first.nextOffset });
  assert.equal(first.text + last.text, data);
  assert.equal(last.nextOffset, null);
  await assert.rejects(call("a.txt", { offset: -1 }), /offset/i);
  await assert.rejects(call("../preview-a/downloads/a.txt"), /download/i);
  await files.commitDownload("preview-b", "other.txt", p => fs.writeFileSync(p, "other"));
  await assert.rejects(call("other.txt"), /download/i);
  const binary = await files.commitDownload(session.id, "data.bin", p => fs.writeFileSync(p, Buffer.from([0,1,2])));
  cm.savedDownloads.push(binary);
  assert.equal((await call(binary.name)).kind, "binary");
  for (const [name, hex] of [
    ["big.png", "89504e470d0a1a0a0000000d494844520000800000008000"],
    ["big.jpg", "ffd8ffc00011088000800003012200021101031101"],
    ["invalid.jpg", "ffd8ffe10000"],
  ]) {
    const image = await files.commitDownload(session.id, name, p => fs.writeFileSync(p, Buffer.from(hex, "hex")));
    cm.savedDownloads.push(image);
    await assert.rejects(call(name), /dimensions/i);
  }
});

test("remote preview reads a Chromium PDF text layer", async t => {
  await withHarness(t, async ({ call }) => {
    const pdf = await call("pdf", { filename: "text.pdf" });
    const preview = await call("previewFile", pdf.name, { page: 1 });
    assert.equal(preview.page, 1);
    assert.match(preview.text, /Account/);
    await assert.rejects(call("previewFile", pdf.name, { page: 0 }));
  });
});

test("remote preview attaches only a bounded image and leaves the active page untouched", async (t) => {
  await withHarness(t, async ({ call, context, execCtx }) => {
    const page = context.pages()[0];
    execCtx.attachedImages = [];
    execCtx.reservedImages = 0;
    const shot = await call("screenshot", { save: "large.png", format: "png", attach: false });
    const before = context.browser().contexts().length;
    const preview = await call("previewFile", shot.download.name);
    assert.equal(preview.kind, "image");
    assert.deepEqual([preview.width, preview.height], [512, 320]);
    assert.equal(execCtx.attachedImages.length, 1);
    assert.equal(execCtx.attachedImages[0].mimeType, "image/jpeg");
    assert.ok(preview.bytes <= 128 * 1024);
    assert.equal(context.browser().contexts().length, before);
    assert.deepEqual(context.pages(), [page]);
    const photo = await call("screenshot", { save: "photo.jpg", format: "jpeg", attach: false });
    assert.equal((await call("previewFile", photo.download.name)).index, 1);
    await assert.rejects(call("previewFile", shot.download.name, { region: { x: 1279, y: 0, width: 2, height: 1 } }), /region/i);
    await assert.rejects(call("previewFile", shot.download.name, { maxEdge: 1025 }), /maxEdge/i);
    const crop = await call("previewFile", shot.download.name, {
      region: { x: 10, y: 20, width: 600, height: 300 }, maxEdge: 200,
    });
    assert.deepEqual([crop.width, crop.height, crop.index], [200, 100, 2]);
    execCtx.reservedImages = 3;
    await assert.rejects(call("previewFile", shot.download.name), /maximum/i);
  });
});

test("guest steps verify changes, stop on uncertainty and preserve the RPC budget", async () => {
  const executor = new CodeModeExecutor({ maxWorkers: 1 });
  const calls = [];
  let state = "0";
  const run = (code, opts = {}) => executor.execute({
    code, methods: SDK_METHODS, ...opts,
    dispatchRpc: async (method, args) => {
      calls.push(method);
      if (method === "text") return state;
      if (method === "stepsWaitText") return { matched: state === args[1], text: state };
      if (method === "value") return "private";
      if (method === "click") state = "1";
      if (method === "screenshot") return { attached: true, index: 0 };
      return { ok: true };
    },
  });
  try {
    const code = 'return browser.steps([["click","#add","#qty","1"],["fill","#q","private"]])';
    assert.deepEqual((await run(code)).result, { verified: 2 });
    assert.deepEqual(calls, ["text", "click", "stepsWaitText", "fill", "value"]);
    calls.length = 0;
    await assert.rejects(run(code), /already/i);
    await assert.rejects(run('return browser.steps([["click","#add","#qty"," 1 "]])'), /already/i);
    assert.deepEqual(calls, ["text", "text"]);
    calls.length = 0;
    await assert.rejects(run('return browser.steps([["fill","#q","ok"],["click","#add"]])'), /step 2/i);
    assert.equal(calls.length, 0);
    await assert.rejects(run('return browser.steps([["fill","#q","a"],["fill","#q","b"]])', { maxOps: 1 }), /limit|budget|max.*op/i);
    state = "";
    const shot = await run('return browser.steps([["inspect","#chart"]])');
    assert.equal(shot.result.image, 0);
    assert.equal(calls.at(-1), "screenshot");
  } finally { await executor.close(); }
});

test("read scopes heading content, pages long text and finds late links without replay", async t => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent('<nav><a href="#toc">Panic</a></nav>' +
      '<a href="#x">HTML Links intro</a>'.repeat(350) + '<a href="#y">HTML Links</a>' +
      '<h2>Panic</h2><p>Stack unwind ' + 'z'.repeat(300) + '</p><h3>Details</h3><p>Last marker</p>' +
      '<p style="display:none">Excluded hidden</p><h2>Recover</h2><p>Excluded</p>');
    const first = await call("read", { heading: "panic", maxChars: 120 });
    assert.equal(first.nextOffset, 120);
    assert.match(first.text, /Stack unwind/);
    const last = await call("read", { heading: "panic", offset: first.nextOffset });
    assert.match(last.text, /Last marker/);
    assert.doesNotMatch(last.text, /Excluded/);
    assert.equal(last.nextOffset, null);
    assert.equal((await call("read", { heading: "Panic", query: "Excluded" })).found, false);
    assert.equal((await call("read", { heading: "absent" })).found, false);
    assert.match((await call("read", { heading: "missing", query: "Last marker", maxChars: 100 })).text, /Last marker/);
    assert.equal((await call("read", { query: "no such content" })).found, false);
    assert.equal((await call("find", "HTML Links", { role: "link", offset: 350 })).matches[0].name, "HTML Links");
    assert.equal((await call("find", "HTML Links", { role: "link", preferExact: true, maxResults: 1 })).matches[0].name, "HTML Links");
  });
});

test("steps verify the selected value and stop on a failed text assertion", async t => {
  await withHarness(t, async ({ cm, execCtx, context }) => {
    const page = context.pages()[0];
    await page.setContent('<select><option value="1">One</option><option value="2">Two</option></select><output>Ready</output><input>');
    const executor = new CodeModeExecutor({ maxWorkers: 1 });
    const run = code => executor.execute({ code, methods: SDK_METHODS,
      dispatchRpc: (method, args) => cm.dispatch(method, args, execCtx) });
    try {
      await page.evaluate(() => document.querySelector("select").onchange = () => {
        setTimeout(() => document.querySelector("output").textContent = "Updated", 90);
      });
      const out = await run('return browser.steps([["select","select","2"],["expect","output","Updated"]])');
      assert.equal(out.result.verified, 2);
      assert.equal(await page.inputValue("select"), "2");
      await assert.rejects(run('return browser.steps([["expect","output","wrong"],["fill","input","bad"]])'), /unverified/);
      assert.equal(await page.inputValue("input"), "");
      await page.evaluate(() => document.querySelector("select").onchange = e => { e.target.value = "2"; });
      await assert.rejects(run('return browser.steps([["select","select","1"]])'), /unverified/);
    } finally { await executor.close(); }
  });
});

test("guest steps stop after a no-op, verify nested forms and return a compact change", async (t) => {
  await withHarness(t, async ({ cm, execCtx, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<button id="save">Save</button><output id="status">idle</output>
      <iframe srcdoc='<input id="q">'></iframe><input id="q">`);
    const executor = new CodeModeExecutor({ maxWorkers: 1 });
    const run = code => executor.execute({ code, methods: SDK_METHODS,
      dispatchRpc: (method, args) => cm.dispatch(method, args, execCtx) });
    try {
      await assert.rejects(run('return browser.steps([["click","#save","#status","done"],["fill","#q","bad"]])'), /unverified/i);
      assert.equal(await page.inputValue("#q"), "");
      await page.evaluate(() => document.querySelector("#save").onclick = () => {
        setTimeout(() => document.querySelector("#status").textContent = "done", 60);
      });
      const out = await run('return browser.steps([["fill",{frame:"iframe",target:"#q"},"yes"],["click","#save","#status","done"]],{diff:true})');
      assert.deepEqual(out.result, { verified: 2, changes: [[2,"idle","done"]] });
      assert.equal(await page.frameLocator("iframe").locator("#q").inputValue(), "yes");
      assert.equal(await page.inputValue("#q"), "");
    } finally { await executor.close(); }
  });
});

async function withSteps(t, fn) {
  await withHarness(t, async ({ cm, execCtx, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<button id="go">Go</button><output id="other">done</output><output id="status">idle</output>
      <script>window.clicks = 0; window.plan = [0, " done "]; const label = document.querySelector("#status");
      go.onclick = () => { clicks++; const [ms, text] = window.plan; if (text === null) return;
        if (ms) setTimeout(() => label.textContent = text, ms); else label.textContent = text; };</script>`);
    const executor = new CodeModeExecutor({ maxWorkers: 1 });
    const methods = [];
    const run = async (code, { hook, signal = execCtx.signal, ...opts } = {}) => {
      methods.length = 0;
      // One context per execution, as the server passes it.
      const ctx = { ...execCtx, signal };
      return executor.execute({
        code, methods: SDK_METHODS, signal, ...opts,
        dispatchRpc: (method, args) => {
          methods.push(method);
          const out = cm.dispatch(method, args, ctx);
          hook?.(method, out);
          return out;
        },
      });
    };
    const arrange = (ms, text) => page.evaluate(([ms, text]) => {
      window.clicks = 0; window.plan = [ms, text]; document.querySelector("#status").textContent = "idle";
    }, [ms, text]);
    const clicks = () => page.evaluate(() => window.clicks);
    try {
      await fn({ run, arrange, clicks, methods, cm, page });
    } finally {
      await executor.close();
    }
  });
}

const VERIFIED_CLICK = 'return browser.steps([["click","#go","#status","done"]],{diff:true})';

test("verified_steps_waits_for_exact_target_once", async (t) => {
  await withSteps(t, async ({ run, arrange, clicks, methods }) => {
    for (const delay of [0, 20, 200, 270]) {
      await arrange(delay, " done ");
      const out = await run(VERIFIED_CLICK, { maxOps: 3 })
        .catch((err) => assert.fail(`delay ${delay}: ${err.message}`));
      assert.deepEqual(out.result, { verified: 1, changes: [[1, "idle", "done"]] }, `delay ${delay}`);
      assert.equal(await clicks(), 1, `delay ${delay}`);
      assert.deepEqual(methods, ["text", "click", "stepsWaitText"], `delay ${delay}`);
    }

    // The same text elsewhere on the page, or in another case, is not the named target.
    for (const text of [null, "Done", "done!"]) {
      await arrange(0, text);
      const started = performance.now();
      await assert.rejects(run(VERIFIED_CLICK), /unverified; inspect before retrying/);
      assert.ok(performance.now() - started >= 300, "the verification window must not shrink");
      assert.equal(await clicks(), 1, "an unverified click is never sent again");
    }

    await arrange(0, "done");
    await run(VERIFIED_CLICK);
    await assert.rejects(run(VERIFIED_CLICK), /already satisfied; click withheld/);
    assert.equal(await clicks(), 1);

    const expected = await run('return browser.steps([["expect","#status","done"]])');
    assert.equal(expected.result.verified, 1);
    assert.equal(await clicks(), 1);
  });
});

test("a step wait stops on cancel or Takeover without sending the click again", async (t) => {
  await withSteps(t, async ({ run, arrange, clicks, cm }) => {
    for (const stop of ["cancel", "takeover"]) {
      await arrange(0, null);
      const controller = new AbortController();
      let wait, stoppedAt;
      const hook = (method, out) => {
        if (method !== "stepsWaitText") return;
        wait = out.then(() => "resolved", () => performance.now() - stoppedAt);
        setTimeout(() => {
          stoppedAt = performance.now();
          if (stop === "cancel") controller.abort();
          else cm.session.takeover = { active: true };
        }, 100);
      };
      try {
        await assert.rejects(run(VERIFIED_CLICK, { hook, signal: controller.signal }));
        const stoppedAfter = await wait;
        assert.ok(typeof stoppedAfter === "number" && stoppedAfter < 100, `${stop}: ${stoppedAfter}`);
      } finally {
        cm.session.takeover = null;
      }
      assert.equal(await clicks(), 1, stop);
    }
  });
});

// Delays innerText per call. Call 1 is the read before the click, call 2 the first one after it.
async function withReads(page, onRead, fn) {
  const proto = Object.getPrototypeOf(page.locator("html"));
  const { innerText } = proto;
  const reads = { count: 0 };
  proto.innerText = async function (...args) {
    const n = ++reads.count;
    const text = await innerText.apply(this, args);
    await onRead(n);
    return text;
  };
  try {
    await fn(reads);
  } finally {
    proto.innerText = innerText;
  }
}
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("one slow read keeps the rest of the verification window", async (t) => {
  await withSteps(t, async ({ run, arrange, clicks, page }) => {
    await arrange(0, null);
    await withReads(page, async (n) => {
      if (n !== 3) return;
      await pause(400);
      setTimeout(() => page.evaluate(() => { document.querySelector("#status").textContent = "done"; }), 120);
    }, async () => {
      const out = await run(VERIFIED_CLICK);
      assert.equal(out.result.verified, 1);
    });
    assert.equal(await clicks(), 1);
  });
});

test("reads that keep getting slower still end the wait", async (t) => {
  await withSteps(t, async ({ run, arrange, clicks, page }) => {
    await arrange(0, null);
    await withReads(page, (n) => (n > 2 ? pause(20 * 2 ** (n - 3)) : undefined), async (reads) => {
      await assert.rejects(run(VERIFIED_CLICK, { timeoutMs: 8000 }), /unverified; inspect before retrying/);
      assert.ok(reads.count <= 9, `reads: ${reads.count}`);
    });
    assert.equal(await clicks(), 1);
  });
});

const POPUP_DOC = '<output id="status">done</output>';
const OPEN_POPUP_THEN_VERIFY = `const popup = browser.waitForPopup();
try { return await browser.steps([["click","#go","#status","done"]]) } finally { await popup }`;

test("a tab selected during the wait never verifies the clicked step", async (t) => {
  await withSteps(t, async ({ run, page }) => {
    await page.evaluate((html) => {
      go.onclick = () => window.open("").document.write(html);
    }, POPUP_DOC);
    await assert.rejects(run(OPEN_POPUP_THEN_VERIFY), /unverified; inspect before retrying/);
  });
});

test("the clicked tab still verifies when another tab gets selected", async (t) => {
  await withSteps(t, async ({ run, page }) => {
    await page.evaluate(() => {
      go.onclick = () => {
        window.open("").document.write('<output id="status">idle</output>');
        setTimeout(() => { document.querySelector("#status").textContent = "done"; }, 150);
      };
    });
    assert.equal((await run(OPEN_POPUP_THEN_VERIFY)).result.verified, 1);
  });
});

test("closing the clicked tab fails the wait instead of reading a sibling", async (t) => {
  await withSteps(t, async ({ run, page }) => {
    const sibling = await page.context().newPage();
    await sibling.setContent(POPUP_DOC);
    await page.bringToFront();
    await page.evaluate(() => { go.onclick = () => {}; });
    const hook = (method) => { if (method === "stepsWaitText") setTimeout(() => page.close(), 80); };
    await assert.rejects(run(VERIFIED_CLICK, { hook }), /selected tab no longer exists/);
  });
});

test("a read that returns during Takeover verifies nothing", async (t) => {
  await withSteps(t, async ({ run, arrange, clicks, cm, page }) => {
    await arrange(0, "done");
    await withReads(page, (n) => { if (n === 2) cm.session.takeover = { active: true }; }, async () => {
      await assert.rejects(run(VERIFIED_CLICK), /abort|Takeover/i);
    });
    cm.session.takeover = null;
    assert.equal(await clicks(), 1);
  });
});

test("the step wait is private to browser.steps", async (t) => {
  await withSteps(t, async ({ run, page }) => {
    assert.ok(!SDK_METHODS.includes("stepsWaitText"));
    const out = await run('return [typeof browser.stepsWaitText, typeof waitText, typeof globalThis.waitText, typeof browser.steps]');
    assert.deepEqual(out.result, ["undefined", "undefined", "undefined", "function"]);
    await page.evaluate(() => { document.querySelector("#status").textContent = "Ready"; });
    const byRole = await run('return browser.steps([["expect",{role:"status",name:/^$/,nth:1},"Ready"]])');
    assert.equal(byRole.result.verified, 1, "RegExp targets stay usable in steps");
  });
});

test("guest steps validate checkbox state and use text before a cropped image", async (t) => {
  await withHarness(t, async ({ cm, execCtx, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<input id="confirm" type="checkbox"><canvas width="79" height="31"></canvas>
      <p>Ready</p><aside role="dialog" aria-modal="true">Wait</aside>`);
    const executor = new CodeModeExecutor({ maxWorkers: 1 });
    const images = [];
    const ctx = { ...execCtx, attachedImages: images, reservedImages: 0 };
    const run = code => executor.execute({ code, methods: SDK_METHODS,
      dispatchRpc: (method, args) => cm.dispatch(method, args, ctx) });
    try {
      await assert.rejects(run('return browser.steps([["check","#confirm",true]])'), /modal/i);
      assert.equal(await page.isChecked("#confirm"), false);
      await page.locator("aside").evaluate(el => el.remove());
      const out = await run('return browser.steps([["check","#confirm",true],["inspect","p"]])');
      assert.deepEqual(out.result, { verified: 1, text: "Ready" });
      assert.equal(images.length, 0);
      assert.equal((await run('return browser.steps([["inspect","canvas"]])')).result.image, 0);
      assert.equal(images.length, 1);
      await page.locator("#confirm").evaluate(el => el.onchange = () => { el.checked = true; });
      await assert.rejects(run('return browser.steps([["check","#confirm",false]])'), /unverified|state/i);
    } finally { await executor.close(); }
  });
});

test("a translated cart outside the viewport does not block search, but an open cart does", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<input id="q"><button onclick="this.textContent='found'">Search</button>
      <aside role="dialog" aria-modal="true" style="position:fixed;right:0;top:0;width:320px;height:100%;transform:translateX(100%)">Cart</aside>`);
    await call("fill", "#q", "mouse");
    await call("click", "button");
    assert.equal(await page.inputValue("#q"), "mouse");
    assert.equal(await page.textContent("button"), "found");
    await page.evaluate(() => document.querySelector("aside").style.transform = "translateX(99%)");
    await assert.rejects(call("fill", "#q", "wrong"), /modal/i);
    assert.equal(await page.inputValue("#q"), "mouse");
  });
});

test("ambiguous cart actions require a scope and produce exactly one verified item", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<main><button onclick="cart.textContent='Mouse '+(++window.qty)">Add</button></main>
      <aside><button onclick="cart.textContent='Wrong item'">Add</button></aside>
      <output id="cart">Empty</output><script>window.qty=0</script>`);
    const add = { role: "button", name: "Add" };
    await assert.rejects(call("click", add, { timeout: 800 }), /strict|multiple|candidates/i);
    assert.equal(await page.textContent("#cart"), "Empty");
    await call("click", { within: "main", target: add }, { observe: "diff" });
    assert.equal(await page.textContent("#cart"), "Mouse 1");
    assert.equal(await page.evaluate(() => window.qty), 1);
  });
});

test("a crashed renderer releases its tab without retargeting the next action", async (t) => {
  await withHarness(t, async ({ call, context, baseUrl }) => {
    const sibling = context.pages()[0];
    const target = await call("newTab", baseUrl);
    const page = context.pages()[target.index];
    const crashed = page.waitForEvent("crash", { timeout: 30000 });
    // Terminate just this renderer without invoking the host's crash dump handler.
    void page.goto("chrome://kill").catch(() => {});
    await crashed;
    // Measure cleanup from the crash notification, excluding the renderer crash itself.
    if (!page.isClosed()) await once(page, "close", { signal: AbortSignal.timeout(3000) });
    await assert.rejects(call("fill", "#email", "wrong"), /no longer exists/);
    assert.equal(await sibling.inputValue("#email"), "");
    await assert.rejects(call("switchTab", target.tabId), /no longer exists/);
    const fresh = await call("newTab", baseUrl);
    assert.notEqual(fresh.tabId, target.tabId);
    await call("fill", "#email", "recovered");
    assert.equal(await context.pages()[fresh.index].inputValue("#email"), "recovered");
  });
});

test("modal blocks action early and a verified nested fill never writes the outer decoy", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<input id="city"><button id="save" onclick="window.hits++">Save</button>
      <iframe srcdoc="<iframe srcdoc='&lt;input id=city&gt;'></iframe>"></iframe>
      <div hidden role="dialog" aria-modal="true"></div>
      <dialog><button onclick="this.parentNode.close()">Continue</button></dialog>
      <script>window.hits=0;document.querySelector("dialog").showModal()</script>`);
    const start = Date.now();
    await assert.rejects(call("dblclick", "#save", { timeout: 800, force: true }), /modal/i);
    await assert.rejects(call("click", "#save", { timeout: 3000 }), /modal/i);
    assert.ok(Date.now() - start < 1800);
    await assert.rejects(call("fill", "#city", "wrong", { timeout: 800 }), /modal/i);
    await call("click", "dialog button");
    const target = { frame: "iframe", target: { frame: "iframe", target: "#city" } };
    await call("fill", target, "Hanoi");
    assert.equal(await call("value", target), "Hanoi");
    assert.equal(await call("value", "#city"), "");
    await call("click", "#save");
    assert.equal(await page.evaluate(() => window.hits), 1);
  });
});

test("fill detects transformed input and stale refs without retrying a write", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<input id="city" aria-label="City" oninput="window.edits++;this.value='changed'"><script>window.edits=0</script>`);
    const { matches: [old] } = await call("find", "City", { role: "textbox" });
    await assert.rejects(call("fill", "#city", "Hanoi"), /verify|mismatch/i);
    assert.equal(await page.evaluate(() => window.edits), 1);
    await page.evaluate(() => document.querySelector("input").outerHTML = '<input aria-label="City">');
    await assert.rejects(call("fill", { ref: old.ref }, "wrong", { timeout: 500 }), /stale|refresh/i);
    assert.equal(await page.locator("input").inputValue(), "");
  });
});

test("an offscreen drawer reports the matching main control without silently retargeting", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<nav style="position:fixed;left:150vw"><button>Send</button></nav>
      <main style="padding-top:200vh"><button>Send</button></main>
      <script>window.hits=[];document.onclick=e=>window.hits.push(e.target.parentElement.tagName)</script>`);
    let ref;
    await assert.rejects(call("click", "nav button", { timeout: 1100 }), (err) => {
      assert.match(err.message, /outside (?:of )?the viewport/i);
      ref = err.message.match(/(e\d+) button "Send" \[main\]/)?.[1];
      assert.ok(ref, err.message);
      return true;
    });
    assert.deepEqual(await page.evaluate(() => window.hits), []);
    await call("click", { ref });
    assert.deepEqual(await page.evaluate(() => window.hits), ["MAIN"]);
  });
});

test("interactive snapshots distinguish named forms with duplicate labels and buttons", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    const form = (name) => `<form aria-label="${name}"><label>Email<input></label><button>Send</button></form>`;
    await page.setContent(form("Contact") + form("Order"));
    const snapshot = await call("snapshot", { interactive: true });
    assert.match(snapshot, /form "Contact".*textbox "Email".*button "Send".*form "Order".*textbox "Email".*button "Send"/s);
  });
});

test("missing and hidden targets report the full wait budget before a visible retry", async (t) => {
  await withHarness(t, async ({ call, context }) => {
    const page = context.pages()[0];
    await page.setContent(`<button hidden onclick="window.wrong=true">Read</button>
      <button onclick="window.hits=(window.hits||0)+1">Read</button>`);
    for (const selector of ["#missing", "button >> nth=0"]) {
      await assert.rejects(call("click", selector, { timeout: 900 }), (err) => {
        assert.match(err.message, /Timeout 900ms exceeded/);
        assert.match(err.message, selector === "#missing" ? /no element matched/ : /not actionable/);
        return true;
      });
    }
    await call("click", "button:visible");
    assert.deepEqual(await page.evaluate(() => [!!window.wrong, window.hits]), [false, 1]);
  });
});

test("a missing target fails fast with missTimeout and lists candidates", async (t) => {
  await withHarness(t, async ({ call }) => {
    const started = Date.now();
    await assert.rejects(
      call("click", { role: "button", name: "Sign on" }, { missTimeout: 1000 }),
      (err) => {
        assert.match(err.message, /not found/i);
        assert.match(err.message, /Candidates[^\n]*e\d+ button "Sign in"/);
        assert.match(err.remediation, /ref/);
        return true;
      }
    );
    assert.ok(Date.now() - started < 4000, `missTimeout ignored: ${Date.now() - started}ms`);
  });
});

test("a matched but unactionable target is not reported as missing", async (t) => {
  await withHarness(t, async ({ call }) => {
    await assert.rejects(call("click", { role: "button", name: "Locked" }, { timeout: 1500 }), (err) => {
      assert.doesNotMatch(err.message, /not found/i);
      assert.match(err.message, /matched 1 element/);
      return true;
    });
  });
});

test("candidates reach guest code through the sandbox executor", async (t) => {
  await withHarness(t, async ({ cm, execCtx }) => {
    const executor = new CodeModeExecutor({ maxWorkers: 1 });
    try {
      const out = await executor.execute({
        code: `try { await browser.click({ role: "button", name: "Sign on" }, { missTimeout: 800 }); return "clicked"; } catch (e) { return e.message; }`,
        methods: SDK_METHODS,
        dispatchRpc: (method, rpcArgs) => cm.dispatch(method, rpcArgs, execCtx),
      });
      assert.match(out.result, /Candidates[^\n]*button "Sign in"/);
    } finally {
      await executor.close();
    }
  });
});
