// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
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
  const browser = await chromium.launch();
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
