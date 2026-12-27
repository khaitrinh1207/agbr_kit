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
import { createCodeModeServer } from "../src/codemode/server.mjs";
import * as snapshotTools from "../src/codemode/snapshot-tools.mjs";
import { FileStagingStore } from "../src/files.mjs";

const rankLinks = (...args) => snapshotTools.rankLinks?.(...args);
const link = (text, url, section = "") => ({ text, url: `https://docs.test${url}`, section });

const MANUAL = `<!doctype html><title>Manual</title><h1>Manual</h1>
${Array.from({ length: 60 }, (_, i) => `<a href="/filler-${i}">Chapter ${i}</a>`).join(" ")}
<h2>Tutorial</h2>
<a href="/concepts">Concepts</a> <a href="/query">2.5. Querying a Table</a> <a href="/query">2.5. Querying a Table</a>
<a href="/hidden" style="display:none">Querying a Table secret</a>
<a href="javascript:void(0)">Querying script</a>
<a href="/account/delete">Delete profile</a> <a href="/user/delete_avatar">Avatar</a>
<p>${"Long introduction. ".repeat(30)}</p>`;
const QUERY = `<!doctype html><title>Query</title><h1>Querying a Table</h1>
<p>To retrieve data, the table is queried.</p><pre>SELECT *
   FROM weather;</pre><p>${"Detail. ".repeat(80)}</p><p>Use DISTINCT to drop duplicates.</p>`;

async function withBrowser(t, fn) {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium goal-navigation tests");
    return;
  }
  // The runtime image ships full Chromium only; workstations often have only the headless shell.
  const channel = fs.existsSync(chromium.executablePath()) ? { channel: "chromium" } : {};
  const browser = await chromium.launch({ ...channel, chromiumSandbox: true });
  const requests = [];
  const srv =http.createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(req.url === "/query" ? QUERY : MANUAL);
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-goal-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const context = await browser.newContext();
  const session = {
    id: "s-goal",
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  const execCtx = { signal: new AbortController().signal };
  const call = (method, ...args) => cm.dispatch(method, args, execCtx);
  try {
    await call("goto", baseUrl);
    const setBody = (html) => context.pages()[0].evaluate((body) => { document.body.innerHTML = body; }, html);
    await fn({ call, cm, baseUrl, requests, setBody });
  } finally {
    await browser.close();
    await new Promise((resolve) => srv.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test("rankLinks puts the link matching the rare goal words first", () => {
  const out = rankLinks(
    [
      link("The SQL Language", "/sql"),
      link("Tables", "/tables"),
      link("Data Types", "/types"),
      link("2.5. Querying a Table", "/tutorial-select"),
      link("Table Basics", "/ddl"),
    ],
    "tutorial about querying a table"
  );
  assert.equal(out[0]?.url, "https://docs.test/tutorial-select");
  assert.equal(out.some((l) => l.text === "Data Types"), false);
});

test("rankLinks prefers an exact label, then the shorter label", () => {
  const out = rankLinks([link("HTML Links - Images", "/a"), link("HTML Links Intro", "/b"), link("HTML Links", "/c")], "html links");
  assert.deepEqual(Array.from(out, (l) => l.url.at(-1)), ["c", "b", "a"]);
});

test("rankLinks matches the URL path and the section heading below the label", () => {
  const out = rankLinks(
    [link("Read more", "/x", "Errata"), link("Read more", "/errata"), link("Errata", "/y"), link("Other", "/z")],
    "errata"
  );
  assert.deepEqual(Array.from(out, (l) => l.url.at(-1)), ["y", "a", "x"]);
});

test("rankLinks keeps page order without a goal, merges repeated URLs and bounds the list", () => {
  const links = [link("One", "/1"), link("One again", "/1"), ...Array.from({ length: 80 }, (_, i) => link(`L${i}`, `/l${i}`))];
  const out = rankLinks(links, "");
  assert.equal(out.length, 8);
  assert.deepEqual(out.slice(0, 2).map((l) => l.text), ["One", "L0"]);
  assert.equal(rankLinks(links, "", { maxResults: 999 }).length, 50);
  assert.equal(rankLinks(links, "", { maxResults: -1 }).length, 1);
  assert.deepEqual(rankLinks([], "goal"), []);
  assert.deepEqual(rankLinks([link("Tables", "/t")], "the of a"), []);
});

test("rankLinks understands accented and non-Latin goals", () => {
  const out = rankLinks([link("Giới thiệu", "/a"), link("Hướng dẫn cài đặt", "/b")], "cài đặt");
  assert.equal(out[0]?.url.at(-1), "b");
  assert.equal(rankLinks([link("首页", "/a"), link("安装指南", "/c")], "安装")[0]?.url.at(-1), "c");
});

test("links returns visible navigable links with their section", async (t) => {
  await withBrowser(t, async ({ call, baseUrl }) => {
    const out = await call("links", "querying a table");
    assert.deepEqual(out[0], { text: "2.5. Querying a Table", url: `${baseUrl}/query`, section: "Tutorial" });
    assert.equal(out.some((l) => /hidden|javascript/.test(l.url)), false);
    await assert.rejects(call("links", { goal: "x" }), /links\(goal\?\)/);
  });
});

test("open follows the best link and reports what it chose", async (t) => {
  await withBrowser(t, async ({ call, baseUrl }) => {
    const out = await call("openLink","Querying a Table");
    assert.equal(out.url, `${baseUrl}/query`);
    assert.equal(out.title, "Query");
    assert.deepEqual(out.link, { text: "2.5. Querying a Table", url: `${baseUrl}/query`, section: "Tutorial" });
  });
});

test("open stays put and lists candidates when no link covers the goal", async (t) => {
  await withBrowser(t, async ({ call, baseUrl, requests }) => {
    const before = requests.length;
    await assert.rejects(call("openLink","querying weather forecast"), /No link matches.*2\.5\. Querying a Table/s);
    await assert.rejects(call("openLink",""), /openLink\(goal\) requires/);
    await assert.rejects(call("openLink","profile"), /Delete profile.*state-changing/s);
    await assert.rejects(call("openLink","avatar"), /state-changing/, "the URL alone can name the action");
    assert.equal(await call("url"), `${baseUrl}/`);
    assert.equal(requests.slice(before).some((u) => u !== "/favicon.ico"), false);
    await call("openLink","Delete profile");
    assert.equal(await call("url"), `${baseUrl}/account/delete`);
  });
});

test("read checks several queries in one call and tolerates line breaks", async (t) => {
  await withBrowser(t, async ({ call, baseUrl }) => {
    await call("goto", `${baseUrl}/query`);
    const out = await call("read", { query: ["select * from weather", "DISTINCT", "absent phrase"], maxChars: 100 });
    assert.equal(out.found, false);
    assert.deepEqual(
      out.passages.map((p) => [p.query, p.found]),
      [["select * from weather", true], ["DISTINCT", true], ["absent phrase", false]]
    );
    assert.match(out.passages[0].text, /SELECT \*\s+FROM weather;/);
    assert.ok(out.passages.every((p) => p.text.length <= 100));
    assert.equal((await call("read", { query: ["DISTINCT"] })).found, true);
    for (const bad of [[], ["ok", ""], ["ok", 3], Array(9).fill("x")]) {
      await assert.rejects(call("read", { query: bad }), /1–8 non-empty strings/);
    }
  });
});

test("a missed read suggests headings and matching links", async (t) => {
  await withBrowser(t, async ({ call, baseUrl }) => {
    const miss = await call("read", { heading: "Querying a Table" });
    assert.equal(miss.found, false);
    assert.deepEqual(miss.headings, ["Manual", "Tutorial"]);
    assert.equal(miss.links[0].url, `${baseUrl}/query`);
  });
});

test("rankLinks tells C, C++ and C# apart and keeps version numbers whole", () => {
  const names = (goal, ...labels) => rankLinks(labels.map((l, i) => link(l, `/${i}`)), goal).map((l) => l.text);
  assert.equal(names("C++", "C", "C++", "C#")[0], "C++");
  assert.equal(names("C++ reference", "C reference", "C++ reference")[0], "C++ reference");
  assert.equal(names("release notes 1.2", "2.1 release notes", "1.2 release notes")[0], "1.2 release notes");
});

test("only whole words or plurals cover a goal", () => {
  const covers = (goal, label) => snapshotTools.scoreLinks([link(label, "/p")], goal)[0]?.covers === true;
  assert.equal(covers("java tutorial", "JavaScript Tutorial"), false);
  assert.equal(covers("news", "New account"), false);
  assert.equal(covers("table", "Tables"), true);
  assert.equal(covers("tables", "Table"), true);
  assert.equal(
    rankLinks([link("JavaScript Guide", "/javascript-guide"), link("The Java Guide", "/p/1")], "java guide")[0].text,
    "The Java Guide"
  );
});

test("open refuses state-changing links however the action is spelled", async (t) => {
  await withBrowser(t, async ({ call, baseUrl, setBody }) => {
    for (const [goal, href, label] of [
      ["avatar", "/user/deleteAvatar", "Avatar"],
      ["session", "/go?to=%2Flogout", "Session"],
      ["account", "/x", "Log off account"],
      ["tài khoản", "/y", "Xóa tài khoản"],
      ["tokens", "/z", "Revoke tokens"],
    ]) {
      await setBody(`<a href="${href}">${label}</a>`);
      await assert.rejects(call("openLink",goal), /state-changing/, `${goal} -> ${href}`);
      assert.equal(await call("url"), `${baseUrl}/`);
    }
  });
});

test("open reports other full matches and works inside an iframe", async (t) => {
  await withBrowser(t, async ({ call, baseUrl, setBody }) => {
    await setBody('<a href="/a1">Setup guide for Linux</a><a href="/a2">Setup guide for macOS</a>');
    const out = await call("openLink","setup guide");
    assert.equal(out.alternatives.length, 1);
    await call("goto", baseUrl);
    await setBody('<a href="/top">Top page</a><iframe id="f" srcdoc="<h1>Inner</h1><a href=/query>Inner query</a>"></iframe>');
    await call("waitFor", { frame: "#f", target: "a" });
    const miss = await call("read", { selector: { frame: "#f", target: "body" }, query: "query syntax" });
    assert.deepEqual(miss.links.map((l) => l.text), ["Inner query"]);
    assert.equal((await call("openLink","inner query", { selector: { frame: "#f", target: "body" } })).url, `${baseUrl}/query`);
  });
});

test("links skips invisible links and unusable long URLs", async (t) => {
  await withBrowser(t, async ({ call, setBody }) => {
    await setBody(`<a href="/ok">Plan</a><a href="/v" style="visibility:hidden" aria-label="Plan hidden">x</a><a href="/${"p".repeat(3000)}">Plan long</a>`);
    assert.deepEqual((await call("links", "plan")).map((l) => l.text), ["Plan"]);
  });
});

test("open sends no request after the call is aborted", async (t) => {
  await withBrowser(t, async ({ cm, baseUrl, requests }) => {
    const abort = new AbortController();
    const pending = cm.dispatch("openLink",["Querying a Table"], { signal: abort.signal });
    abort.abort(new Error("stopped by user"));
    await assert.rejects(pending);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(requests.includes("/query"), false, baseUrl);
  });
});

test("read finds a heading that ends in a symbol and stays fast on hostile headings", async (t) => {
  await withBrowser(t, async ({ call, setBody }) => {
    await setBody(`<h2>C</h2><p>plain c</p><h2>C#</h2><p>sharp</p><h2>Setup#</h2><p>steps</p><h2>${"#".repeat(60_000)}x</h2>`);
    assert.match((await call("read", { heading: "C#" })).text, /sharp/);
    assert.match((await call("read", { heading: "c" })).text, /plain c/);
    const started = Date.now();
    assert.match((await call("read", { heading: "Setup" })).text, /steps/);
    assert.ok(Date.now() - started < 1500, `took ${Date.now() - started} ms`);
  });
});

test("browser_execute flags a result the page already returned", async () => {
  let url = "https://a.test/";
  const page = { url: () => url, title: async () => "T", on() {}, isClosed: () => false };
  const context = { pages: () => [page], newPage: async () => page, on() {} };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-repeat-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const executor = new CodeModeExecutor({ maxWorkers: 1 });
  const session = {
    id: "s-repeat",
    context,
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  let takeover = null;
  const server = createCodeModeServer({
    session, ensureContext: async () => context, files, executor, consumePendingTakeoverSummary: () => takeover,
  });
  const handler = server._requestHandlers.get("tools/call");
  const run = async (code, opts = {}) => {
    const out = await handler({ method: "tools/call", params: { name: "browser_execute", arguments: { code, ...opts } } }, {});
    return JSON.parse(out.content[0].text);
  };
  try {
    const long = 'await browser.url(); return "x".repeat(400)';
    assert.equal((await run(long)).repeat, undefined);
    assert.match((await run(long)).repeat, /same result/i);
    assert.equal((await run('return "y".repeat(400)')).repeat, undefined);
    assert.match((await run(long)).repeat, /same result/i, "an A-B-A loop is still a loop");
    url = "https://a.test/next";
    assert.equal((await run(long)).repeat, undefined);
    url = "https://a.test/";
    assert.match((await run(long)).repeat, /same result/i, "a loop over several pages is still a loop");
    const fit = 'return "f".repeat(3900)';
    await run(fit, { maxBytes: 4100 });
    const tight = await run(fit, { maxBytes: 4100 });
    assert.equal(tight.result?.length, 3900, "the notice never pushes out a result that fits");
    assert.equal(tight.repeat, undefined);
    await run('return "h".repeat(400)');
    takeover = { takeoverId: "tk", reason: "user" };
    const handedBack = await run('return "h".repeat(400)');
    takeover = null;
    assert.equal(handedBack.humanTakeover.takeoverId, "tk");
    assert.equal(handedBack.repeat, undefined, "a takeover report is new information");
    await run("return { ok: true }");
    assert.equal((await run("return { ok: true }")).repeat, undefined, "short status polling is not flagged");
    const big = 'return "z".repeat(60000)';
    await run(big);
    const second = await run(big);
    assert.equal(second.truncated, true);
    assert.match(second.repeat, /same result/i, "truncated output keeps the warning");
    assert.equal((await run(big, { maxBytes: 100_000 })).repeat, undefined, "a larger limit returns text the agent has not seen");
  } finally {
    await executor.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("links and open are callable from guest scripts", () => {
  assert.ok(SDK_METHODS.includes("links") && SDK_METHODS.includes("openLink"));
  assert.equal(SDK_METHODS.includes("open"), false, "agents read open(name) as opening a session");
});
