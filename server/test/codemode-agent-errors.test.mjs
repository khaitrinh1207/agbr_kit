// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";
import { BROWSER_EXECUTE_DESCRIPTION, searchBrowserDocs } from "../src/codemode/docs.mjs";
import { CodeModeExecutor } from "../src/codemode/executor.mjs";
import { createCodeModeServer } from "../src/codemode/server.mjs";
import { FileStagingStore } from "../src/files.mjs";

const SHOP = `<!doctype html><title>Shop</title><h1>Shop</h1>
<p class="price">£51.77</p><p class="price">£20.00</p><p class="price">£9.50</p>
<a class="buy" href="#a" data-id="a1">Add A</a><a class="buy" href="#b" data-id="b2">Add B</a>
<input class="pin" type="password" value="hunter2-a"><input class="pin" type="password" value="hunter2-b">
<form action="/sent"><input id="name" name="name"><button id="go">Submit</button></form>
<a id="pop" href="/window" target="_blank">Open window</a>
<iframe srcdoc="<p class='row'>one</p><p class='row'>two</p>"></iframe>`;

test("the tool description tells agents how to use a popup and how to submit a form", () => {
  assert.match(BROWSER_EXECUTE_DESCRIPTION, /await p; \/\/ browser\.\* now acts on the new tab; p\.title\(\) fails/);
  assert.match(BROWSER_EXECUTE_DESCRIPTION, /Forms: fill, read values back, stop if one differs, submit, then return browser\.text\("body",\{pierce:true\}\)/);
  // tools/list through the stdio bridge must stay under 6,000 bytes (e2e E2E-10); everything except this text takes 4,362.
  const bytes = Buffer.byteLength(JSON.stringify(BROWSER_EXECUTE_DESCRIPTION));
  assert.ok(bytes <= 1_600, `${bytes} bytes`);
});

test("every method the tool description names is documented", () => {
  const names = BROWSER_EXECUTE_DESCRIPTION.split("browser methods:")[1].split("\n").filter((line) => /^- \w+,/.test(line))
    .flatMap((line) => line.slice(2).replace(/\(.*?\)/g, "").split(/, |; /));
  assert.ok(names.length > 40, String(names.length));
  const docs = searchBrowserDocs();
  assert.deepEqual(names.filter((name) => !new RegExp(`\\b${name}\\(`).test(docs)), []);
});

function fakeContext() {
  const page = { url: () => "https://a.test/", title: async () => "T", on() {}, isClosed: () => false };
  return { pages: () => [page], newPage: async () => page, on() {} };
}

async function withServer(context, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-errors-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const executor = new CodeModeExecutor({ maxWorkers: 1 });
  const session = {
    id: "s-errors", context, timezoneId: "", locale: "",
    abortController: new AbortController(), takeoverAbort: new AbortController(),
  };
  const server = createCodeModeServer({ session, ensureContext: async () => context, files, executor });
  const handler = server._requestHandlers.get("tools/call");
  const run = async (code, opts = {}) => {
    const out = await handler({ method: "tools/call", params: { name: "browser_execute", arguments: { code, ...opts } } }, {});
    return { isError: Boolean(out.isError), ...JSON.parse(out.content[0].text) };
  };
  const upload = async (target) => {
    const staged = path.join(tmpDir, "note.txt");
    fs.writeFileSync(staged, "hello");
    files.resolveStagedUpload = () => ({ handleId: "h1", remotePath: staged });
    const out = await handler({ method: "tools/call", params: { name: "browser_file_upload", arguments: { paths: ["h1"], target } } }, {});
    return { isError: Boolean(out.isError), ...JSON.parse(out.content[0].text) };
  };
  try {
    await fn(run, upload);
  } finally {
    await executor.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function withShop(t, fn) {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 to run real Chromium error tests");
    return;
  }
  const channel = fs.existsSync(chromium.executablePath()) ? { channel: "chromium" } : {};
  const browser = await chromium.launch({ ...channel, chromiumSandbox: true });
  const requests = [];
  const web = http.createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(req.url.startsWith("/sent") ? "<title>Sent</title><h1>Thanks</h1>" : req.url === "/window" ? "<title>Window</title><h1>New Window</h1>" : SHOP);
  });
  await new Promise((resolve) => web.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${web.address().port}`;
  try {
    await withServer(await browser.newContext(), async (run, upload) => {
      const opened = await run(`return (await browser.goto("${base}/")).status`);
      assert.equal(opened.result, 200, JSON.stringify(opened));
      await fn({ run, upload, base, requests });
    });
  } finally {
    await browser.close();
    await new Promise((resolve) => web.close(resolve));
  }
}

test("invalid screenshot after click preserves action history", async (t) => {
  await withShop(t, async ({ run, requests }) => {
    const out = await run(`
      await browser.click("#go");
      await browser.waitForURL(/sent/);
      return browser.screenshot({scale:0.4});`);
    assert.equal(out.isError, true);
    assert.match(JSON.stringify(out), /scale/);
    assert.deepEqual(out.actionsAlreadyRun, ["click #go"]);
    assert.equal(requests.filter(url => url.startsWith("/sent")).length, 1);
    const next = await run('return browser.screenshot({target:"h1",attach:false,format:"png"})');
    assert.ok(next.result.bytes > 0);
  });
});

test("an error after a submit says the submit already ran", async (t) => {
  await withShop(t, async ({ run, base }) => {
    const out = await run(`
      await browser.fill("#name", "Secret Person");
      await browser.click({ role: "button", name: "Submit" });
      await browser.waitForURL(/sent/);
      return browser.text({ nope: "h1" });`);
    assert.equal(out.isError, true);
    assert.deepEqual(out.actionsAlreadyRun, ["fill #name", 'click button "Submit"']);
    assert.match(out.next, /do not repeat/i);
    assert.match(out.url, new RegExp(`^${base}/sent`));
    assert.doesNotMatch(JSON.stringify(out.actionsAlreadyRun), /Secret Person/);
  });
});

test("an error before any action, or in the action itself, claims nothing", async (t) => {
  await withShop(t, async ({ run }) => {
    const reading = await run('await browser.text("h1"); return browser.text({ nope: 1 })');
    assert.equal(reading.isError, true);
    assert.equal(reading.actionsAlreadyRun, undefined);
    assert.equal(reading.next, undefined);
    const missed = await run('await browser.click("#absent", { timeout: 500 })');
    assert.equal(missed.isError, true);
    assert.equal(missed.actionsAlreadyRun, undefined);
    const earlier = await run('await browser.click("#name"); return 1');
    assert.equal(earlier.actionsAlreadyRun, undefined, "a successful call needs no warning");
    assert.equal((await run("throw new Error('later')")).actionsAlreadyRun, undefined, "actions of earlier calls are not listed again");
  });
});

test("a guest error after a click, a caught failure and a long batch are reported compactly", async (t) => {
  await withShop(t, async ({ run }) => {
    const guest = await run('await browser.click("#name"); null.x');
    assert.deepEqual(guest.actionsAlreadyRun, ["click #name"]);
    const caught = await run('try { await browser.click("#absent", { timeout: 500 }) } catch {} await browser.press("End"); throw new Error("x")');
    assert.deepEqual(caught.actionsAlreadyRun, ["press"]);
    const many = await run('for (let i = 0; i < 30; i++) await browser.click("#name"); throw new Error("x")');
    assert.equal(many.actionsAlreadyRun.length, 11);
    assert.equal(many.actionsAlreadyRun[0], "20 earlier actions");
  });
});

test("a click whose handler blocks the page past the timeout may have run", async (t) => {
  await withShop(t, async ({ run }) => {
    await run('await browser.eval(() => { document.querySelector("#go").onclick = (e) => { e.preventDefault(); const end = Date.now() + 1500; while (Date.now() < end); }; })');
    const out = await run('await browser.click("#go", { timeout: 600 })');
    assert.equal(out.isError, true, JSON.stringify(out));
    assert.deepEqual(out.actionsAlreadyRun, ["click #go (interrupted; may have run)"]);
  });
});

const setBody = (html) => `await browser.eval((html) => { document.body.innerHTML = html; }, ${JSON.stringify(html)});`;
const BUSY = "const end = Date.now() + 2500; while (Date.now() < end);";

test("at the script timeout only input that was sent is reported, as uncertain", async (t) => {
  await withShop(t, async ({ run }) => {
    const waiting = await run('await browser.click("#name"); await browser.click("#absent")', { timeoutMs: 1500 });
    assert.equal(waiting.code, "run_code_timeout");
    assert.deepEqual(waiting.actionsAlreadyRun, ["click #name"], "the second click was still looking for its element");
  });
  await withShop(t, async ({ run }) => {
    await run(`${setBody('<select id="s"><option>a</option><option>b</option></select>')}
      await browser.eval((busy) => { document.querySelector("#s").onchange = new Function(busy); }, ${JSON.stringify(BUSY)})`);
    const blocked = await run('await browser.select("#s", "b")', { timeoutMs: 1500 });
    assert.deepEqual(blocked.actionsAlreadyRun, ["select #s (interrupted; may have run)"], JSON.stringify(blocked));
  });
});

test("typed text never appears in an error", async (t) => {
  await withShop(t, async ({ run }) => {
    await run(`${setBody('<input id="num" type="number"><input id="slow">')}
      await browser.eval((busy) => { document.querySelector("#slow").onkeydown = new Function(busy); }, ${JSON.stringify(BUSY)})`);
    for (const code of [
      'await browser.fill("#num", "SECRETVAL")',
      'await browser.fill("#num", "SECRETVAL\\nsecond")',
      'await browser.steps([["fill", "#num", "SECRETVAL"]])',
      'await browser.type("#slow", "SECRETVAL", { timeout: 800 })',
    ]) {
      const out = await run(code);
      assert.equal(out.isError, true, code);
      assert.doesNotMatch(JSON.stringify(out), /SECRETVAL|second/, code);
    }
  });
});

test("a field that submits itself when filled is reported as filled", async (t) => {
  await withShop(t, async ({ run }) => {
    await run(`${setBody('<input id="code">')} await browser.eval(() => { const el = document.querySelector("#code"); el.oninput = () => el.remove(); })`);
    const out = await run('await browser.fill("#code", "123456")');
    assert.equal(out.isError, true);
    assert.deepEqual(out.actionsAlreadyRun, ["fill #code"]);
    assert.match(out.message, /field .*gone/i);
  });
});

test("input that the browser refused is not reported as sent", async (t) => {
  await withShop(t, async ({ run }) => {
    await run(setBody('<input id="off" disabled><input id="ro" readonly><div id="div">x</div><input id="num" type="number"><input id="ok"><button id="covered">b</button><div style="position:fixed;inset:200px 0 0 0">cover</div>'));
    const codes = [
      'await browser.fill("#off", "x", { timeout: 600 })',
      'await browser.clear("#off", { timeout: 600 })',
      'await browser.fill("#ro", "x", { timeout: 600 })',
      'await browser.fill("#div", "x", { timeout: 600 })',
      'await browser.fill("#num", "abc", { timeout: 600 })',
      'await browser.press("Foo", "#ok")',
      'await browser.click({ text: "performing x action" }, { timeout: 600 })',
      'await browser.check("#ok")',
    ];
    for (const code of codes) {
      const out = await run(code);
      assert.equal(out.isError, true, code);
      assert.equal(out.actionsAlreadyRun, undefined, `${code}: ${JSON.stringify(out)}`);
    }
  });
});

test("a key press that closes its own tab is reported", async (t) => {
  await withShop(t, async ({ run }) => {
    const out = await run(`const popup = browser.waitForPopup(); await browser.eval(() => { window.open("/window"); }); await popup;
      await browser.eval(() => { addEventListener("keydown", () => { window.close(); const end = Date.now() + 400; while (Date.now() < end); }); });
      await browser.press("Enter"); return browser.text("h1.none", { timeout: 300 })`, { timeoutMs: 20000 });
    assert.equal(out.isError, true, JSON.stringify(out));
    assert.match(String(out.actionsAlreadyRun), /^press/);
  });
});

test("a read that matches several elements returns their values and the way to pick one", async (t) => {
  await withShop(t, async ({ run }) => {
    const price = await run('return browser.text(".price")');
    assert.equal(price.isError, true, "text() never guesses which element was meant");
    assert.match(price.message, /matches multiple elements \(3\)/);
    assert.match(price.message, /nth 0: £51\.77.*nth 1: £20\.00.*nth 2: £9\.50/s);
    assert.match(price.remediation, /\{ selector: "\.price", nth: 0 \}.*allTexts/s);
    assert.equal((await run('return browser.text({ selector: ".price", nth: 1 })')).result, "£20.00");
    const attr = await run('return browser.attr({ selector: ".buy" }, "data-id")');
    assert.match(attr.message, /nth 0: a1.*nth 1: b2/s);
    const scoped = await run('return browser.read({ selector: ".price" })');
    assert.match(scoped.message, /nth 0: £51\.77/);
    const framed = await run('return browser.text({ frame: "iframe", target: ".row" })');
    assert.match(framed.message, /nth 0: one.*nth 1: two/s);
    assert.match(framed.remediation, /Add nth to the target/);
    assert.equal((await run('return browser.text({ frame: "iframe", target: ".row", nth: 1 })')).result, "two");
  });
});

test("a match list never exposes field values and an action on several elements is refused", async (t) => {
  await withShop(t, async ({ run }) => {
    const pin = await run('return browser.value(".pin")');
    assert.match(pin.message, /matches multiple elements \(2\)/);
    assert.doesNotMatch(JSON.stringify(pin), /hunter2/);
    const attribute = await run('return browser.attr(".pin", "value")');
    assert.doesNotMatch(JSON.stringify(attribute), /hunter2/);
    const click = await run('await browser.click(".buy")');
    assert.equal(click.isError, true);
    assert.match(click.message, /matches multiple elements \(2\)/);
    assert.match(click.message, /nth 0: Add A.*nth 1: Add B/s);
    assert.equal(click.actionsAlreadyRun, undefined);
    assert.doesNotMatch((await run("return browser.url()")).result, /#[ab]$/, "nothing was clicked");
  });
});

test("match lists cover rich editors, several iframes and file uploads without exposing content", async (t) => {
  await withShop(t, async ({ run, upload }) => {
    await run(setBody('<div class="ed" contenteditable>my private draft</div><div class="ed" contenteditable aria-label="Note">second secret</div>' +
      '<iframe class="fr" srcdoc="<p class=z>1</p>"></iframe><iframe class="fr" srcdoc="<p class=z>2</p>"></iframe>' +
      '<input class="up" type="file" name="first" data-x="attr-secret-1"><input class="up" type="file" name="other">'));
    const editor = await run('await browser.click(".ed")');
    assert.match(editor.message, /multiple elements \(2\).*nth 1: Note/s);
    assert.doesNotMatch(JSON.stringify(editor), /private draft|second secret/);
    const frames = await run('return browser.text({ frame: ".fr", target: ".z" })');
    assert.match(frames.message, /2 iframes/);
    assert.match(frames.remediation, /\.fr >> nth=0/);
    assert.equal((await run('return browser.text({ frame: ".fr >> nth=1", target: ".z" })')).result, "2");
    const files = await upload(".up");
    assert.equal(files.isError, true);
    assert.match(files.message, /multiple elements \(2\).*nth 0: first; nth 1: other/s);
    assert.doesNotMatch(JSON.stringify(files), /attr-secret/);
  });
});

test("scope options accept { css } and never fall back to the whole page", async (t) => {
  await withShop(t, async ({ run }) => {
    await run(setBody('<div id="m"><p>inside text</p><a href="/in">Inside</a></div><p>outside text</p><a id="open" href="/out">Open report</a>'));
    for (const code of ['browser.read({ css: "#m" })', 'browser.snapshot({ css: "#m" })', 'browser.links("", { css: "#m" })', 'browser.find(/inside|open/i, { css: "#m" })']) {
      const out = await run(`return ${code}`);
      assert.equal(out.isError, false, JSON.stringify(out));
      assert.match(JSON.stringify(out.result), /inside/i, code);
      assert.doesNotMatch(JSON.stringify(out.result), /outside|Open report/, code);
    }
    const near = await run('await browser.click({ css: "#opens" }, { timeout: 500 })');
    const same = await run('await browser.click({ selector: "#opens" }, { timeout: 500 })');
    assert.equal(near.message, same.message, "both spellings rank the same candidates");
  });
});

test("a target written as { css } works, alone and nested", async (t) => {
  await withShop(t, async ({ run }) => {
    assert.equal((await run('return browser.text({ css: "h1" })')).result, "Shop");
    assert.equal((await run('return browser.text({ within: { css: "form" }, target: { css: "button" } })')).result, "Submit");
    assert.equal((await run('return browser.count({ css: ".price", hasText: "20" })')).result, 1);
    assert.match((await run('return browser.text({ xpath: "//h1" })')).message, /\{ css: "#id" \}/);
  });
});

test("a frame is never ignored, however the target is written", async (t) => {
  await withShop(t, async ({ run }) => {
    const read = async (target) => (await run(`return browser.text(${target})`));
    for (const target of [
      '{ frame: "iframe", target: ".row >> nth=1" }',
      '{ frame: "iframe", css: ".row", nth: 1 }',
      '{ frame: { css: "iframe" }, css: ".row", nth: 1 }',
      '{ frame: { selector: "iframe" }, target: { css: ".row", nth: 1 } }',
    ]) {
      assert.equal((await read(target)).result, "two", target);
    }
    for (const target of ['{ frame: { role: "x" }, css: "h1" }', '{ frame: 0, css: "h1" }', '{ frame: "", css: "h1" }', '{ frame: "iframe" }']) {
      const out = await read(target);
      assert.equal(out.isError, true, `${target} must not read the outer page: ${JSON.stringify(out)}`);
      assert.match(out.message, /frame/i);
    }
    const inFrame = "() => document.querySelectorAll('.row').length";
    assert.equal((await run(`return browser.eval(${inFrame}, null, { frame: { css: "iframe" } })`)).result, 2);
    assert.match((await run(`return browser.eval(${inFrame}, null, { frame: 0 })`)).message, /frame/);
  });
});

test("waitForPopup misuse is answered with a working example", async (t) => {
  await withServer(fakeContext(), async (run) => {
    const callback = await run('await browser.waitForPopup(() => browser.click("#pop"))');
    assert.match(callback.message, /const popup = browser\.waitForPopup\(\); await browser\.click\(target\); await popup;/);
    const asPage = await run('const popup = { url: "x" }; return popup.title()');
    assert.match(asPage.remediation, /plain data/);
    assert.match((await run('return page.title()')).remediation, /browser\.\*/);
  });
  await withShop(t, async ({ run }) => {
    const early = await run('await browser.waitForPopup({ timeout: 300 }); await browser.click("#pop")');
    assert.match(early.remediation, /const popup = browser\.waitForPopup\(\); await browser\.click\(target\); await popup;/);
    const inPage = await run("return browser.eval(() => document.nope())");
    assert.doesNotMatch(inPage.remediation, /plain data/, "page code is not the browser SDK");
    const out = await run('const popup = browser.waitForPopup(); await browser.click("#pop"); await popup; return browser.text("h1")');
    assert.equal(out.result, "New Window", JSON.stringify(out));
  });
});

test("guest scripts have URL and URLSearchParams", async () => {
  await withServer(fakeContext(), async (run) => {
    const value = async (code) => {
      const out = await run(code);
      assert.equal(out.isError, false, JSON.stringify(out));
      return out.result;
    };
    assert.deepEqual(
      await value('const u = new URL("../b?x=1&x=2#h", "https://a.test:8080/p/q/"); return [u.href, u.origin, u.hostname, u.port, u.pathname, u.search, u.hash, u.searchParams.get("x"), u.searchParams.getAll("x"), String(u)]'),
      ["https://a.test:8080/p/b?x=1&x=2#h", "https://a.test:8080", "a.test", "8080", "/p/b", "?x=1&x=2", "#h", "1", ["1", "2"], "https://a.test:8080/p/b?x=1&x=2#h"]
    );
    assert.equal(await value('const u = new URL("https://a.test/?a=1"); u.searchParams.set("q", "tiếng Việt & more"); u.pathname = "/s"; return u'),
      "https://a.test/s?a=1&q=ti%E1%BA%BFng+Vi%E1%BB%87t+%26+more");
    assert.deepEqual(await value('const p = new URLSearchParams({ a: 1, b: "x y" }); p.append("a", 2); p.delete("b"); return [p.toString(), p.has("b"), p.size, [...p]]'),
      ["a=1&a=2", false, 2, [["a", "1"], ["a", "2"]]]);
    assert.deepEqual(await value('const p = new URLSearchParams("a=1&a=2&b=3"); const had = [p.has("a", "2"), p.has("a", "9")]; p.delete("a", "1"); return [p.toString(), had]'),
      ["a=2&b=3", [true, false]]);
    assert.deepEqual(await value('return [URL.canParse("nope"), URL.canParse("/x", "https://a.test")]'), [false, true]);
    assert.match((await run('return new URL("nope")')).message, /Invalid URL/);
    assert.match((await run('return new URL("https://a.test/" + "x".repeat(70000))')).message, /too long/);
    assert.equal(await value('return typeof require + typeof process + typeof fetch'), "undefinedundefinedundefined");
  });
});

test("a URL object can be passed to browser calls", async (t) => {
  await withShop(t, async ({ run, base, requests }) => {
    const out = await run(`const u = new URL("/window", await browser.url()); await browser.goto(u); return browser.title()`);
    assert.equal(out.result, "Window", JSON.stringify(out));
    assert.ok(requests.includes("/window"), base);
  });
});
