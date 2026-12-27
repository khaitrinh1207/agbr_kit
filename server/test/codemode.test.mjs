// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AdmissionController } from "../src/admission.mjs";
import { searchBrowserDocs } from "../src/codemode/docs.mjs";
import { CodeModeExecutor } from "../src/codemode/executor.mjs";
import { CodeModeSession, SDK_METHODS } from "../src/codemode/sdk.mjs";
import { compactJsonPayload, createCodeModeServer } from "../src/codemode/server.mjs";
import { StructuredError, sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { WorkerPool } from "../src/pool.mjs";

async function startHostServer(mcpHost) {
  const server = http.createServer(async (req, res) => {
    try {
      const pathname = new URL(req.url || "/", "http://localhost").pathname;
      if (pathname === "/mcp" && req.method === "POST") {
        await mcpHost.handleMcpPost(req, res);
        return;
      }
      if (pathname === "/mcp" && req.method === "DELETE") {
        await mcpHost.handleMcpDelete(req, res);
        return;
      }
      res.writeHead(404);
      res.end();
    } catch (err) {
      sendStructuredError(res, err);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function postMcp(baseUrl, { pathWithQuery = "/mcp", sessionId = null, clientId = "dev-1", tunnelId = "tun-1", payload }) {
  const headers = {
    "Content-Type": "application/json",
    "X-AGBR-Client-Id": clientId,
    "X-AGBR-Tunnel-Id": tunnelId,
  };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const resp = await fetch(`${baseUrl}${pathWithQuery}`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const text = await resp.text();
  return { status: resp.status, headers: resp.headers, json: text ? JSON.parse(text) : null };
}

test("CodeModeExecutor enforces QuickJS isolation, TypeScript stripping, slice-accurate CPU budgets, maxOps, OOM containment, and worker recycling", async () => {
  const executor = new CodeModeExecutor({
    maxWorkers: 2,
    warmWorkers: 1,
    maxRunsPerWorker: 3,
    cpuBudgetMs: 250,
    memoryLimitBytes: 16 * 1024 * 1024,
    maxOps: 5,
  });

  const methods = ["echo", "delay"];
  const dispatchRpc = async (method, args) => {
    if (method === "echo") return { echoed: args[0] ?? null };
    if (method === "delay") {
      await new Promise((r) => setTimeout(r, Number(args[0] || 50)));
      return { waited: args[0] };
    }
    throw new Error(`unknown ${method}`);
  };

  try {
    // 1. Sandbox isolation: no Node globals (process, require, fetch, fs)
    const iso = await executor.execute({
      code: `
        const typeProcess = typeof process;
        const typeRequire = typeof require;
        const typeFetch = typeof fetch;
        console.log("isolated", typeProcess);
        const echoed = await browser.echo({ ok: true });
        return { typeProcess, typeRequire, typeFetch, echoed };
      `,
      methods,
      dispatchRpc,
    });
    assert.equal(iso.result.typeProcess, "undefined");
    assert.equal(iso.result.typeRequire, "undefined");
    assert.equal(iso.result.typeFetch, "undefined");
    assert.deepEqual(iso.result.echoed, { echoed: { ok: true } });
    assert.equal(iso.logs.length, 1);
    assert.equal(iso.logs[0].text, "isolated undefined");

    // 2. TypeScript type annotations: arrow wrapper, trailing semicolon/comment, AND body-style TS with return
    const tsOut = await executor.execute({
      code: `
        // leading comment
        async (browser: any): Promise<number> => {
          const item: { label: string; count: number } = { label: "ok", count: 42 };
          const res = await browser.echo(item);
          return res.echoed.count + 1;
        }; // trailing comment
      `,
      methods,
      dispatchRpc,
    });
    assert.equal(tsOut.result, 43);

    const bodyTsOut = await executor.execute({
      code: `
        const label: string = "body-ts";
        const echoed = await browser.echo(label);
        return { label, echoed: echoed.echoed };
      `,
      methods,
      dispatchRpc,
    });
    assert.deepEqual(bodyTsOut.result, { label: "body-ts", echoed: "body-ts" });

    // 2b. Pre-aborted signal rejects cleanly without TDZ crash and preserves non-takeover error code
    const preAborted = new AbortController();
    preAborted.abort("client-cancelled");
    await assert.rejects(
      () => executor.execute({ code: `return 1;`, methods, dispatchRpc, signal: preAborted.signal }),
      (err) => err.code === "tool_execution_failed" && err.message.includes("client-cancelled")
    );

    // 2c. Guest global tampering (JSON overwrite, hidden __bbResolve) & DAG/circular safety
    const tamperOut = await executor.execute({
      code: `
        const hasResolve = typeof __bbResolve;
        globalThis.JSON = null;
        const echoed = await browser.echo({ ok: "intrinsic" });
        return { hasResolve, echoed: echoed.echoed.ok };
      `,
      methods,
      dispatchRpc,
    });
    assert.deepEqual(tamperOut.result, { hasResolve: "undefined", echoed: "intrinsic" });

    await assert.rejects(
      () =>
        executor.execute({
          code: `
            let a = ["x".repeat(1000)];
            for (let i = 0; i < 25; i++) a = [a, a];
            return a;
          `,
          methods,
          dispatchRpc,
          cpuBudgetMs: 300,
          memoryLimitBytes: 8 * 1024 * 1024,
        }),
      (err) => err.code === "tool_execution_failed" || err.code === "run_code_timeout"
    );

    // 2d. compactJsonPayload strictly respects UTF-8 byte ceiling on multi-byte text + quotes + logs
    const compactOut = compactJsonPayload(
      {
        result: { text: 'Tiếng Việt "escaped" \\ '.repeat(2000) },
        logs: Array.from({ length: 25 }, (_, i) => ({ level: "log", text: "L".repeat(800) + i })),
        url: "https://example.com",
        title: "UTF-8 Test",
        downloads: [],
      },
      4096
    );
    assert.ok(Buffer.byteLength(compactOut, "utf8") <= 4096, `compactJsonPayload exceeded 4096 bytes: ${Buffer.byteLength(compactOut, "utf8")}`);
    assert.equal(JSON.parse(compactOut).truncated, true);

    // 3. Long await (600ms > 250ms cpuBudgetMs) MUST NOT trigger CPU interrupt
    const slowAwait = await executor.execute({
      code: `
        const first = await browser.delay(450);
        const second = await browser.echo("after-wait");
        return { first, second };
      `,
      methods,
      dispatchRpc,
      cpuBudgetMs: 200,
      timeoutMs: 5_000,
    });
    assert.deepEqual(slowAwait.result.second, { echoed: "after-wait" });

    // 4. Infinite CPU loop BEFORE await aborts cleanly within CPU budget
    await assert.rejects(
      () =>
        executor.execute({
          code: `while (true) {}`,
          methods,
          dispatchRpc,
          cpuBudgetMs: 150,
          timeoutMs: 5_000,
        }),
      (err) => err.code === "run_code_timeout"
    );

    // 5. Infinite CPU loop AFTER await ALSO aborts cleanly within CPU budget
    await assert.rejects(
      () =>
        executor.execute({
          code: `await browser.delay(50); while (true) {}`,
          methods,
          dispatchRpc,
          cpuBudgetMs: 150,
          timeoutMs: 5_000,
        }),
      (err) => err.code === "run_code_timeout"
    );

    // 6. Max RPC operations cap prevents runaway loops
    await assert.rejects(
      () =>
        executor.execute({
          code: `
            for (let i = 0; i < 10; i++) {
              await browser.echo(i);
            }
          `,
          methods,
          dispatchRpc,
          maxOps: 5,
        }),
      /maximum browser operations/i
    );

    // 7. Guest OOM containment (4 MiB cap): fails cleanly and next run still succeeds
    await assert.rejects(
      () =>
        executor.execute({
          code: `
            const junk = [];
            for (let i = 0; i < 200000; i++) junk.push({ idx: i, text: "item-" + i });
            return junk.length;
          `,
          methods,
          dispatchRpc,
          cpuBudgetMs: 5_000,
          memoryLimitBytes: 4 * 1024 * 1024,
        }),
      (err) => err.code === "tool_execution_failed" && /out of memory/i.test(err.message)
    );

    // 8. Subsequent call succeeds cleanly after OOM & recycling
    const afterOom = await executor.execute({
      code: `return (await browser.echo("recovered")).echoed;`,
      methods,
      dispatchRpc,
    });
    assert.equal(afterOom.result, "recovered");
  } finally {
    await executor.close();
  }
});

test("Code Mode MCP server exposes 4 compact tools, browser_docs search, 32 KiB compaction, and unstaged upload path rejection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-unit-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 50 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 2 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const mockPool = {
    acquireContext: async () => {
      const pages = [];
      return {
        context: {
          pages: () => pages,
          newPage: async () => {
            const pg = {
              on: () => {},
              url: () => "about:blank",
              title: async () => "Mock",
              isClosed: () => false,
              setViewportSize: async () => {},
            };
            pages.push(pg);
            return pg;
          },
        },
        workerIndex: 0,
        release: async () => {},
      };
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    close: async () => {},
  };

  const host = new McpHost({ admission, pool: mockPool, files, toolMode: "code" });
  const srv = await startHostServer(host);

  try {
    // 1. Default mode is "code"
    const init = await postMcp(srv.baseUrl, {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "cm-test", version: "1.0.0" },
        },
      },
    });
    assert.equal(init.status, 200);
    const sid = init.headers.get("mcp-session-id");
    assert.ok(sid);

    await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: { jsonrpc: "2.0", method: "notifications/initialized" },
    });

    // 2. tools/list has strictly 4 server tools and small schema footprint
    const list = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    });
    assert.equal(list.status, 200);
    const tools = list.json.result.tools;
    assert.deepEqual(
      tools.map((t) => t.name),
      ["browser_execute", "browser_docs", "browser_file_upload", "browser_wait_for_release"]
    );
    const schemaBytes = Buffer.byteLength(JSON.stringify(tools), "utf8");
    assert.ok(schemaBytes < 6_000, `Code Mode schema too large: ${schemaBytes} bytes`);

    // 3. browser_docs lookup returns focused TypeScript signatures
    const docsRes = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "browser_docs", arguments: { query: "iframe" } },
      },
    });
    assert.equal(docsRes.status, 200);
    assert.match(docsRes.json.result.content[0].text, /frame/);
    assert.match(searchBrowserDocs({ topic: "files" }), /setInputFiles/);

    // 4. browser_execute compacts > 32 KiB return payloads
    const bigRes = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `return { blob: "Z".repeat(60000) };` },
        },
      },
    });
    assert.equal(bigRes.status, 200);
    const compacted = JSON.parse(bigRes.json.result.content[0].text);
    assert.equal(compacted.truncated, true);
    assert.ok(compacted.originalBytes > 60_000);
    assert.ok(compacted.resultPreview.length <= 32 * 1024);

    // 5. Rejects arbitrary unstaged file paths in browser_file_upload and browser.setInputFiles
    const badUpload = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "browser_file_upload",
          arguments: { paths: ["/etc/passwd"], stageOnly: true },
        },
      },
    });
    assert.equal(badUpload.status, 200);
    assert.equal(badUpload.json.result.isError, true);
    assert.match(badUpload.json.result.content[0].text, /upload_outside_root/);

    const badSetFiles = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `await browser.setInputFiles("input[type=file]", ["/etc/passwd"]);` },
        },
      },
    });
    assert.equal(badSetFiles.status, 200);
    assert.equal(badSetFiles.json.result.isError, true);
    assert.match(badSetFiles.json.result.content[0].text, /unstaged upload reference rejected/i);
  } finally {
    await srv.close();
    await host.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Round 2 Code Mode: eval(fn), RegExp serialization, wrapUserCode multi-statement functions, multi-body, waitForURL, websockets, saveResponseBody (>200 dl), per-tab logs, scroll, sleep clamp, and safe HUD detail", async () => {
  const { CodeModeSession, SDK_METHODS, formatSafeActionDetail, revivePattern } = await import("../src/codemode/sdk.mjs");
  const { createCodeModeServer } = await import("../src/codemode/server.mjs");
  const { wrapUserCode } = await import("../src/codemode/sandbox-worker.mjs");
  const { default: EventEmitter } = await import("node:events");

  const executor = new CodeModeExecutor({ maxWorkers: 2, warmWorkers: 1, cpuBudgetMs: 1_000, maxOps: 100 });
  const rpcLog = [];
  const dispatchRpc = async (method, args) => {
    rpcLog.push({ method, args });
    if (method === "eval") return { expr: args[0], arg: args[1] };
    return { method, args };
  };

  try {
    // 1. #2 eval(fn) serializes plain/arrow functions and rejects native, bound, shorthand, class, and functions in other positions
    const evalRes = await executor.execute({
      code: `
        const a = await browser.eval((x) => x + 1, 41);
        const b = await browser.eval(function named(v) { return v.k; }, { k: "ok" });
        const errors = [];
        for (const fn of [
          () => browser.eval(Math.max),
          () => browser.eval(((x) => x).bind(null)),
          () => browser.eval(({ m() { return 1; } }).m),
          () => browser.eval(class Foo {}),
          () => browser.click(() => {}),
          () => browser.eval("1", () => {}),
        ]) {
          try { await fn(); errors.push("NO_ERR"); }
          catch (e) { errors.push(e instanceof TypeError ? "TypeError:" + e.message : e.name); }
        }
        return { a, b, errors };
      `,
      methods: SDK_METHODS,
      dispatchRpc,
    });
    assert.match(evalRes.result.a.expr, /\(x\) => x \+ 1/);
    assert.equal(evalRes.result.a.arg, 41);
    assert.match(evalRes.result.b.expr, /function named/);
    assert.equal(evalRes.result.errors.length, 6);
    for (const errText of evalRes.result.errors) {
      assert.ok(errText.startsWith("TypeError:"), `expected TypeError, got ${errText}`);
    }

    // 2. #2 RegExp recursive serialization in pattern methods, rejection in non-pattern methods, and tamper resistance
    const reRes = await executor.execute({
      code: `
        const RealRegExp = RegExp;
        globalThis.JSON = null;
        globalThis.RegExp = function Fake() {};
        Object.prototype.toJSON = () => "PWNED";
        Array.prototype.toJSON = () => "PWNED_ARR";
        const clickOut = await browser.click({ frame: "iframe#x", target: { role: "button", name: /Submit\\s+Now/gi } });
        const pressOut = await browser.press("Enter", { label: /Search/i });
        const urlOut = await browser.waitForURL(/\\/dashboard\\/\\d+/g);
        const rejected = [];
        for (const run of [
          () => browser.goto(/https/),
          () => browser.fill("#a", /secret/),
          () => browser.press(/Enter/),
          () => browser.waitForURL(new RealRegExp("a".repeat(513))),
        ]) {
          try { await run(); rejected.push("NO_ERR"); }
          catch (e) { rejected.push(e instanceof TypeError ? "TypeError" : e.name); }
        }
        delete Object.prototype.toJSON;
        delete Array.prototype.toJSON;
        return { clickOut, pressOut, urlOut, rejected };
      `,
      methods: SDK_METHODS,
      dispatchRpc,
    });
    assert.deepEqual(reRes.result.clickOut.args[0].target.name, { __bbType: "RegExp", source: "Submit\\s+Now", flags: "gi" });
    assert.deepEqual(reRes.result.pressOut.args[1].label, { __bbType: "RegExp", source: "Search", flags: "i" });
    assert.deepEqual(reRes.result.urlOut.args[0], { __bbType: "RegExp", source: "\\/dashboard\\/\\d+", flags: "g" });
    assert.deepEqual(reRes.result.rejected, ["TypeError", "TypeError", "TypeError", "TypeError"]);

    // revivePattern strips stateful g/y and rejects >512 chars / bad flags
    const revived = revivePattern({ __bbType: "RegExp", source: "abc", flags: "giy" });
    assert.ok(revived instanceof RegExp);
    assert.equal(revived.flags, "i");
    assert.throws(() => revivePattern({ __bbType: "RegExp", source: "a".repeat(513), flags: "" }), TypeError);
    assert.throws(() => revivePattern({ __bbType: "RegExp", source: "a", flags: "z" }), TypeError);

    // 3. #3 wrapUserCode handles multi-statement async/sync function declarations, trailing block comments, and clean user syntax errors
    const multiFn = await executor.execute({
      code: `
        async function helper(n) { return n * 2; }
        function addOne(n) { return n + 1; }
        return addOne(await helper(20));
      `,
      methods: SDK_METHODS,
      dispatchRpc,
    });
    assert.equal(multiFn.result, 41);

    const trailingBlockComment = await executor.execute({
      code: `async (b) => { return 99; }; /* trailing block comment */`,
      methods: SDK_METHODS,
      dispatchRpc,
    });
    assert.equal(trailingBlockComment.result, 99);

    assert.ok(!wrapUserCode("const broken = (").includes(": any"), "wrapUserCode must not inject ': any'");
    await assert.rejects(
      () => executor.execute({ code: `const broken = (`, methods: SDK_METHODS, dispatchRpc }),
      (err) => !/unexpected token ':'/i.test(err.message)
    );

    // 4. Unit test CodeModeSession directly for #2 eval(0-arg), #4, #5, #6, #8, #9, #16, #17, #18
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-r2-sdk-"));
    const files = new FileStagingStore({ baseDir: tmpDir, maxFileBytes: 1024, readFreeMiB: () => 4096 });
    files.initSessionDir("sess-r2");

    const makeMockPage = (initialUrl = "https://app.example.com/") => {
      const ee = new EventEmitter();
      let currentUrl = initialUrl;
      let closed = false;
      const calls = { locator: [], first: 0, ariaCalls: [], waitForURL: [], scrollEval: null, wheel: null, getByText: [] };
      const makeLoc = (sel, isFirst = false) => ({
        first: () => {
          calls.first += 1;
          return makeLoc(sel, true);
        },
        ariaSnapshot: async (opts) => {
          calls.ariaCalls.push({ sel, isFirst, opts });
          if (sel === "body" && opts?.mode === "ai" && ee._ariaErr) throw ee._ariaErr;
          return `snap(${sel},first=${isFirst},mode=${opts?.mode || "none"})`;
        },
        innerText: async () => `text(${sel},first=${isFirst})`,
        innerHTML: async () => `html(${sel},first=${isFirst})`,
        evaluate: async (_fn, arg, opts) => {
          calls.scrollEval = { sel, arg, opts };
        },
        waitFor: async (opts) => {
          calls.waitFor = { sel, opts };
        },
      });
      return Object.assign(ee, {
        calls,
        url: () => currentUrl,
        setUrl: (u) => { currentUrl = u; },
        title: async () => "Mock Page",
        isClosed: () => closed,
        close: async () => {
          closed = true;
          ee.emit("close");
        },
        setViewportSize: async () => {},
        locator: (sel) => {
          calls.locator.push(sel);
          return makeLoc(sel, false);
        },
        getByText: (pat, opts) => {
          calls.getByText.push({ pat, opts });
          return makeLoc(`text:${String(pat)}`, false);
        },
        mouse: {
          wheel: async (x, y) => { calls.wheel = { x, y }; },
        },
        evaluate: async (script) => new Function(`return (${script})`)(),
        waitForURL: async (matcher, opts) => {
          calls.waitForURL.push({ matcher, opts });
          if (ee._waitUrlErr) throw ee._waitUrlErr;
        },
        waitForResponse: async (pred, opts) => {
          for (const candidate of ee._mockResponses || []) {
            if (pred(candidate)) return candidate;
          }
          throw new Error(`waitForResponse timed out (${opts.timeout}ms)`);
        },
      });
    };

    const page0 = makeMockPage("https://app.example.com/tab0");
    const page1 = makeMockPage("https://app.example.com/tab1");
    const mockContext = Object.assign(new EventEmitter(), {
      pages: () => [page0, page1].filter((p) => !p.isClosed()),
      newPage: async () => page1,
    });
    const pushedActions = [];
    const session = {
      id: "sess-r2",
      closed: false,
      context: mockContext,
      activePageIndex: 0,
      takeover: { active: false },
      lastAction: null,
      activeStream: { notifyAgentAction: (a) => pushedActions.push(a) },
      abortController: new AbortController(),
      takeoverAbort: new AbortController(),
    };
    const cm = new CodeModeSession({ session, ensureContext: async () => mockContext, files });
    const execCtx = { signal: new AbortController().signal, attachedImages: [], reservedImages: 0 };

    // #2 eval(fn) with 0 args calls __bbTarget() (args.length === 0) rather than __bbTarget(undefined)
    assert.equal(await cm.dispatch("eval", ["(...a) => a.length"], execCtx), 0);
    assert.equal(await cm.dispatch("eval", ["(x = 7) => x"], execCtx), 7);
    assert.equal(await cm.dispatch("eval", ["(x) => x + 1", 41], execCtx), 42);

    // #4 Multi-body unscoped snapshot/text/html call .first(); ariaSnapshot only falls back on unsupported mode error
    const snap0 = await cm.dispatch("snapshot", [], execCtx);
    assert.equal(snap0, "snap(body,first=true,mode=ai)");
    assert.equal(await cm.dispatch("text", [], execCtx), "text(body,first=true)");
    assert.equal(await cm.dispatch("html", [], execCtx), "html(html,first=true)");
    assert.equal(await cm.dispatch("text", ["#explicit"], execCtx), "text(#explicit,first=false)");

    // Unsupported mode error triggers fallback without mode
    page0._ariaErr = new Error("Invalid mode: ai");
    const snapFallback = await cm.dispatch("snapshot", [], execCtx);
    assert.equal(snapFallback, "snap(body,first=true,mode=none)");
    // Non-mode error (e.g. timeout) rethrows immediately without fallback retry
    const ariaCallsBefore = page0.calls.ariaCalls.length;
    page0._ariaErr = new Error("Locator timeout 15000ms exceeded");
    await assert.rejects(() => cm.dispatch("snapshot", [], execCtx), /Locator timeout/);
    assert.equal(page0.calls.ariaCalls.length, ariaCallsBefore + 1);
    page0._ariaErr = null;

    // #5 waitForURL: substring, glob, RegExp, default 15s timeout & domcontentloaded, single-* timeout hint
    await cm.dispatch("waitForURL", ["/dashboard"], execCtx);
    const wSub = page0.calls.waitForURL.at(-1);
    assert.equal(typeof wSub.matcher, "function");
    assert.equal(wSub.matcher(new URL("https://app.example.com/app/dashboard?x=1")), true);
    assert.equal(wSub.opts.timeout, 15_000);
    assert.equal(wSub.opts.waitUntil, "domcontentloaded");

    await cm.dispatch("waitForURL", [{ __bbType: "RegExp", source: "\\/orders\\/\\d+", flags: "gi" }, { waitUntil: "load" }], execCtx);
    const wRe = page0.calls.waitForURL.at(-1);
    assert.equal(wRe.matcher(new URL("https://app.example.com/orders/42")), true);
    assert.equal(wRe.opts.waitUntil, "load");

    await assert.rejects(() => cm.dispatch("waitForURL", ["/x", { waitUntil: "bogus" }], execCtx), TypeError);

    page0._waitUrlErr = new Error("page.waitForURL: Timeout 15000ms exceeded");
    await assert.rejects(
      () => cm.dispatch("waitForURL", ["https://app.example.com/*/orders"], execCtx),
      /single '\*' in URL globs does not cross '\/'/i
    );
    page0._waitUrlErr = null;

    // #2 waitForText honors opts.exact & RegExp
    await cm.dispatch("waitForText", [{ __bbType: "RegExp", source: "^Done$", flags: "i" }, { exact: true }], execCtx);
    assert.ok(page0.calls.getByText.at(-1).pat instanceof RegExp);
    assert.equal(page0.calls.getByText.at(-1).opts.exact, true);

    // #6 websockets tracking, binary placeholder, sensitive redaction, per-tab filtering
    const mockWs = new EventEmitter();
    mockWs.url = () => "wss://rt.example.com/socket?token=topsecret123&room=lobby";
    page0.emit("websocket", mockWs);
    mockWs.emit("framesent", { payload: JSON.stringify({ auth: "Bearer eyJabc.def.ghi", password: "hunter2", ok: true }) });
    mockWs.emit("framereceived", { payload: Buffer.from([1, 2, 3, 4, 5]) });
    mockWs.emit("close");
    const wsList = await cm.dispatch("websockets", [{ urlIncludes: "/socket" }], execCtx);
    assert.equal(wsList.length, 1);
    assert.equal(wsList[0].tabIndex, 0);
    assert.ok(!wsList[0].url.includes("topsecret123"), `token leaked in WS url: ${wsList[0].url}`);
    assert.equal(wsList[0].totalFramesSent, 1);
    assert.equal(wsList[0].totalFramesReceived, 1);
    assert.ok(!wsList[0].frames[0].textPreview.includes("eyJabc"), "Bearer token leaked in WS frame");
    assert.ok(!wsList[0].frames[0].textPreview.includes("hunter2"), "password leaked in WS frame");
    assert.deepEqual(
      { isBinary: wsList[0].frames[1].isBinary, sizeBytes: wsList[0].frames[1].sizeBytes, textPreview: wsList[0].frames[1].textPreview },
      { isBinary: true, sizeBytes: 5, textPreview: "<binary 5 bytes>" }
    );
    const wsNoFrames = await cm.dispatch("websockets", [{ includeFrames: false }], execCtx);
    assert.equal(wsNoFrames[0].frames, undefined);

    // #9 per-tab console() & network() with tabIndex and discard on close
    page0.emit("console", { type: () => "log", text: () => "from-tab-0" });
    page1.emit("console", { type: () => "error", text: () => "from-tab-1" });
    page0.emit("response", { request: () => ({ method: () => "GET" }), url: () => "https://app.example.com/a", status: () => 200, ok: () => true });
    page1.emit("response", { request: () => ({ method: () => "POST" }), url: () => "https://app.example.com/b", status: () => 500, ok: () => false });

    const curConsole = await cm.dispatch("console", [], execCtx);
    assert.equal(curConsole.length, 1);
    assert.equal(curConsole[0].text, "from-tab-0");
    assert.equal(curConsole[0].tabIndex, 0);
    const allConsole = await cm.dispatch("console", [{ tab: "all" }], execCtx);
    assert.equal(allConsole.length, 2);
    assert.deepEqual(allConsole.map((e) => e.tabIndex).sort(), [0, 1]);
    const tab1Net = await cm.dispatch("network", [{ tab: 1, failedOnly: true }], execCtx);
    assert.equal(tab1Net.length, 1);
    assert.equal(tab1Net[0].tabIndex, 1);
    assert.equal(tab1Net[0].status, 500);
    await page1.close();
    const afterCloseConsole = await cm.dispatch("console", [{ tab: "all" }], execCtx);
    assert.equal(afterCloseConsole.length, 1);

    // #8 saveResponseBody: skips OPTIONS preflight, RFC 5987 filename, maxFileBytes check, and >200 downloads tracking
    const preflightResp = {
      request: () => ({ method: () => "OPTIONS" }),
      url: () => "https://api.example.com/export",
      status: () => 204,
      headers: () => ({}),
      body: async () => Buffer.alloc(0),
    };
    const realResp = {
      request: () => ({ method: () => "POST" }),
      url: () => "https://api.example.com/export",
      status: () => 200,
      headers: () => ({
        "content-type": "application/pdf",
        "content-disposition": "attachment; filename*=UTF-8''b%C3%A1o-c%C3%A1o.pdf; filename=\"fallback.pdf\"",
      }),
      body: async () => Buffer.from("%PDF-1.4 mock"),
    };
    page0._mockResponses = [preflightResp, realResp];
    // Pre-fill savedDownloads to 200 entries to prove per-call tracking works past MAX_LOG_RING!
    for (let i = 0; i < 205; i += 1) {
      cm.savedDownloads.push({ name: `old-${i}.txt`, remotePath: `/tmp/old-${i}.txt`, sizeBytes: 1 });
    }
    const callDl = cm.beginCallDownloads();
    const saved = await cm.dispatch("saveResponseBody", [{ __bbType: "RegExp", source: "\\/export$", flags: "" }], execCtx);
    const perCallDls = cm.endCallDownloads(callDl);
    assert.equal(saved.name, "báo-cáo.pdf");
    assert.equal(saved.status, 200);
    assert.equal(perCallDls.length, 1);
    assert.equal(perCallDls[0].name, "báo-cáo.pdf");

    // Pre-body Content-Length exceeding maxFileBytes (1024) fails fast without reading body
    let bodyReadCalled = false;
    page0._mockResponses = [{
      request: () => ({ method: () => "GET" }),
      url: () => "https://api.example.com/huge",
      status: () => 200,
      headers: () => ({ "content-length": "99999" }),
      body: async () => { bodyReadCalled = true; return Buffer.alloc(99999); },
    }];
    await assert.rejects(() => cm.dispatch("saveResponseBody", ["/huge"], execCtx), (e) => e.code === "file_too_large");
    assert.equal(bodyReadCalled, false);

    // #16 scroll centering + Number.isFinite guard
    await cm.dispatch("scroll", [{ target: "#footer" }], execCtx);
    assert.deepEqual(page0.calls.scrollEval.arg, { block: "center", inline: "nearest", behavior: "instant" });
    await assert.rejects(() => cm.dispatch("scroll", [{ target: "#footer", block: "bogus" }], execCtx), TypeError);
    await assert.rejects(() => cm.dispatch("scroll", [{ x: Number.NaN, y: 10 }], execCtx), TypeError);

    // #17 sleep clamp warning & compactJsonPayload maxBytes
    const normalSleep = await cm.dispatch("sleep", [5], execCtx);
    assert.equal(normalSleep.actualMs, 5);
    assert.equal(normalSleep.clamped, undefined);
    const clampedSleep = await cm.dispatch("sleep", [-10], execCtx);
    assert.equal(clampedSleep.actualMs, 0);
    assert.equal(clampedSleep.clamped, true);
    assert.match(clampedSleep.warning, /clamped/i);

    const trunc = JSON.parse(compactJsonPayload({ result: "X".repeat(5000), logs: [], url: "", title: "", downloads: [] }, 2048));
    assert.equal(trunc.truncated, true);
    assert.equal(trunc.maxBytes, 2048);

    // #18 Secret-safe lastAction.detail + notifyAgentAction (never leaks fill/type/eval/cookies/handleDialog)
    assert.equal(formatSafeActionDetail("goto", ["https://app.example.com/auth?token=secret#frag"]), "https://app.example.com/auth");
    assert.equal(formatSafeActionDetail("click", [{ role: "button", name: "Save" }]), 'button "Save"');
    for (const secretMethod of ["fill", "type", "eval", "cookies", "handleDialog"]) {
      assert.equal(formatSafeActionDetail(secretMethod, ["#pw", "SuperSecret123!"]), "");
    }
    assert.ok(pushedActions.length > 0, "expected notifyAgentAction calls on activeStream");

    // Verify 6-tool tools/list JSON (4 server + browser_live_view + browser_close_context) stays strictly < 6,000 B
    const tmpServer = createCodeModeServer({ session, ensureContext: async () => mockContext, files, executor });
    assert.ok(tmpServer);
    const serverToolsBytes = Buffer.byteLength(
      JSON.stringify([
        { name: "browser_execute", description: (await import("../src/codemode/docs.mjs")).BROWSER_EXECUTE_DESCRIPTION },
      ]),
      "utf8"
    );
    assert.ok(serverToolsBytes < 2_500, `BROWSER_EXECUTE_DESCRIPTION unexpectedly bloated: ${serverToolsBytes} B`);

    // Regression checks for Round 2 audit findings:
    // (a) async shorthand methods rejected in QuickJS with TypeError (not Chromium SyntaxError); valid async arrow with string ")=>" accepted
    const asyncShorthandRes = await executor.execute({
      code: `
        const errs = [];
        const obj1 = { async() { return 1; } };
        const obj2 = { async(a = () => 1) { return a(); } };
        for (const fn of [obj1.async, obj2.async]) {
          try { await browser.eval(fn); } catch (e) { errs.push(String(e)); }
        }
        const okArrow = await browser.eval(async (x = ")=>") => x, "ok");
        return { errs, okArrow };
      `,
      methods: SDK_METHODS,
      dispatchRpc: async (m, a) => ({ m, a }),
    });
    assert.equal(asyncShorthandRes.result.errs.length, 2);
    for (const errText of asyncShorthandRes.result.errs) {
      assert.ok(errText.startsWith("TypeError:"), `expected TypeError for async shorthand method, got ${errText}`);
    }
    assert.equal(asyncShorthandRes.result.okArrow.a[1], "ok");

    // (b) Prototype tampering immunity (Set.prototype.has & globalThis.String) + depth 32 ok vs depth 33 TypeError
    const tamperRes = await executor.execute({
      code: `
        Set.prototype.has = () => false;
        Set.prototype.add = () => {};
        const cyc = {}; cyc.self = cyc;
        let cycErr = "";
        try { await browser.click(cyc); } catch (e) { cycErr = String(e); }

        let d32 = /ok/i;
        for (let i = 0; i < 32; i++) d32 = { target: d32 };
        const ok32 = await browser.click(d32);

        let d33 = /no/i;
        for (let i = 0; i < 33; i++) d33 = { target: d33 };
        let err33 = "";
        try { await browser.click(d33); } catch (e) { err33 = String(e); }
        return { cycErr, ok32: Boolean(ok32), err33 };
      `,
      methods: SDK_METHODS,
      dispatchRpc: async () => ({ ok: true }),
    });
    assert.match(tamperRes.result.cycErr, /TypeError:.*circular reference/i);
    assert.equal(tamperRes.result.ok32, true);
    assert.match(tamperRes.result.err33, /TypeError:.*maximum nesting depth/i);

    // (c) wrapUserCode with multiple trailing // comments still invokes arrow function
    const multiCommentRes = await executor.execute({
      code: `async (browser) => {\n  return "comment-ok";\n}; // line 1\n// line 2`,
      methods: SDK_METHODS,
      dispatchRpc: async () => ({}),
    });
    assert.equal(multiCommentRes.result, "comment-ok");

    // (d) browser.websockets() redacts >512-char JWTs (including truncated) and escaped-quote passwords
    const longJwt = `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.${"A".repeat(750)}.sig`;
    const wsSec = new EventEmitter();
    wsSec.url = () => "wss://api.example.com/ws?token=sec999";
    page0.emit("websocket", wsSec);
    wsSec.emit("framesent", { payload: JSON.stringify({ type: "auth", access_token: longJwt }) });
    wsSec.emit("framereceived", { payload: JSON.stringify({ password: 'my"secret', safe: "visible" }) });
    const secWsList = await cm.dispatch("websockets", [{ urlIncludes: "/ws" }], execCtx);
    assert.equal(secWsList.length, 1);
    assert.ok(!secWsList[0].frames[0].textPreview.includes("eyJhbGci"), "long JWT leaked in WS textPreview");
    assert.ok(secWsList[0].frames[0].textPreview.includes("[REDACTED]"), "expected [REDACTED] for long JWT");
    assert.ok(!secWsList[0].frames[1].textPreview.includes("secret"), "escaped-quote password leaked in WS textPreview");
    assert.ok(secWsList[0].frames[1].textPreview.includes("visible"), "non-secret sibling field should stay intact");

    // (e) saveResponseBody RFC 5987 filename* with language tag (UTF-8'en'...)
    page0._mockResponses = [{
      request: () => ({ method: () => "GET" }),
      url: () => "https://api.example.com/lang-export",
      status: () => 200,
      headers: () => ({
        "content-type": "text/csv",
        "content-disposition": "attachment; filename=\"fallback.csv\"; filename*=UTF-8'en'b%C3%A1o%20c%C3%A1o.csv",
      }),
      body: async () => Buffer.from("a,b\n1,2\n"),
    }];
    const langSaved = await cm.dispatch("saveResponseBody", ["/lang-export"], execCtx);
    assert.equal(langSaved.name, "báo cáo.csv");

    // (f) switchTab / closeTab accept { index } object returned by newTab()
    const page2 = makeMockPage("https://app.example.com/tab2");
    mockContext.pages = () => [page0, page2].filter((p) => !p.isClosed());
    mockContext.newPage = async () => page2;
    const tabObj = await cm.dispatch("newTab", [], execCtx);
    assert.equal(tabObj.index, 1);
    const switchedObj = await cm.dispatch("switchTab", [tabObj], execCtx);
    assert.equal(switchedObj.index, 1);
    const closedObj = await cm.dispatch("closeTab", [tabObj], execCtx);
    assert.equal(closedObj.remaining, 1);

    // (g) browser_docs({ topic: "network" }) cross-links saveResponseBody()
    const netDocs = (await import("../src/codemode/docs.mjs")).searchBrowserDocs({ topic: "network" });
    assert.match(netDocs, /saveResponseBody/);

    // (h) formatToolError populates actionable remediation for common Playwright errors
    const errSession = {
      id: "cm-err-hint",
      sessionName: "",
      abortController: new AbortController(),
      takeoverAbort: new AbortController(),
      activeStream: null,
    };
    const errServer = createCodeModeServer({
      session: errSession,
      ensureContext: async () => ({
        pages: () => [
          {
            isClosed: () => false,
            url: () => "https://example.com/",
            title: async () => "Err",
            on: () => {},
            evaluate: async () => {
              throw new Error("Execution context was destroyed, most likely because of a navigation");
            },
          },
        ],
        newPage: async () => {
          throw new Error("unused");
        },
      }),
      files,
      executor,
    });
    const callHandler = errServer._requestHandlers.get("tools/call");
    const navErrOut = await callHandler({
      method: "tools/call",
      params: { name: "browser_execute", arguments: { code: "return await browser.eval(() => 1);" } },
    });
    assert.equal(navErrOut.isError, true);
    const navErrJson = JSON.parse(navErrOut.content[0].text);
    assert.match(navErrJson.remediation, /waitForURL|waitForLoadState/i);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  } finally {
    await executor.close();
  }
});

test("Real Chromium Code Mode integration: multi-step script, cross-iframe aria-ref, screenshot attachment, download flush, and < 500ms Takeover abort", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 inside Playwright container to run real Chromium Code Mode test");
    return;
  }

  // Local test HTTP server serving a multi-step form, iframe, and file download.
  const fixtureSrv = http.createServer((req, res) => {
    if (req.url === "/download") {
      res.writeHead(200, {
        "Content-Type": "text/csv",
        "Content-Disposition": 'attachment; filename="report.csv"',
      });
      res.end("col1,col2\nok,42\n");
      return;
    }
    if (req.url === "/child") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><button id="inner-btn" onclick="this.textContent='Inner Clicked'">Inner Action</button>`);
      return;
    }
    if (req.url === "/csp") {
      res.writeHead(200, {
        "Content-Type": "text/html",
        "Content-Security-Policy": "script-src 'none'",
      });
      res.end(`<!doctype html><title>Strict CSP</title><div id="csp-val">CSP-OK</div>`);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html>
      <title>Code Mode App</title>
      <input id="name" placeholder="Full Name" />
      <input id="agree" type="checkbox" />
      <button id="go" onclick="document.getElementById('out').textContent='Hello ' + document.getElementById('name').value">Submit</button>
      <div id="out"></div>
      <a id="dl" href="/download">Download CSV</a>
      <iframe id="sub" src="/child" width="240" height="80"></iframe>
    `);
  });
  await new Promise((resolve) => fixtureSrv.listen(0, "127.0.0.1", resolve));
  const fixtureUrl = `http://127.0.0.1:${fixtureSrv.address().port}`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-real-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir: tmpDir,
    readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 4096 * 1024 * 1024, workingSetPct: 2.5 }),
    readShmPct: () => 5,
    readFilesFreeMiB: () => 4096,
  });
  const pool = new WorkerPool({
    warmWorkers: 1,
    maxWorkers: 1,
    targetSessionsPerWorker: 4,
    shmReapIntervalMs: 0,
  });
  await pool.start();

  const host = new McpHost({ admission, pool, files, toolMode: "code" });
  const srv = await startHostServer(host);

  try {
    const init = await postMcp(srv.baseUrl, {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "cm-real", version: "1.0.0" },
        },
      },
    });
    assert.equal(init.status, 200);
    const sid = init.headers.get("mcp-session-id");
    await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: { jsonrpc: "2.0", method: "notifications/initialized" },
    });

    // 1. Multi-step form + cross-iframe aria-ref click + screenshot attachment in ONE browser_execute call
    const flow = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `
              await browser.goto(${JSON.stringify(fixtureUrl)}, undefined);
              await browser.fill({ placeholder: "Full Name" }, "Ada Lovelace", undefined);
              await browser.check("#agree", undefined);
              const checked = await browser.eval("() => document.getElementById('agree').checked;");
              await browser.click({ role: "button", name: "Submit" }, undefined);
              const greeting = await browser.text("#out", undefined);
              const snap = await browser.snapshot(undefined);
              const m = snap.match(/button "Inner Action" \\[ref=([^\\]]+)\\]/);
              if (!m) throw new Error("missing iframe button ref in snapshot: " + snap);
              await browser.click({ ref: m[1] });
              const innerText = await browser.text({ frame: "#sub", target: "#inner-btn" });
              await browser.clipboardWrite("agbr-clip-roundtrip");
              const clip = await browser.clipboardRead();
              const shot = await browser.screenshot(undefined);
              return { greeting, checked, innerRef: m[1], innerText, clipText: clip.text, shotBytes: shot.bytes };
            `,
          },
        },
      },
    });
    assert.equal(flow.status, 200);
    assert.equal(flow.json.result.isError, undefined, JSON.stringify(flow.json));
    const parsedFlow = JSON.parse(flow.json.result.content[0].text);
    assert.equal(parsedFlow.result.greeting, "Hello Ada Lovelace");
    assert.equal(parsedFlow.result.checked, true);
    assert.equal(parsedFlow.result.innerText, "Inner Clicked");
    assert.equal(parsedFlow.result.clipText, "agbr-clip-roundtrip");
    assert.ok(parsedFlow.result.shotBytes > 500);
    assert.equal(flow.json.result.content[1]?.type, "image");
    assert.equal(flow.json.result.content[1]?.mimeType, "image/jpeg");

    // 1b. Concurrent Promise.all screenshot enforces MAX_ATTACHED_IMAGES (3) synchronously
    const burstShot = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `
              const results = await Promise.allSettled([
                browser.screenshot(),
                browser.screenshot(),
                browser.screenshot(),
                browser.screenshot(),
                browser.screenshot(),
              ]);
              const ok = results.filter((r) => r.status === "fulfilled").length;
              const unattached = await browser.screenshot({ attach: false });
              return { ok, rejected: results.length - ok, unattachedBytes: unattached.bytes };
            `,
          },
        },
      },
    });
    assert.equal(burstShot.status, 200);
    const burstData = JSON.parse(burstShot.json.result.content[0].text);
    assert.equal(burstData.result.ok, 3);
    assert.equal(burstData.result.rejected, 2);
    assert.ok(burstData.result.unattachedBytes > 500);
    assert.equal(burstShot.json.result.content.filter((c) => c.type === "image").length, 3);

    // 1c. browser.eval works on strict CSP (script-src 'none') and trailing comment
    const cspEval = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `
              await browser.goto(${JSON.stringify(`${fixtureUrl}/csp`)});
              const v = await browser.eval("(sel) => document.querySelector(sel).textContent; // trailing", "#csp-val");
              await browser.goto(${JSON.stringify(fixtureUrl)});
              return v;
            `,
          },
        },
      },
    });
    assert.equal(cspEval.status, 200);
    assert.equal(JSON.parse(cspEval.json.result.content[0].text).result, "CSP-OK");

    // 2. Download triggered inside browser_execute flushes and populates X-AGBR-Downloads header
    const dlCall = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `
              const [dl] = await Promise.all([
                browser.waitForDownload(),
                browser.click("#dl"),
              ]);
              return dl;
            `,
          },
        },
      },
    });
    assert.equal(dlCall.status, 200);
    const dlHdr = dlCall.headers.get("x-agbr-downloads");
    assert.ok(dlHdr, "expected X-AGBR-Downloads header after Code Mode download");
    const dlList = JSON.parse(Buffer.from(dlHdr, "base64").toString("utf8"));
    assert.equal(dlList.length, 1);
    assert.equal(dlList[0].name, "report.csv");

    // 3. Mid-script Takeover Lock aborts active browser_execute cleanly in < 500 ms
    const longCallPromise = postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `await browser.sleep(8000); return "never";` },
        },
      },
    });
    await new Promise((r) => setTimeout(r, 150));
    const t0 = performance.now();
    await host.setTakeover(sid, "dev-1", { active: true, viewerId: "v-cm" });
    const aborted = await longCallPromise;
    const abortMs = performance.now() - t0;
    assert.equal(aborted.status, 409);
    assert.equal(aborted.json.error.data.code, "human_takeover_active");
    assert.ok(abortMs < 500, `Takeover abort took ${abortMs.toFixed(1)}ms (> 500ms)`);

    // 4. After releasing Takeover, subsequent browser_execute succeeds normally
    await host.setTakeover(sid, "dev-1", { active: false, viewerId: "v-cm" });
    const afterRelease = await postMcp(srv.baseUrl, {
      sessionId: sid,
      payload: {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: { code: `return await browser.title();` },
        },
      },
    });
    assert.equal(afterRelease.status, 200);
    assert.equal(JSON.parse(afterRelease.json.result.content[0].text).result, "Code Mode App");

    // 5. Query override ?mode=classic works side-by-side on the same McpHost
    const classicInit = await postMcp(srv.baseUrl, {
      pathWithQuery: "/mcp?mode=classic",
      tunnelId: "tun-classic",
      payload: {
        jsonrpc: "2.0",
        id: 10,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "classic-override", version: "1.0.0" },
        },
      },
    });
    assert.equal(classicInit.status, 200);
    const classicSid = classicInit.headers.get("mcp-session-id");
    await postMcp(srv.baseUrl, {
      sessionId: classicSid,
      tunnelId: "tun-classic",
      payload: { jsonrpc: "2.0", method: "notifications/initialized" },
    });
    const classicTools = await postMcp(srv.baseUrl, {
      sessionId: classicSid,
      tunnelId: "tun-classic",
      payload: { jsonrpc: "2.0", id: 11, method: "tools/list", params: {} },
    });
    assert.ok(classicTools.json.result.tools.length > 10, "expected classic Playwright tool list");
  } finally {
    await new Promise((resolve) => fixtureSrv.close(resolve));
    await srv.close();
    await host.close();
    await pool.close();
    admission.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("screenshot rejects unknown options before capture", async () => {
  let captures = 0, saves = 0;
  const page = {
    url: () => "about:blank", on() {}, isClosed: () => false,
    screenshot: async () => { captures++; return Buffer.from("image"); },
  };
  const cm = new CodeModeSession({
    session: { id: "s-shot" },
    ensureContext: async () => ({ pages: () => [page], on() {} }),
    files: { commitDownload: async () => { saves++; return {name: "shot.png"}; } },
  });
  const ctx = { attachedImages: [], reservedImages: 0, signal: new AbortController().signal, deadlineAt: Date.now() + 5000 };
  const shot = (opts) => cm.dispatch("screenshot", [opts], ctx);
  await assert.rejects(shot({ scale: 0.4, bogusOption: "private-value", save: true }), err => {
    assert.match(err.message, /screenshot.*bogusOption.*scale.*target.*fullPage.*format.*quality.*attach.*save.*mask.*timeout/);
    assert.doesNotMatch(err.message, /private-value/);
    return true;
  });
  await assert.rejects(shot({ ["bad\n" + "x".repeat(900)]: 1 }), err =>
    err.message.length < 400 && !err.message.includes("\n"));
  assert.deepEqual([captures, saves, ctx.reservedImages, ctx.attachedImages.length], [0, 0, 0, 0]);
  assert.equal((await shot(undefined)).attached, true);
});

test("CodeModeSession parseTabIndex rejects non-numeric/empty/bool values and remediation covers goto/response/download", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-tab-rem-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  const executor = new CodeModeExecutor();
  const pages = [
    { url: () => "https://example.com/a", title: async () => "A", bringToFront: async () => {}, close: async () => {}, on: () => {}, isClosed: () => false },
    { url: () => "https://example.com/b", title: async () => "B", bringToFront: async () => {}, close: async () => {}, on: () => {}, isClosed: () => false },
  ];
  const mockContext = {
    pages: () => pages,
    newPage: async () => pages[1],
    on: () => {},
  };
  const session = {
    id: "s-tab",
    lastAction: null,
    activeStream: null,
    timezoneId: "",
    locale: "",
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 10_000, screenshots: [] };

  try {
    const cm = new CodeModeSession({ session, ensureContext: async () => mockContext, files });
    // Valid numbers, numeric strings, and { index } objects work.
    const sw1 = await cm.dispatch("switchTab", [{ index: 1 }], execCtx);
    assert.equal(sw1.index, 1);
    const sw0 = await cm.dispatch("switchTab", ["0"], execCtx);
    assert.equal(sw0.index, 0);

    // Invalid inputs MUST throw instead of coercing to 0 or 1 via Number().
    for (const bad of ["", "   ", null, undefined, false, true, [], {}, { index: "" }, { index: null }, { index: false }, { index: true }]) {
      await assert.rejects(() => cm.dispatch("switchTab", [bad], execCtx), /out of range/i, `switchTab should reject ${JSON.stringify(bad)}`);
    }
    for (const bad of ["", "   ", false, true, [], {}, { index: "" }, { index: null }, { index: false }]) {
      await assert.rejects(() => cm.dispatch("closeTab", [bad], execCtx), /out of range/i, `closeTab should reject ${JSON.stringify(bad)}`);
    }

    // Remediation hints on StructuredError wrapped from QuickJS/Playwright calls.
    const throwingPages = [
        {
          url: () => "https://example.com/",
          title: async () => "Err",
          goto: async () => {
            throw new Error("page.goto: Timeout 10000ms exceeded.");
          },
          waitForResponse: async () => {
            throw new Error('page.waitForResponse: Timeout 5000ms exceeded. waiting for event "response"');
          },
          waitForEvent: async () => {
            throw new Error('page.waitForEvent: Timeout 5000ms exceeded. waiting for event "download"');
          },
          on: () => {},
          isClosed: () => false,
        },
      ];
    const throwingContext = { pages: () => throwingPages, on: () => {} };
    const srv = createCodeModeServer({
      session: {
        id: "s-rem",
        lastAction: null,
        activeStream: null,
        timezoneId: "",
        locale: "",
        abortController: new AbortController(),
        takeoverAbort: new AbortController(),
      },
      ensureContext: async () => throwingContext,
      files,
      executor,
    });
    const callHandler = srv._requestHandlers.get("tools/call");

    const gotoRes = await callHandler({ method: "tools/call", params: { name: "browser_execute", arguments: { code: `await browser.goto("https://example.com/slow");` } } });
    const gotoErr = JSON.parse(gotoRes.content[0].text);
    assert.match(gotoErr.remediation, /browser\.url\(\)/);

    const respRes = await callHandler({ method: "tools/call", params: { name: "browser_execute", arguments: { code: `await browser.waitForResponse("/api/slow", { timeoutMs: 500 });` } } });
    const respErr = JSON.parse(respRes.content[0].text);
    assert.match(respErr.remediation, /browser\.network\(\)/);

    const dlRes = await callHandler({ method: "tools/call", params: { name: "browser_execute", arguments: { code: `await browser.waitForDownload({ timeoutMs: 500 });` } } });
    const dlErr = JSON.parse(dlRes.content[0].text);
    assert.match(dlErr.remediation, /saveResponseBody/);

    // Network/proxy error remediations must never be empty.
    for (const [errText, expectedRe] of [
      ["page.goto: net::ERR_TUNNEL_CONNECTION_FAILED at https://internal.example.test/app", /VPN|AGBR_VPN_DOMAINS|AGBR_LOCAL_PORTS/i],
      ["page.goto: net::ERR_PROXY_CONNECTION_FAILED at https://internal.example.test/app", /VPN|proxy/i],
      ["page.goto: net::ERR_NAME_NOT_RESOLVED at https://missing.example.test/", /DNS|agbr vpn add/i],
      ["page.goto: net::ERR_CONNECTION_REFUSED at http://localhost:5173/", /listening|AGBR_LOCAL_PORTS/i],
      ["page.goto: net::ERR_CONNECTION_TIMED_OUT at https://slow.example.test/", /timed out|reachability/i],
    ]) {
      // A Page proxy has stable identity across actions; change the fixture behavior, not the tab.
      throwingPages[0].goto = async () => { throw new Error(errText); };
      const netRes = await callHandler({ method: "tools/call", params: { name: "browser_execute", arguments: { code: `await browser.goto("https://example.test/");` } } });
      const netErr = JSON.parse(netRes.content[0].text);
      assert.ok(netErr.remediation && netErr.remediation.length > 0, `expected non-empty remediation for ${errText}`);
      assert.match(netErr.remediation, expectedRe, `unexpected remediation for ${errText}: ${netErr.remediation}`);
    }
  } finally {
    await executor.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CodeModeSession masks sensitive URL query tokens in browser.network() and aborts in-flight click/goto cleanly on signal", async () => {
  const { EventEmitter } = await import("node:events");
  const { CodeModeSession } = await import("../src/codemode/sdk.mjs");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-redact-abort-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  files.initSessionDir("s-ra");

  let clickExecuted = false;
  let windowStopCalled = false;
  const fakePage = Object.assign(new EventEmitter(), {
    url: () => "https://app.example/",
    title: async () => "App",
    isClosed: () => false,
    setViewportSize: async () => {},
    evaluate: async (fn) => {
      if (String(fn).includes("window.stop")) windowStopCalled = true;
      return null;
    },
    goto: () => new Promise(() => {}), // hangs forever until aborted
    locator: () => ({
      waitFor: async ({ timeout }) => {
        await new Promise((r) => setTimeout(r, timeout));
        const err = new Error(`locator.waitFor: Timeout ${timeout}ms exceeded.`);
        err.name = "TimeoutError";
        throw err;
      },
      click: async () => {
        clickExecuted = true;
      },
    }),
  });
  const fakeCtx = Object.assign(new EventEmitter(), {
    pages: () => [fakePage],
  });
  const session = {
    id: "s-ra",
    closed: false,
    takeover: { active: false },
    lastAction: null,
    activeStream: null,
    timezoneId: "",
    locale: "",
    context: fakeCtx,
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };

  try {
    const cm = new CodeModeSession({ session, ensureContext: async () => fakeCtx, files });
    await cm.ensurePage();

    // 1. browser.network() MUST mask sensitive query params on both response & requestfailed!
    fakePage.emit("response", {
      url: () => "https://api.example/auth?token=SUPER_SECRET_TOK&api_key=K123&page=2",
      status: () => 200,
      ok: () => true,
      request: () => ({ method: () => "GET" }),
    });
    fakePage.emit("requestfailed", {
      url: () => "https://api.example/fail?access_token=FAIL_SECRET&ok=1",
      method: () => "POST",
      failure: () => ({ errorText: "net::ERR_ABORTED" }),
    });
    const logs = await cm.dispatch("network", [{}], { signal: new AbortController().signal });
    assert.equal(logs.length, 2);
    assert.ok(!logs[0].url.includes("SUPER_SECRET_TOK"), `response token leaked: ${logs[0].url}`);
    assert.ok(!logs[0].url.includes("K123"), `response api_key leaked: ${logs[0].url}`);
    assert.match(logs[0].url, /page=2/);
    assert.ok(!logs[1].url.includes("FAIL_SECRET"), `requestfailed token leaked: ${logs[1].url}`);
    assert.match(logs[1].url, /ok=1/);

    // 2. Aborting signal during click() aborts immediately AND never invokes loc.click()!
    const clickAc = new AbortController();
    const t0 = performance.now();
    const clickPromise = cm.dispatch("click", ["#missing-btn", { timeout: 10_000 }], { signal: clickAc.signal });
    setTimeout(() => clickAc.abort(new Error("Takeover interrupted")), 80);
    await assert.rejects(() => clickPromise);
    const clickElapsed = performance.now() - t0;
    assert.ok(clickElapsed < 1000, `aborted click took ${clickElapsed}ms`);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(clickExecuted, false, "aborted click must NEVER execute late after abort");

    // 3. Aborting signal during hung goto() rejects immediately and invokes window.stop()!
    const gotoAc = new AbortController();
    const t1 = performance.now();
    const gotoPromise = cm.dispatch("goto", ["https://slow.example/"], { signal: gotoAc.signal });
    setTimeout(() => gotoAc.abort(new Error("Takeover interrupted")), 50);
    await assert.rejects(() => gotoPromise);
    assert.ok(performance.now() - t1 < 500, "aborted goto must reject immediately");
    assert.equal(windowStopCalled, true, "aborted goto must attempt window.stop()");

    // 4. waitFor() MUST always reject with TimeoutError on timeout (never false-succeed on deadline jitter)!
    let jitterCount = 0;
    fakePage.locator = () => ({
      waitFor: async ({ timeout }) => {
        jitterCount += 1;
        await new Promise((r) => setTimeout(r, Math.max(1, timeout - 1)));
        const err = new Error(`locator.waitFor: Timeout ${timeout}ms exceeded.`);
        err.name = "TimeoutError";
        throw err;
      },
    });
    await assert.rejects(
      () => cm.dispatch("waitFor", ["#never-appears", { timeout: 220 }], { signal: new AbortController().signal }),
      /Timeout/i,
      "waitFor must always throw TimeoutError when element never appears"
    );
    assert.ok(jitterCount >= 1);

    // 5. Aborting mid-saveResponseBody MUST NOT commit late downloads after abort!
    let resolveLateResp = null;
    fakePage.waitForResponse = () => new Promise((resolve) => { resolveLateResp = resolve; });
    const origCommit = files.commitDownload.bind(files);
    let lateCommits = 0;
    files.commitDownload = async (...args) => {
      lateCommits += 1;
      return origCommit(...args);
    };
    const saveAc = new AbortController();
    const savePromise = cm.dispatch("saveResponseBody", ["/report.pdf", { timeout: 5000 }], { signal: saveAc.signal });
    setTimeout(() => saveAc.abort(new Error("Takeover interrupted")), 30);
    await assert.rejects(() => savePromise);
    resolveLateResp?.({
      url: () => "https://app.example/report.pdf",
      status: () => 200,
      headers: () => ({ "content-type": "application/pdf" }),
      body: async () => Buffer.from("%PDF-late"),
    });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(lateCommits, 0, "aborted saveResponseBody must never commit a late download");

    // 6. Aborting mid-waitForDownload MUST NOT track late downloads after abort!
    let resolveLateDl = null;
    fakePage.waitForEvent = () => new Promise((resolve) => { resolveLateDl = resolve; });
    const dlAc = new AbortController();
    const dlPromise = cm.dispatch("waitForDownload", [{ timeout: 5000 }], { signal: dlAc.signal });
    setTimeout(() => dlAc.abort(new Error("Takeover interrupted")), 30);
    await assert.rejects(() => dlPromise);
    let lateSaveAs = false;
    resolveLateDl?.({
      suggestedFilename: () => "late.bin",
      saveAs: async () => { lateSaveAs = true; },
    });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(lateSaveAs, false, "aborted waitForDownload must never save a late download");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Wave 2 Code Mode: StructuredError preservation, unsettled Promise fail-fast, closeTab index, console warn, and cookies(url)", async () => {
  const executor = new CodeModeExecutor({ maxWorkers: 1, warmWorkers: 1 });
  try {
    // 1. StructuredError thrown by host SDK preserves code/layer/httpStatus/remediation across QuickJS boundary
    await assert.rejects(
      () =>
        executor.execute({
          code: `await browser.newTab("https://example.com");`,
          methods: ["newTab"],
          dispatchRpc: async () => {
            throw new StructuredError({
              layer: "browser",
              code: "max_pages_exceeded",
              message: "Tab limit reached",
              remediation: "Close old tabs",
              httpStatus: 429,
            });
          },
        }),
      (err) => err instanceof StructuredError && err.code === "max_pages_exceeded" && err.httpStatus === 429
    );

    // 2. Unsettled Promise with zero pending RPCs fails fast (< 1s) instead of hanging until 60s wallTimer
    const t0 = performance.now();
    await assert.rejects(
      () =>
        executor.execute({
          code: `return new Promise(() => {});`,
          methods: ["url"],
          timeoutMs: 10_000,
          dispatchRpc: async () => "",
        }),
      /never settled/i
    );
    assert.ok(performance.now() - t0 < 2_000, "unsettled Promise should fail fast");
  } finally {
    await executor.close();
  }

  // 3. CodeModeSession closeTab index shift, console("warn"), cookies("https://..."), and newTab MAX_PAGES_EXCEEDED
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-w2-sdk-"));
  try {
    const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
    const makePage = (urlStr) => {
      let closed = false;
      const listeners = new Map();
      return {
        url: () => urlStr,
        title: async () => urlStr,
        isClosed: () => closed,
        close: async () => {
          closed = true;
        },
        on: (ev, fn) => {
          const arr = listeners.get(ev) || [];
          arr.push(fn);
          listeners.set(ev, arr);
        },
        emit: (ev, val) => (listeners.get(ev) || []).forEach((fn) => fn(val)),
        setViewportSize: async () => {},
      };
    };
    const p0 = makePage("https://a.test/");
    const p1 = makePage("https://b.test/");
    const p2 = makePage("https://c.test/");
    const pages = [p0, p1, p2];
    let lastCookieUrls = null;
    const fakeContext = {
      pages: () => pages.filter((p) => !p.isClosed()),
      on: () => {},
      newPage: async () => ({ isClosed: () => true }),
      cookies: async (urls) => {
        lastCookieUrls = urls;
        return [];
      },
    };
    const session = { id: "sess-w2", closed: false, takeover: { active: false }, context: fakeContext, activePageIndex: 1 };
    const cm = new CodeModeSession({ session, ensureContext: async () => fakeContext, files });
    cm.activePageIndex = 1;
    await cm.ensurePage();
    p1.emit("console", { type: () => "warning", text: () => "deprecation notice" });

    // Closing tab 0 while tab 1 (b.test) is active MUST keep focus on b.test (now index 0), not jump to c.test!
    await cm.dispatch("closeTab", [0], {});
    assert.equal(cm.activePageIndex, 0);
    assert.equal(await cm.dispatch("url", [], {}), "https://b.test/");

    // console({ level: "warn" }) matches Playwright's "warning"
    const warns = await cm.dispatch("console", [{ level: "warn" }], {});
    assert.equal(warns.length, 1);
    assert.equal(warns[0].text, "deprecation notice");

    // cookies("https://b.test") accepts single string URL
    await cm.dispatch("cookies", ["https://b.test"], {});
    assert.deepEqual(lastCookieUrls, ["https://b.test"]);

    // newTab hitting closed cap throws StructuredError(max_pages_exceeded)
    await assert.rejects(
      () => cm.dispatch("newTab", ["https://d.test"], {}),
      (err) => err instanceof StructuredError && err.code === "max_pages_exceeded"
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Wave 3 Code Mode: cookies/storageState, declarative routes, artifacts (png/pdf/tracing), emulation, dialogs, chained targets, dragAndDrop, metrics", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-w3-sdk-"));
  const executor = new CodeModeExecutor({ maxWorkers: 1, warmWorkers: 1 });
  try {
    const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
    const calls = [];
    const routes = [];
    let cookieStore = [{ name: "a", value: "1", domain: "app.test", path: "/" }];
    let extraHeaders = null;
    let offline = false;
    let geo = null;
    let reapplyCount = 0;
    let tracingActive = false;
    const listeners = new Map();
    const makeLoc = (desc) => ({
      _desc: desc,
      filter: (opts) => makeLoc(`${desc}.filter(${Object.keys(opts).join(",")})`),
      nth: (i) => makeLoc(`${desc}.nth(${i})`),
      locator: (s) => makeLoc(`${desc} >> ${s}`),
      getByRole: (r, o) => makeLoc(`${desc} >> role=${r}(${o?.name || ""})`),
      getByText: (t) => makeLoc(`${desc} >> text=${t}`),
      waitFor: async () => {},
      allInnerTexts: async () => ["row1", "row2"],
      evaluateAll: async (_fn, arg) => [arg.attrName + "-1", arg.attrName + "-2"],
      boundingBox: async () => ({ x: 10, y: 20, width: 100, height: 40 }),
      isChecked: async () => true,
      isDisabled: async () => false,
      isEditable: async () => true,
      dblclick: async (o) => calls.push(["dblclick", desc, o]),
      clear: async (o) => calls.push(["clear", desc, o]),
      focus: async (o) => calls.push(["focus", desc, o]),
      dragTo: async (dst, o) => calls.push(["dragTo", desc, dst._desc, o]),
      screenshot: async (o) => {
        calls.push(["loc.screenshot", desc, o]);
        return Buffer.from("PNG_DATA");
      },
      evaluate: async (_fn, arg) => {
        if (arg === undefined) return false; // No modal blocks this fixture.
        calls.push(["loc.evaluate", desc, arg]);
        return { scrollLeft: arg.dx || 0, scrollTop: arg.dy || 0 };
      },
      first: () => ({
        elementHandle: async () => ({
          contentFrame: async () => ({ evaluate: async (src) => `frame:${src.includes("frameTitle")}` }),
          dispose: async () => {},
        }),
      }),
    });

    const fakePage = {
      url: () => "https://app.test/dashboard",
      title: async () => "Dashboard",
      isClosed: () => false,
      on: (ev, fn) => {
        const arr = listeners.get(ev) || [];
        arr.push(fn);
        listeners.set(ev, arr);
      },
      emit: (ev, val) => (listeners.get(ev) || []).forEach((fn) => fn(val)),
      locator: (s) => makeLoc(s),
      getByRole: (r, o) => makeLoc(`role=${r}(${o?.name || ""})`),
      getByText: (t) => makeLoc(`text=${t}`),
      screenshot: async (o) => {
        calls.push(["page.screenshot", o]);
        return Buffer.from("PNG_BYTES");
      },
      pdf: async (o) => {
        calls.push(["page.pdf", o]);
        return Buffer.from("%PDF-1.4\n%fake\n");
      },
      emulateMedia: async (o) => calls.push(["emulateMedia", o]),
      mouse: {
        click: async (x, y, o) => calls.push(["mouse.click", x, y, o]),
        move: async (x, y, o) => calls.push(["mouse.move", x, y, o]),
      },
      evaluate: async (fnOrSrc) => {
        if (typeof fnOrSrc === "function") {
          return { url: "https://app.test/dashboard", domNodes: 42, domContentLoadedMs: 120, loadMs: 250 };
        }
        return "eval-ok";
      },
      setViewportSize: async () => {},
    };

    const fakeContext = {
      pages: () => [fakePage],
      on: () => {},
      cookies: async () => cookieStore,
      addCookies: async (list) => {
        cookieStore = [...cookieStore, ...list];
      },
      clearCookies: async (filter) => {
        calls.push(["clearCookies", filter]);
        if (filter?.name instanceof RegExp) {
          cookieStore = cookieStore.filter((c) => !filter.name.test(c.name));
        } else {
          cookieStore = [];
        }
      },
      storageState: async () => ({ cookies: cookieStore, origins: [{ origin: "https://app.test", localStorage: [{ name: "k", value: "v" }] }] }),
      route: async (matcher, handler) => routes.push({ matcher, handler }),
      unroute: async (matcher, handler) => {
        const idx = routes.findIndex((r) => r.matcher === matcher && r.handler === handler);
        if (idx >= 0) routes.splice(idx, 1);
      },
      setExtraHTTPHeaders: async (h) => {
        extraHeaders = h;
      },
      setOffline: async (v) => {
        offline = v;
      },
      setGeolocation: async (g) => {
        geo = g;
      },
      grantPermissions: async (perms, opts) => calls.push(["grantPermissions", perms, opts]),
      clearPermissions: async () => calls.push(["clearPermissions"]),
      tracing: {
        start: async (o) => {
          tracingActive = true;
          calls.push(["tracing.start", o]);
        },
        stop: async (o) => {
          tracingActive = false;
          if (o?.path) fs.writeFileSync(o.path, Buffer.from("PK\x03\x04trace"));
        },
      },
      newCDPSession: async () => ({
        send: async (m) => {
          if (m === "Performance.getMetrics") return { metrics: [{ name: "JSHeapUsedSize", value: 123456 }] };
          if (m === "Target.getTargetInfo") return { targetInfo: { browserContextId: "ctx-w3" } };
          return {};
        },
        detach: async () => {},
      }),
    };

    const session = { id: "sess-w3", closed: false, takeover: { active: false }, context: fakeContext, activePageIndex: 0 };
    const cm = new CodeModeSession({
      session,
      ensureContext: async () => fakeContext,
      files,
      reapplyLoopbackPermission: async () => {
        reapplyCount += 1;
      },
    });

    const out = await executor.execute({
      code: `
        await browser.addCookies([{ name: "auth_tok", value: "v1", url: "https://app.test" }]);
        const st = await browser.storageState();
        await browser.clearCookies({ name: /^auth_/ });
        const afterClear = await browser.cookies();

        const r1 = await browser.mockRoute(/\\/api\\/users/, { status: 201, json: { ok: true }, times: 1 });
        const r2 = await browser.abortRoute("**/*.png", { resourceTypes: ["image"] });
        const r3 = await browser.modifyRoute("/api/v2", { headers: { "x-test": "1" }, removeHeaders: ["x-old"] });
        const routeList = await browser.routes();
        await browser.unroute(r2.id);
        await browser.setExtraHTTPHeaders({ "x-client": "agbr" });
        await browser.setOffline(true);
        await browser.setOffline(false);

        const pngShot = await browser.screenshot({ format: "png", save: "shot.png", mask: ["#secret"] });
        const pdfDoc = await browser.pdf({ format: "A4", filename: "report.pdf" });
        await browser.startTracing({ screenshots: true });
        const traceZip = await browser.stopTracing({ filename: "run.zip" });

        await browser.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" });
        await browser.setGeolocation({ latitude: 10.77, longitude: 106.70 });
        await browser.grantPermissions(["geolocation"], { origin: "https://app.test" });
        await browser.clearPermissions();

        await browser.dragAndDrop({ role: "listitem", name: /Card A/ }, { role: "region", name: /Done/ });
        await browser.mouseMove(50, 60, { steps: 3 });
        await browser.mouseClick(50, 60);
        await browser.dblclick({ within: ".panel", target: { selector: "button", hasText: /Edit/ } });
        await browser.clear("#input");
        await browser.focus("#input");
        const scrolled = await browser.scroll({ target: ".scroller", x: 0, y: 240 });
        const texts = await browser.allTexts(".row");
        const attrs = await browser.allAttrs(".row", "data-id");
        const box = await browser.boundingBox(".row");
        const checks = [await browser.isChecked("#cb"), await browser.isDisabled("#cb"), await browser.isEditable("#input")];
        const frameEval = await browser.eval(() => "frameTitle", undefined, { frame: "iframe#sub" });
        const perf = await browser.metrics();

        let loopbackRejected = false;
        try { await browser.grantPermissions(["loopback-network"]); } catch (e) { loopbackRejected = /loopback-network/i.test(String(e)); }

        let badDialogRejected = false;
        try { await browser.handleDialog("invalid"); } catch (e) { badDialogRejected = /accept.*dismiss/i.test(String(e)); }
        await browser.handleDialog("accept", "yes!");

        return {
          stCookies: st.cookies.length,
          afterClear: afterClear.length,
          routeCount: routeList.length,
          pngFormat: pngShot.format,
          pngSaved: Boolean(pngShot.download?.remotePath),
          pdfName: pdfDoc.name,
          traceName: traceZip.name,
          scrolled,
          texts,
          attrs,
          box,
          checks,
          frameEval,
          heap: perf.cdp.JSHeapUsedSize,
          loopbackRejected,
          badDialogRejected,
        };
      `,
      methods: SDK_METHODS,
      dispatchRpc: (m, a) => cm.dispatch(m, a, { attachedImages: [], reservedImages: 0 }),
    });

    assert.equal(out.result.stCookies, 2);
    assert.equal(out.result.afterClear, 1);
    assert.equal(out.result.routeCount, 3);
    assert.equal(routes.length, 2, "unroute(r2.id) should leave 2 routes registered");
    assert.deepEqual(extraHeaders, { "x-client": "agbr" });
    assert.equal(offline, false);
    assert.deepEqual(geo, { latitude: 10.77, longitude: 106.7 });
    assert.equal(reapplyCount, 2, "grantPermissions and clearPermissions must both reapply loopback-network");
    assert.equal(out.result.pngFormat, "png");
    assert.equal(out.result.pngSaved, true);
    assert.match(out.result.pdfName, /report\.pdf$/);
    assert.match(out.result.traceName, /run\.zip$/);
    assert.equal(tracingActive, false);
    assert.deepEqual(out.result.scrolled, { ok: true, scrollLeft: 0, scrollTop: 240 });
    assert.deepEqual(out.result.texts, ["row1", "row2"]);
    assert.deepEqual(out.result.attrs, ["data-id-1", "data-id-2"]);
    assert.deepEqual(out.result.box, { x: 10, y: 20, width: 100, height: 40 });
    assert.deepEqual(out.result.checks, [true, false, true]);
    assert.equal(out.result.frameEval, "frame:true");
    assert.equal(out.result.heap, 123456);
    assert.equal(out.result.loopbackRejected, true);
    assert.equal(out.result.badDialogRejected, true);

    // Emit a dialog event and verify dialogs() records it + clearDiagnostics clears it
    let acceptedPrompt = null;
    fakePage.emit("dialog", {
      type: () => "prompt",
      message: () => "Confirm?",
      defaultValue: () => "",
      accept: async (p) => { acceptedPrompt = p; },
      dismiss: async () => {},
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(acceptedPrompt, "yes!");
    const dlgLog = await cm.dispatch("dialogs", [{}], {});
    assert.equal(dlgLog.length, 1);
    assert.equal(dlgLog[0].action, "accept");
    await cm.dispatch("clearDiagnostics", [{ dialogs: true }], {});
    assert.equal((await cm.dispatch("dialogs", [{}], {})).length, 0);
  } finally {
    await executor.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CodeModeSession clipboardWrite/clipboardRead keeps CDP session attached across page.evaluate", async () => {
  const events = [];
  let clipboardBuf = "";
  const fakePage = {
    url: () => "https://app.test/editor",
    on: () => {},
    evaluate: async (_fn, arg) => {
      events.push("evaluate");
      if (arg !== undefined) {
        clipboardBuf = String(arg);
        return undefined;
      }
      return clipboardBuf;
    },
  };
  const fakeContext = {
    pages: () => [fakePage],
    on: () => {},
    newCDPSession: async () => ({
      send: async (method) => {
        events.push(`cdp:${method}`);
        if (method === "Target.getTargetInfo") return { targetInfo: { browserContextId: "ctx-clip" } };
        return {};
      },
      detach: async () => {
        events.push("cdp:detach");
      },
    }),
  };
  const cm = new CodeModeSession({
    session: { id: "sess-clip", closed: false, takeover: { active: false }, context: fakeContext, activePageIndex: 0 },
    ensureContext: async () => fakeContext,
    files: { stageBuffer: async () => ({}) },
  });

  const writeRes = await cm.dispatch("clipboardWrite", ["hello-clip"], {});
  assert.deepEqual(writeRes, { ok: true, bytes: 10 });
  assert.deepEqual(events, [
    "cdp:Target.getTargetInfo",
    "cdp:Browser.setPermission",
    "cdp:Browser.setPermission",
    "cdp:Browser.setPermission",
    "evaluate",
    "cdp:detach",
  ]);

  events.length = 0;
  const readRes = await cm.dispatch("clipboardRead", [], {});
  assert.deepEqual(readRes, { text: "hello-clip" });
  assert.deepEqual(events, [
    "cdp:Target.getTargetInfo",
    "cdp:Browser.setPermission",
    "cdp:Browser.setPermission",
    "cdp:Browser.setPermission",
    "evaluate",
    "cdp:detach",
  ]);
});
