#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Measures what each Code Mode "look" and "act" strategy returns to the agent (characters) and costs
// (milliseconds) on a large page, running the real CodeModeSession against local Chromium.
// Usage: node bench/agent-steps.mjs [--rows 400] [--runs 5]

import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const requireFromServer = createRequire(path.join(REPO_ROOT, "server", "package.json"));
const { chromium } = requireFromServer("playwright-core");
const { CodeModeSession } = await import(path.join(REPO_ROOT, "server/src/codemode/sdk.mjs"));
const { FileStagingStore } = await import(path.join(REPO_ROOT, "server/src/files.mjs"));

function parseArgs(argv) {
  const opts = { rows: 400, runs: 5 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--rows") opts.rows = Number(argv[++i]);
    else if (argv[i] === "--runs") opts.runs = Number(argv[++i]);
  }
  return opts;
}

function fixtureHtml(rows) {
  const nav = Array.from({ length: 25 }, (_, i) => `<a href="#m${i}">Menu ${i}</a>`).join("");
  const body = Array.from(
    { length: rows },
    (_, i) => `<tr><td>INV-${i}</td><td>Customer ${i} with a fairly long company name</td>
<td><p>Shipped on time, invoice note ${i}.</p></td>
<td><button>View ${i}</button> <a href="#inv${i}">Open ${i}</a> <input type="checkbox" aria-label="Select ${i}"></td></tr>`
  ).join("");
  return `<!doctype html><title>Invoices</title><header><nav>${nav}</nav></header>
<main><h1>Invoices</h1><form><label>Email <input></label><label>Password <input type="password"></label>
<button type="button" onclick="const a=document.createElement('div');a.setAttribute('role','alert');a.textContent='Saved';document.querySelector('main').prepend(a)">Save</button></form>
<table>${body}</table></main>`;
}

async function measure(runs, fn) {
  const times = [];
  let last;
  for (let i = 0; i < runs; i++) {
    const started = performance.now();
    last = await fn();
    times.push(performance.now() - started);
  }
  times.sort((a, b) => a - b);
  return { ms: times[Math.floor(times.length / 2)], value: last };
}

function size(value) {
  return typeof value === "string" ? value.length : JSON.stringify(value).length;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const html = fixtureHtml(opts.rows);
  const srv = http.createServer((_, res) => res.writeHead(200, { "Content-Type": "text/html" }).end(html));
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-bench-steps-"));
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const session = { id: "bench", lastAction: null, activeStream: null, timezoneId: "", locale: "" };
    const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
    const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
    const execCtx = { signal: new AbortController().signal, deadlineAt: Date.now() + 600_000, screenshots: [] };
    const call = (method, ...args) => cm.dispatch(method, args, execCtx);
    await call("goto", url);
    const domNodes = await call("eval", "document.querySelectorAll('*').length");

    const rows = [];
    const add = (step, { ms, value }) => rows.push({ step, ms: Math.round(ms), chars: size(value) });
    add("snapshot() full (capped at 32000)", await measure(opts.runs, () => call("snapshot")));
    add("snapshot({ selector: 'form' })", await measure(opts.runs, () => call("snapshot", { selector: "form" })));
    add("snapshot({ interactive })", await measure(opts.runs, () => call("snapshot", { interactive: true })));
    add("snapshot({ interactive, viewport })", await measure(opts.runs, () => call("snapshot", { interactive: true, viewport: true })));
    add(`find("Open ${opts.rows - 1}")`, await measure(opts.runs, () => call("find", `Open ${opts.rows - 1}`)));
    add("goto({ observe: 'interactive' })", await measure(opts.runs, () => call("goto", url, { observe: "interactive" })));
    add("click({ observe: 'diff' })", await measure(opts.runs, () => call("click", { role: "button", name: "Save" }, { observe: "diff" })));
    add("click() then snapshot({ diff })", await measure(opts.runs, async () => {
      await call("click", { role: "button", name: "Save" });
      return call("snapshot", { diff: true });
    }));
    const miss = (o) => call("click", { role: "button", name: "Submit order" }, o).catch((err) => err.message);
    add("missed target, default timeout", await measure(1, () => miss({})));
    add("missed target, { missTimeout: 1500 }", await measure(opts.runs, () => miss({ missTimeout: 1500 })));

    console.log(`agent-steps: ${opts.rows} rows, ${domNodes} DOM nodes, median of ${opts.runs} runs\n`);
    console.log(`${"step".padEnd(42)} ${"ms".padStart(7)} ${"chars".padStart(9)}`);
    for (const r of rows) console.log(`${r.step.padEnd(42)} ${String(r.ms).padStart(7)} ${String(r.chars).padStart(9)}`);
  } finally {
    await browser.close();
    await new Promise((resolve) => srv.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

await main();
