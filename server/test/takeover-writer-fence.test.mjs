// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import { createBrowserServer } from "../src/index.mjs";
import { AdmissionController } from "../src/admission.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { acquireExecuteLease, executeLeaseHeld } from "../src/codemode/writer-lease.mjs";

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}
async function bounded(promise, ms = 2000) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("test gate not reached")), ms);
    })]);
  } finally { clearTimeout(timer); }
}
async function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-handoff-"));
  const pages = [];
  const context = new EventEmitter();
  const writes = [];
  let countGate = null;
  const add = name => {
    const pg = new EventEmitter();
    let closed = false;
    Object.assign(pg, {
      url: () => "https://example.test/" + name, title: async () => name,
      isClosed: () => closed, close: async () => { closed = true; pg.emit("close"); },
      viewportSize: () => ({ width: 1280, height: 800 }), setViewportSize: async () => {},
      bringToFront: async () => {},
      locator: () => ({ count: async () => { if (countGate) { const gate = countGate; gate.entered.resolve(); await gate.release.promise; } return 1; },
        setInputFiles: async () => { writes.push(name); } }),
    });
    pages.push(pg); context.emit("page", pg); return pg;
  };
  ["A","B","C"].forEach(add);
  context.pages = () => pages.filter(p => !p.isClosed());
  context.newPage = async () => add("new");
  const files = new FileStagingStore({ baseDir: path.join(dir,"files"), readFreeMiB: () => 4096 });
  const admission = new AdmissionController({ filesDir: path.join(dir,"files"),
    readMemory: () => ({ workingSetBytes: 1, limitBytes: 1024*1024*1024, workingSetPct: 1 }),
    readShmPct: () => 1, readFilesFreeMiB: () => 4096 });
  const pool = { startVerified: async () => {}, start: async () => {}, close: async () => {},
    stats: () => ({warm:1,active:1,total:1}), acquireContext: async () => ({ context, release: async () => {} }) };
  const app = createBrowserServer({ socketPath: path.join(dir,"sock"), files, admission, pool });
  await app.initializeReadiness?.();
  await new Promise(r => app.server.listen(0,"127.0.0.1", r));
  const base = "http://127.0.0.1:" + app.server.address().port;
  const headers = { "Content-Type": "application/json", "X-AGBR-Client-Id": "dev-fixture", "X-AGBR-Tunnel-Id": "t-fixture" };
  const rpc = (payload, sid) => fetch(base+"/mcp",{ method:"POST",headers:{...headers,...(sid?{"Mcp-Session-Id":sid}:{})},body:JSON.stringify(payload) });
  const init = await rpc({ jsonrpc:"2.0",id:1,method:"initialize",params:{ protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"fixture",version:"1"} }});
  assert.equal(init.status,200);
  const sid = init.headers.get("mcp-session-id"); await init.text();
  await (await rpc({jsonrpc:"2.0",method:"notifications/initialized"},sid)).text();
  let sequence = 2;
  const exec = async code => {
    const res = await rpc({jsonrpc:"2.0",id:sequence++,method:"tools/call",params:{name:"browser_execute",arguments:{code}}},sid);
    const body = await res.json();
    assert.equal(res.status,200,JSON.stringify(body));
    return JSON.parse(body.result.content[0].text);
  };
  await exec("return await browser.switchTab(1)");
  const session = app.mcpHost.sessions.get(sid);
  let screen = pages[1];
  session.activeStream = { getActivePage: () => screen, activePageIndex: 99, notifyTakeover: active => { if (!active) screen = pages[1]; }, cleanup: ()=>{} };
  const control = active => app.mcpHost.setTakeover(sid,"dev-fixture",{active,viewerId:"viewer"});
  const upload = () => fetch(base+"/api/live/upload/"+encodeURIComponent(sid)+"?viewerId=viewer",{
    method:"POST",headers:{...headers,"Content-Type":"application/octet-stream"},body:"fixture",
  });
  return { app, session, sid, exec, context, pages, writes, files, add, control, upload,
    setScreen: p=>{screen=p;}, setCountGate: gate=>{countGate=gate;},
    close: async()=>{await app.close(); fs.rmSync(dir,{recursive:true,force:true});} };
}
test("host rows, CodeMode active metadata and takeover journal refer to exact tab after shift/handoff", { timeout:10000 }, async () => {
  const f = await fixture();
  try {
    const out = await f.exec("return await browser.tabs()");
    const [a,b,c] = out.result;
    await f.pages[0].close();
    let rows = await f.app.mcpHost.listLiveSessions("dev-fixture",{includeIdle:true});
    assert.equal(rows[0].tabId,b.tabId);
    assert.equal(rows[0].activePageIndex,0);
    await f.control(true);
    f.setScreen(f.pages[2]);
    rows = await f.app.mcpHost.listLiveSessions("dev-fixture",{includeIdle:true});
    assert.equal(rows[0].tabId,c.tabId);
    await f.control(false);
    assert.equal(f.session.lastCompletedTakeover.before.tabId,b.tabId);
    assert.equal(f.session.lastCompletedTakeover.after.tabId,c.tabId,"capture human tab before stream changes");
    const next = await f.exec("return await browser.url()");
    assert.equal(next.result,b.url,"human viewing C did not change agent B");
    assert.equal(next.tabId,b.tabId);
    assert.equal(next.activeTabIndex,0);
  } finally { await f.close(); }
});

test("pending takeover cannot grant over a raw writer; waiter distinguishes denial versus closed session", { timeout:10000 }, async () => {
  const f = await fixture();
  const release = acquireExecuteLease(f.session);
  try {
    const claim = f.control(true).then(()=>null,err=>err);
    const pending = await f.app.mcpHost.waitForTakeoverRelease(f.sid,"dev-fixture",{timeoutMs:260});
    assert.equal(pending.status,"takeover_pending");
    assert.equal(pending.active,false);
    const wait = f.app.mcpHost.waitForTakeoverRelease(f.sid,"dev-fixture",{timeoutMs:5900});
    assert.equal((await claim).code,"session_busy");
    const denied = await wait;
    assert.equal(denied.status,"takeover_not_granted");
    assert.equal(denied.code,"session_busy");
    assert.equal(f.session.takeover.ready,false);
    assert.equal(f.session.takeover.active,false);
    assert.equal(f.session.lastCompletedTakeover,null);
    release();
    assert.equal((await f.exec("return 37")).result,37);
    assert.equal((await f.control(true)).active,true);
    await f.control(false);
  } finally { release(); await f.close(); }
});

test("HTTP Live upload rejects stale same-viewer epoch and retains active writer across async locator", { timeout:10000 }, async () => {
  const f = await fixture();
  const staged = deferred(), finishStage = deferred();
  const counted = { entered:deferred(), release:deferred() };
  try {
    f.files.stageUploadRequest = async req => {
      for await (const _ of req) {}
      staged.resolve(); await finishStage.promise;
      return { remotePath:"/fixture/file",name:"fixture",handleId:"fixture",sizeBytes:7 };
    };
    await f.control(true);
    const upload = f.upload();
    await bounded(staged.promise);
    await f.control(false);
    await f.control(true); f.setScreen(f.pages[2]);
    finishStage.resolve();
    const stale = await upload;
    assert.equal(stale.status,409);
    assert.deepEqual(f.writes,[]);
    f.setCountGate(counted);
    const upload2 = f.upload();
    await bounded(counted.entered.promise);
    await f.control(false);
    assert.equal(executeLeaseHeld(f.session),true);
    assert.throws(()=>acquireExecuteLease(f.session),e=>e.code==="session_busy");
    counted.release.resolve();
    assert.equal((await upload2).status,409);
    assert.deepEqual(f.writes,[]);
    assert.equal(executeLeaseHeld(f.session),false);
    f.setCountGate(null);
    await f.control(true);
    f.setScreen(f.pages[2]);
    const ok = await f.upload();
    assert.equal(ok.status,201);
    assert.deepEqual(f.writes,["C"]);
  } finally { finishStage.resolve(); counted.release.resolve(); await f.close(); }
});
