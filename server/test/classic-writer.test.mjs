// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema,ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { McpHost } from "../src/mcp-host.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { AdmissionController } from "../src/admission.mjs";
import { sendStructuredError } from "../src/errors.mjs";
const error=(out,code)=>assert.equal(out.data?.error?.data?.code,code);
async function wait(check,ms=1500){const end=performance.now()+ms;while(!check()&&performance.now()<end)await delay(5);assert.ok(check());}
function fixture(){
  const context=new EventEmitter(),pages=[],seen=[];
  function add(){
    const label="test-tab-"+(pages.length+1),page=new EventEmitter();
    Object.assign(page,{url:()=>"about:blank",title:async()=>label,isClosed:()=>!pages.includes(page),
      context:()=>context,consoleMessages:async()=>[],pageErrors:async()=>[],requests:async()=>[],frames:()=>[],evaluate:async()=>null,
      bringToFront:async()=>seen.push(label),close:async()=>{pages.splice(pages.indexOf(page),1);page.emit("close");}});
    pages.push(page);context.emit("page",page);return page;
  }
  Object.assign(context,{debugger:{pausedDetails:()=>null},pages:()=>pages.slice(),newPage:async()=>add(),browser:()=>null,route:async()=>{},unroute:async()=>{},addInitScript:async()=>()=>{},isClosed:()=>false});
  return {context,pages,seen,page:add(),add};
}
async function wire(t,{mode="classic",actualAdapter=false,handler,runCodeTimeoutMs=2000}={}){
  const fx=fixture(),dir=fs.mkdtempSync(path.join(os.tmpdir(),"agbr-classic-writer-"));
  const files=new FileStagingStore({baseDir:dir,readFreeMiB:()=>4096}),admission=new AdmissionController({filesDir:dir,readMemory:()=>({workingSetPct:1}),readShmPct:()=>1,readFilesFreeMiB:()=>4096});
  const pool={acquireContext:async()=>({context:fx.context,workerIndex:0,release:async()=>{}}),stats:()=>({active:1,warm:1,total:1}),close:async()=>{}};
  const calls=[];
  const createConnection=async()=>{
    const s=new Server({name:"classic-fixture",version:"1"},{capabilities:{tools:{}}});
    s.setRequestHandler(ListToolsRequestSchema,async()=>({tools:[{name:"browser_click",inputSchema:{type:"object"}}]}));
    s.setRequestHandler(CallToolRequestSchema,async(req,extra)=>{const name=req.params.arguments?.label;calls.push(name);await handler?.(name,extra.signal);return {content:[{type:"text",text:"ok"}]};});
    return s;
  };
  const host=new McpHost({admission,files,pool,toolMode:mode,runCodeTimeoutMs,...(!actualAdapter&&mode==="classic"?{createConnection}:{})});
  const srv=http.createServer((q,r)=>{if(q.method!=="POST"){r.writeHead(405);r.end();return;}host.handleMcpPost(q,r).catch(e=>sendStructuredError(r,e));});
  await new Promise((r,j)=>{srv.once("error",j);srv.listen(0,"127.0.0.1",r);});
  t.after(async()=>{await host.close();admission.close();srv.closeAllConnections();await new Promise(r=>srv.close(r));fs.rmSync(dir,{recursive:true,force:true});});
  const headers={"Content-Type":"application/json","X-AGBR-Client-Id":"client","X-AGBR-Tunnel-Id":"tunnel"};
  const url=new URL(`http://127.0.0.1:${srv.address().port}/mcp`);let sid,next=1;
  async function post(method,params,{id,signal,notification=false}={}){
    const r=await fetch(url,{method:"POST",headers:{...headers,...(sid?{"Mcp-Session-Id":sid}:{})},signal,
      body:JSON.stringify({jsonrpc:"2.0",...(notification?{}:{id:id??next++}),method,params})});const text=await r.text();
    return {status:r.status,data:text?JSON.parse(text):{},sid:r.headers.get("mcp-session-id")};
  }
  sid=(await post("initialize",{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"classic-test",version:"1"}})).sid;
  await post("notifications/initialized",{},{notification:true});
  return {fx,files,host,url,headers,sid,session:host.sessions.get(sid),post,calls,
    call:(label,o={},name="browser_click")=>post("tools/call",{name,arguments:{label}},o),
    cancel:id=>post("notifications/cancelled",{requestId:id,reason:"stop"},{notification:true}),
    take:active=>host.setTakeover(sid,"client",{active,viewerId:"tester"})};
}
test("two Classic calls reject second writer while tools/list remains usable",async t=>{
  const entered=Promise.withResolvers(),finish=Promise.withResolvers(),effects=[];
  const w=await wire(t,{handler:async n=>{if(n==="A"){entered.resolve();await finish.promise;}effects.push(n);}});
  try{const a=w.call("A");await entered.promise;const b=await w.call("B");assert.equal(b.status,409);error(b,"session_busy");
    assert.equal((await w.post("tools/list",{})).status,200);assert.deepEqual(w.calls,["A"]);assert.deepEqual(effects,[]);
    finish.resolve();assert.equal((await a).status,200);assert.equal((await w.call("C")).status,200);assert.deepEqual(effects,["A","C"]);
  }finally{finish.resolve();}
});
test("pre-dispatch Classic snapshot cannot outlive takeover/release and issue the former action",async t=>{
  const w=await wire(t),entered=Promise.withResolvers(),finish=Promise.withResolvers(),orig=w.files.snapshotDownloadsDir.bind(w.files);let stall=true;
  w.files.snapshotDownloadsDir=async(...a)=>{if(stall){stall=false;entered.resolve();await finish.promise;}return orig(...a)};
  try{const old=w.call("old");await entered.promise;const taking=w.take(true);
    const r=await old;assert.equal(r.status,409);error(r,"human_takeover_active");assert.equal((await taking).active,true);
    await w.take(false);finish.resolve();await delay(20);assert.deepEqual(w.calls,[]);assert.equal((await w.call("new")).status,200);
  }finally{finish.resolve();}
});
test("takeover refuses while ignored raw Classic callback remains still active beyond 5 seconds",{timeout:12000},async t=>{
  const entered=Promise.withResolvers(),finish=Promise.withResolvers(),effects=[];
  const w=await wire(t,{handler:async n=>{entered.resolve();await finish.promise;effects.push(n);}});
  try{const old=w.call("old");await entered.promise;const taking=w.take(true);const rejected=assert.rejects(taking,e=>e.code==="session_busy");
    assert.equal((await old).status,409);assert.equal(w.session.takeover.ready,false);await rejected;
    assert.equal(w.session.takeover.ready,false);assert.equal(w.session.takeover.active,false);assert.deepEqual(effects,[]);error(await w.call("blocked"),"session_busy");
    finish.resolve();await wait(()=>effects.length===1);await delay(15);
    assert.equal((await w.take(true)).active,true);assert.deepEqual(effects,["old"]);
  }finally{finish.resolve();}
});
test("native SDK cancellation scopes signal and response, retains raw writer fence",async t=>{
  const entered=Promise.withResolvers(),finish=Promise.withResolvers(),effects=[];let signal;
  const w=await wire(t,{handler:async(n,s)=>{if(n==="old"){signal=s;entered.resolve();await finish.promise;}effects.push(n)}});
  try{const old=w.call("old",{id:20});await entered.promise;assert.equal((await w.cancel(20)).status,202);assert.equal((await old).status,204);
    assert.equal(signal.aborted,true);error(await w.call("blocked"),"session_busy");assert.deepEqual(effects,[]);
    finish.resolve();await wait(()=>effects.length===1);await delay(15);assert.equal((await w.call("new")).status,200);assert.deepEqual(effects,["old","new"]);
  }finally{finish.resolve();}
});
test("cancel/timeout before Classic snapshot resolves never dispatch adapter",async t=>{
  const w=await wire(t,{runCodeTimeoutMs:120}),orig=w.files.snapshotDownloadsDir.bind(w.files);
  for(const kind of ["cancel","timeout"]){
    const entered=Promise.withResolvers(),finish=Promise.withResolvers();let stall=true;
    w.files.snapshotDownloadsDir=async(...a)=>{if(stall){stall=false;entered.resolve();await finish.promise;}return orig(...a)};
    try{const req=w.call("never",{id:kind==="cancel"?50:51},kind==="timeout"?"browser_run_code_unsafe":"browser_click");await entered.promise;
      if(kind==="cancel")assert.equal((await w.cancel(50)).status,202);
      const r=await req;assert.equal(r.status,kind==="cancel"?204:504);if(kind==="timeout")assert.equal(r.data.code,"run_code_timeout");
      finish.resolve();await delay(10);assert.deepEqual(w.calls,[]);
    }finally{finish.resolve();}
  }
  assert.equal((await w.call("new")).status,200);
});
test("timeout/disconnect during raw Classic handler retains fence until callback actually settles",async t=>{
  const paused={},effects=[];
  const w=await wire(t,{runCodeTimeoutMs:160,handler:async n=>{if(paused[n]){paused[n].entered.resolve();await paused[n].finish.promise;}effects.push(n);}});
  for(const kind of ["timeout","disconnect"]){
    const g=paused[kind]={entered:Promise.withResolvers(),finish:Promise.withResolvers()},ac=new AbortController();
    try{const p=w.call(kind,{signal:ac.signal},kind==="timeout"?"browser_run_code_unsafe":"browser_click");
      const gone=kind==="disconnect"?assert.rejects(p):null;await g.entered.promise;
      if(gone){ac.abort();await gone;}else{const r=await p;assert.equal(r.status,504);assert.equal(r.data.code,"run_code_timeout");}
      error(await w.call("blocked"),"session_busy");assert.ok(!effects.includes(kind));g.finish.resolve();await wait(()=>effects.includes(kind));await delay(15);
    }finally{g.finish.resolve();}
  }
  assert.equal((await w.call("new")).status,200);assert.deepEqual(effects,["timeout","disconnect","new"]);
});
test("real pinned default Playwright adapter uses native MCP to list/new/select/close synthetic tabs",async t=>{
  const w=await wire(t,{actualAdapter:true}),tr=new StreamableHTTPClientTransport(w.url,{requestInit:{headers:w.headers}}),c=new Client({name:"adapter-test",version:"1"});
  await c.connect(tr);
  try{assert.ok((await c.listTools()).tools.some(t=>t.name==="browser_tabs"));
    for(const args of [{action:"list"},{action:"new"},{action:"select",index:0},{action:"close",index:1}]){
      const r=await c.callTool({name:"browser_tabs",arguments:args});assert.equal(r.isError??false,false,r.content?.[0]?.text);
    }
    assert.deepEqual(w.fx.seen,["test-tab-1"]);assert.equal(w.fx.pages.length,1);
  }finally{await c.close();}
});
test("Code Mode Popup+click Promise.all in same batch stays concurrent",async t=>{
  const w=await wire(t,{mode:"code"}),opened=Promise.withResolvers();
  w.fx.page.waitForEvent=async n=>{assert.equal(n,"popup");return opened.promise;};
  w.fx.page.locator=()=>({click:async()=>opened.resolve(w.fx.add()),count:async()=>1});
  const out=await w.post("tools/call",{name:"browser_execute",arguments:{code:'const [p]=await Promise.all([browser.waitForPopup({switchTo:false}),browser.click("#open")]);return p;',timeoutMs:1500,actionReceipt:true}});
  assert.equal(out.status,200);assert.equal(out.data.result.isError??false,false,out.data.result.content[0].text);
  assert.equal(JSON.parse(out.data.result.content[0].text).result.title,"test-tab-2");assert.equal(w.fx.pages.length,2);
});
