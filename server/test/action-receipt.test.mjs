// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CodeModeExecutor } from "../src/codemode/executor.mjs";
import { createCodeModeServer } from "../src/codemode/server.mjs";
import { trackActionReceipt } from "../src/codemode/action-receipt.mjs";
import { SDK_METHODS } from "../src/codemode/sdk.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { AdmissionController } from "../src/admission.mjs";
import { sendStructuredError } from "../src/errors.mjs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";

const secret="RECEIPT_TEST_PRIVATE";
const batch=`await browser.url();await browser.click("#${secret}");await browser.click("#second");`;
function fixture(click=async()=>{}){
  let clicks=0;
  const page={url:()=>"about:blank",title:async()=>String(clicks),on:()=>{},off:()=>{},evaluate:async()=>null,isClosed:()=>false,
    locator:()=>({click:async()=>{clicks++;await click();},count:async()=>clicks})};
  return {page,context:{pages:()=>[page]},count:()=>clicks};
}
function direct(t,fx,files={}){
  const session={id:"receipt-test",abortController:new AbortController(),takeoverAbort:new AbortController(),context:fx.context};
  const executor=new CodeModeExecutor({maxWorkers:1});t.after(()=>executor.close());
  const server=createCodeModeServer({session,executor,files,ensureContext:async()=>fx.context});
  const call=async(code,opts={},extra={})=>JSON.parse((await server._requestHandlers.get("tools/call")({
    method:"tools/call",params:{name:"browser_execute",arguments:{code,...opts}}},extra)).content[0].text);
  return {call,session,server};
}
function checkInterrupted(data){
  assert.deepEqual(data.actionReceipt,{completedOps:1,unknownOps:1,uncertain:[{ordinal:2,method:"click",state:"unknown"}],next:"inspect-before-retry"});
  assert.ok(!JSON.stringify(data).includes(secret));
}
const tool=(code,more={})=>({name:"browser_execute",arguments:{code,actionReceipt:true,...more}});
async function wire(t,fx,opts={}){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"agbr-receipt-"));
  const files=new FileStagingStore({baseDir:dir,readFreeMiB:()=>4096});
  const admission=new AdmissionController({filesDir:dir,readMemory:()=>({workingSetPct:1}),readShmPct:()=>1,readFilesFreeMiB:()=>4096});
  const pool={acquireContext:async()=>({context:fx.context,workerIndex:0,release:async()=>{}}),close:async()=>{},stats:()=>({active:1,warm:1,total:1})};
  const host=new McpHost({admission,pool,files,toolMode:"code",...opts});
  const srv=http.createServer((req,res)=>{
    if(req.method!=="POST"){res.writeHead(405);res.end();return;}
    host.handleMcpPost(req,res).catch(e=>sendStructuredError(res,e));
  });
  await new Promise((r,j)=>{srv.once("error",j);srv.listen(0,"127.0.0.1",r);});
  t.after(async()=>{await host.close();admission.close();srv.closeAllConnections();await new Promise(r=>srv.close(r));fs.rmSync(dir,{recursive:true,force:true});});
  let sid,id=0;
  const url=new URL(`http://127.0.0.1:${srv.address().port}/mcp`);
  const headers={"Content-Type":"application/json","X-AGBR-Client-Id":"dev-1","X-AGBR-Tunnel-Id":"tun-test"};
  const post=async(method,params,notify=false)=>{
    const r=await fetch(url,{method:"POST",headers:{...headers,...(sid?{"Mcp-Session-Id":sid}:{})},
      body:JSON.stringify({jsonrpc:"2.0",...(notify?{}:{id:++id}),method,params})});
    const text=await r.text();return {status:r.status,data:text?JSON.parse(text):{},sid:r.headers.get("mcp-session-id")};
  };
  const initialize={protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"receipt",version:"1"}};
  sid=(await post("initialize",initialize)).sid;assert.ok(sid);
  await post("notifications/initialized",{},true);
  return {host,sid,post,url,headers,initialize};
}
test("wall timeout after side effect keeps original writer until raw click settles",async t=>{
  const gate=Promise.withResolvers();const fx=fixture(()=>gate.promise);const {call}=direct(t,fx);
  await call("return 42;");
  try{
    const out=await call(batch,{timeoutMs:1000,actionReceipt:true});
    assert.equal(out.code,"run_code_timeout");checkInterrupted(out);assert.equal(fx.count(),1);
    assert.equal((await call("return 1;")).code,"session_busy");
    gate.resolve();await new Promise(r=>setImmediate(r));
    assert.equal((await call('return await browser.count("#applied");')).result,1);
  }finally{gate.resolve();}
});
test("rejection and parallel caught failures have method-only unknown ordinals",async t=>{
  const {call}=direct(t,fixture(async()=>{throw Error(secret)}));
  checkInterrupted(await call(batch,{actionReceipt:true}));
  const parallel=await call('await Promise.allSettled([browser.click("#1"),browser.url(),browser.click("#2")]);throw Error("stop")',{actionReceipt:true});
  assert.equal(parallel.actionReceipt.completedOps,1);assert.deepEqual(parallel.actionReceipt.uncertain.map(x=>x.ordinal),[1,3]);
  const big=await call('await Promise.allSettled(Array.from({length:7},()=>browser.click("#a")));throw Error("stop")',{actionReceipt:true});
  assert.equal(big.actionReceipt.unknownOps,7);assert.equal(big.actionReceipt.uncertain.length,4);
  assert.ok(Buffer.byteLength(JSON.stringify(big.actionReceipt))<400);
});
test("the private step wait is receipted as text and dispatched unchanged",async()=>{
  const seen=[];
  const receipt=trackActionReceipt((method,args)=>{seen.push([method,args]);return Promise.reject(Error(secret));},SDK_METHODS,null);
  const args=[`#${secret}`,secret,true];
  for(const method of ["stepsWaitText","constructor",secret]) await assert.rejects(receipt.dispatch(method,args));
  assert.deepEqual(seen.map(([method])=>method),["stepsWaitText","constructor",secret]);
  assert.equal(seen[0][1],args);
  assert.deepEqual(receipt.snapshot().uncertain.map(x=>x.method),["text","unknown","unknown"]);
  assert.ok(!JSON.stringify(receipt.snapshot()).includes(secret));
});
test("a timeout inside a step wait reports one unknown text read without the expected text",async t=>{
  const fx=fixture();let reads=0;const click=fx.page.locator().click;
  fx.page.locator=()=>({click,innerText:()=>++reads>2?new Promise(()=>{}):Promise.resolve("idle")});
  const {call}=direct(t,fx);
  await call("return 42;");
  const out=await call(`return browser.steps([["click","#go","#status","${secret}"]])`,{timeoutMs:1000,actionReceipt:true});
  assert.equal(out.code,"run_code_timeout");
  assert.deepEqual(out.actionReceipt.uncertain,[{ordinal:3,method:"text",state:"unknown"}]);
  assert.equal(out.actionReceipt.completedOps,2);
  assert.ok(!JSON.stringify(out).includes(secret));assert.equal(fx.count(),1);
});
test("default diagnostics and successful result have no receipt",async t=>{
  const {call}=direct(t,fixture());
  assert.equal((await call("return 7;",{actionReceipt:true})).actionReceipt,undefined);
  const out=await call(`throw Error("${secret}")`);assert.match(out.message,new RegExp(secret));assert.equal(out.actionReceipt,undefined);
});
test("takeover HTTP409 retains request-local receipt and blocks next dispatch", {timeout:10000},async t=>{
  const gate=Promise.withResolvers(),entered=Promise.withResolvers(),fx=fixture(()=>{entered.resolve();return gate.promise;});
  const {host,sid,post}=await wire(t,fx);
  try{
    const work=post("tools/call",tool(batch));await entered.promise;
    const taking=host.setTakeover(sid,"dev-1",{active:true,viewerId:"fixture"});
    const out=await work;assert.equal(out.status,409);checkInterrupted(out.data.error.data);assert.equal(fx.count(),1);
    gate.resolve();await taking;
  }finally{gate.resolve();}
});
test("MCP cancellation before another RPC yields 204, no receipt, fences raw click",async t=>{
  const gate=Promise.withResolvers(),entered=Promise.withResolvers(),fx=fixture(()=>{entered.resolve();return gate.promise;});
  const {post}=await wire(t,fx);
  try{
    const work=post("tools/call",tool(batch));await entered.promise;
    assert.equal((await post("notifications/cancelled",{requestId:2,reason:"stop"},true)).status,202);
    const out=await work;assert.equal(out.status,204);assert.deepEqual(out.data,{});
    const denied=await post("tools/call",tool('await browser.click("#wrong")'));
    assert.equal(JSON.parse(denied.data.result.content[0].text).code,"session_busy");
    gate.resolve();await new Promise(r=>setImmediate(r));
    const obs=await post("tools/call",tool('return await browser.count("#existing")'));
    assert.equal(JSON.parse(obs.data.result.content[0].text).result,1);assert.equal(fx.count(),1);
  }finally{gate.resolve();}
});
test("already cancelled request cannot rename session or begin work",async t=>{
  const fx=fixture();const {call,session}=direct(t,fx);
  await call(batch,{session_name:"bad"},{signal:AbortSignal.abort()});
  assert.equal(session.sessionName,undefined);assert.equal(fx.count(),0);
});
test("HTTP413 preserves bounded redacted receipt iff requested",async t=>{
  const fx=fixture();const {post}=await wire(t,fx,{maxResponseBytes:1450});
  for(const opted of [true,false]){
    const out=await post("tools/call",tool(`await browser.click("#${secret}");return "x".repeat(10000)`,{actionReceipt:opted}));
    assert.equal(out.status,413);assert.equal(out.data.error.data.code,"response_too_large");assert.match(out.data.error.data.remediation,/inspect/i);
    assert.deepEqual(out.data.error.data.actionReceipt,opted?{completedOps:1,unknownOps:0,uncertain:[],next:"inspect-before-retry"}:undefined);
    assert.ok(!JSON.stringify(out.data.error).includes(secret));
  }
  assert.equal(fx.count(),2);
});
test("hung optional title returns successful script promptly; explicit read fails without permanent fence", {timeout:5000},async t=>{
  const fx=fixture();const {post}=await wire(t,fx,{runCodeTimeoutMs:60000});
  // Warm the worker before starting the 1s measurement for metadata.
  await post("tools/call",tool("return 42"));
  fx.page.title=()=>new Promise(()=>{});
  const start=performance.now();
  const out=await post("tools/call",tool('await browser.click("#submit");return 17',{timeoutMs:1000}));
  assert.ok(performance.now()-start<1900);const data=JSON.parse(out.data.result.content[0].text);
  assert.equal(data.result,17);assert.equal(data.title,"");
  const explicit=await post("tools/call",tool("return await browser.title()",{timeoutMs:1000}));
  const fail=JSON.parse(explicit.data.result.content[0].text);assert.equal(fail.code,"run_code_timeout");assert.equal(fail.actionReceipt.uncertain[0].method,"title");
  const obs=await post("tools/call",tool('return await browser.count("#submit")',{timeoutMs:1000}));
  assert.equal(JSON.parse(obs.data.result.content[0].text).result,1);
});
test("independent HTTP backstop after action is bounded and preserves receipt", {timeout:4000},async t=>{
  const fx=fixture();const {host,sid,post}=await wire(t,fx,{runCodeTimeoutMs:60000});
  const tr=host.sessions.get(sid).transport,handle=tr.handleRequest.bind(tr);
  let deliver;
  tr.handleRequest=(req,res,body)=>{
    if(body.method==="tools/call"){const end=res.end.bind(res);res.end=(...args)=>{deliver=()=>end(...args);return res;};}
    return handle(req,res,body);
  };
  const start=performance.now();
  try{
    const out=await post("tools/call",tool('await browser.click("#submit")',{timeoutMs:1000}));
    assert.equal(out.status,504);assert.deepEqual(out.data.error.data.actionReceipt,{completedOps:1,unknownOps:0,uncertain:[],next:"inspect-before-retry"});
    assert.ok(performance.now()-start<2200);assert.equal(fx.count(),1);
  }finally{deliver?.();}
});
test("native MCP SDK preserves opted-in structural 409 and 413 data", {timeout:8000},async t=>{
  const gate=Promise.withResolvers(),entered=Promise.withResolvers();let block=true;
  const fx=fixture(()=>{entered.resolve();return block?gate.promise:undefined});
  const {host,url,headers}=await wire(t,fx,{maxResponseBytes:2400});
  const tr=new StreamableHTTPClientTransport(url,{requestInit:{headers}}),client=new Client({name:"native",version:"1"});
  await client.connect(tr);
  try{
    const opt={_meta:{"agbr-kit/structured-errors":true}};
    const work=client.callTool({...tool(batch),...opt});
    const check=assert.rejects(work,e=>{assert.ok(e instanceof McpError);assert.equal(e.data.httpStatus,409);checkInterrupted(e.data);return true;});
    await entered.promise;const taking=host.setTakeover(tr.sessionId,"dev-1",{active:true,viewerId:"fixture"});await check;
    block=false;gate.resolve();await taking;await host.setTakeover(tr.sessionId,"dev-1",{active:false,viewerId:"fixture"});
    await assert.rejects(client.callTool({...tool('await browser.click("#large");return "x".repeat(10000)'),...opt}),e=>{
      assert.ok(e instanceof McpError);assert.equal(e.data.httpStatus,413);assert.equal(e.data.actionReceipt.completedOps,1);return true;});
  }finally{gate.resolve();await client.close();}
});
test("MCP file attach and chooser clear share lease; stage-only is non-mutating",async t=>{
  const fx=fixture();const gate=Promise.withResolvers(),entered=Promise.withResolvers();
  fx.page.locator=()=>({setInputFiles:async()=>{entered.resolve();await gate.promise;}});
  const {call,server}=direct(t,fx,{resolveStagedUpload:()=>({handleId:"handle",remotePath:"fixture"})});
  const upload=async(args,signal)=>JSON.parse((await server._requestHandlers.get("tools/call")({
    method:"tools/call",params:{name:"browser_file_upload",arguments:args}},{signal})).content[0].text);
  const abort=new AbortController();
  try{const p=upload({paths:["handle"],target:"#file"},abort.signal);await entered.promise;
    assert.equal((await call("return 42")).code,"session_busy");assert.equal((await upload({paths:[]})).code,"session_busy");
    assert.equal((await upload({paths:["handle"],stageOnly:true})).stagedCount,1);
    abort.abort();await p;assert.equal((await call("return 42")).code,"session_busy");
    gate.resolve();await new Promise(r=>setImmediate(r));assert.equal((await call("return 42")).result,42);
  }finally{gate.resolve();}
});
test("oversized initialization rolls back and omits unpublished session ID",async t=>{
  const {host,url,headers,initialize}=await wire(t,fixture());
  const before=host.sessions.size;host.maxResponseBytes=1;
  const r=await fetch(url,{method:"POST",headers,body:JSON.stringify({jsonrpc:"2.0",id:99,method:"initialize",params:initialize})});
  assert.equal(r.status,413);assert.equal(r.headers.has("mcp-session-id"),false);assert.equal(host.sessions.size,before);
});
test("disconnect before initialize response closes only unpublished session",{timeout:4000},async t=>{
  const {host,url,headers,initialize}=await wire(t,fixture());const before=[...host.sessions.keys()];
  const gate=Promise.withResolvers(),entered=Promise.withResolvers(),make=host.createTransport.bind(host);
  host.createTransport=id=>{const tr=make(id),handle=tr.handleRequest.bind(tr);tr.handleRequest=async(...a)=>{entered.resolve();await gate.promise;return handle(...a);};return tr;};
  const ac=new AbortController();
  try{const request=fetch(url,{method:"POST",headers,signal:ac.signal,body:JSON.stringify({jsonrpc:"2.0",id:99,method:"initialize",params:initialize})});
    const gone=assert.rejects(request);await entered.promise;ac.abort();await gone;
    for(let i=0;i<100&&host.sessions.size!==before.length;i++)await new Promise(r=>setTimeout(r,10));
    assert.deepEqual([...host.sessions.keys()],before);
  }finally{gate.resolve();}
});
