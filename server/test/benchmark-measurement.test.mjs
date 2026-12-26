// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { createFixtureOracle } from "../../bench/oracle.mjs";
import { runTimingDelta, verifyHold, latencyStats, sampleComplete } from "../../bench/measurement.mjs";
import { McpHost } from "../src/mcp-host.mjs";
import { DiagnosticTiming } from "../src/diagnostic-timing.mjs";
import { EXECUTION_PHASES } from "../src/codemode/executor.mjs";
const phases=["admissionWait","admissionWaitFailed","contextAcquire","contextAcquireFailed","contextRelease","contextReleaseFailed",...EXECUTION_PHASES];
const okPhases=phases.filter(k=>!k.endsWith("Failed"));
function timings(n){const d=new DiagnosticTiming(phases);for(let i=0;i<n;i++)for(const k of okPhases)d.record(k,10,12);
  return {diagnosticEpoch:"same-process",timings:d.snapshot()};}
test("per-run delta excludes cumulative counts and max",()=>{
  const a=timings(4),b=timings(7),d=runTimingDelta(a,b,3);
  assert.equal(d.executorRun.count,3);assert.equal(d.executorRun.sumMs,6);
  assert.equal(d.executorRun.bucketCounts.reduce((x,y)=>x+y,0),3);assert.equal(d.executorRun.maxMs,undefined);
});
test("timing null/reset/changed epoch/malformed/outside workload never passes",()=>{
  const a=timings(4),b=timings(7);
  for(const bad of [null,{},timings(4),timings(2),timings(8),{...b,diagnosticEpoch:"wrong"}])assert.equal(runTimingDelta(a,bad,3),null);
  for(const mutate of [m=>delete m.contextAcquire,m=>m.executorRun.count++,m=>m.executorRun.bucketUpperMs.reverse(),m=>m.contextRelease.maxMs=9999,m=>m.executorRun.bucketCounts[0]=NaN]){
    const x=timings(7);mutate(x.timings);assert.equal(runTimingDelta(a,x,3),null);
  }
  assert.equal(runTimingDelta(a,a,0),null);
});
test("hold requires continuous documents AND repeated real ready contexts throughout window",()=>{
  const h={start:100,end:1101,holdMs:1000,count:8,continuity:true,samples:[225,375,525,675,825,975].map(at=>({begin:at-5,at,valid:true,ready:8}))};
  assert.equal(verifyHold(h),true);
  for(const patch of [{continuity:false},{samples:[h.samples[0]]},{end:999},{samples:h.samples.map(s=>({...s,ready:0,admission:8}))},
    {samples:h.samples.map((s,i)=>i===2?{...s,valid:false}:s)},{samples:h.samples.slice(4)},{samples:h.samples.slice(0,3)},{samples:[...h.samples].reverse()}])
    assert.equal(verifyHold({...h,...patch}),false);
});
test("end-to-end latency uses nearest rank and no empty zero",()=>{
  assert.deepEqual(latencyStats([]),{count:0,p50:null,p95:null,p99:null});
  assert.deepEqual(latencyStats([1,1,2,100]),{count:4,p50:1,p95:100,p99:100});
});
function health(){return {ok:true,browserReadiness:{state:"ready"},sessions:{active:8,queued:0},memoryWorkingSetPct:10,shmPct:10,memoryUsedMiB:10,memoryLimitMiB:100,shmUsedMiB:10,shmTotalMiB:100};}
test("explicit readiness, complete/coherent resource telemetry required",()=>{
  assert.equal(sampleComplete(health()),true);
  for(const patch of [{browserReadiness:undefined},{browserReadiness:{state:"blocked"}},{shmTotalMiB:undefined},{memoryWorkingSetPct:1}])
    assert.equal(sampleComplete({...health(),...patch}),false);
});
test("actual diagnostic host counts live distinct context objects, not admission slots/closed pages",()=>{
  const old=process.env.AGBR_DIAGNOSTIC_TIMING;
  try{
    delete process.env.AGBR_DIAGNOSTIC_TIMING;assert.equal(new McpHost({}).codeModeStats().readyContexts,undefined);
    process.env.AGBR_DIAGNOSTIC_TIMING="1";const host=new McpHost({}),ctx={pages:()=>[{isClosed:()=>false}]};
    host.sessions.set("queued",{contextPromise:Promise.resolve()});
    host.sessions.set("empty",{context:{pages:()=>[]}});
    host.sessions.set("closed",{context:ctx,closed:true});
    host.sessions.set("deadpage",{context:{pages:()=>[{isClosed:()=>true}]}});
    assert.equal(host.codeModeStats().readyContexts,0);
    host.sessions.set("active",{context:ctx});host.sessions.set("duplicate",{context:ctx});
    assert.equal(host.codeModeStats().readyContexts,1);assert.equal(host.codeModeStats().timings.executorWait.count,0);
  }finally{if(old===undefined)delete process.env.AGBR_DIAGNOSTIC_TIMING;else process.env.AGBR_DIAGNOSTIC_TIMING=old;}
});
async function wire(t,fn){const srv=http.createServer(fn);await new Promise((r,j)=>{srv.once("error",j);srv.listen(0,"127.0.0.1",r)});
  t.after(()=>{srv.closeAllConnections();srv.close()});return "http://127.0.0.1:"+srv.address().port;}
test("fixture HTTP verifies one click/300 cards and unique document + lost SSE invalidates continuity",async t=>{
  const oracle=createFixtureOracle("<body></body>",{hold:true}),url=await wire(t,oracle.handle);
  const get=async c=>(await(await fetch(url+"/case/"+c.token)).text()).match(/\/proof\/[^/]+\/([0-9a-f-]{36})/)[1];
  const cs=Array.from({length:8},()=>oracle.make()),streams=[];
  try{
    for(const c of cs){const nonce=await get(c);
      assert.equal((await fetch(url+"/proof/"+c.token+"/"+nonce+"?count=1&cards=300",{method:"POST"})).status,204);
      // Own the HTTP connection until explicit teardown, even under GC pressure.
      const response = await new Promise((resolve, reject) => {
        http.get(url+"/hold/"+c.token+"/"+nonce, { agent: false }, resolve).once("error", reject);
      });
      streams.push(response);
      assert.equal(response.statusCode,200);
      response.resume();
      await oracle.verified(c,100);}
    assert.equal(oracle.live(),true);
    streams.shift().destroy();
    for(let i=0;i<50&&oracle.live();i++)await new Promise(r=>setTimeout(r,5));
    assert.equal(oracle.live(),false);
    const bad=oracle.make(),doc=await get(bad);
    assert.equal((await fetch(url+"/proof/"+bad.token+"/"+doc+"?count=2&cards=300",{method:"POST"})).status,409);
    await assert.rejects(oracle.verified(bad,100));assert.equal(oracle.allVerified(),false);
  }finally{for (const stream of streams) stream.destroy();}
});
const repo=fileURLToPath(new URL("../../",import.meta.url));
test("actual CLI rejects fake successful MCP response without fixture proof",{timeout:18000},async t=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),"agbr-noop-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const bin=path.join(dir,"fake-mcp");
  await fs.writeFile(bin,`#!/usr/bin/env node
require("readline").createInterface({input:process.stdin}).on("line",line=>{const m=JSON.parse(line);if(m.id==null)return;console.log(JSON.stringify({jsonrpc:"2.0",id:m.id,result:m.method==="tools/list"?{tools:[{name:"fake"}]}:{content:[{type:"text",text:"ok"}]}}));});`,{mode:0o755});
  const url=await wire(t,(_q,r)=>{r.writeHead(200,{"Content-Type":"application/json"});r.end(JSON.stringify(health()));});
  await assert.rejects(promisify(execFile)(process.execPath,["bench/bench.mjs","--bin",bin,"--concurrency","1","--total","1","--fixture-host","127.0.0.1","--health-url",url,"--diagnostics"],{cwd:repo}),
    e=>{const r=JSON.parse(e.stdout);return e.code===1&&r.completed===0&&r.failed===1&&!r.fixtureOracle.allVerified&&r.serverTimingsRunDelta===null&&r.measurement.status==="FAIL";});
});
test("CLI preflight never starts client when renderer readiness missing or telemetry incomplete",async t=>{
  let h=health();const url=await wire(t,(_q,r)=>{r.writeHead(200,{"Content-Type":"application/json"});r.end(JSON.stringify(h));});
  for(const patch of [{browserReadiness:undefined},{browserReadiness:{state:"blocked"}},{shmTotalMiB:undefined},{memoryWorkingSetPct:1}]){
    h={...health(),...patch};
    await assert.rejects(promisify(execFile)(process.execPath,["bench/bench.mjs","--bin","/must-not-launch","--concurrency","1","--total","1","--health-url",url],{cwd:repo}),
      e=>{const r=JSON.parse(e.stdout);return e.code===1&&r.started===false&&r.measurement.status==="INCONCLUSIVE";});
  }
});
test("native MCP and QuickJS per-run delta separates resident pages and executor occupancy",async t=>{
  const {FileStagingStore}=await import("../src/files.mjs"),{AdmissionController}=await import("../src/admission.mjs");
  const {Client}=await import("@modelcontextprotocol/sdk/client/index.js"),{StreamableHTTPClientTransport}=await import("@modelcontextprotocol/sdk/client/streamableHttp.js");
  const old=process.env.AGBR_DIAGNOSTIC_TIMING;process.env.AGBR_DIAGNOSTIC_TIMING="1";
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),"agbr-bench-"));
  const files=new FileStagingStore({baseDir:dir,readFreeMiB:()=>4096}),admission=new AdmissionController({filesDir:dir,readMemory:()=>({workingSetPct:1}),readShmPct:()=>1,readFilesFreeMiB:()=>4096});
  const pool={acquireContext:async()=>{const p={url:()=>"about:blank",title:async()=>"test",isClosed:()=>false,on:()=>{}};
    return {context:{pages:()=>[p]},workerIndex:0,release:async()=>{}};},close:async()=>{},stats:()=>({active:1,warm:1,total:1})};
  const host=new McpHost({admission,pool,files,toolMode:"code"});
  if(old===undefined)delete process.env.AGBR_DIAGNOSTIC_TIMING;else process.env.AGBR_DIAGNOSTIC_TIMING=old;
  t.after(async()=>{await host.close();admission.close();await fs.rm(dir,{recursive:true,force:true});});
  const url=await wire(t,(q,r)=>{if(q.method!=="POST"){r.writeHead(405);r.end();return;}host.handleMcpPost(q,r).catch(()=>{r.writeHead(500);r.end();});});
  async function pair(){
    const clients=await Promise.all([1,2].map(async i=>{const c=new Client({name:"bench"+i,version:"1"}),tr=new StreamableHTTPClientTransport(new URL(url+"/mcp"),
      {requestInit:{headers:{"X-AGBR-Client-Id":"test","X-AGBR-Tunnel-Id":"tun"}}});await c.connect(tr);return {c,tr};}));
    try{const out=await Promise.all(clients.map(({c})=>c.callTool({name:"browser_execute",arguments:{code:"return await browser.url()"}})));
      assert.deepEqual(out.map(r=>JSON.parse(r.content[0].text).result),["about:blank","about:blank"]);
      const h=host.codeModeStats();assert.equal(h.readyContexts,2);assert.equal(h.total-h.idle,0);
    }finally{await Promise.all(clients.map(async({c,tr})=>{await host.closeSession(tr.sessionId);await c.close();}));}
  }
  await pair();const before=host.codeModeStats();await pair();const after=host.codeModeStats();
  assert.equal(runTimingDelta(before,after,2).executorRun.count,2);assert.equal(after.timings.executorRun.count,4);assert.equal(after.readyContexts,0);
});
