// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
// Local component benchmark, NOT Chromium/browser E2E or a durable-disk acceptance gate.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { openActionJournal } from "../server/src/action-journal.mjs";
import { CodeModeSession } from "../server/src/codemode/sdk.mjs";

const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const percentile=(xs,p)=>xs.slice().sort((a,b)=>a-b)[Math.min(xs.length-1,Math.ceil(xs.length*p)-1)];
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"agbr-journal-bench-"));
const config={enabled:true,ttlMs:60_000,globalLimit:10000,perSessionLimit:10000};
let journal;
try {
  const results=[];
  // Same metadata dispatch fixture, varied persistence mode. Not a browser/network benchmark.
  for(const mode of ["off","immediate","batch20"]){
    const enabled=mode!=="off";
    if(enabled) journal=await openActionJournal({...config,directory:path.join(dir,mode),batchDelayMs:mode==="immediate"?0:20});
    const session={id:"benchmark",closed:false,takeover:{active:false}};
    const enqueueUs=[];
    const rawBegin=enabled?journal.bind("fixture-owner","benchmark").begin:null;
    const journalBegin=enabled?(method=>{
      let start=process.hrtime.bigint();
      const rawFinish=rawBegin(method);
      enqueueUs.push(Number(process.hrtime.bigint()-start)/1000);
      return outcome=>{
        start=process.hrtime.bigint();
        rawFinish(outcome);
        enqueueUs.push(Number(process.hrtime.bigint()-start)/1000);
      };
    }):null;
    const cm=new CodeModeSession({session,ensureContext:async()=>{throw new Error("metadata call must not acquire browser");},journalBegin});
    const lag=monitorEventLoopDelay({resolution:1});lag.enable();
    const times=[];
    for(let i=0;i<100;i++){
      const start=process.hrtime.bigint();
      await cm.dispatch("setSessionName",["fixture"],{});
      times.push(Number(process.hrtime.bigint()-start)/1000);
      await sleep(10);
    }
    await journal?.flush();lag.disable();
    const rows=enabled?await journal.read("fixture-owner","benchmark",{limit:100}):[];
    results.push({mode,actions:100,returned:rows.filter(r=>r.outcome==="returned").length,
      sdkDispatchP95Us:percentile(times,.95),rawEnqueueP95Us:enabled?percentile(enqueueUs,.95):null,
      loopP95Ms:lag.percentile(95)/1e6,stats:journal?.stats()??null});
    if(enabled&&(rows.length!==100||journal.stats().dropped!==0))throw new Error("Paced metadata correctness gate failed");
    await journal?.close(); journal=null;
  }
  journal=await openActionJournal({...config,directory:path.join(dir,"burst")});
  const startStats=journal.stats();
  const binding=journal.bind("fixture-owner","overload");
  for(let i=0;i<4000;i++) binding.begin("click")("returned");
  await journal.flush();
  results.push({burstActions:4000,retained:(await journal.read("fixture-owner","overload",{limit:10000})).length,
    droppedMessages:journal.stats().dropped-startStats.dropped,maxPending:journal.stats().maxPending});
  console.log(JSON.stringify({componentOnly:true,node:process.version,results},null,2));
} finally { await journal?.close();fs.rmSync(dir,{recursive:true,force:true}); }
