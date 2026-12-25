// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright-core";
import { createBrowserServer } from "../src/index.mjs";
import { buildChromiumLaunchOptions, WorkerPool } from "../src/pool.mjs";

test("effective Chromium launch command requests sandbox", {skip:process.platform!=="linux"},async()=>{
  const opts=buildChromiumLaunchOptions();
  assert.equal(opts.chromiumSandbox,true);
  assert.equal(buildChromiumLaunchOptions({noSandbox:true}).chromiumSandbox,false);
  assert.throws(()=>buildChromiumLaunchOptions({extraArgs:["--no-sandbox"]}),/conflict/);
  // Actual Playwright argv, stub executable only (not Chromium E2E).
  await assert.rejects(chromium.launch({...opts,executablePath:"/bin/false",timeout:5000}),err=>{
    const argv=err.message.split("\n").find(l=>l.includes("<launching> /bin/false "));
    assert.ok(argv);assert.ok(!argv.includes("--no-sandbox"));return true;
  });
});
for(const row of [
  {warm:0,ready:true},{warm:1,ready:true},
  {warm:0,fail:"launch",reason:"sandbox_launch_failed"},
  {warm:1,fail:"renderer",reason:"renderer_failed"},
  {warm:0,fail:"negative",reason:"sandbox_unverified"},
  {warm:0,fail:"unknown",reason:"sandbox_unverified"},
  {warm:0,fail:"disabled",reason:"sandbox_disabled"},
]){
  test(`startup readiness warm=${row.warm}, fixture=${row.fail||"ready"}`,{skip:process.platform!=="linux"},async()=>{
    const root=fs.mkdtempSync(path.join(os.tmpdir(),"agbr-readiness-"));
    let launches=0,closed=0,contexts=0;const urls=[];
    const pool=new WorkerPool({warmWorkers:row.warm,noSandbox:row.fail==="disabled",launchBrowser:async opts=>{
      launches++;assert.equal(opts.chromiumSandbox,true);
      if(row.fail==="launch")throw Error("Zygote process exited prematurely (namespace sandbox)");
      return {close:async()=>{closed++;},newContext:async opts=>{
        assert.equal(opts.offline,true);
        return {close:async()=>{contexts++;},newPage:async()=>({
          goto:async url=>{urls.push(url);},url:()=>urls.at(-1),
          locator:()=>({innerText:async()=>({negative:"You are NOT adequately sandboxed.",unknown:"unknown"}[row.fail]||"You are adequately sandboxed.")}),
          title:async()=>row.fail==="renderer"?"bad":"agbr-readiness",
        })};
      }};
    }});
    const app=createBrowserServer({socketPath:path.join(root,"sock"),filesBaseDir:path.join(root,"files"),pool});
    try{
      await new Promise((resolve,reject)=>app.server.once("error",reject).listen(0,"127.0.0.1",resolve));
      const base="http://127.0.0.1:"+app.server.address().port;
      const prior=await fetch(base+"/internal/health");assert.equal(prior.status,503);assert.equal((await prior.json()).browserReadiness.state,"not_tested");
      const start=app.initializeReadiness();assert.equal(start,app.initializeReadiness());await start;
      for(let i=0;i<5;i++){
        const r=await fetch(base+"/internal/health");assert.equal(r.status,row.ready?200:503);
        const h=await r.json();assert.equal(h.ok,!!row.ready);assert.equal(h.browserReadiness.reason,row.reason);
      }
      const l=await fetch(base+"/internal/live");assert.equal(l.status,200);await l.arrayBuffer();
      assert.equal(launches,row.fail==="disabled"?0:1);
      if(row.ready){assert.deepEqual(urls,["chrome://sandbox/","data:text/html,<title>agbr-readiness</title>"]);assert.equal(contexts,1);assert.equal(pool.stats().active,row.warm);assert.equal(closed,row.warm?0:1);}
      else{assert.equal(pool.stats().active,0);const r=await fetch(base+"/mcp",{method:"POST"});assert.equal(r.status,503);await r.arrayBuffer();}
    }finally{await app.close();fs.rmSync(root,{recursive:true,force:true});}
  });
}
test("verified cold startup with bundled Chromium", {skip:process.platform!=="linux"||(!fs.existsSync(chromium.executablePath())&&"Chromium unavailable")},async()=>{
  const pool=new WorkerPool({warmWorkers:0,noSandbox:false});try{await pool.startVerified();assert.equal(pool.stats().active,0);}finally{await pool.close();}
});
