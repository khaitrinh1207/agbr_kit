// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
let DatabaseSync;
try { ({ DatabaseSync } = await import("node:sqlite")); } catch {}
const [nodeMajor,nodeMinor]=process.versions.node.split(".").map(Number);
const enabledSQLite = Boolean(DatabaseSync) && (nodeMajor>23 || (nodeMajor===23 && nodeMinor>=4) || (nodeMajor===22 && nodeMinor>=13));
function sqliteTest(name, options, fn) {
  if (typeof options === "function") { fn=options; options={}; }
  return test(name,{...options,skip:enabledSQLite?options.skip:"node:sqlite opt-in requires Node 22.13+ or 23.4+"},fn);
}
import { EventEmitter } from "node:events";
import { spawn } from "node:child_process";
import { openActionJournal, actionJournalConfig, JOURNAL_METHODS } from "../src/action-journal.mjs";
import { SDK_METHODS, CodeModeSession } from "../src/codemode/sdk.mjs";
import { createBrowserServer } from "../src/index.mjs";
import { AdmissionController } from "../src/admission.mjs";
import { FileStagingStore } from "../src/files.mjs";

const sleep = ms => new Promise(r => setTimeout(r,ms));
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(),"agbr-action-test-"));
const config = (directory, extra={}) => ({ enabled:true,directory,ttlMs:20_000,globalLimit:100,perSessionLimit:50,...extra });
function remove(dir) { fs.rmSync(dir,{recursive:true,force:true}); }
function record(journal,owner,sid,method,outcome="returned") { journal.bind(owner,sid).begin(method)(outcome); }

test("journal OFF path and disabled config work without SQLite capability", async () => {
  const dir=temp();
  const missing=path.join(dir,"unused");
  try {
    assert.equal(await openActionJournal({enabled:false,directory:missing}),null);
    assert.equal(fs.existsSync(missing),false);
    assert.deepEqual(actionJournalConfig({}),{enabled:false});
  } finally { remove(dir); }
});

sqliteTest("journal explicitly off creates no path and leaves previous DB untouched", async () => {
  const root = temp(), dir = path.join(root,"not-created");
  try {
    assert.deepEqual(actionJournalConfig({}),{enabled:false});
    assert.equal(await openActionJournal({enabled:false,directory:dir}),null);
    assert.equal(fs.existsSync(dir),false);
    const j = await openActionJournal(config(dir));
    record(j,"a","s","url"); await j.close();
    const bytes = fs.readFileSync(path.join(dir,"actions.sqlite"));
    assert.equal(await openActionJournal({enabled:false,directory:dir,ttlMs:1}),null);
    assert.deepEqual(fs.readFileSync(path.join(dir,"actions.sqlite")),bytes);
    assert.equal(fs.statSync(dir).mode & 0o777,0o700);
    assert.equal(fs.statSync(path.join(dir,"actions.sqlite")).mode & 0o777,0o600);
  } finally { remove(root); }
});

sqliteTest("requires private storage and refuses legacy/unversioned database without guessing expiry", async () => {
  const dir = temp();
  try {
    fs.chmodSync(dir,0o755);
    await assert.rejects(openActionJournal(config(dir)),/owner-only/);
    fs.chmodSync(dir,0o700);
    const file = path.join(dir,"actions.sqlite");
    fs.closeSync(fs.openSync(file,"wx",0o600));
    const old = new DatabaseSync(file);
    old.exec("CREATE TABLE legacy(op TEXT); INSERT INTO legacy VALUES ('unknown-expiry');"); old.close();
    await assert.rejects(openActionJournal(config(dir)),/Unversioned/);
    const db = new DatabaseSync(file);
    assert.equal(db.prepare("SELECT op FROM legacy").get().op,"unknown-expiry"); db.close();
  } finally { remove(dir); }
});

sqliteTest("all SDK method names typed, owner scopes isolated, unknowns redacted; DB contains no raw markers", async () => {
  const dir = temp(); let j;
  try {
    j = await openActionJournal(config(dir,{globalLimit:300,perSessionLimit:200}));
    for (const m of SDK_METHODS) record(j,"owner-marker-123","session-marker-456",m);
    record(j,"owner-marker-123","session-marker-456","untrusted-method-secret-marker","untrusted-outcome-marker");
    assert.equal(SDK_METHODS.every(m=>JOURNAL_METHODS.includes(m)),true);
    assert.equal(j.bind("", "sid"),null);
    record(j,"different-owner","session-marker-456","click","error");
    j.bind("owner-marker-123","session-marker-456").observe("takeover_acquired");
    const rows = await j.read("owner-marker-123","session-marker-456",{limit:200});
    assert.deepEqual(rows.slice(0,SDK_METHODS.length).map(r=>r.method),Array.from(SDK_METHODS));
    assert.equal(rows[SDK_METHODS.length].method,"other");
    assert.equal(rows[SDK_METHODS.length].outcome,"unknown");
    assert.equal(rows.at(-1).outcome,"observed");
    assert.deepEqual((await j.read("different-owner","session-marker-456")).map(r=>[r.method,r.outcome]),[["click","error"]]);
    assert.deepEqual(await j.read("owner-marker-123","other-session"),[]);
    assert.deepEqual(await j.read("","session-marker-456"),[]);
    await j.close(); j = null;
    const all = fs.readdirSync(dir).map(name=>fs.readFileSync(path.join(dir,name)));
    for (const marker of ["owner-marker-123","session-marker-456","untrusted-method-secret-marker","untrusted-outcome-marker","different-owner"]) {
      assert.equal(all.some(b=>b.includes(Buffer.from(marker))),false,marker);
    }
  } finally { await j?.close(); remove(dir); }
});

sqliteTest("TTL widening after restart never extends stored expiration or resurrects expired record", async () => {
  const dir = temp(); let j;
  try {
    j = await openActionJournal(config(dir,{ttlMs:100}));
    record(j,"a","s","click"); await j.flush();
    const previous = (await j.read("a","s"))[0];
    assert.ok(previous.expiresAt - previous.at <= 100);
    await j.close(); j = null;
    await sleep(140);
    j = await openActionJournal(config(dir,{ttlMs:100_000}));
    // Startup worker's count is captured before any journal.read; exclusive SQLite
    // locking intentionally prevents a second connection from querying while enabled.
    assert.equal(j.stats().storage.liveRecords,0);
    assert.deepEqual(await j.read("a","s"),[]);
  } finally { await j?.close(); remove(dir); }
});

sqliteTest("tightened TTL and per-owner/session/global quotas enforced globally before first read", async () => {
  const dir = temp(); let j;
  try {
    j = await openActionJournal(config(dir,{ttlMs:60_000,globalLimit:100,perSessionLimit:100}));
    for(const owner of ["A","B","C"]) for(let i=0;i<8;i++) record(j,owner,"same-sid","url");
    await j.flush(); await j.close(); j = null;
    j = await openActionJournal(config(dir,{ttlMs:60_000,globalLimit:5,perSessionLimit:2}));
    assert.equal(j.stats().storage.liveRecords,5);
    assert.equal(j.stats().storage.largestScopeRecords,2);
    await j.close(); j = null;
    await sleep(30);
    j = await openActionJournal(config(dir,{ttlMs:1,globalLimit:100,perSessionLimit:100}));
    assert.equal(j.stats().storage.liveRecords,0);

  } finally { await j?.close(); remove(dir); }
});

sqliteTest("late result cannot recreate expired/evicted attempt; first terminal outcome wins", async () => {
  const dir = temp(); let j;
  try {
    j = await openActionJournal(config(dir,{ttlMs:120,perSessionLimit:1}));
    const bind = j.bind("a","s");
    const finishOld = bind.begin("click");
    const finishNew = bind.begin("url");
    finishNew("unknown"); finishNew("returned");
    await j.flush();
    finishOld("returned");
    const rows = await j.read("a","s");
    assert.deepEqual(rows.map(r=>[r.method,r.outcome]),[["url","unknown"]]);
    const late = j.bind("a","other").begin("click");
    await j.flush(); await sleep(150); late("returned");
    assert.deepEqual(await j.read("a","other"),[]);
  } finally { await j?.close(); remove(dir); }
});

sqliteTest("bounded queue exposes overload drops; no synchronous storage in browser call path", async () => {
  const dir = temp(); let j;
  try {
    j = await openActionJournal(config(dir,{queueLimit:8}));
    const binding = j.bind("a","s");
    for(let i=0;i<300;i++) binding.begin("url")("returned");
    const s = j.stats();
    assert.ok(s.dropped>0);
    assert.ok(s.maxPending<=8);
    await j.flush();
    assert.equal(j.stats().pending,0);
    assert.ok((await j.read("a","s")).length<=8);
  } finally { await j?.close(); remove(dir); }
});

function makeBrowserFixture() {
  const context = new EventEmitter(), page = new EventEmitter();
  Object.assign(page,{url:()=>"https://example.test/url-marker-secret",title:async()=>"title-marker-secret",
    isClosed:()=>false, viewportSize:()=>({width:1280,height:800}), setViewportSize:async()=>{},
    goto:async()=>{throw new Error("private-error-marker");}, locator:()=>{throw new Error("private-error-marker");}});
  context.pages = ()=>[page];
  context.newPage = async()=>page;
  return {context,page};
}

sqliteTest("actual MCP TCP dispatch plus native QuickJS persists method/outcome only, owner's read enforced", {timeout:10_000}, async ()=>{
  const root = temp(), dir=path.join(root,"journal"), filesDir=path.join(root,"files");
  const files = new FileStagingStore({baseDir:filesDir,readFreeMiB:()=>4096});
  const admission = new AdmissionController({filesDir,readMemory:()=>({workingSetBytes:1,limitBytes:1024*1024*1024,workingSetPct:1}),readShmPct:()=>1,readFilesFreeMiB:()=>4096});
  const {context}=makeBrowserFixture();
  const pool = {startVerified:async()=>{}, start:async()=>{},close:async()=>{},stats:()=>({warm:1,active:1,total:1}),acquireContext:async()=>({context,release:async()=>{}})};
  const app=createBrowserServer({admission,files,pool,socketPath:path.join(root,"sock"),actionJournalOptions:config(dir)});
  try {
    await app.initializeReadiness?.(); await app.initializeJournal();
    await new Promise(r=>app.server.listen(0,"127.0.0.1",r));
    const base="http://127.0.0.1:"+app.server.address().port;
    const headers={"Content-Type":"application/json","X-AGBR-Client-Id":"owner-http-marker","X-AGBR-Tunnel-Id":"fixture-tunnel"};
    const rpc = (payload,sid)=>fetch(base+"/mcp",{method:"POST",headers:{...headers,...(sid?{"Mcp-Session-Id":sid}:{})},body:JSON.stringify(payload)});
    const init=await rpc({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"fixture",version:"1"}}});
    assert.equal(init.status,200); const sid=init.headers.get("mcp-session-id"); await init.text();
    await(await rpc({jsonrpc:"2.0",method:"notifications/initialized"},sid)).text();
    const call=async(code,id)=> (await(await rpc({jsonrpc:"2.0",id,method:"tools/call",params:{name:"browser_execute",arguments:{code}}},sid)).json()).result;
    assert.equal(JSON.parse((await call("return await browser.url()",2)).content[0].text).result,"https://example.test/url-marker-secret");
    assert.equal((await call('await browser.click("selector-marker-secret")',3)).isError,true);
    const rows=await app.mcpHost.readActionJournal(sid,"owner-http-marker");
    assert.deepEqual(rows.map(r=>[r.method,r.outcome]),[["url","returned"],["click","error"]]);
    await assert.rejects(app.mcpHost.readActionJournal(sid,"another-owner"),e=>["session_not_found","session_forbidden"].includes(e.code));
    await assert.rejects(app.mcpHost.readActionJournal(sid,""),e=>["session_not_found","session_forbidden"].includes(e.code));
    await app.mcpHost.closeSession(sid);
    await assert.rejects(app.mcpHost.readActionJournal(sid,"owner-http-marker"),e=>e.code==="session_not_found");
    await app.close();
    const bytes=fs.readFileSync(path.join(dir,"actions.sqlite"));
    for (const marker of ["owner-http-marker",sid,"url-marker-secret","title-marker-secret","private-error-marker","selector-marker-secret"]) assert.equal(bytes.includes(Buffer.from(marker)),false,marker);
  } finally { await app.close(); remove(root); }
});

sqliteTest("SDK interruption writes unknown outcome, never claim an actual website result", async()=>{
  const dir=temp(); let j;
  try {
    j=await openActionJournal(config(dir));
    const {context,page}=makeBrowserFixture();
    let entered,finish;
    const reached = new Promise(r=>{entered=r;});
    page.locator=()=>({click:()=>new Promise(r=>{finish=r;entered();})});
    const session={id:"s",context,closed:false,takeover:{active:false}};
    const cm=new CodeModeSession({session,ensureContext:async()=>context,journalBegin:j.bind("owner","s").begin});
    const cancellation=new AbortController();
    const action=cm.dispatch("click",["button"],{signal:cancellation.signal});
    // Use a timeout guard for fixture mistakes instead of leaving tests hanging.
    await Promise.race([reached,sleep(2000).then(()=>{throw new Error("click fixture did not enter");})]);
    cancellation.abort(new Error("interrupted"));
    await assert.rejects(action);
    finish();
    assert.deepEqual((await j.read("owner","s")).map(r=>[r.method,r.outcome]),[["click","unknown"]]);
  } finally { await j?.close(); remove(dir); }
});

sqliteTest("later startup failure releases initialized SQLite worker", {timeout:5000}, async()=>{
  const root=temp(),dir=path.join(root,"journal");
  const files=new FileStagingStore({baseDir:path.join(root,"files"),readFreeMiB:()=>4096});
  const admission=new AdmissionController({filesDir:path.join(root,"files"),readMemory:()=>({workingSetBytes:1,limitBytes:1024*1024*1024,workingSetPct:1}),readShmPct:()=>1,readFilesFreeMiB:()=>4096});
  const pool={start:async()=>{throw new Error("fixture startup failure");},startVerified:async()=>{throw new Error("fixture startup failure");},close:async()=>{},stats:()=>({warm:0,active:0,total:0})};
  const app=createBrowserServer({admission,files,pool,socketPath:path.join(root,"sock"),actionJournalOptions:config(dir)});
  files.sweepOrphans=()=>{throw new Error("fixture startup failure");};
  try {
    await assert.rejects(app.start(),/fixture startup failure/);
    assert.equal(app.mcpHost.actionJournal,null);
  } finally { await app.close(); remove(root); }
});


function footprint(dir) {
  return ["actions.sqlite","actions.sqlite-journal","actions.sqlite-wal","actions.sqlite-shm"]
    .reduce((sum,file)=>{try{const st=fs.statSync(path.join(dir,file));return sum+Math.max(st.size,Number(st.blocks||0)*512);}catch(e){if(e.code==="ENOENT")return sum;throw e;}},0);
}
async function fill(j, count, scope="disk-scope") {
  const binding=j.bind("fixture-owner",scope);
  for(let i=0;i<count;i++){
    binding.begin("url")("returned");
    if((i+1)%100===0)await j.flush();
  }
  await j.flush();
}
async function waitUntil(check, ms=2500) {
  const deadline=Date.now()+ms;
  while(Date.now()<deadline){if(check()) return true;await sleep(50);}
  return Boolean(check());
}

sqliteTest("three fill-expire-idle-reopen cycles reclaim SQLite footprint without a read, full VACUUM or archive",{timeout:30000},async()=>{
  const dir=temp(), opts=config(dir,{ttlMs:2500,sweepMs:100,globalLimit:10000,perSessionLimit:10000,maxDiskBytes:4*1024*1024});
  let j;
  try{
    j=await openActionJournal(opts);
    const initial=footprint(dir), cycles=[];
    for(let i=0;i<3;i++){
      await fill(j,1200);
      const rows=await j.read("fixture-owner","disk-scope",{limit:2000});
      assert.equal(rows.length,1200);assert.equal(j.stats().dropped,0);
      assert.ok(rows.every(r=>r.outcome==="returned"));
      const filled=footprint(dir);
      assert.ok(filled>initial+64*1024,"fixture must actually grow");
      assert.ok(filled<=opts.maxDiskBytes);
      assert.ok(j.stats().storage.pageCount<=j.stats().storage.maxPageCount);
      assert.equal(j.stats().storage.autoVacuum,2);
      assert.equal(j.stats().storage.journalMode,"delete");
      const threshold=Math.max(initial+64*1024,Math.floor(filled/2));
      // No journal.read: rely solely on the idle worker timer to expire/compact.
      assert.equal(await waitUntil(()=>j.stats().storage.liveRecords===0&&footprint(dir)<=threshold,5000),true);
      const idle=footprint(dir);
      await j.close();j=null;
      j=await openActionJournal({...opts,ttlMs:i===2?60_000:opts.ttlMs});
      assert.equal(j.stats().storage.liveRecords,0,"restart/TTL widening must not resurrect");
      const reopened=footprint(dir);
      assert.ok(reopened<=threshold);
      cycles.push({filled,idle,reopened,cap:j.stats().storage.mainBudgetBytes});
    }
    assert.ok(fs.readdirSync(dir).every(name=>["actions.sqlite","actions.sqlite-journal","actions.sqlite-wal","actions.sqlite-shm"].includes(name)));
    console.log("journal fill-expire footprint",JSON.stringify({initial,cycles}));
  }finally{await j?.close();remove(dir);}
});

sqliteTest("1 MiB budget under 3000 actions evicts oldest/limits pages and survives same-budget restart",{timeout:20000},async()=>{
  const dir=temp(),opts=config(dir,{ttlMs:60000,globalLimit:10000,perSessionLimit:10000,maxDiskBytes:1024*1024});
  let j;
  try{
    j=await openActionJournal(opts);
    const binding=j.bind("fixture-owner","pressure");
    let peak=0;
    for(let i=0;i<3000;i++){
      binding.begin("url")("returned");
      if((i+1)%100===0){
        await j.flush();
        peak=Math.max(peak,footprint(dir));
        const storage=j.stats().storage;
        assert.ok(storage.pageCount<=Math.floor(opts.maxDiskBytes/(3*storage.pageSize)));
        assert.ok(storage.totalBytes<=opts.maxDiskBytes);
        assert.ok(footprint(dir)<=opts.maxDiskBytes);
      }
    }
    const rows=await j.read("fixture-owner","pressure",{limit:10000});
    const storage=j.stats().storage;
    assert.ok(rows.length>0&&rows.length<3000);
    assert.ok(rows.every(r=>r.method==="url"&&r.outcome==="returned"));
    assert.ok(storage.evictedForDisk>0||j.stats().diskDropped>0);
    assert.equal(j.stats().failed,false);
    await j.close();j=null;
    j=await openActionJournal(opts);
    assert.equal(j.stats().storage.liveRecords,rows.length);
    assert.deepEqual(await j.read("fixture-owner","pressure",{limit:10000}),rows);
    console.log("journal byte pressure",JSON.stringify({peak,records:rows.length,evicted:storage.evictedForDisk,
      cap:storage.mainBudgetBytes,stats:j.stats()}));
  }finally{await j?.close();remove(dir);}
});

sqliteTest("exclusive SQLite owner prevents another writer; crash recovery handles rollback sidecar without manual removal",{timeout:15000},async()=>{
  const dir=temp(),opts=config(dir,{ttlMs:30_000,globalLimit:10000,perSessionLimit:10000,maxDiskBytes:4*1024*1024});
  let j, child;
  try{
    j=await openActionJournal(opts);
    await fill(j,500);
    await assert.rejects(openActionJournal(opts),/locked|busy/i);
    await j.close(); j=null;
    // A local process updates metadata in an uncommitted transaction and is killed;
    // this is a real SQLite recovery fixture using generated rows, not a production DB.
    const file=path.join(dir,"actions.sqlite");
    child=spawn(process.execPath,["--input-type=module","-e",
      'import {DatabaseSync} from "node:sqlite";const db=new DatabaseSync(process.argv[1]);db.exec("PRAGMA journal_mode=DELETE; PRAGMA cache_size=8; BEGIN IMMEDIATE; UPDATE actions SET method=\'uncommitted\';");console.log("ready");setInterval(()=>{},1000);',file],{stdio:["ignore","pipe","pipe"]});
    await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new Error("crash fixture did not reach transaction")),3000);
      child.stdout.on("data",b=>{if(b.includes(Buffer.from("ready"))){clearTimeout(timer);resolve();}});
      child.on("error",e=>{clearTimeout(timer);reject(e);});
      child.on("exit",code=>{clearTimeout(timer);reject(new Error("crash fixture exited "+code));});
    });
    assert.ok(fs.statSync(file+"-journal").size>0);
    const exited=new Promise(r=>child.once("exit",r));
    child.kill("SIGKILL");await exited;child=null;
    j=await openActionJournal(opts);
    const rows=await j.read("fixture-owner","disk-scope",{limit:1000});
    assert.equal(rows.length,500);
    assert.ok(rows.every(r=>r.method==="url"&&r.outcome==="returned"));
    assert.ok(j.stats().storage.totalBytes<=opts.maxDiskBytes);
    assert.ok(j.stats().storage.rollbackBytes<=4096);
  }finally{child?.kill("SIGKILL");await j?.close();remove(dir);}
});

sqliteTest("older NONE schema reuses bounded freelist and refuses tighter byte cap it cannot physically enforce",{timeout:10000},async()=>{
  const dir=temp(), file=path.join(dir,"actions.sqlite");
  let j;
  try{
    fs.closeSync(fs.openSync(file,"wx",0o600));
    const db=new DatabaseSync(file);
    db.exec(`
      PRAGMA auto_vacuum=NONE;
      CREATE TABLE actions(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,
      owner_hash TEXT NOT NULL,scope_hash TEXT NOT NULL,method TEXT NOT NULL,
      outcome TEXT NOT NULL CHECK(outcome IN ('attempted','returned','error','unknown','observed')),
      created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL);
      CREATE INDEX actions_scope ON actions(owner_hash,scope_hash,seq);
      CREATE INDEX actions_expiry ON actions(expires_at);
      CREATE TABLE journal_meta(id INTEGER PRIMARY KEY CHECK(id=1),wall_time INTEGER NOT NULL);
      INSERT INTO journal_meta VALUES(1,0);
      PRAGMA user_version=1;
      BEGIN IMMEDIATE;
    `);
    const createdAt=Date.now()-500;
    const insert=db.prepare("INSERT INTO actions(event_id,owner_hash,scope_hash,method,outcome,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?)");
    for(let i=0;i<1400;i++)insert.run("old-event-"+i,"a".repeat(64),"b".repeat(64),"url","returned",createdAt,createdAt,createdAt+60000);
    db.exec("COMMIT");db.close();
    const before=footprint(dir);
    assert.ok(before>1024*1024/3);
    // Tightening TTL authorizes logical expiry, but SQLite NONE cannot be physically
    // shrunk without a full rebuild. Do not pretend that max_page_count was set.
    await assert.rejects(openActionJournal(config(dir,{ttlMs:1,maxDiskBytes:1024*1024,globalLimit:10000,perSessionLimit:10000})),/exceeds configured main DB budget/i);
    assert.ok(footprint(dir)>1024*1024/3);
    j=await openActionJournal(config(dir,{ttlMs:60000,maxDiskBytes:4*1024*1024,globalLimit:10000,perSessionLimit:10000}));
    assert.equal(j.stats().storage.autoVacuum,0);
    assert.equal(j.stats().storage.liveRecords,0);
    const emptyHighWater=footprint(dir);
    await fill(j,1200);
    assert.ok(footprint(dir)<=emptyHighWater+128*1024);
    assert.ok(j.stats().storage.pageCount<=j.stats().storage.maxPageCount);
  }finally{await j?.close();remove(dir);}
});
