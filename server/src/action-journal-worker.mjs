// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import { parentPort, workerData } from "node:worker_threads";

const { filename, ttlMs, globalLimit, perSessionLimit, sweepMs, methods, maxDiskBytes } = workerData;
const allowedMethods = new Set(methods);
const finishOutcomes = new Set(["returned","error","unknown"]);
let db, timer, nowWatermark = 0;
let pageSize, pageLimit, autoVacuum, lastBatchAt = -Infinity;
let evictedForDisk = 0, reclaimedPages = 0, diskPressure = false, liveRecords = 0, largestScopeRecords = 0;
const transact = fn => {
  db.exec("BEGIN IMMEDIATE");
  try {
    const out = fn();
    db.exec("COMMIT");
    return out;
  } catch (error) {
    // SQLITE_FULL can already have rolled back the transaction.
    try { db.exec("ROLLBACK"); } catch {}
    throw error;
  }
};
function pragma(name) { return Number(db.prepare("PRAGMA " + name).get()[name]); }
function now() {
  const value = Math.max(Date.now(), nowWatermark);
  db.prepare("UPDATE journal_meta SET wall_time = ? WHERE id = 1 AND wall_time < ?").run(value,value);
  nowWatermark = value;
  return value;
}
function expire(at) { db.prepare("DELETE FROM actions WHERE expires_at <= ?").run(at); }
function pruneScope(ownerHash, scopeHash) {
  db.prepare("DELETE FROM actions WHERE owner_hash=? AND scope_hash=? AND seq IN (SELECT seq FROM actions WHERE owner_hash=? AND scope_hash=? ORDER BY seq DESC LIMIT -1 OFFSET ?)").run(ownerHash,scopeHash,ownerHash,scopeHash,perSessionLimit);
}
function pruneGlobal() {
  db.prepare("DELETE FROM actions WHERE seq IN (SELECT seq FROM actions ORDER BY seq DESC LIMIT -1 OFFSET ?)").run(globalLimit);
}
function pruneAllScopes() {
  db.prepare("DELETE FROM actions WHERE seq IN (SELECT seq FROM (SELECT seq, ROW_NUMBER() OVER (PARTITION BY owner_hash, scope_hash ORDER BY seq DESC) n FROM actions) WHERE n>?)").run(perSessionLimit);
}
function deleteOldest(count) {
  return Number(db.prepare("DELETE FROM actions WHERE seq IN (SELECT seq FROM actions ORDER BY seq LIMIT ?)").run(count).changes);
}
function fileBytes(file) {
  try {
    const st=fs.statSync(file);
    // Use the larger of logical length and allocated blocks where available.
    return Math.max(st.size,Number(st.blocks||0)*512);
  } catch(err) { if(err.code==="ENOENT")return 0;throw err; }
}
function footprint() {
  const dbBytes=fileBytes(filename);
  const walBytes=fileBytes(filename+"-wal");
  const shmBytes=fileBytes(filename+"-shm");
  const rollbackBytes=fileBytes(filename+"-journal");
  return {dbBytes,walBytes,shmBytes,rollbackBytes,sidecarBytes:walBytes+shmBytes+rollbackBytes,
    totalBytes:dbBytes+walBytes+shmBytes+rollbackBytes};
}
function storageSnapshot(count = false) {
  if(count) {
    liveRecords=Number(db.prepare("SELECT count(*) n FROM actions").get().n);
    largestScopeRecords=Number(db.prepare("SELECT COALESCE(MAX(n),0) largest FROM (SELECT count(*) n FROM actions GROUP BY owner_hash,scope_hash)").get().largest);
  }
  return {...footprint(), maxDiskBytes, pageSize, pageCount:pragma("page_count"),
    freePages:pragma("freelist_count"), maxPageCount:pageLimit, mainBudgetBytes:pageSize*pageLimit,
    autoVacuum, secureDelete:true, journalMode:"delete", journalSizeLimit:0, diskPressure,
    liveRecords, largestScopeRecords, evictedForDisk, reclaimedPages};
}
function isDiskFull(error) {
  return error?.errcode === 13 || error?.code === "SQLITE_FULL" || /database or disk is full/i.test(String(error?.message||""));
}
function reclaim(maxPages=64, force=false) {
  if(autoVacuum!==2)return;
  const total=pragma("page_count"),free=pragma("freelist_count");
  if(!free||(!force&&(free<8||free/total<0.25)))return;
  // Incremental auto-vacuum uses SQLite's own pointer maps and only a bounded number
  // of pages per idle maintenance. No VACUUM, no compression, no sidecar unlink.
  db.exec("PRAGMA incremental_vacuum("+Math.min(free,maxPages)+")");
  reclaimedPages+=Math.max(0,total-pragma("page_count"));
}
function maintain(force=false) {
  transact(()=>expire(now()));
  if(force||performance.now()-lastBatchAt>=Math.min(sweepMs,500)) reclaim(force?128:64);
  diskPressure=footprint().totalBytes>maxDiskBytes;
}
function reserveForBatch(inserts) {
  if(!inserts)return 0;
  const reserve=Math.min(24,Math.max(4,Math.ceil(pageLimit/8)));
  const used=pragma("page_count")-pragma("freelist_count");
  if(used+reserve<pageLimit)return 0;
  // Older metadata may be evicted early under an explicit byte budget.
  return deleteOldest(Math.min(512,Math.max(64,inserts*4)));
}
try {
  const { DatabaseSync } = await import("node:sqlite");
  db = new DatabaseSync(filename);
  // Single SQLite writer; OS releases locks after crashes, SQLite itself recovers hot journals.
  // Never unlink journals to reclaim space. The private directory must be dedicated to this service.
  db.exec("PRAGMA busy_timeout=1000; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON; PRAGMA journal_size_limit=0;");
  const journalMode=db.prepare("PRAGMA journal_mode=DELETE").get().journal_mode;
  if(journalMode!=="delete"||pragma("secure_delete")!==1||
     pragma("journal_size_limit")!==0||
     db.prepare("PRAGMA locking_mode").get().locking_mode!=="exclusive") {
    throw new Error("Action journal SQLite durability/storage settings unavailable");
  }
  pageSize=pragma("page_size");
  // Keep ~2/3 of the byte budget for rollback journal pages/headers and allocation overhead.
  // max_page_count bounds the main database; settled DB + all managed sidecars are separately measured.
  pageLimit=Math.floor(maxDiskBytes/(3*pageSize));
  if(!Number.isSafeInteger(pageLimit)||pageLimit<16)throw new Error("Action journal disk budget too small for SQLite page size");
  const version = pragma("user_version");
  if (version === 0) {
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all();
    if (tables.length) throw new Error("Unversioned action journal: archive or remove it offline explicitly");
    // Must be set before any table is created. Existing NONE DBs reuse their freelist;
    // conversion requires separate administrator maintenance, not automatic full VACUUM.
    db.exec("PRAGMA auto_vacuum=INCREMENTAL");
    transact(() => {
      db.exec(`
        CREATE TABLE actions (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          event_id TEXT UNIQUE NOT NULL,
          owner_hash TEXT NOT NULL, scope_hash TEXT NOT NULL,
          method TEXT NOT NULL,
          outcome TEXT NOT NULL CHECK(outcome IN ('attempted','returned','error','unknown','observed')),
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
        );
        CREATE INDEX actions_scope ON actions(owner_hash,scope_hash,seq);
        CREATE INDEX actions_expiry ON actions(expires_at);
        CREATE TABLE journal_meta (id INTEGER PRIMARY KEY CHECK(id=1),wall_time INTEGER NOT NULL);
        INSERT INTO journal_meta VALUES (1,0);
        PRAGMA user_version=1;
      `);
    });
  } else if (version !== 1) {
    throw new Error("Unsupported action journal schema version");
  }
  autoVacuum=pragma("auto_vacuum");
  nowWatermark = Number(db.prepare("SELECT wall_time FROM journal_meta WHERE id=1").get().wall_time);
  // Apply tighter logical retention to all old scopes before first read; never extend expiry.
  transact(() => {
    const at = now();
    db.prepare("UPDATE actions SET expires_at=MIN(expires_at, created_at+?)").run(ttlMs);
    expire(at); pruneAllScopes(); pruneGlobal();
  });
  // SQLite cannot set max_page_count below the current DB size. Reclaim already-free
  // pages on startup (bounded, no full rebuild), or fail explicitly rather than ignore a smaller cap.
  for(let tries=0;tries<64&&pragma("page_count")>pageLimit&&autoVacuum===2&&pragma("freelist_count")>0;tries++){
    const previous=pragma("page_count");
    reclaim(128,true);
    if(pragma("page_count")>=previous)break;
  }
  if(pragma("page_count")>pageLimit)throw new Error("Existing action journal exceeds configured main DB budget; compact offline or choose a larger budget");
  const actualMax=Number(db.prepare("PRAGMA max_page_count="+pageLimit).get().max_page_count);
  if(actualMax!==pageLimit||footprint().totalBytes>maxDiskBytes)throw new Error("Action journal disk budget could not be enforced");
  const insert = db.prepare("INSERT INTO actions(event_id,owner_hash,scope_hash,method,outcome,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?)");
  const finish = db.prepare("UPDATE actions SET outcome=?,updated_at=? WHERE event_id=? AND owner_hash=? AND scope_hash=? AND outcome='attempted' AND expires_at>?");
  const read = db.prepare("SELECT seq,method,outcome,created_at AS at,updated_at AS updatedAt,expires_at AS expiresAt FROM actions WHERE owner_hash=? AND scope_hash=? ORDER BY seq DESC LIMIT ?");
  const applyBatch=batch=>{
    const removed=transact(()=>{
      const at=now();expire(at);
      const evicted=reserveForBatch(batch.filter(ev=>ev.kind==="insert").length);
      const scopes=new Map();
      for(const ev of batch){
        if(ev.kind==="insert"){
          const createdAt=Math.min(ev.at,at),expiresAt=createdAt+ttlMs;
          if(expiresAt<=at||!allowedMethods.has(ev.method)||!["attempted","observed"].includes(ev.outcome))continue;
          insert.run(ev.eventId,ev.ownerHash,ev.scopeHash,ev.method,ev.outcome,createdAt,createdAt,expiresAt);
          scopes.set(ev.scopeHash,ev.ownerHash);
        }else if(ev.kind==="finish"&&finishOutcomes.has(ev.outcome)){
          finish.run(ev.outcome,Math.min(ev.at,at),ev.eventId,ev.ownerHash,ev.scopeHash,at);
        }
      }
      for(const [scope,owner] of scopes)pruneScope(owner,scope);
      if(scopes.size)pruneGlobal();
      return evicted;
    });
    evictedForDisk+=removed;
    diskPressure=footprint().totalBytes>maxDiskBytes;
  };
  function processBatch(batch){
    lastBatchAt=performance.now();
    if(footprint().totalBytes>maxDiskBytes){diskPressure=true;return {diskDropped:batch.length};}
    try {
      applyBatch(batch);
      return {diskDropped:0};
    }catch(error){
      if(!isDiskFull(error))throw error;
      // A FULL insert can roll back the expiry cleanup too. Commit retention cleanup
      // separately, free a bounded oldest chunk, and retry once. If still full, drop
      // only journal messages and retain the browser's non-blocking behavior.
      try{
        evictedForDisk+=transact(()=>{expire(now());return deleteOldest(256);});
        applyBatch(batch);
        return {diskDropped:0};
      }catch(retryError){
        if(!isDiskFull(retryError))throw retryError;
        diskPressure=true;
        return {diskDropped:batch.length};
      }
    }
  }
  parentPort.on("message", msg => {
    try {
      let result = null, storage;
      if (msg.type === "batch") {
        result=processBatch(msg.batch);
        storage=storageSnapshot();
      } else if (msg.type === "read") {
        result = transact(() => {
          expire(now());
          return read.all(msg.ownerHash,msg.scopeHash,msg.limit).reverse();
        });
        storage=storageSnapshot(true);
      } else if (msg.type === "close") {
        clearInterval(timer);
        try { maintain(true); storage=storageSnapshot(true); } catch(err) { if(!isDiskFull(err))throw err; }
        finally { db.close(); }
      } else throw new Error("Unknown journal command");
      parentPort.postMessage({ id: msg.id, result, storage });
      if (msg.type === "close") parentPort.close();
    } catch (error) {
      parentPort.postMessage({ id: msg.id, error: String(error.code || "storage_error") });
    }
  });
  timer = setInterval(() => {
    try {
      maintain();
      parentPort.postMessage({type:"storage",storage:storageSnapshot(true)});
    } catch (error) {
      if(isDiskFull(error)){diskPressure=true;parentPort.postMessage({type:"storage",storage:storageSnapshot()});}
      else {parentPort.postMessage({type:"fatal",message:"expiry/reclaim sweeper failed"});clearInterval(timer);}
    }
  }, sweepMs);
  timer.unref?.();
  parentPort.postMessage({ type: "ready", storage:storageSnapshot(true) });
} catch (error) {
  try { db?.close(); } catch {}
  parentPort.postMessage({ type: "fatal", message: error.message });
  parentPort.close();
}
