// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AdmissionController } from "../src/admission.mjs";
import { sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { McpHost } from "../src/mcp-host.mjs";

async function fixture(t,opts){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"agbr-init-"));
 const files=new FileStagingStore({baseDir:root,readFreeMiB:()=>4096});
 const admission=new AdmissionController({filesDir:root,readMemory:()=>({workingSetBytes:100*1024*1024,limitBytes:2048*1024*1024,workingSetPct:5}),readShmPct:()=>5,readFilesFreeMiB:()=>4096});
 const host=new McpHost({admission,files,toolMode:"classic",pool:{},...opts});
 const srv=http.createServer((req,res)=>host.handleMcpPost(req,res).catch(e=>sendStructuredError(res,e)));
 await new Promise(r=>srv.listen(0,"127.0.0.1",r));
 t.after(async()=>{await host.close();await new Promise(r=>srv.close(r));admission.close();fs.rmSync(root,{recursive:true,force:true});});
 const request=async(query="",modes="classic",sid)=>{
 const r=await fetch("http://127.0.0.1:"+srv.address().port+"/mcp"+query,{method:"POST",headers:{"Content-Type":"application/json","X-AGBR-Client-Id":"c","X-AGBR-Tunnel-Id":"t","X-AGBR-Has-Local-Ports":"1","X-AGBR-Allowed-Modes":modes,...(sid?{"Mcp-Session-Id":sid}:{})},body:JSON.stringify({jsonrpc:"2.0",id:1,method:sid?"tools/list":"initialize",params:{}})});
 await r.arrayBuffer();return {status:r.status,sid:r.headers.get("mcp-session-id")};};
 const clean=()=>{assert.equal(host.sessions.size,0);assert.equal(host.initializingSessions.size,0);assert.equal(host.initializingTunnels.size,0);assert.equal(host.tunnelLocalPorts.size,0);assert.equal(files.sessionUsage.size,0);assert.equal(files.stagedUploads.size,0);assert.deepEqual(fs.readdirSync(root),[]);assert.equal(admission.snapshot().activeSessions,0);};
 return {host,request,clean,files};
}
function transport(sid){return {close:async()=>{},handleRequest:async(_q,r)=>{r.setHeader("Mcp-Session-Id",sid);r.end("{}");}};}
test("scope enforced against effective default and stored session mode",async t=>{
 let alloc=0;const fx=await fixture(t,{createTransport:sid=>{alloc++;return transport(sid)},createConnection:async()=>({connect:async()=>{},close:async()=>{}})});
 for(const [q,m,status] of [["","code",403],["?mode=classic","code",403],["?mode=invalid","classic",400],["","none",403]]){
 assert.equal((await fx.request(q,m)).status,status);assert.equal(alloc,0);fx.clean();
 }
 const ok=await fx.request();assert.equal(ok.status,200);assert.equal(fx.host.sessions.get(ok.sid).toolMode,"classic");
 assert.equal((await fx.request("?mode=code","code",ok.sid)).status,403);
});
test("partial init cleans staging, resources and cancelled connection",async t=>{
 let phase="transport",tc=0,sc=0;const entered=Promise.withResolvers(),gate=Promise.withResolvers();
 const fx=await fixture(t,{createTransport:sid=>{if(phase==="transport")throw Error("fixture transport failure");return {...transport(sid),close:async()=>{tc++;}};},
 createConnection:async()=>{if(phase==="connection")throw Error("fixture connection failure");return{close:async()=>{sc++;},connect:async()=>{if(phase==="connect")throw Error("fixture connect failure");if(phase==="cancel"){entered.resolve();await gate.promise;}}};}});
 try{
 for(const stage of ["transport","connection","connect"]){phase=stage;assert.equal((await fx.request()).status,500);fx.clean();}
 assert.equal(tc,2);assert.equal(sc,1);phase="cancel";const p=fx.request();await entered.promise;const close=fx.host.closeTunnelSessions("t");gate.resolve();await close;assert.equal((await p).status,503);fx.clean();assert.equal(tc,3);assert.equal(sc,2);
 phase="ok";assert.equal((await fx.request()).status,200);
 }finally{gate.resolve();}
});
test("failed init releases acquired context and admission slot",async t=>{
 let acquired=0,released=0;const fx=await fixture(t,{pool:{acquireContext:async()=>{acquired++;return {context:{pages:()=>[]},release:async()=>{released++;}};}},createTransport:transport,createConnection:async(_cfg,get)=>{await get();throw Error("fixture after acquire");}});
 assert.equal((await fx.request()).status,500);assert.equal(acquired,1);assert.equal(released,1);fx.clean();
});
