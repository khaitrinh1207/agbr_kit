#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { createFixtureOracle } from "./oracle.mjs";
import { runTimingDelta, verifyHold, latencyStats, sampleComplete } from "./measurement.mjs";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extractSnapshotRef, spawnMCPClient } from "../e2e/mcp-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const opts = {
    concurrency: 8,
    total: 200,
    mode: "code",
    bin: path.join(REPO_ROOT, "bin", "agbr"),
    profile: "local",
    profilesFile: process.env.AGBR_PROFILES_FILE || "",
    healthUrl: "http://127.0.0.1:9300/health",
    fixtureHost: process.env.AGBR_BENCH_FIXTURE_HOST || "172.18.0.1",
    fixturePort: 0,
    containerName: "agbr-browser",
    strict: true,
    diagnostics:false,
    holdContextsMs:0,
    requireExecuting:false,
  };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    const next = () => argv[++i];
    if (k === "--concurrency") opts.concurrency = Number(next());
    else if (k === "--total") opts.total = Number(next());
    else if (k === "--mode") opts.mode = next();
    else if (k === "--bin") opts.bin = next();
    else if (k === "--profile") opts.profile = next();
    else if (k === "--profiles-file") opts.profilesFile = next();
    else if (k === "--health-url") opts.healthUrl = next();
    else if (k === "--fixture-host") opts.fixtureHost = next();
    else if (k === "--fixture-port") opts.fixturePort = Number(next());
    else if (k === "--container") opts.containerName = next();
    else if(k==="--diagnostics")opts.diagnostics=true;
    else if(k==="--hold-contexts-ms")opts.holdContextsMs=Number(next());
    else if(k==="--require-executing")opts.requireExecuting=true;
    else if (k === "--no-strict") opts.strict = false;
  }
  if (![opts.concurrency, opts.total].every(n => Number.isSafeInteger(n) && n > 0))
    throw new Error("--concurrency and --total must be positive integers");
  if(!Number.isSafeInteger(opts.holdContextsMs)||opts.holdContextsMs<0||opts.holdContextsMs>10000)throw Error("hold must be 0..10000ms");
  if(opts.holdContextsMs&&(opts.concurrency!==opts.total||opts.mode!=="code"||opts.holdContextsMs<1000||!opts.diagnostics))throw Error("hold requires equal total/concurrency, code diagnostics and >=1000ms");
  if(opts.requireExecuting&&(!opts.diagnostics||opts.mode!=="code"||opts.holdContextsMs))throw Error("require-executing requires a separate code diagnostic non-hold run");
  return opts;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function startFixtureServer(port,hold) {
  const html=fs.readFileSync(path.join(__dirname,"fixture.html"),"utf8");
  const oracle=createFixtureOracle(html,{hold});
  const server=http.createServer(oracle.handle);
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "0.0.0.0", () => {
      const addr = server.address();
      resolve({server,oracle,port:addr.port});
    });
  });
}

async function runOneSession(opts, fixtureUrl, toolLatencies, schemaStats,oracle,scenario,barrier,phases) {
  const initStart=phases?performance.now():0;
  const client = spawnMCPClient({
    binPath: opts.bin,
    profile: opts.profile,
    profilesFile: opts.profilesFile,
    mode: opts.mode,
    clientName: "agbr-bench",
    defaultTimeoutMs: 45_000,
  });

  async function timedTool(name, toolArgs) {
    const startedAt = performance.now();
    const resp = await client.callTool(name, toolArgs);
    const dt = performance.now() - startedAt;
    if (resp.error) {
      throw new Error(`tool ${name} RPC error: ${JSON.stringify(resp.error)}`);
    }
    if (resp.result?.isError) {
      throw new Error(`tool ${name} returned isError: ${JSON.stringify(resp.result.content)}`);
    }
    toolLatencies.push(dt);
    return resp;
  }

  try {
    await client.init();
    if(phases)phases.clientInit.push(performance.now()-initStart);

    if (!schemaStats.recorded) {
      schemaStats.recorded = true;
      const listResp = await client.request("tools/list", {});
      const tools = listResp.result?.tools || [];
      const bytes = Buffer.byteLength(JSON.stringify(tools), "utf8");
      schemaStats.toolCount = tools.length;
      schemaStats.schemaBytes = bytes;
      schemaStats.estimatedTokens = Math.ceil(bytes / 4);
    }

    if (opts.mode === "code") {
      await timedTool("browser_execute", {
        code: `
          await browser.goto(${JSON.stringify(fixtureUrl)});
          const snap = await browser.snapshot({ maxChars: 4000 });
          if (Number(await browser.text("#click-count")) < 1) {
            await browser.click("#action-btn");
          }
          const count = await browser.text("#click-count");
          const cards = await browser.count(".card");
          if (String(count).trim() !== "1" || cards !== 300) throw new Error("fixture oracle: expected 1 click and 300 cards");
          return { count, cards, snapLen: snap.length };
        `,
      });
    } else {
      await timedTool("browser_navigate", { url: fixtureUrl });
      const snap = await timedTool("browser_snapshot", {});
      const btnRef = extractSnapshotRef(snap, "Run Action");
      if (btnRef) {
        await timedTool("browser_click", { target: btnRef });
      }
      await timedTool("browser_run_code_unsafe", {
        code: `async (page) => {
          if (Number(await page.locator('#click-count').textContent()) < 1) {
            await page.click('#action-btn');
          }
          const count = await page.locator('#click-count').textContent();
          const cards = await page.locator('.card').count();
          if (String(count).trim() !== "1" || cards !== 300) throw new Error("fixture oracle: expected 1 click and 300 cards");
          return { count, cards };
        }`,
      });
    }
    await oracle.verified(scenario);
    if(barrier)await barrier.wait();
  } catch(err){
    barrier?.abort();throw err;
  } finally {
    const closeAt=phases?performance.now():0;
    await client.closeGraceful(5000);
    if(phases)phases.clientClose.push(performance.now()-closeAt);
  }
}

async function fetchHealth(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(2000) });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function inspectContainerArtifacts(containerName) {
  const result = { oomKilled: null, leakedFilesDirs: null, leakedShmSegments: null };
  try {
    const oom = execFileSync("docker", ["inspect", "--format", "{{.State.OOMKilled}}", containerName], {
      encoding: "utf8",
    }).trim();
    if (oom === "true" || oom === "false") result.oomKilled = oom === "true";
  } catch {
    /* ignore if container not local */
  }
  try {
    const out = execFileSync(
      "docker",
      [
        "exec",
        containerName,
        "node",
        "-e",
        `const fs=require('node:fs');
         const files=fs.existsSync('/run/agbr-files')?fs.readdirSync('/run/agbr-files'):[];
         const shm=fs.existsSync('/dev/shm')?fs.readdirSync('/dev/shm').filter(n=>n.startsWith('.org.chromium.Chromium.')):[];
         console.log(JSON.stringify({filesCount:files.length,shmCount:shm.length}));`,
      ],
      { encoding: "utf8" }
    ).trim();
    const parsed = JSON.parse(out);
    result.leakedFilesDirs = parsed.filesCount;
    result.leakedShmSegments = parsed.shmCount;
  } catch {
    /* ignore */
  }
  return result;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const preHealth=await fetchHealth(opts.healthUrl);
  if(!sampleComplete(preHealth)){
    console.log(JSON.stringify({started:false,completed:0,failed:0,totalRequested:opts.total,measurement:{
      status:"INCONCLUSIVE",failures:[],inconclusive:["preflight: renderer readiness or required telemetry unavailable"]
    }},null,2));if(opts.strict)process.exitCode=1;return;
  }
  const {server,port,oracle}=await startFixtureServer(opts.fixturePort,Boolean(opts.holdContextsMs));
  const fixtureBase=`http://${opts.fixtureHost}:${port}/case/`;

  let nextSessionIdx = 0;
  let completed = 0;
  let failed = 0;
  const errors = [];
  const toolLatencies=[],sessionLatencies=[];
  const schemaStats = { recorded: false, toolCount: 0, schemaBytes: 0, estimatedTokens: 0 };

  const phases=opts.diagnostics?{clientInit:[],clientClose:[]}:null;
  const holdWindow={start:null,end:null,continuity:false,samples:[]};
  let barrier=null;
  if(opts.holdContextsMs){
    let arrived=0,resolve,reject,timer;
    const gate=new Promise((y,n)=>{resolve=y;reject=n;});gate.catch(()=>{});
    timer=setTimeout(()=>reject(Error("context barrier timed out")),60000);
    barrier={wait(){
      if(++arrived===opts.concurrency){
        clearTimeout(timer);holdWindow.start=performance.now();
        const atStart=oracle.size()===opts.concurrency&&oracle.live();
        timer=setTimeout(()=>{holdWindow.end=performance.now();holdWindow.continuity=atStart&&oracle.live();resolve();},opts.holdContextsMs+1);
      }
      return gate;
    },abort(){clearTimeout(timer);reject(Error("context barrier peer failed"));}};
    gate.finally(()=>clearTimeout(timer)).catch(()=>{});
  }
  const telemetry = {
    peakActiveSessions: 0,
    peakQueuedSessions: 0,
    peakMemoryPct: 0,
    peakShmPct: 0,
    samples: 0,
    incompleteSamples: 0,
    ...(phases?{peakCodeModeBusy:0,peakCodeModeQueued:0,incompleteCodeModeSamples:0}:{}),
  };

  let pollInFlight;
  let running = true;
  async function sample() {
    const begin=performance.now();
    const h = await fetchHealth(opts.healthUrl);
    if (!running) return;
    const sameEpoch=!phases||Boolean(preHealth.codeMode?.diagnosticEpoch&&h?.codeMode?.diagnosticEpoch===preHealth.codeMode.diagnosticEpoch);
    if(barrier&&holdWindow.start!==null&&holdWindow.end===null)
      holdWindow.samples.push({begin,at:performance.now(),valid:sampleComplete(h)&&sameEpoch,ready:h?.codeMode?.readyContexts??null});
    if (!sampleComplete(h)) { telemetry.incompleteSamples++; return; }
    telemetry.samples += 1;
    if(phases){
      const c=h.codeMode;
      if(!sameEpoch||!c||![c.total,c.idle,c.queued].every(x=>Number.isSafeInteger(x)&&x>=0)||c.idle>c.total)telemetry.incompleteCodeModeSamples++;
      else{telemetry.peakCodeModeBusy=Math.max(telemetry.peakCodeModeBusy,c.total-c.idle);telemetry.peakCodeModeQueued=Math.max(telemetry.peakCodeModeQueued,c.queued);}
    }
    telemetry.peakActiveSessions = Math.max(telemetry.peakActiveSessions, Number(h.sessions?.active || 0));
    telemetry.peakQueuedSessions = Math.max(telemetry.peakQueuedSessions, Number(h.sessions?.queued || 0));
    telemetry.peakMemoryPct = Math.max(telemetry.peakMemoryPct, Number(h.memoryWorkingSetPct || 0));
    telemetry.peakShmPct = Math.max(telemetry.peakShmPct, Number(h.shmPct || 0));
  }
  function poll() {
    if (!pollInFlight) pollInFlight = sample().finally(() => { pollInFlight = undefined; });
  }
  const pollTimer = setInterval(poll, 150);
  poll();

  const tStart = performance.now();
  const workers = Array.from({ length: opts.concurrency }, async () => {
    while (true) {
      const idx = nextSessionIdx++;
      if (idx >= opts.total) return;
      try {
        const scenario=oracle.make(), start=performance.now();
        await runOneSession(opts,fixtureBase+scenario.token,toolLatencies,schemaStats,oracle,scenario,barrier,phases);
        sessionLatencies.push(performance.now()-start);
        completed += 1;
      } catch (err) {
        failed += 1;
        if (errors.length < 10) errors.push(`session#${idx}: ${err.message}`);
      }
    }
  });

  await Promise.all(workers);
  const totalSec = (performance.now() - tStart) / 1000;
  running = false;
  clearInterval(pollTimer);
  await pollInFlight;
  server.closeAllConnections?.();server.close();

  // Wait briefly for final DELETE /mcp cleanup on agbr-browser before auditing leaks.
  await new Promise((r) => setTimeout(r, 1500));
  const sorted = [...toolLatencies].sort((a, b) => a - b);
  const containerAudit = inspectContainerArtifacts(opts.containerName);

  const postHealth=phases?await fetchHealth(opts.healthUrl):null;
  const timingDelta=phases&&sampleComplete(postHealth)?runTimingDelta(preHealth.codeMode,postHealth.codeMode,completed,opts.mode):null;
  const holdVerified=barrier?verifyHold({...holdWindow,count:opts.concurrency,holdMs:opts.holdContextsMs}):null;
  const summary = {
    mode: opts.mode,
    concurrency: opts.concurrency,
    totalRequested: opts.total,
    completed,
    failed,
    durationSec: Number(totalSec.toFixed(2)),
    sessionsPerMin: Number(((completed / Math.max(0.01, totalSec)) * 60).toFixed(1)),
    schemaMetrics: {
      toolCount: schemaStats.toolCount,
      schemaBytes: schemaStats.schemaBytes,
      estimatedTokens: schemaStats.estimatedTokens,
    },
    sessionLatencyMs:latencyStats(sessionLatencies),
    fixtureOracle:{distinctCases:oracle.size(),allVerified:oracle.allVerified()},
    toolLatencyMs: {
      count: sorted.length,
      p50: Number(percentile(sorted, 50).toFixed(1)),
      p95: Number(percentile(sorted, 95).toFixed(1)),
      p99: Number(percentile(sorted, 99).toFixed(1)),
    },
    telemetry,
    ...(phases?{phaseSummaries:Object.fromEntries(Object.entries(phases).map(([k,v])=>[k,latencyStats(v)])),serverTimingsRunDelta:timingDelta}:{}),
    ...(barrier?{holdContextsMs:opts.holdContextsMs,holdVerified,holdSamples:holdWindow.samples.length,holdObservedMs:(holdWindow.end??0)-(holdWindow.start??0)}:{}),
    containerAudit,
    sampleErrors: errors,
  };

  {
    const failures=[],inconclusive=[];
    if (completed + failed !== opts.total || completed === 0 || !summary.toolLatencyMs.count) failures.push("empty or incomplete workload");
    if(!oracle.allVerified()||oracle.size()!==opts.total||sessionLatencies.length!==opts.total)failures.push("independent fixture correctness or end-to-end timing missing");
    if(telemetry.samples<2||telemetry.incompleteSamples||telemetry.peakActiveSessions<1)inconclusive.push("missing/incomplete telemetry during active workload");
    if (typeof containerAudit.oomKilled !== "boolean" ||
        ![containerAudit.leakedFilesDirs, containerAudit.leakedShmSegments].every(n => Number.isSafeInteger(n) && n >= 0)) inconclusive.push("container audit unavailable");
    if (failed > 0) failures.push(`${failed} sessions failed`);
    if (containerAudit.oomKilled) failures.push("agbr-browser OOMKilled=true");
    if (telemetry.peakMemoryPct >= 80) failures.push(`peakMemoryPct=${telemetry.peakMemoryPct} >= 80`);
    if (telemetry.peakShmPct >= 80) failures.push(`peakShmPct=${telemetry.peakShmPct} >= 80`);
    if (summary.toolLatencyMs.p95 >= 2000) failures.push(`p95=${summary.toolLatencyMs.p95}ms >= 2000ms`);
    if (containerAudit.leakedFilesDirs > 0) failures.push(`leaked /run/agbr-files dirs=${containerAudit.leakedFilesDirs}`);
    if (containerAudit.leakedShmSegments > 0) failures.push(`leaked /dev/shm segments=${containerAudit.leakedShmSegments}`);
    if(phases&&(telemetry.incompleteCodeModeSamples||!timingDelta))inconclusive.push("diagnostics missing/malformed/restarted/unattributed timing delta");
    if(barrier&&!holdVerified)inconclusive.push("resident context/document overlap not proven");
    if(opts.requireExecuting&&telemetry.peakCodeModeBusy<opts.concurrency)inconclusive.push("requested simultaneous executor occupancy was not observed");
    summary.executionEvidence={requestedClients:opts.concurrency,peakAdmittedSlots:telemetry.peakActiveSessions,peakSampledBusyExecutors:phases?telemetry.peakCodeModeBusy:null,requireExecuting:opts.requireExecuting};
    summary.measurement={status:failures.length?"FAIL":inconclusive.length?"INCONCLUSIVE":"PASS",failures,inconclusive};
    console.log(JSON.stringify(summary,null,2));
    if(opts.strict&&summary.measurement.status!=="PASS"){
      console.error("BENCHMARK GATE",summary.measurement.status+":",[...failures,...inconclusive].join("; "));
      process.exit(1);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
