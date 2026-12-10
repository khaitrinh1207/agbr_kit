#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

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
    else if (k === "--no-strict") opts.strict = false;
  }
  return opts;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function startFixtureServer(port) {
  const html = fs.readFileSync(path.join(__dirname, "fixture.html"));
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "0.0.0.0", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function runOneSession(opts, fixtureUrl, toolLatencies, schemaStats) {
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
          return { count, cards };
        }`,
      });
    }
  } finally {
    await client.closeGraceful(5000);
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
  const result = { oomKilled: false, leakedFilesDirs: -1, leakedShmSegments: -1 };
  try {
    const oom = execFileSync("docker", ["inspect", "--format", "{{.State.OOMKilled}}", containerName], {
      encoding: "utf8",
    }).trim();
    result.oomKilled = oom === "true";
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
  const { server, port } = await startFixtureServer(opts.fixturePort);
  const fixtureUrl = `http://${opts.fixtureHost}:${port}/`;

  let nextSessionIdx = 0;
  let completed = 0;
  let failed = 0;
  const errors = [];
  const toolLatencies = [];
  const schemaStats = { recorded: false, toolCount: 0, schemaBytes: 0, estimatedTokens: 0 };

  const telemetry = {
    peakActiveSessions: 0,
    peakQueuedSessions: 0,
    peakMemoryPct: 0,
    peakShmPct: 0,
    samples: 0,
  };

  const pollTimer = setInterval(async () => {
    const h = await fetchHealth(opts.healthUrl);
    if (!h) return;
    telemetry.samples += 1;
    telemetry.peakActiveSessions = Math.max(telemetry.peakActiveSessions, Number(h.sessions?.active || 0));
    telemetry.peakQueuedSessions = Math.max(telemetry.peakQueuedSessions, Number(h.sessions?.queued || 0));
    telemetry.peakMemoryPct = Math.max(telemetry.peakMemoryPct, Number(h.memoryWorkingSetPct || 0));
    telemetry.peakShmPct = Math.max(telemetry.peakShmPct, Number(h.shmPct || 0));
  }, 150);

  const tStart = performance.now();
  const workers = Array.from({ length: opts.concurrency }, async () => {
    while (true) {
      const idx = nextSessionIdx++;
      if (idx >= opts.total) return;
      try {
        await runOneSession(opts, fixtureUrl, toolLatencies, schemaStats);
        completed += 1;
      } catch (err) {
        failed += 1;
        if (errors.length < 10) errors.push(`session#${idx}: ${err.message}`);
      }
    }
  });

  await Promise.all(workers);
  clearInterval(pollTimer);
  server.close();

  // Wait briefly for final DELETE /mcp cleanup on agbr-browser before auditing leaks.
  await new Promise((r) => setTimeout(r, 1500));
  const totalSec = (performance.now() - tStart) / 1000;
  const sorted = [...toolLatencies].sort((a, b) => a - b);
  const containerAudit = inspectContainerArtifacts(opts.containerName);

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
    toolLatencyMs: {
      count: sorted.length,
      p50: Number(percentile(sorted, 50).toFixed(1)),
      p95: Number(percentile(sorted, 95).toFixed(1)),
      p99: Number(percentile(sorted, 99).toFixed(1)),
    },
    telemetry,
    containerAudit,
    sampleErrors: errors,
  };

  console.log(JSON.stringify(summary, null, 2));

  if (opts.strict) {
    const failures = [];
    if (failed > 0) failures.push(`${failed} sessions failed`);
    if (containerAudit.oomKilled) failures.push("agbr-browser OOMKilled=true");
    if (telemetry.peakMemoryPct >= 80) failures.push(`peakMemoryPct=${telemetry.peakMemoryPct} >= 80`);
    if (telemetry.peakShmPct >= 80) failures.push(`peakShmPct=${telemetry.peakShmPct} >= 80`);
    if (summary.toolLatencyMs.p95 >= 2000) failures.push(`p95=${summary.toolLatencyMs.p95}ms >= 2000ms`);
    if (containerAudit.leakedFilesDirs > 0) failures.push(`leaked /run/agbr-files dirs=${containerAudit.leakedFilesDirs}`);
    if (containerAudit.leakedShmSegments > 0) failures.push(`leaked /dev/shm segments=${containerAudit.leakedShmSegments}`);
    if (opts.concurrency >= 6 && opts.total >= opts.concurrency && telemetry.peakActiveSessions < 6) {
      failures.push(`peakActiveSessions=${telemetry.peakActiveSessions} < 6`);
    }
    if (failures.length > 0) {
      console.error("BENCHMARK GATE FAILED:", failures.join("; "));
      process.exit(1);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
