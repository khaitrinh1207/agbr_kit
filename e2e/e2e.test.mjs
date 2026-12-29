// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ballastMiB, classifyToolFailure, holdProcess, pressureTarget, sameBrowser } from "../bench/browser-memory.mjs";
import { extractSnapshotRef, spawnMCPClient } from "./mcp-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const BIN = process.env.AGBR_BIN || path.join(REPO_ROOT, "bin", "agbr");
const STATE_DIR = process.env.AGBR_E2E_STATE_DIR || path.join(REPO_ROOT, ".run");
const PROFILES_FILE = process.env.AGBR_E2E_PROFILES_FILE || path.join(STATE_DIR, "profiles.json");
const FIXTURE_HOST = process.env.AGBR_E2E_FIXTURE_HOST || "172.18.0.1";
const FIXTURE_PORT = Number(process.env.AGBR_E2E_FIXTURE_PORT || 0);
const HEALTH_URL = process.env.AGBR_E2E_HEALTH_URL || "http://127.0.0.1:9300/health";
const SSH_PROFILE = process.env.AGBR_E2E_SSH_PROFILE || "";
const PRIVATE_URL_FIRST = process.env.AGBR_E2E_PRIVATE_URL_1 || "";
const PRIVATE_URL_SECOND = process.env.AGBR_E2E_PRIVATE_URL_2 || "";
const PRIVATE_CIDR_FIRST = process.env.AGBR_E2E_PRIVATE_CIDR_1 || "";
const PRIVATE_CIDR_SECOND = process.env.AGBR_E2E_PRIVATE_CIDR_2 || "";

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchHealth() {
  const res = await fetch(HEALTH_URL);
  return { status: res.status, body: await res.json() };
}

function startTestHTTPServer() {
  const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>E2E Fixture</title></head>
<body>
  <h1 id="title">agbr-kit E2E</h1>
  <input id="file-input" type="file" />
  <div id="upload-result"></div>
  <a id="dl-link" href="/download/report.csv" download="report.csv">Download Report</a>
  <input id="vi-input" type="text" placeholder="Vietnamese input" />
  <button id="click-btn" type="button">Click Me</button>
  <span id="click-count">0</span>
  <script>
    let clicks = 0;
    document.getElementById("click-btn").addEventListener("click", () => {
      clicks += 1;
      document.getElementById("click-count").textContent = String(clicks);
    });
    document.getElementById("file-input").addEventListener("change", async (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      const text = await f.text();
      document.getElementById("upload-result").textContent = f.name + ":" + text;
    });
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    if (req.url === "/download/report.csv") {
      res.writeHead(200, {
        "Content-Type": "text/csv",
        "Content-Disposition": 'attachment; filename="report.csv"',
      });
      res.end("col1,col2\nhello,world\n");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(FIXTURE_PORT, "0.0.0.0", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function spawnMCP(opts = {}) {
  return spawnMCPClient({
    binPath: BIN,
    command: opts.command || null,
    commandPrefixArgs: opts.commandPrefixArgs || [],
    profile: opts.profile ?? (opts.ssh ? "" : "local"),
    profilesFile: opts.profilesFile !== undefined ? opts.profilesFile : opts.ssh ? "" : PROFILES_FILE,
    ssh: opts.ssh || "",
    port: opts.port || 0,
    mode: opts.mode || "",
    localPorts: opts.localPorts || "",
    localCa: opts.localCa || "",
    localTlsSpki: opts.localTlsSpki || "",
    localTlsInsecurePorts: opts.localTlsInsecurePorts || "",
    uploadDir: opts.uploadDir,
    downloadDir: opts.downloadDir,
    cwd: opts.cwd || REPO_ROOT,
    env: opts.env,
    clientName: "e2e-suite",
  });
}

function countBrowserFilesDirs() {
  const out = execFileSync(
    "docker",
    ["exec", "agbr-browser", "node", "-e", "const fs=require('node:fs');console.log(fs.readdirSync('/run/agbr-files').length);"],
    { encoding: "utf8" }
  ).trim();
  return Number(out);
}

async function waitForZeroSessions(timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { body } = await fetchHealth();
    if (body.sessions?.active === 0 && countBrowserFilesDirs() === 0) {
      return;
    }
    await sleep(200);
  }
  const { body } = await fetchHealth();
  assert.equal(body.sessions?.active, 0, "expected active sessions to return to 0");
  assert.equal(countBrowserFilesDirs(), 0, "expected /run/agbr-files to be empty");
}

test("E2E-1: MCP stdio purity, local + SSH transport, graceful EOF & SIGKILL kernel reap", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  try {
    // Local transport + graceful EOF teardown
    const localClient = spawnMCP({ profile: "local", mode: "classic" });
    try {
      await localClient.init();
      const navRes = await localClient.callTool("browser_navigate", { url: fixtureUrl });
      assert.ok(!navRes.error && !navRes.result?.isError, `navigate failed: ${JSON.stringify(navRes)}`);
      assert.ok(JSON.stringify(navRes).includes("E2E Fixture"), `fixture page did not load: ${JSON.stringify(navRes)}`);
      assert.deepEqual(localClient.getNonJsonStdout(), [], "stdout contained non-JSON-RPC lines");
    } finally {
      const exitInfo = await localClient.closeGraceful();
      assert.equal(exitInfo.code, 0, `expected exit 0, got ${JSON.stringify(exitInfo)} stderr=${localClient.getStderr()}`);
    }
    await waitForZeroSessions();

    // A killed client looks like a dropped connection, so its browser stays until the resume grace (30 s) is over.
    const victim = spawnMCP({ profile: "local", mode: "classic" });
    try {
      await victim.init();
      await victim.callTool("browser_navigate", { url: fixtureUrl });
      const hDuring = await fetchHealth();
      assert.ok(hDuring.body.sessions.active >= 1);
    } finally {
      await victim.killHard();
    }
    await waitForZeroSessions(40_000);

    // Real OpenSSH ssh -W transport if configured by harness
    if (SSH_PROFILE) {
      const sshClient = spawnMCP({ profile: SSH_PROFILE, mode: "classic" });
      try {
        await sshClient.init();
        const sshNav = await sshClient.callTool("browser_navigate", { url: fixtureUrl });
        assert.ok(!sshNav.error && !sshNav.result?.isError, `ssh navigate failed: ${JSON.stringify(sshNav)}`);
        assert.ok(JSON.stringify(sshNav).includes("E2E Fixture"), `ssh fixture page did not load: ${JSON.stringify(sshNav)}`);
        assert.deepEqual(sshClient.getNonJsonStdout(), [], "ssh stdout contained non-JSON-RPC lines");
      } finally {
        const sshExit = await sshClient.closeGraceful();
        assert.equal(sshExit.code, 0);
      }
      await waitForZeroSessions();
    }
  } finally {
    server.close();
  }
});

test("E2E-2: 4 parallel sessions isolation, evil Host 403, and cross-client scoping", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  try {
    // Evil Host header check on loopback port 9300
    const evilStatus = execFileSync(
      "curl",
      ["-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: evil.example", HEALTH_URL],
      { encoding: "utf8" }
    ).trim();
    assert.equal(evilStatus, "403", "expected 403 for Host: evil.example");

    const clients = Array.from({ length: 4 }, () => spawnMCP({ profile: "local", mode: "classic" }));
    try {
      await Promise.all(clients.map((c) => c.init()));
      await Promise.all(
        clients.map(async (c, idx) => {
          const nav = await c.callTool("browser_navigate", { url: fixtureUrl });
          assert.ok(!nav.error && !nav.result?.isError);
          const setRes = await c.callTool("browser_run_code_unsafe", {
            code: `async (page) => {
              await page.evaluate((id) => {
                document.cookie = 'agbr_user=' + id + '; path=/';
                localStorage.setItem('agbr_ls', id);
                sessionStorage.setItem('agbr_ss', id);
              }, ${JSON.stringify("agent-" + idx)});
              return 'ok';
            }`,
          });
          assert.ok(!setRes.error && !setRes.result?.isError);
        })
      );

      // Verify zero cookie/localStorage/sessionStorage leakage across all 4 concurrent sessions
      await Promise.all(
        clients.map(async (c, idx) => {
          const check = await c.callTool("browser_run_code_unsafe", {
            code: `async (page) => page.evaluate(() => ({
              cookie: document.cookie,
              ls: localStorage.getItem('agbr_ls'),
              ss: sessionStorage.getItem('agbr_ss')
            }))`,
          });
          const text = JSON.stringify(check.result?.content || "");
          assert.ok(text.includes(`agent-${idx}`), `session ${idx} missing own state: ${text}`);
          for (let other = 0; other < 4; other++) {
            if (other !== idx) {
              assert.ok(!text.includes(`agent-${other}`), `session ${idx} leaked state from agent-${other}: ${text}`);
            }
          }
        })
      );
    } finally {
      await Promise.all(clients.map((c) => c.closeGraceful()));
    }
    await waitForZeroSessions();
  } finally {
    server.close();
  }
});

test("E2E-3: Kernel agbr-internal egress block and SSRF IMDS rejection", async () => {
  // Kernel-level ENETUNREACH inside agbr-browser container
  const egressOut = execFileSync(
    "docker",
    [
      "exec",
      "agbr-browser",
      "node",
      "-e",
      `const net=require('node:net');
       const check=(h,p)=>new Promise((res)=>{
         const s=net.connect({host:h,port:p,timeout:1500},()=>{s.destroy();res('CONNECTED');});
         s.on('error',(e)=>res(e.code));
         s.on('timeout',()=>{s.destroy();res('ETIMEDOUT');});
       });
       Promise.all([check('169.254.169.254',80),check('1.1.1.1',80)]).then(r=>console.log(JSON.stringify(r)));`,
    ],
    { encoding: "utf8" }
  ).trim();
  assert.deepEqual(JSON.parse(egressOut), ["ENETUNREACH", "ENETUNREACH"]);

  // Attempting to navigate to cloud metadata IMDS 169.254.169.254 must fail via Split-Proxy SSRF guard
  const client = spawnMCP({ profile: "local", mode: "classic" });
  try {
    await client.init();
    const res = await client.callTool("browser_navigate", { url: "http://169.254.169.254/latest/meta-data/" });
    const serialized = JSON.stringify(res);
    assert.ok(
      res.error || res.result?.isError || serialized.includes("ssrf_ip_blocked") || serialized.includes("403") || serialized.includes("ERR_"),
      `expected IMDS navigation to be blocked, got: ${serialized}`
    );
  } finally {
    await client.closeGraceful();
  }
  await waitForZeroSessions();
});

test("E2E-4: Upload sandbox ($HOME/.env/symlink rejections), real upload & 0600 download staging", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-upload-"));
  const dlDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-dl-"));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-out-"));

  try {
    fs.writeFileSync(path.join(workDir, "invoice.txt"), "AMOUNT=4200");
    fs.writeFileSync(path.join(workDir, ".env"), "SECRET=nope");
    fs.writeFileSync(path.join(workDir, ".ENV"), "SECRET=NOPE");
    fs.writeFileSync(path.join(workDir, "priv.key"), "PRIVATE KEY");
    const outsideFile = path.join(outsideDir, "escape.txt");
    fs.writeFileSync(outsideFile, "ESCAPED");
    fs.symlinkSync(outsideFile, path.join(workDir, "symlink.txt"));

    // 1. $HOME upload root must refuse uploads with upload_disabled_unsafe_root
    const homeClient = spawnMCP({ profile: "local", mode: "classic", uploadDir: os.homedir(), downloadDir: dlDir });
    try {
      await homeClient.init();
      const homeErr = await homeClient.callTool("browser_file_upload", { paths: ["any.txt"] });
      assert.ok(JSON.stringify(homeErr).includes("upload_disabled_unsafe_root"), `expected upload_disabled_unsafe_root, got ${JSON.stringify(homeErr)}`);
    } finally {
      await homeClient.closeGraceful();
    }

    // 2. Project uploadDir: reject secrets & symlinks, allow valid file + real download
    const client = spawnMCP({ profile: "local", mode: "classic", uploadDir: workDir, downloadDir: dlDir });
    try {
      await client.init();
      await client.callTool("browser_navigate", { url: fixtureUrl });

      for (const secretName of [".env", ".ENV", "priv.key"]) {
        const errRes = await client.callTool("browser_file_upload", { paths: [secretName] });
        assert.ok(JSON.stringify(errRes).includes("upload_secret_denied"), `expected upload_secret_denied for ${secretName}, got ${JSON.stringify(errRes)}`);
      }
      const symRes = await client.callTool("browser_file_upload", { paths: ["symlink.txt"] });
      assert.ok(JSON.stringify(symRes).includes("upload_symlink_escape"), `expected upload_symlink_escape, got ${JSON.stringify(symRes)}`);

      // 1. Trigger file chooser cleanly via Playwright MCP snapshot -> browser_click -> browser_file_upload
      const snap = await client.callTool("browser_snapshot", {});
      assert.ok(!snap.error && !snap.result?.isError, `snapshot failed: ${JSON.stringify(snap)}`);
      const fileRef = extractSnapshotRef(snap, /choose file/i);
      assert.ok(fileRef, `could not find Choose File ref in snapshot: ${JSON.stringify(snap)}`);

      const clickChoose = await client.callTool("browser_click", { target: fileRef });
      assert.ok(!clickChoose.error && !clickChoose.result?.isError, `click file input failed: ${JSON.stringify(clickChoose)}`);

      const upRes = await client.callTool("browser_file_upload", { paths: [path.join(workDir, "invoice.txt")] });
      assert.ok(!upRes.error && !upRes.result?.isError, `browser_file_upload failed (clickChoose=${JSON.stringify(clickChoose)}): ${JSON.stringify(upRes)}`);

      const checkText = await client.callTool("browser_run_code_unsafe", {
        code: `async (page) => {
          await page.waitForFunction(() => document.querySelector('#upload-result').textContent !== "");
          return (await page.locator('#upload-result').textContent()) === "invoice.txt:AMOUNT=4200";
        }`,
      });
      assert.ok(checkText.result?.content.some(item => /### Result\s+true\b/.test(item.text)), "expected exact Classic filename and contents");

      // 2. Trigger browser download via snapshot -> browser_click on "Download Report"
      const downloadSnap = await client.callTool("browser_snapshot", {});
      const dlRef = extractSnapshotRef(downloadSnap, "Download Report");
      assert.ok(dlRef, `could not find Download Report ref in snapshot: ${JSON.stringify(downloadSnap)}`);

      const clickDl = await client.callTool("browser_click", { target: dlRef });
      assert.ok(!clickDl.error && !clickDl.result?.isError, `download click failed: ${JSON.stringify(clickDl)}`);

      // Verify report.csv arrived in dlDir with 0600 mode and rewritten local path
      const csvFiles = fs.readdirSync(dlDir).filter((f) => f.endsWith(".csv"));
      assert.ok(csvFiles.length >= 1, `expected report.csv in ${dlDir}, got ${JSON.stringify(fs.readdirSync(dlDir))} (clickDl=${JSON.stringify(clickDl)})`);
      const dlPath = path.join(dlDir, csvFiles[0]);
      const stat = fs.statSync(dlPath);
      assert.equal(stat.mode & 0o777, 0o600, `expected 0600 permission on downloaded file, got ${(stat.mode & 0o777).toString(8)}`);
      assert.ok(fs.readFileSync(dlPath, "utf8").includes("hello,world"), "downloaded file content mismatch");
      assert.ok(JSON.stringify(clickDl).includes(dlPath), `expected rewritten local download path ${dlPath} in MCP response: ${JSON.stringify(clickDl)}`);
    } finally {
      await client.closeGraceful();
    }
    await waitForZeroSessions();
  } finally {
    server.close();
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(dlDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("E2E-5: Mode B two-tunnel isolation and live agbr vpn add", { skip: !PRIVATE_URL_FIRST || !PRIVATE_URL_SECOND }, async () => {
  const dirA = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-modeb-a-"));
  const dirB = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-modeb-b-"));
  try {
    fs.writeFileSync(path.join(dirA, ".agbr.json"), JSON.stringify({ vpnCidrs: [PRIVATE_CIDR_FIRST] }));
    fs.writeFileSync(path.join(dirB, ".agbr.json"), JSON.stringify({ vpnCidrs: [PRIVATE_CIDR_SECOND] }));

    const clientA = spawnMCP({ profile: "local", mode: "classic", cwd: dirA });
    const clientB = spawnMCP({ profile: "local", mode: "classic", cwd: dirB });
    try {
      await Promise.all([clientA.init(), clientB.init()]);

      // Client A reaches Private 1, blocked from Private 2
      const firstNavA = await clientA.callTool("browser_navigate", { url: PRIVATE_URL_FIRST });
      assert.ok(!firstNavA.error && !firstNavA.result?.isError, `A->1 failed: ${JSON.stringify(firstNavA)}`);
      const firstBodyA = await clientA.callTool("browser_run_code_unsafe", { code: `async (p) => p.locator('body').innerText()` });
      assert.ok(JSON.stringify(firstBodyA).includes("PRIVATE-ONE"), `A->1 body mismatch: ${JSON.stringify(firstBodyA)}`);

      const secondBlockedA = await clientA.callTool("browser_navigate", { url: PRIVATE_URL_SECOND });
      const secondSnapA = await clientA.callTool("browser_run_code_unsafe", { code: `async (p) => p.locator('body').innerText()` }).catch(() => ({}));
      assert.ok(
        secondBlockedA.error || secondBlockedA.result?.isError || !JSON.stringify(secondSnapA).includes("PRIVATE-TWO"),
        `Client A must NOT reach Private 2 before vpn add: ${JSON.stringify(secondBlockedA)} ${JSON.stringify(secondSnapA)}`
      );

      // Client B reaches Private 2, blocked from Private 1
      const secondNavB = await clientB.callTool("browser_navigate", { url: PRIVATE_URL_SECOND });
      assert.ok(!secondNavB.error && !secondNavB.result?.isError, `B->2 failed: ${JSON.stringify(secondNavB)}`);
      const secondBodyB = await clientB.callTool("browser_run_code_unsafe", { code: `async (p) => p.locator('body').innerText()` });
      assert.ok(JSON.stringify(secondBodyB).includes("PRIVATE-TWO"), `B->2 body mismatch: ${JSON.stringify(secondBodyB)}`);

      // Live `agbr vpn add` on Client A's project directory without restarting Client A
      execFileSync(BIN, ["vpn", "add", PRIVATE_CIDR_SECOND, "--dir", dirA], { encoding: "utf8" });
      await sleep(3000); // Wait for 2s WatchRules poll + PUT /v1/vpn-rules

      const secondAllowedA = await clientA.callTool("browser_navigate", { url: PRIVATE_URL_SECOND });
      assert.ok(!secondAllowedA.error && !secondAllowedA.result?.isError, `A->2 failed after live vpn add: ${JSON.stringify(secondAllowedA)}`);
      const secondBodyAfterA = await clientA.callTool("browser_run_code_unsafe", { code: `async (p) => p.locator('body').innerText()` });
      assert.ok(JSON.stringify(secondBodyAfterA).includes("PRIVATE-TWO"), `A->2 body mismatch after live vpn add: ${JSON.stringify(secondBodyAfterA)}`);
    } finally {
      await Promise.all([clientA.closeGraceful(), clientB.closeGraceful()]);
    }
    await waitForZeroSessions();
  } finally {
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test("E2E-7: Live key revocation disconnects victim while valid key stays healthy", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const tmpProfiles = path.join(os.tmpdir(), `agbr-revoke-profiles-${Date.now()}.json`);

  try {
    // Mint a second key (victim) in the live keystore
    const createOut = execFileSync(BIN, ["keys", "create", "--state-dir", STATE_DIR, "--label", "victim"], {
      encoding: "utf8",
    });
    const kidMatch = createOut.match(/kid=([a-z2-7]{8})/);
    const rawKeyMatch = createOut.match(/(agbr_v1_[a-z2-7]{8}_[A-Za-z0-9_-]{43})/);
    assert.ok(kidMatch && rawKeyMatch, `failed parsing keys create output: ${createOut}`);
    const victimKid = kidMatch[1];
    const victimKey = rawKeyMatch[1];

    // Wait 2.5s for agbr-gateway Watch to pick up the new key
    await sleep(2500);

    const baseProfiles = JSON.parse(fs.readFileSync(PROFILES_FILE, "utf8"));
    baseProfiles.profiles.victim = {
      ...baseProfiles.profiles.local,
      connectKey: victimKey,
    };
    fs.writeFileSync(tmpProfiles, JSON.stringify(baseProfiles, null, 2), { mode: 0o600 });

    const validClient = spawnMCP({ profile: "local", mode: "classic", profilesFile: tmpProfiles });
    const victimClient = spawnMCP({ profile: "victim", mode: "classic", profilesFile: tmpProfiles });

    try {
      await Promise.all([validClient.init(), victimClient.init()]);
      await Promise.all([
        validClient.callTool("browser_navigate", { url: fixtureUrl }),
        victimClient.callTool("browser_navigate", { url: fixtureUrl }),
      ]);

      // Revoke victim key live — agbr-gateway reloads within 2s and disconnects victim tunnel
      execFileSync(BIN, ["keys", "revoke", victimKid, "--state-dir", STATE_DIR], { encoding: "utf8" });
      await sleep(3000);

      // Victim tool call must now fail due to closed tunnel
      let victimFailed = false;
      try {
        const res = await victimClient.callTool("browser_snapshot", {});
        if (res.error) victimFailed = true;
      } catch {
        victimFailed = true;
      }
      assert.ok(victimFailed, "expected revoked victim tunnel to fail");

      // Reconnecting with revoked key must fail with key_revoked
      let doctorErr = "";
      try {
        execFileSync(BIN, ["doctor", "--profile", "victim", "--profiles-file", tmpProfiles], { encoding: "utf8", stdio: "pipe" });
      } catch (err) {
        doctorErr = String(err.stderr || err.stdout || err.message);
      }
      assert.ok(doctorErr.includes("key_revoked"), `expected key_revoked on reconnect, got: ${doctorErr}`);

      // Valid client must remain completely unaffected
      const validSnap = await validClient.callTool("browser_snapshot", {});
      assert.ok(!validSnap.error && !validSnap.result?.isError, `valid client affected by victim revocation: ${JSON.stringify(validSnap)}`);
    } finally {
      await Promise.all([validClient.closeGraceful(), victimClient.closeGraceful()]);
    }
    await waitForZeroSessions();
  } finally {
    server.close();
    fs.rmSync(tmpProfiles, { force: true });
  }
});

function readPrimaryConnectKey() {
  const raw = JSON.parse(fs.readFileSync(PROFILES_FILE, "utf8"));
  const key = raw?.profiles?.local?.connectKey;
  assert.ok(key, `missing local connectKey in ${PROFILES_FILE}`);
  return key;
}

test("E2E-8: Zero-init inline --ssh + AGBR_KEY + @agbr-kit/mcp npx launcher stdout purity", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-zero-init-home-"));
  const launcherPath = path.join(REPO_ROOT, "packages", "mcp-launcher", "bin", "run.mjs");
  const rawKey = readPrimaryConnectKey();

  try {
    // Verify `agbr mcp-config` prints copy-paste JSON without embedding raw secrets
    const cleanEnv = { ...process.env };
    delete cleanEnv.AGBR_KEY;
    delete cleanEnv.AGBR_KEY_FILE;
    const snippetOut = execFileSync(
      BIN,
      ["mcp-config", "--ssh", "ops@example.com", "--local-ports", "3000,5173"],
      { encoding: "utf8", env: cleanEnv }
    );
    const jsonStart = snippetOut.indexOf("{");
    assert.ok(jsonStart >= 0, `expected JSON block in mcp-config output: ${snippetOut}`);
    const snippet = JSON.parse(snippetOut.slice(jsonStart));
    assert.equal(snippet.mcpServers["agbr-kit"].command, "npx");
    assert.ok(snippet.mcpServers["agbr-kit"].args.includes("@agbr-kit/mcp"));
    assert.ok(!snippetOut.includes("agbr_v1_"), "mcp-config must never print raw connect keys");

    // Verify ~/ key file expansion works without a shell when spawned via launcher
    const keyDir = path.join(emptyHome, ".agbr");
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(keyDir, "e2e.key"), `${rawKey}\n`, { mode: 0o600 });

    // Launch via the npm launcher script with ZERO profiles.json (isolated empty HOME) and ~/ key file
    const client = spawnMCP({
      command: process.execPath,
      commandPrefixArgs: [launcherPath],
      ssh: "local",
      profilesFile: "",
      env: {
        HOME: emptyHome,
        AGBR_BIN: BIN,
        AGBR_KEY_FILE: "~/.agbr/e2e.key",
      },
    });
    try {
      await client.init();
      const nav = await client.callTool("browser_execute", {
        code: `
          await browser.goto(${JSON.stringify(fixtureUrl)});
          return { title: await browser.title(), h1: await browser.text("#title") };
        `,
      });
      assert.ok(!nav.error && !nav.result?.isError, `zero-init execute failed: ${JSON.stringify(nav)}`);
      const parsed = JSON.parse(nav.result.content[0].text);
      assert.equal(parsed.result.title, "E2E Fixture");
      assert.equal(parsed.result.h1, "agbr-kit E2E");
      assert.deepEqual(client.getNonJsonStdout(), [], "launcher stdout contained non-JSON-RPC lines");
    } finally {
      const exitInfo = await client.closeGraceful();
      assert.equal(exitInfo.code, 0, `launcher exited ${JSON.stringify(exitInfo)} stderr=${client.getStderr()}`);
    }
    // Verify launcher exits promptly on SIGTERM without hanging on its own signal listener
    const sigClient = spawnMCP({
      command: process.execPath,
      commandPrefixArgs: [launcherPath],
      ssh: "local",
      profilesFile: "",
      env: {
        HOME: emptyHome,
        AGBR_BIN: BIN,
        AGBR_KEY: rawKey,
      },
    });
    await sigClient.init();
    sigClient.proc.kill("SIGTERM");
    const sigExit = await Promise.race([
      sigClient.exited,
      sleep(5000).then(() => ({ timedOut: true })),
    ]);
    assert.ok(!sigExit.timedOut, "launcher hung on SIGTERM instead of exiting");
    await waitForZeroSessions();
  } finally {
    server.close();
    fs.rmSync(emptyHome, { recursive: true, force: true });
  }
});

test("E2E-9: Direct Streamable HTTP /mcp (POST/DELETE/GET 405, Origin 403, cross-client 403, live revocation)", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const baseUrl = HEALTH_URL.replace(/\/health$/, "");
  const primaryKey = readPrimaryConnectKey();

  const createOut = execFileSync(BIN, ["keys", "create", "--state-dir", STATE_DIR, "--label", "direct-http"], {
    encoding: "utf8",
  });
  const kidMatch = createOut.match(/kid=([a-z2-7]{8})/);
  const keyMatch = createOut.match(/(agbr_v1_[a-z2-7]{8}_[A-Za-z0-9_-]{43})/);
  assert.ok(kidMatch && keyMatch, `failed parsing keys create output: ${createOut}`);
  const directKid = kidMatch[1];
  const directKey = keyMatch[1];

  try {
    await sleep(2500); // wait for gateway 2s keystore hot-reload

    // 1. GET /mcp -> 405 Allow: POST, DELETE
    const getResp = await fetch(`${baseUrl}/mcp`, {
      method: "GET",
      headers: { Authorization: `Bearer ${directKey}` },
    });
    assert.equal(getResp.status, 405);
    assert.match(getResp.headers.get("allow") || "", /POST.*DELETE/);

    // 2. Untrusted Origin on /mcp -> 403
    const originResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(originResp.status, 403);

    // 3. POST /mcp initialize -> 200 with Mcp-Session-Id
    const initResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "direct-http-e2e", version: "1.0.0" },
        },
      }),
    });
    assert.equal(initResp.status, 200);
    const sid = initResp.headers.get("mcp-session-id");
    assert.ok(sid, "missing Mcp-Session-Id on direct HTTP initialize");

    await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": sid,
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} }),
    });

    // 4. Execute browser_execute directly over HTTP
    const execResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": sid,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "browser_execute",
          arguments: {
            code: `await browser.goto(${JSON.stringify(fixtureUrl)}); return await browser.text("#title");`,
          },
        },
      }),
    });
    assert.equal(execResp.status, 200);
    const execJson = await execResp.json();
    assert.equal(JSON.parse(execJson.result.content[0].text).result, "agbr-kit E2E");

    // 5. Cross-client hijack with another valid key -> 403
    const crossResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${primaryKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": sid,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }),
    });
    assert.equal(crossResp.status, 403);

    // 6. Classic Mode over Direct HTTP MUST block unstaged browser_file_upload & escaping filename writes (403)
    const classicInit = await fetch(`${baseUrl}/mcp?mode=classic`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 20,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "direct-classic-sec", version: "1.0.0" },
        },
      }),
    });
    assert.equal(classicInit.status, 200);
    const classicSid = classicInit.headers.get("mcp-session-id");
    assert.ok(classicSid);

    const classicReadResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": classicSid,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "browser_file_upload", arguments: { paths: ["/etc/passwd"] } },
      }),
    });
    assert.equal(classicReadResp.status, 403);
    assert.equal((await classicReadResp.json()).error.data.code, "upload_outside_root");

    const classicWriteResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": classicSid,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: { name: "browser_take_screenshot", arguments: { filename: "/tmp/escape.png" } },
      }),
    });
    assert.equal(classicWriteResp.status, 403);
    assert.equal((await classicWriteResp.json()).error.data.code, "upload_outside_root");

    const delClassic = await fetch(`${baseUrl}/mcp`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${directKey}`, "Mcp-Session-Id": classicSid },
    });
    assert.equal(delClassic.status, 204);

    // 7. Live key revocation tears down ACTIVE Direct HTTP session (`sid`) immediately AND blocks new calls with 401
    execFileSync(BIN, ["keys", "revoke", directKid, "--state-dir", STATE_DIR], { encoding: "utf8" });
    await sleep(2500);
    await waitForZeroSessions();

    const revokedResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${directKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "initialize", params: {} }),
    });
    assert.equal(revokedResp.status, 401);
    assert.equal((await revokedResp.json()).code, "key_revoked");
  } finally {
    server.close();
  }
});

test("E2E-10: Code Mode E2E (6-tool budget, 1-call workflow, jailed upload handles, 0600 download, CPU loop containment)", async () => {
  const { server, port } = await startTestHTTPServer();
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-cm-up-"));
  const dlDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-cm-dl-"));
  fs.writeFileSync(path.join(workDir, "invoice.txt"), "AMOUNT=4200");

  try {
    const client = spawnMCP({ profile: "local", uploadDir: workDir, downloadDir: dlDir });
    const sibling = spawnMCP({ profile: "local" });
    try {
      await Promise.all([client.init(), sibling.init()]);

      // 1. Default mode exposes strictly 6 tools (4 server + browser_live_view + browser_close_context) with compact schema
      const list = await client.request("tools/list", {});
      const tools = list.result?.tools || [];
      assert.deepEqual(
        tools.map((t) => t.name),
        ["browser_execute", "browser_docs", "browser_file_upload", "browser_wait_for_release", "browser_live_view", "browser_close_context"]
      );
      const schemaBytes = Buffer.byteLength(JSON.stringify(tools), "utf8");
      assert.ok(schemaBytes < 6_000, `expected < 6000 schema bytes, got ${schemaBytes}`);

      // 2. browser_docs lookup
      const docs = await client.callTool("browser_docs", { topic: "files" });
      assert.ok(!docs.error && !docs.result?.isError);
      assert.match(docs.result.content[0].text, /setInputFiles/);

      // 3. Stage upload via Go upload jail (`stageOnly: true`) -> attach inside browser_execute
      const staged = await client.callTool("browser_file_upload", {
        paths: ["invoice.txt"],
        stageOnly: true,
      });
      assert.ok(!staged.error && !staged.result?.isError, `stage upload failed: ${JSON.stringify(staged)}`);
      const { uploadHandles } = JSON.parse(staged.result.content[0].text);
      assert.equal(uploadHandles.length, 1);

      // Single browser_execute call: navigate + click + attach staged handle + download report.csv
      const flow = await client.callTool("browser_execute", {
        code: `
          await browser.goto(${JSON.stringify(fixtureUrl)});
          await browser.click("#click-btn");
          await browser.setInputFiles("#file-input", ${JSON.stringify(uploadHandles)});
          await browser.waitForText("AMOUNT=4200");
          const uploadResult = await browser.text("#upload-result");
          const clicks = await browser.text("#click-count");
          const [dl] = await Promise.all([
            browser.waitForDownload(),
            browser.click("#dl-link"),
          ]);
          return { clicks, uploadResult, dlName: dl.name };
        `,
      });
      assert.ok(!flow.error && !flow.result?.isError, `Code Mode flow failed: ${JSON.stringify(flow)}`);
      const flowData = JSON.parse(flow.result.content[0].text);
      assert.equal(flowData.result.clicks, "1");
      assert.equal(flowData.result.uploadResult, "invoice.txt:AMOUNT=4200");
      assert.equal(flowData.result.dlName, "report.csv");

      await client.callTool("browser_execute", { code: `await browser.goto(${JSON.stringify(fixtureUrl)});` });
      const direct = await client.callTool("browser_file_upload", { paths: ["invoice.txt"], target: "#file-input" });
      assert.ok(!direct.error && !direct.result?.isError);
      const attached = await client.callTool("browser_execute", {
        code: 'await browser.waitForText("AMOUNT=4200"); return browser.text("#upload-result");',
      });
      assert.equal(JSON.parse(attached.result.content[0].text).result, "invoice.txt:AMOUNT=4200");

      // Verify downloaded report.csv arrived locally with 0600 mode and rewritten local path
      const csvFiles = fs.readdirSync(dlDir).filter((f) => f.endsWith(".csv"));
      assert.equal(csvFiles.length, 1);
      const dlPath = path.join(dlDir, csvFiles[0]);
      assert.equal(fs.statSync(dlPath).mode & 0o777, 0o600);
      assert.ok(JSON.stringify(flow).includes(dlPath), `expected rewritten local path ${dlPath}`);

      const remote = await client.callTool("browser_execute", {
        remoteOnly: true,
        code: `const [file] = await Promise.all([browser.waitForDownload(), browser.click("#dl-link")]);
          const shot = await browser.screenshot({ format: "png", save: "preview.png", attach: false });
          return { csv: await browser.previewFile(file.name), image: await browser.previewFile(shot.download.name) };`,
      });
      assert.equal(Boolean(remote.error || remote.result?.isError), false);
      const { csv, image } = JSON.parse(remote.result.content[0].text).result;
      assert.equal(csv.text, "col1,col2\nhello,world\n");
      assert.equal(image.width, 512);
      assert.equal(remote.result.content[1].mimeType, "image/jpeg");
      assert.deepEqual(fs.readdirSync(dlDir), csvFiles);
      const exportCode = "return browser.exportFile(" + JSON.stringify(csv.name) + ")";
      const other = await sibling.callTool("browser_execute", { remoteOnly: true, code: exportCode });
      assert.equal(other.result?.isError, true);
      const explicit = await client.callTool("browser_execute", { remoteOnly: true, code: exportCode });
      const exported = JSON.parse(explicit.result.content[0].text).result;
      assert.equal(fs.readFileSync(exported.localPath, "utf8"), csv.text);
      assert.equal(fs.statSync(exported.localPath).mode & 0o777, 0o600);
      assert.equal(fs.readdirSync(dlDir).length, 2);

      // 4. Unstaged host path inside browser.setInputFiles is rejected
      const badFile = await client.callTool("browser_execute", {
        code: `await browser.setInputFiles("#file-input", ["/etc/passwd"]);`,
      });
      assert.equal(badFile.result?.isError, true);
      assert.match(badFile.result.content[0].text, /unstaged/i);

      // 5. Runaway CPU loop after await aborts cleanly while sibling session keeps working
      const [loopRes, sibRes] = await Promise.all([
        client.callTool("browser_execute", {
          code: `await browser.sleep(30); while (true) {}`,
        }),
        sibling.callTool("browser_execute", {
          code: `await browser.goto(${JSON.stringify(fixtureUrl)}); return await browser.title();`,
        }),
      ]);
      assert.equal(loopRes.result?.isError, true);
      assert.match(loopRes.result.content[0].text, /run_code_timeout/i);
      assert.ok(!sibRes.error && !sibRes.result?.isError);
      assert.equal(JSON.parse(sibRes.result.content[0].text).result, "E2E Fixture");

      // 6. In-process subagent/swarm multi-context isolation over ONE stdio client + browser_close_context
      const [ctxA, ctxB] = await Promise.all([
        client.callTool("browser_execute", {
          context: "swarm-a",
          code: `
            await browser.goto(${JSON.stringify(fixtureUrl)});
            await browser.eval(() => { localStorage.setItem("k", "A"); document.cookie = "c=A"; });
            return await browser.eval(() => ({ k: localStorage.getItem("k"), c: document.cookie }));
          `,
        }),
        client.callTool("browser_execute", {
          context: "swarm-b",
          code: `
            await browser.goto(${JSON.stringify(fixtureUrl)});
            await browser.eval(() => { localStorage.setItem("k", "B"); document.cookie = "c=B"; });
            return await browser.eval(() => ({ k: localStorage.getItem("k"), c: document.cookie }));
          `,
        }),
      ]);
      assert.ok(!ctxA.error && !ctxA.result?.isError, `swarm-a failed: ${JSON.stringify(ctxA)}`);
      assert.ok(!ctxB.error && !ctxB.result?.isError, `swarm-b failed: ${JSON.stringify(ctxB)}`);
      assert.deepEqual(JSON.parse(ctxA.result.content[0].text).result, { k: "A", c: "c=A" });
      assert.deepEqual(JSON.parse(ctxB.result.content[0].text).result, { k: "B", c: "c=B" });

      const verifyA = await client.callTool("browser_execute", {
        context: "swarm-a",
        code: `return await browser.eval(() => ({ k: localStorage.getItem("k"), c: document.cookie }));`,
      });
      assert.deepEqual(JSON.parse(verifyA.result.content[0].text).result, { k: "A", c: "c=A" });

      const closeA = await client.callTool("browser_close_context", { context: "swarm-a" });
      const closeB = await client.callTool("browser_close_context", { context: "swarm-b" });
      assert.equal(JSON.parse(closeA.result.content[0].text).closed, true);
      assert.equal(JSON.parse(closeB.result.content[0].text).closed, true);
    } finally {
      await Promise.all([client.closeGraceful(), sibling.closeGraceful()]);
    }
    await waitForZeroSessions();
  } finally {
    server.close();
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(dlDir, { recursive: true, force: true });
  }
});

test("E2E-12: FE dev localhost forwarding (HTTP + WebSocket HMR) and fail-closed unlisted port rejection", async () => {
  const rawKey = readPrimaryConnectKey();

  // Allowed local dev server (bound strictly to 127.0.0.1) with HTTP + WebSocket HMR endpoint
  const allowedSrv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><title>Local Vite Dev</title><h1 id="dev-h1">DEV-SERVER-OK</h1>`);
  });
  allowedSrv.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (!key) {
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    const payload = Buffer.from("hmr-pong", "utf8");
    socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
  });

  // Blocked local service on a different port NOT listed in --local-ports
  const blockedSrv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("SECRET-LOCAL-SERVICE");
  });

  await Promise.all([
    new Promise((resolve) => allowedSrv.listen(0, "127.0.0.1", resolve)),
    new Promise((resolve) => blockedSrv.listen(0, "127.0.0.1", resolve)),
  ]);
  const allowedPort = allowedSrv.address().port;
  const blockedPort = blockedSrv.address().port;

  try {
    const client = spawnMCP({
      ssh: "local",
      localPorts: String(allowedPort),
      env: { AGBR_KEY: rawKey },
    });
    try {
      await client.init();

      // 1. Remote Chromium accesses client http://localhost:<allowedPort> AND WebSocket ws://localhost:<allowedPort>/hmr
      const okRes = await client.callTool("browser_execute", {
        code: `
          await browser.goto("http://localhost:${allowedPort}/");
          const h1 = await browser.text("#dev-h1");
          const hmr = await browser.eval(\`async (p) => new Promise((resolve, reject) => {
            const ws = new WebSocket("ws://localhost:" + p + "/hmr");
            const t = setTimeout(() => reject("ws-timeout"), 5000);
            ws.onmessage = (e) => { clearTimeout(t); ws.close(); resolve(e.data); };
            ws.onerror = () => { clearTimeout(t); reject("ws-error"); };
          })\`, ${allowedPort});
          return { h1, hmr };
        `,
      });
      assert.ok(!okRes.error && !okRes.result?.isError, `localhost dev access failed: ${JSON.stringify(okRes)}`);
      const okData = JSON.parse(okRes.result.content[0].text);
      assert.equal(okData.result.h1, "DEV-SERVER-OK");
      assert.equal(okData.result.hmr, "hmr-pong");

      // 2. Unlisted localhost port MUST be rejected fail-closed
      const blockedRes = await client.callTool("browser_execute", {
        code: `
          await browser.goto("http://localhost:${blockedPort}/", { timeout: 5000 });
          return await browser.text();
        `,
      });
      const blockedText = JSON.stringify(blockedRes);
      assert.ok(
        blockedRes.result?.isError || !blockedText.includes("SECRET-LOCAL-SERVICE"),
        `unlisted localhost port ${blockedPort} must NOT be reachable: ${blockedText}`
      );
    } finally {
      await client.closeGraceful();
    }
    await waitForZeroSessions();
  } finally {
    allowedSrv.close();
    blockedSrv.close();
  }
});

test("E2E-13: Loopback Split-TLS (wss://127.0.0.1 + https://127.0.0.1 via --local-ca & --local-tls-spki) and per-context LNA isolation", async () => {
  const rawKey = readPrimaryConnectKey();
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-e2e-tls-"));

  const sh = (cmd, args) => execFileSync(cmd, args, { stdio: "pipe" });

  // 1. Independent workstation RSA-2048 CA + leaf (SAN IP:127.0.0.1, DNS:localhost), NEVER imported into agbr-browser.
  const caKey = path.join(certDir, "ca.key");
  const caPem = path.join(certDir, "ca.pem");
  fs.writeFileSync(
    path.join(certDir, "ca.cnf"),
    "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Workstation Local Root CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
  );
  sh("openssl", ["genrsa", "-out", caKey, "2048"]);
  sh("openssl", ["req", "-x509", "-new", "-nodes", "-key", caKey, "-sha256", "-days", "2", "-config", path.join(certDir, "ca.cnf"), "-out", caPem]);

  const leafKey = path.join(certDir, "leaf.key");
  const leafCsr = path.join(certDir, "leaf.csr");
  const leafPem = path.join(certDir, "leaf.pem");
  fs.writeFileSync(
    path.join(certDir, "leaf.ext"),
    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
  );
  sh("openssl", ["genrsa", "-out", leafKey, "2048"]);
  sh("openssl", ["req", "-new", "-key", leafKey, "-subj", "/CN=127.0.0.1", "-out", leafCsr]);
  sh("openssl", ["x509", "-req", "-in", leafCsr, "-CA", caPem, "-CAkey", caKey, "-CAcreateserial", "-days", "2", "-sha256", "-extfile", path.join(certDir, "leaf.ext"), "-out", leafPem]);

  // 2. Legacy self-signed CA:FALSE leaf with NO SAN verified exclusively via --local-tls-spki pin.
  const legKey = path.join(certDir, "legacy.key");
  const legPem = path.join(certDir, "legacy.pem");
  fs.writeFileSync(
    path.join(certDir, "legacy.cnf"),
    "[req]\ndistinguished_name=dn\nx509_extensions=v3_leaf\nprompt=no\n[dn]\nCN=Legacy SelfSigned Service\n[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
  );
  sh("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", legKey]);
  sh("openssl", ["req", "-new", "-x509", "-sha256", "-days", "2", "-key", legKey, "-config", path.join(certDir, "legacy.cnf"), "-out", legPem]);
  const legPubDer = crypto.createPublicKey(fs.readFileSync(legPem)).export({ type: "spki", format: "der" });
  const legSpkiPin = "sha256/" + crypto.createHash("sha256").update(legPubDer).digest("base64");

  const attachEchoWS = (srv, tag) => {
    srv.on("upgrade", (req, socket) => {
      socket.on("error", () => {});
      const key = req.headers["sec-websocket-key"];
      if (!key) {
        socket.destroy();
        return;
      }
      const accept = crypto
        .createHash("sha1")
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest("base64");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );
      socket.on("data", (buf) => {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        if (opcode === 0x08) {
          socket.end();
          return;
        }
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          len = buf.readUInt16BE(2);
          offset = 4;
        }
        let mask = null;
        if (masked) {
          mask = buf.subarray(offset, offset + 4);
          offset += 4;
        }
        const msg = Buffer.alloc(len);
        for (let i = 0; i < len; i += 1) {
          msg[i] = masked ? buf[offset + i] ^ mask[i % 4] : buf[offset + i];
        }
        const reply = Buffer.from(JSON.stringify({ tag, path: req.url, echo: msg.toString("utf8") }));
        const hdr =
          reply.length < 126
            ? Buffer.from([0x81, reply.length])
            : Buffer.from([0x81, 126, (reply.length >> 8) & 0xff, reply.length & 0xff]);
        socket.write(Buffer.concat([hdr, reply]));
      });
    });
  };

  const caDaemon = https.createServer(
    { key: fs.readFileSync(leafKey), cert: fs.readFileSync(leafPem) },
    (req, res) => {
      if (req.url === "/health") {
        res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*" });
        res.end(JSON.stringify({ ok: true, mode: "ca" }));
        return;
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><title>Local TLS Origin</title><h1 id=\"tls-h1\">TLS-BRIDGE-OK</h1>");
    }
  );
  attachEchoWS(caDaemon, "ca-wss");

  const spkiDaemon = https.createServer(
    { key: fs.readFileSync(legKey), cert: fs.readFileSync(legPem) },
    (_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*" });
      res.end(JSON.stringify({ ok: true, mode: "spki" }));
    }
  );
  attachEchoWS(spkiDaemon, "spki-wss");

  await Promise.all([
    new Promise((resolve) => caDaemon.listen(0, "127.0.0.1", resolve)),
    new Promise((resolve) => spkiDaemon.listen(0, "127.0.0.1", resolve)),
  ]);
  const caPort = caDaemon.address().port;
  const spkiPort = spkiDaemon.address().port;

  try {
    const clientWithLocal = spawnMCP({
      ssh: "local",
      localPorts: `${caPort},${spkiPort}`,
      localCa: caPem,
      localTlsSpki: legSpkiPin,
      env: { AGBR_KEY: rawKey },
    });
    const siblingNoLocal = spawnMCP({
      ssh: "local",
      env: { AGBR_KEY: rawKey },
    });
    try {
      await Promise.all([clientWithLocal.init(), siblingNoLocal.init()]);

      // 1. Remote Chromium loads https://127.0.0.1:<caPort> with ignoreHTTPSErrors:false, verifies
      // per-context loopback-network=granted (local-network stays prompt), and completes WSS + HTTPS
      // calls against both --local-ca and --local-tls-spki daemons.
      const res = await clientWithLocal.callTool("browser_execute", {
        code: `
          await browser.goto("https://127.0.0.1:${caPort}/");
          const h1 = await browser.text("#tls-h1");
          const probe = await browser.eval(\`async ({ caPort, spkiPort }) => {
            const loopbackPerm = (await navigator.permissions.query({ name: "loopback-network" })).state;
            const localPerm = (await navigator.permissions.query({ name: "local-network" })).state;
            const caHealth = await (await fetch("https://127.0.0.1:" + caPort + "/health")).json();
            const spkiHealth = await (await fetch("https://127.0.0.1:" + spkiPort + "/health")).json();
            const runWs = (url) => new Promise((resolve, reject) => {
              const ws = new WebSocket(url);
              const t = setTimeout(() => reject("ws-timeout:" + url), 6000);
              ws.onopen = () => ws.send("payload-ok");
              ws.onmessage = (e) => { clearTimeout(t); ws.close(); resolve(JSON.parse(e.data)); };
              ws.onerror = () => { clearTimeout(t); reject("ws-error:" + url); };
            });
            const wssIpv4 = await runWs("wss://127.0.0.1:" + caPort + "/sign");
            const wssLocalhost = await runWs("wss://localhost:" + caPort + "/sign");
            const wssSpki = await runWs("wss://127.0.0.1:" + spkiPort + "/legacy");
            return { loopbackPerm, localPerm, caHealth, spkiHealth, wssIpv4, wssLocalhost, wssSpki };
          }\`, { caPort: ${caPort}, spkiPort: ${spkiPort} });
          return { h1, probe };
        `,
      });
      assert.ok(!res.error && !res.result?.isError, `Loopback Split-TLS failed: ${JSON.stringify(res)}`);
      const data = JSON.parse(res.result.content[0].text).result;
      assert.equal(data.h1, "TLS-BRIDGE-OK");
      assert.equal(data.probe.loopbackPerm, "granted");
      assert.equal(data.probe.localPerm, "prompt");
      assert.equal(data.probe.caHealth.mode, "ca");
      assert.equal(data.probe.spkiHealth.mode, "spki");
      assert.equal(data.probe.wssIpv4.tag, "ca-wss");
      assert.equal(data.probe.wssIpv4.echo, "payload-ok");
      assert.equal(data.probe.wssLocalhost.tag, "ca-wss");
      assert.equal(data.probe.wssSpki.tag, "spki-wss");

      // 2. Sibling tunnel WITHOUT --local-ports stays isolated (cannot reach 127.0.0.1:<caPort>).
      const sibBlocked = await siblingNoLocal.callTool("browser_execute", {
        code: `await browser.goto("https://127.0.0.1:${caPort}/", { timeout: 5000 });`,
      });
      assert.equal(sibBlocked.result?.isError, true, `sibling without localPorts must not reach 127.0.0.1:${caPort}`);
    } finally {
      await Promise.all([clientWithLocal.closeGraceful(), siblingNoLocal.closeGraceful()]);
    }
    await waitForZeroSessions();
  } finally {
    caDaemon.close();
    spkiDaemon.close();
    fs.rmSync(certDir, { recursive: true, force: true });
  }
});

test("E2E-15: a dropped connection keeps the agent's browser and never repeats a call that may have run", async () => {
  const { server, port } = await startTestHTTPServer();
  const profiles = JSON.parse(fs.readFileSync(PROFILES_FILE, "utf8"));
  const gatewayPort = profiles.profiles.local.remotePort || 9300;
  const sockets = new Set();
  const relay = net.createServer((client) => {
    const upstream = net.connect(gatewayPort, "127.0.0.1");
    for (const [from, to] of [[client, upstream], [upstream, client]]) {
      sockets.add(from);
      from.pipe(to);
      from.on("error", () => to.destroy());
      from.on("close", () => {
        sockets.delete(from);
        to.destroy();
      });
    }
  });
  await new Promise((resolve) => relay.listen(0, "127.0.0.1", resolve));
  const cut = () => sockets.forEach((s) => s.destroy());

  const tmpProfiles = path.join(os.tmpdir(), `agbr-drop-profiles-${Date.now()}.json`);
  profiles.profiles.relay = { ...profiles.profiles.local, remotePort: relay.address().port };
  fs.writeFileSync(tmpProfiles, JSON.stringify(profiles, null, 2), { mode: 0o600 });

  const agent = spawnMCP({ profile: "relay", profilesFile: tmpProfiles });
  const run = (code) => agent.callTool("browser_execute", { code });
  const readClicks = `return await browser.eval(() => document.getElementById("click-count").textContent + "/" + document.cookie);`;
  try {
    await agent.init();
    const setup = await run(`await browser.goto("http://${FIXTURE_HOST}:${port}/");
await browser.eval(() => { document.cookie = "login=kept"; document.getElementById("click-btn").click(); });
return "ready";`);
    assert.ok(!setup.error && !setup.result?.isError, `setup failed: ${JSON.stringify(setup)}`);

    cut();
    const afterIdleDrop = await run(readClicks);
    assert.match(JSON.stringify(afterIdleDrop), /1\/login=kept/, "the page and its login must survive a drop between calls");

    const interrupted = run(`await browser.eval(() => document.getElementById("click-btn").click());
await browser.eval(() => new Promise((resolve) => setTimeout(resolve, 8000)));
return "finished";`);
    await sleep(2500);
    cut();
    assert.match(JSON.stringify(await interrupted), /same browser is still open/);
    let afterMidCallDrop = await run(readClicks);
    for (let i = 0; i < 20 && JSON.stringify(afterMidCallDrop).includes("session_busy"); i++) {
      await sleep(500); // the interrupted step is still finishing in the page
      afterMidCallDrop = await run(readClicks);
    }
    assert.match(JSON.stringify(afterMidCallDrop), /2\/login=kept/, "the interrupted call must have run exactly once");
  } finally {
    await agent.closeGraceful();
    relay.close();
    cut();
    server.close();
    fs.rmSync(tmpProfiles, { force: true });
  }
  await waitForZeroSessions();
});

// Opens `agbr ui` for a profile, exchanges its one-time nonce for the session cookie, and returns
// the session list that Live View would render for that profile's connect key.
async function listLiveSessionsViaUI(profile, profilesFile) {
  const proc = spawn(BIN, ["ui", "--profile", profile, "--profiles-file", profilesFile, "--no-open"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (d) => {
    stderr += d.toString("utf8");
  });
  const exited = new Promise((resolve) => proc.on("exit", resolve));
  try {
    const nonceUrl = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`agbr ui did not print URL: ${stderr}`)), 15000);
      readline.createInterface({ input: proc.stdout }).on("line", (line) => {
        const m = line.match(/(http:\/\/127\.0\.0\.1:\d+\/\?nonce=\S+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      proc.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`agbr ui exited early (${code}): ${stderr}`));
      });
    });
    const boot = await fetch(nonceUrl, { redirect: "manual" });
    const cookie = String(boot.headers.get("set-cookie") || "").split(";")[0];
    assert.ok(cookie, `expected Live View session cookie from ${profile}`);
    const res = await fetch(new URL("/api/live/sessions", nonceUrl), {
      headers: { Cookie: cookie, "Sec-Fetch-Site": "same-origin" },
    });
    assert.equal(res.status, 200, `expected 200 from /api/live/sessions for ${profile}`);
    return await res.json();
  } finally {
    proc.kill("SIGTERM");
    await exited;
  }
}

test("E2E-14: Live View session visibility follows the connect key clientId (same key shares, other key isolated)", async () => {
  const tmpProfiles = path.join(os.tmpdir(), `agbr-visibility-profiles-${Date.now()}.json`);
  const sessionName = `e2e14-${crypto.randomBytes(4).toString("hex")}`;
  let otherKid = "";
  const agent = spawnMCP({ profile: "local" });
  try {
    const createOut = execFileSync(BIN, ["keys", "create", "--state-dir", STATE_DIR, "--label", "e2e-14-other"], {
      encoding: "utf8",
    });
    const kidMatch = createOut.match(/kid=([a-z2-7]{8})/);
    otherKid = kidMatch ? kidMatch[1] : "";
    const rawKeyMatch = createOut.match(/(agbr_v1_[a-z2-7]{8}_[A-Za-z0-9_-]{43})/);
    // Never echo createOut: it contains the raw connect key and would land in CI logs.
    assert.ok(kidMatch && rawKeyMatch, "failed parsing `agbr keys create` output (kid or raw key not found)");
    await sleep(2500);

    const baseProfiles = JSON.parse(fs.readFileSync(PROFILES_FILE, "utf8"));
    baseProfiles.profiles.other = { ...baseProfiles.profiles.local, connectKey: rawKeyMatch[1] };
    fs.writeFileSync(tmpProfiles, JSON.stringify(baseProfiles, null, 2), { mode: 0o600 });

    await agent.init();
    const run = await agent.callTool("browser_execute", {
      code: `await browser.setSessionName(${JSON.stringify(sessionName)});
await browser.goto("data:text/html,<title>e2e14</title>");
return "ok";`,
    });
    assert.ok(!run.error && !run.result?.isError, `agent setup failed: ${JSON.stringify(run)}`);

    // A second client process on the SAME key stands in for another machine sharing the key.
    const sameKey = await listLiveSessionsViaUI("local", PROFILES_FILE);
    assert.ok(
      (sameKey.sessions || []).some((s) => s.sessionName === sessionName),
      `same-key Live View must list ${sessionName}: ${JSON.stringify(sameKey.sessions?.map((s) => s.sessionName))}`
    );

    const otherKey = await listLiveSessionsViaUI("other", tmpProfiles);
    assert.ok(
      !(otherKey.sessions || []).some((s) => s.sessionName === sessionName),
      `a different key (default clientId) must NOT list ${sessionName}`
    );
  } finally {
    await agent.closeGraceful();
    if (otherKid) execFileSync(BIN, ["keys", "revoke", otherKid, "--state-dir", STATE_DIR], { encoding: "utf8" });
    fs.rmSync(tmpProfiles, { force: true });
  }
});

// Memory held outside Chromium but inside its cgroup: real pressure that ends when stdin closes, or after 2 minutes.
const BALLAST_SCRIPT = `const held = [];
for (let left = Number(process.argv[1]); left > 0; left -= 32) held.push(Buffer.alloc(Math.min(32, left) * 1048576, 1));
process.stdin.on("end", () => process.exit(0));
process.stdin.resume();
setTimeout(() => process.exit(0), 120000);`;

// Asks the named container for its own health, over its private socket.
const HEALTH_SCRIPT = `require("node:http").get({ socketPath: process.env.AGBR_IPC_SOCKET || "/run/agbr-ipc/browser.sock",
path: "/internal/health", timeout: 5000 }, (res) => res.pipe(process.stdout));`;

// Health only: countBrowserFilesDirs() is bound to the default container name, which a private trial need not use.
async function waitForHealth(reached, what, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let body;
  while (Date.now() < deadline) {
    body = (await fetchHealth()).body;
    if (reached(body)) return;
    await sleep(250);
  }
  assert.fail(`${what}: ${JSON.stringify({ memoryUsedMiB: body?.memoryUsedMiB, sessions: body?.sessions })}`);
}

test("E2E-16: a memory refusal leaves running sessions usable and admits again after recovery", {
  skip: !process.env.AGBR_E2E_MEMORY_PRESSURE && "set AGBR_E2E_MEMORY_PRESSURE=<private trial browser container>; it fills that container",
  timeout: 180_000,
}, async (t) => {
  const target = pressureTarget(process.env.AGBR_E2E_MEMORY_PRESSURE);
  await waitForHealth((body) => body.sessions?.active === 0, "the trial stack must have no sessions", 40_000);
  const { server, port } = await startTestHTTPServer();
  let client = null;
  let ballast = null;
  // Runs after a failure, a skip or a timeout too.
  t.after(async () => {
    await ballast?.release();
    await client?.closeGraceful(5000);
    server.closeAllConnections();
    server.close();
  });
  const fixtureUrl = `http://${FIXTURE_HOST}:${port}/`;
  client = spawnMCP({ profile: "local" });
  const run = (context, code) => client.callTool("browser_execute", { context, code });
  const value = (res) => JSON.parse(res.result.content[0].text).result;
  const succeeds = async (context, code) => {
    const res = await run(context, code);
    assert.equal(classifyToolFailure(res), null, JSON.stringify(res));
    return value(res);
  };

  await client.init();
  // Loading an http page ends each startup reservation, so only the ballast decides the next admission.
  await succeeds("mem-kept", `await browser.goto(${JSON.stringify(fixtureUrl)}); await browser.eval(() => { window.kept = 7; }); return 1;`);
  await succeeds("mem-spare", `await browser.goto(${JSON.stringify(fixtureUrl)}); return 1;`);

  const { body } = await fetchHealth();
  const inTarget = JSON.parse(execFileSync("docker", ["exec", target, "node", "-e", HEALTH_SCRIPT], { encoding: "utf8", timeout: 10_000 }));
  assert.ok(sameBrowser(body, inTarget) && inTarget.sessions?.active === body.sessions?.active,
    `${target} is not the browser behind ${HEALTH_URL}; refusing to fill it`);
  const mib = ballastMiB(body);
  if (!mib) return t.skip(`no safe ballast: ${body.memoryUsedMiB}/${body.memoryLimitMiB} MiB, threshold ${body.thresholds?.memoryAdmissionPct}%`);
  const ceilingMiB = (body.memoryLimitMiB * body.thresholds.memoryAdmissionPct) / 100;
  ballast = holdProcess("docker", ["exec", "-i", target, "node", "-e", BALLAST_SCRIPT, String(mib)]);
  await waitForHealth((now) => now.memoryUsedMiB >= ceilingMiB - 225, "the ballast did not show up in browser memory");

  const askedAt = Date.now();
  const refused = await run("mem-late", "return await browser.url();");
  assert.equal(classifyToolFailure(refused), "memory_limit_reached", JSON.stringify(refused));
  // Far below the 30 s queue timeout; the server's 1 s budget plus bridge transport.
  assert.ok(Date.now() - askedAt < 3000, `refusal took ${Date.now() - askedAt}ms`);

  assert.equal(await succeeds("mem-kept", "return await browser.eval(() => window.kept);"), 7);
  const tab = await run("mem-kept", "await browser.newTab(); return 1;");
  assert.equal(classifyToolFailure(tab), "memory_limit_reached", JSON.stringify(tab));
  assert.equal(await succeeds("mem-kept", "return (await browser.tabs()).length;"), 1);
  const closed = await client.callTool("browser_close_context", { context: "mem-spare" });
  assert.equal(JSON.parse(closed.result.content[0].text).closed, true);

  await ballast.release();
  await waitForHealth((now) => now.memoryUsedMiB < ceilingMiB - 500, "browser memory did not come back down");
  let admitted = await run("mem-late", "return await browser.url();");
  for (const deadline = Date.now() + 30_000; classifyToolFailure(admitted) === "memory_limit_reached" && Date.now() < deadline;) {
    await sleep(500); // settling headroom from the earlier work is still reserved
    admitted = await run("mem-late", "return await browser.url();");
  }
  assert.equal(classifyToolFailure(admitted), null, JSON.stringify(admitted));
  assert.equal(await succeeds("mem-kept", "return await browser.eval(() => window.kept);"), 7);
  await client.closeGraceful(5000);
  await waitForHealth((now) => now.sessions?.active === 0, "sessions were left behind", 40_000);
});
