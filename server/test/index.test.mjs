// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AdmissionController } from "../src/admission.mjs";
import { ERROR_CODES, LAYERS } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";
import { createBrowserServer } from "../src/index.mjs";
import { McpHost } from "../src/mcp-host.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(__dirname, "..", "..", "contracts", "fixtures");

function udsRequest(socketPath, { method = "GET", path: reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const buf = Buffer.concat(chunks);
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: buf.toString("utf8"),
          json: () => JSON.parse(buf.toString("utf8")),
        });
      });
    });
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test("Node golden fixtures parity check against contracts/fixtures/*.json", () => {
  const errorsFixture = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, "errors.json"), "utf8"));
  assert.deepEqual(errorsFixture.layers, Object.values(LAYERS));
  const fixtureCodes = Object.values(errorsFixture.codesByLayer).flat().sort();
  const runtimeCodes = Object.values(ERROR_CODES).sort();
  assert.deepEqual(runtimeCodes, fixtureCodes, "ERROR_CODES must match all canonical codes in contracts/fixtures/errors.json");
  assert.equal(errorsFixture.examples.length, 7);

  const apiFixture = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, "internal-api.json"), "utf8"));
  assert.equal(apiFixture.version, 1);
  assert.equal(apiFixture.health.playwrightVersion, "1.66.0");
  assert.ok(apiFixture.trustedHeaders.includes("X-AGBR-Client-Id"));
  assert.ok(apiFixture.trustedHeaders.includes("X-AGBR-Tunnel-Id"));
  assert.ok(apiFixture.trustedHeaders.includes("X-AGBR-Has-Local-Ports"));
  assert.equal(apiFixture.vpnRulesRequest.loopbackTls, true);
  assert.ok(apiFixture.loopbackCARequest.certPem.includes("BEGIN CERTIFICATE"));
  assert.equal(apiFixture.tunnelLocalPortsRequest.hasLocalPorts, true);
  assert.equal(apiFixture.modeBDialRequest.tls, true);
  assert.equal(apiFixture.modeBDialRequest.serverName, "localhost");
  assert.deepEqual(apiFixture.modeBDialRequest.alpn, ["h2", "http/1.1"]);
  assert.equal(apiFixture.modeBDialAckOk.tls, true);
  assert.equal(apiFixture.modeBDialAckOk.negotiatedAlpn, "http/1.1");
  assert.equal(apiFixture.takeoverWaitResponse.status, "released");
  assert.equal(apiFixture.takeoverWaitResponse.humanActions.inputs[0].redacted, true);
  assert.equal(apiFixture.liveIdleClosedResponse.idleClosed, true);
  assert.equal(apiFixture.liveIdleClosedResponse.idleTimeoutSec, 300);

  const cfgFixture = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, "config.json"), "utf8"));
  assert.equal(cfgFixture.keysFile.version, 1);
  assert.equal(cfgFixture.profilesFile.version, 1);
  const localProfile = cfgFixture.profilesFile.profiles.local;
  assert.deepEqual(localProfile.localPorts, [3000, 8443]);
  assert.equal(localProfile.localCa.length, 1);
  assert.equal(localProfile.localTlsSpki.length, 1);
  assert.deepEqual(localProfile.localTlsInsecurePorts, [8444]);
});

test("createBrowserServer serves UDS 0660 routes (/internal/health, /mcp, /sessions/:id/files, /api/live/*, /internal/tunnels/:id)", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-uds-test-"));
  const socketPath = path.join(tmpDir, "browser.sock");
  const filesDir = path.join(tmpDir, "files");

  const files = new FileStagingStore({ baseDir: filesDir, readFreeMiB: () => 4096 });
  const admission = new AdmissionController({
    filesDir,
    memoryAdmissionPct: 80,
    shmAdmissionPct: 80,
    minFilesFreeMiB: 1024,
    maxSessions: 0,
    readMemory: () => ({ source: "cgroup-v2", workingSetBytes: 256 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 12.5 }),
    readShm: () => ({ usedBytes: 0, totalBytes: 1024 * 1024 * 1024, usedPct: 0 }),
    readCpu: () => ({ source: "cgroup-v2", cpuPct: 0, cpuCores: 4 }),
    readLoadAvg1m: () => 0.42,
    readFilesFreeMiB: () => 4096,
  });
  const mockPool = {
    startVerified: async () => {},
    stats: () => ({ warm: 1, active: 1, max: 6, draining: 0, total: 1 }),
    acquireContext: async () => ({ context: { pages: () => [] }, release: async () => {} }),
    close: async () => {},
  };
  const mcpHost = new McpHost({
    admission,
    pool: mockPool,
    files,
    toolMode: "classic",
    createConnection: async () => ({ connect: async () => {}, close: async () => {} }),
    createTransport: (sessionId) => ({
      handleRequest: async (_req, res, body) => {
        res.setHeader("Mcp-Session-Id", sessionId);
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
      },
      close: async () => {},
    }),
  });

  const app = createBrowserServer({ socketPath, filesBaseDir: filesDir, files, admission, pool: mockPool, mcpHost });
  await app.start();

  try {
    // 1. Socket mode is 0660
    const mode = fs.statSync(socketPath).mode & 0o777;
    assert.equal(mode, 0o660);

    // 2. GET /internal/health matches golden shape & enriched telemetry (including zero-valid fields)
    const health = await udsRequest(socketPath, { path: "/internal/health" });
    assert.equal(health.status, 200);
    const hj = health.json();
    assert.equal(hj.ok, true);
    assert.equal(hj.protocolVersion, 1);
    assert.equal(hj.workers.warm, 1);
    assert.equal(hj.workers.max, 6);
    assert.equal(hj.workers.draining, 0);
    assert.equal(hj.memoryUsedMiB, 256);
    assert.equal(hj.memoryLimitMiB, 2048);
    assert.equal(hj.memorySource, "cgroup-v2");
    assert.equal(hj.shmUsedMiB, 0);
    assert.equal(hj.shmTotalMiB, 1024);
    assert.equal(hj.cpuPct, 0);
    assert.equal(hj.cpuCores, 4);
    assert.equal(hj.loadAvg1m, 0.42);
    assert.equal(typeof hj.uptimeSec, "number");
    assert.deepEqual(hj.thresholds, {
      memoryAdmissionPct: 80,
      shmAdmissionPct: 80,
      minFilesFreeMiB: 1024,
      maxSessions: 0,
    });
    assert.equal(hj.filesFreeMiB, 4096);

    // 3. POST /mcp initialize
    const init = await udsRequest(socketPath, {
      method: "POST",
      path: "/mcp",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "client-uds",
        "X-AGBR-Tunnel-Id": "tun-uds",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(init.status, 200);
    const sid = init.headers["mcp-session-id"];
    assert.ok(sid);

    // 4. Upload file to /sessions/:id/files
    const up = await udsRequest(socketPath, {
      method: "POST",
      path: `/sessions/${sid}/files`,
      headers: {
        "X-AGBR-Client-Id": "client-uds",
        "X-AGBR-Filename": "sample.txt",
      },
      body: "hello-uds",
    });
    assert.equal(up.status, 201);
    assert.equal(up.json().sizeBytes, 9);

    // Cross-client upload rejected
    const forbiddenUp = await udsRequest(socketPath, {
      method: "POST",
      path: `/sessions/${sid}/files`,
      headers: {
        "X-AGBR-Client-Id": "other-client",
        "X-AGBR-Filename": "sample.txt",
      },
      body: "nope",
    });
    assert.equal(forbiddenUp.status, 403);

    // 5. Live sessions: hide unused non-browser sessions, then filter active browser sessions by clientId
    const liveBeforeBrowser = await udsRequest(socketPath, {
      path: "/api/live/sessions",
      headers: { "X-AGBR-Client-Id": "client-uds" },
    });
    assert.equal(liveBeforeBrowser.status, 200);
    assert.equal(liveBeforeBrowser.json().sessions.length, 0, "idle session without browser must not appear on Live View");

    // Materialize a browser context/page on sid -> now appears on Live View for owning clientId only.
    const sessObj = app.mcpHost.sessions.get(sid);
    sessObj.context = {
      pages: () => [{ url: () => "https://example.com/", title: async () => "Example", isClosed: () => false, viewportSize: () => ({ width: 1280, height: 800 }) }],
    };

    const liveA = await udsRequest(socketPath, {
      path: "/api/live/sessions",
      headers: { "X-AGBR-Client-Id": "client-uds" },
    });
    assert.equal(liveA.status, 200);
    assert.equal(liveA.json().sessions.length, 1);
    assert.equal(liveA.json().sessions[0].id, sid);

    const liveOther = await udsRequest(socketPath, {
      path: "/api/live/sessions",
      headers: { "X-AGBR-Client-Id": "other-client" },
    });
    assert.equal(liveOther.status, 200);
    assert.equal(liveOther.json().sessions.length, 0);

    // 6. Takeover Lock, Rename & Heartbeat routes + Cache-Control: no-store
    const ren = await udsRequest(socketPath, {
      method: "POST",
      path: `/api/live/rename/${sid}`,
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "client-uds" },
      body: JSON.stringify({ sessionName: "checkout-qa" }),
    });
    assert.equal(ren.status, 200);
    assert.equal(ren.headers["cache-control"], "no-store");
    assert.equal(ren.json().sessionName, "checkout-qa");

    const hb = await udsRequest(socketPath, {
      method: "POST",
      path: "/api/live/heartbeat",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "client-uds" },
      body: JSON.stringify({ sessionIds: [sid, "missing-id"] }),
    });
    assert.equal(hb.status, 200);
    assert.equal(hb.headers["cache-control"], "no-store");
    assert.deepEqual(hb.json().extended, [sid]);
    assert.deepEqual(hb.json().expired, ["missing-id"]);

    const tk = await udsRequest(socketPath, {
      method: "POST",
      path: `/api/live/takeover/${sid}`,
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "client-uds" },
      body: JSON.stringify({ active: true, viewerId: "v-uds" }),
    });
    assert.equal(tk.status, 200);
    assert.equal(tk.headers["cache-control"], "no-store");
    assert.equal(tk.json().active, true);

    // 7. Defense-in-depth: path traversal and client-originated /internal/* calls rejected with 403
    const traversal = await udsRequest(socketPath, {
      method: "DELETE",
      path: "/api/live/../../internal/tunnels/tun-uds",
      headers: { "X-AGBR-Client-Id": "client-uds" },
    });
    assert.equal(traversal.status, 403);

    const proxiedInternal = await udsRequest(socketPath, {
      method: "DELETE",
      path: "/internal/tunnels/tun-uds",
      headers: { "X-AGBR-Client-Id": "client-uds", "X-AGBR-Tunnel-Id": "tun-uds" },
    });
    assert.equal(proxiedInternal.status, 403);

    // 8. DELETE /internal/tunnels/:tunnelId from gateway (no client headers) reaps session
    const delTun = await udsRequest(socketPath, {
      method: "DELETE",
      path: "/internal/tunnels/tun-uds",
    });
    assert.equal(delTun.status, 204);

    const afterReap = await udsRequest(socketPath, {
      path: "/api/live/sessions",
      headers: { "X-AGBR-Client-Id": "client-uds" },
    });
    assert.equal(afterReap.json().sessions.length, 0);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("agbr-browser internal loopback-ca and tunnel local-ports routes enforce /internal isolation and update sessions", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-index-loopback-"));
  const socketPath = path.join(tmpDir, "browser.sock");
  const filesDir = path.join(tmpDir, "files");

  let drainCalls = 0;
  const installedPems = [];
  const permUpdates = [];

  const mockTrustStore = {
    loadFromFile: () => ({ loaded: false, changed: false }),
    installPEM: (pem) => {
      const changed = !installedPems.includes(pem);
      if (changed) installedPems.push(pem);
      return { changed };
    },
  };
  const mockPool = {
    startVerified: async () => {},
    close: async () => {},
    drainIdleWorkers: async () => {
      drainCalls += 1;
    },
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    acquireContext: async ({ allowLoopbackNetwork }) => {
      permUpdates.push({ phase: "acquire", allowLoopbackNetwork });
      return {
        context: { pages: () => [], on: () => {}, off: () => {}, close: async () => {} },
        workerIndex: 0,
        setLoopbackPermission: async (granted) => {
          permUpdates.push({ phase: "toggle", granted });
          return true;
        },
        release: async () => {},
      };
    },
  };

  const app = createBrowserServer({
    socketPath,
    filesBaseDir: filesDir,
    pool: mockPool,
    trustStore: mockTrustStore,
    admission: new AdmissionController({
      filesDir,
      readMemory: () => ({ workingSetBytes: 200 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 10 }),
      readShmPct: () => 5,
      readFilesFreeMiB: () => 4096,
      minFilesFreeMiB: 100,
    }),
  });

  await app.start();
  try {
    // 1. Proxied client tunnel headers MUST be rejected on /internal/loopback-ca and /internal/tunnels/:id/local-ports.
    const spoofCA = await udsRequest(socketPath, {
      method: "POST",
      path: "/internal/loopback-ca",
      headers: { "X-AGBR-Client-Id": "client-a", "X-AGBR-Tunnel-Id": "tun-1" },
      body: JSON.stringify({ certPem: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n" }),
    });
    assert.equal(spoofCA.status, 403);

    const spoofLocal = await udsRequest(socketPath, {
      method: "PUT",
      path: "/internal/tunnels/tun-1/local-ports",
      headers: { "X-AGBR-Client-Id": "client-a", "X-AGBR-Tunnel-Id": "tun-1" },
      body: JSON.stringify({ hasLocalPorts: true }),
    });
    assert.equal(spoofLocal.status, 403);

    // 2. Internal gateway push installs PEM and drains idle workers only on change.
    const pem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
    const push1 = await udsRequest(socketPath, {
      method: "POST",
      path: "/internal/loopback-ca",
      body: JSON.stringify({ certPem: pem }),
    });
    assert.equal(push1.status, 200);
    assert.equal(push1.json().changed, true);
    assert.equal(drainCalls, 1);

    const push2 = await udsRequest(socketPath, {
      method: "POST",
      path: "/internal/loopback-ca",
      body: JSON.stringify({ certPem: pem }),
    });
    assert.equal(push2.status, 200);
    assert.equal(push2.json().changed, false);
    assert.equal(drainCalls, 1);

    // 3. Initialize session with X-AGBR-Has-Local-Ports: 1, materialize context, then toggle live via PUT.
    const init = await udsRequest(socketPath, {
      method: "POST",
      path: "/mcp",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tun-lp",
        "X-AGBR-Has-Local-Ports": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } },
      }),
    });
    assert.equal(init.status, 200);
    const sid = init.headers["mcp-session-id"];

    await udsRequest(socketPath, {
      method: "POST",
      path: "/mcp",
      headers: {
        "Content-Type": "application/json",
        "X-AGBR-Client-Id": "client-a",
        "X-AGBR-Tunnel-Id": "tun-lp",
        "Mcp-Session-Id": sid,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "browser_execute", arguments: { code: "return (await browser.tabs()).length;" } },
      }),
    });

    const toggleOff = await udsRequest(socketPath, {
      method: "PUT",
      path: "/internal/tunnels/tun-lp/local-ports",
      body: JSON.stringify({ hasLocalPorts: false }),
    });
    assert.equal(toggleOff.status, 200);

    assert.deepEqual(permUpdates, [
      { phase: "acquire", allowLoopbackNetwork: true },
      { phase: "toggle", granted: false },
    ]);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("POST /internal/loopback-ca serializes concurrent pushes and retries drain after transient failure", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-index-ca-race-"));
  const socketPath = path.join(tmpDir, "browser.sock");
  const filesDir = path.join(tmpDir, "files");

  let lastPem = "";
  let failFirstDrain = true;
  let drainAttempts = 0;
  let activeDrains = 0;
  let maxConcurrentDrains = 0;
  let releaseSecondDrain = null;

  const mockTrustStore = {
    loadFromFile: () => ({ loaded: false, changed: false }),
    installPEM: (pem) => {
      const changed = pem !== lastPem;
      lastPem = pem;
      return { changed, fingerprint: `fp:${pem.trim()}` };
    },
  };
  const mockPool = {
    startVerified: async () => {},
    close: async () => {},
    stats: () => ({ warm: 1, active: 1, total: 1 }),
    acquireContext: async () => ({ context: { pages: () => [] }, release: async () => {} }),
    drainIdleWorkers: async () => {
      drainAttempts += 1;
      activeDrains += 1;
      maxConcurrentDrains = Math.max(maxConcurrentDrains, activeDrains);
      try {
        if (failFirstDrain) {
          failFirstDrain = false;
          throw new Error("transient drain failure");
        }
        await new Promise((resolve) => {
          releaseSecondDrain = resolve;
          setTimeout(resolve, 60);
        });
      } finally {
        activeDrains -= 1;
      }
    },
  };

  const app = createBrowserServer({
    socketPath,
    filesBaseDir: filesDir,
    pool: mockPool,
    trustStore: mockTrustStore,
    admission: new AdmissionController({
      filesDir,
      readMemory: () => ({ workingSetBytes: 200 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 10 }),
      readShmPct: () => 5,
      readFilesFreeMiB: () => 4096,
      minFilesFreeMiB: 100,
    }),
  });
  await app.start();

  try {
    const pem = "-----BEGIN CERTIFICATE-----\nRETRY_TEST\n-----END CERTIFICATE-----\n";

    // 1. First push installs PEM into trustStore, then fails during drainIdleWorkers().
    const failed = await udsRequest(socketPath, {
      method: "POST",
      path: "/internal/loopback-ca",
      body: JSON.stringify({ certPem: pem }),
    });
    assert.equal(failed.status, 500);
    assert.equal(drainAttempts, 1);

    // 2. Two concurrent retries with the SAME PEM serialize: first re-runs drainIdleWorkers(),
    //    second waits until the drain completes and sees changed=false without double-draining.
    const [r1, r2] = await Promise.all([
      udsRequest(socketPath, {
        method: "POST",
        path: "/internal/loopback-ca",
        body: JSON.stringify({ certPem: pem }),
      }),
      udsRequest(socketPath, {
        method: "POST",
        path: "/internal/loopback-ca",
        body: JSON.stringify({ certPem: pem }),
      }),
    ]);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(drainAttempts, 2, "retry after transient drain failure must re-run drainIdleWorkers exactly once");
    assert.equal(maxConcurrentDrains, 1, "concurrent /internal/loopback-ca calls must serialize");
    const changedFlags = [r1.json().changed, r2.json().changed].sort();
    assert.deepEqual(changedFlags, [false, true]);
    assert.ok(releaseSecondDrain !== null);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("agbr-browser rejects malformed percent-encoding on WS upgrade and HTTP routes with 400 without crashing", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-index-urierr-"));
  const socketPath = path.join(tmpDir, "browser.sock");
  const filesDir = path.join(tmpDir, "files");
  const app = createBrowserServer({
    socketPath,
    filesBaseDir: filesDir,
    pool: {
      startVerified: async () => {},
      close: async () => {},
      acquireContext: async () => { throw new Error("not used"); },
      stats: () => ({ warm: 0, active: 0, total: 0 }),
    },
    admission: new AdmissionController({
      filesDir,
      readMemory: () => ({ workingSetBytes: 100 * 1024 * 1024, limitBytes: 2048 * 1024 * 1024, workingSetPct: 5 }),
      readShmPct: () => 5,
      readFilesFreeMiB: () => 4096,
      minFilesFreeMiB: 100,
    }),
  });
  await app.start();

  try {
    // 1. Malformed percent-encoding on HTTP route returns clean 400 instead of throwing URIError.
    const badHttp = await udsRequest(socketPath, {
      method: "POST",
      path: "/api/live/rename/%ZZ",
      headers: { "Content-Type": "application/json", "X-AGBR-Client-Id": "c1" },
      body: JSON.stringify({ sessionName: "x" }),
    });
    assert.equal(badHttp.status, 400);

    // 2. Malformed percent-encoding on WebSocket upgrade returns clean HTTP 400 without crashing agbr-browser!
    const rawUpgradeResp = await new Promise((resolve, reject) => {
      const sock = net.createConnection(socketPath, () => {
        sock.write(
          [
            "GET /api/live/stream/%ZZ HTTP/1.1",
            "Host: agbr-browser.internal",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "X-AGBR-Client-Id: c1",
            "",
            "",
          ].join("\r\n")
        );
      });
      const chunks = [];
      sock.on("data", (d) => chunks.push(d));
      sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", reject);
    });
    assert.match(rawUpgradeResp, /^HTTP\/1\.1 400 Bad Request/);

    // 3. Server remains alive and healthy after malformed WS upgrade!
    const health = await udsRequest(socketPath, { path: "/internal/health" });
    assert.equal(health.status, 200);
    assert.equal(health.json().ok, true);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
