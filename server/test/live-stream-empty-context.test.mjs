// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// A viewer can attach after a session's context exists but before its first tab does.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createBrowserServer } from "../src/index.mjs";

function health(socketPath) {
  return new Promise((resolve, reject) => {
    http.get({ socketPath, path: "/internal/live" }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode));
    }).on("error", reject);
  });
}

function attachViewer(socketPath, viewerId) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const sock = net.createConnection(socketPath, () => {
      sock.write([
        `GET /api/live/stream/s1?viewerId=${viewerId} HTTP/1.1`,
        "Host: agbr-browser.internal",
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
        "X-AGBR-Client-Id: c1",
        "",
        "",
      ].join("\r\n"));
    });
    const timer = setTimeout(() => sock.destroy(), 1000);
    sock.on("data", (d) => chunks.push(d));
    sock.on("error", reject);
    sock.on("close", () => {
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("latin1"));
    });
  });
}

test("a viewer attaching to a session with no open tab neither crashes the server nor blocks the next viewer", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-empty-ctx-"));
  const socketPath = path.join(root, "browser.sock");
  const app = createBrowserServer({
    socketPath,
    filesBaseDir: path.join(root, "files"),
    pool: {
      startVerified: async () => {},
      close: async () => {},
      acquireContext: async () => { throw new Error("not used"); },
      stats: () => ({ warm: 0, active: 0, total: 0 }),
    },
  });
  const session = {
    id: "s1",
    clientId: "c1",
    activeStream: null,
    takeover: { active: false, ready: false, viewerId: null },
    actionHistory: [],
    context: { pages: () => [], on() {}, off() {} },
  };
  app.mcpHost.getSessionForClient = () => session;
  const uncaught = [];
  const onUncaught = (err) => uncaught.push(err.message);
  process.on("uncaughtException", onUncaught);
  await app.start();
  try {
    await attachViewer(socketPath, "v1");
    assert.deepEqual(uncaught, [], "attaching must not throw out of the upgrade handler");
    assert.equal(session.activeStream, null, "an already closed stream must not stay registered");

    const second = await attachViewer(socketPath, "v2");
    assert.doesNotMatch(second, /Another Live View viewer is already attached/);
    assert.equal(await health(socketPath), 200);

    const released = [];
    app.mcpHost.releaseTakeover = async (_session, reason) => { released.push(reason); };
    session.takeover = { active: true, ready: true, viewerId: "v3" };
    await attachViewer(socketPath, "other");
    assert.deepEqual(released, [], "another viewer's Takeover must stay held");
    await attachViewer(socketPath, "v3");
    assert.deepEqual(released, ["viewer_disconnected"], "the viewer that lost its stream must not keep the Takeover lock");
  } finally {
    process.off("uncaughtException", onUncaught);
    await app.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
