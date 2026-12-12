// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { sendStructuredError } from "../src/errors.mjs";
import { FileStagingStore } from "../src/files.mjs";

async function withFileServer(store, fn) {
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://localhost");
      const up = url.pathname.match(/^\/sessions\/([^/]+)\/files$/);
      if (req.method === "POST" && up) {
        await store.handleUpload(req, res, up[1]);
        return;
      }
      const down = url.pathname.match(/^\/sessions\/([^/]+)\/files\/([^/]+)$/);
      if (req.method === "GET" && down) {
        await store.handleDownload(res, down[1], decodeURIComponent(down[2]));
        return;
      }
      res.writeHead(404);
      res.end();
    } catch (err) {
      sendStructuredError(res, err);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("FileStagingStore enforces upload limits, disk checks, download safety, and snapshotNewDownloads", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-files-test-"));
  let mockFreeMiB = 4096;
  const store = new FileStagingStore({
    baseDir: tmpDir,
    maxFileBytes: 1024,
    maxSessionBytes: 1500,
    minFreeMiB: 1024,
    readFreeMiB: () => mockFreeMiB,
  });

  try {
    // Orphan sweep removes leftover directories.
    fs.mkdirSync(path.join(tmpDir, "orphan-sess"), { recursive: true });
    store.sweepOrphans();
    assert.deepEqual(fs.readdirSync(tmpDir), []);

    const sessionId = "sess-file-test-01";
    store.initSessionDir(sessionId);

    await withFileServer(store, async (baseUrl) => {
      // 1. Valid upload
      const payload = Buffer.from("invoice-content-12345");
      const upResp = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "invoice.pdf" },
        body: payload,
      });
      assert.equal(upResp.status, 201);
      const upJson = await upResp.json();
      assert.equal(upJson.sizeBytes, payload.length);
      assert.equal(upJson.sha256, crypto.createHash("sha256").update(payload).digest("hex"));
      assert.match(upJson.name, /^[0-9a-f]{8}-invoice\.pdf$/);
      assert.equal(fs.readFileSync(upJson.remotePath).toString(), "invoice-content-12345");

      // 2. Traversal filename rejected
      const badName = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "../evil.txt" },
        body: "x",
      });
      assert.equal(badName.status, 400);

      // 3. Single file > maxFileBytes (1024) -> 413 file_too_large
      const tooBig = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "big.bin" },
        body: Buffer.alloc(1200, 0x41),
      });
      assert.equal(tooBig.status, 413);
      assert.equal((await tooBig.json()).code, "file_too_large");

      // 4. Cumulative session quota > 1500 -> 413 session_quota_exceeded
      const okSecond = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "part1.bin" },
        body: Buffer.alloc(900, 0x42),
      });
      assert.equal(okSecond.status, 201);

      const overQuota = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "part2.bin" },
        body: Buffer.alloc(700, 0x43),
      });
      assert.equal(overQuota.status, 413);
      assert.equal((await overQuota.json()).code, "session_quota_exceeded");

      // 5. Low disk -> 507 staging_disk_full
      mockFreeMiB = 256;
      const diskFull = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": "tiny.txt" },
        body: "hi",
      });
      assert.equal(diskFull.status, 507);
      assert.equal((await diskFull.json()).code, "staging_disk_full");
      mockFreeMiB = 4096;

      // 6. Download snapshot + fetch + symlink rejection
      const before = await store.snapshotDownloadsDir(sessionId);
      const dlDir = store.downloadsDir(sessionId);
      fs.writeFileSync(path.join(dlDir, "pending.crdownload"), "partial");
      fs.writeFileSync(path.join(dlDir, "report.csv"), "a,b\n1,2\n");
      fs.symlinkSync("/etc/hosts", path.join(dlDir, "evil-link"));

      const added = await store.snapshotNewDownloads(sessionId, before);
      assert.equal(added.length, 1);
      assert.equal(added[0].name, "report.csv");
      assert.equal(added[0].sizeBytes, 8);

      const dlResp = await fetch(`${baseUrl}/sessions/${sessionId}/files/report.csv`);
      assert.equal(dlResp.status, 200);
      assert.equal(dlResp.headers.get("x-content-type-options"), "nosniff");
      assert.equal(await dlResp.text(), "a,b\n1,2\n");

      const symResp = await fetch(`${baseUrl}/sessions/${sessionId}/files/evil-link`);
      assert.equal(symResp.status, 403);
      assert.equal((await symResp.json()).code, "upload_not_regular_file");

      // 7. RFC 5987 UTF-8 filename decoding in X-AGBR-Filename (Vietnamese / CJK)
      const utf8Resp = await fetch(`${baseUrl}/sessions/${sessionId}/files`, {
        method: "POST",
        headers: { "X-AGBR-Filename": `UTF-8''${encodeURIComponent("báo cáo.pdf")}` },
        body: "pdf-bytes",
      });
      assert.equal(utf8Resp.status, 201);
      const utf8Json = await utf8Resp.json();
      assert.ok(utf8Json.name.endsWith("-báo cáo.pdf"), `expected decoded UTF-8 filename, got ${utf8Json.name}`);
    });

    await store.removeSessionDir(sessionId);
    assert.equal(fs.existsSync(store.sessionDir(sessionId)), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
