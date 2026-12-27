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
      assert.equal(upJson.name, "invoice.pdf");
      assert.equal(path.basename(upJson.remotePath), upJson.name);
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
      assert.equal(utf8Json.name, "báo cáo.pdf");
    });

    await store.removeSessionDir(sessionId);
    assert.equal(fs.existsSync(store.sessionDir(sessionId)), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function uploadFixture(t) {
  const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-staged-"));
  t.after(() => fs.rmSync(baseDir, { recursive: true, force: true }));
  const store = new FileStagingStore({ baseDir, readFreeMiB: () => 4096, maxSessionBytes: 8 });
  const id = "test-upload";
  const stage = (chunks, name = "báo cáo.pdf") => store.stageUploadRequest({
    headers: { "x-agbr-filename": "UTF-8''" + encodeURIComponent(name) },
    [Symbol.asyncIterator]: async function* () { yield* chunks; },
  }, id);
  return { store, id, stage };
}

test("same basename preserves bytes by handle even on ID collision", async (t) => {
  const { store, id, stage } = uploadFixture(t);
  const ids = [1, 1, 2];
  t.mock.method(crypto, "randomBytes", size => Buffer.alloc(size, ids.shift() ?? 1));
  const entries = await Promise.all([stage(["A"]), stage(["B"])]);
  assert.notEqual(entries[0].handleId, entries[1].handleId);
  for (const [index, entry] of entries.entries()) {
    assert.equal(entry.name, "báo cáo.pdf");
    assert.equal(path.basename(entry.remotePath), entry.name);
    assert.equal(fs.statSync(path.dirname(entry.remotePath)).mode & 0o777, 0o700);
    assert.equal(fs.statSync(entry.remotePath).mode & 0o777, 0o600);
    for (const key of [entry.handleId, entry.remotePath]) {
      assert.equal(fs.readFileSync(store.resolveStagedUpload(id, key).remotePath, "utf8"), "AB"[index]);
      assert.throws(() => store.resolveStagedUpload("other", key), /not staged/);
    }
  }
  await assert.rejects(stage(["C"]), { code: "EEXIST" });
  assert.equal(store.sessionUsage.get(id), 2);
});

test("an interrupted upload cannot erase a replacement session's file", async (t) => {
  const { store, id, stage } = uploadFixture(t);
  t.mock.method(crypto, "randomBytes", size => Buffer.alloc(size, 1));
  let replacement;
  async function* interrupted() {
    yield "old";
    await store.removeSessionDir(id);
    replacement = await stage(["new", " file"]);
  }
  await assert.rejects(stage(interrupted()), { code: "context_closed" });
  assert.equal(store.sessionUsage.get(id), 8);
  assert.equal(fs.readFileSync(replacement.remotePath, "utf8"), "new file");
});

test("failed upload releases only its reservation", async (t) => {
  const { store, id, stage } = uploadFixture(t);
  const saved = await stage(["A"], ".tmp");
  const list = () => fs.readdirSync(store.uploadsDir(id), { recursive: true }).sort();
  const before = list();
  async function* broken() { yield "B"; throw Error("interrupted"); }
  await assert.rejects(stage(broken()), /interrupted/);
  await assert.rejects(stage(["B", "1234567"]), { code: "session_quota_exceeded" });
  await assert.rejects(stage(["B"], "x".repeat(256)), { code: "ENAMETOOLONG" });
  assert.deepEqual(list(), before);
  assert.equal(store.sessionUsage.get(id), 1);
  assert.equal(store.stagedUploads.get(id).byHandle.size, 1);
  assert.equal(fs.readFileSync(saved.remotePath, "utf8"), "A");
  async function* closed() {
    yield "C";
    await store.removeSessionDir(id);
    yield "D";
  }
  await assert.rejects(stage(closed()), { code: "context_closed" });
  assert.equal(store.sessionUsage.has(id), false);
  assert.equal(store.stagedUploads.has(id), false);
  assert.equal(fs.existsSync(store.sessionDir(id)), false);
});
