// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
// node bench/preview.mjs <agbr binary> <profiles file> <gateway port>
import { spawnMCPClient } from "../e2e/mcp-client.mjs";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";

const [, , binPath, profilesFile, gateway] = process.argv;
assert(binPath && profilesFile && Number(gateway), "Expected binary, profiles file and port");
const server = http.createServer((req, res) => {
  res.setHeader("Content-Type", "text/html");
  res.end(`<a download="test.png" id="png">PNG</a><canvas width="1600" height="900"></canvas>
    <script>
    const canvas = document.querySelector("canvas"), ctx = canvas.getContext("2d");
    const im = ctx.createImageData(1600, 900);
    let seed = 7;
    for (let i = 0; i < im.data.length; i++) {
      im.data[i] = i % 4 === 3 ? 255 : ((seed = (Math.imul(1664525, seed) + 1013904223) >>> 0) >>> 24);
    }
    ctx.putImageData(im, 0, 0);
    canvas.toBlob(blob => document.querySelector("#png").href = URL.createObjectURL(blob));
    </script>`);
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-preview-"));
const clients = Array.from({ length: 8 }, (_, i) => spawnMCPClient({
  binPath, profilesFile, port: Number(gateway), localPorts: String(port),
  downloadDir, mode: "code", clientName: "preview-" + i,
}));

async function execute(client, code) {
  const start = performance.now();
  const reply = await client.callTool("browser_execute", { code, remoteOnly: true, timeoutMs: 30000 });
  const ms = Math.round(performance.now() - start);
  assert(!reply.error && !reply.result.isError, "Preview benchmark MCP failure");
  const content = reply.result.content;
  return { ms, result: JSON.parse(content[0].text).result, images: content.slice(1) };
}

try {
  await Promise.all(clients.map(client => client.init()));
  await Promise.all(clients.map(async client => {
    const { result } = await execute(client, `
      await browser.goto("http://127.0.0.1:${port}/");
      await browser.waitFor("#png[href]");
      const [file] = await Promise.all([browser.waitForDownload(), browser.click("#png")]);
      return file.name;`);
    assert.equal(result, "test.png");
  }));
  for (let round = 1; round <= 3; round++) {
    const start = performance.now();
    const samples = await Promise.all(clients.map(client => execute(client, `
      const out = [];
      for (let j = 0; j < 3; j++) out.push(await browser.previewFile("test.png"));
      return out;`)));
    const elapsedMs = Math.round(performance.now() - start);
    for (const { result, images } of samples) {
      assert.equal(images.length, 3);
      assert.equal(result.length, 3);
      for (const [i, image] of images.entries()) {
        assert.equal(image.mimeType, "image/jpeg");
        assert.equal(result[i].width, 512);
        assert.equal(result[i].height, 288);
        assert.equal(Buffer.byteLength(image.data, "base64"), result[i].bytes);
        assert(result[i].bytes > 0 && result[i].bytes <= 128 * 1024);
      }
    }
    assert.deepEqual(fs.readdirSync(downloadDir), []);
    console.log(JSON.stringify({ round, elapsedMs, clientMs: samples.map(s => s.ms) }));
  }
} finally {
  await Promise.allSettled(clients.map(client => client.closeGraceful(2000)));
  server.close();
}
