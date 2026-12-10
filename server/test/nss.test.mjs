// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CERTUTIL_TIMEOUT_MS, LOOPBACK_CA_NICKNAME, LoopbackTrustStore, resolveCanonicalNssDbDir } from "../src/nss.mjs";
import { WorkerPool } from "../src/pool.mjs";

const SAMPLE_PEM_A = "-----BEGIN CERTIFICATE-----\nMIIB_A\n-----END CERTIFICATE-----\n";
const SAMPLE_PEM_B = "-----BEGIN CERTIFICATE-----\nMIIB_B\n-----END CERTIFICATE-----\n";

test("resolveCanonicalNssDbDir prefers $XDG_DATA_HOME/pki/nssdb unless ~/.pki/nssdb already exists", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-nss-path-"));
  const home = path.join(root, "home");
  const xdg = path.join(root, "xdg");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(xdg, { recursive: true });

  try {
    assert.equal(resolveCanonicalNssDbDir({ home, xdgDataHome: xdg }), path.join(xdg, "pki", "nssdb"));

    const legacy = path.join(home, ".pki", "nssdb");
    fs.mkdirSync(legacy, { recursive: true });
    assert.equal(resolveCanonicalNssDbDir({ home, xdgDataHome: xdg }), legacy);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("LoopbackTrustStore validates PEM, deduplicates unchanged certs, and invokes certutil cleanly", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-nss-unit-"));
  const nssDbDir = path.join(root, "nssdb");
  const tmpDir = path.join(root, "tmp");
  fs.mkdirSync(tmpDir, { recursive: true });

  const calls = [];
  const callOpts = [];
  const store = new LoopbackTrustStore({
    nssDbDir,
    tmpDir,
    execFileSyncFn: (bin, args, opts) => {
      calls.push([bin, ...args]);
      callOpts.push(opts);
      if (args.includes("-N")) {
        fs.writeFileSync(path.join(nssDbDir, "cert9.db"), "mock-db");
      }
      if (args.includes("-D") && calls.length <= 2) {
        throw new Error("not found");
      }
    },
  });

  try {
    assert.throws(() => store.installPEM("not-a-cert"), /Invalid loopback CA PEM/);

    // Missing file on loadFromFile is a clean no-op.
    const missing = store.loadFromFile(path.join(root, "missing.pem"));
    assert.equal(missing.loaded, false);
    assert.equal(missing.changed, false);

    // First install initializes cert9.db (-N), attempts delete (-D), and imports (-A).
    const first = store.installPEM(SAMPLE_PEM_A);
    assert.equal(first.changed, true);
    assert.equal(calls.filter((c) => c.includes("-N")).length, 1);
    assert.equal(calls.filter((c) => c.includes("-A") && c.includes(LOOPBACK_CA_NICKNAME)).length, 1);
    // Temp PEM file is cleaned up after import.
    assert.deepEqual(fs.readdirSync(tmpDir), []);

    // Identical PEM is a fast no-op.
    const dup = store.installPEM(SAMPLE_PEM_A);
    assert.equal(dup.changed, false);
    assert.equal(calls.length, 3);

    // Rotated PEM skips -N (cert9.db exists), runs -D and -A.
    const filePath = path.join(root, "loopback-ca.pem");
    fs.writeFileSync(filePath, SAMPLE_PEM_B);
    const second = store.loadFromFile(filePath);
    assert.equal(second.loaded, true);
    assert.equal(second.changed, true);
    assert.equal(calls.filter((c) => c.includes("-N")).length, 1);
    assert.equal(calls.filter((c) => c.includes("-A")).length, 2);
    assert.ok(callOpts.every((opts) => opts?.timeout === CERTUTIL_TIMEOUT_MS), "every certutil call must pass timeout");

    // Failing certutil invocation surfaces stderr cleanly without duplication in StructuredError.
    const failingStore = new LoopbackTrustStore({
      nssDbDir: path.join(root, "fail-nssdb"),
      tmpDir,
      execFileSyncFn: () => {
        const err = new Error("Command failed");
        err.stderr = Buffer.from("certutil: SEC_ERROR_BAD_DATABASE\n");
        throw err;
      },
    });
    assert.throws(
      () => failingStore.installPEM(SAMPLE_PEM_A),
      (err) => err.httpStatus === 500 && err.message.includes("SEC_ERROR_BAD_DATABASE")
    );

    // Real subprocess timeout kills a hung certutil binary cleanly within certutilTimeoutMs.
    if (process.platform !== "win32") {
      const slowBin = path.join(root, "slow-certutil.sh");
      fs.writeFileSync(slowBin, "#!/bin/sh\nsleep 5\n", { mode: 0o700 });
      const timeoutStore = new LoopbackTrustStore({
        nssDbDir: path.join(root, "timeout-nssdb"),
        tmpDir,
        certutilPath: slowBin,
        certutilTimeoutMs: 120,
      });
      const started = Date.now();
      assert.throws(
        () => timeoutStore.installPEM(SAMPLE_PEM_A),
        (err) => err.httpStatus === 500 && /ETIMEDOUT|timeout|failed/i.test(err.message)
      );
      assert.ok(Date.now() - started < 2500, "hung certutil subprocess must be killed promptly by timeout");
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Real Chromium integration: Name-Constrained Loopback CA in NSS DB trusts 127.0.0.1 and rejects example.com", async (t) => {
  if (process.env.AGBR_RUN_CHROMIUM_TESTS !== "1") {
    t.skip("set AGBR_RUN_CHROMIUM_TESTS=1 inside Playwright container to run real NSS/Chromium test");
    return;
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-nss-e2e-"));
  const xdgDir = path.join(workDir, "xdg");
  const homeDir = path.join(workDir, "home");
  fs.mkdirSync(xdgDir, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });

  const sh = (cmd, args) => execFileSync(cmd, args, { stdio: "pipe" });
  const caConf = `
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = agbr-kit Test Loopback CA
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;IP:127.0.0.1/255.255.255.255, permitted;IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff, permitted;DNS:localhost
`;
  const caKey = path.join(workDir, "ca.key");
  const caPem = path.join(workDir, "ca.pem");
  fs.writeFileSync(path.join(workDir, "ca.cnf"), caConf);
  sh("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", caKey]);
  sh("openssl", ["req", "-new", "-x509", "-sha256", "-days", "1", "-key", caKey, "-config", path.join(workDir, "ca.cnf"), "-out", caPem]);

  const mintLeaf = (name, cn, san) => {
    const key = path.join(workDir, `${name}.key`);
    const csr = path.join(workDir, `${name}.csr`);
    const crt = path.join(workDir, `${name}.pem`);
    const ext = path.join(workDir, `${name}.ext`);
    fs.writeFileSync(ext, `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`);
    sh("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key]);
    sh("openssl", ["req", "-new", "-key", key, "-subj", `/CN=${cn}`, "-out", csr]);
    sh("openssl", ["x509", "-req", "-sha256", "-days", "1", "-in", csr, "-CA", caPem, "-CAkey", caKey, "-CAcreateserial", "-extfile", ext, "-out", crt]);
    return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
  };

  const ipv4Cert = mintLeaf("ipv4", "127.0.0.1", "IP:127.0.0.1");
  const badCert = mintLeaf("bad", "example.com", "DNS:example.com");

  const prevHome = process.env.HOME;
  const prevXdg = process.env.XDG_DATA_HOME;
  process.env.HOME = homeDir;
  process.env.XDG_DATA_HOME = xdgDir;

  const store = new LoopbackTrustStore({
    nssDbDir: resolveCanonicalNssDbDir({ home: homeDir, xdgDataHome: xdgDir }),
  });
  store.loadFromFile(caPem);

  const okSrv = https.createServer(ipv4Cert, (_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<title>LOOPBACK_OK</title>");
  });
  const badSrv = https.createServer(badCert, (_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<title>SHOULD_REJECT</title>");
  });
  await Promise.all([
    new Promise((r) => okSrv.listen(0, "127.0.0.1", r)),
    new Promise((r) => badSrv.listen(0, "127.0.0.1", r)),
  ]);
  const okPort = okSrv.address().port;
  const badPort = badSrv.address().port;

  const proxySrv = http.createServer((_req, res) => { res.writeHead(404); res.end(); });
  proxySrv.on("connect", (req, clientSock, head) => {
    const map = new Map([
      [`127.0.0.1:${okPort}`, okPort],
      [`example.com:${badPort}`, badPort],
    ]);
    const dest = map.get(req.url);
    if (!dest) { clientSock.destroy(); return; }
    const up = net.connect(dest, "127.0.0.1", () => {
      clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head?.length) up.write(head);
      up.pipe(clientSock);
      clientSock.pipe(up);
    });
    up.on("error", () => clientSock.destroy());
    clientSock.on("error", () => up.destroy());
  });
  await new Promise((r) => proxySrv.listen(0, "127.0.0.1", r));

  const pool = new WorkerPool({ warmWorkers: 0, maxWorkers: 1, shmReapIntervalMs: 0 });
  try {
    const proxyUrl = `http://127.0.0.1:${proxySrv.address().port}`;
    const ctxAllowed = await pool.acquireContext({ proxyUrl, allowLoopbackNetwork: true });
    const ctxSibling = await pool.acquireContext({ proxyUrl, allowLoopbackNetwork: false });
    try {
      const p1 = await ctxAllowed.context.newPage();
      await p1.goto(`https://127.0.0.1:${okPort}/`, { timeout: 8000 });
      assert.equal(await p1.title(), "LOOPBACK_OK");

      const permsA = await p1.evaluate(async () => ({
        loopback: (await navigator.permissions.query({ name: "loopback-network" })).state,
        local: (await navigator.permissions.query({ name: "local-network" })).state,
      }));
      assert.equal(permsA.loopback, "granted");
      assert.equal(permsA.local, "prompt");

      // Sibling context in same worker remains default-deny (prompt).
      const p2 = await ctxSibling.context.newPage();
      await p2.goto(`https://127.0.0.1:${okPort}/`, { timeout: 8000 });
      const permsB = await p2.evaluate(async () => ({
        loopback: (await navigator.permissions.query({ name: "loopback-network" })).state,
      }));
      assert.equal(permsB.loopback, "prompt");

      // NameConstraints MUST reject example.com signed by the exact same Loopback CA.
      await assert.rejects(
        () => p1.goto(`https://example.com:${badPort}/`, { timeout: 8000 }),
        /ERR_CERT_INVALID/
      );
    } finally {
      await ctxAllowed.release();
      await ctxSibling.release();
    }
  } finally {
    process.env.HOME = prevHome;
    process.env.XDG_DATA_HOME = prevXdg;
    await pool.close();
    okSrv.close();
    badSrv.close();
    proxySrv.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
