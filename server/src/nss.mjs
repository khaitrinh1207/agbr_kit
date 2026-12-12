// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { execFile, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";

const execFileAsync = promisify(execFile);

export const LOOPBACK_CA_NICKNAME = "agbr-loopback-ca";
export const CERTUTIL_TIMEOUT_MS = 10_000;

// Chromium 146+ reads $XDG_DATA_HOME/pki/nssdb unless ~/.pki/nssdb already exists.
export function resolveCanonicalNssDbDir({
  home = process.env.HOME || "/home/agbrbrowser",
  xdgDataHome = process.env.XDG_DATA_HOME || "",
} = {}) {
  const legacyDir = path.join(home, ".pki", "nssdb");
  if (fs.existsSync(legacyDir)) {
    return legacyDir;
  }
  const xdgBase = xdgDataHome.trim() || path.join(home, ".local", "share");
  return path.join(xdgBase, "pki", "nssdb");
}

function validateCertificatePEM(rawPem) {
  const trimmed = String(rawPem || "").trim();
  if (
    !trimmed ||
    !trimmed.includes("-----BEGIN CERTIFICATE-----") ||
    !trimmed.includes("-----END CERTIFICATE-----")
  ) {
    throw new StructuredError({
      layer: LAYERS.BROWSER,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "Invalid loopback CA PEM payload",
      remediation: "Provide a valid PEM-encoded X.509 certificate",
      httpStatus: 400,
    });
  }
  return `${trimmed}\n`;
}

export class LoopbackTrustStore {
  constructor({
    nssDbDir = "",
    certutilPath = "certutil",
    nickname = LOOPBACK_CA_NICKNAME,
    execFileSyncFn = execFileSync,
    execFileFn = null,
    tmpDir = os.tmpdir(),
    certutilTimeoutMs = CERTUTIL_TIMEOUT_MS,
  } = {}) {
    this.nssDbDir = nssDbDir || resolveCanonicalNssDbDir();
    this.certutilPath = certutilPath;
    this.nickname = nickname;
    this.execFileSync = execFileSyncFn;
    this.execFile = execFileFn || (execFileSyncFn === execFileSync ? execFileAsync : null);
    this.tmpDir = tmpDir;
    this.certutilTimeoutMs = certutilTimeoutMs;
    this.lastFingerprint = "";
  }

  #wrapCertutilError(err) {
    const stderr = err?.stderr ? String(err.stderr).trim() : "";
    const baseMsg = err instanceof Error ? err.message : String(err);
    const detail = stderr && !baseMsg.includes(stderr) ? `${baseMsg}: ${stderr}` : baseMsg;
    return new StructuredError({
      layer: LAYERS.BROWSER,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: `certutil failed: ${detail}`,
      remediation: "Verify libnss3-tools (certutil) is installed and the NSS DB directory is writable",
      httpStatus: 500,
    });
  }

  #runCertutil(args) {
    try {
      this.execFileSync(this.certutilPath, args, {
        stdio: "pipe",
        timeout: this.certutilTimeoutMs,
      });
    } catch (err) {
      throw this.#wrapCertutilError(err);
    }
  }

  async #runCertutilAsync(args) {
    if (!this.execFile) {
      this.#runCertutil(args);
      return;
    }
    try {
      await this.execFile(this.certutilPath, args, {
        timeout: this.certutilTimeoutMs,
      });
    } catch (err) {
      throw this.#wrapCertutilError(err);
    }
  }

  async installPEMAsync(rawPem) {
    const normalizedPem = validateCertificatePEM(rawPem);
    const fingerprint = crypto.createHash("sha256").update(normalizedPem).digest("hex");
    if (fingerprint === this.lastFingerprint) {
      return { changed: false, fingerprint, nssDbDir: this.nssDbDir };
    }

    await fsp.mkdir(this.nssDbDir, { recursive: true, mode: 0o700 });
    const dbArg = `sql:${this.nssDbDir}`;
    const certDbFile = path.join(this.nssDbDir, "cert9.db");
    let hasDb = false;
    try {
      await fsp.access(certDbFile);
      hasDb = true;
    } catch {
      hasDb = false;
    }
    if (!hasDb) {
      await this.#runCertutilAsync(["-d", dbArg, "-N", "--empty-password"]);
    }

    try {
      await this.#runCertutilAsync(["-d", dbArg, "-D", "-n", this.nickname]);
    } catch {
      /* ignore missing previous nickname */
    }

    const tmpPem = path.join(this.tmpDir, `agbr-loopback-ca-${process.pid}-${crypto.randomUUID()}.pem`);
    try {
      await fsp.writeFile(tmpPem, normalizedPem, { mode: 0o600 });
      await this.#runCertutilAsync(["-d", dbArg, "-A", "-t", "C,,", "-n", this.nickname, "-i", tmpPem]);
    } finally {
      await fsp.unlink(tmpPem).catch(() => {});
    }

    this.lastFingerprint = fingerprint;
    return { changed: true, fingerprint, nssDbDir: this.nssDbDir };
  }

  installPEM(rawPem) {
    const normalizedPem = validateCertificatePEM(rawPem);
    const fingerprint = crypto.createHash("sha256").update(normalizedPem).digest("hex");
    if (fingerprint === this.lastFingerprint) {
      return { changed: false, fingerprint, nssDbDir: this.nssDbDir };
    }

    fs.mkdirSync(this.nssDbDir, { recursive: true, mode: 0o700 });
    const dbArg = `sql:${this.nssDbDir}`;
    const certDbFile = path.join(this.nssDbDir, "cert9.db");
    if (!fs.existsSync(certDbFile)) {
      this.#runCertutil(["-d", dbArg, "-N", "--empty-password"]);
    }

    try {
      this.#runCertutil(["-d", dbArg, "-D", "-n", this.nickname]);
    } catch {
      /* ignore missing previous nickname */
    }

    const tmpPem = path.join(this.tmpDir, `agbr-loopback-ca-${process.pid}-${crypto.randomUUID()}.pem`);
    try {
      fs.writeFileSync(tmpPem, normalizedPem, { mode: 0o600 });
      this.#runCertutil(["-d", dbArg, "-A", "-t", "C,,", "-n", this.nickname, "-i", tmpPem]);
    } finally {
      try {
        fs.unlinkSync(tmpPem);
      } catch {
        /* ignore cleanup race */
      }
    }

    this.lastFingerprint = fingerprint;
    return { changed: true, fingerprint, nssDbDir: this.nssDbDir };
  }

  loadFromFile(filePath) {
    if (!filePath || !fs.existsSync(filePath)) {
      return { loaded: false, changed: false, fingerprint: this.lastFingerprint, nssDbDir: this.nssDbDir };
    }
    const pem = fs.readFileSync(filePath, "utf8");
    const res = this.installPEM(pem);
    return { loaded: true, ...res };
  }
}
