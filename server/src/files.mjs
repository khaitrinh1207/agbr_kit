// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { readFreeDiskMiB } from "./admission.mjs";
import { ERROR_CODES, LAYERS, StructuredError, sendJson } from "./errors.mjs";

export const MAX_FILE_BYTES = 50 * 1024 * 1024;
export const MAX_SESSION_BYTES = 200 * 1024 * 1024;
export const DEFAULT_MIN_FREE_MIB = 1024;

const documentScript = fileURLToPath(new URL("./document_preview.py", import.meta.url));
const documentOptions = { pdf: ["page", "table"], docx: ["paragraph", "count"], xlsx: ["sheet", "range"] };
let activeDocuments = 0;

async function readDocument(file, kind, options, signal) {
  signal?.throwIfAborted();
  if (Object.keys(options).some(key => !documentOptions[kind].includes(key))) throw Error("Invalid document option");
  const args = JSON.stringify(options);
  if (args.length > 512) throw Error("Document options too large");
  if (activeDocuments >= 8) throw Error("Document readers busy. Retry later");
  activeDocuments++;
  try {
    return await new Promise((resolve, reject) => {
      const child = spawn("python3", ["-I", "-B", documentScript, kind, args], {
        stdio: [file.fd, "pipe", "ignore"], detached: true, env: { PATH: "/usr/bin:/bin", LANG: "C.UTF-8" },
      });
      const stop = () => {
        if (child.pid) {
          try { process.kill(-child.pid, "SIGKILL"); } catch { /* already exited */ }
        }
      };
      const timer = setTimeout(stop, 6000);
      signal?.addEventListener("abort", stop, { once: true });
      let output = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", chunk => {
        output += chunk;
        if (output.length > 16385) stop();
      });
      let unavailable = false;
      child.on("error", () => { unavailable = true; });
      child.on("close", code => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", stop);
        if (signal?.aborted) return reject(signal.reason);
        if (unavailable) return reject(Error("Document reader unavailable"));
        if (code !== 0) return reject(Error("Invalid document, window or preview limit exceeded"));
        try { resolve(JSON.parse(output)); } catch { reject(Error("Invalid document response")); }
      });
    });
  } finally {
    activeDocuments--;
  }
}

function decodeHeaderFilename(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (/^utf-8''/i.test(trimmed)) {
    const encoded = trimmed.slice(7);
    try {
      return decodeURIComponent(encoded);
    } catch {
      return "";
    }
  }
  return trimmed;
}

function isSafeSessionId(sessionId) {
  return typeof sessionId === "string" && /^[a-zA-Z0-9_-]{4,128}$/.test(sessionId);
}

function sanitizeFilename(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("\0") || trimmed.includes("/") || trimmed.includes("\\")) {
    return null;
  }
  const base = path.basename(trimmed);
  if (!base || base === "." || base === "..") return null;
  if (/[\r\n]/.test(base)) return null;
  return base;
}

function isTransientDownloadName(name) {
  return (
    name.startsWith(".") ||
    name.endsWith(".crdownload") ||
    name.endsWith(".tmp") ||
    name.endsWith(".part")
  );
}

// Bound the decoded pixel count before Chromium sees the file. Reject metadata
// that pushes the JPEG frame header beyond the fixed preview window.
function checkPreviewDimensions(chunk, png) {
  let width, height;
  if (png && chunk.length >= 24 && chunk.toString("ascii", 12, 16) === "IHDR") {
    width = chunk.readUInt32BE(16);
    height = chunk.readUInt32BE(20);
  } else if (!png) {
    let pos = 2;
    while (pos + 4 <= chunk.length && chunk[pos] === 0xff) {
      const marker = chunk[pos + 1];
      const length = chunk.readUInt16BE(pos + 2);
      if (length < 2 || pos + 2 + length > chunk.length || marker === 0xda) break;
      if ([0xc0, 0xc1, 0xc2].includes(marker) && length >= 8) {
        height = chunk.readUInt16BE(pos + 5);
        width = chunk.readUInt16BE(pos + 7);
        break;
      }
      pos += length + 2;
    }
  }
  if (!width || !height || width > 8192 || height > 8192 || width * height > 8_000_000) {
    throw Error("Unsupported or excessive image dimensions");
  }
}

async function hashFileSha256(filePath) {
  const hash = crypto.createHash("sha256");
  const stream = fs.createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk);
  }
  return hash.digest("hex");
}

export class FileStagingStore {
  constructor(options = {}) {
    this.baseDir = path.resolve(options.baseDir || "/run/agbr-files");
    this.maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
    this.maxSessionBytes = options.maxSessionBytes ?? MAX_SESSION_BYTES;
    this.minFreeMiB = options.minFreeMiB ?? DEFAULT_MIN_FREE_MIB;
    this.readFreeMiB = options.readFreeMiB || (() => readFreeDiskMiB(this.baseDir));

    // Tracks committed + in-flight uploaded bytes per session for concurrent quota safety.
    this.sessionUsage = new Map();
    // Tracks files legitimately staged via POST /sessions/:id/files (handleId -> entry, remotePath -> entry).
    this.stagedUploads = new Map();
  }

  ensureBaseDir() {
    fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.baseDir, 0o700);
    } catch {
      /* ignore */
    }
  }

  sweepOrphans() {
    this.ensureBaseDir();
    for (const entry of fs.readdirSync(this.baseDir)) {
      fs.rmSync(path.join(this.baseDir, entry), { recursive: true, force: true });
    }
    this.sessionUsage.clear();
    this.stagedUploads.clear();
  }

  sessionDir(sessionId) {
    if (!isSafeSessionId(sessionId)) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: "Invalid session identifier for file staging",
        httpStatus: 400,
      });
    }
    return path.join(this.baseDir, sessionId);
  }

  uploadsDir(sessionId) {
    return path.join(this.sessionDir(sessionId), "uploads");
  }

  downloadsDir(sessionId) {
    return path.join(this.sessionDir(sessionId), "downloads");
  }

  initSessionDir(sessionId) {
    this.ensureBaseDir();
    const sDir = this.sessionDir(sessionId);
    fs.mkdirSync(path.join(sDir, "uploads"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(sDir, "downloads"), { recursive: true, mode: 0o700 });
    if (!this.sessionUsage.has(sessionId)) {
      this.sessionUsage.set(sessionId, 0);
    }
    if (!this.stagedUploads.has(sessionId)) {
      this.stagedUploads.set(sessionId, { byHandle: new Map(), byPath: new Map() });
    }
  }

  async removeSessionDir(sessionId) {
    this.sessionUsage.delete(sessionId);
    this.stagedUploads.delete(sessionId);
    if (!isSafeSessionId(sessionId)) return;
    await fsp.rm(path.join(this.baseDir, sessionId), { recursive: true, force: true });
  }

  resolveStagedUpload(sessionId, pathOrHandle) {
    const key = typeof pathOrHandle === "string" ? pathOrHandle.trim() : "";
    const registry = this.stagedUploads.get(sessionId);
    if (!key || !registry) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: "Upload path or handle was not staged for this session",
        remediation: "Stage files through browser_file_upload before attaching them to a page input",
        httpStatus: 403,
      });
    }
    const entry = registry.byHandle.get(key) || registry.byPath.get(path.resolve(key));
    if (!entry) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: `Unstaged upload reference rejected: ${path.basename(key)}`,
        remediation: "Pass only uploadHandles returned by browser_file_upload",
        httpStatus: 403,
      });
    }
    return entry;
  }

  async stageUploadRequest(req, sessionId) {
    const rawName = decodeHeaderFilename(String(req.headers["x-agbr-filename"] || ""));
    const cleanName = sanitizeFilename(rawName);
    if (!cleanName) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: ERROR_CODES.UPLOAD_OUTSIDE_ROOT,
        message: "Missing or invalid X-AGBR-Filename header",
        remediation: "Send a sanitized basename in X-AGBR-Filename",
        httpStatus: 400,
      });
    }

    const freeMiB = this.readFreeMiB();
    if (freeMiB < this.minFreeMiB) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: ERROR_CODES.STAGING_DISK_FULL,
        message: `Staging free disk space (${freeMiB} MiB) is below ${this.minFreeMiB} MiB`,
        remediation: "Close idle sessions or free disk space on the server",
        httpStatus: 507,
      });
    }

    this.initSessionDir(sessionId);
    const uploadsRoot = this.uploadsDir(sessionId);
    const safeId = crypto.randomBytes(4).toString("hex");
    const storedName = `${safeId}-${cleanName}`;
    const finalPath = path.resolve(uploadsRoot, storedName);
    if (!finalPath.startsWith(uploadsRoot + path.sep)) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: ERROR_CODES.UPLOAD_OUTSIDE_ROOT,
        message: "Resolved upload path escapes session uploads directory",
        httpStatus: 400,
      });
    }

    const tmpPath = path.join(uploadsRoot, `.tmp-${safeId}-${process.pid}`);
    const hash = crypto.createHash("sha256");
    let writtenBytes = 0;
    const maxFileMiB = Math.max(1, Math.floor(this.maxFileBytes / (1024 * 1024)));

    const out = fs.createWriteStream(tmpPath, { mode: 0o600, flags: "wx" });
    try {
      for await (const chunk of req) {
        if (!this.sessionUsage.has(sessionId)) {
          throw new StructuredError({
            layer: LAYERS.BROWSER,
            code: ERROR_CODES.CONTEXT_CLOSED,
            message: "Session closed during file upload",
            httpStatus: 404,
          });
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const nextFileBytes = writtenBytes + buf.length;
        if (nextFileBytes > this.maxFileBytes) {
          throw new StructuredError({
            layer: LAYERS.SANDBOX,
            code: ERROR_CODES.FILE_TOO_LARGE,
            message: `Uploaded file exceeds maximum size of ${maxFileMiB} MiB`,
            remediation: `Upload files smaller than ${maxFileMiB} MiB`,
            httpStatus: 413,
          });
        }
        const currentTotal = this.sessionUsage.get(sessionId) || 0;
        if (currentTotal + buf.length > this.maxSessionBytes) {
          throw new StructuredError({
            layer: LAYERS.SANDBOX,
            code: ERROR_CODES.SESSION_QUOTA_EXCEEDED,
            message: `Session staging quota (${Math.floor(this.maxSessionBytes / (1024 * 1024))} MiB) exceeded`,
            remediation: "Start a new session or reduce uploaded file volume",
            httpStatus: 413,
          });
        }
        this.sessionUsage.set(sessionId, currentTotal + buf.length);
        writtenBytes = nextFileBytes;
        hash.update(buf);
        if (!out.write(buf)) {
          await new Promise((resolve, reject) => {
            out.once("drain", resolve);
            out.once("error", reject);
          });
        }
      }
      await new Promise((resolve, reject) => {
        out.end((err) => (err ? reject(err) : resolve()));
      });
      if (!this.sessionUsage.has(sessionId)) {
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Session closed before upload finished",
          httpStatus: 404,
        });
      }
      await fsp.rename(tmpPath, finalPath);
    } catch (err) {
      out.destroy();
      if (this.sessionUsage.has(sessionId)) {
        const currentTotal = this.sessionUsage.get(sessionId) || 0;
        this.sessionUsage.set(sessionId, Math.max(0, currentTotal - writtenBytes));
      }
      await fsp.rm(tmpPath, { force: true }).catch(() => {});
      throw err;
    }

    const sha256 = hash.digest("hex");
    const handleId = `upload-${safeId}`;
    const entry = {
      handleId,
      remotePath: finalPath,
      name: storedName,
      sizeBytes: writtenBytes,
      sha256,
    };
    const registry = this.stagedUploads.get(sessionId);
    if (registry) {
      registry.byHandle.set(handleId, entry);
      registry.byPath.set(finalPath, entry);
    }
    return entry;
  }

  async handleUpload(req, res, sessionId) {
    const entry = await this.stageUploadRequest(req, sessionId);
    sendJson(res, 201, {
      remotePath: entry.remotePath,
      handleId: entry.handleId,
      name: entry.name,
      sizeBytes: entry.sizeBytes,
      sha256: entry.sha256,
    });
  }

  async commitDownload(sessionId, suggestedName, saveToPath) {
    const freeMiB = this.readFreeMiB();
    if (freeMiB < this.minFreeMiB) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "staging_disk_full",
        message: `Staging free disk space (${freeMiB} MiB) is below ${this.minFreeMiB} MiB`,
        remediation: "Close idle sessions or free disk space on the server",
        httpStatus: 507,
      });
    }

    this.initSessionDir(sessionId);
    const downloadsRoot = this.downloadsDir(sessionId);
    const rawBase = path.basename(String(suggestedName || "download").replace(/\\/g, "/")).trim();
    const cleanName = sanitizeFilename(rawBase) || "download";
    const ext = path.extname(cleanName);
    const stem = cleanName.slice(0, cleanName.length - ext.length) || "download";
    const tmpPath = path.join(downloadsRoot, `.tmp-${crypto.randomBytes(6).toString("hex")}`);

    const maxFileMiB = Math.max(1, Math.floor(this.maxFileBytes / (1024 * 1024)));
    let reservedBytes = 0;
    try {
      await saveToPath(tmpPath);
      const st = await fsp.lstat(tmpPath);
      if (!st.isFile() || st.isSymbolicLink()) {
        throw new StructuredError({
          layer: LAYERS.SANDBOX,
          code: ERROR_CODES.UPLOAD_NOT_REGULAR_FILE,
          message: "Downloaded artifact is not a regular file",
          httpStatus: 403,
        });
      }
      if (st.size > this.maxFileBytes) {
        throw new StructuredError({
          layer: LAYERS.SANDBOX,
          code: ERROR_CODES.FILE_TOO_LARGE,
          message: `Downloaded file exceeds maximum size of ${maxFileMiB} MiB`,
          remediation: `Download files of ${maxFileMiB} MiB or smaller`,
          httpStatus: 413,
        });
      }
      if (!this.sessionUsage.has(sessionId)) {
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Session closed before download completed",
          httpStatus: 404,
        });
      }
      // Reserve quota synchronously BEFORE async rename/link to prevent concurrent TOCTOU over-commit.
      const currentTotal = this.sessionUsage.get(sessionId) || 0;
      if (currentTotal + st.size > this.maxSessionBytes) {
        throw new StructuredError({
          layer: LAYERS.SANDBOX,
          code: ERROR_CODES.SESSION_QUOTA_EXCEEDED,
          message: `Session staging quota (${Math.floor(this.maxSessionBytes / (1024 * 1024))} MiB) exceeded`,
          remediation: "Start a new session or reduce downloaded file volume",
          httpStatus: 413,
        });
      }
      this.sessionUsage.set(sessionId, currentTotal + st.size);
      reservedBytes = st.size;

      // Atomically claim an unused final filename via link(2) so concurrent same-name downloads never overwrite.
      let finalPath = "";
      for (let suffix = 0; suffix < 1000; suffix += 1) {
        const candidateName = suffix === 0 ? cleanName : `${stem}-${suffix}${ext}`;
        const candidate = path.resolve(downloadsRoot, candidateName);
        if (!candidate.startsWith(downloadsRoot + path.sep)) continue;
        try {
          await fsp.link(tmpPath, candidate);
          await fsp.unlink(tmpPath).catch(() => {});
          finalPath = candidate;
          break;
        } catch (err) {
          if (err?.code === "EEXIST") continue;
          // Fallback on filesystems disallowing hard links.
          await fsp.rename(tmpPath, candidate);
          finalPath = candidate;
          break;
        }
      }
      if (!finalPath) {
        const fallback = path.resolve(downloadsRoot, `${stem}-${crypto.randomBytes(4).toString("hex")}${ext}`);
        await fsp.rename(tmpPath, fallback);
        finalPath = fallback;
      }

      return {
        name: path.basename(finalPath),
        remotePath: finalPath,
        sizeBytes: st.size,
      };
    } catch (err) {
      if (reservedBytes > 0 && this.sessionUsage.has(sessionId)) {
        const cur = this.sessionUsage.get(sessionId) || 0;
        this.sessionUsage.set(sessionId, Math.max(0, cur - reservedBytes));
      }
      await fsp.rm(tmpPath, { force: true }).catch(() => {});
      throw err;
    }
  }

  async readPreview(sessionId, name, options = {}, signal) {
    const { offset = 0 } = options;
    if (!name || sanitizeFilename(name) !== name) throw Error("Invalid download name");
    const file = await fsp.open(path.join(this.downloadsDir(sessionId), name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const st = await file.stat();
      if (!st.isFile() || st.size > this.maxFileBytes) throw Error("Invalid staged download");
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > st.size) throw Error("Invalid byte offset");
      const meta = { name, sizeBytes: st.size };
      const kind = path.extname(name).slice(1).toLowerCase();
      if (Object.hasOwn(documentOptions, kind)) {
        return { ...meta, kind, ...await readDocument(file, kind, options, signal) };
      }
      const bytes = Buffer.alloc(Math.min(4096, st.size - offset));
      const { bytesRead } = await file.read(bytes, 0, bytes.length, offset);
      const chunk = bytes.subarray(0, bytesRead);
      const png = chunk.subarray(0, 8).toString("hex") === "89504e470d0a1a0a";
      if (!offset && (png || chunk.subarray(0, 3).toString("hex") === "ffd8ff")) {
        checkPreviewDimensions(chunk, png);
        return { ...meta, kind: "image" };
      }
      if (chunk.includes(0) || chunk.subarray(0, 5).toString() === "%PDF-") return { ...meta, kind: "binary" };
      let text;
      try {
        const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
        text = decoder.decode(chunk, { stream: offset + bytesRead < st.size });
      } catch {
        return { ...meta, kind: "binary" };
      }
      const next = offset + Buffer.byteLength(text);
      return { ...meta, kind: "text", text, nextOffset: next < st.size ? next : null };
    } finally {
      await file.close();
    }
  }

  async handleDownload(res, sessionId, rawName) {
    const cleanName = sanitizeFilename(rawName);
    if (!cleanName || cleanName !== rawName) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: "Invalid download filename",
        httpStatus: 400,
      });
    }

    const downloadsRoot = this.downloadsDir(sessionId);
    const targetPath = path.resolve(downloadsRoot, cleanName);
    if (!targetPath.startsWith(downloadsRoot + path.sep)) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: "Download path escapes session downloads directory",
        httpStatus: 400,
      });
    }

    let st;
    try {
      st = await fsp.lstat(targetPath);
    } catch {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_outside_root",
        message: `Staged download not found: ${cleanName}`,
        httpStatus: 404,
      });
    }
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new StructuredError({
        layer: LAYERS.SANDBOX,
        code: "upload_not_regular_file",
        message: `Staged download is not a regular file: ${cleanName}`,
        httpStatus: 403,
      });
    }

    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Content-Length": st.size,
      "X-Content-Type-Options": "nosniff",
    });
    await pipeline(fs.createReadStream(targetPath), res);
  }

  async snapshotDownloadsDir(sessionId) {
    const dir = this.downloadsDir(sessionId);
    const state = new Map();
    let entries;
    try {
      entries = await fsp.readdir(dir);
    } catch {
      return state;
    }
    for (const name of entries) {
      if (isTransientDownloadName(name)) continue;
      const fullPath = path.join(dir, name);
      try {
        const st = await fsp.lstat(fullPath);
        if (!st.isFile() || st.isSymbolicLink()) continue;
        state.set(name, { size: st.size, mtimeMs: st.mtimeMs, fullPath });
      } catch {
        /* ignore vanishing temp files */
      }
    }
    return state;
  }

  async snapshotNewDownloads(sessionId, beforeMap) {
    const afterMap = await this.snapshotDownloadsDir(sessionId);
    const added = [];
    for (const [name, info] of afterMap.entries()) {
      const prev = beforeMap?.get(name);
      if (prev && prev.size === info.size && prev.mtimeMs === info.mtimeMs) {
        continue;
      }
      const sha256 = await hashFileSha256(info.fullPath);
      added.push({
        name,
        remotePath: info.fullPath,
        sizeBytes: info.size,
        sha256,
      });
    }
    added.sort((a, b) => a.name.localeCompare(b.name));
    return added;
  }
}
