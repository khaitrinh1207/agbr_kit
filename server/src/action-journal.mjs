// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { Worker } from "node:worker_threads";
import { SDK_METHODS } from "./codemode/sdk.mjs";

export const JOURNAL_METHODS = Object.freeze([...new Set([...SDK_METHODS, "takeover_acquired", "takeover_released", "other"])]);
const methods = new Set(JOURNAL_METHODS);
const terminals = new Set(["returned", "error", "unknown"]);
const observedMethods = new Set(["takeover_acquired", "takeover_released"]);

function integer(value, fallback, maximum, label) {
  if (value === undefined || value === "") return fallback;
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 1 || n > maximum) throw new Error("Invalid action journal " + label);
  return n;
}

export function actionJournalConfig(env = process.env) {
  const mode = String(env.AGBR_ACTION_JOURNAL || "").trim().toLowerCase();
  if (!mode || ["0", "false", "no"].includes(mode)) return { enabled: false };
  if (!["1", "true", "yes"].includes(mode)) throw new Error("Invalid AGBR_ACTION_JOURNAL value");
  return {
    enabled: true, directory: env.AGBR_ACTION_JOURNAL_DIR,
    ttlMs: integer(env.AGBR_ACTION_JOURNAL_TTL_MS, 86_400_000, 30*86_400_000, "TTL"),
    perSessionLimit: integer(env.AGBR_ACTION_JOURNAL_PER_SESSION, 500, 100_000, "session limit"),
    globalLimit: integer(env.AGBR_ACTION_JOURNAL_GLOBAL, 10_000, 100_000, "global limit"),
    maxDiskBytes: integer(env.AGBR_ACTION_JOURNAL_MAX_MIB, 32, 512, "disk budget MiB") * 1024 * 1024,
  };
}

function requirePrivateFile(file, directory = false) {
  const st = fs.lstatSync(file);
  if (st.isSymbolicLink() || !(directory ? st.isDirectory() : st.isFile()) ||
      (st.mode & 0o077) !== 0 || (!directory && st.nlink !== 1) ||
      (typeof process.getuid === "function" && st.uid !== process.getuid())) {
    throw new Error("Action journal requires owner-only storage (0700 directory, 0600 database)");
  }
}
function prepareDb(directory) {
  if (typeof directory !== "string" || !path.isAbsolute(directory)) {
    throw new Error("Enabled action journal requires an explicit absolute storage directory");
  }
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  requirePrivateFile(directory, true);
  const filename = path.join(directory, "actions.sqlite");
  try {
    const fd = fs.openSync(filename, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW, 0o600);
    fs.closeSync(fd);
  } catch (err) { if (err.code !== "EEXIST") throw err; }
  requirePrivateFile(filename);
  for (const suffix of ["-wal", "-shm", "-journal"]) {
    try { requirePrivateFile(filename + suffix); }
    catch (err) { if (err.code !== "ENOENT") throw err; }
  }
  return filename;
}
function scopeOf(owner, session) {
  if (typeof owner !== "string" || !owner.trim() || typeof session !== "string" || !session.trim()) return null;
  const ownerHash = createHash("sha256").update(JSON.stringify(["agbr-action-owner-v1", owner])).digest("hex");
  const scopeHash = createHash("sha256").update(JSON.stringify(["agbr-action-scope-v1", ownerHash, session])).digest("hex");
  return { ownerHash, scopeHash };
}
function sqliteSupported() {
  const [major, minor] = process.versions.node.split(".").map(Number);
  // node:sqlite is unflagged on Node >=22.13 or >=23.4.
  return major > 23 || (major === 23 && minor >= 4) || (major === 22 && minor >= 13);
}

// The worker owns SQLite. Calls never copy arbitrary arguments, results, URLs or error text;
// only the typed method/outcome, times, random event ID and scoped digests cross this boundary.
export async function openActionJournal(options = actionJournalConfig()) {
  if (!options?.enabled) return null; // OFF performs no path resolution, read, write or sweep.
  if (!sqliteSupported()) throw new Error("Action journal requires Node >=22.13 (or >=23.4)");
  const config = {
    ttlMs: integer(options.ttlMs, 86_400_000, 30*86_400_000, "TTL"),
    perSessionLimit: integer(options.perSessionLimit, 500, 100_000, "session limit"),
    globalLimit: integer(options.globalLimit, 10_000, 100_000, "global limit"),
    sweepMs: integer(options.sweepMs, 60_000, 3_600_000, "sweep interval"),
    maxDiskBytes: integer(options.maxDiskBytes, 32*1024*1024, 512*1024*1024, "disk budget bytes"),
    methods: JOURNAL_METHODS,
  };
  if (config.maxDiskBytes < 1024*1024) throw new Error("Action journal disk budget must be at least 1 MiB");
  const queueLimit = integer(options.queueLimit, 512, 8192, "queue limit");
  const batchDelayMs = options.batchDelayMs === 0 ? 0 : integer(options.batchDelayMs, 20, 100, "batch window");
  config.filename = prepareDb(options.directory);
  const journal = new ActionJournal(config, queueLimit, batchDelayMs);
  await journal.ready;
  return journal;
}

class ActionJournal {
  constructor(config, queueLimit, batchDelayMs) {
    this.queueLimit = queueLimit;
    this.batchDelayMs = batchDelayMs;
    this.queue = [];
    this.inFlight = 0;
    this.pendingCalls = new Map();
    this.flushWaiters = new Set();
    this.nextId = 1;
    this.counts = { enqueued: 0, dropped: 0, batches: 0, maxPending: 0, diskDropped: 0 };
    this.storage = null;
    this.closing = false;
    this.closed = false;
    this.failure = null;
    this.worker = new Worker(new URL("./action-journal-worker.mjs", import.meta.url), { workerData: config, execArgv: [] });
    this.ready = new Promise((resolve, reject) => { this.readyResolve = resolve; this.readyReject = reject; });
    this.worker.on("message", msg => {
      if (msg.storage) this.storage = { ...this.storage, ...msg.storage };
      if (msg.type === "ready") { this.readyResolve(); return; }
      if (msg.type === "storage") return;
      if (msg.type === "fatal") { this.fail(new Error("Action journal worker failed: " + msg.message)); return; }
      const pending = this.pendingCalls.get(msg.id);
      if (!pending) return;
      this.pendingCalls.delete(msg.id);
      if (msg.error) pending.reject(new Error("Action journal operation failed: " + msg.error));
      else pending.resolve(msg.result);
    });
    this.worker.on("error", err => this.fail(err));
    this.worker.on("exit", code => {
      if (!this.closed && !this.closing) this.fail(new Error("Action journal worker exited (" + code + ")"));
      else if (this.pendingCalls.size > 0) this.fail(new Error("Action journal worker exited with pending work"));
    });
  }
  fail(error) {
    if (this.failure) return;
    this.failure = error;
    this.cancelSchedule();
    this.counts.dropped += this.queue.length + this.inFlight;
    this.queue.length = 0;
    this.inFlight = 0;
    this.readyReject(error);
    for (const pending of this.pendingCalls.values()) pending.reject(error);
    this.pendingCalls.clear();
    for (const waiter of this.flushWaiters) waiter.reject(error);
    this.flushWaiters.clear();
    if (!this.closing) void this.worker.terminate().catch(() => {});
  }
  stats() {
    return { ...this.counts, pending: this.queue.length + this.inFlight, failed: Boolean(this.failure),
      storage: this.storage ? { ...this.storage } : null };
  }
  enqueue(message) {
    if (this.closing || this.closed || this.failure || this.queue.length + this.inFlight >= this.queueLimit) {
      this.counts.dropped++;
      return false;
    }
    this.queue.push(message);
    this.counts.enqueued++;
    this.counts.maxPending = Math.max(this.counts.maxPending, this.queue.length + this.inFlight);
    this.schedule();
    return true;
  }
  cancelSchedule() {
    if (!this.scheduled) return;
    if (this.scheduledNow) clearImmediate(this.scheduled);
    else clearTimeout(this.scheduled);
    this.scheduled = null;
  }
  schedule() {
    if (this.inFlight || this.failure) return;
    if (!this.queue.length) {
      for (const waiter of this.flushWaiters) waiter.resolve();
      this.flushWaiters.clear();
      return;
    }
    const expedite = this.batchDelayMs === 0 || this.queue.length >= 64 || this.flushWaiters.size > 0;
    if (this.scheduled) {
      if (!expedite || this.scheduledNow) return;
      this.cancelSchedule();
    }
    const pump = () => {
      this.scheduled = null;
      if (this.failure || !this.queue.length) return;
      const batch = this.queue.splice(0, 64);
      this.inFlight = batch.length;
      this.counts.batches++;
      void this.call("batch", { batch }).then(result => {
        const diskDropped = Number(result?.diskDropped || 0);
        this.counts.diskDropped += diskDropped;
        this.counts.dropped += diskDropped;
        this.inFlight = 0;
        this.schedule();
      }, err => this.fail(err));
    };
    // A short window coalesces low-rate attempts/outcomes. Flush, queue pressure
    // and full batches bypass the window; browser actions never wait on the worker.
    this.scheduledNow = expedite;
    this.scheduled = expedite ? setImmediate(pump) : setTimeout(pump,this.batchDelayMs);
  }
  call(type, fields = {}) {
    if (this.failure) return Promise.reject(this.failure);
    if (this.closed) return Promise.reject(new Error("Action journal closed"));
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      this.pendingCalls.set(id, { resolve, reject });
      try { this.worker.postMessage({ type, id, ...fields }); }
      catch (error) { this.pendingCalls.delete(id); reject(error); }
    });
  }
  flush() {
    if (this.failure) return Promise.reject(this.failure);
    if (!this.queue.length && !this.inFlight) return Promise.resolve();
    return new Promise((resolve, reject) => {
      this.flushWaiters.add({ resolve, reject });
      this.schedule();
    });
  }
  bind(owner, session) {
    const scope = scopeOf(owner, session);
    if (!scope) return null;
    return Object.freeze({
      begin: method => {
        const eventId = randomUUID();
        const safeMethod = methods.has(method) && !observedMethods.has(method) ? method : "other";
        const accepted = this.enqueue({ kind: "insert", ...scope, eventId, method: safeMethod, outcome: "attempted", at: Date.now() });
        let finished = false;
        return outcome => {
          if (finished) return;
          finished = true;
          if (!accepted) return;
          this.enqueue({ kind: "finish", ...scope, eventId, outcome: terminals.has(outcome) ? outcome : "unknown", at: Date.now() });
        };
      },
      observe: method => {
        if (!observedMethods.has(method)) return false;
        return this.enqueue({ kind: "insert", ...scope, eventId: randomUUID(), method, outcome: "observed", at: Date.now() });
      },
    });
  }
  async read(owner, session, { limit = 100 } = {}) {
    const scope = scopeOf(owner, session);
    if (!scope) return [];
    if (this.closing) throw new Error("Action journal closing");
    await this.flush();
    return this.call("read", { ...scope, limit: integer(limit, 100, 100_000, "read limit") });
  }
  async close() {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    this.closePromise = (async () => {
      try {
        await this.flush();
        await this.call("close");
      } finally {
        this.closed = true;
        this.cancelSchedule();
        await this.worker.terminate();
      }
    })();
    return this.closePromise;
  }
}
