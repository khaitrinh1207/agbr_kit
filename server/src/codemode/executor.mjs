// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { DiagnosticTiming } from "../diagnostic-timing.mjs";
import { ERROR_CODES, LAYERS, StructuredError } from "../errors.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_SCRIPT_PATH = path.join(__dirname, "sandbox-worker.mjs");

export const DEFAULT_CODE_TIMEOUT_MS = 60_000;
export const DEFAULT_CPU_BUDGET_MS = 2_000;
export const DEFAULT_MEMORY_LIMIT_BYTES = 32 * 1024 * 1024;
export const DEFAULT_MAX_OPS = 200;
export const DEFAULT_MAX_RUNS_PER_WORKER = 100;
export const DEFAULT_WORKER_IDLE_TTL_MS = 30 * 60_000;
const ABORT_KILL_GRACE_MS = 80;

function defaultMaxWorkers() {
  const cpus = typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length;
  return Math.max(2, Math.min(4, cpus || 2));
}

function abortErrorFromSignal(signal, fallbackMessage = "Code execution aborted") {
  const reason = signal?.reason;
  if (reason instanceof StructuredError) {
    return reason;
  }
  return new StructuredError({
    layer: LAYERS.PLAYWRIGHT_MCP,
    code: ERROR_CODES.TOOL_EXECUTION_FAILED,
    message: typeof reason === "string" && reason ? reason : fallbackMessage,
    httpStatus: 499,
  });
}

export const EXECUTION_PHASES=Object.freeze(["executorWait","executorWaitFailed","executorRun","executorRunFailed","executorCleanup","executorCleanupFailed"]);
export class CodeModeExecutor {
  constructor(options = {}) {
    this.diagnostics=options.diagnostics===true?new DiagnosticTiming(EXECUTION_PHASES):null;
    this.maxWorkers = options.maxWorkers ?? defaultMaxWorkers();
    this.warmWorkers = Math.min(this.maxWorkers, options.warmWorkers ?? 1);
    this.maxRunsPerWorker = options.maxRunsPerWorker ?? DEFAULT_MAX_RUNS_PER_WORKER;
    this.workerIdleTtlMs = options.workerIdleTtlMs ?? DEFAULT_WORKER_IDLE_TTL_MS;
    this.defaultCpuBudgetMs = options.cpuBudgetMs ?? DEFAULT_CPU_BUDGET_MS;
    this.defaultMemoryLimitBytes = options.memoryLimitBytes ?? DEFAULT_MEMORY_LIMIT_BYTES;
    this.defaultMaxOps = options.maxOps ?? DEFAULT_MAX_OPS;

    this.workers = new Set();
    this.idleWorkers = [];
    this.waitQueue = [];
    this.nextExecId = 1;
    this.closed = false;

    this.reapTimer = setInterval(() => this.#reapIdleWorkers(), 60_000);
    this.reapTimer.unref?.();
  }

  #spawnWorker() {
    const worker = new Worker(WORKER_SCRIPT_PATH, {
      resourceLimits: {
        maxOldGenerationSizeMb: 96,
        maxYoungGenerationSizeMb: 32,
      },
    });
    const slot = {
      worker,
      busy: false,
      runs: 0,
      lastUsedAt: Date.now(),
      terminated: false,
      onError: null,
    };
    this.workers.add(slot);
    // Permanent error handler prevents uncaught worker errors on idle/terminating workers from crashing agbr-browser.
    worker.on("error", (err) => {
      const cb = slot.onError;
      slot.onError = null;
      this.#terminateSlot(slot);
      cb?.(err);
    });
    worker.on("exit", () => {
      slot.terminated = true;
      this.workers.delete(slot);
      const idx = this.idleWorkers.indexOf(slot);
      if (idx !== -1) this.idleWorkers.splice(idx, 1);
    });
    return slot;
  }

  #reapIdleWorkers() {
    if (this.closed) return;
    const now = Date.now();
    while (this.idleWorkers.length > this.warmWorkers) {
      const oldest = this.idleWorkers[0];
      if (!oldest || now - oldest.lastUsedAt < this.workerIdleTtlMs) break;
      this.idleWorkers.shift();
      this.#terminateSlot(oldest);
    }
  }

  #terminateSlot(slot) {
    if (!slot || slot.terminated) return;
    slot.terminated = true;
    slot.onError = null;
    this.workers.delete(slot);
    const idx = this.idleWorkers.indexOf(slot);
    if (idx !== -1) this.idleWorkers.splice(idx, 1);
    void slot.worker.terminate().catch(() => {});
  }

  #acquireWorker(signal) {
    if (signal?.aborted) {
      return Promise.reject(abortErrorFromSignal(signal));
    }
    if (this.closed) {
      return Promise.reject(
        new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Code Mode executor is shutting down",
          httpStatus: 503,
        })
      );
    }
    while (this.idleWorkers.length > 0) {
      const slot = this.idleWorkers.pop();
      if (!slot.terminated) {
        slot.busy = true;
        return Promise.resolve(slot);
      }
    }
    if (this.workers.size < this.maxWorkers) {
      const slot = this.#spawnWorker();
      slot.busy = true;
      return Promise.resolve(slot);
    }

    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject, onAbort: null, signal: signal || null };
      if (signal) {
        if (signal.aborted) {
          reject(abortErrorFromSignal(signal));
          return;
        }
        waiter.onAbort = () => {
          const idx = this.waitQueue.indexOf(waiter);
          if (idx !== -1) this.waitQueue.splice(idx, 1);
          reject(abortErrorFromSignal(signal));
        };
        signal.addEventListener("abort", waiter.onAbort, { once: true });
      }
      this.waitQueue.push(waiter);
    });
  }

  #releaseWorker(slot, { destroy = false } = {}) {
    if (!slot) return;
    slot.busy = false;
    slot.onError = null;
    slot.lastUsedAt = Date.now();
    const shouldRecycle = destroy || slot.terminated || this.closed || slot.runs >= this.maxRunsPerWorker;
    if (shouldRecycle) {
      this.#terminateSlot(slot);
    } else {
      this.idleWorkers.push(slot);
    }
    this.#dispatchWaiters();
  }

  #dispatchWaiters() {
    while (this.waitQueue.length > 0 && !this.closed) {
      let slot = null;
      while (this.idleWorkers.length > 0) {
        const candidate = this.idleWorkers.pop();
        if (!candidate.terminated) {
          slot = candidate;
          break;
        }
      }
      if (!slot && this.workers.size < this.maxWorkers) {
        slot = this.#spawnWorker();
      }
      if (!slot) return;

      const waiter = this.waitQueue.shift();
      if (waiter.onAbort && waiter.signal) {
        waiter.signal.removeEventListener("abort", waiter.onAbort);
      }
      slot.busy = true;
      waiter.resolve(slot);
    }
  }

  async execute({
    code,
    methods,
    dispatchRpc,
    timeoutMs = DEFAULT_CODE_TIMEOUT_MS,
    cpuBudgetMs = this.defaultCpuBudgetMs,
    memoryLimitBytes = this.defaultMemoryLimitBytes,
    maxOps = this.defaultMaxOps,
    signal = null,
  }) {
    if (signal?.aborted) {
      throw abortErrorFromSignal(signal);
    }

    const diag=this.diagnostics, queuedAt=diag?performance.now():0;
    let slot;
    try{slot=await this.#acquireWorker(signal);}
    catch(err){if(diag)diag.record("executorWaitFailed",queuedAt,performance.now());throw err;}
    const acquiredAt=diag?performance.now():0;
    if(diag)diag.record("executorWait",queuedAt,acquiredAt);
    if (signal?.aborted) {
      const finishAt=diag?performance.now():0;
      this.#releaseWorker(slot, { destroy: false });
      if(diag){diag.record("executorRunFailed",acquiredAt,finishAt);diag.record("executorCleanupFailed",finishAt,performance.now());}
      throw abortErrorFromSignal(signal);
    }

    slot.runs += 1;
    const execId = this.nextExecId++;
    let rpcCallsSeen = 0;

    return new Promise((resolve, reject) => {
      let settled = false;
      let killGraceTimer = null;
      let wallTimer = null;

      const onWorkerError = (err) => {
        settleErr(
          new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.TOOL_EXECUTION_FAILED,
            message: `Sandbox worker error: ${err instanceof Error ? err.message : String(err)}`,
            httpStatus: 500,
          }),
          true
        );
      };

      const onWorkerExit = (exitCode) => {
        if (settled) return;
        settleErr(
          new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.TOOL_EXECUTION_FAILED,
            message: `Sandbox worker exited unexpectedly (code ${exitCode})`,
            httpStatus: 500,
          }),
          true
        );
      };

      const onMessage = (msg) => {
        if (!msg || msg.execId !== execId || settled) return;
        if (msg.type === "rpc") {
          rpcCallsSeen += 1;
          if (rpcCallsSeen > maxOps) {
            slot.worker.postMessage({
              type: "rpcResult",
              execId,
              callId: msg.callId,
              ok: false,
              errorMessage: `Exceeded maximum browser operations per call (${maxOps})`,
            });
            return;
          }
          let args = [];
          try {
            args = JSON.parse(msg.argsJson || "[]");
          } catch {
            args = [];
          }
          void Promise.resolve()
            .then(() => dispatchRpc(msg.method, args))
            .then((val) => {
              if (settled || slot.terminated) return;
              slot.worker.postMessage({
                type: "rpcResult",
                execId,
                callId: msg.callId,
                ok: true,
                valueJson: val === undefined ? "undefined" : JSON.stringify(val),
              });
            })
            .catch((err) => {
              if (settled || slot.terminated) return;
              const errorMeta =
                err instanceof StructuredError
                  ? {
                      layer: err.layer,
                      code: err.code,
                      remediation: err.remediation || "",
                      httpStatus: err.httpStatus || 400,
                    }
                  : null;
              try {
                slot.worker.postMessage({
                  type: "rpcResult",
                  execId,
                  callId: msg.callId,
                  ok: false,
                  errorMessage: err instanceof Error ? err.message : String(err),
                  ...(errorMeta ? { errorMeta } : {}),
                });
              } catch {
                /* ignore terminated worker */
              }
            });
          return;
        }
        if (msg.type === "done") {
          const shouldRecycle = Boolean(msg.dirty);
          if (msg.ok) {
            settleOk({ result: msg.result, logs: msg.logs || [] });
          } else if (signal?.aborted) {
            settleErr(abortErrorFromSignal(signal, msg.error || "Code execution aborted"), shouldRecycle);
          } else {
            const isTimeout = msg.errorCode === ERROR_CODES.RUN_CODE_TIMEOUT;
            const meta = !isTimeout && msg.errorMeta && typeof msg.errorMeta === "object" ? msg.errorMeta : null;
            settleErr(
              new StructuredError({
                layer: meta?.layer || LAYERS.PLAYWRIGHT_MCP,
                code: isTimeout ? ERROR_CODES.RUN_CODE_TIMEOUT : meta?.code || ERROR_CODES.TOOL_EXECUTION_FAILED,
                message: msg.error || "Script execution failed",
                remediation: meta?.remediation || "",
                httpStatus: isTimeout ? 504 : Number(meta?.httpStatus) || 400,
              }),
              shouldRecycle || isTimeout
            );
          }
        }
      };

      const onAbort = () => {
        if (settled) return;
        const err = abortErrorFromSignal(signal);
        try {
          slot.worker.postMessage({ type: "abort", execId, reason: err.message, errorCode: err.code });
        } catch {
          /* ignore */
        }
        // Terminate worker if wedged in tight WASM loop beyond brief grace window.
        killGraceTimer = setTimeout(() => {
          settleErr(err, true);
        }, ABORT_KILL_GRACE_MS);
        killGraceTimer.unref?.();
      };

      const cleanupListeners = () => {
        if (wallTimer) clearTimeout(wallTimer);
        if (killGraceTimer) clearTimeout(killGraceTimer);
        slot.onError = null;
        slot.worker.off("message", onMessage);
        slot.worker.off("exit", onWorkerExit);
        if (signal) signal.removeEventListener("abort", onAbort);
      };

      const settleOk = (payload) => {
        if (settled) return;
        settled = true;
        const finishAt=diag?performance.now():0;
        cleanupListeners();
        this.#releaseWorker(slot, { destroy: false });
        if(diag){diag.record("executorRun",acquiredAt,finishAt);diag.record("executorCleanup",finishAt,performance.now());}
        resolve(payload);
      };

      const settleErr = (err, destroyWorker) => {
        if (settled) return;
        settled = true;
        const finishAt=diag?performance.now():0;
        cleanupListeners();
        this.#releaseWorker(slot, { destroy: destroyWorker });
        if(diag){diag.record("executorRunFailed",acquiredAt,finishAt);diag.record("executorCleanupFailed",finishAt,performance.now());}
        reject(err);
      };

      wallTimer = setTimeout(() => {
        settleErr(
          new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.RUN_CODE_TIMEOUT,
            message: `browser_execute exceeded wall-clock timeout (${timeoutMs}ms)`,
            remediation: "Break long scripts into smaller calls or pass a larger timeoutMs within RUN_CODE_TIMEOUT_MS",
            httpStatus: 504,
          }),
          true
        );
      }, timeoutMs);
      wallTimer.unref?.();

      slot.onError = onWorkerError;
      slot.worker.on("message", onMessage);
      slot.worker.on("exit", onWorkerExit);

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      slot.worker.postMessage({
        type: "exec",
        execId,
        code,
        methods,
        cpuBudgetMs,
        memoryLimitBytes,
        maxOps,
      });
    });
  }

  stats() {
    return {
      total: this.workers.size,
      idle: this.idleWorkers.length,
      queued: this.waitQueue.length,
      ...(this.diagnostics?{timings:this.diagnostics.snapshot()}:{}),
    };
  }

  async close() {
    this.closed = true;
    clearInterval(this.reapTimer);
    while (this.waitQueue.length > 0) {
      const waiter = this.waitQueue.shift();
      if (waiter.onAbort && waiter.signal) {
        waiter.signal.removeEventListener("abort", waiter.onAbort);
      }
      waiter.reject(
        new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Code Mode executor closed",
          httpStatus: 503,
        })
      );
    }
    const all = [...this.workers];
    this.idleWorkers.length = 0;
    this.workers.clear();
    await Promise.allSettled(all.map((slot) => slot.worker.terminate()));
  }
}
