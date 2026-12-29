// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { AdmissionController } from "./admission.mjs";
import { actionJournalConfig, openActionJournal } from "./action-journal.mjs";
import { ERROR_CODES, LAYERS, StructuredError, sendJson, sendJsonResponse, sendStructuredError } from "./errors.mjs";
import { FileStagingStore } from "./files.mjs";
import { McpHost } from "./mcp-host.mjs";
import { captureHumanWrite } from "./codemode/writer-lease.mjs";
import { resolveActiveTab, tabIdentity, tabModel } from "./session-tabs.mjs";
import { LoopbackTrustStore } from "./nss.mjs";
import { WorkerPool } from "./pool.mjs";
import { acceptWebSocket, attachSessionStream } from "./stream.mjs";
import { BROWSER_VIRTUAL_ORIGIN, readJsonBody } from "./utils.mjs";

const require = createRequire(import.meta.url);
const PLAYWRIGHT_VERSION = (() => {
  try {
    return require("playwright-core/package.json").version || "unknown";
  } catch {
    return "unknown";
  }
})();

const PKG_VERSION = (() => {
  try {
    return require("../package.json").version || "1.0.0";
  } catch {
    return "1.0.0";
  }
})();

export const SERVER_VERSION = String(process.env.AGBR_SERVER_VERSION || "").trim() || PKG_VERSION;
export const PROTOCOL_VERSION = 1;

function hasUnsafeRawPath(rawUrl) {
  const pathPart = String(rawUrl || "/").split("?")[0];
  const lower = pathPart.toLowerCase();
  if (lower.includes("%2e") || lower.includes("%2f") || lower.includes("%5c") || pathPart.includes("\\")) {
    return true;
  }
  return pathPart.split("/").some((seg) => seg === ".." || seg === ".");
}

function decodePathSegment(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new StructuredError({
      layer: LAYERS.TRANSPORT,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "Malformed percent-encoding in request path",
      httpStatus: 400,
    });
  }
}

function rejectUpgrade(socket, structuredErr, statusText) {
  const statusCode = structuredErr.httpStatus || 403;
  const body = JSON.stringify(structuredErr.toJSON());
  socket.end(
    [
      `HTTP/1.1 ${statusCode} ${statusText}`,
      "Content-Type: application/json",
      `Content-Length: ${Buffer.byteLength(body)}`,
      "Connection: close",
      "",
      body,
    ].join("\r\n")
  );
}

export function createBrowserServer(options = {}) {
  const socketPath = options.socketPath || process.env.AGBR_IPC_SOCKET || "/run/agbr-ipc/browser.sock";
  const filesBaseDir =
    options.filesBaseDir || process.env.AGBR_FILES_DIR || process.env.AGBR_FILES_ROOT || "/run/agbr-files";

  const admission = options.admission || new AdmissionController({ filesDir: filesBaseDir });
  const files =
    options.files ||
    new FileStagingStore({
      baseDir: filesBaseDir,
      minFreeMiB: admission.minFilesFreeMiB,
    });
  const trustStore = options.trustStore || new LoopbackTrustStore();
  const loopbackCaPath = options.loopbackCaPath || path.join(path.dirname(socketPath), "loopback-ca.pem");
  const pool =
    options.pool ||
    new WorkerPool({
      getWorkingSetPct: () => admission.snapshot().memoryWorkingSetPct,
    });
  const mcpHost = options.mcpHost || new McpHost({ admission, pool, files });
  let journalStartup = null;
  let actionJournal = null;
  function initializeJournal() {
    if (!journalStartup) {
      journalStartup = Promise.resolve().then(() => openActionJournal(options.actionJournalOptions ?? actionJournalConfig()))
        .then(store => {
          actionJournal = store;
          if (store) mcpHost.actionJournal = store;
          return store;
        });
    }
    return journalStartup;
  }
  async function closeJournal() {
    if (journalStartup) await journalStartup.catch(() => {});
    const store = actionJournal;
    actionJournal = null;
    if (store && mcpHost.actionJournal === store) mcpHost.actionJournal = null;
    await store?.close().catch(() => {});
  }
  let caSyncChain = Promise.resolve();
  let drainedFingerprint = "";

  let browserReadiness = { state: "not_tested" };
  let startupCheck;
  function initializeReadiness() {
    if (startupCheck) return startupCheck;
    browserReadiness = { state: "checking" };
    startupCheck = Promise.resolve().then(() => pool.startVerified()).then(
      () => { browserReadiness = { state: "ready", checkedAt: new Date().toISOString() }; },
      (err) => {
        const known = ["sandbox_disabled", "sandbox_not_tested", "sandbox_launch_failed", "sandbox_unverified", "renderer_failed"];
        const reason = known.includes(err?.reason) ? err.reason : "worker_launch_failed";
        browserReadiness = { state: "blocked", reason, checkedAt: new Date().toISOString() };
        console.error("[agbr-browser] renderer preflight blocked:", reason);
      }
    );
    return startupCheck;
  }
  function unavailable() {
    return new StructuredError({
      layer: LAYERS.BROWSER, code: ERROR_CODES.WORKER_LAUNCH_FAILED, httpStatus: 503,
      message: "Sandboxed renderer is not ready",
      remediation: "Inspect server /health browserReadiness and compatible host settings before restart",
    });
  }

  function buildHealthPayload() {
    const snap = admission.snapshot();
    const poolStats = pool.stats();
    const workers = {
      warm: poolStats.warm,
      active: poolStats.active,
    };
    if (typeof poolStats.max === "number" && Number.isFinite(poolStats.max) && poolStats.max > 0) {
      workers.max = poolStats.max;
    }
    if (typeof poolStats.draining === "number" && Number.isFinite(poolStats.draining) && poolStats.draining >= 0) {
      workers.draining = poolStats.draining;
    }
    const payload = {
      ok: browserReadiness.state === "ready",
      browserReadiness: { ...browserReadiness },
      protocolVersion: PROTOCOL_VERSION,
      serverVersion: SERVER_VERSION,
      playwrightVersion: PLAYWRIGHT_VERSION,
      toolMode: mcpHost.toolMode,
      workers,
      sessions: {
        active: snap.activeSessions,
        queued: snap.queuedSessions,
      },
      memoryWorkingSetPct: snap.memoryWorkingSetPct,
      shmPct: snap.shmPct,
      filesFreeMiB: snap.filesFreeMiB,
      uptimeSec: Math.floor(process.uptime()),
    };
    if (typeof snap.memoryUsedMiB === "number" && Number.isFinite(snap.memoryUsedMiB)) {
      payload.memoryUsedMiB = snap.memoryUsedMiB;
    }
    if (typeof snap.memoryLimitMiB === "number" && Number.isFinite(snap.memoryLimitMiB) && snap.memoryLimitMiB > 0) {
      payload.memoryLimitMiB = snap.memoryLimitMiB;
    }
    if (typeof snap.memorySource === "string" && snap.memorySource) {
      payload.memorySource = snap.memorySource;
    }
    if (typeof snap.shmTotalMiB === "number" && Number.isFinite(snap.shmTotalMiB) && snap.shmTotalMiB > 0) {
      payload.shmTotalMiB = snap.shmTotalMiB;
      if (typeof snap.shmUsedMiB === "number" && Number.isFinite(snap.shmUsedMiB)) {
        payload.shmUsedMiB = snap.shmUsedMiB;
      }
    }
    if (typeof snap.cpuPct === "number" && Number.isFinite(snap.cpuPct)) {
      payload.cpuPct = snap.cpuPct;
    }
    if (typeof snap.cpuCores === "number" && Number.isFinite(snap.cpuCores) && snap.cpuCores > 0) {
      payload.cpuCores = snap.cpuCores;
    }
    if (typeof snap.loadAvg1m === "number" && Number.isFinite(snap.loadAvg1m)) {
      payload.loadAvg1m = snap.loadAvg1m;
    }
    if (snap.thresholds && typeof snap.thresholds === "object") {
      payload.thresholds = snap.thresholds;
    }
    if (typeof mcpHost.codeModeStats === "function") {
      payload.codeMode = mcpHost.codeModeStats();
    }
    return payload;
  }

  async function handleHttpRequest(req, res) {
    if (hasUnsafeRawPath(req.url)) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: ERROR_CODES.SESSION_FORBIDDEN,
        message: "Rejected request path containing traversal segments",
        httpStatus: 403,
      });
    }

    let url;
    try {
      url = new URL(req.url || "/", BROWSER_VIRTUAL_ORIGIN);
    } catch {
      throw new StructuredError({
        layer: LAYERS.TRANSPORT,
        code: ERROR_CODES.TOOL_EXECUTION_FAILED,
        message: "Malformed request URL",
        httpStatus: 400,
      });
    }
    const pathname = url.pathname;
    const clientId = String(req.headers["x-agbr-client-id"] || "").trim();
    const tunnelIdHeader = String(req.headers["x-agbr-tunnel-id"] || "").trim();

    // Defense-in-depth: /internal/* routes are strictly for agbr-gateway (never proxied client traffic).
    if (pathname.startsWith("/internal/") && (clientId || tunnelIdHeader)) {
      throw new StructuredError({
        layer: LAYERS.AUTH,
        code: ERROR_CODES.SESSION_FORBIDDEN,
        message: "Internal routes cannot be called from proxied client tunnels",
        httpStatus: 403,
      });
    }

    if (req.method === "GET" && pathname === "/internal/health") {
      const health = buildHealthPayload();
      sendJson(res, health.ok ? 200 : 503, health);
      return;
    }

    if (req.method === "GET" && pathname === "/internal/live") {
      sendJson(res, 200, { live: true });
      return;
    }
    if (browserReadiness.state !== "ready") throw unavailable();

    if (req.method === "POST" && pathname === "/internal/loopback-ca") {
      const body = await readJsonBody(req, { maxBytes: 64 * 1024, emptyValue: {} });
      const runSync = async () => {
        const installRes =
          typeof trustStore.installPEMAsync === "function"
            ? await trustStore.installPEMAsync(body.certPem)
            : trustStore.installPEM(body.certPem);
        const fingerprint =
          installRes.fingerprint ||
          crypto.createHash("sha256").update(`${String(body.certPem || "").trim()}\n`).digest("hex");
        const needsDrain = Boolean(installRes.changed) || fingerprint !== drainedFingerprint;
        if (needsDrain && typeof pool.drainIdleWorkers === "function") {
          await pool.drainIdleWorkers();
        }
        drainedFingerprint = fingerprint;
        return { ok: true, changed: needsDrain };
      };
      const syncPromise = caSyncChain.then(runSync, runSync);
      caSyncChain = syncPromise.catch(() => {});
      const result = await syncPromise;
      sendJson(res, 200, result);
      return;
    }

    const tunnelLocalPortsMatch = pathname.match(/^\/internal\/tunnels\/([^/]+)\/local-ports$/);
    if (req.method === "PUT" && tunnelLocalPortsMatch) {
      const body = await readJsonBody(req, { maxBytes: 16 * 1024, emptyValue: {} });
      if (typeof body.hasLocalPorts !== "boolean") {
        throw new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "PUT /internal/tunnels/:id/local-ports requires boolean hasLocalPorts field",
          httpStatus: 400,
        });
      }
      await mcpHost.setTunnelLocalPorts(decodePathSegment(tunnelLocalPortsMatch[1]), body.hasLocalPorts);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (pathname === "/mcp") {
      if (req.method === "POST") {
        await mcpHost.handleMcpPost(req, res);
        return;
      }
      if (req.method === "DELETE") {
        await mcpHost.handleMcpDelete(req, res);
        return;
      }
      res.writeHead(405, { Allow: "POST, DELETE" });
      res.end();
      return;
    }

    const tunnelMatch = pathname.match(/^\/internal\/tunnels\/([^/]+)$/);
    if (req.method === "DELETE" && tunnelMatch) {
      await mcpHost.closeTunnelSessions(decodePathSegment(tunnelMatch[1]));
      res.writeHead(204);
      res.end();
      return;
    }

    const uploadMatch = pathname.match(/^\/sessions\/([^/]+)\/files$/);
    if (req.method === "POST" && uploadMatch) {
      const sessionId = decodePathSegment(uploadMatch[1]);
      mcpHost.getSessionForClient(sessionId, clientId);
      await files.handleUpload(req, res, sessionId);
      return;
    }

    const downloadMatch = pathname.match(/^\/sessions\/([^/]+)\/files\/([^/]+)$/);
    if (req.method === "GET" && downloadMatch) {
      const sessionId = decodePathSegment(downloadMatch[1]);
      const name = decodePathSegment(downloadMatch[2]);
      mcpHost.getSessionForClient(sessionId, clientId);
      await files.handleDownload(res, sessionId, name);
      return;
    }

    if (req.method === "GET" && pathname === "/api/live/sessions") {
      if (!clientId) {
        throw new StructuredError({
          layer: LAYERS.AUTH,
          code: ERROR_CODES.KEY_MISSING,
          message: "Missing X-AGBR-Client-Id header",
          httpStatus: 401,
        });
      }
      const includeIdle = url.searchParams.get("includeIdle") === "1" || url.searchParams.get("includeIdle") === "true";
      const sessions = await mcpHost.listLiveSessions(clientId, { includeIdle });
      sendJsonResponse(res, {
        statusCode: 200,
        payload: { sessions, health: buildHealthPayload() },
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    if (req.method === "POST" && pathname === "/api/live/heartbeat") {
      const body = await readJsonBody(req, { maxBytes: 64 * 1024, emptyValue: {} });
      if (!body || !Array.isArray(body.sessionIds)) {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "POST /api/live/heartbeat requires sessionIds array",
          httpStatus: 400,
        });
      }
      const result = mcpHost.heartbeatLiveSessions(clientId, body.sessionIds);
      sendJsonResponse(res, {
        statusCode: 200,
        payload: result,
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    const renameMatch = pathname.match(/^\/api\/live\/rename\/([^/]+)$/);
    if (req.method === "POST" && renameMatch) {
      const sessionId = decodePathSegment(renameMatch[1]);
      const body = await readJsonBody(req, { maxBytes: 16 * 1024, emptyValue: {} });
      if (!body || typeof body.sessionName !== "string") {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "POST /api/live/rename/:id requires string sessionName field",
          httpStatus: 400,
        });
      }
      const result = mcpHost.renameSession(sessionId, clientId, body.sessionName);
      sendJsonResponse(res, {
        statusCode: 200,
        payload: result,
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    const closeMatch = pathname.match(/^\/api\/live\/close\/([^/]+)$/);
    if (req.method === "POST" && closeMatch) {
      const sessionId = decodePathSegment(closeMatch[1]);
      const result = await mcpHost.closeLiveSession(sessionId, clientId);
      sendJsonResponse(res, {
        statusCode: 200,
        payload: result,
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    const liveUploadMatch = pathname.match(/^\/api\/live\/upload\/([^/]+)$/);
    if (req.method === "POST" && liveUploadMatch) {
      const sessionId = decodePathSegment(liveUploadMatch[1]);
      const session = mcpHost.getSessionForClient(sessionId, clientId);
      const viewerId = String(url.searchParams.get("viewerId") || "").trim();
      if (
        !session.takeover.active ||
        !session.takeover.ready ||
        (viewerId && session.takeover.viewerId && session.takeover.viewerId !== viewerId)
      ) {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
          message: "Take control before uploading files from Live View",
          httpStatus: 409,
        });
      }
      const currentHumanPage = () => resolveActiveTab(session, session.context, { human: true }).page;
      const activePg = currentHumanPage();
      const guard = captureHumanWrite(session, viewerId || session.takeover.viewerId, activePg, currentHumanPage);
      // Staging is non-mutating for the browser; revalidate claim and tab *after* the upload.
      const entry = await files.stageUploadRequest(req, sessionId);
      let attached = false;
      let via = "staged";
      await guard.run(async assertCurrent => {
        const streamChooser = session.activeStream?.consumePendingFileChooser?.(activePg) || null;
        const cmChooser =
          !streamChooser && session.codeModeSession?.pendingFileChooser?.page === activePg &&
          !activePg?.isClosed?.() ? session.codeModeSession.pendingFileChooser : null;
        if (streamChooser?.chooser && streamChooser.page === activePg) {
          assertCurrent();
          await streamChooser.chooser.setFiles([entry.remotePath]);
          attached = true; via = "filechooser";
        } else if (cmChooser?.chooser) {
          assertCurrent();
          session.codeModeSession.pendingFileChooser = null;
          await cmChooser.chooser.setFiles([entry.remotePath]);
          attached = true; via = "filechooser";
        } else if (activePg && typeof activePg.locator === "function") {
          const focused = activePg.locator('input[type="file"]:focus');
          if ((await focused.count().catch(() => 0)) === 1) {
            assertCurrent();
            await focused.setInputFiles([entry.remotePath], { timeout: 5_000 });
            attached = true; via = "focused-input";
          } else {
            const allInputs = activePg.locator('input[type="file"]');
            const totalInputs = await allInputs.count().catch(() => 0);
            if (totalInputs === 1) {
              assertCurrent();
              await allInputs.first().setInputFiles([entry.remotePath], { timeout: 5_000 });
              attached = true; via = "file-input";
            }
          }
        }
      });
      mcpHost.touchTakeover(session);
      sendJsonResponse(res, {
        statusCode: 201,
        payload: {
          ok: true,
          attached,
          via,
          name: entry.name,
          handleId: entry.handleId,
          sizeBytes: entry.sizeBytes,
        },
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    const takeoverWaitMatch = pathname.match(/^\/api\/live\/takeover-wait\/([^/]+)$/);
    if (req.method === "GET" && takeoverWaitMatch) {
      const sessionId = decodePathSegment(takeoverWaitMatch[1]);
      const rawTimeout = Number(url.searchParams.get("timeoutMs"));
      const waitForAcquire = url.searchParams.get("waitForAcquire") === "1" || url.searchParams.get("waitForAcquire") === "true";
      const reqAbort = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) reqAbort.abort();
      };
      res.once?.("close", onClose);
      try {
        const result = await mcpHost.waitForTakeoverRelease(sessionId, clientId, {
          timeoutMs: Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : undefined,
          waitForAcquire,
          signal: reqAbort.signal,
          stageDownloadsForMcp: false,
        });
        if (res.destroyed || res.writableEnded) {
          if (result?.status === "released" && result?.takeoverId !== undefined) {
            mcpHost.restoreUnacknowledgedTakeoverForClient(sessionId, clientId, result.takeoverId);
          }
          return;
        }
        const extraHeaders = { "Cache-Control": "no-store" };
        const humanDownloads = result?.humanActions?.downloads;
        if (Array.isArray(humanDownloads) && humanDownloads.length > 0) {
          extraHeaders["x-agbr-downloads"] = Buffer.from(JSON.stringify(humanDownloads), "utf8").toString("base64");
        }
        sendJsonResponse(res, {
          statusCode: 200,
          payload: result,
          headers: extraHeaders,
        });
      } finally {
        res.off?.("close", onClose);
      }
      return;
    }

    const takeoverMatch = pathname.match(/^\/api\/live\/takeover\/([^/]+)$/);
    if (req.method === "POST" && takeoverMatch) {
      const sessionId = decodePathSegment(takeoverMatch[1]);
      const body = await readJsonBody(req, { maxBytes: 64 * 1024, emptyValue: {} });
      if (typeof body.active !== "boolean") {
        throw new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "POST /api/live/takeover/:id requires boolean active field",
          httpStatus: 400,
        });
      }
      const result = await mcpHost.setTakeover(sessionId, clientId, {
        active: body.active,
        viewerId: body.viewerId,
      });
      sendJsonResponse(res, {
        statusCode: 200,
        payload: result,
        headers: { "Cache-Control": "no-store" },
      });
      return;
    }

    // Live View journal. The tunnel ID is set by the gateway only; it is what tells the session
    // owner's connection apart from everyone else holding the same key. Nothing here is logged.
    const journalMatch = pathname.match(/^\/api\/live\/(journal|journal-access)\/([^/]+)$/);
    if (req.method === "POST" && (journalMatch || pathname === "/api/live/journal-approve")) {
      const body = (await readJsonBody(req, { maxBytes: 4 * 1024, emptyValue: {} })) || {};
      const tunnelId = String(req.headers["x-agbr-tunnel-id"] || "").trim();
      const badRequest = (message) => new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.TOOL_EXECUTION_FAILED, message, httpStatus: 400,
      });
      let payload;
      if (!journalMatch) {
        payload = mcpHost.approveJournalAccess(body.code, clientId, tunnelId, body.confirm === true);
      } else {
        const sessionId = decodePathSegment(journalMatch[2]);
        if (journalMatch[1] === "journal") {
          if (body.cursor != null && !(Number.isInteger(body.cursor) && body.cursor > 0)) {
            throw badRequest("Journal cursor must be a positive integer");
          }
          payload = mcpHost.readLiveJournal(sessionId, clientId, tunnelId, body);
        } else if (body.action === "request") {
          payload = mcpHost.requestJournalAccess(sessionId, clientId, tunnelId);
        } else if (body.action === "revoke") {
          mcpHost.revokeJournalAccess(sessionId, clientId, body.ticket);
          payload = { ok: true };
        } else {
          throw badRequest("Journal access action must be request or revoke");
        }
      }
      sendJsonResponse(res, { statusCode: 200, payload, headers: { "Cache-Control": "no-store" } });
      return;
    }

    sendJson(
      res,
      404,
      new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.SESSION_NOT_FOUND,
        message: `Unknown route: ${req.method} ${pathname}`,
        httpStatus: 404,
      }).toJSON()
    );
  }

  function handleLiveStreamUpgrade(req, socket, head) {
    if (browserReadiness.state !== "ready") {
      rejectUpgrade(socket, unavailable(), "Service Unavailable");
      return;
    }
    if (hasUnsafeRawPath(req.url)) {
      rejectUpgrade(
        socket,
        new StructuredError({
          layer: LAYERS.AUTH,
          code: ERROR_CODES.SESSION_FORBIDDEN,
          message: "Rejected WebSocket path containing traversal segments",
          httpStatus: 403,
        }),
        "Forbidden"
      );
      return;
    }

    let url;
    try {
      url = new URL(req.url || "/", BROWSER_VIRTUAL_ORIGIN);
    } catch {
      rejectUpgrade(
        socket,
        new StructuredError({
          layer: LAYERS.TRANSPORT,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "Malformed WebSocket upgrade URL",
          httpStatus: 400,
        }),
        "Bad Request"
      );
      return;
    }
    const streamMatch = url.pathname.match(/^\/api\/live\/stream\/([^/]+)$/);
    if (!streamMatch) {
      socket.end("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      return;
    }

    let sessionId;
    try {
      sessionId = decodeURIComponent(streamMatch[1]);
    } catch {
      rejectUpgrade(
        socket,
        new StructuredError({
          layer: LAYERS.TRANSPORT,
          code: ERROR_CODES.TOOL_EXECUTION_FAILED,
          message: "Malformed percent-encoding in WebSocket stream session ID",
          httpStatus: 400,
        }),
        "Bad Request"
      );
      return;
    }
    const clientId = String(req.headers["x-agbr-client-id"] || "").trim();
    const viewerId = url.searchParams.get("viewerId") || crypto.randomUUID();
    const initialPageIndex = Number(url.searchParams.get("pageIndex") || 0) || 0;
    const force = url.searchParams.get("force") === "1";

    let session;
    try {
      session = mcpHost.getSessionForClient(sessionId, clientId);
    } catch (err) {
      const se =
        err instanceof StructuredError
          ? err
          : new StructuredError({
              layer: LAYERS.AUTH,
              code: ERROR_CODES.SESSION_FORBIDDEN,
              message: "Forbidden",
              httpStatus: 403,
            });
      rejectUpgrade(socket, se, se.httpStatus === 404 ? "Not Found" : "Forbidden");
      return;
    }

    if (!session.context) {
      rejectUpgrade(
        socket,
        new StructuredError({
          layer: LAYERS.BROWSER,
          code: ERROR_CODES.CONTEXT_CLOSED,
          message: "Browser context has not been initialized yet (no browser tool called)",
          remediation: "Wait for the agent to run its first browser tool call before opening Live View",
          httpStatus: 409,
        }),
        "Conflict"
      );
      return;
    }

    if (session.activeStream && !force) {
      rejectUpgrade(
        socket,
        new StructuredError({
          layer: LAYERS.PLAYWRIGHT_MCP,
          code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE,
          message: "Another Live View viewer is already attached to this session",
          remediation: "Close the existing viewer or pass force=1 to take over the stream",
          httpStatus: 409,
        }),
        "Conflict"
      );
      return;
    }
    if (session.activeStream && force) {
      session.activeStream.cleanup("Replaced by new viewer");
      session.activeStream = null;
    }

    const clientWs = acceptWebSocket(req, socket, head);
    if (!clientWs) return;

    // A context without an open tab makes the stream dispose itself before attachSessionStream returns.
    let streamHandle = null;
    let disposed = false;
    streamHandle = attachSessionStream({
      clientWs,
      context: session.context,
      viewerId,
      initialPageIndex,
      isTakeoverHeld: (vid) => Boolean(session.takeover.active && session.takeover.ready && session.takeover.viewerId === vid),
      captureWrite: (page) => captureHumanWrite(session, viewerId, page, () => session.activeStream?.getActivePage?.() ?? null),
      describeTab: (page) => {
        const identity = tabIdentity(session, session.context, page);
        return { ...identity, model: tabModel(session, identity) };
      },
      onTakeoverControl: (active, vid) => mcpHost.setTakeover(session.id, clientId, { active, viewerId: vid }),
      onInputActivity: () => {
        const now = Date.now();
        session.lastActiveAt = new Date(now).toISOString();
        session.expiresAt = Math.max(session.expiresAt, now + mcpHost.sessionTtlMs);
        mcpHost.touchTakeover(session);
      },
      getTakeoverJournal: () =>
        session.takeover.active && session.takeover.ready && session.takeover.viewerId === viewerId
          ? session.takeover.journal
          : null,
      getActionHistory: () => session.actionHistory || [],
      reserveGrowth: (kind, initial) => session.reserveGrowth?.(kind, initial),
      onDispose: () => {
        disposed = true;
        // Both are null when the stream disposes during attach; the viewer's Takeover still has to end.
        if (session.activeStream === streamHandle) {
          if (session.takeover.active && session.takeover.viewerId === viewerId) {
            // releaseTakeover captures the human page synchronously before stream is removed.
            void mcpHost.releaseTakeover(session, "viewer_disconnected");
          }
          session.activeStream = null;
        }
      },
    });
    if (!disposed) session.activeStream = streamHandle;
  }

  const server = http.createServer((req, res) => {
    handleHttpRequest(req, res).catch((err) => sendStructuredError(res, err));
  });
  // Keep requestTimeout above both MAX_TAKEOVER_WAIT_MS (300s) and RUN_CODE_TIMEOUT_MS.
  server.requestTimeout = Math.max(315_000, (mcpHost.runCodeTimeoutMs || 60_000) + 15_000);
  server.on("upgrade", handleLiveStreamUpgrade);

  async function start() {
    try {
      await initializeJournal();
      files.sweepOrphans();
      try {
        const loadRes = trustStore.loadFromFile(loopbackCaPath);
        if (loadRes?.loaded && loadRes?.fingerprint) {
          drainedFingerprint = loadRes.fingerprint;
        }
      } catch (err) {
        console.error("[agbr-browser] warning: failed loading initial loopback CA PEM:", err);
      }
      fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o2770 });
      try {
        fs.unlinkSync(socketPath);
      } catch {
        /* ignore missing stale socket */
      }
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(socketPath, resolve);
      });
      fs.chmodSync(socketPath, 0o660);
      await initializeReadiness();
      return { socketPath };
    } catch (error) {
      await closeJournal();
      throw error;
    }
  }

  async function close() {
    try { await mcpHost.close(); }
    finally { await closeJournal(); }
    admission.close();
    await pool.close();
    server.closeIdleConnections?.();
    await new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(forceTimer);
        resolve();
      };
      const forceTimer = setTimeout(() => {
        server.closeAllConnections?.();
        finish();
      }, 2_000);
      forceTimer.unref?.();
      server.close(finish);
    });
    try {
      fs.unlinkSync(socketPath);
    } catch {
      /* ignore */
    }
  }

  return { server, start, close, initializeReadiness, initializeJournal, admission, pool, files, mcpHost, trustStore, buildHealthPayload };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.umask(0o007);
  const app = createBrowserServer();
  app
    .start()
    .then(({ socketPath }) => {
      console.error(`[agbr-browser] listening on unix://${socketPath} (playwright ${PLAYWRIGHT_VERSION})`);
    })
    .catch((err) => {
      console.error("[agbr-browser] fatal startup error:", err);
      process.exit(1);
    });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error(`[agbr-browser] received ${signal}, shutting down...`);
    app
      .close()
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}
