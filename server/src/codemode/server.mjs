// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { createRequire } from "node:module";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { ERROR_CODES, LAYERS, StructuredError } from "../errors.mjs";
import { sanitizeSessionName } from "../utils.mjs";
import { BROWSER_EXECUTE_DESCRIPTION, DOC_TOPICS, searchBrowserDocs } from "./docs.mjs";
import { CodeModeSession, SDK_METHODS } from "./sdk.mjs";

const require = createRequire(import.meta.url);
const CODE_MODE_VERSION = (() => {
  const envVer = String(process.env.AGBR_SERVER_VERSION || "").trim();
  if (envVer) return envVer;
  try {
    return require("../../package.json").version || "1.0.0";
  } catch {
    return "1.0.0";
  }
})();

const DEFAULT_RESULT_CAP_BYTES = 32 * 1024;
const MIN_RESULT_CAP_BYTES = 1024;
const HARD_RESULT_CAP_BYTES = 256 * 1024;

const CODE_MODE_TOOLS = Object.freeze([
  {
    name: "browser_execute",
    description: BROWSER_EXECUTE_DESCRIPTION,
    inputSchema: {
      type: "object",
      properties: {
        code: {
          type: "string",
          description: "Async JS/TS script body or `async (browser) => { ... }` using the `browser` SDK.",
        },
        timeoutMs: {
          type: "number",
          description: "Optional wall-clock timeout in ms (clamped to server RUN_CODE_TIMEOUT_MS).",
        },
        maxBytes: {
          type: "number",
          description: "Optional max UTF-8 response size in bytes (default 32768, hard cap 262144).",
        },
        session_name: {
          type: "string",
          description: "Optional human-readable session label displayed in Live View (max 64 chars).",
        },
      },
      required: ["code"],
    },
  },
  {
    name: "browser_docs",
    description: "Look up TypeScript signatures and recipes for the `browser` SDK used inside `browser_execute`.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Optional search keywords (e.g. 'iframe', 'download', 'network')." },
        topic: {
          type: "string",
          enum: DOC_TOPICS,
          description: "Optional topic filter.",
        },
      },
    },
  },
  {
    name: "browser_file_upload",
    description:
      "Stage local files through the client upload jail and optionally attach them to a page file input or active file chooser.",
    inputSchema: {
      type: "object",
      properties: {
        paths: {
          type: "array",
          items: { type: "string" },
          description: "Local file paths inside the client upload directory.",
        },
        target: {
          oneOf: [{ type: "string" }, { type: "object" }],
          description: "Optional Target selector/locator for the <input type='file'> element.",
        },
        stageOnly: {
          type: "boolean",
          description: "If true, only stage files and return opaque uploadHandles for browser.setInputFiles().",
        },
      },
      required: ["paths"],
    },
  },
  {
    name: "browser_wait_for_release",
    description:
      "Block until the human releases Live View Takeover Control and return a privacy-safe summary of their actions (clicks, non-secret inputs, navigations, tabs, downloads) so you can resume automatically.",
    inputSchema: {
      type: "object",
      properties: {
        timeoutMs: {
          type: "number",
          description: "Optional wait budget in ms (default 45000, max 300000). Returns status='still_active' cleanly if still held.",
        },
        waitForAcquire: {
          type: "boolean",
          description: "If true and takeover is not active yet, wait for the user to take control and then release it.",
        },
      },
    },
  },
]);

function cloneHumanTakeoverForCompaction(ht) {
  if (!ht || typeof ht !== "object") return ht;
  const copy = { ...ht };
  if (ht.before && typeof ht.before === "object") {
    copy.before = { ...ht.before };
  }
  if (ht.after && typeof ht.after === "object") {
    copy.after = {
      ...ht.after,
      ...(Array.isArray(ht.after.tabs)
        ? { tabs: ht.after.tabs.map((t) => (t && typeof t === "object" ? { ...t } : t)) }
        : {}),
    };
  }
  if (ht.humanActions && typeof ht.humanActions === "object") {
    const ha = ht.humanActions;
    copy.humanActions = {
      ...ha,
      ...(Array.isArray(ha.navigations) ? { navigations: [...ha.navigations] } : {}),
      ...(Array.isArray(ha.clicks) ? { clicks: [...ha.clicks] } : {}),
      ...(Array.isArray(ha.inputs) ? { inputs: [...ha.inputs] } : {}),
      ...(Array.isArray(ha.keys) ? { keys: [...ha.keys] } : {}),
      ...(Array.isArray(ha.tabEvents) ? { tabEvents: [...ha.tabEvents] } : {}),
      ...(Array.isArray(ha.downloads)
        ? { downloads: ha.downloads.map((d) => (d && typeof d === "object" ? { ...d } : d)) }
        : {}),
    };
  }
  return copy;
}

function trimHumanTakeoverToFit(envelope, cap) {
  const ht = envelope.humanTakeover;
  if (!ht || typeof ht !== "object") return;
  const fits = () => Buffer.byteLength(JSON.stringify(envelope), "utf8") <= cap;
  if (fits()) return;

  const ha = ht.humanActions && typeof ht.humanActions === "object" ? ht.humanActions : null;
  if (ha) {
    const detailKeys = ["inputs", "clicks", "navigations", "tabEvents", "keys"];
    while (!fits()) {
      let largestKey = null;
      let largestLen = 0;
      for (const k of detailKeys) {
        if (Array.isArray(ha[k]) && ha[k].length > largestLen) {
          largestLen = ha[k].length;
          largestKey = k;
        }
      }
      if (!largestKey) break;
      ha.truncated = true;
      ha[largestKey].pop();
    }
  }
  if (fits()) return;

  if (ht.after && Array.isArray(ht.after.tabs) && ht.after.tabs.length > 0) {
    while (ht.after.tabs.length > 0 && !fits()) {
      ht.after.tabs.pop();
    }
  }
  if (fits()) return;

  if (envelope.url.length > 128) envelope.url = envelope.url.slice(0, 128);
  if (envelope.title.length > 80) envelope.title = envelope.title.slice(0, 80);
  if (ht.before && typeof ht.before === "object") {
    if (typeof ht.before.url === "string" && ht.before.url.length > 128) ht.before.url = ht.before.url.slice(0, 128);
    if (typeof ht.before.title === "string" && ht.before.title.length > 80) ht.before.title = ht.before.title.slice(0, 80);
  }
  if (ht.after && typeof ht.after === "object") {
    if (typeof ht.after.url === "string" && ht.after.url.length > 128) ht.after.url = ht.after.url.slice(0, 128);
    if (typeof ht.after.title === "string" && ht.after.title.length > 80) ht.after.title = ht.after.title.slice(0, 80);
    if (!fits()) delete ht.after.tabs;
    if (!fits()) delete ht.after.viewport;
  }
  if (fits()) return;

  if (ha) {
    for (const k of ["inputs", "clicks", "navigations", "tabEvents", "keys"]) {
      if (Array.isArray(ha[k]) && ha[k].length === 0 && !fits()) {
        delete ha[k];
      }
    }
    if (ha.viewportChanged === null && !fits()) {
      delete ha.viewportChanged;
    }
    if (typeof ha.summary === "string" && ha.summary.length > 160 && !fits()) {
      ha.summary = ha.summary.slice(0, 160);
    }
    if (ha.truncated && !fits()) {
      delete ha.truncated;
    }
    if (Array.isArray(ha.downloads) && !fits()) {
      while (ha.downloads.length > 1 && !fits()) {
        ha.downloads.pop();
      }
      if (!fits() && ha.downloads.length === 1 && ha.downloads[0] && typeof ha.downloads[0] === "object") {
        const d = ha.downloads[0];
        delete d.sha256;
        if (!fits() && typeof d.remotePath === "string" && d.remotePath.length > 128) {
          d.remotePath = d.remotePath.slice(0, 128);
        }
        if (!fits() && typeof d.name === "string" && d.name.length > 64) {
          d.name = d.name.slice(0, 64);
        }
      }
    }
  }
  while (envelope.downloads.length > 0 && !fits()) {
    envelope.downloads.pop();
  }
  if (fits()) return;

  // Hard fallback guarantee so serialized payload never exceeds maxBytes even under extreme path/URL sizes.
  envelope.url = envelope.url.slice(0, 64);
  envelope.title = envelope.title.slice(0, 48);
  envelope.humanTakeover = {
    takeoverId: ht.takeoverId,
    reason: String(ht.reason || "").slice(0, 32),
    before: { url: String(ht.before?.url || "").slice(0, 64), title: String(ht.before?.title || "").slice(0, 40) },
    after: { url: String(ht.after?.url || "").slice(0, 64), title: String(ht.after?.title || "").slice(0, 40) },
    humanActions: {
      summary: String(ha?.summary || "").slice(0, 80),
      downloads:
        Array.isArray(ha?.downloads) && ha.downloads.length > 0
          ? [{ name: String(ha.downloads[0]?.name || "").slice(0, 48) }]
          : [],
    },
  };
}

export function compactJsonPayload(payload, requestedMaxBytes = DEFAULT_RESULT_CAP_BYTES) {
  const cap = Math.max(MIN_RESULT_CAP_BYTES, Math.min(HARD_RESULT_CAP_BYTES, Math.round(requestedMaxBytes || DEFAULT_RESULT_CAP_BYTES)));
  const full = JSON.stringify(payload);
  const originalBytes = Buffer.byteLength(full, "utf8");
  if (originalBytes <= cap) {
    return full;
  }

  const previewSource = JSON.stringify(payload.result ?? null) || "null";
  const trimmedLogs = Array.isArray(payload.logs) ? payload.logs.slice(-20) : [];
  const envelope = {
    resultPreview: "",
    truncated: true,
    originalBytes,
    maxBytes: cap,
    logs: trimmedLogs,
    url: String(payload.url || "").slice(0, 512),
    title: String(payload.title || "").slice(0, 256),
    downloads: Array.isArray(payload.downloads) ? payload.downloads.slice(-20) : [],
    ...(payload.humanTakeover ? { humanTakeover: cloneHumanTakeoverForCompaction(payload.humanTakeover) } : {}),
  };

  // Shrink logs first if metadata alone exceeds half the cap.
  while (envelope.logs.length > 0 && Buffer.byteLength(JSON.stringify(envelope), "utf8") > Math.floor(cap / 2)) {
    envelope.logs.shift();
  }

  // Trim verbose humanTakeover detail arrays if needed so serialized output stays within cap.
  if (envelope.humanTakeover && Buffer.byteLength(JSON.stringify(envelope), "utf8") > cap) {
    trimHumanTakeoverToFit(envelope, cap);
  }

  // Binary search the longest UTF-16 prefix of previewSource whose serialized envelope fits strictly within `cap` UTF-8 bytes.
  let lo = 0;
  let hi = Math.min(previewSource.length, cap);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    envelope.resultPreview = previewSource.slice(0, mid);
    if (Buffer.byteLength(JSON.stringify(envelope), "utf8") <= cap) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  envelope.resultPreview = previewSource.slice(0, lo);
  return JSON.stringify(envelope);
}

function remediationForToolError(message) {
  const msg = String(message || "");
  if (/Execution context was destroyed|Cannot find context with specified id/i.test(msg)) {
    return "Page navigated while eval or action ran. Wait for navigation to settle via browser.waitForURL() or browser.waitForLoadState('domcontentloaded') before calling browser.eval().";
  }
  if (/strict mode violation/i.test(msg)) {
    return "Locator matched multiple elements. Narrow the target or pass { nth: 0 } (e.g. { role: 'button', name: /Save/i, nth: 0 }).";
  }
  if (/Timeout/i.test(msg) && /waiting for event\s+["']response["']/i.test(msg)) {
    return "Expected HTTP response did not arrive before timeout. Inspect browser.network() to verify the URL/method/status or raise timeoutMs.";
  }
  if (/Timeout/i.test(msg) && /waiting for event\s+["']download["']/i.test(msg)) {
    return "No browser download fired before timeout. Verify the trigger click or use browser.saveResponseBody() for fetch/blob downloads.";
  }
  if (/Timeout/i.test(msg) && /waitForURL|navigation|navigating|page\.goto/i.test(msg)) {
    return "URL or navigation did not settle before timeout. Check browser.url(), browser.network({ failedOnly: true }), or raise timeoutMs.";
  }
  if (/Timeout/i.test(msg) && /locator|selector|waiting for/i.test(msg)) {
    return "Target element was not found or visible before timeout. Retry with a { role, name } / { label } locator or a { ref } from browser.find(text) or browser.snapshot({ interactive: true, viewport: true }), or verify the active tab/frame.";
  }
  if (/Target page, context or browser has been closed/i.test(msg)) {
    return "Active tab or context closed. Call browser.tabs() to switch tabs or browser.newTab() to open a new page.";
  }
  if (/ERR_TUNNEL_CONNECTION_FAILED|ERR_PROXY_CONNECTION_FAILED/i.test(msg)) {
    return "Proxy tunnel to the target failed. For internal/VPN hosts, verify your workstation VPN is connected and the domain is allowlisted (AGBR_VPN_DOMAINS / agbr vpn add <host>); for localhost, verify AGBR_LOCAL_PORTS and that your local server is running; if this happened right after a tunnel reconnect, retry once or run `agbr doctor`.";
  }
  if (/ERR_NAME_NOT_RESOLVED/i.test(msg)) {
    return "DNS lookup failed for the target host. Check the hostname spelling, or if it is a private/corporate domain, connect your workstation VPN and allowlist it via `agbr vpn add <host>`.";
  }
  if (/ERR_CONNECTION_REFUSED/i.test(msg)) {
    return "Target refused the TCP connection. Verify the target service is listening on the requested port (for local dev servers, also confirm AGBR_LOCAL_PORTS).";
  }
  if (/ERR_CONNECTION_TIMED_OUT|ERR_TIMED_OUT/i.test(msg)) {
    return "TCP connection to the target timed out. Check target reachability, firewall/VPN status, or retry.";
  }
  return "";
}

function formatToolError(err) {
  if (err instanceof StructuredError) {
    const json = err.toJSON();
    if (!json.remediation) {
      const hint = remediationForToolError(json.message);
      if (hint) json.remediation = hint;
    }
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify(json) }],
    };
  }
  const message = err instanceof Error ? err.message : String(err);
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          new StructuredError({
            layer: LAYERS.PLAYWRIGHT_MCP,
            code: ERROR_CODES.TOOL_EXECUTION_FAILED,
            message,
            remediation: remediationForToolError(message),
            httpStatus: 400,
          }).toJSON()
        ),
      },
    ],
  };
}

export function createCodeModeServer({
  session,
  ensureContext,
  resetContext = null,
  files,
  executor,
  getRequestSignal = () => null,
  runCodeTimeoutMs = 60_000,
  defaultTimezoneId = "",
  defaultLocale = "",
  reapplyLoopbackPermission = null,
  recordAction = null,
  waitForTakeoverRelease = null,
  peekPendingTakeoverSummary = null,
  ackPendingTakeoverSummary = null,
  consumePendingTakeoverSummary = null,
}) {
  const cmSession = new CodeModeSession({
    session,
    ensureContext,
    resetContext,
    files,
    defaultTimezoneId,
    defaultLocale,
    reapplyLoopbackPermission,
    recordAction,
  });
  if (session && typeof session === "object") {
    session.flushDownloads = (timeoutMs) => cmSession.flushDownloads(timeoutMs);
    session.codeModeSession = cmSession;
  }

  const server = new Server(
    { name: "agbr-kit-codemode", version: CODE_MODE_VERSION },
    { capabilities: { tools: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: CODE_MODE_TOOLS,
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params?.name;
    const args = request.params?.arguments || {};

    if (toolName === "browser_docs") {
      const text = searchBrowserDocs({ query: args.query, topic: args.topic });
      return { content: [{ type: "text", text }] };
    }

    if (toolName === "browser_wait_for_release") {
      if (typeof waitForTakeoverRelease !== "function") {
        return {
          content: [{ type: "text", text: JSON.stringify({ status: "idle", active: false, message: "Takeover wait is unavailable on this server." }) }],
        };
      }
      try {
        const result = await waitForTakeoverRelease({
          timeoutMs: args.timeoutMs,
          waitForAcquire: Boolean(args.waitForAcquire),
        });
        return { content: [{ type: "text", text: JSON.stringify(result) }] };
      } catch (err) {
        return formatToolError(err);
      }
    }

    if (toolName === "browser_file_upload") {
      try {
        const paths = Array.isArray(args.paths) ? args.paths : [];
        if (paths.length === 0) {
          cmSession.pendingFileChooser = null;
          return { content: [{ type: "text", text: JSON.stringify({ cleared: true }) }] };
        }
        const out = await cmSession.attachFiles({
          pathsOrHandles: paths,
          target: args.target ?? null,
          stageOnly: Boolean(args.stageOnly),
        });
        return { content: [{ type: "text", text: JSON.stringify(out) }] };
      } catch (err) {
        return formatToolError(err);
      }
    }

    if (toolName === "browser_execute") {
      const rawSessionName =
        typeof args.session_name === "string"
          ? args.session_name
          : typeof args.sessionName === "string"
          ? args.sessionName
          : "";
      if (rawSessionName.trim()) {
        session.sessionName = sanitizeSessionName(rawSessionName);
      }
      const code = typeof args.code === "string" ? args.code : "";
      if (!code.trim()) {
        return formatToolError(new Error("browser_execute requires a non-empty `code` string"));
      }
      const requestedTimeout = Number(args.timeoutMs);
      const effectiveTimeoutMs =
        Number.isFinite(requestedTimeout) && requestedTimeout > 0
          ? Math.min(Math.max(1_000, Math.round(requestedTimeout)), runCodeTimeoutMs)
          : runCodeTimeoutMs;
      const requestedMaxBytes = Number(args.maxBytes);
      const effectiveMaxBytes = Number.isFinite(requestedMaxBytes) ? requestedMaxBytes : DEFAULT_RESULT_CAP_BYTES;

      const takeoverSignalAtStart = session.takeoverAbort?.signal || null;
      const signals = [session.abortController.signal];
      if (takeoverSignalAtStart) signals.push(takeoverSignalAtStart);
      const reqSignal = getRequestSignal();
      if (reqSignal) signals.push(reqSignal);
      const combinedSignal = AbortSignal.any(signals);

      const execCtx = {
        signal: combinedSignal,
        attachedImages: [],
        reservedImages: 0,
      };
      const callDownloads = cmSession.beginCallDownloads();
      const useDeferredAck = typeof peekPendingTakeoverSummary === "function";
      const pendingHumanTakeover = useDeferredAck
        ? await peekPendingTakeoverSummary()
        : typeof consumePendingTakeoverSummary === "function"
        ? await consumePendingTakeoverSummary()
        : null;
      const canDeliverHumanTakeover = () =>
        Boolean(pendingHumanTakeover) &&
        !takeoverSignalAtStart?.aborted &&
        !reqSignal?.aborted &&
        !session.abortController.signal.aborted;

      try {
        const execOut = await executor.execute({
          code,
          methods: SDK_METHODS,
          timeoutMs: effectiveTimeoutMs,
          signal: combinedSignal,
          dispatchRpc: (method, rpcArgs) => cmSession.dispatch(method, rpcArgs, execCtx),
        });

        if (combinedSignal.aborted) {
          throw combinedSignal.reason instanceof StructuredError
            ? combinedSignal.reason
            : new StructuredError({
                layer: LAYERS.PLAYWRIGHT_MCP,
                code: ERROR_CODES.TOOL_EXECUTION_FAILED,
                message: "Code execution aborted",
                httpStatus: 499,
              });
        }
        await cmSession.flushDownloads();
        const newDownloads = cmSession.endCallDownloads(callDownloads);
        const pageMeta = await cmSession.currentPageSummary();

        const attachHumanTakeover = canDeliverHumanTakeover();
        if (attachHumanTakeover && useDeferredAck && typeof ackPendingTakeoverSummary === "function") {
          ackPendingTakeoverSummary(pendingHumanTakeover.takeoverId);
        }

        const text = compactJsonPayload(
          {
            result: execOut.result ?? null,
            logs: execOut.logs || [],
            url: pageMeta.url,
            title: pageMeta.title,
            downloads: newDownloads,
            ...(attachHumanTakeover ? { humanTakeover: pendingHumanTakeover } : {}),
          },
          effectiveMaxBytes
        );
        return {
          content: [{ type: "text", text }, ...execCtx.attachedImages],
        };
      } catch (err) {
        cmSession.endCallDownloads(callDownloads);
        const errResp = formatToolError(err);
        if (canDeliverHumanTakeover() && errResp?.content?.[0]?.text) {
          if (useDeferredAck && typeof ackPendingTakeoverSummary === "function") {
            ackPendingTakeoverSummary(pendingHumanTakeover.takeoverId);
          }
          try {
            const parsed = JSON.parse(errResp.content[0].text);
            parsed.humanTakeover = pendingHumanTakeover;
            errResp.content[0].text = JSON.stringify(parsed);
          } catch {
            /* ignore */
          }
        }
        return errResp;
      }
    }

    return formatToolError(new Error(`Unknown tool: ${toolName}`));
  });

  return server;
}
