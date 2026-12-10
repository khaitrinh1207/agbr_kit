// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { spawn } from "node:child_process";
import fs from "node:fs";
import readline from "node:readline";

export function spawnMCPClient({
  binPath,
  command = null,
  commandPrefixArgs = [],
  profile = "",
  profilesFile = "",
  ssh = "",
  port = 0,
  mode = "",
  localPorts = "",
  localCa = "",
  localTlsSpki = "",
  localTlsInsecurePorts = "",
  uploadDir = "",
  downloadDir = "",
  cwd = undefined,
  env = {},
  clientName = "agbr-e2e",
  defaultTimeoutMs = 30_000,
}) {
  const effectiveProfile = profile || (!ssh ? "local" : "");
  const mcpArgs = [];
  if (effectiveProfile) mcpArgs.push("--profile", effectiveProfile);
  if (profilesFile) mcpArgs.push("--profiles-file", profilesFile);
  if (ssh) mcpArgs.push("--ssh", ssh);
  if (port > 0) mcpArgs.push("--port", String(port));
  if (mode) mcpArgs.push("--mode", mode);
  if (localPorts) mcpArgs.push("--local-ports", localPorts);
  if (localCa) mcpArgs.push("--local-ca", localCa);
  if (localTlsSpki) mcpArgs.push("--local-tls-spki", localTlsSpki);
  if (localTlsInsecurePorts) mcpArgs.push("--local-tls-insecure-ports", localTlsInsecurePorts);
  if (uploadDir) mcpArgs.push("--upload-dir", uploadDir);
  if (downloadDir) mcpArgs.push("--download-dir", downloadDir);

  const execPath = command || binPath;
  const args = command ? [...commandPrefixArgs, ...mcpArgs] : ["mcp", ...mcpArgs];

  const proc = spawn(execPath, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });

  const pending = new Map();
  const stdoutLines = [];
  const nonJsonStdout = [];
  let stderr = "";
  let nextId = 1;

  proc.stderr.on("data", (chunk) => {
    stderr = (stderr + chunk.toString("utf8")).slice(-8192);
  });

  const rl = readline.createInterface({ input: proc.stdout });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    stdoutLines.push(line);
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      nonJsonStdout.push(line);
      return;
    }
    if (msg.jsonrpc !== "2.0") {
      nonJsonStdout.push(line);
    }
    if (msg.id !== undefined && pending.has(msg.id)) {
      const waiter = pending.get(msg.id);
      pending.delete(msg.id);
      waiter.resolve(msg);
    }
  });

  const exited = new Promise((resolve) => {
    proc.on("exit", (code, signal) => {
      for (const waiter of pending.values()) {
        waiter.reject(new Error(`agbr mcp exited (code=${code}, signal=${signal}): ${stderr}`));
      }
      pending.clear();
      resolve({ code, signal });
    });
  });

  function request(method, params, timeoutMs = defaultTimeoutMs) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`RPC timeout (${timeoutMs}ms) on ${method}; stderr=${stderr}`));
      }, timeoutMs);
      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  function notify(method, params) {
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async function init() {
    const res = await request("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: clientName, version: "1.0.0" },
    });
    if (res.error) {
      throw new Error(`initialize error: ${JSON.stringify(res.error)}`);
    }
    notify("notifications/initialized", {});
    return res;
  }

  function callTool(name, toolArgs) {
    return request("tools/call", { name, arguments: toolArgs });
  }

  async function closeGraceful(forceKillAfterMs = 0) {
    try {
      proc.stdin.end();
    } catch {
      /* ignore */
    }
    if (forceKillAfterMs > 0) {
      const timer = setTimeout(() => {
        try {
          proc.kill("SIGKILL");
        } catch {
          /* ignore */
        }
      }, forceKillAfterMs);
      const res = await exited;
      clearTimeout(timer);
      return res;
    }
    return exited;
  }

  async function killHard() {
    try {
      proc.kill("SIGKILL");
    } catch {
      /* ignore */
    }
    return exited;
  }

  return {
    proc,
    init,
    request,
    notify,
    callTool,
    closeGraceful,
    killHard,
    exited,
    getStdoutLines: () => stdoutLines,
    getNonJsonStdout: () => nonJsonStdout,
    getStderr: () => stderr,
  };
}

export function extractSnapshotRef(snapshotMsg, matcher) {
  const content = snapshotMsg?.result?.content;
  if (!Array.isArray(content)) return null;
  for (const item of content) {
    let text = String(item?.text || "");
    const fileMatch = text.match(/\[Snapshot\]\(([^)]+\.yml)\)/);
    if (fileMatch && fs.existsSync(fileMatch[1])) {
      text = fs.readFileSync(fileMatch[1], "utf8");
    }
    for (const line of text.split("\n")) {
      const matched = matcher instanceof RegExp ? matcher.test(line) : line.includes(matcher);
      if (matched) {
        const refMatch = line.match(/\[ref=([^\]]+)\]/);
        if (refMatch) return refMatch[1];
      }
    }
  }
  return null;
}
