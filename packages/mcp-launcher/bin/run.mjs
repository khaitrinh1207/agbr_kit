#!/usr/bin/env node
// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const PLATFORM_PACKAGES = {
  "darwin:arm64": { pkg: "@agbr-kit/darwin-arm64", bin: "bin/agbr" },
  "darwin:x64": { pkg: "@agbr-kit/darwin-x64", bin: "bin/agbr" },
  "linux:x64": { pkg: "@agbr-kit/linux-x64", bin: "bin/agbr" },
  "linux:arm64": { pkg: "@agbr-kit/linux-arm64", bin: "bin/agbr" },
  "win32:x64": { pkg: "@agbr-kit/win32-x64", bin: "bin/agbr.exe" },
};

const PASSTHROUGH_COMMANDS = new Set([
  "setup",
  "start",
  "stop",
  "status",
  "logs",
  "upgrade",
  "destroy",
  "keys",
  "mcp",
  "doctor",
  "ui",
  "vpn",
  "version",
  "--version",
  "-v",
  "mcp-config",
  "init",
  "help",
  "-h",
  "--help",
]);

function resolveBinary() {
  const override = String(process.env.AGBR_BIN || "").trim();
  if (override) {
    if (!fs.existsSync(override)) {
      throw new Error(`AGBR_BIN does not exist: ${override}`);
    }
    return override;
  }

  const key = `${process.platform}:${process.arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (!entry) {
    throw new Error(
      `Unsupported platform ${process.platform}/${process.arch}. Install the static binary directly via:\n` +
        `  curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh`
    );
  }

  try {
    return require.resolve(`${entry.pkg}/${entry.bin}`);
  } catch {
    throw new Error(
      `Missing prebuilt binary package ${entry.pkg} (optionalDependencies may be disabled in npm).\n` +
        `Re-run without --omit=optional, or install the standalone binary:\n` +
        `  curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh`
    );
  }
}

let binPath;
try {
  binPath = resolveBinary();
} catch (err) {
  process.stderr.write(`[agbr] ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}

const rawArgs = process.argv.slice(2);
const args = rawArgs.length > 0 && PASSTHROUGH_COMMANDS.has(rawArgs[0]) ? rawArgs : ["mcp", ...rawArgs];

const child = spawn(binPath, args, { stdio: "inherit" });

const SIGNAL_EXIT_CODES = { SIGINT: 2, SIGTERM: 15 };

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

child.on("error", (err) => {
  process.stderr.write(`[agbr] failed to launch ${binPath}: ${err.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    if (process.platform === "win32") {
      process.exit(128 + (SIGNAL_EXIT_CODES[signal] || 1));
      return;
    }
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
