// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LAUNCHER_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(LAUNCHER_ROOT, "..", "..");
const LICENSE_SRC = path.join(REPO_ROOT, "LICENSE");
const NOTICE_SRC = path.join(REPO_ROOT, "NOTICE");
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/;
const REPO_METADATA = {
  author: {
    name: "Khai Trinh",
    url: "https://github.com/khaitrinh1207",
  },
  homepage: "https://github.com/khaitrinh1207/agbr_kit#readme",
  bugs: {
    url: "https://github.com/khaitrinh1207/agbr_kit/issues",
  },
  repository: {
    type: "git",
    url: "git+https://github.com/khaitrinh1207/agbr_kit.git",
    directory: "packages/mcp-launcher",
  },
  publishConfig: {
    access: "public",
  },
};

const TARGETS = [
  {
    pkgName: "@agbr-kit/darwin-arm64",
    dirName: "darwin-arm64",
    srcFile: "agbr-kit-darwin-arm64",
    binName: "agbr",
    os: "darwin",
    cpu: "arm64",
    unixExec: true,
  },
  {
    pkgName: "@agbr-kit/darwin-x64",
    dirName: "darwin-x64",
    srcFile: "agbr-kit-darwin-amd64",
    binName: "agbr",
    os: "darwin",
    cpu: "x64",
    unixExec: true,
  },
  {
    pkgName: "@agbr-kit/linux-x64",
    dirName: "linux-x64",
    srcFile: "agbr-kit-linux-amd64",
    binName: "agbr",
    os: "linux",
    cpu: "x64",
    unixExec: true,
  },
  {
    pkgName: "@agbr-kit/linux-arm64",
    dirName: "linux-arm64",
    srcFile: "agbr-kit-linux-arm64",
    binName: "agbr",
    os: "linux",
    cpu: "arm64",
    unixExec: true,
  },
  {
    pkgName: "@agbr-kit/win32-x64",
    dirName: "win32-x64",
    srcFile: "agbr-kit-windows-amd64.exe",
    binName: "agbr.exe",
    os: "win32",
    cpu: "x64",
    unixExec: false,
  },
  {
    pkgName: "@agbr-kit/win32-arm64",
    dirName: "win32-arm64",
    srcFile: "agbr-kit-windows-arm64.exe",
    binName: "agbr.exe",
    os: "win32",
    cpu: "arm64",
    unixExec: false,
  },
];

function parseArgs(argv) {
  const opts = { dist: "dist", out: "dist-npm", version: "" };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--dist") opts.dist = argv[++i];
    else if (flag === "--out") opts.out = argv[++i];
    else if (flag === "--version") opts.version = argv[++i];
    else throw new Error(`Unknown flag: ${flag}`);
  }
  if (!opts.version) {
    throw new Error("Missing required --version <semver>");
  }
  return opts;
}

function listRelativeFiles(rootDir, currentDir = rootDir) {
  const results = [];
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listRelativeFiles(rootDir, fullPath));
    } else if (entry.isFile()) {
      results.push(path.relative(rootDir, fullPath).split(path.sep).join("/"));
    } else {
      throw new Error(`Unexpected non-regular entry in staged package: ${fullPath}`);
    }
  }
  return results.sort();
}

function assertExactFiles(pkgDir, expectedFiles) {
  const actual = listRelativeFiles(pkgDir);
  const expected = [...expectedFiles].sort();
  if (actual.length !== expected.length || actual.some((file, idx) => file !== expected[idx])) {
    throw new Error(
      `Staged package file mismatch in ${pkgDir}: expected [${expected.join(", ")}], got [${actual.join(", ")}]`
    );
  }
}

const opts = parseArgs(process.argv.slice(2));
const distDir = path.resolve(opts.dist);
const outDir = path.resolve(opts.out);
const version = opts.version.replace(/^v/, "");
if (!SEMVER_RE.test(version)) {
  throw new Error(`Invalid semver --version: ${opts.version}`);
}
if (!fs.existsSync(LICENSE_SRC)) {
  throw new Error(`Missing LICENSE file at ${LICENSE_SRC}`);
}
if (!fs.existsSync(NOTICE_SRC)) {
  throw new Error(`Missing NOTICE file at ${NOTICE_SRC}`);
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

const optionalDeps = {};
for (const target of TARGETS) {
  const srcBin = path.join(distDir, target.srcFile);
  if (!fs.existsSync(srcBin) || fs.statSync(srcBin).size === 0) {
    throw new Error(`Missing or empty binary: ${srcBin}`);
  }
  const pkgDir = path.join(outDir, target.dirName);
  const binDir = path.join(pkgDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });

  const destBin = path.join(binDir, target.binName);
  fs.copyFileSync(srcBin, destBin);
  if (target.unixExec) {
    fs.chmodSync(destBin, 0o755);
  }
  fs.copyFileSync(LICENSE_SRC, path.join(pkgDir, "LICENSE"));
  fs.copyFileSync(NOTICE_SRC, path.join(pkgDir, "NOTICE"));

  const pkgJson = {
    name: target.pkgName,
    version,
    description: `Prebuilt agbr-kit CLI binary for ${target.os}/${target.cpu}`,
    license: "Apache-2.0",
    os: [target.os],
    cpu: [target.cpu],
    files: [`bin/${target.binName}`, "LICENSE", "NOTICE"],
    ...REPO_METADATA,
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), `${JSON.stringify(pkgJson, null, 2)}\n`);
  assertExactFiles(pkgDir, ["package.json", "LICENSE", "NOTICE", `bin/${target.binName}`]);
  optionalDeps[target.pkgName] = version;
}

const rootOut = path.join(outDir, "root");
fs.mkdirSync(path.join(rootOut, "bin"), { recursive: true });
const rootPkg = JSON.parse(fs.readFileSync(path.join(LAUNCHER_ROOT, "package.json"), "utf8"));
rootPkg.version = version;
rootPkg.optionalDependencies = optionalDeps;
fs.writeFileSync(path.join(rootOut, "package.json"), `${JSON.stringify(rootPkg, null, 2)}\n`);
fs.copyFileSync(path.join(LAUNCHER_ROOT, "bin", "run.mjs"), path.join(rootOut, "bin", "run.mjs"));
fs.chmodSync(path.join(rootOut, "bin", "run.mjs"), 0o755);
fs.copyFileSync(path.join(LAUNCHER_ROOT, "README.md"), path.join(rootOut, "README.md"));
fs.copyFileSync(LICENSE_SRC, path.join(rootOut, "LICENSE"));
fs.copyFileSync(NOTICE_SRC, path.join(rootOut, "NOTICE"));
assertExactFiles(rootOut, ["package.json", "LICENSE", "NOTICE", "README.md", "bin/run.mjs"]);

console.log(`Staged ${rootPkg.name}@${version} + ${TARGETS.length} platform packages in ${outDir}`);
