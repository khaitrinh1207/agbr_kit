// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { existsSync } from "node:fs";

// A checkout has server/src. The image has /app/src and mounts benchmarks
// at /app/bench in trials or /bench in the Compose CI job.
const source = ["../server/src/", "../src/", "../app/src/"]
  .map((relative) => new URL(relative, import.meta.url))
  .find((dir) => existsSync(new URL("index.mjs", dir)));

export function loadServerModule(file) {
  if (!source) throw new Error("Cannot locate the browser server source for this benchmark");
  return import(new URL(file, source).href);
}
