// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { CODE_MODE_TOOLS } from "../src/codemode/server.mjs";

const COPY = new URL("../../internal/mcpbridge/assets/codemode_tools.json", import.meta.url);
// The browser image runs these tests without the Go sources; `npm test` in a checkout compares the lists.
const inCheckout = existsSync(new URL("../../go.mod", import.meta.url));

test("the tool list `agbr mcp` serves while connecting equals the server's own list", { skip: !inCheckout && "no repository checkout" }, () => {
  assert.deepEqual(
    JSON.parse(readFileSync(COPY, "utf8")),
    JSON.parse(JSON.stringify(CODE_MODE_TOOLS)),
    "copy CODE_MODE_TOOLS into internal/mcpbridge/assets/codemode_tools.json",
  );
});
