// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { chromium } from "playwright-core";
import { buildChromiumLaunchOptions } from "../src/pool.mjs";

test("release runtime runs sandboxed Chromium without the test shell", {
  skip: process.env.AGBR_TEST_RUNTIME_IMAGE !== "1",
  timeout: 30000,
}, async () => {
  assert.notEqual(process.getuid(), 0);
  const browsers = fs.readdirSync("/ms-playwright");
  assert.ok(browsers.some(name => name.startsWith("chromium-")));
  assert.ok(!browsers.some(name => name.startsWith("chromium_headless_shell-")));
  const options = buildChromiumLaunchOptions();
  assert.equal(options.chromiumSandbox, true);
  const browser = await chromium.launch(options);
  try {
    const page = await browser.newPage();
    await page.setContent('<button onclick="this.textContent=1">0</button>' + "<article></article>".repeat(300));
    assert.equal(await page.locator("article").count(), 300);
    const button = page.locator("button");
    assert.equal(await button.textContent(), "0");
    await button.click();
    assert.equal(await button.textContent(), "1");
    assert.ok((await page.pdf()).length > 100);
  } finally {
    await browser.close();
  }
});
