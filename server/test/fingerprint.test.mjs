// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { analyzeFingerprint } from "../src/codemode/fingerprint.mjs";

const HEADLESS_FACTS = Object.freeze({
  userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36",
  webdriver: true,
  language: "en-US",
  languages: ["en-US"],
  timezone: "Asia/Saigon",
  locale: "en-US",
  webglRenderer: "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
  screen: { width: 1280, height: 800 },
  hardwareConcurrency: 4,
  deviceMemory: 8,
});

function noteIds(report) {
  return report.notes.map((n) => n.id).sort();
}

test("analyzeFingerprint reports the automation signals of headless Chromium as facts, not as problems to hide", () => {
  const report = analyzeFingerprint(HEADLESS_FACTS);
  assert.deepEqual(report.facts, HEADLESS_FACTS);
  const byId = Object.fromEntries(report.notes.map((n) => [n.id, n]));
  assert.equal(byId.headless_user_agent?.severity, "info");
  assert.equal(byId.webdriver_flag?.severity, "info");
  assert.equal(byId.software_webgl?.severity, "info");
  for (const note of report.notes) {
    assert.equal(typeof note.message, "string");
    assert.ok(note.message.length > 0);
  }
});

test("analyzeFingerprint reminds to align a non-UTC timezone with the egress location without claiming to have checked it", () => {
  const report = analyzeFingerprint(HEADLESS_FACTS);
  const tz = report.notes.find((n) => n.id === "timezone_vs_egress");
  assert.ok(tz, "expected a timezone_vs_egress note for Asia/Saigon");
  assert.match(tz.message, /Asia\/Saigon/);
  assert.match(tz.message, /not checked/i);
  assert.match(tz.remediation, /DEFAULT_TIMEZONE|resetContext/);
});

test("analyzeFingerprint caps page-controlled values quoted in notes", () => {
  const long = "x".repeat(500);
  const report = analyzeFingerprint({ ...HEADLESS_FACTS, timezone: long, language: `vi-${long}`, locale: "en-US", languages: [`fr-${long}`] });
  for (const note of report.notes) {
    assert.ok(note.message.length < 300, `${note.id} message too long: ${note.message.length}`);
  }
});

test("analyzeFingerprint stays quiet about timezone when the browser runs on UTC", () => {
  const report = analyzeFingerprint({ ...HEADLESS_FACTS, timezone: "UTC" });
  assert.equal(report.notes.some((n) => n.id === "timezone_vs_egress"), false);
});

test("analyzeFingerprint warns when navigator.language and the Intl locale disagree", () => {
  const report = analyzeFingerprint({ ...HEADLESS_FACTS, language: "vi-VN", languages: ["vi-VN"], locale: "en-US" });
  const note = report.notes.find((n) => n.id === "language_locale_mismatch");
  assert.equal(note?.severity, "warn");
  assert.match(note.remediation, /resetContext\(\{ locale/);
});

test("analyzeFingerprint warns when navigator.languages does not start with navigator.language", () => {
  const report = analyzeFingerprint({ ...HEADLESS_FACTS, languages: ["fr-FR", "en-US"] });
  assert.equal(report.notes.find((n) => n.id === "languages_order")?.severity, "warn");
});

test("analyzeFingerprint produces no notes for a consistent headed profile on UTC", () => {
  const report = analyzeFingerprint({
    ...HEADLESS_FACTS,
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
    webdriver: false,
    timezone: "UTC",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
  });
  assert.deepEqual(noteIds(report), []);
});

test("analyzeFingerprint tolerates missing, null, and malformed facts", () => {
  assert.deepEqual(analyzeFingerprint(null).notes, []);
  assert.deepEqual(analyzeFingerprint({}).notes, []);
  const report = analyzeFingerprint({ userAgent: 42, languages: "en-US", language: null, timezone: 7, webglRenderer: {} });
  assert.deepEqual(report.notes, []);
});
