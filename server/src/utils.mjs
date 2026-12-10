// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";

export const BROWSER_VIRTUAL_ORIGIN = "http://agbr-browser.internal";

export const MAX_SESSION_NAME_LEN = 64;
export const MAX_AGENT_FIELD_LEN = 64;

export function sanitizeLabel(raw, maxLen = MAX_SESSION_NAME_LEN) {
  if (raw === null || raw === undefined) return "";
  const cleaned = String(raw)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, maxLen);
}

export function sanitizeSessionName(raw) {
  return sanitizeLabel(raw, MAX_SESSION_NAME_LEN);
}

const MAX_TIMEZONE_LEN = 64;
const MAX_LOCALE_LEN = 32;

export function validateTimezoneId(raw) {
  if (raw === undefined || raw === null || raw === "") return "";
  if (typeof raw !== "string") {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "timezoneId must be a string",
      httpStatus: 400,
    });
  }
  const tz = raw.trim();
  if (!tz) return "";
  if (tz.length > MAX_TIMEZONE_LEN || /[\u0000-\u001f\u007f]/.test(tz)) {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: `Invalid timezoneId "${tz.slice(0, 32)}" (max ${MAX_TIMEZONE_LEN} chars)`,
      httpStatus: 400,
    });
  }
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
  } catch {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: `Invalid IANA timezoneId: "${tz}"`,
      remediation: "Pass a valid IANA timezone such as 'UTC', 'America/New_York', or 'Asia/Ho_Chi_Minh'",
      httpStatus: 400,
    });
  }
  return tz;
}

export function validateLocale(raw) {
  if (raw === undefined || raw === null || raw === "") return "";
  if (typeof raw !== "string") {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "locale must be a string",
      httpStatus: 400,
    });
  }
  const loc = raw.trim();
  if (!loc) return "";
  if (loc.length > MAX_LOCALE_LEN || /[\u0000-\u001f\u007f]/.test(loc)) {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: `Invalid locale "${loc.slice(0, 32)}" (max ${MAX_LOCALE_LEN} chars)`,
      httpStatus: 400,
    });
  }
  try {
    const canonical = Intl.getCanonicalLocales(loc);
    if (!canonical || canonical.length === 0) throw new Error("empty");
    return canonical[0];
  } catch {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: `Invalid BCP-47 locale: "${loc}"`,
      remediation: "Pass a valid BCP-47 locale such as 'en-US', 'vi-VN', or 'ja-JP'",
      httpStatus: 400,
    });
  }
}

export function parsePositiveInt(raw, fallback) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

export function parseNonNegativeInt(raw, fallback) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : fallback;
}

export async function readJsonBody(req, { maxBytes, emptyValue = null } = {}) {
  const limit = maxBytes || 64 * 1024;
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > limit) {
      throw new StructuredError({
        layer: LAYERS.PLAYWRIGHT_MCP,
        code: ERROR_CODES.RESPONSE_TOO_LARGE,
        message: `Request body exceeds ${limit} bytes`,
        httpStatus: 413,
      });
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks, total).toString("utf8").trim();
  if (!text) return emptyValue;
  try {
    return JSON.parse(text);
  } catch {
    throw new StructuredError({
      layer: LAYERS.PLAYWRIGHT_MCP,
      code: ERROR_CODES.TOOL_EXECUTION_FAILED,
      message: "Invalid JSON body",
      httpStatus: 400,
    });
  }
}
