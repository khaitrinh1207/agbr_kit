// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";

export const BROWSER_VIRTUAL_ORIGIN = "http://agbr-browser.internal";

// Default page viewport: a 24-inch 1920x1080 desktop monitor.
export const DEFAULT_VIEWPORT = Object.freeze({ width: 1920, height: 1080 });

export const MAX_SESSION_NAME_LEN = 64;
export const MAX_AGENT_FIELD_LEN = 64;

const SENSITIVE_QUERY_KEY_RE = /(?:token|secret|auth|jwt|key|pass|cred|session|sid|ticket|sig|signature|csrf|xsrf)/i;
const BEARER_TOKEN_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{4,}/gi;
const SENSITIVE_JSON_FIELD_RE =
  /("(?:(?:new|old|current|confirm)_?password|(?:new|old|current|confirm)Password|password|passwd|pwd|passcode|otp|totp|mfa_?code|mfaCode|secret|token|auth_?token|authToken|access_token|accessToken|refresh_token|refreshToken|id_token|idToken|api_key|apiKey|authorization|jwt|session_id|sessionId|private_key|privateKey|client_secret|clientSecret|credential|credentials|csrf|csrf_token|csrfToken|xsrf|xsrf_token|xsrfToken)"\s*:\s*")(?:\\[\s\S]|[^"\\\r\n])*\\?("?)/gi;
const SENSITIVE_FORM_PAIR_RE = /(^|[&\r\n])([^=&\r\n]{1,64}=)([^&\r\n]*)/g;
const SENSITIVE_HASH_PAIR_RE = /([#?&][^=&#\r\n]{1,64}=)([^&#\r\n]*)/g;

export function maskSensitiveUrl(rawUrl) {
  const input = String(rawUrl || "");
  if (!input) return "";
  try {
    const parsed = new URL(input);
    let changed = false;
    for (const key of [...parsed.searchParams.keys()]) {
      if (SENSITIVE_QUERY_KEY_RE.test(key)) {
        parsed.searchParams.set(key, "[REDACTED]");
        changed = true;
      }
    }
    if (parsed.password) {
      parsed.password = "[REDACTED]";
      changed = true;
    }
    if (parsed.hash && parsed.hash.includes("=")) {
      const maskedHash = parsed.hash.replace(SENSITIVE_HASH_PAIR_RE, (full, prefix) =>
        SENSITIVE_QUERY_KEY_RE.test(prefix) ? `${prefix}[REDACTED]` : full
      );
      if (maskedHash !== parsed.hash) {
        parsed.hash = maskedHash;
        changed = true;
      }
    }
    return changed ? parsed.toString() : input;
  } catch {
    return input.replace(/([?#&][^=&#\r\n]{1,64}=)([^&#\r\n]*)/g, (full, prefix) =>
      SENSITIVE_QUERY_KEY_RE.test(prefix) ? `${prefix}[REDACTED]` : full
    );
  }
}

export function maskSensitiveText(rawText) {
  const str = String(rawText ?? "");
  if (!str) return "";
  return str
    .replace(BEARER_TOKEN_RE, "Bearer [REDACTED]")
    .replace(SENSITIVE_JSON_FIELD_RE, "$1[REDACTED]$2");
}

export function maskSensitivePostData(rawPostData) {
  const masked = maskSensitiveText(rawPostData);
  if (!masked) return "";
  const trimmed = masked.trimStart();
  // Also redact application/x-www-form-urlencoded key=value bodies (e.g. username=a&password=secret).
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[") && masked.includes("=")) {
    return masked.replace(SENSITIVE_FORM_PAIR_RE, (full, sep, keyEq) =>
      SENSITIVE_QUERY_KEY_RE.test(keyEq) ? `${sep}${keyEq}[REDACTED]` : full
    );
  }
  return masked;
}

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
