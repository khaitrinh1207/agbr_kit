// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";

export const LAYERS = Object.freeze({
  TRANSPORT: "transport",
  AUTH: "auth",
  ROUTING: "routing",
  SANDBOX: "sandbox",
  ADMISSION: "admission",
  PLAYWRIGHT_MCP: "playwright-mcp",
  BROWSER: "browser",
});

export const ERROR_CODES = Object.freeze({
  SSH_PASSPHRASE_LOCKED: "ssh_passphrase_locked",
  SSH_HOST_KEY_UNKNOWN: "ssh_host_key_unknown",
  SSH_AUTH_DENIED: "ssh_auth_denied",
  SSH_CONNECT_FAILED: "ssh_connect_failed",
  LOCAL_CONNECT_FAILED: "local_connect_failed",
  PROTOCOL_MISMATCH: "protocol_mismatch",
  TUNNEL_CLOSED: "tunnel_closed",
  KEY_MISSING: "key_missing",
  KEY_INVALID: "key_invalid",
  KEY_REVOKED: "key_revoked",
  SESSION_FORBIDDEN: "session_forbidden",
  VPN_NOT_ALLOWLISTED: "vpn_not_allowlisted",
  VPN_PORT_DENIED: "vpn_port_denied",
  VPN_DOMAIN_IN_LOCAL_SUBNET: "vpn_domain_in_local_subnet",
  SSRF_IP_BLOCKED: "ssrf_ip_blocked",
  DIRECT_PORT_DENIED: "direct_port_denied",
  MODEB_DIAL_FAILED: "modeb_dial_failed",
  UPLOAD_DISABLED_UNSAFE_ROOT: "upload_disabled_unsafe_root",
  UPLOAD_OUTSIDE_ROOT: "upload_outside_root",
  UPLOAD_SYMLINK_ESCAPE: "upload_symlink_escape",
  UPLOAD_SECRET_DENIED: "upload_secret_denied",
  UPLOAD_NOT_REGULAR_FILE: "upload_not_regular_file",
  FILE_TOO_LARGE: "file_too_large",
  SESSION_QUOTA_EXCEEDED: "session_quota_exceeded",
  STAGING_DISK_FULL: "staging_disk_full",
  MEMORY_LIMIT_REACHED: "memory_limit_reached",
  SHM_LIMIT_REACHED: "shm_limit_reached",
  DISK_LIMIT_REACHED: "disk_limit_reached",
  QUEUE_FULL: "queue_full",
  QUEUE_TIMEOUT: "queue_timeout",
  SESSION_BUSY: "session_busy",
  TAB_GONE: "tab_gone",
  SESSION_NOT_FOUND: "session_not_found",
  HUMAN_TAKEOVER_ACTIVE: "human_takeover_active",
  RESPONSE_TOO_LARGE: "response_too_large",
  RUN_CODE_TIMEOUT: "run_code_timeout",
  TOOL_EXECUTION_FAILED: "tool_execution_failed",
  WORKER_LAUNCH_FAILED: "worker_launch_failed",
  SECCOMP_REJECTED: "seccomp_rejected",
  CONTEXT_CLOSED: "context_closed",
  MAX_PAGES_EXCEEDED: "max_pages_exceeded",
});

export function newCorrelationId() {
  return `corr-${crypto.randomBytes(8).toString("hex")}`;
}

export class StructuredError extends Error {
  constructor({ layer, code, message, remediation = "", correlationId = "", httpStatus = 500 }) {
    super(message);
    this.name = "StructuredError";
    this.layer = layer;
    this.code = code;
    this.remediation = remediation;
    this.correlationId = correlationId || newCorrelationId();
    this.httpStatus = httpStatus;
  }

  toJSON() {
    return {
      layer: this.layer,
      code: this.code,
      message: this.message,
      correlationId: this.correlationId,
      remediation: this.remediation,
    };
  }
}

export function sendJson(res, statusCode, payload) {
  sendJsonResponse(res, { statusCode, payload });
}

export function sendJsonResponse(res, { statusCode, payload, headers = {} }) {
  if (res.headersSent || res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    ...headers,
  });
  res.end(body);
}

export function sendStructuredError(res, err, fallbackStatus = 500) {
  if (err instanceof StructuredError) {
    sendJson(res, err.httpStatus || fallbackStatus, err.toJSON());
    return;
  }
  const wrapped = new StructuredError({
    layer: LAYERS.BROWSER,
    code: ERROR_CODES.TOOL_EXECUTION_FAILED,
    message: err instanceof Error ? err.message : String(err),
    httpStatus: fallbackStatus,
  });
  sendJson(res, fallbackStatus, wrapped.toJSON());
}
