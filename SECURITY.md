# Security Policy

## Supported Versions

Security fixes are released for the current `v1.x` line:

| Version | Supported |
|---|---|
| `1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository):

https://github.com/khaitrinh1207/agbr_kit/security/advisories/new

Include as much of the following as possible:
- Affected component (`agbr-gateway`, `agbr-browser`, `agbr` CLI, `agbr-kit`, or `deploy/`).
- Exact version (`agbr version` / container image tag or digest) and reproduction steps.
- Expected vs. observed security boundary behavior.

We aim to acknowledge reports within 72 hours and provide an assessment or remediation timeline within 7 days.

## Security Model & Scope

agbr-kit is designed for **single-tenant trust boundaries** (deploy one agbr-kit stack per user or trust domain) with defense-in-depth across two isolated containers:

- **In scope:**
  - Escapes from `agbr-internal` (`internal: true`) or SSRF bypasses in `agbr-gateway` Split-Proxy (`internal/proxy/split_proxy.go`, `ssrf.go`).
  - Bypass of `--local-ports` allowlisting, Loopback Split-TLS scope (`127.0.0.1/32`, `::1/128`, `DNS:localhost`), or `.agbr.json` fail-closed merge restrictions.
  - Authentication, key revocation, `Origin`/`Host`/`Sec-Fetch-Site` validation, or Live View `?nonce=` / cookie bypasses.
  - Bypass of the Go 1.24 `os.OpenRoot` upload jail, secret filename denylist, or symlink escape guards.
  - QuickJS-NG Code Mode sandbox escapes or memory/CPU limit bypasses.
- **Expected behavior (out of scope by design):**
  - `browser_run_code_unsafe` in Classic Mode (`--mode classic`) intentionally executes caller-supplied Playwright JavaScript inside the isolated `agbr-browser` container (`UID 1002`, `cap_drop: [ALL]`, `chrome-seccomp.json`, `agbr-internal`).
  - Operators explicitly exposing `agbr-gateway` outside `127.0.0.1` without TLS and `GATEWAY_ALLOWED_HOSTS` / `GATEWAY_ALLOWED_ORIGINS`.
