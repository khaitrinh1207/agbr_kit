# Architecture — agbr-kit

## 1. System Topology

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Developer Workstation (macOS / Linux / Windows)                         │
│                                                                         │
│  AI Agent ──(stdio JSON-RPC)──► npx @agbr-kit/mcp / agbr mcp            │
│                                  ├─ inline flags, --env-file & profiles │
│                                  ├─ multi-context subagent router       │
│                                  ├─ browser_live_view local UI server   │
│                                  ├─ os.OpenRoot upload jail + downloads │
│                                  ├─ Mode B & localPorts reverse dialer  │
│                                  └─ .agbr.json 2s rule watcher          │
│                                                                         │
│  (Or Direct Streamable HTTP MCP client ──► TLS Reverse Proxy / Tailscale│
│   ──► POST/DELETE /mcp with Bearer agbr_v1_...)                         │
└───────────────────────────────────────┬─────────────────────────────────┘
                                        │ ssh -W 127.0.0.1:9300 (or local TCP)
                                        │ GET /v1/tunnel (Upgrade: agbr-yamux/1)
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Linux VPS / Local Docker Host                                           │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ agbr-gateway (Go 1.24 distroless ~15 MB, UID 1001:10000)          │  │
│  │  Networks: agbr-egress + agbr-internal                            │  │
│  │  • Loopback HTTP 127.0.0.1:9300 (Host/Origin guards, /health)     │  │
│  │  • keys/ mount (:ro) — SHA-256 keystore, 2s mtime+inode poller    │  │
│  │  • net/http served directly over yamux.Session                    │  │
│  │  • Direct Streamable HTTP /mcp (POST/DELETE, GET->405)            │  │
│  │  • Fixed Split-Proxy (agbr-gateway:3128, Proxy-Auth per tunnel)   │  │
│  │  • UDS reverse proxy -> /run/agbr-ipc/browser.sock (strip X-AGBR) │  │
│  └─────────────────────────┬────────────────────────────┬────────────┘  │
│                            │ /run/agbr-ipc/browser.sock │ agbr-egress   │
│                            ▼ (mode 0660, dir 2770)      ▼ (SSRF pinned) │
│  ┌─────────────────────────────────────────────────┐  Public Internet   │
│  │ agbr-browser (Node + Playwright 1.65.2,         │  (or reverse dial  │
│  │   UID 1002:10000, cap_drop: ALL, seccomp)       │   over yamux to    │
│  │  Network: agbr-internal ONLY (internal: true)   │   client Mode B /  │
│  │  • Code Mode (QuickJS-NG WASM, 4 server tools;  │   localhost dev)   │
│  │    bridge adds live_view & close_context)       │                    │
│  │  • Classic Mode (--mode classic, playwright/mcp)│                    │
│  │  • Elastic WorkerPool + Chromium HttpsUpgrades  │                    │
│  │  • Cgroup v2 working-set AdmissionController    │                    │
│  │  • Private /run/agbr-files (0700) staging store │                    │
│  │  • Fast-fail Takeover Lock & CDPSession stream  │                    │
│  └─────────────────────────────────────────────────┘                    │
└─────────────────────────────────────────────────────────────────────────┘
```

## 2. Transport, Bridge & Direct HTTP

- **Zero-Init Client (`internal/client/`):** `agbr mcp` and `@agbr-kit/mcp` accept inline flags (`--env-file`, `--ssh`, `--port`, `--key-file`, `--mode`, `--local-ports`, `--timezone`, `--locale`, `--session-name`, `--ssh-opt`) and `AGBR_*` env vars with no prior `init` step. Secret vars are scrubbed before spawning `ssh` or opening OS browsers.
- **Resilient `yamux` Tunnel (`internal/protocol/`, `internal/gateway/`):** Authenticates `GET /v1/tunnel` (`Authorization: Bearer agbr_v1_<kid>_<secret>`), upgrades via `BufferedConn`, and passes `*yamux.Session` directly as a `net.Listener` to Go's `http.Server`. Transient drops auto-reconnect (`1s -> 2s -> 4s -> 8s`, max 4 attempts); permanent auth/SSH errors fail fast; process exit (`SIGKILL` / `stdin` EOF) reaps sessions immediately via `DELETE /internal/tunnels/:tunnelId`.
- **Direct Streamable HTTP `/mcp` (`internal/gateway/direct_mcp.go`):** Supports stateless HTTP clients behind a TLS reverse proxy without SSH. Enforces `Bearer` auth, `GATEWAY_ALLOWED_HOSTS`, `GATEWAY_ALLOWED_ORIGINS` (`403`), `GET /mcp -> 405`, loopback-only `/health`, egress-only Split-Proxy credentials, and live key revocation teardown.
- **Mode B & Localhost Reverse Streams (`internal/proxy/`):** Split-Proxy opens a `yamux` stream, exchanges one NDJSON handshake (`{"host","port"}` → `{"ok":true}`), and splices raw TCP (including WebSocket HMR and SSE). Literal loopback targets (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) route **only** when their port is in `localPorts` and dial loopback directly without DNS resolution.
- **Stdio Bridge & Multi-Context Routing (`internal/mcpbridge/`):**
  - Injects optional `context` onto every browser tool plus `browser_live_view`, `browser_close_context`, and `browser_wait_for_release`.
  - Distinct `context` values lazily initialize isolated remote `Mcp-Session-Id` sessions (up to 16 active named contexts) with independent FIFO queues, upload/download stores, and Takeover locks over one tunnel.
  - `browser_wait_for_release` long-polls `GET /api/live/takeover-wait/:sessionId` in 20 s chunks (emitting MCP progress heartbeats) and returns a redacted `TakeoverJournal` summary on release.

## 3. Browser Runtime Core (`server/src/`)

- **Code Mode Engine (`codemode/`):** Default `MCP_TOOL_MODE=code` exposes `browser_execute`, `browser_docs`, `browser_file_upload`, and `browser_wait_for_release`. Guest JS/TS executes inside **QuickJS-NG WASM** hosted in an elastic `worker_threads` pool (`clamp(cpus, 2, 4)`):
  - `32 MiB` QuickJS heap cap, slice-accurate `2 s` guest CPU budget (paused across `await`), `200` RPC ops/call, `256 KiB` arg cap, `32 KiB` default compacted JSON cap.
  - Cross-iframe `aria-ref=` targets, opaque session-scoped upload handles, automatic download flush before `X-AGBR-Downloads`, mid-script abort (`< 150 ms` grace) on Takeover, and automatic worker recycling (100 runs, 30 min idle, CPU interrupt, OOM, or abort).
- **Classic Mode (`mcp-host.mjs`):** `/mcp?mode=classic` or `MCP_TOOL_MODE=classic` delegates directly to `@playwright/mcp@0.0.84` over `StreamableHTTPServerTransport`.
- **Admission Control (`admission.mjs`):** Measures cgroup v2 working set (`memory.current - inactive_file + shmem`, cgroup v1 / `os.totalmem()` fallback), `/dev/shm` usage, and `/run/agbr-files` free space (`>= 1 GiB`), with a `20 s` / `250 MiB` startup reservation and bounded FIFO queue (`MAX_QUEUE=16`, `30 s` timeout).
- **Elastic WorkerPool (`pool.mjs`):** Launches Chromium directly with `ignoreDefaultArgs: ["--disable-dev-shm-usage"]`, `proxy: { server: "http://per-context", bypass: "<-loopback>" }`, Playwright 1.65.2 lockstep flags enabling native `HttpsUpgrades`, child `oom_score_adj=+600`, `MAX_PAGES_PER_SESSION=8`, staggered recycling, and an open-fd `/dev/shm` segment reaper.
- **Private Staging & Live Stream (`files.mjs`, `stream.mjs`):** `/run/agbr-files` (`0700`, `UID 1002`) enforces `50 MiB`/file, `200 MiB`/session, and `>= 1 GiB` free disk. CDP streaming attaches strictly on demand via Playwright `CDPSession` (0% idle overhead).

## 4. Security Boundaries

1. **Kernel Network Isolation:** `agbr-browser` attaches ONLY to `agbr-internal` (`internal: true`); direct internet or `169.254.169.254` connections fail with `ENETUNREACH`.
2. **Split-Proxy Auth & SSRF Pinning:** `agbr-gateway:3128` requires constant-time per-`tunnelId` `Proxy-Authorization` (`407` otherwise). Direct egress pins resolved A/AAAA IPs in `net.Dialer.Control`, rejects private/loopback/IMDS/multicast ranges, and restricts ports to `DIRECT_ALLOW_PORTS` (`80,443`).
3. **Fail-Closed Mode B & Loopback Split-TLS:** Workstation re-validates `vpnDomains`, `vpnCidrs`, `allowPorts`, and `localPorts`. Loopback Split-TLS uses an ephemeral Name-Constrained CA (`127.0.0.1/32`, `::1/128`, `DNS:localhost`) strictly on allowlisted `localPorts`; public and corporate TLS are never intercepted. Project `.agbr.json` cannot widen `allowPorts`/`localPorts` or add TLD wildcards (`*.com`, `*`).
4. **Upload Sandbox (`os.OpenRoot`):** Blocks `$HOME`, `/`, and drive roots (`upload_disabled_unsafe_root`), prevents TOCTOU/symlink escapes, and denies secret patterns (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.git`, `.npmrc`, `.netrc`, `.agbr`, `*credentials*`).
5. **Keystore Isolation & Hot Reload:** `keys.json` (`0600`) mounts read-only inside `agbr-gateway` only (never `agbr-browser`). Atomic rotation/revocation reloads within 2 s and immediately disconnects revoked tunnels and HTTP sessions.
6. **Single-Tenant Trust Boundary:** Deploy one agbr-kit instance per trust boundary; `agbr-internal`, `cap_drop: [ALL]`, non-root `UID 1002`, and `chrome-seccomp.json` provide defense in depth.
