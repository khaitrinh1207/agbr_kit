# Architecture — agbr-kit

## Server setup and client registration

`agbr setup -a` provisions the server and checks renderer readiness. Setup reports
server sizing and shows any newly minted key once. Repeated setup preserves the
active key. The MCP host starts the stdio plugin from its own JSON or TOML entry.
Registration is independent of setup and does not require pairing or a client daemon.
See the [client examples](../README.md#3-add-it-to-your-agent).

Setup checks detected memory against the sum of the browser minimum (2,560 MiB)
and the minimum host reserve (1,024 MiB). Automatic sizing leaves 1 GiB for
the host through 8 GiB of detected RAM, 1.5 GiB above 8 GiB through 16 GiB,
and 2 GiB above 16 GiB. The first 512 MiB above each breakpoint goes to
the host reserve so the browser limit never decreases as RAM increases.
An explicit `--ram-mib` takes precedence and must leave at least
1 GiB for the host. Actual session capacity depends on the pages being served.
The browser pool can assign more contexts per worker than its packing target.
Admission checks the measured working set, outstanding reservations and the
incoming reservation together, before handing out a slot. It also checks shared
memory and staging disk space. On each valid reading, automatic admission
keeps 256 MiB free through a 3 GiB container limit, 512 MiB above 3 GiB
through 14.5 GiB, and 1 GiB above 14.5 GiB. The budget stays at 2.75 GiB
as the limit rises from 3 to 3.25 GiB and at 14 GiB from 14.5 to 15 GiB.
The health endpoint reports a whole percentage rounded down. Automatic
admission and memory pressure checks use bytes. The working set reaches
emergency pressure at the admission ceiling. Takeover sessions remain
protected from RAM eviction until halfway between that ceiling and the limit.
Rapid growth can trigger an earlier refusal if
another rise of the same size would exhaust the remaining physical headroom.
A session that would cross the budget gets `memory_limit_reached` immediately, including when
other requests are queued for a session slot. A later request gets a fresh check.

The usual startup allowance is 250 MiB. It covers creation of the first page
and initial navigation. A blank page does not count as an HTTP(S) load.
An unclaimed startup allowance expires after 20 seconds by default. A session
retains coverage for an in-flight allocation until it finishes or the session
closes. Each new tab keeps its own allowance for up to two seconds after load.
Repeated navigations share one additional allowance per session. These reservations
are accounting entries. Chromium allocates and releases the actual memory.

Explicit requests for more resources, such as opening an extra tab or navigating
in an existing session, also check the budget. Closing a tab or session does not
require a memory reservation. A page can still allocate memory independently,
including in a popup, a click handler or a background task. Admission cannot
guarantee that the container will never run out of memory.

When a context is released, Chromium workers above `WARM_WORKERS` become
eligible for shutdown after ten seconds without active or pending contexts.
At 70% working-set usage or higher, the pool checks all surplus workers for
immediate shutdown on release. The next burst may need to launch a new worker.

Release builds select the browser `runtime` target with full Chromium. The `test`
target adds Playwright's headless shell. A sandboxed runtime check exercises a real
click and PDF generation with all container capabilities dropped. Document previews
run on the server with a session-checked file descriptor, bounded output and a deadline.
With `remoteOnly: true`, the stdio client receives originals only on explicit export.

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
│  │ agbr-browser (Node + Playwright 1.66.0,         │  (or reverse dial  │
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

- **Zero-Init Client (`internal/client/`):** `agbr mcp` and `@agbr-kit/mcp` accept inline flags (`--env-file`, `--ssh`, `--url`, `--tls-ca`, `--tls-client-cert`, `--tls-client-key`, `--port`, `--key-file`, `--mode`, `--local-ports`, `--local-ca`, `--local-tls-spki`, `--local-tls-insecure-ports`, `--timezone`, `--locale`, `--session-name`, `--ssh-opt`, `--upload-dir`, `--download-dir`, `--ui-port`, `--max-contexts`, `--no-live-view`) and `AGBR_*` env vars with no prior `init` step. Secret vars are scrubbed before spawning `ssh` or opening OS browsers.
- **Resilient `yamux` Tunnel (`internal/protocol/`, `internal/gateway/`):** Authenticates `GET /v1/tunnel` (`Upgrade: agbr-yamux/1`) and `GET /v1/tunnel-ws` (zero-dependency RFC 6455 binary-frame `WSConn` over `wss://` with optional native TLS/mTLS), upgrades via `BufferedConn`, and passes `*yamux.Session` directly as a `net.Listener` to Go's `http.Server`. **Tunnel Resume** (`TUNNEL_RESUME_GRACE_MS`, default `30000`, + constant-time `X-AGBR-Resume-Token`) keeps the browsers of a dropped tunnel open while its client reconnects; a tunnel without open browser sessions closes at once, and a client may resume before the gateway has noticed the drop (the key is checked again after the old connection has closed). Only clients that send `X-AGBR-Keeps-Sessions` are offered a resume token: older ones would open new browsers and leave the resumed ones unused. The gateway also provides auth failure rate limiting per TCP peer address (`GATEWAY_AUTH_MAX_FAILS_PER_MIN`; behind a reverse proxy every client shares the proxy's address), structured JSON audit logs (`GATEWAY_AUDIT_LOG`), `X-AGBR-Correlation-Id` tracing, and loopback-only Prometheus `/metrics`. `agbr mcp` connects in the background and answers `initialize` within 8 s even when the server is unreachable, so the real error reaches the agent on its first tool call. Drops auto-reconnect at once (`1s -> 2s -> 4s -> 8s`, then every 5 s for up to 5 minutes), whether or not the agent is calling; one call waits at most 30 s for a connection. A call whose request may have left the machine is never sent twice: the agent is told that it may have run. Contexts closed while offline are closed on the server after the reconnect. Key and protocol errors are final, while SSH refusals are tried again on a later call, at most every 15 s.
- **Direct Streamable HTTP `/mcp` (`internal/gateway/direct_mcp.go`):** Supports stateless HTTP clients behind a TLS reverse proxy without SSH, including CORS `OPTIONS` preflight, session-scoped `POST/GET /sessions/:id/files` upload/download, `Bearer` auth + `KeyScopes` enforcement, `GATEWAY_ALLOWED_HOSTS`, `GATEWAY_ALLOWED_ORIGINS` (`403`), `GET /mcp -> 405`, loopback-only `/health` and `/metrics`, egress-only Split-Proxy credentials, and live key revocation teardown.
- **Mode B, Upstream Egress Proxy & Localhost Reverse Streams (`internal/proxy/`):** Split-Proxy enforces `DIRECT_ALLOW_PORTS`, `DIRECT_ALLOW_DOMAINS`, `DIRECT_DENY_DOMAINS`, SSRF IP pinning (blocking NAT64, 6to4, Teredo, AWS IPv6 IMDS `fd00:ec2::254`, and Alibaba IMDS `100.100.100.200`), and optional upstream HTTP CONNECT / SOCKS5 `EGRESS_PROXY_URL`. Mode B opens a `yamux` stream, exchanges one NDJSON handshake (`{"host","port"}` → `{"ok":true}`), and splices raw TCP (including WebSocket HMR, SSE, and clean half-close handling). Literal loopback targets (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) route **only** when their port is in `localPorts` and dial loopback directly without DNS resolution.
- **Stdio Bridge & Multi-Context Routing (`internal/mcpbridge/`):**
  - Injects optional `context` onto every browser tool plus `browser_live_view`, `browser_close_context`, and `browser_wait_for_release`.
  - Distinct `context` values lazily initialize isolated remote `Mcp-Session-Id` sessions (default 16 active named contexts, `--max-contexts` / `AGBR_MAX_CONTEXTS`) with independent FIFO queues, upload/download stores, and Takeover locks over one tunnel.
  - `browser_wait_for_release` long-polls `GET /api/live/takeover-wait/:sessionId` in 20 s chunks (emitting MCP progress heartbeats) and returns a redacted `TakeoverJournal` summary on release.
  - **Live View Journal (`server/src/live-journal.mjs`):** an in-RAM, size-capped record of each session's actions, destroyed with the session. Live View reads it with `POST /api/live/journal/:sessionId`; typed values are returned only to a viewer the creating bridge approved. The viewer asks with `POST /api/live/journal-access/:sessionId` and gets a code; `agbr journal approve <code>` hands it over an owner-only socket to the `agbr mcp` that created the session, which sends `POST /api/live/journal-approve` on its own tunnel. The server accepts it only when that tunnel and client created the session, so a shared connect key, Live View cookie or session ID proves nothing ([details](action-journal.md#who-sees-typed-values)).
  - **Declared model:** `model_id` / `_meta["agbr-kit/model-id"]` is validated and recorded per tab (`server/src/session-tabs.mjs`); Live View shows it and never infers one.

## 3. Browser Runtime Core (`server/src/`)

- **Code Mode Engine (`codemode/`):** Default `MCP_TOOL_MODE=code` exposes `browser_execute`, `browser_docs`, `browser_file_upload`, and `browser_wait_for_release`. Guest JS/TS executes inside **QuickJS-NG WASM** hosted in an elastic `worker_threads` pool (`clamp(cpus, 2, 4)`):
  - `32 MiB` QuickJS heap cap, slice-accurate `2 s` guest CPU budget (paused across `await`), `200` RPC ops/call, `1 MiB` arg cap, `32 KiB` default compacted JSON cap (up to `256 KiB`).
  - Cross-iframe `aria-ref=` and chained `{ within, filter }` targets, route interception (`mockRoute`/`abortRoute`/`modifyRoute`), `storageState()`, `pdf()`, `startTracing()`/`stopTracing()`, device/media/geolocation emulation, `waitForPopup()`, queued `handleDialog()`, `dragAndDrop()`, additive-permission `clipboardRead()`/`clipboardWrite()`, opaque session-scoped upload handles, human-verification detection (`challenge.mjs`: `goto`/`reload` `challenge` field and `detectChallenge()`, read-only — it never interacts with a challenge), read-only `fingerprint()` diagnostics (`fingerprint.mjs`), automatic download flush before `X-AGBR-Downloads`, mid-script abort (`< 150 ms` grace) on Takeover, and automatic worker recycling (100 runs, 30 min idle, CPU interrupt, OOM, or abort).
  - Code Mode reads text in the renderer with `browser.read()` (1,200 characters by default, 100–16,000 per page). Heading scope ends at the next peer or higher heading. A missing heading can fall back to a supplied query. Search offsets apply after matching and optional exact-name ranking. Verified batches read back select values and stop on failed text expectations without replaying writes.
  - Goal navigation (`snapshot-tools.mjs`): `browser.links(goal)` collects visible `http(s)` links in the renderer (up to 5,000, URLs up to 2,048 characters) and ranks them on the server by exact label, full coverage of the goal words, then rarity-weighted matches in the label, URL path and section heading. `browser.openLink(goal)` navigates only to a link that covers every goal word. It refuses links whose label or URL names a state change (English and Vietnamese word list) unless the goal names it; this guard reduces accidents and is not a security boundary.
  - Repeat notice (`repeat-tracker.mjs`): `browser_execute` adds `repeat` when the page URL, result, logs and size limit equal one of the last 64 results of the session. Results under 200 characters, and calls that also deliver an image, a download or a takeover report, are never flagged. The tracker stores SHA-256 digests only.
  - `text()` reads the target's native `innerText` by default. With `pierce: true` it walks visible text in the target's composed tree, including open shadow roots and slotted content. The same character cap applies.
  - `screenshot()` rejects unknown option names before reserving an attachment slot or capturing pixels. Valid screenshots keep their existing dimensions.
  - Failed scripts: input calls (click, fill, type, press, select, check, drag, upload) are recorded per `browser_execute`. If the script then fails, the error adds `actionsAlreadyRun` (method and target, never the typed value; the last 10), `next`, `url` and `title`. An action that failed or was cut off after it was sent is marked "may have run"; input that Playwright rejected before sending is left out. Input sent by code inside `browser.eval()` is not recorded. Typed text is removed from Playwright's error log. Calls with `actionReceipt: true` return the receipt instead.
  - Ambiguous targets: a call whose target matches several elements still fails, and the error lists up to 8 matches with their `nth`, text or requested attribute. Values of form fields are never listed.
  - Guest `URL` and `URLSearchParams` (`guest-url.mjs`): the guest classes hold plain data and call Node's parser through one host function (64 KiB request cap). They give no network access.
- **Classic Mode (`mcp-host.mjs`):** `/mcp?mode=classic` or `MCP_TOOL_MODE=classic` delegates directly to `@playwright/mcp@0.0.87` over `StreamableHTTPServerTransport`.
- **Admission Control (`admission.mjs`)** checks cgroup working set, recent memory growth, `/dev/shm` usage and staging space (`>= 1 GiB`). The FIFO queue (`MAX_QUEUE=16`, `30 s` timeout) applies to the session cap. A memory refusal bypasses that queue.
- **Elastic WorkerPool (`pool.mjs`):** Launches Chromium directly with `ignoreDefaultArgs: ["--disable-dev-shm-usage"]`, `proxy: { server: "http://per-context", bypass: "<-loopback>" }`, Playwright 1.66.0 lockstep flags enabling native `HttpsUpgrades` plus `AGBR_DISABLED_FEATURES` (`AcceptCHFrame`, so Google/YouTube load behind the authenticated per-context proxy), child `oom_score_adj=+600`, `MAX_PAGES_PER_SESSION=8`, staggered recycling, and an open-fd `/dev/shm` segment reaper.
- **Private Staging & Live Stream (`files.mjs`, `stream.mjs`):** `/run/agbr-files` (`0700`, `UID 1002`) enforces `50 MiB`/file, `200 MiB`/session, and `>= 1 GiB` free disk. CDP streaming attaches strictly on demand via Playwright `CDPSession` (0% idle overhead).
  - Each upload gets an exclusive `uploads/<id>/` directory (0700). The file is written privately (0600) and renamed to its sanitized basename before registration. Playwright receives that path, so the page sees the same basename for direct, staged and chooser uploads. Resolve handles and paths only through the owning session's registry.

## 4. Security Boundaries

1. **Kernel Network Isolation:** `agbr-browser` attaches ONLY to `agbr-internal` (`internal: true`); direct internet or `169.254.169.254` connections fail with `ENETUNREACH`.
2. **Split-Proxy Auth & SSRF Pinning:** `agbr-gateway:3128` requires constant-time per-`tunnelId` `Proxy-Authorization` (`407` otherwise). Direct egress pins resolved A/AAAA IPs in `net.Dialer.Control`, rejects private/loopback/IMDS/multicast ranges, and restricts ports to `DIRECT_ALLOW_PORTS` (`80,443`).
3. **Fail-Closed Mode B & Loopback Split-TLS:** Workstation re-validates `vpnDomains`, `vpnCidrs`, `allowPorts`, and `localPorts`. Loopback Split-TLS uses an ephemeral Name-Constrained CA (`127.0.0.1/32`, `::1/128`, `DNS:localhost`) strictly on allowlisted `localPorts`; public and corporate TLS are never intercepted. Project `.agbr.json` cannot widen `allowPorts`/`localPorts` or add TLD wildcards (`*.com`, `*`).
4. **Upload Sandbox (`os.OpenRoot`):** Blocks `$HOME`, `/`, and drive roots (`upload_disabled_unsafe_root`), prevents TOCTOU/symlink escapes, and denies secret patterns (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.git`, `.npmrc`, `.netrc`, `.agbr`, `*credentials*`).
5. **Keystore Isolation, Scopes, Expiration & Hot Reload:** `keys.json` (`0600`) mounts read-only inside `agbr-gateway` only (never `agbr-browser`). Keys support optional `expiresAt`, rotation `graceUntil` windows, and fine-grained `scopes` (`allowDirectHttp`, `allowModeB`, `allowLocalPorts`, `allowedModes`, `maxTunnels`, `maxDirectSessions`). Atomic rotation/revocation/expiry reloads within 2 s and immediately disconnects revoked/expired tunnels and HTTP sessions.
6. **Single-Tenant Trust Boundary:** Deploy one agbr-kit instance per trust boundary; `agbr-internal`, `cap_drop: [ALL]`, non-root `UID 1002`, and `chrome-seccomp.json` provide defense in depth.

### Sandboxed renderer readiness (Linux server)

The browser's private IPC `/internal/live` is cheap liveness, not browser capability.
`/internal/health` and gateway `/health` use a cached startup safety check and return 503
while it is pending or blocked. The startup probe explicitly requests the Chromium
sandbox and checks the browser's own sandbox verdict plus an offline renderer fixture.
Cold pools temporarily launch one worker; warm pools reuse one. Polls never launch
browsers. Readiness is startup evidence, not continuous egress or isolation audit.
Use matching browser/gateway images; missing readiness means not tested. On failure,
inspect browser logs and supported host/container settings before restarting. Never
disable renderer sandboxing to bypass a blocked check.

The shipped Chromium seccomp profile permits the `chroot` syscall as a standalone
allow rule. Chromium's namespace sandbox uses it to restrict the renderer's
filesystem view after entering a user namespace; the capability-gated rule alone
was insufficient when the container filter was assembled with `cap_drop: [ALL]`.
The additional syscall rule grants no Linux capability: retain the default-deny
profile, non-root browser UID, dropped capabilities, `no-new-privileges:true`,
and internal network isolation. Do not add `CAP_SYS_CHROOT` or weaken the sandbox.
A disposable Linux test using Playwright 1.66.0 confirmed that the initial
namespace still rejects `chroot` with EPERM and Chromium reports adequate
sandboxing with an offline renderer fixture and no sandbox-disabling flags.
This is profile-level compatibility evidence; integrated renderer E2E and
deployment/performance gates still need verification.

### Atomic admission and tool mode scopes

Pending direct session initialization and tunnel upgrades count against per-key
active quotas. A dormant resumable tunnel keeps its slot and key identity;
transferring its slot to an in-progress resume is atomic. Failed attempts release
their reservations. The gateway overwrites private `X-AGBR-Allowed-Modes` from
authenticated key scopes. The browser validates the actual effective mode
before allocating sessions and before tool calls. Keep gateway/browser images
matched and the private IPC inaccessible to untrusted clients. mTLS guards both
direct MCP and file transfers when enabled.
