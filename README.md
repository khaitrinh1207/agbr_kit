<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.png">
  <img alt="agbr-kit — Remote Browser Sandbox for AI Agents" src="docs/assets/banner-dark.png" width="100%">
</picture>

<br>

**Self-hosted remote Chromium browser sandbox for AI coding agents over MCP.**

Give **Claude Code**, **Cursor**, **Antigravity**, **Codex**, **VS Code**, **Windsurf**, **Zed**, and **OpenCode** isolated remote browsers on any Linux VPS or Docker host — with **zero-install `npx @agbr-kit/mcp`**, **QuickJS-NG Code Mode**, **fail-closed `--local-ports` & corporate VPN forwarding**, **SSH / `wss://` TLS / Direct HTTP `/mcp`**, and **zero-terminal Live View Studio & Human Takeover**.

<p>
  <a href="https://github.com/khaitrinh1207/agbr_kit/actions/workflows/ci.yml"><img src="https://github.com/khaitrinh1207/agbr_kit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/khaitrinh1207/agbr_kit/releases"><img src="https://img.shields.io/github/v/release/khaitrinh1207/agbr_kit?color=2563eb" alt="Release"></a>
  <a href="https://www.npmjs.com/package/@agbr-kit/mcp"><img src="https://img.shields.io/npm/v/@agbr-kit/mcp?color=cb3837" alt="npm"></a>
  <a href="https://github.com/khaitrinh1207/agbr_kit/pkgs/container/agbr-kit-gateway"><img src="https://img.shields.io/badge/GHCR-multi--arch-0ea5e9" alt="GHCR"></a>
  <a href="https://glama.ai/mcp/servers/khaitrinh1207/agbr_kit"><img src="https://glama.ai/mcp/servers/khaitrinh1207/agbr_kit/badges/score.svg" alt="agbr-kit MCP server"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-10b981" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-agbr-kit">Why agbr-kit?</a> ·
  <a href="#code-mode--parallel-subagents">Code Mode</a> ·
  <a href="#live-view--human-takeover">Live View</a> ·
  <a href="#security-isolation">Security</a> ·
  <a href="#server-operations">Operations</a> ·
  <a href="#documentation">Docs</a>
</p>

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.png">
  <img alt="agbr-kit — Architecture & Security Isolation" src="docs/assets/architecture-dark.png" width="100%">
</picture>

---

## Why agbr-kit?

| Capability | **agbr-kit** | Local Playwright MCP | Cloud Browser SaaS |
|---|---|---|---|
| **MCP Context Footprint** | **~1,500 tokens** (6-tool QuickJS-NG **Code Mode**; ~1,050 for the 4-tool Direct HTTP list) | ~12,000+ tokens (30+ tools) | ~12,000+ tokens |
| **Workstation RAM / CPU** | **Offloaded to VPS** (elastic `WorkerPool` + cgroup v2 admission) | Heavy local Chromium instances | Offloaded |
| **Localhost & Internal VPN** | **Built-in & fail-closed** (`--local-ports` Split-TLS + Mode B VPN) | Direct local access | Blocked or requires tunnel agent |
| **CAPTCHA / 2FA / IME Takeover** | **Zero-terminal `browser_live_view`** (challenge detection, 1-click Takeover + IME + automatic redacted resume) | Manual local window | Web dashboard |
| **Security & Cost** | **Self-hosted Apache-2.0**, kernel-isolated `agbr-internal` (zero IMDS/internet route) | Shares host network & filesystem | Paid per minute; third-party data |

---

## Quick Start

### 1. Deploy on a Linux VPS (or Local Docker Host)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh
agbr setup -a

# Windows (PowerShell — client CLI, SHA-256 verified, amd64 & arm64)
irm https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.ps1 | iex
```

Server setup requires at least **3,584 MiB of detected RAM**. Automatic sizing gives the browser up to 75% of RAM while leaving at least 1,024 MiB for the host. For example, a 4 GiB VM reporting 3,945 MiB gets a 2,921 MiB browser limit. The number of concurrent sessions depends on page load and available resources.

When the first HTTP(S) page loads, the server stops counting that session's temporary startup reserve and checks whether queued sessions can start. The tab stays open. [Admission and memory sizing](docs/architecture.md#server-setup-and-client-registration) explain the fallback for slow pages.

`install.sh` installs the CLI into `~/.local/bin` (or `/usr/local/bin` if already writable) without `sudo`. `agbr setup -a` runs non-root by default using `~/.agbr/server` — working seamlessly with `docker`-group users, macOS Docker Desktop/OrbStack/Colima, and Linux **Rootless Docker** (`AGBR_GATEWAY_UID=0`). On a blank Linux VPS without Docker yet, `setup -a` invokes `sudo` **once** to install Docker Engine + Compose v2 and add your user to `docker`, then completes in the same run (no re-login required). *(Root / cloud-init deployments continue to use `/var/lib/agbr`; see [`deploy/examples/`](deploy/examples/) for systemd, Caddy, Nginx, cloud-init, and Helm templates.)*

Setup finishes after the server health check. Store a newly issued key securely when
it appears. Running setup again keeps the active key and does not display it.
There is no client selection menu or automatic editor configuration.

### 2. Register the MCP plugin in your AI client

Save the key on the client in `~/.agbr/vps.key` with owner-only access (on Unix, `chmod 600 ~/.agbr/vps.key`).
With Node.js and npx available, add one entry to your client's user configuration.
Replace `user@your-vps` with your SSH target, or use `local` on the Docker host.

**Claude Code, Cursor and Antigravity** (JSON)

```json
{
  "mcpServers": {
    "agbr-kit": {
      "command": "npx",
      "args": ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@your-vps"],
      "env": {
        "AGBR_KEY_FILE": "~/.agbr/vps.key",
        "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "NPM_CONFIG_LOGLEVEL": "error"
      }
    }
  }
}
```

**Codex** (TOML)

```toml
[mcp_servers.agbr-kit]
command = "npx"
args = ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@your-vps"]

[mcp_servers.agbr-kit.env]
AGBR_KEY_FILE = "~/.agbr/vps.key"
```

- **Workspace `.env` file (optional):** replace flags with `["-y", "-q", "@agbr-kit/mcp", "--env-file", "/path/to/.env"]` to load `AGBR_*` variables cleanly (unrelated secrets are ignored; see the [full `.env` & environment variable reference](#server-operations) below).
- **Local Docker (no SSH):** use `"--ssh", "local"` (or `AGBR_SSH=local`) to dial `127.0.0.1:9300` directly.
- **Classic Playwright toolset:** add `"--mode", "classic"` if an agent requires individual `@playwright/mcp` tools.
- Add `"--local-ports", "3000,5173"` only when remote Chromium needs access to those local development ports.

<details>
<summary><strong>Client config paths, CLI generator &amp; Direct Streamable HTTP <code>/mcp</code></strong></summary>

Generate exact client snippets, write them directly with `--write`, or test connectivity via `npx`:

```bash
npx -y -q @agbr-kit/mcp mcp-config --ssh user@your-vps --client claude --local-ports 3000,5173
npx -y -q @agbr-kit/mcp mcp-config --url wss://browser.example.com/v1/tunnel-ws --key-file ~/.agbr/vps.key --client vscode --write
npx -y -q @agbr-kit/mcp mcp-config --transport http --url https://browser.example.com/mcp --client antigravity
npx -y -q @agbr-kit/mcp doctor --ssh user@your-vps --json
```

| Client | User Config Path | Generator Flag |
|---|---|---|
| **Claude Code** | `~/.claude.json` | `--client claude` |
| **Claude Desktop** | OS Claude desktop config (`claude_desktop_config.json`) | `--client claude-desktop` |
| **Cursor** | `~/.cursor/mcp.json` | `--client cursor` |
| **Antigravity** | `~/.gemini/antigravity/mcp_config.json` *(CLI / headless workers: `~/.gemini/config/mcp_config.json`)* | `--client antigravity` |
| **Codex** | `~/.codex/config.toml` | `--client codex` |
| **VS Code** | `.vscode/mcp.json` | `--client vscode` |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | `--client windsurf` |
| **Zed** | `~/.config/zed/settings.json` | `--client zed` |
| **OpenCode** | `~/.config/opencode/opencode.json` | `--client opencode` |
| **Windows (`npx`)** | Same paths under `%USERPROFILE%` (Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`; `amd64` & `arm64`) | `--os windows` |

For **Direct Streamable HTTP `/mcp`** (with CORS `OPTIONS` preflight and session-scoped file transfer: `POST /sessions/:id/files` upload, `GET /sessions/:id/files/:fileId` download) behind a TLS reverse proxy (see [`deploy/examples/caddy/`](deploy/examples/caddy/) & [`deploy/examples/nginx/`](deploy/examples/nginx/) → `127.0.0.1:9300`, with `GATEWAY_ALLOWED_HOSTS` and `GATEWAY_ALLOWED_ORIGINS` set in `<stateDir>/.env`):

```json
{
  "mcpServers": {
    "agbr-kit": {
      "type": "http",
      "url": "https://browser.example.com/mcp",
      "headers": { "Authorization": "Bearer ${AGBR_KEY}" }
    }
  }
}
```

> [!NOTE]
> Direct HTTP `/mcp` does not support `--local-ports`, Mode B VPN routing, `browser_live_view`, or automatic local download staging. Use stdio `agbr-kit` over `yamux` for those capabilities.

</details>

---

## Code Mode & Parallel Subagents

**Remote previews.** Set `remoteOnly: true` on the `browser_execute` request that creates
a download. The original stays in the session. Use `browser.previewFile(name)` for a UTF-8
page or a JPEG thumbnail, and `browser.exportFile(name)` to explicitly transfer a selected
original through stdio. Omitting the flag preserves automatic downloads.
For detail, use `browser.previewFile(name, { region: { x: 0, y: 0, width: 400, height: 200 }, maxEdge: 256 })`.
Sequential image previews in one call share an offline renderer that closes when the call ends.
Read a PDF page with `browser.previewFile(name, { page: 3 })`, a DOCX window with
`{ paragraph: 20, count: 3 }`, or XLSX cells with `{ sheet: "Stock", range: "B2:D4" }`.
The browser image includes Python 3 and Poppler for document previews. Rebuild the
browser image when upgrading. Source-only Linux installations need `python3` and
`poppler-utils` in the server environment. Clients need neither package.
See [preview limits and examples](skills/agbr-kit-mcp/SKILL.md#remote-file-previews).

Read long pages with `browser.read({ heading: "Installation", maxChars: 800 })` and continue
with `offset: nextOffset` until it returns null. For a crowded menu, use
`browser.find("Documentation", { role: "link", preferExact: true, offset: 0 })`.
Follow links by goal instead of position: `await browser.openLink("Querying a Table")` opens the link whose
label or path contains every goal word, and `browser.links("install guide")` returns the ranked candidates.
Check several phrases at once with `browser.read({ query: ["CREATE TABLE", "SELECT"] })`. When a call
returns the same result as an earlier call on that page, the response carries a `repeat` notice.
A script that fails after it clicked or typed reports `actionsAlreadyRun` with the current page, so the agent does not
submit twice. A target that matches several elements is refused with the list of matches; add `nth` to pick one.
Guest scripts also have `URL` and `URLSearchParams`.
Use `browser.steps()` inside `browser_execute` to verify a short sequence without another model turn.
The `select` step checks the selected value and `expect` checks the current trimmed text.
For example, `return browser.steps([["fill", "#item", "Mouse"], ["click", "main button", "#qty", "1"]])`
checks the field and requires an existing counter to change to 1. On uncertainty, inspect the
current state before retrying. See the [workflow guide](skills/agbr-kit-mcp/SKILL.md#verified-batches).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/codemode-flow-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/codemode-flow-light.png">
  <img alt="Code Mode, --local-ports Split-TLS & Human Takeover Sequence" src="docs/assets/codemode-flow-dark.png" width="100%">
</picture>

- **6 Compact Tools by Default**: `browser_execute`, `browser_docs`, `browser_file_upload`, `browser_wait_for_release`, `browser_live_view`, and `browser_close_context` run multi-step flows inside an isolated **QuickJS-NG WASM** sandbox (32 MiB heap, 2 s guest CPU budget, 200 ops/call, 1 MiB arg cap) with `eval(fn, arg?, { frame })`, `RegExp` & chained `{ within, target }` locators with `hasText`/`has`/`nth` filters, cross-iframe ARIA refs, network interception (`mockRoute`/`abortRoute`/`modifyRoute`/`setOffline`/`setExtraHTTPHeaders`), `storageState()`/`addCookies()`, `pdf()`, `startTracing()`/`stopTracing()`, device/media/geolocation emulation, `waitForPopup()`, queued `handleDialog()`, `dragAndDrop()`, `clipboardRead()`/`clipboardWrite()`, per-tab `console()`/`network()`/`websockets()`, `saveResponseBody()`, `resetContext({ storageState, device, viewport, timezoneId, locale, colorScheme, geolocation, permissions })`, and `fingerprint()` (reports what the browser reveals plus config inconsistencies; agbr-kit never masks automation signals or solves CAPTCHAs).
- **CAPTCHA & Human-Verification Handoff**: `goto()`/`reload()` add `challenge: { kind, blocking, handoff, hint }` and `detectChallenge()` re-checks after a click or submit. Kinds: `cloudflare` (interstitial, detected in any page language), `cloudflare_blocked` (firewall block no person can pass: stop and report), `google_sorry`, `duckduckgo`, `recaptcha`, `hcaptcha`, `turnstile`. When a blocking challenge stalls navigation, `goto`/`reload` return `{ challenge, timedOut: true }` instead of throwing, so the agent opens Live View and waits with `browser_wait_for_release` while a person solves it. Google and YouTube load normally behind the per-tunnel authenticated proxy (Chromium `AcceptCHFrame` disabled, [microsoft/playwright#40194](https://github.com/microsoft/playwright/issues/40194)).
- **Snapshot-Light Fast Actions**: agents act directly with semantic targets and skip the snapshot-then-act loop. `find(text | RegExp)` returns matching refs; `snapshot({ interactive, viewport, diff, depth })` returns one line per control in view with repeated rows collapsed (a few KB instead of hundreds of KB on large pages) or only what changed; `{ observe: "diff" | "interactive" }` on `goto`/`click`/`dblclick`/`fill`/`type` returns `url`, `title`, `navigated`, new tab/dialog and element changes in the same call; `{ missTimeout }` fails absent targets early, and every locator timeout lists the closest `Candidates` with refs. Compact lists, diffs and candidates never include input values.
- **Desktop-Like Rendering**: contexts start at a 1920×1080 viewport (24-inch monitor; override with `resetContext({ viewport })` or `setViewport()`), and `agbr-browser` ships common desktop fonts with Vietnamese coverage — Arimo/Tinos/Cousine (Arial/Times New Roman/Courier New metrics), Carlito/Caladea (Calibri/Cambria), Inter, Roboto, Open Sans, Ubuntu, Noto and DejaVu — with `deploy/fontconfig/99-agbr-fonts.conf` mapping `-apple-system`, `Segoe UI`, `Menlo`, `Consolas` and similar system-font names to installed look-alikes.
- **Parallel Subagent & Swarm Isolation (`context`)**: Pass an optional `context: "<worker-id>"` on any tool call to multiplex isolated remote `BrowserContext`s, queues, uploads/downloads, and Live View tiles over one shared `yamux` tunnel (`browser_close_context` frees resources immediately).
- **Localhost Split-TLS, HTTPS/WSS Tunnel & Resume**: `--local-ports` exposes workstation HTTP/HTTPS/WSS dev servers fail-closed via an ephemeral Name-Constrained loopback CA without intercepting public or corporate TLS; connect via `ssh -W`, local Docker, or `--url wss://.../v1/tunnel-ws` (with optional mTLS and `TUNNEL_RESUME_GRACE_MS` session-preserving resume). Transient drops auto-reconnect (`1s -> 2s -> 4s -> 8s`) while permanent auth errors fail fast.

---

## Live View & Human Takeover

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-view-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-view-light.png">
  <img alt="agbr-kit Live View — Multi-Agent Spotlight Grid, Exact Aspect Ratio & On-Demand Inspector" src="docs/assets/live-view-dark.png" width="100%">
</picture>

- **Zero-Terminal Multi-Agent Console**: Call `browser_live_view` in chat (or run `agbr ui`) once to pair your browser, then open or bookmark **`http://localhost:9333`** (`127.0.0.1:9333`) directly whenever agents are active — `agbr mcp` auto-starts Live View on the first browser call (unless `--no-live-view` is set), persists an owner-only (`0600`) cookie secret per target so restarts never break your bookmark, and automatically re-attaches to replacement sessions by `session_name` across tunnel reconnects. Watch active browser sessions at exact remote aspect ratio in **Focus** or **Grid** (`Spotlight`, `2×2`, `3×3`, `Auto`) with 0% idle streaming overhead. By default the layout follows the live browsers like a video call — one browser fills the stage, and as more agents open browsers every one gets an equal `Auto` tile — until you pick a layout by hand (picking `Auto` resumes it) — idle sessions that are not using a browser stay hidden automatically until a page opens. Live View defaults to fixed loopback port **`127.0.0.1:9333`** (`AGBR_UI_PORT` / `--ui-port`, `0`/`auto` for ephemeral, automatic fallback if busy) so theme/layout preferences persist, concurrent MCP sessions targeting the same server share that port, streams recover automatically via `ping`/`pong` watchdog and backoff, and MCP-hosted consoles auto-close after 5 minutes with no active browser sessions (`AGBR_UI_IDLE_TIMEOUT`). The screen follows the tab the agent makes active, sessions no agent has touched for a minute show `idle Nm`, and same-named sessions get a short id suffix. Within one `agbr mcp` bridge a `session_name` belongs to one `context`: reusing it from another context is rejected, and a call that falls back to the default context while named contexts are open gets a one-time note.
- **1-Click Takeover, Tab Management, Uploads, 2-Way Copy/Paste & Recording**: Clicking **Take Control** pauses agent scripts immediately (`409 human_takeover_active`) with full mouse/keyboard/IME input, **2-way Copy/Paste**, Takeover tab `+`/`×` controls, direct file upload & drag-and-drop into open file choosers, lossless PNG snapshot download, local WebM recording, Fullscreen toggle, custom `W×H` viewport sizing, shortcuts modal (`?`), and Desktop Notification/tab alert when an agent is waiting for Takeover release.
- **Studio Inspector, Timeline & VPS Telemetry**: Expand the drag-resizable **Inspect** drawer anytime for searchable/filterable **Console**, **Network** (with Response Headers, **Copy as cURL**, and **Export HAR**), **Storage & Session** (full path-scoped cookies), and **Timeline** (live agent & Takeover action history), or click the topbar telemetry pill for live cgroup RAM, `/dev/shm`, CPU, worker/Code Mode pool capacity, and per-screen `HD` controls.

---

## Security Isolation

| Layer | Enforcement |
|---|---|
| **Kernel Network Isolation** | `agbr-browser` (`UID 1002`, `cap_drop: [ALL]`, `chrome-seccomp.json`) attaches **only** to `agbr-internal` (`internal: true`) — zero direct internet or cloud IMDS (`169.254.169.254`) route. |
| **Loopback-Locked Gateway** | `agbr-gateway` (~15 MB Go distroless) binds `127.0.0.1:9300`, rejects non-loopback `Host` headers (`403`), and keeps `keys.json` mounted read-only away from `agbr-browser`. |
| **Per-Tunnel Split-Proxy & SSRF Pinning** | All Chromium egress exits via `agbr-gateway:3128` authenticated per `tunnelId`, with `net.Dialer.Control` SSRF IP pinning and default allowlist ports `80, 443`. |
| **Workstation Upload Jail** | Go 1.24 `os.OpenRoot` jails `--upload-dir`, refuses `$HOME`, `/` and Windows drive roots (uploads disabled), blocks secret patterns (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.git`, `.npmrc`, `.netrc`, `.agbr`, `*credentials*`), and stops escaping symlinks. |
| **Fail-Closed Rule Merging** | Committed `.agbr.json` can narrow `localPorts` or list internal domains, but can **never** widen `allowPorts`/`localPorts`, inject TLD wildcards (`*.com`, `*`), or set local TLS overrides. |

---

## Server Operations

### Building browser images

From the repository root, use `docker build --target runtime -f deploy/Dockerfile.browser -t agbr-browser:runtime .`
for a server build. It keeps the full Chromium channel used by the browser pool.
The default `test` target adds Playwright's headless shell for developer tests and benchmarks.
Release jobs run the test suite on that target and verify a sandboxed page interaction and
PDF generation on the runtime target before publishing it. Gateway rebuilds reuse compiled
Go packages on the same BuildKit builder. Fresh builders populate their own caches.

All day-2 lifecycle and key commands run **without `sudo`** against `~/.agbr/server` by default (root/cloud-init uses `/var/lib/agbr`; override via `--state-dir` or `AGBR_STATE_DIR`):

```bash
agbr status [--json]          # Container state + live /health telemetry
agbr logs -f                  # Stream agbr-gateway / agbr-browser logs
agbr stop && agbr start       # Or `agbr restart` to apply .env changes cleanly
agbr upgrade --version v1.4.2 # Pulls pinned images, verifies /health (auto-rollback on fail)
agbr config get|set|list      # Safely read/update <stateDir>/.env
agbr backup --output out.tgz  # Create 0600 backup archive (restore via `agbr restore`)
agbr support-bundle           # Collect redacted diagnostics tarball (zero secrets/hashes)
agbr destroy [--purge]        # Tear down stack (--purge removes state dir)

# Zero-downtime connect keys (reloaded live within 2 s; expiration, grace, scopes)
agbr keys create --label ci-bot --expires 90d --no-direct-http --max-tunnels 2 [--max-direct-sessions N] --json
agbr keys list [--json]
agbr keys rotate <kid> --grace 24h [--expires 90d]
agbr keys revoke <kid>        # Immediately drops active tunnels & HTTP sessions

# Client profile, session, routing, and shell helpers
agbr profile list|use|show|remove|rename
agbr sessions list|close|rename
agbr vpn test https://app.internal.corp/
agbr completion zsh           # bash | zsh | fish | powershell
```

<details>
<summary><strong>Migrating a legacy <code>sudo</code> install (<code>/var/lib/agbr</code>) to non-root</strong></summary>

If you previously deployed with `sudo agbr setup -a`, commands auto-detect `/var/lib/agbr` and guide you. To migrate once to `~/.agbr/server` while **preserving all existing connect keys** (no workstation reconfiguration required):

```bash
sudo agbr stop --state-dir /var/lib/agbr
mkdir -p ~/.agbr/server/keys && chmod 700 ~/.agbr/server/keys
sudo cp /var/lib/agbr/keys/keys.json ~/.agbr/server/keys/keys.json
sudo chown "$(id -u):$(id -g)" ~/.agbr/server/keys/keys.json && chmod 600 ~/.agbr/server/keys/keys.json
agbr setup -a
```

After verifying `agbr status`, you can optionally remove the old directory (`sudo rm -rf /var/lib/agbr`) and any legacy `/usr/local/bin/agbr` binary if shadowing `~/.local/bin/agbr`.

</details>

<details>
<summary><strong>Optional Configuration (<code>--env-file</code>, Environment Variables, Mode B VPN, Local TLS &amp; FIDO2 SSH)</strong></summary>

#### 1. Shared Workspace `.env` File (`--env-file`)

Pass `--env-file /path/to/.env` (repeatable) to `mcp`, `doctor`, `ui`, `vpn`, or `sessions` (`mcp-config --env-file` writes the path into the generated config) to keep connection details, VPN rules, and secrets out of MCP JSON configs. Only `AGBR_*` keys are parsed (unrelated variables are ignored and never injected into child processes), with precedence **CLI flags > process env > `--env-file` > `.agbr.json` / `profiles.json` > defaults**:

```dotenv
# Connection & authentication (never commit this file — chmod 600)
AGBR_SSH=user@your-vps             # or "local" for same-host Docker
AGBR_KEY=agbr_v1_<kid>_<secret>     # or set AGBR_KEY_FILE=~/.agbr/vps.key

# Optional: private VPN routing (Mode B) & local FE dev forwarding
AGBR_VPN_DOMAINS=staging.internal.corp,*.internal.corp
AGBR_VPN_CIDRS=10.20.0.0/16
AGBR_LOCAL_PORTS=3000,5173

# Optional: browser persona, downloads & Live View tuning
AGBR_DOWNLOAD_DIR=~/Downloads/agbr
AGBR_TIMEZONE=UTC
AGBR_LOCALE=en-US
AGBR_UI_PORT=9333                  # default 9333; 0/auto for ephemeral
```

#### 2. Complete Client Environment Variable Reference

| Variable | CLI Flag | Default | Description |
|---|---|---|---|
| `AGBR_SSH` | `--ssh` | — | SSH alias / `user@host`, or `local` (direct loopback without SSH) |
| `AGBR_URL` | `--url` | — | HTTPS/WSS tunnel endpoint URL (`wss://.../v1/tunnel-ws` or `https://.../v1/tunnel`) |
| `AGBR_TLS_CA` | `--tls-ca` | OS trust store | Custom PEM CA bundle for `--url` TLS verification |
| `AGBR_TLS_CLIENT_CERT` | `--tls-client-cert` | — | Client certificate PEM for mTLS `--url` connections |
| `AGBR_TLS_CLIENT_KEY` | `--tls-client-key` | — | Client private key PEM for mTLS `--url` connections |
| `AGBR_PORT` | `--port` (`--gateway-port` on `ui`) | `9300` | Remote `agbr-gateway` loopback port |
| `AGBR_KEY` | *(env / `--env-file` only)* | — | Raw `agbr_v1_<kid>_<secret>` connect key (never passed via CLI `--key`) |
| `AGBR_KEY_FILE` | `--key-file` | — | Path to `0600` connect key file (`~/` expanded) |
| `AGBR_SSH_BIN` | — | `ssh` | Override OpenSSH executable path |
| `AGBR_SSH_OPTS` | `--ssh-opt` *(repeatable)* | — | Comma-separated OpenSSH `-o Key=Value` options (e.g. `ProxyJump=bastion`) |
| `AGBR_PROFILES_FILE` | `--profiles-file` | `~/.agbr/profiles.json` | Override saved profiles path (when using `--profile`) |
| `AGBR_MODE` | `--mode` | `code` | MCP tool mode: `code` (6-tool QuickJS-NG) or `classic` (`@playwright/mcp`) |
| `AGBR_SESSION_NAME` | `--session-name` | — | Default human-readable session label displayed in Live View |
| `AGBR_MAX_CONTEXTS` | `--max-contexts` | `16` | Client-side cap (`1..128`) on concurrent named `context` sessions per `agbr mcp` bridge (raise it for large swarms; hitting it is not a server RAM limit) |
| `AGBR_TIMEZONE` | `--timezone` | Server default | Browser IANA `timezoneId` (e.g. `Asia/Ho_Chi_Minh`, `America/New_York`) |
| `AGBR_LOCALE` | `--locale` | Server default | Browser BCP-47 `locale` (e.g. `vi-VN`, `en-US`) |
| `AGBR_UPLOAD_DIR` | `--upload-dir` | Working dir | Root directory jailed via Go `os.OpenRoot` for `browser_file_upload` (`$HOME`, `/` and drive roots disable uploads) |
| `AGBR_DOWNLOAD_DIR` | `--download-dir` | OS cache dir | Local directory where remote browser downloads are saved (`0600`, `~/` expanded) |
| `AGBR_VPN_DOMAINS` | `.agbr.json` | `[]` | Comma-separated Mode B private domains / wildcards (`staging.internal.corp,*.internal.corp`) |
| `AGBR_VPN_CIDRS` | `.agbr.json` | `[]` | Comma-separated Mode B private CIDRs (`10.20.0.0/16`) |
| `AGBR_ALLOW_PORTS` | — | `80,443` | Comma-separated TCP ports allowed for Mode B VPN egress |
| `AGBR_LOCAL_PORTS` | `--local-ports` | `[]` | Comma-separated workstation localhost ports (`3000,5173`) exposed over HTTP/HTTPS/WSS |
| `AGBR_LOCAL_CA` | `--local-ca` | OS trust store | Comma-separated PEM CA bundle paths for local HTTPS/WSS (workstation-only) |
| `AGBR_LOCAL_TLS_SPKI` | `--local-tls-spki` | — | Comma-separated leaf SPKI SHA-256 pins (`sha256/<base64>`) for local TLS (workstation-only) |
| `AGBR_LOCAL_TLS_INSECURE_PORTS` | `--local-tls-insecure-ports` | `[]` | Comma-separated opt-in loopback ports skipping local TLS verify (workstation-only) |
| `AGBR_UI_PORT` | `--ui-port` (`--port` on `ui`) | `9333` | Preferred Live View loopback port (`0`/`auto`/`ephemeral` = ephemeral, flags take `0`; auto-falls back if busy) |
| `AGBR_UI_IDLE_TIMEOUT` | — | `5m` | Auto-close MCP-hosted Live View after inactivity (`10s..24h`, bare number = seconds; `0`/`off` to disable) |
| `AGBR_UI_NONCE_TTL_SEC` | — | `1800` | Single-use Live View `?nonce=` pairing link lifetime in seconds (`10..3600`, default 30m) |
| `AGBR_UI_REGISTRY_DIR` | — | OS cache dir | Owner-only (`0700`) discovery directory for cross-session Live View port sharing |
| `AGBR_BIN` | — | Bundled platform binary | Override the `agbr` binary that `npx @agbr-kit/mcp` runs |

#### 3. Mode B `.agbr.json` &amp; FIDO2 SSH

- **Mode B Corporate / Staging Routing (`.agbr.json`):** alternatively manage project-scoped rules via CLI (live-reloaded within 2 s):
  ```bash
  npx -y -q @agbr-kit/mcp vpn add staging.internal.corp
  npx -y -q @agbr-kit/mcp vpn add "*.internal.corp"
  npx -y -q @agbr-kit/mcp vpn add 10.20.0.0/16
  ```
- **FIDO2 / YubiKey SSH:** set `ControlMaster auto`, `ControlPath ~/.ssh/cm-%r@%h:%p`, and `ControlPersist 10m` in `~/.ssh/config` so MCP and Live View tunnels prompt once.

</details>

<details>
<summary><strong>Troubleshooting Quick Reference</strong></summary>

| Symptom / Error | Cause & Fix |
|---|---|
| `found existing agbr-kit stack at /var/lib/agbr` | Legacy `sudo` install detected — either keep using `sudo agbr ... --state-dir /var/lib/agbr` or migrate once to `~/.agbr/server` (see above). |
| `Docker daemon socket permission denied` | Add your user to `docker` (`sudo usermod -aG docker "$USER" && newgrp docker`) or install [Rootless Docker](https://docs.docker.com/engine/security/rootless/). |
| `tunnel_closed` | Auto-reconnects (`1s -> 2s -> 4s -> 8s`) with a fresh session; if exhausted, check `ssh <target> true` and `agbr status`. |
| `ssh_passphrase_locked` / `ssh_host_key_unknown` | Unlock via `ssh-add`, accept host key once with `ssh <target> true`, verify `~/.ssh/config`. |
| `key_missing` / `key_invalid` / `key_revoked` | Verify `AGBR_KEY_FILE` (`chmod 600`) and active keys via `agbr keys list`. |
| `ssrf_ip_blocked` / `vpn_not_allowlisted` | Add port to `--local-ports`, add rule via `vpn add`, or run `npx -y -q @agbr-kit/mcp doctor --ssh <target>`. |

</details>

---

## Documentation

- **Architecture & Security Boundaries:** [docs/architecture.md](docs/architecture.md)
- **Live View UI & Streaming Design:** [docs/ui-design.md](docs/ui-design.md)
- **Portable Agent Skills:** [skills/agbr-kit-mcp/SKILL.md](skills/agbr-kit-mcp/SKILL.md) (remote browser control) · [skills/agbr-kit-setup/SKILL.md](skills/agbr-kit-setup/SKILL.md) (deployment & ops)
- **npm Launcher Package:** [@agbr-kit/mcp](https://www.npmjs.com/package/@agbr-kit/mcp) ([packages/mcp-launcher/README.md](packages/mcp-launcher/README.md))
- **Contributing, Local Dev & Security:** [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

## License & Attribution

Licensed under the [Apache License, Version 2.0](LICENSE) — Copyright 2026 **Khai Trinh** ([github.com/khaitrinh1207/agbr_kit](https://github.com/khaitrinh1207/agbr_kit)).

Redistributions, forks, and derivative works **must** retain [LICENSE](LICENSE) and [NOTICE](NOTICE), credit the original author and repository, and clearly indicate any modifications made to the original source (Apache-2.0 §4). For formal citations, see [CITATION.cff](CITATION.cff).
