---
name: agbr-kit-setup
description: Use when installing, deploying, configuring, upgrading, or troubleshooting agbr-kit (`agbr`, `@agbr-kit/mcp`) — VPS or local Docker stack setup, `sudo` state-dir issues, connect keys (`agbr keys`), MCP client JSON/TOML (`mcp-config`, `init`, Direct HTTP `/mcp`), `--local-ports` / Split-TLS, Mode B VPN (`agbr vpn`), or `agbr doctor`. Not for driving web pages over an active MCP session — use agbr-kit-mcp.
---

# agbr-kit Setup & Operations

## Overview

Deploy, wire, secure, upgrade, and diagnose agbr-kit (`agbr-gateway` + `agbr-browser`) on a Linux VPS or local Docker host without violating network isolation or secret hygiene.

For controlling the remote browser after MCP is connected, use `agbr-kit-mcp`.

## 1. Server Installation & Lifecycle (VPS or Docker Host)

Check detected RAM, which can be lower than the advertised VM size. Setup needs at least 3,584 MiB. It leaves 1 GiB for the host through 8 GiB, 1.5 GiB above 8 GiB through 16 GiB, and 2 GiB above 16 GiB. The first 512 MiB above each breakpoint goes toward the larger reserve. On a repeat run, `agbr setup -a` reuses the saved `BROWSER_MEM_LIMIT`. An explicit `--ram-mib` overrides it and must be at least 2,560 MiB and leave 1,024 MiB for the host. Allow more room for other services on shared hosts. Check actual session load before recommending concurrency.

Install the static `agbr` CLI (defaults to `~/.local/bin`, or `/usr/local/bin` if already writable — no `sudo` needed) and bootstrap the two-container stack (override the install target with `INSTALL_DIR=/usr/local/bin` on `sh`, not `AGBR_INSTALL_DIR`; non-root default `~/.agbr/server`, auto-sizes RAM/`/dev/shm`, mints a hashed `agbr_v1_<kid>_<secret>` key):

```bash
curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh
agbr setup -a
```

For a `~/.local/bin` install outside `PATH`, the installer adds it to the bash or zsh startup file (`AGBR_NO_MODIFY_PATH=1` on `sh` disables this). The current and non-interactive shells do not pick that up: run `export PATH="$HOME/.local/bin:$PATH"` first.

Stop after the server reports readiness. A fresh setup or explicit rotation shows
the new key once. Keep it private and never quote it in chat, logs or examples.
Repeat setup retains the active key. Setup ends with the `agbr init` command to
run on the workstation. When asked about client configuration, use `init`
(section 3, Option B) if SSH works, else provide the matching JSON or TOML entry
from the README with an owner-only key file. Leave registration to the user
unless they explicitly request a config write.

- **Blank Linux VPS (Docker missing):** `setup -a` runs embedded `install-vps.sh`, which uses `sudo` strictly once to install Docker Engine + Compose v2 and add your user to the `docker` group; `agbr` then finishes in the same run via `sg docker` without requiring a shell re-login.
- **Linux Rootless Docker:** automatically detected via `docker info` (`name=rootless`); sets `AGBR_GATEWAY_UID=0` (maps inside rootless userns to your unprivileged host user so `0600` `keys.json` stays readable with `cap_drop: [ALL]` intact).
- Key `setup` flags: `--port`, `--ram-mib`, `--ttl-min`, `--label`, `--rotate-key`, `--no-install-docker`, `--state-dir`.

### State Directory & Day-2 Operations

- Non-root defaults to `~/.agbr/server`; root defaults to `/var/lib/agbr` (override via `--state-dir` or `AGBR_STATE_DIR`). The shipped cloud-init example runs `setup` as `ubuntu`, so it uses `~ubuntu/.agbr/server`.
- If `~/.agbr/server` is absent, lifecycle and `keys` commands auto-discover an active `agbr-gateway` Compose working directory (or detect a legacy root-owned `/var/lib/agbr` install and print exact migration commands). `destroy --purge` requires explicit `--state-dir` for auto-discovered stacks and refuses `/`, `$HOME`, and `.git` directories.

```bash
agbr status [--json]            # Compose state + live /health telemetry
agbr logs -f                    # Stream logs (--service agbr-gateway|agbr-browser, --tail N)
agbr stop && agbr start         # Or `agbr restart` to recreate containers after .env changes
agbr upgrade [--version <tag>]  # Prints prior digests, pulls images, verifies /health (auto-rollback on fail)
agbr config get|set|list        # Safely read or update <stateDir>/.env
agbr backup [--output <path>]   # Create 0600 tar.gz backup (`agbr restore <archive>` restores safely)
agbr support-bundle             # Collect redacted diagnostics archive (zero secrets/keys/hashes)
agbr destroy [--purge]          # Stop & remove volumes (--purge deletes state dir)
```

**To upgrade, update the CLI first:** re-run `install.sh | sh`, then `agbr upgrade` without `--version`. It installs the images and Compose template that belong to that CLI and keeps connect keys and `.env` settings. `--version <tag>` changes only the images; the template still comes from the installed CLI.

Use `agbr upgrade` on a tuned server. Running `agbr setup -a` again keeps the keys and the saved browser RAM limit, including one computed by an older version. It recalculates `/dev/shm` and worker counts from that limit and resets the port and session TTL unless you pass `--port` and `--ttl-min`. To replace an invalid or outdated RAM limit, pass `--ram-mib` with a whole number of MiB.

To migrate a legacy `sudo` (`/var/lib/agbr`) install once to non-root `~/.agbr/server` without rotating keys (only the keys move: note custom settings in the old `.env` first, pass `--port`, `--ttl-min` and `--ram-mib` to the last command, and set the others with `agbr config set`, then `agbr restart`):

```bash
sudo agbr stop --state-dir /var/lib/agbr
mkdir -p ~/.agbr/server/keys && chmod 700 ~/.agbr/server/keys
sudo cp /var/lib/agbr/keys/keys.json ~/.agbr/server/keys/keys.json
sudo chown "$(id -u):$(id -g)" ~/.agbr/server/keys/keys.json && chmod 600 ~/.agbr/server/keys/keys.json
agbr setup -a
```

### Server `.env` Tuning (`<stateDir>/.env`)

- Mode & limits: `MCP_TOOL_MODE` (`code`|`classic`), `MCP_ALLOW_MODE_OVERRIDE` (`true`), `RUN_CODE_TIMEOUT_MS` (`60000`), `SESSION_TTL_MS` (`1800000`), `VIEWER_PIN_MAX_MS` (`14400000`, 4h Live View hold cap), `VIEWER_DECAY_GRACE_MS` (`300000`, 5m decay after viewer closes), `MAX_PAGES_PER_SESSION` (`8`), `MAX_SESSIONS` (`0`), `DEFAULT_TIMEZONE`, `DEFAULT_LOCALE`, `CHROMIUM_NO_SANDBOX` (`false`).
- Capacity & egress: `BROWSER_MEM_LIMIT`, `BROWSER_SHM_SIZE`, `WARM_WORKERS`, `MAX_WORKERS`, `TARGET_SESSIONS_PER_WORKER`, `DIRECT_ALLOW_PORTS` (default `80,443`), `DIRECT_ALLOW_DOMAINS`, `DIRECT_DENY_DOMAINS`, `EGRESS_PROXY_URL` (`http://`, `https://`, `socks5://`, `socks5h://`).
- Gateway security, TLS & observability: `GATEWAY_ALLOWED_HOSTS`, `GATEWAY_ALLOWED_ORIGINS`, `GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY`, `GATEWAY_TLS_CLIENT_CA` (mTLS), `TUNNEL_RESUME_GRACE_MS` (default `30000`: browsers of a dropped tunnel stay open, and keep their RAM, for up to 30 s; `0` = off), `GATEWAY_AUTH_MAX_FAILS_PER_MIN` (default `30`, keyed by the TCP peer address, so behind Caddy/Nginx it counts the proxy, not each client), `GATEWAY_AUDIT_LOG` (default `true`). The TLS variables are paths **inside the gateway container**: place the PEMs under `<stateDir>/keys/` and reference them as `/var/lib/agbr/keys/<file>`. Loopback-only Prometheus metrics live at `http://127.0.0.1:${GATEWAY_PORT}/metrics` (default port `9300`).
- Queueing, admission & lifecycle: `MAX_QUEUE` (`16`), `QUEUE_TIMEOUT_MS` (`30000`), `MEMORY_ADMISSION_PCT` (`auto`), `SHM_ADMISSION_PCT` (`80`), `MIN_FILES_FREE_MIB` (`1024`), `TAKEOVER_IDLE_MS` (`300000`, auto-release an idle Takeover), `MAX_MCP_RESPONSE_BYTES` (`10485760`), `WORKER_RECYCLE_AGE_MS` (`21600000`), `STARTUP_RESERVE_MIB` / `STARTUP_RESERVE_MS` (`250` / `20000`), `TZ`.
- The browser checks its working set plus outstanding and incoming reservations. Auto admission reserves 256 MiB through a 3 GiB container limit, 512 MiB above 3 GiB through 14.5 GiB, and 1 GiB above 14.5 GiB. At each breakpoint the budget stays level while the reserve grows. A fresh 8 GiB host gets a 7 GiB container and a 6.5 GiB budget. A fresh 96 GiB host gets a 94 GiB container and a 93 GiB budget. Health reports the percentage rounded down. Numeric settings override auto, capped at 90% for limits up to 40 GiB and 100% above that.
- Opening a session reserves startup capacity. A blank tab keeps the allowance until navigation, close, or timeout. After the first HTTP(S) load a short settling period covers delayed allocations. Shortening the timeout can admit more work before a slow page loads.

## 2. Zero-Downtime Connect Keys

`agbr-gateway` polls `<stateDir>/keys/keys.json` every 2 s (mtime + inode) — no container restart needed:

```bash
agbr keys create --label ci-runner --expires 90d --no-direct-http --max-tunnels 2 --print-config
agbr keys list [--json]
agbr keys rotate <kid> [--grace 24h] [--expires 90d]   # Mints replacement keeping clientId & scopes
agbr keys revoke <kid>                                 # Drops active tunnels & direct HTTP sessions within 2 s
```

`create` and `rotate` print the new key once: have the operator run them and save the key to an owner-only file. Other `keys create` limits: `--allowed-modes code,classic`, `--no-local-ports`, `--no-mode-b`, `--max-direct-sessions N`.

## 3. Workstation MCP Integration

With SSH access, start with `agbr init` (Option B): it gets its own key, so none is copied by hand. For the manual entries below, save the connect key locally with strict permissions (`chmod 600 ~/.agbr/vps.key`). Never inline raw keys in committed repo files or pass `--key` as a CLI flag.

### Multi-Agent Topology (Multi-Process & In-Process `context` Isolation)

- **Separate OS processes** (independent IDE sessions or Orca workers): each `agbr-kit` process opens its own `yamux` tunnel and isolated Chromium `BrowserContext` (separate cookies, storage, and tabs). Concurrent sessions targeting the same server automatically share **one** local Live View port & tunnel via `browser_live_view`.
- **In-process subagents & swarms** sharing one parent stdio bridge: pass a unique `context: "<worker-id>"` on every browser tool call to get isolated remote `BrowserContext`s, parallel FIFO queues, staging dirs, and Live View tiles over the same tunnel, then call `browser_close_context` when finished. Label sessions via `--session-name`, `AGBR_SESSION_NAME`, `.agbr.json` `sessionName`, or `browser.setSessionName()`.

### Option A — Zero-Init `npx` Stdio (Recommended)

```json
{
  "mcpServers": {
    "agbr-kit": {
      "command": "npx",
      "args": ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@your-vps", "--local-ports", "3000,5173"],
      "env": {
        "AGBR_KEY_FILE": "~/.agbr/vps.key",
        "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "NPM_CONFIG_LOGLEVEL": "error"
      }
    }
  }
}
```

- `@agbr-kit/mcp` is published on npm with prebuilt platform binaries (`darwin/{arm64,x64}`, `linux/{x64,arm64}`, `win32/{x64,arm64}`) — no workstation CLI install is required. Passthrough commands work via `npx` too (e.g., `npx -y -q @agbr-kit/mcp doctor --ssh user@your-vps --json`, `npx -y -q @agbr-kit/mcp sessions list --ssh user@your-vps`, `npx -y -q @agbr-kit/mcp vpn test https://app.internal/ --ssh user@your-vps`); each also needs the key, from `--key-file`, `AGBR_KEY_FILE` or `--env-file`, unless a saved profile holds it.
- **HTTPS/WSS Tunnel without SSH (`--url`):** connect via `--url wss://browser.example.com/v1/tunnel-ws` (or `AGBR_URL`) with optional `--tls-ca`, `--tls-client-cert`, and `--tls-client-key` (`AGBR_TLS_CA`, `AGBR_TLS_CLIENT_CERT`, `AGBR_TLS_CLIENT_KEY`) behind Caddy/Nginx (see `deploy/examples/`) while keeping full `yamux` Mode B, `--local-ports`, Live View, and Tunnel Resume support.
- **Load from a workspace `.env` file (no wrapper scripts):** pass `--env-file /path/to/.env` (repeatable) to `mcp`, `doctor`, `ui`, `vpn list|test`, or `sessions` (`vpn add|remove` only edit `.agbr.json` and take no `--env-file`; `mcp-config --env-file <path>` only embeds the path in the generated entry) — reads only `AGBR_*` variables (including `AGBR_UI_NONCE_TTL_SEC`, `AGBR_UI_IDLE_TIMEOUT`, `AGBR_TIMEZONE`, `AGBR_LOCALE`), ignores unrelated secrets, keeps them out of child process env, and falls back to the `.env` file's parent directory for `.agbr.json` discovery.
- Use `--ssh local` (or `AGBR_SSH=local`) when Docker runs on the same workstation (dials `127.0.0.1:9300` without SSH).
- **Mode selection (`code` vs `classic`)**: Default `--mode code` exposes 6 compact tools (~1,500 tokens: `browser_execute`, `browser_docs`, `browser_file_upload`, `browser_wait_for_release`, `browser_live_view`, `browser_close_context`) with batched `browser_execute`, automatic Takeover release handoff (`humanActions` summary), `websockets()`, `saveResponseBody()`, `resetContext()`, `detectChallenge()` / `fingerprint()` diagnostics, and per-subagent `context` isolation (default `16` named contexts per bridge, raise with `--max-contexts` / `AGBR_MAX_CONTEXTS`). Pass `--mode classic` (or `AGBR_MODE=classic`) only if a workflow requires individual `@playwright/mcp` tools.
- Optional env var `AGBR_SSH_OPTS` accepts comma-separated OpenSSH `Key=Val` options (same as repeatable `--ssh-opt`).
- Windows uses `cmd /c npx ...` (generated via `mcp-config --os windows`).

### Option B — Per-Client Generator (`mcp-config`) & Standalone Binary (`init`)

| `--client` | User Config File | Format Notes |
|---|---|---|
| `claude` | `~/.claude.json` | JSON (`mcpServers`; `type: "http"` + `url` for HTTP) |
| `claude-desktop` | OS `claude_desktop_config.json` | JSON (`mcpServers`) |
| `cursor` | `~/.cursor/mcp.json` | JSON (`mcpServers`) |
| `antigravity` | `~/.gemini/config/mcp_config.json` | JSON (`serverUrl` for HTTP). Same file as `agy`. |
| `agy` | `~/.gemini/config/mcp_config.json` | JSON (`serverUrl` for HTTP) |
| `codex` | `~/.codex/config.toml` (`CODEX_HOME`) | TOML (`bearer_token_env_var` for HTTP) |
| `gemini` | `~/.gemini/settings.json` | JSON (`mcpServers`; `type: "http"` for HTTP) |
| `copilot` | `~/.copilot/mcp-config.json` (`COPILOT_HOME`) | JSON (`mcpServers`, `type: "stdio"|"http"`, `tools`) |
| `kiro` | `~/.kiro/settings/mcp.json` | JSON (`mcpServers`) |
| `cline` | `~/.cline/data/settings/cline_mcp_settings.json` (`CLINE_MCP_SETTINGS_PATH`, `CLINE_DATA_DIR`, `CLINE_DIR`) | JSON (`mcpServers.<name>.transport`) |
| `pi` | `~/.pi/agent/mcp.json` (`PI_CODING_AGENT_DIR`) | JSON (`mcpServers`); Pi 0.99 or later |
| `vscode` | `.vscode/mcp.json` | JSON (`servers`, `type: "stdio"|"http"`) |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | JSON (`mcpServers`) |
| `zed` | `~/.config/zed/settings.json` | JSON (`context_servers`, `source: "custom"`) |
| `opencode` | `~/.config/opencode/opencode.json` (`XDG_CONFIG_HOME`) | JSON (`type: "local"|"remote"`; under `mcp` for 1.x, `mcp.servers` for 2.x, chosen from `opencode --version`) |

```bash
agbr mcp-config --ssh user@your-vps --key-file ~/.agbr/vps.key --client claude --local-ports 3000,5173 [--write]
agbr mcp-config --url wss://browser.example.com/v1/tunnel-ws --key-file ~/.agbr/vps.key --client vscode --write
agbr mcp-config --transport http --url https://browser.example.com/mcp --client antigravity
agbr init --ssh user@your-vps --client claude --write   # or --url wss://...; manage via `agbr profile list|use|show|remove|rename`
agbr init --ssh user@your-vps --client codex --scope workspace --write
```

**Choosing agents:** `--client` takes one name, a comma list (`codex,agy`) or `all` (every agent CLI found on `PATH`; editors such as `vscode`, `windsurf`, `zed`, `claude-desktop` and `antigravity` must be named). Writing changes only the `agbr-kit` entry and keeps key order; a file that cannot be read or merged (comments, invalid JSON) is left untouched. Without it, `init --write` at a terminal lists the agents found and asks; without a terminal it sets up `claude` and names the others, so a coding agent should pass its own `--client`.

**`init` is the shortest way to connect.** With `--ssh user@host` and no `--key-file`, `--key-stdin` or `AGBR_KEY`, it runs `agbr keys create --label init-<workstation>` on the server over SSH and never prints the key. It needs SSH key login (`BatchMode`, honoring `AGBR_SSH_OPTS`) and stops if SSH cannot connect; if the server has no `agbr` binary (`PATH` or `~/.local/bin`) it asks you to paste a key. A later run for the same profile and target reuses the saved key; `--new-key` creates another (needed after the saved key is revoked or expires). The profile is saved only after the connection check passes (`--skip-check` saves without it). Pointing a profile at another server drops its VPN rules, allowed ports, local ports and local TLS settings, and says so. With `--profiles-file`, user-level entries name that file; project files never do, so set `AGBR_PROFILES_FILE` for the agent.

`--scope global` (default) writes the user config above. `--scope workspace` writes a project file in the current directory, holding no key, and names the profile after the directory (override with `--profile`): `.mcp.json` (`claude`), `.cursor/mcp.json`, `.codex/config.toml` (trusted projects only), `.agents/mcp_config.json` (`agy`, `antigravity`), `opencode.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.mcp.json` (`copilot`, shared with `claude`), `.kiro/settings/mcp.json`, `.pi/mcp.json` (trusted projects only). `claude-desktop`, `windsurf`, `zed` and `cline` are global only; `vscode` is workspace only. `claude` follows `CLAUDE_CONFIG_DIR` when set. Entries written from `npx` or into a project start `npx -y -q @agbr-kit/mcp` instead of a binary path (`cmd /c npx` on Windows, so a project file written there does not start on macOS or Linux). Teammates reuse the committed profile name with `--profile`. A project file that a symlink leads outside the project is not written; an absolute `--config-path` is written where it points.

### Option C — Direct Streamable HTTP `/mcp`

Terminate TLS at a reverse proxy (Caddy/Nginx/Tailscale Serve) forwarding to `127.0.0.1:9300`, set `GATEWAY_ALLOWED_HOSTS` & `GATEWAY_ALLOWED_ORIGINS` in server `.env`, and send `Authorization: Bearer agbr_v1_...` (`POST`/`DELETE /mcp`; `GET -> 405`; `/health` remains loopback-only).

**Limitation:** Direct HTTP `/mcp` does **not** support `--local-ports`, Mode B VPN routing, `browser_live_view`, `browser_close_context`, per-call `context` routing, or automatic stdio `localPath` download staging — use stdio `npx`/`binary` over `yamux` for those.

### Hardware SSH Keys (FIDO2 / YubiKey)

Add `ControlMaster auto`, `ControlPath ~/.ssh/cm-%r@%h:%p`, and `ControlPersist 10m` to the host block in `~/.ssh/config` so MCP and Live View tunnels prompt once.

## 4. Localhost Forwarding (`--local-ports`), Split-TLS & Mode B VPN

- **FE Dev & Local HTTPS/WSS**: Pass `--local-ports 3000,5173` (or `AGBR_LOCAL_PORTS`) to expose workstation `http/ws://localhost:<port>` and `https/wss://127.0.0.1:<port>`. Unlisted ports fail closed (`403 ssrf_ip_blocked`).
- **Loopback Split-TLS**: Runs strictly on allowlisted `--local-ports` using an ephemeral Name-Constrained CA (`127.0.0.1/32`, `::1/128`, `DNS:localhost`) plus per-context `loopback-network` permission; public and Mode B corporate TLS are never intercepted. If a local TLS service's CA is outside the OS trust store, pass workstation-only `--local-ca <pem>`, `--local-tls-spki sha256/<base64>`, or `--local-tls-insecure-ports <ports>` (env: `AGBR_LOCAL_CA`, `AGBR_LOCAL_TLS_SPKI`, `AGBR_LOCAL_TLS_INSECURE_PORTS`).
- **Mode B Corporate Routing**: Manage project `.agbr.json` (safe to commit; live sessions reload within 2 s via `PUT /v1/vpn-rules` and survive tunnel reconnects) or pass `--global` to edit `~/.agbr/profiles.json`:

```bash
agbr vpn add staging.internal.corp
agbr vpn add "*.internal.corp"
agbr vpn add 10.20.0.0/16
agbr vpn list [--json]
agbr vpn test https://staging.internal.corp/ [--json]
```

`vpn list` and `vpn test` need a saved profile (`agbr init`). Without one, pass the connection as in the MCP entry: `--ssh user@your-vps --key-file ~/.agbr/vps.key`, or `--env-file`.

- **Fail-closed merge rules**: Project `.agbr.json` can **never** widen `allowPorts` or `localPorts`, configure `localCa`/`localTlsSpki`/`localTlsInsecurePorts`, or introduce TLD wildcards (`*.com`, `*`). Safe project fields (`profile`, `sessionName`, `timezone`, `locale`, `vpnDomains`, `vpnCidrs`, subset `localPorts`) are preserved across `vpn add`/`remove`.
- **Client flags & env vars**:
  - `--timezone` / `AGBR_TIMEZONE` (IANA timezone, e.g. `Asia/Ho_Chi_Minh`) & `--locale` / `AGBR_LOCALE` (BCP-47 locale, e.g. `vi-VN`), `.agbr.json` `timezone` / `locale`, or server-wide `DEFAULT_TIMEZONE` / `DEFAULT_LOCALE` in `<stateDir>/.env`.
  - `--download-dir` / `AGBR_DOWNLOAD_DIR` defaults to the OS user cache dir (`~/Library/Caches/agbr/downloads` on macOS, `~/.cache/agbr/downloads` on Linux) so downloads never dirty git repos; both `--upload-dir` and `--download-dir` expand `~/` (catching `--upload-dir ~` as unsafe `$HOME`).
  - `--no-live-view` disables the client-hosted `browser_live_view` console.
  - `--session-name` / `AGBR_SESSION_NAME`, `--port` (`--gateway-port` on `ui`) / `AGBR_PORT` (default `9300`), `--ui-port` / `AGBR_UI_PORT` (default `9333`, `0`/`auto` for ephemeral; auto-falls back to an ephemeral port if occupied; explicit `agbr ui --port <N>` binds strictly), `AGBR_UI_NONCE_TTL_SEC` (default `1800`, 30 minutes), `AGBR_UI_IDLE_TIMEOUT` (default `5m` for MCP-hosted Live View when no active sessions remain; `0`/`off` to disable; standalone `agbr ui` never auto-closes), `AGBR_UI_REGISTRY_DIR`, `AGBR_UPLOAD_DIR`, `AGBR_VPN_DOMAINS`, `AGBR_VPN_CIDRS`, `AGBR_ALLOW_PORTS`, `AGBR_SSH_BIN`, `AGBR_PROFILES_FILE`, plus repeatable `--ssh-opt Key=Val` (`AGBR_SSH_OPTS`).
- **Auto-reconnect, Persistent Cookie & Standalone Live View**: `mcp`, `ui`, and embedded `browser_live_view` share a unified tunnel manager that fails fast on permanent key/protocol errors, tries an SSH refusal again on a later call (at most every 15 s), and applies exponential backoff (`1s -> 2s -> 4s -> 8s`) on transient drops while re-resolving latest `.agbr.json` rules; `agbr mcp` then keeps trying every 5 s for up to 5 minutes. `agbr mcp` auto-starts Live View on the first browser tool call (unless `--no-live-view` is set), persists an owner-only (`0600`) per-target cookie secret (`Max-Age=30d`) with `http://localhost:9333` → `http://127.0.0.1:9333` canonical redirect so operators pair once and bookmark `http://localhost:9333`, and auto-reattaches watched sessions by `session_name` across reconnects. `agbr ui --ssh <target>` shares the same persistent cookie secret over a separate least-privilege tunnel (Mode B, `localPorts`, and local TLS overrides stripped). Both consoles arrange tiles by the number of live sessions (one fills the screen, two or more share an equal grid) until the user picks a layout in the layout menu.
- **Journal values (`agbr journal approve <code>`)**: the Live View Journal hides typed values until the session owner runs this, with the code from the panel's **Show values**, in an interactive terminal on the machine whose `agbr mcp` started the session (same user; the two talk over an owner-only socket under the live-ui registry directory, so set `AGBR_UI_REGISTRY_DIR` to a shorter path if the socket path is too long). "Code not found" means a different machine or user, an expired code (2 minutes) or an `agbr mcp` that has stopped. Direct HTTP sessions cannot be approved. Upgrade client and server together: an older server or client has no approval route. Never run the command on the user's behalf.

## 5. Diagnostics & Troubleshooting

```bash
agbr doctor --ssh user@your-vps
agbr doctor --ssh user@your-vps --local-ports 3000 --test-url https://127.0.0.1:3000/
```

> **Note on `doctor --test-url` vs Chromium WSS:** `doctor --test-url` verifies workstation-side Mode B TCP and Loopback Split-TLS dialability directly; to confirm end-to-end Chromium HTTPS/WSS trust (NSS CA + `loopback-network` permission + WebSocket upgrade), verify inside an active MCP session using `browser.goto(...)` and `browser.websockets()`.

| Symptom / Error Code | Cause & Fix |
|---|---|
| `found existing agbr-kit stack at /var/lib/agbr` | Legacy `sudo` install detected — either keep running with `sudo agbr ... --state-dir /var/lib/agbr` or migrate once to `~/.agbr/server` (see §1). |
| `Docker daemon socket permission denied` | Add user to `docker` (`sudo usermod -aG docker "$USER" && newgrp docker`) or install Rootless Docker (`https://docs.docker.com/engine/security/rootless/`). |
| MCP client shows agbr-kit as connected, but browser calls fail | The client answers startup within about 8 s even when the server is unreachable, so "connected" does not prove the server works. Read the error of the first browser call, or run `agbr doctor`. |
| `ssh_connect_failed` / `local_connect_failed` | If SSH reports `sandbox not found`, check the active sandbox and the SSH target first, especially after a move. For a reachable host, check `agbr status` on the server and that `--port` matches its `GATEWAY_PORT`. `malformed HTTP status code` in the message means another program answers on that port. |
| `tunnel_closed` | Transient drops auto-reconnect for up to 5 minutes and keep the open browsers when they reconnect within `TUNNEL_RESUME_GRACE_MS` (client and server must both be newer than v1.5.0); the message says whether the browser was kept or is fresh. If calls keep failing, check SSH reachability (`ssh <target> true`), VPS `agbr status`, or key status (`agbr keys list`). |
| `ssh_passphrase_locked` / `ssh_host_key_unknown` / `ssh_auth_denied` | SSH refused the connection; the next call tries again after 15 s, no restart needed — follow the advice in the message, load key via `ssh-add`, accept host key once with `ssh <target> true`, verify `~/.ssh/config`. |
| `key_missing` / `key_invalid` / `key_revoked` | Permanent auth error (fail-fast, no retry) — verify `AGBR_KEY_FILE` (`chmod 600`) and check active `kid` via `keys list`. |
| `ssrf_ip_blocked` / `vpn_not_allowlisted` / `direct_port_denied` | Add port to `--local-ports`, add domain/CIDR with `agbr vpn add`, or update `DIRECT_ALLOW_PORTS`. |
| `memory_limit_reached` | Check `agbr status`, the browser container limit and concurrent startups. Close unused contexts. The next request checks available memory again. Increasing `MAX_QUEUE` does not change the memory budget. |
| `shm_limit_reached` / `seccomp_rejected` | Inspect `agbr status` and `BROWSER_SHM_SIZE`. Keep `chrome-seccomp.json` intact. |
| Pages render with odd fonts or detached Vietnamese diacritics | The `agbr-browser` image predates the bundled desktop fonts (`deploy/fontconfig/99-agbr-fonts.conf`); run `agbr upgrade`. Inside the container, `fc-match sans-serif` should print `Noto Sans`, not `WenQuanYi Zen Hei`. |

## 6. Hard Security Invariants

1. **Never expose `agbr-gateway:9300` directly to the internet** — keep `127.0.0.1` binding with `ssh -W` or a TLS reverse proxy enforcing `GATEWAY_ALLOWED_HOSTS` / `GATEWAY_ALLOWED_ORIGINS`.
2. **Never commit or log secrets** — never commit `.run/`, `.env*`, `keys.json`, `~/.agbr/profiles.json`, or raw connect keys; **never pass raw keys via `--key` CLI flags**; **never log or share single-use Live View `?nonce=` URLs** in persistent transcripts or tickets.
3. **Never add `--disable-dev-shm-usage`** to Chromium flags; keep `shm_size` configured and `memswap_limit = mem_limit`.
4. **Single-tenant boundary**: Deploy one agbr-kit instance per trust boundary.
