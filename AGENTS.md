# AGENTS.md — `agbr-kit`

## 1. Mission & Core Architecture

`agbr-kit` is a **project-agnostic, open-source (Apache-2.0) remote browser sandbox** that gives AI coding agents (`Claude Code`, `Cursor`, `Antigravity`, `Codex`) isolated remote Chromium browsers over standard **MCP (`npx @agbr-kit/mcp` stdio or Direct Streamable HTTP `/mcp`)** on any internet-connected Linux VPS or local Docker host — with default Cloudflare-inspired **Code Mode**, fail-closed Mode B corporate VPN and `--local-ports` FE dev forwarding, and an MCP-triggered Live View & Takeover web console.

- **Client & Server CLI (`cmd/agbr/`, Go 1.24, `CGO_ENABLED=0`)**: Single static binary (`darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, `windows/{amd64,arm64}`) with a single external dependency (`github.com/hashicorp/yamux v0.1.2`). Runs `setup`/`start`/`stop`/`restart`/`status`/`logs`/`upgrade`/`destroy`/`keys`/`config`/`backup`/`restore`/`support-bundle` on the Docker host and zero-init `mcp`/`mcp-config`/`init`/`profile`/`sessions`/`ui`/`vpn`/`doctor`/`completion` on the developer workstation.
- **Zero-Install npm Launcher (`packages/mcp-launcher/`)**: Thin `@agbr-kit/mcp` wrapper resolving prebuilt platform binaries via `optionalDependencies` (`@agbr-kit/{darwin-arm64,darwin-x64,linux-x64,linux-arm64,win32-x64,win32-arm64}`) with strict stdout JSON-RPC purity.
- **Server Gateway (`cmd/agbr-gateway/`, `internal/gateway/`, `internal/proxy/`, distroless `~15 MB`)**: Loopback-bound (`127.0.0.1:9300`) HTTP/`yamux` (`/v1/tunnel`) & RFC 6455 WebSocket (`/v1/tunnel-ws`) tunnel terminator (with native TLS/mTLS & opt-in Tunnel Resume) AND Direct Streamable HTTP `/mcp` (`POST`/`DELETE`/`OPTIONS`, `GET->405`, `Origin` 403 guard, session files API, loopback-only `/health` & Prometheus `/metrics`), `agbr_v1_<kid>_<secret>` SHA-256 keystore with expiration/grace/scopes & 2 s hot-reload/revocation, structured JSON audit log & per-IP auth rate limiting, fixed `agbr-internal:3128` Split-Proxy (`Proxy-Authorization` per `tunnelId`, optional upstream `EGRESS_PROXY_URL` + domain allow/deny), and Unix Domain Socket reverse proxy to `agbr-browser`.
- **Browser Core (`server/`, Node.js ESM, `ubuntu:noble` runtime with Node + Chromium copied from `mcr.microsoft.com/playwright:v1.66.0-noble`, desktop fonts with Vietnamese coverage, default `1920×1080` viewport)**: Non-root (`UID 1002:GID 10000`) isolated container on `agbr-internal` (`internal: true`, zero direct internet/IMDS route). Defaults to **Code Mode (`MCP_TOOL_MODE=code`)** running guest scripts in isolated QuickJS-NG WASM `worker_threads` (4 server tools: `browser_execute`, `browser_docs`, `browser_file_upload`, `browser_wait_for_release`) alongside instant `--mode classic` (`@playwright/mcp@0.0.87`), elastic Chromium `WorkerPool` with native `HttpsUpgrades`, cgroup v2 working-set admission controller, private `/run/agbr-files` (`0700`) staging store, fast-fail Takeover Lock (with mid-script abort & redacted `TakeoverJournal` release summary), and on-demand binary screencast directly over Playwright `CDPSession`.
- **Portable Agent Skills**: `skills/agbr-kit-mcp/SKILL.md` (remote browser control over MCP) and `skills/agbr-kit-setup/SKILL.md` (deployment, configuration, and operations).

Keep this repository **100% decoupled from any specific company or downstream project**. Never introduce project-specific domains, internal IP addresses, hardcoded home directories, or credentials here.

## 2. Repository Map

| Path | Responsibility |
|---|---|
| `cmd/agbr/` | Unified static Go CLI (`setup`, `start`, `stop`, `restart`, `status`, `logs`, `upgrade`, `destroy`, `keys`, `config`, `backup`, `restore`, `support-bundle`, `mcp-config`, `init`, `profile`, `sessions`, `mcp`, `ui`, `vpn`, `doctor`, `completion`, `version`) |
| `packages/mcp-launcher/` | Thin `@agbr-kit/mcp` npm launcher (`bin/run.mjs`) + 6-platform release packager (`scripts/stage-platform-pkgs.mjs`) |
| `cmd/agbr-gateway/` | Server-only Go gateway entrypoint (native TLS/mTLS, `EGRESS_PROXY_URL`, audit/rate-limit) + built-in `healthcheck` subcommand for distroless container |
| `internal/auth/` | `agbr_v1_<kid>_<secret>` codec, constant-time SHA-256 keystore with expiration/grace/scopes & file locking, 2 s `os.Stat` mtime+inode poller |
| `internal/protocol/` | `GET /v1/tunnel` & `/v1/tunnel-ws` upgrade constants, RFC 6455 `WSConn` (`wsconn.go`), `BufferedConn`, `StdioConn`, Mode B NDJSON framing, 7-layer `StructuredError` catalog |
| `internal/gateway/` | Loopback `Host` guard, `yamux.Session` `net/http` server, Tunnel Resume, Direct Streamable HTTP `/mcp` (`direct_mcp.go`), audit log / rate limiter / Prometheus `/metrics` (`observability.go`), `PUT /v1/vpn-rules`, UDS reverse proxy, `X-AGBR-*` header stripping, revocation teardown |
| `internal/proxy/` | Fixed `agbr-internal:3128` Split-Proxy (`Proxy-Authorization` per `tunnelId`), upstream HTTP/SOCKS5 `EgressProxy` (`egress_proxy.go`), Name-Constrained `LoopbackCA` & loopback-only Split-TLS bridge, SSRF `net.Dialer.Control` pinned dialer + domain allow/deny, client Mode B & `localPorts` loopback dialer |
| `internal/client/` | Inline zero-init flags/env, `--env-file` (`envfile.go`), `~/.agbr/profiles.json` (`0600`) & `.agbr.json` security merger, 2 s rule watcher, `ssh -W`, local TCP, & `https://`/`wss://` (mTLS) `yamux` dialer |
| `internal/mcpbridge/` | Pure `stdio` JSON-RPC MCP bridge, multi-context subagent router (`contexts.go`), local `browser_live_view` / `browser_close_context` / `browser_wait_for_release` injection, Go 1.24 `os.OpenRoot` upload jail, `0600` download staging & path rewriting |
| `internal/ui/` | Client-hosted Live View server (default fixed `127.0.0.1:9333` via `AGBR_UI_PORT`/`--ui-port` with ephemeral fallback, `localhost`->`127.0.0.1` canonical redirect, 30m single-use `?nonce=` -> `302` persistent `0600` `HttpOnly; SameSite=Strict` cookie, exact `Origin` & `Sec-Fetch-Site` guards, 5m active-session-checked idle auto-shutdown) + embedded `assets/live.html` with `sessionName` reconnect auto-reattach, `<textarea>` Vietnamese IME proxy, 2-way clipboard, Studio tabs/uploads/timeline/HAR/cURL |
| `internal/setup/` | Non-root-default (`~/.agbr/server`) preflight checks, RAM/CPU auto-sizing, Compose/seccomp renderer, unified Docker runner (`sg docker` fallback & Rootless Docker `AGBR_GATEWAY_UID=0`), Docker bootstrap via embedded `scripts/install-vps.sh`, smart state-dir resolution, legacy `/var/lib/agbr` migration guidance, lifecycle, keys, `.env` config (`config.go`), backup/restore & redacted support bundle (`backup.go`) |
| `server/` | `agbr-browser` Node.js ESM core (`index.mjs`, `admission.mjs`, `nss.mjs`, `pool.mjs`, `files.mjs`, `mcp-host.mjs`, `takeover-journal.mjs`, `stream.mjs`, `codemode/*`) + `server/test/*.test.mjs` |
| `contracts/fixtures/` | Shared Go + Node golden JSON fixtures (`internal-api.json`, `errors.json`, `config.json`) |
| `deploy/` | `Dockerfile.gateway`, `Dockerfile.browser`, `fontconfig/99-agbr-fonts.conf`, `chrome-seccomp.json`, `docker-compose.yml.tmpl`, `embed.go`, and production templates (`deploy/examples/{systemd,caddy,nginx,cloud-init,helm}`) |
| `scripts/` | `install.sh` (zero-`sudo` universal CLI installer defaulting to `~/.local/bin` with PATH shadow detection), `install.ps1` (Windows PowerShell installer with SHA-256 verification), `install-vps.sh` (idempotent Docker Engine + Compose v2 installer incl. Amazon Linux) & `embed.go` |
| `.github/` | `CODEOWNERS`, `workflows/ci.yml`, `workflows/pr-check.yml` (`Conventional Commits` + `SPDX License Headers`), `workflows/release.yml`, `dependabot.yml`, PR/issue templates |
| `e2e/` | Two-container Compose E2E (`e2e.test.mjs`) & Playwright Live View/IME/Studio UI tests (`live-ui.test.mjs`, `live-ui-studio.test.mjs`) |
| `bench/` | Heavy-SPA concurrency benchmark (`bench.mjs`, `fixture.html`) and Code Mode per-step payload/latency benchmark (`agent-steps.mjs`) |
| `docker-compose.yml` | Local development two-container stack (`agbr-gateway` + `agbr-browser`) |

## 3. Running & Verifying Changes

Run the full automated verification suite before committing any change:

```bash
# 1. Go static analysis, race tests, linter, and 6-platform cross-compile
go vet ./...
golangci-lint run ./...
CGO_ENABLED=1 go test -race -count=1 ./...
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${pair%/*}"; arch="${pair#*/}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -o /dev/null ./cmd/agbr
done
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o /dev/null ./cmd/agbr-gateway
done

# 2. Shell & JS syntax checks
sh -n scripts/install.sh
bash -n scripts/install-vps.sh
find server/src server/test e2e bench packages/mcp-launcher -name '*.mjs' -exec node --check {} +

# 3. Node.js core unit & Chromium integration tests
cd server && npm ci && npm test

# 4. Two-container Docker Compose E2E suite (e2e.test.mjs + live-ui.test.mjs + live-ui-studio.test.mjs)
# Seed .run/keys/keys.json via `agbr keys create --state-dir .run`,
# run `docker compose up -d --build --wait`, then execute:
node --test e2e/e2e.test.mjs
node --test e2e/live-ui.test.mjs e2e/live-ui-studio.test.mjs
```

## 4. Non-Negotiable Engineering & Security Invariants

1. **Kernel-Enforced Network Isolation (`agbr-internal`)**: `agbr-browser` attaches ONLY to `agbr-internal` (`internal: true`) and has zero direct internet or cloud IMDS route. All Chromium traffic exits exclusively through `agbr-gateway:3128` authenticated by per-`tunnelId` `Proxy-Authorization`.
2. **Loopback-Locked Gateway & Single-Key Isolation**: `agbr-gateway` binds `127.0.0.1:${GATEWAY_PORT:-9300}` and rejects non-loopback `Host` headers (`403`). `keys.json` is mounted read-only inside `agbr-gateway` ONLY (as its parent directory `keys/` so atomic rename hot-reload works without restarting containers) and is never visible to `agbr-browser`.
3. **Fail-Closed SSRF, Localhost, Loopback Split-TLS & Mode B Proxy**: `vpnDomains`, `vpnCidrs`, and `localPorts` default to empty `[]`; `DIRECT_ALLOW_PORTS` and Mode B `allowPorts` default to `[80, 443]`. Loopback hosts (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) are routed ONLY when their port is explicitly listed in `localPorts` and dialed directly to loopback without DNS resolution. Loopback Split-TLS runs ONLY on allowlisted loopback `localPorts` using an ephemeral in-memory `NameConstraints` CA (`127.0.0.1/32`, `::1/128`, `DNS:localhost`) — public and Mode B corporate TLS is never intercepted. Project `.agbr.json` can NEVER widen `allowPorts`, widen `localPorts`, configure `localCa`/`localTlsSpki`/`localTlsInsecurePorts`, or introduce TLD wildcards (`*.com`, `*`). `DIRECT_ALLOW_CIDRS` is test-only and MUST remain omitted from `deploy/docker-compose.yml.tmpl`.
4. **Go 1.24 `os.OpenRoot` Upload Jail & Private Staging**: `agbr mcp` refuses `$HOME`, `/`, and Windows drive roots as `--upload-dir`, blocks case-insensitive secret patterns (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.git`, `.npmrc`, `.netrc`, `.agbr`, `*credentials*`), and rejects escaping symlinks via `os.OpenRoot`. `/run/agbr-files` (`0700`) is owned privately by `agbr-browser` (`UID 1002`).
5. **Single-Tenant Trust Boundary (`browser_run_code_unsafe`)**: `browser_run_code_unsafe` executes user/agent Playwright code inside `agbr-browser`; deploy one agbr-kit instance per trust boundary and rely on `agbr-internal`, `cap_drop: [ALL]`, non-root `UID 1002`, and `chrome-seccomp.json` as defense in depth.
6. **No `--disable-dev-shm-usage` & Swap-Disabled Memory Limits**: Keep `shm_size` configured and `ignoreDefaultArgs: ["--disable-dev-shm-usage"]` in `server/src/pool.mjs`; apply `BROWSER_MEM_LIMIT` to both `mem_limit` and `memswap_limit`.
7. **Zero Secrets in Git, Images, or CLI Flags**: Never commit `.run/`, `.env*`, `keys.json`, or credentials. Never accept raw connect keys via a CLI `--key` flag (`agbr init` accepts only hidden TTY prompt, `--key-stdin`, `--key-file`, or `AGBR_KEY`).
8. **Playwright Lockstep Parity**: `server/package-lock.json` `playwright-core` version (`1.66.0`) MUST match the `deploy/Dockerfile.browser` source stage (`FROM mcr.microsoft.com/playwright:v1.66.0-noble AS playwright`, whose Node and Chromium are copied into the runtime stage), and `server/src/pool.mjs` Chromium feature flags MUST stay aligned with `playwright-core/lib/coreBundle.js`. agbr's own additions live only in `AGBR_DISABLED_FEATURES` (`AcceptCHFrame`, which otherwise hangs every Google navigation behind the authenticated split proxy, microsoft/playwright#40194); re-test Google through the proxy before removing it.
9. **Documentation & README Synchronization**: Any change that adds, renames, or alters CLI flags, MCP tools, env vars, defaults, security boundaries, or architecture MUST update `README.md` (including updating `docs/assets/*-{light,dark}.png` and visually inspecting zoomed crops of both light and dark variants to catch text clipping or alignment drift) and the matching guide (`docs/`, `skills/agbr-kit-mcp/`, `skills/agbr-kit-setup/`).
10. **Live View Studio UI & Lifecycle Contract (`internal/ui/assets/live.html`, `internal/ui/server.go`)**: Render browser viewports at exact aspect ratio (0 black bars, no stretching). Keep the topbar aligned flush to `--sidebar-w`: `Brand logo → Sidebar toggle` inside the sidebar lane and `Focus / Grid / Layout` controls strictly inside the stage lane (never crossing into the sidebar lane). During Takeover, use a single merged `.stage-header-row` (tabs left, inline status badge right — no stacked banner, no corner Release button, no `.takeover-bar`), keep the icon-only floating `.tile-dock` visible with the lit cursor button (`aria-pressed="true"`) toggling Release on re-click (no text labels, no gear icon for HD), center `.toast` so it never overlaps `.tile-dock`, and preserve 5m idle auto-shutdown (`AGBR_UI_IDLE_TIMEOUT`) for MCP-spawned Live View.
11. **Cross-Platform & CI Test Hygiene (Windows, Node Event Loop & `pipefail`)**: Every Go test constructing `NewFileSandbox(...)` (`os.OpenRoot`) MUST call `defer sb.Close()` so Windows `t.TempDir()` cleanup never fails on open directory handles. Every Node `node --test` case awaiting `.unref()` timers without an active server MUST hold and clear a ref'd keep-alive timer so Node does not exit early with pending Promises. In `set -euo pipefail` shell steps, capture Go `--help` output (`OUT="$(... || true)"`) before `grep` because `flag.ErrHelp` exits `2`.
12. **Apache-2.0 Attribution, SPDX Headers & PR Hygiene**: Preserve `LICENSE`, `NOTICE`, and `CITATION.cff` (`Apache-2.0`, `Copyright 2026 Khai Trinh`) across the repo, npm packages (`stage-platform-pkgs.mjs`), and Docker images (`deploy/Dockerfile.*`). Every new `.go`, `.mjs`, or `.sh` source file MUST start with the 2-line SPDX copyright header (`Copyright 2026 Khai Trinh` + `SPDX-License-Identifier: Apache-2.0`, immediately below `#!` when a shebang is present), enforced by `.github/workflows/pr-check.yml` alongside Conventional Commit PR titles.
