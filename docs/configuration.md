# Configuration reference

Everything here is optional. Start with the [Quick start](../README.md#quick-start).

- [Client configuration files](#client-configuration-files)
- [Client settings](#client-settings)
- [Private sites and local ports](#private-sites-and-local-ports)
- [Connecting without SSH](#connecting-without-ssh)
- [Direct HTTP](#direct-http)
- [Server settings](#server-settings)
- [Connect keys](#connect-keys)
- [Moving a root install to your user](#moving-a-root-install-to-your-user)
- [Building the browser image](#building-the-browser-image)
- [Troubleshooting](#troubleshooting)

## Client configuration files

`mcp-config` prints the entry for a client. Add `--write` to merge it into the client's file, or `--config-path` to choose another file.

```bash
npx -y @agbr-kit/mcp mcp-config --client cursor --ssh user@your-vps --key-file '~/.agbr/vps.key' --write
```

| Client | `--client` | Default file | `init --scope workspace` file |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude.json` (in `CLAUDE_CONFIG_DIR` when set) | `.mcp.json` |
| Claude Desktop | `claude-desktop` | `claude_desktop_config.json` in the Claude Desktop folder | — |
| Cursor | `cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| Codex | `codex` | `~/.codex/config.toml` (in `CODEX_HOME` when set) | `.codex/config.toml` (trusted projects only) |
| Gemini CLI | `gemini` | `~/.gemini/settings.json` | `.gemini/settings.json` |
| GitHub Copilot CLI | `copilot` | `~/.copilot/mcp-config.json` (in `COPILOT_HOME` when set) | `.mcp.json` |
| Kiro | `kiro` | `~/.kiro/settings/mcp.json` | `.kiro/settings/mcp.json` |
| Cline | `cline` | `~/.cline/data/settings/cline_mcp_settings.json` | — |
| Pi 0.99 or later | `pi` | `~/.pi/agent/mcp.json` (in `PI_CODING_AGENT_DIR` when set) | `.pi/mcp.json` (trusted projects only) |
| Antigravity CLI | `agy` | `~/.gemini/config/mcp_config.json` | `.agents/mcp_config.json` |
| Antigravity | `antigravity` | `~/.gemini/config/mcp_config.json` | `.agents/mcp_config.json` |
| VS Code | `vscode` | `.vscode/mcp.json` | `.vscode/mcp.json` |
| Windsurf | `windsurf` | `~/.codeium/windsurf/mcp_config.json` | — |
| Zed | `zed` | `~/.config/zed/settings.json` | — |
| OpenCode | `opencode` | `~/.config/opencode/opencode.json` (in `XDG_CONFIG_HOME` when set) | `opencode.json` |

On Windows, add `--os windows` to `mcp-config`. `init` uses the system it runs on.

OpenCode 2.x keeps servers under `mcp.servers`, 1.x under `mcp`; the installed version decides.

`agbr init` writes the same files from a saved profile, gets its own connect key over SSH, and takes a list of agents or `--client all`. See the [quick start](../README.md#2-connect-your-agent).

- `init` saves the profile only after the connection check passes. `--skip-check` saves it without checking.
- Running `init` again for the same server reuses the saved key. After that key is revoked or expires, add `--new-key`.
- When a profile moves to another server (target, URL, port or transport), its VPN rules, allowed ports, local ports and local TLS settings are not carried over.
- Without `--client`, `init --write` asks which agents to set up at a terminal. Without a terminal it sets up `claude`.
- With `--profiles-file`, user-level entries name that file. Project files never do, so set `AGBR_PROFILES_FILE` for the agent.
- With `--scope workspace`, a project file that a symlink leads outside the project is not written.

## Client settings

Set these as flags, environment variables, or lines in a file passed with `--env-file`. The order of precedence is: flags, process environment, `--env-file`, `.agbr.json` and saved profiles, defaults.

Only `AGBR_*` lines are read from an env file. Other variables in it are ignored and never passed to child processes.

```dotenv
AGBR_SSH=user@your-vps
AGBR_KEY_FILE=~/.agbr/vps.key
AGBR_LOCAL_PORTS=3000,5173
AGBR_VPN_DOMAINS=staging.internal.example,*.internal.example
```

### Connection

| Variable | Flag | Default | Purpose |
|---|---|---|---|
| `AGBR_SSH` | `--ssh` | | SSH alias or `user@host`. Use `local` for Docker on the same machine |
| `AGBR_URL` | `--url` | | Tunnel address such as `wss://browser.example.com/v1/tunnel-ws` |
| `AGBR_PORT` | `--port` (`--gateway-port` on `ui`) | `9300` | Gateway port on the server |
| `AGBR_KEY_FILE` | `--key-file` | | File that holds the connect key |
| `AGBR_KEY` | none | | The connect key itself. There is no flag, so it never appears in a process list |
| `AGBR_TLS_CA` | `--tls-ca` | OS trust store | CA bundle for `--url` |
| `AGBR_TLS_CLIENT_CERT` | `--tls-client-cert` | | Client certificate for mTLS |
| `AGBR_TLS_CLIENT_KEY` | `--tls-client-key` | | Client private key for mTLS |
| `AGBR_SSH_OPTS` | `--ssh-opt` (repeatable) | | OpenSSH options, for example `ProxyJump=bastion` |
| `AGBR_SSH_BIN` | | `ssh` | Path to the OpenSSH program |
| `AGBR_PROFILES_FILE` | `--profiles-file` | `~/.agbr/profiles.json` | Saved profiles, used with `--profile` |
| `AGBR_BIN` | | bundled binary | Binary that `npx @agbr-kit/mcp` runs |

### Browser and tools

| Variable | Flag | Default | Purpose |
|---|---|---|---|
| `AGBR_MODE` | `--mode` | `code` | `code`, or `classic` for the separate Playwright MCP tools |
| `AGBR_SESSION_NAME` | `--session-name` | | Session name shown in Live View |
| `AGBR_MAX_CONTEXTS` | `--max-contexts` | `16` | Named contexts per client process, 1 to 128 |
| `AGBR_TIMEZONE` | `--timezone` | server setting | Browser time zone, for example `Asia/Ho_Chi_Minh` |
| `AGBR_LOCALE` | `--locale` | server setting | Browser language, for example `vi-VN` |
| `AGBR_UPLOAD_DIR` | `--upload-dir` | working directory | The only folder files can be uploaded from |
| `AGBR_DOWNLOAD_DIR` | `--download-dir` | OS cache directory | Where downloads are saved |

### Private sites

| Variable | Flag | Default | Purpose |
|---|---|---|---|
| `AGBR_LOCAL_PORTS` | `--local-ports` | none | Local ports the remote browser may open |
| `AGBR_VPN_DOMAINS` | | none | Private domains reached through your machine |
| `AGBR_VPN_CIDRS` | | none | Private address ranges reached through your machine |
| `AGBR_ALLOW_PORTS` | | `80,443` | Ports allowed for those private targets |
| `AGBR_LOCAL_CA` | `--local-ca` | OS trust store | CA bundles for local HTTPS servers |
| `AGBR_LOCAL_TLS_SPKI` | `--local-tls-spki` | | Certificate pins for local HTTPS servers |
| `AGBR_LOCAL_TLS_INSECURE_PORTS` | `--local-tls-insecure-ports` | none | Local ports whose certificate is not checked |

### Live View

| Variable | Flag | Default | Purpose |
|---|---|---|---|
| `AGBR_UI_PORT` | `--ui-port` (`--port` on `ui`) | `9333` | Local port. `0` picks a free one. A busy port also falls back to a free one |
| `AGBR_UI_IDLE_TIMEOUT` | | `5m` | Closes a Live View started by an MCP client when no browser is active. `off` disables it |
| `AGBR_UI_NONCE_TTL_SEC` | | `1800` | Lifetime of the single-use pairing link, 10 to 3,600 seconds |
| `AGBR_UI_REGISTRY_DIR` | | OS cache directory | Private folder that lets sessions share one Live View |
| | `--no-live-view` | | Do not start Live View |

## Private sites and local ports

Rules for a project can live in `.agbr.json`. Running clients pick up changes within 2 seconds.

```bash
npx -y @agbr-kit/mcp vpn add "*.internal.example"
npx -y @agbr-kit/mcp vpn add 10.20.0.0/16
npx -y @agbr-kit/mcp vpn test https://app.internal.example/
```

A committed `.agbr.json` cannot weaken your own settings. It can narrow local ports, but it cannot add ports, use a wildcard such as `*.com`, or change how local certificates are checked.

Local HTTPS servers work too. The gateway creates a temporary certificate authority that is valid only for loopback addresses and only for the ports you listed. Traffic to public and company sites is never decrypted.

For SSH with a hardware key, reuse one connection so you touch the key once:

```sshconfig
Host your-vps
  ControlMaster auto
  ControlPath ~/.ssh/cm-%r@%h:%p
  ControlPersist 10m
```

## Connecting without SSH

Put Caddy or Nginx in front of the gateway and use `--url wss://browser.example.com/v1/tunnel-ws`. All features keep working. See the [Caddy](../deploy/examples/caddy/) and [Nginx](../deploy/examples/nginx/) examples, and set `GATEWAY_ALLOWED_HOSTS` on the server.

## When the connection drops

The client reconnects on its own, over SSH and over WSS. The server keeps the agent's browsers open for 30 seconds so it can pick them up again. Those browsers keep using memory for that time. Change it with `TUNNEL_RESUME_GRACE_MS` on the server; `0` closes them at once. This needs a client and a server newer than v1.5.0; with an older one the agent gets a new browser after a drop, as before.

## Direct HTTP

Clients that speak MCP over HTTP can connect without the npm package:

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

This path exposes the four server tools: `browser_execute`, `browser_docs`, `browser_file_upload` and `browser_wait_for_release`. Local ports, private sites, `context`, Live View and automatic downloads need the npm package. Files go through `POST /sessions/:id/files` and `GET /sessions/:id/files/:fileId`.

Set `GATEWAY_ALLOWED_HOSTS` and `GATEWAY_ALLOWED_ORIGINS` on the server.

## Server settings

Settings live in `.env` in the state directory: `~/.agbr/server` for a normal user, `/var/lib/agbr` for root. Change one with `agbr config set MAX_SESSIONS 4`, then run `agbr restart`.

| Setting | Default | Purpose |
|---|---|---|
| `BROWSER_MEM_LIMIT`, `BROWSER_SHM_SIZE` | set by `agbr setup` | Memory for the browser container |
| `WARM_WORKERS`, `MAX_WORKERS`, `TARGET_SESSIONS_PER_WORKER` | set by `agbr setup` | Size of the Chromium pool |
| `MAX_SESSIONS` | `0` (no fixed limit) | Session limit |
| `MAX_PAGES_PER_SESSION` | `8` | Tabs per session |
| `SESSION_TTL_MS` | `1800000` (30 min) | Closes idle sessions |
| `RUN_CODE_TIMEOUT_MS` | `60000` | Longest script run |
| `TAKEOVER_IDLE_MS` | `300000` (5 min) | Releases an idle Takeover |
| `MAX_QUEUE`, `QUEUE_TIMEOUT_MS` | `16`, `30000` | Queue length and wait time in ms when the session limit is reached. Memory refusals bypass the queue. |
| `MEMORY_ADMISSION_PCT` | `auto` | Auto reserves 256 MiB to 1 GiB inside the browser container. Admission includes outstanding reservations and the next request. A numeric setting overrides auto, capped at 90% for containers up to 40 GiB and 100% above that. |
| `SHM_ADMISSION_PCT` | `80` | Stops admitting sessions at this shared memory usage percentage |
| `DEFAULT_TIMEZONE`, `DEFAULT_LOCALE` | | Browser defaults |
| `DIRECT_ALLOW_PORTS` | `80,443` | Public ports the browser may reach |
| `DIRECT_ALLOW_DOMAINS`, `DIRECT_DENY_DOMAINS` | | Limits public sites |
| `EGRESS_PROXY_URL` | | Upstream HTTP or SOCKS5 proxy |
| `GATEWAY_ALLOWED_HOSTS`, `GATEWAY_ALLOWED_ORIGINS` | loopback only | Names accepted behind a reverse proxy |
| `GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY`, `GATEWAY_TLS_CLIENT_CA` | | TLS and mTLS in the gateway |
| `GATEWAY_AUTH_MAX_FAILS_PER_MIN` | `30` | Limits failed logins per address |
| `GATEWAY_AUDIT_LOG` | `true` | JSON audit log |
| `TUNNEL_RESUME_GRACE_MS` | `30000` | How long browsers stay open while a dropped connection reconnects |

The [setup guide](../skills/agbr-kit-setup/SKILL.md) covers the rest. Prometheus metrics are at `http://127.0.0.1:9300/metrics` on the server.

`agbr setup` uses detected RAM. The host reserve covers the OS and other services. The browser reserve leaves room for running pages to grow. On a shared host, choose a lower browser limit with `--ram-mib` if other services need more space.

| Detected host RAM | Host reserve | Browser limit | Browser reserve | Admission budget |
|---|---|---|---|---|
| 3,945 MiB | 1 GiB | 2,921 MiB | 256 MiB | 2,665 MiB |
| 4 GiB | 1 GiB | 3 GiB | 256 MiB | 2.75 GiB |
| 8 GiB | 1 GiB | 7 GiB | 512 MiB | 6.5 GiB |
| 16 GiB | 1.5 GiB | 14.5 GiB | 512 MiB | 14 GiB |
| 32 GiB | 2 GiB | 30 GiB | 1 GiB | 29 GiB |
| 64 GiB | 2 GiB | 62 GiB | 1 GiB | 61 GiB |
| 96 GiB | 2 GiB | 94 GiB | 1 GiB | 93 GiB |
| 256 GiB | 2 GiB | 254 GiB | 1 GiB | 253 GiB |

On a repeat run, `agbr setup -a` keeps the saved `BROWSER_MEM_LIMIT`, even when a previous installation calculated it automatically. Pass `--ram-mib` to replace it. Use an unquoted integer size that converts to whole MiB, such as `4096m` or `4g`. If the saved value cannot be read in that format or no longer fits the host, setup stops before rewriting the configuration.

Admission uses the actual container limit, including a manually selected limit. For example, setting `MEMORY_ADMISSION_PCT=80` on a 94 GiB container keeps the budget at 75.2 GiB. The health endpoint rounds the automatic threshold down to a whole percent for display. Admission uses the exact byte budget. A sudden rise can cause an earlier refusal. See [memory sizing](architecture.md#server-setup-and-client-registration) for sizes between tiers.

An optional [action journal](action-journal.md) keeps the names, times and outcomes of actions on the server. It is off by default.

## Connect keys

```bash
agbr keys create --label ci --expires 90d --max-tunnels 2
agbr keys list
agbr keys rotate <kid> --grace 24h
agbr keys revoke <kid>
```

Changes apply within 2 seconds without a restart. A revoked key drops its open connections. `keys create` can also refuse features for a key: `--no-direct-http`, `--no-local-ports`, `--no-mode-b` (private sites), `--allowed-modes` and `--max-direct-sessions`.

## Moving a root install to your user

An older install under `/var/lib/agbr` can move to `~/.agbr/server` with its keys. Clients need no change.

```bash
sudo agbr stop --state-dir /var/lib/agbr
mkdir -p ~/.agbr/server/keys && chmod 700 ~/.agbr/server/keys
sudo cp /var/lib/agbr/keys/keys.json ~/.agbr/server/keys/keys.json
sudo chown "$(id -u):$(id -g)" ~/.agbr/server/keys/keys.json
chmod 600 ~/.agbr/server/keys/keys.json
agbr setup -a
```

## Building the browser image

```bash
docker build --target runtime -f deploy/Dockerfile.browser -t agbr-browser:runtime .
```

`runtime` is the server image. The default `test` target adds the headless shell used by tests and benchmarks.

## Troubleshooting

Start with `npx -y @agbr-kit/mcp doctor --ssh user@your-vps`. It checks SSH, the key and the server.

| Message | What to do |
|---|---|
| `ssh_host_key_unknown` | Run `ssh user@your-vps true` once and accept the host key |
| `ssh_passphrase_locked` | Unlock the key with `ssh-add` |
| `ssh_auth_denied` | Follow the advice in the message and fix the SSH key or `~/.ssh/config`. No restart needed: a later call connects again, at most every 15 seconds |
| `key_missing`, `key_invalid`, `key_revoked` | Check the key file, then `agbr keys list` on the server |
| `tunnel_closed` | The client retries after 1, 2, 4 and 8 seconds and says whether the browser was kept. If it gives up, check SSH and `agbr status` |
| `ssrf_ip_blocked`, `vpn_not_allowlisted` | Add the port to `--local-ports` or the site with `vpn add` |
| `human_takeover_active` | A person has control in Live View. The agent can wait with `browser_wait_for_release` |
| `Docker daemon socket permission denied` | Add your user to the `docker` group, or use [rootless Docker](https://docs.docker.com/engine/security/rootless/) |
| `found existing agbr-kit stack at /var/lib/agbr` | Keep using it with `sudo` and `--state-dir`, or [move it](#moving-a-root-install-to-your-user) |
