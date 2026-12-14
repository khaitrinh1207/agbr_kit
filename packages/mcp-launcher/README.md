# `@agbr-kit/mcp`

Zero-install `npx` MCP launcher for [agbr-kit](https://github.com/khaitrinh1207/agbr_kit) — a self-hosted remote Chromium browser sandbox for AI coding agents (**Claude Code**, **Claude Desktop**, **Cursor**, **Antigravity**, **Codex**, **VS Code**, **Windsurf**, **Zed**, **OpenCode**). Supports `darwin/{arm64,x64}`, `linux/{x64,arm64}`, and `win32/{x64,arm64}`.

## Quick Start

1. Save your server connect key locally with strict permissions (`chmod 600 ~/.agbr/vps.key`). Never inline raw keys in shared config files.
2. Add one standard MCP JSON block to your AI client (no local `agbr init` required):

```json
{
  "mcpServers": {
    "agbr-kit": {
      "command": "npx",
      "args": ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@vps-host"],
      "env": {
        "AGBR_KEY_FILE": "~/.agbr/vps.key",
        "NPM_CONFIG_UPDATE_NOTIFIER": "false",
        "NPM_CONFIG_LOGLEVEL": "error"
      }
    }
  }
}
```

## Common Options

- **Load settings from a shared `.env` file (`--env-file`):** pass `--env-file /path/to/.env` (repeatable) so `AGBR_*` variables stay out of MCP JSON configs (unrelated secrets in the `.env` file are ignored, and `.agbr.json` beside the `.env` file is auto-discovered). Common variables: `AGBR_SSH`, `AGBR_URL`, `AGBR_TLS_CA`, `AGBR_TLS_CLIENT_CERT`, `AGBR_TLS_CLIENT_KEY`, `AGBR_PORT`, `AGBR_KEY` / `AGBR_KEY_FILE`, `AGBR_VPN_DOMAINS`, `AGBR_VPN_CIDRS`, `AGBR_LOCAL_PORTS`, `AGBR_DOWNLOAD_DIR`, `AGBR_UPLOAD_DIR`, `AGBR_TIMEZONE`, `AGBR_LOCALE`, `AGBR_UI_PORT` (default `9333`), and `AGBR_UI_IDLE_TIMEOUT` (default `5m`).
- **HTTPS/WSS Tunnel without SSH:** pass `--url wss://browser.example.com/v1/tunnel-ws` (or `AGBR_URL`) with optional mTLS (`--tls-ca`, `--tls-client-cert`, `--tls-client-key`).
- **Local Docker without SSH:** pass `--ssh local` (or `AGBR_SSH=local`) to connect directly to `127.0.0.1:9300`.
- **Forward local frontend dev servers (HTTP/HTTPS/WSS):** pass `--local-ports 3000,5173` (or `AGBR_LOCAL_PORTS=3000,5173`).
- **Classic Playwright MCP toolset:** pass `--mode classic` (or `AGBR_MODE=classic`; defaults to compact QuickJS-NG **Code Mode**).
- **Live View & Human Takeover:** call the `browser_live_view` MCP tool from chat to watch or take control of the remote browser (CAPTCHA, 2FA, IME input) without opening a terminal (defaults to fixed loopback port `127.0.0.1:9333` with ephemeral fallback if busy).

## Documentation & Source

- Repository & server setup: https://github.com/khaitrinh1207/agbr_kit
- Issues: https://github.com/khaitrinh1207/agbr_kit/issues

## License & Attribution

Licensed under the [Apache License 2.0](https://github.com/khaitrinh1207/agbr_kit/blob/main/LICENSE) — Copyright 2026 Khai Trinh. Redistributions and derivative works must retain `LICENSE` and `NOTICE` with attribution to the original repository.
