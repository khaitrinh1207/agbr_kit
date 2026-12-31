<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.png">
  <img alt="agbr-kit: remote browser sandbox for AI agents" src="docs/assets/banner-dark.png" width="100%">
</picture>

<br>

**Give your AI coding agent its own browser, on your own server. Watch it work, and take over when it needs you.**

<p>
  <a href="https://github.com/khaitrinh1207/agbr_kit/actions/workflows/ci.yml"><img src="https://github.com/khaitrinh1207/agbr_kit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/khaitrinh1207/agbr_kit/releases"><img src="https://img.shields.io/github/v/release/khaitrinh1207/agbr_kit?color=2563eb" alt="Release"></a>
  <a href="https://www.npmjs.com/package/@agbr-kit/mcp"><img src="https://img.shields.io/npm/v/@agbr-kit/mcp?color=cb3837" alt="npm"></a>
  <a href="https://glama.ai/mcp/servers/khaitrinh1207/agbr_kit"><img src="https://glama.ai/mcp/servers/khaitrinh1207/agbr_kit/badges/score.svg" alt="agbr-kit MCP server"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-10b981" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#live-view">Live View</a> ·
  <a href="#code-mode">Code Mode</a> ·
  <a href="#security">Security</a> ·
  <a href="#running-the-server">Server</a> ·
  <a href="#documentation">Docs</a>
</p>

</div>

agbr-kit runs Chromium in Docker on a Linux server or on your own machine, and connects it to your agent over [MCP](https://modelcontextprotocol.io). It works with Claude Code, Claude Desktop, Cursor, Codex, Antigravity, Gemini CLI, GitHub Copilot CLI, Kiro, Cline, Pi, OpenCode, VS Code, Windsurf and Zed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-view-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-view-light.png">
  <img alt="Live View showing four agents, each working in its own browser" src="docs/assets/live-view-dark.png" width="100%">
</picture>

<p align="center"><i>Live View with four agents at work. The pages are demos.</i></p>

## Highlights

- **Off your laptop.** Chromium runs on the server. Your machine runs one small client.
- **Few tools, few tokens.** The agent sends a short script instead of one call per click. The tool list is 5.9 KB for 6 tools. The classic Playwright MCP tool set, also included, is 28 KB for 28 tools.
- **You can watch and step in.** Live View shows every browser. Take control for a login, a CAPTCHA or a 2FA code, then hand it back.
- **Many agents at once.** Each one gets its own cookies, storage, tabs and files.
- **Reaches your private sites.** Open `localhost` dev servers and company sites through your own machine. Nothing is reachable until you list it.
- **Isolated.** The browser container has no direct route to the internet or to cloud metadata. All traffic passes through a filtering proxy.
- **Yours.** Self-hosted and open source under Apache-2.0.

### When to use something else

If one agent needs a browser on your own machine and you do not need isolation, [Playwright MCP](https://github.com/microsoft/playwright-mcp) is simpler to set up. agbr-kit does not solve CAPTCHAs or hide that the browser is automated. It hands those pages to you.

## Quick start

You need:

- **For the browser:** a Linux server or a computer with Docker, with at least 3.5 GiB of RAM and 12 GiB of free disk. On Linux, setup can install Docker for you.
- **On your machine:** Node.js with `npx`, and SSH access to the server.

### 1. Start the server

Run this on the server, or on your own computer to try it locally:

```bash
curl -fsSL https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.sh | sh
agbr setup -a
```

If the installer prints an `export PATH=…` command, run it before `agbr setup`. When it installs to `~/.local/bin`, it also adds that folder to your bash or zsh startup file for new terminals. To leave your shell files alone, end the first command with `| AGBR_NO_MODIFY_PATH=1 sh`.

Setup picks memory limits, starts two containers, checks them, and prints the command to run on your machine. It also prints a **connect key**, the password for this server, for machines that cannot reach it over SSH. The key is shown only once. On a fresh 8 GiB host, setup leaves 1 GiB for the host. The browser keeps 512 MiB of its 7 GiB limit for growth, giving it a 6.5 GiB admission budget. On a 96 GiB host the budget is 93 GiB. Running `agbr setup -a` again keeps the saved browser limit. Use `--ram-mib` to change it. See [memory sizing and examples](docs/configuration.md#server-settings).

### 2. Connect your agent

Run this on your machine:

```bash
npx -y @agbr-kit/mcp init --ssh user@your-vps --write
```

It creates a connect key over SSH, so there is nothing to copy. When it finds several agents on your machine it asks which to set up, checks the connection, saves it to `~/.agbr/profiles.json`, and adds the MCP entry to each one. Restart the agent afterwards.

- **Name agents yourself:** `--client claude`, a list such as `--client codex,agy`, or `--client all` for every agent CLI found on your machine. Editors (`claude-desktop`, `vscode`, `windsurf`, `zed`, `antigravity`) are not detected, so name them. Names: `claude`, `claude-desktop`, `codex`, `agy` (Antigravity CLI), `antigravity`, `opencode`, `cursor`, `gemini`, `copilot`, `kiro`, `cline`, `pi` (0.99 or later), `vscode`, `windsurf`, `zed`.
- **This project only:** add `--scope workspace` to write the entry to the current directory, for example `.mcp.json`. The entry holds no key, so you can commit it. Each person who clones it runs `init` once.
- **SSH:** `ssh user@your-vps` must log in with a key, without a password prompt.
- **Docker on this machine:** use `--ssh local`. `init` then asks you to paste the connect key.
- **Revoked or expired key:** run `init --ssh user@your-vps` again with `--new-key`.

You can also ask your coding agent to run it, adding `--client` with its own name.

<details>
<summary>Edit the configuration by hand</summary>

Save the connect key to `~/.agbr/vps.key` (`chmod 600`). Most clients use this JSON:

```json
{
  "mcpServers": {
    "agbr-kit": {
      "command": "npx",
      "args": ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@your-vps", "--key-file", "~/.agbr/vps.key"]
    }
  }
}
```

Codex uses TOML in `~/.codex/config.toml`:

```toml
[mcp_servers.agbr-kit]
command = "npx"
args = ["-y", "-q", "@agbr-kit/mcp", "--ssh", "user@your-vps", "--key-file", "~/.agbr/vps.key"]
```

VS Code, Zed and OpenCode use a different layout. Run `npx -y @agbr-kit/mcp mcp-config --client <name> --ssh user@your-vps --key-file '~/.agbr/vps.key'` to print it. See [all file locations](docs/configuration.md#client-configuration-files).

</details>

### 3. Try it

Ask your agent:

> Use agbr-kit to open books.toscrape.com, find the three cheapest travel books, and show me the live view.

The agent replies with a Live View link. After you open it once, `http://localhost:9333` works as a bookmark while an agent is active.

If something fails, run the `doctor --profile <name>` command that `init` printed.

## Live View

Live View is a local web page served by the client on your machine. It shows only browsers that are in use, and it streams nothing while nobody is watching.

### Take control

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-view-takeover-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-view-takeover-light.png">
  <img alt="A person typing a verification code during Takeover while the other agents keep working" src="docs/assets/live-view-takeover-dark.png" width="100%">
</picture>

Press the cursor button on a browser to take over. That agent stops at once, and the others keep working. You can click, type in any language, copy and paste, switch tabs, go to an address and upload files. Press the button again to hand it back. The agent then gets a short summary of what you did, with sensitive values removed.

When a page asks for human verification, the agent is told so and can ask you to take over. It recognizes Cloudflare, reCAPTCHA, hCaptcha, Turnstile, Google and DuckDuckGo checks.

### Look inside a page

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/live-view-inspector-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/live-view-inspector-light.png">
  <img alt="One browser in Focus with its console messages below and the action journal on the right" src="docs/assets/live-view-inspector-dark.png" width="100%">
</picture>

| Where | What you can do |
|---|---|
| **Layout menu** (beside the title) | Auto fits every active browser, as in a video call. Or choose Focus, Spotlight, 2×2 or 3×3, pin or restore browsers, and reset their order. Drag a title bar to swap two browsers |
| **Console** | Read console messages and network requests, copy a request as cURL, export a HAR file, and inspect cookies and storage |
| **Journal** | Read what the agent did, step by step or field by field, and what you did during Takeover |
| **`…` or right-click on a browser** | Take control, open its Journal, copy the URL, HD quality, PNG capture, hide; under More: full screen, WebM recording, network and storage, end the session |
| **`…` at the top** | Zoom, screen size, Takeover alerts, shortcuts and stream details |
| **Sidebar** | Search and rename sessions, see which model each agent declared, check server memory and CPU, switch between Framed and Compact, and change the theme |

Shortcuts: `Alt+1` Focus, `Alt+2` Grid, `Alt+T` take control, `Alt+I` console, `?` all shortcuts.

The Journal shows everyone the steps, but typed values only to you, the owner of the session: choose **Show values** and run `agbr journal approve <code>` on the machine where `agbr mcp` runs. Passwords and other secrets are never kept. Sessions over Direct HTTP are view-only. See [the journals](docs/action-journal.md).

## Code Mode

By default the agent writes a short script and gets back only the result:

```js
await browser.goto("https://books.toscrape.com/");
await browser.openLink("Travel");
return browser.eval(() => [...document.querySelectorAll(".product_pod")].slice(0, 3).map((book) => ({
  title: book.querySelector("h3 a").title,
  price: book.querySelector(".price_color").textContent,
})));
```

```json
[
  { "title": "It's Only the Himalayas", "price": "£45.17" },
  { "title": "Full Moon over Noah’s Ark: An Odyssey to Mount Ararat and Beyond", "price": "£49.43" },
  { "title": "See America: A Celebration of Our National Parks & Treasured Sites", "price": "£48.87" }
]
```

Scripts run in a [QuickJS](https://github.com/quickjs-ng/quickjs) sandbox on the server, with limits on memory, CPU time and the number of browser operations.

| Tool | Purpose |
|---|---|
| `browser_execute` | Run a script against the browser |
| `browser_docs` | Look up the script API by topic |
| `browser_file_upload` | Send a file to the page with its original basename, even when two files share a name |
| `browser_live_view` | Get the Live View link |
| `browser_wait_for_release` | Wait until you hand control back |
| `browser_close_context` | Close one agent's browser |

What a script can do:

| Area | Methods |
|---|---|
| **Find and read** | `find`, `read`, `links`, `openLink`, `snapshot`, `text`, `html`, `eval` |
| **Act** | `click`, `fill`, `type`, `select`, `check`, `press`, `scroll`, `dragAndDrop`, `steps` |
| **Wait** | `waitFor`, `waitForText`, `waitForURL`, `waitForResponse`, `waitForPopup`, `waitForDownload` |
| **Tabs and dialogs** | `tabs`, `newTab`, `switchTab`, `closeTab`, `handleDialog` |
| **Debug** | `console`, `network`, `websockets`, `metrics`, `startTracing` |
| **Change the network** | `mockRoute`, `abortRoute`, `modifyRoute`, `setOffline`, `setExtraHTTPHeaders` |
| **Session and device** | `cookies`, `storageState`, `resetContext`, `setViewport`, `emulateMedia`, `setGeolocation`, `grantPermissions` |
| **Files** | `screenshot`, `pdf`, `downloads`, `previewFile`, `exportFile`, `saveResponseBody` |

It also helps agents avoid common mistakes:

- For forms built with web components, `browser.text("body", { pierce: true })` includes visible text inside open shadow roots.
- `browser.screenshot()` reports unknown options such as `scale`. Use `target` to capture a region, or save the screenshot and call `previewFile` for a smaller copy.
- If two contexts claim the same session name, the error first explains how to return to the original browser.

- `steps` runs a sequence and checks the result of each step. It stops at the first one that cannot be confirmed.
- If a script fails after it clicked or typed, the error lists the actions that already ran, so the agent does not submit twice.
- If a target matches several elements, the call fails and lists them instead of guessing.
- If a read returns nothing new, the response says so, and the agent can stop repeating itself.
- `previewFile` shows a page of a PDF, Word or Excel download without copying the file to your machine.

To use the separate Playwright MCP tools instead, add `--mode classic`. The full guide for agents is [skills/agbr-kit-mcp](skills/agbr-kit-mcp/SKILL.md).

## Private sites and localhost

The remote browser cannot reach your machine or your network by default. Choose what to open:

```bash
# Your dev servers. Add these to the client's args.
--local-ports 3000,5173

# Company sites that your machine reaches over VPN. Run this in your project.
npx -y @agbr-kit/mcp vpn add "*.internal.example"
```

This traffic goes through the client on your machine, so the server needs no VPN access. See [private sites and local ports](docs/configuration.md#private-sites-and-local-ports).

## Several agents

Separate agents, such as two editor windows, get separate browsers automatically. Subagents that share one connection pass a different `context` name with each call:

```json
{ "context": "worker-1", "code": "return browser.title()" }
```

Every context has its own cookies, tabs, files and Live View tile. Before opening a browser session, the server checks whether it has enough memory for that session and the work already starting. A request that would exceed the [memory budget](docs/configuration.md) returns `memory_limit_reached` immediately. Close unused tabs or contexts and check the page state before retrying an action.

## How it works

```mermaid
flowchart LR
  subgraph local["Your machine"]
    agent["AI agent"] -->|MCP| client["agbr-kit client"]
    client --> live["Live View"]
    client -.->|only what you list| private["localhost and VPN sites"]
  end
  subgraph server["Your server"]
    gateway["Gateway and proxy"] --> chromium["Chromium container<br/>no direct internet"]
    chromium -->|all traffic| gateway
  end
  client <-->|SSH or WSS| gateway
  gateway --> web["Public web"]
```

The gateway checks the connect key, carries MCP calls and the live stream, and is the browser's only way out. For private sites it sends the request back through your client. Read more in [Architecture](docs/architecture.md).

When the connection drops, the client reconnects on its own and the agent continues in the same signed-in browser. The server keeps the browser open for [30 seconds](docs/configuration.md#when-the-connection-drops) by default.

You can also connect [over WSS without SSH](docs/configuration.md#connecting-without-ssh), or [over plain MCP HTTP](docs/configuration.md#direct-http) without the npm package. Plain HTTP does not support Live View or private sites.

## Security

- **Network.** Chromium sits on an internal Docker network. Its proxy blocks private, loopback and cloud metadata addresses, and allows only ports 80 and 443 by default.
- **Container.** The browser runs as a non-root user with all Linux capabilities dropped, a seccomp profile, and Chromium's own sandbox turned on.
- **Access.** The gateway listens on loopback only. Keys are stored as hashes, can expire, and stop working within 2 seconds when revoked.
- **Uploads.** An agent can send files only from the folder you allow. Your home folder, `.env` files, private keys and similar secrets are refused.
- **Project files.** A committed `.agbr.json` cannot open ports or widen your own rules.

> [!IMPORTANT]
> One server is one trust boundary. Agents that share a server are separated from each other, but do not share a server between people who do not trust each other.

Report a vulnerability through [SECURITY.md](SECURITY.md).

## Running the server

```bash
agbr status                  # containers and health
agbr logs -f                 # follow the logs
agbr restart                 # apply changed settings
agbr upgrade --version <tag> # update, and roll back if the health check fails
agbr backup                  # save settings and keys (restore with: agbr restore <file>)
agbr support-bundle          # collect diagnostics without secrets
agbr destroy                 # remove the containers

agbr keys create --label ci --expires 90d
agbr keys rotate <kid> --grace 24h
agbr keys revoke <kid>
```

A normal install needs no `sudo` for any of these. See [server settings](docs/configuration.md#server-settings) and the [deployment examples](deploy/examples/) for systemd, Caddy, Nginx, cloud-init and Helm.

On Windows, install the client command line with PowerShell. The `npx` client works without it.

```powershell
irm https://raw.githubusercontent.com/khaitrinh1207/agbr_kit/main/scripts/install.ps1 | iex
```

## Documentation

| Guide | For |
|---|---|
| [Configuration](docs/configuration.md) | All client and server settings, and troubleshooting |
| [Architecture](docs/architecture.md) | How the parts fit together, and the security design |
| [Live View design](docs/ui-design.md) | Streaming, layouts and local access rules |
| [Agent skill: browser control](skills/agbr-kit-mcp/SKILL.md) | Teaching an agent to use the browser well |
| [Agent skill: setup](skills/agbr-kit-setup/SKILL.md) | Teaching an agent to install and operate the server |

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the local setup and the test suites. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[Apache-2.0](LICENSE), Copyright 2026 Khai Trinh. Keep [LICENSE](LICENSE) and [NOTICE](NOTICE) when you redistribute, and mark your changes. To cite the project, use [CITATION.cff](CITATION.cff).
