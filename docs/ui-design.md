# Live View & Multi-Agent UI Design — agbr-kit

## 1. Architecture & Lifecycle (`internal/ui/`)

Live View is **client-hosted** by `agbr ui` or lazily via the `browser_live_view` MCP tool (`internal/ui/server.go` + embedded `assets/live.html`), never hosted by `agbr-gateway`:

- **Dedicated Least-Privilege Tunnel:** Dials its own `GET /v1/tunnel` connection (Mode B, `localPorts`, and local TLS overrides stripped) so screencast frames never contend with MCP tool calls.
- **Fixed Preferred Port & Shared Discovery (`registry.go`):** Live View defaults to loopback port **`127.0.0.1:9333`** (configurable via `AGBR_UI_PORT`, `--ui-port` on `mcp`, or `--port` on `ui`; `0`/`auto` for ephemeral) so browser `localStorage` preferences and bookmarks survive restarts, automatically falling back to an ephemeral port with a stderr warning if the preferred port is occupied (explicit `agbr ui --port <N>` binds strictly). Active servers write an owner-only (`0700`/`0600`) record under the OS user cache dir (`agbr/live-ui/<targetHash>.json`); concurrent MCP sessions targeting the same server reuse the running port & tunnel via loopback bearer-authenticated `POST /_internal/nonce` (with automatic failover if the owner exits).
- **MCP Idle Auto-Shutdown:** When launched lazily by `agbr mcp`, Live View closes its local port and secondary tunnel after **5 minutes** with no active sessions, streams, or `browser_live_view` calls (`AGBR_UI_IDLE_TIMEOUT`, `0`/`off` to disable; standalone `agbr ui` stays open until `Ctrl+C`), and reopens transparently on the next call.
- **Zero Idle Overhead, Active-Only Visibility & `clientId` Isolation:** No CDP screencast or inspector domain runs until a viewer attaches; hiding a tile, scrolling off-screen, or switching tabs detaches immediately. `GET /api/live/sessions` hides sessions whose agent is not actively using a browser (no live `BrowserContext` or zero open pages when idle/not resetting/not in Takeover; pass `?includeIdle=1` to include them). All `/api/live/*` routes enforce `X-AGBR-Client-Id` isolation (`takeover-wait/:id` is tunnel-only for MCP and not exposed on the local HTTP UI).

## 2. Localhost Security (`internal/ui/server.go`)

1. Binds strictly to `127.0.0.1:<port>` and issues a **single-use `?nonce=`** URL (5-minute TTL, `AGBR_UI_NONCE_TTL_SEC`). First valid hit redirects (`302`) to `/` and sets `agbr_ui` (`HttpOnly; SameSite=Strict`); nonce reuse redirects cleanly to `/` only when the caller already holds a valid `agbr_ui` cookie and returns `401` otherwise.
2. Every `/api/live/*` request (including `POST /api/live/close/:id` and Takeover-gated `POST /api/live/upload/:id` with a 50 MiB cap) enforces the `agbr_ui` cookie, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, exact `Origin` matching on `POST`/WebSocket (`403`), and `Sec-Fetch-Site: same-origin` on `GET` (`403`). Upstream gateway failures return structured `502` JSON with `Cache-Control: no-store`.
3. `GET /` injects a per-response CSP script nonce (`script-src 'nonce-<random>'`, no `unsafe-inline` scripts), and `live.html` uses DOM APIs exclusively.

## 3. Layout, Takeover & Telemetry (`internal/ui/assets/live.html`)

- **Exact Aspect Ratio & Lane Alignment:** Viewports render at exact remote aspect ratio (0 black bars, no stretching; passive viewing never resizes the remote viewport). Topbar aligns flush to `--sidebar-w`: `Brand logo → Sidebar toggle` stays inside the sidebar lane while `Focus / Grid / Layout` controls stay inside the stage lane.
- **Focus & Multi-Agent Grid (`Alt+1` / `Alt+2`):** Supports `Spotlight`, `2×2`, `3×3`, and real-AR `Auto` layouts with drag-to-promote/reorder (zero WebSocket reconnects) and per-tile **Hide** (`0%` CPU/bandwidth while listed as `Hidden` in the sidebar).
- **Auto Layout (default, video-call style):** 1 visible live browser fills the stage in Focus; 2+ switch to an equal `Auto` grid with every visible session pinned (existing order kept, newcomers appended), and the stage shrinks back as agents close browsers. It pauses during Takeover and re-applies on release. Quick manual actions (Focus/Grid buttons, `Alt+1`/`Alt+2`, Expand-to-Focus, sidebar pin) pause it for the open page only; an explicit non-`Auto` pick in the preset strip or layout popover turns it off across opens (`localStorage` `agbr-layout-auto`); picking `Auto` turns it back on.
- **Single-Row Takeover, 2-Way Copy/Paste & Vietnamese/CJK IME:**
  - Passive tiles show a compact bottom-left identity chip (`.tile-chip`) and icon-only floating dock (`.tile-dock`). The chip adds `idle Nm` (`.chip-idle`, from `lastActiveAt`) once no agent has acted for a minute, and the sidebar state reads `Held · idle Nm`. Sessions sharing a `sessionName` display a 4-character id suffix (`name · 1a2b`).
  - The screencast follows the tab the agent makes active: Code Mode `newTab`/`switchTab`/`closeTab`/`waitForPopup` call the open stream's `followPage(index)`, which re-attaches CDP and sends a fresh `ready`; it is skipped while the viewer holds Takeover.
  - During Takeover, tabs (with real page titles and `+`/`×` tab management) and status badge merge into one `.stage-header-row` (zero viewport jump), `.tile-dock` stays visible with the lit cursor button (`aria-pressed="true"`) toggling Release on re-click, and `.toast` centers clear of `.tile-dock`.
  - Studio controls include sidebar session termination (`×`), Takeover direct file upload & drag-and-drop into open file choosers, lossless CDP PNG capture, local `MediaRecorder` WebM recording, Fullscreen toggle, custom `W×H` viewport sizing, keyboard shortcuts modal (`?`, `Alt+T/I/H/B/F/S`), and Desktop Notification/tab title alerts whenever an agent is awaiting Takeover release (`takeoverWaitActive`).
  - Canvas pointer input preserves `clickCount` (`1..3`), button bitmasks, `setPointerCapture`, `touch-action: none`, and suppressed `contextmenu` during Takeover.
  - Hidden `<textarea id="ime-proxy">` forwards committed Vietnamese Telex/VNI and CJK IME text via CDP `Input.insertText` (with focus/blur status in the HUD), maps macOS `Cmd`/`Option` shortcuts to Linux Chromium `Ctrl` equivalents, and bridges **2-way Copy/Paste** (`clipboardPaste` with secure-context Chromium clipboard + plain-HTTP fallback, `clipboardCopy` for Copy/Cut via synchronous `ClipboardItem`, and post-click `clipboardSync` for in-page Copy buttons).
- **Resilient Connection Management:** Non-overlapping poll guard with `10 s` timeout, `yamux` tunnel `Ping()` dead-link recovery, WebSocket connect timeout, exponential backoff with jitter, and application-level `ping`/`pong` zombie watchdog.
- **VPS Telemetry Popover:** Topbar health pill opens live cgroup v2/v1 working-set RAM gauge + 72 s sparkline, `/dev/shm`, container CPU, worker/context capacity, pressure diagnostics, and 1-click **Drop HD**.

## 4. Adaptive Streaming Engine (`server/src/stream.mjs`)

| Tier | Max Resolution | Codec / Quality | Frame Rate | Frame Cap | In-Flight Window |
|---|---|---|---|---|---|
| **Grid Tile** (default) | `480×480` box | WebP `Q40` | `4 FPS` | `35 KB` | `1` |
| **Focus / List** (default) | follows the viewport, `1280×800`..`1920×1200` (`1920×1080` by default) | JPEG `Q68` | `20 FPS` | `140 KB` per `1280×800`, scaled by frame area (`~284 KB` at `1920×1080`, max `360 KB`) | `2..3` |
| **Per-Screen `HD`** (max 2) | `1920×1200` | JPEG `Q85` | `24 FPS` | `360 KB` | `2..3` |

- Uses `1-LATEST-ACK` pacing, `30 s` `minRttMs` window with `3 s` adaptation hysteresis, `96 KiB` WS high-water mark, zero-copy Base64 binary framing, length-first dedup, `150 ms` scroll-aware fallback screenshots, and a shared `OffscreenCanvas` render worker with rAF-coalesced pointer input.

## 5. On-Demand Inspector & Session Lifetime

- **Inspector Drawer (Collapsed by Default, Drag-Resizable):** Enables CDP `Runtime`/`Log` (**Console** with level filters & search), bounded **Network** buffers (masked auth/cookie headers, Response Headers, `128 KiB` click-on-demand bodies, **Copy as cURL**, **Export HAR**, type/search filters), pull-on-demand redacted **Storage & Session** (`context.cookies([pageUrl])` with per-item Reveal/Copy), and live **Timeline** (ring buffer of up to 200 agent & Takeover events) strictly while open and disables CDP inspector domains immediately on close.
- **Viewer Heartbeat & Takeover Lock:** Visible screens heartbeat every `25 s` extending TTL up to `VIEWER_PIN_MAX_MS` (`4h`, `5m` decay after close). Takeover Lock (`409 human_takeover_active`) interrupts in-flight `browser_execute` scripts immediately and records a redacted `TakeoverJournal` summary delivered to `browser_wait_for_release` (or the next `browser_execute`).
