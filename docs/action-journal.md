# Action journals

agbr-kit keeps two separate journals:

- The **Live View Journal**, on by default and held in session RAM, is what the Journal panel shows.
- The **local action journal**, opt-in and stored in SQLite, keeps dispatch metadata only and has no UI.

## Live View Journal

Each action of an agent (Code Mode and Classic tools) and each Takeover transition is listed with its time, tab, menu path, field name and outcome (`running`, `done`, `error`, `unknown`). The panel has three views: **Actions** (oldest first, with consecutive fields of one form grouped), **Fields** (one row per field with its history) and **Technical** (the existing timeline). `unknown` means the page may or may not have received the input: check the page before repeating it.

Entries live only in the memory of `agbr-browser`: 2 MiB per session, 32 MiB for all sessions, 64 KiB per value. The oldest are dropped first and the panel says that part of the history is gone. Closing the session deletes them. Nothing is written to disk, to logs or to browser storage.

### Who sees typed values

Everyone who can open Live View sees the actions and safe field names; values stay hidden. Only the verified session owner sees values. The connect key, the Live View cookie and the session ID are **not** proof of ownership, because other people can hold them. A value that looks sensitive (password, token, card number and the like), or whose field cannot be identified, is not kept for anyone. A value appears only after its action has finished and the field has been checked again; while the action runs, or if the field was replaced or removed meanwhile, only the field name is shown. When a page repeats a typed value in a label or an address, viewers see it masked.

To prove ownership:

1. In the Journal panel, choose **Show values**. It displays a code.
2. In a terminal on the machine whose `agbr mcp` started the session, run `agbr journal approve <code>` and answer `y`.

The code expires after 2 minutes. An approval is bound to that Live View connection, lasts while it is used (30 minutes without a read ends it) and ends with the session or the connection. **Hide values** revokes it at once. Sessions opened over Direct HTTP `/mcp` have no `agbr mcp` process, so they are view-only: values are never shown.

### Agent model

The sidebar and the tab strip show the model that acted on each tab. It is only what the agent declares: pass the exact ID as `model_id` on `browser_execute` (or `_meta["agbr-kit/model-id"]` on any tool call), using 1–128 characters from `A-Z a-z 0-9 . _ : / @ + -`. Without it the tab shows `Unknown model`. agbr-kit never guesses it.

## Local action journal (opt-in)

The existing in-memory Live View timeline is unchanged. Enable this optional, private local journal to retain **typed Code Mode dispatch metadata** and observed takeover acquisitions/releases. No new HTTP, MCP or WebSocket read endpoint or UI is enabled; the internal live-session read API first checks existing owner authorization. A closed session cannot be read through that API. Session/log-in state, credential persistence, replay and sharing with another principal are not implemented here.

Only action name (SDK allowlist, unknown names become `other`), event sequence/time, absolute expiry, and outcome are exposed. Storage uses scoped SHA-256 digests of owner/session IDs and random event IDs. No raw action arguments, commands, URLs, DOM, cookies, screenshots, uploads, errors/results, titles or credentials are written. This is not encryption at rest. Keep the storage private; local administrators and backups can still access the database. Records are not a tamper-proof or guaranteed audit trail.

Outcomes are `attempted` when SDK dispatch starts, `returned` when dispatch returned, `error` when it returned an error, `unknown` on interruption/deadline before a known reply, and `observed` for takeover transitions. These describe the SDK call, **not whether a website action succeeded**. An unresolved or `attempted` operation requires fresh inspection before any retry. Browser actions and SQLite transactions cannot be atomic together.

### Enable / disable and storage

Default off: no journal path is resolved, opened, created, read or swept. The optional Compose overlay below is a deliberate operator choice. Node 22.13+ (also Node 23.4+ or later major releases) and the built-in `node:sqlite` module must be available when enabled. Enable only with a dedicated local directory on reliable storage, owned by the browser process with mode 0700 and a database mode 0600; startup fails on incompatible versions, unversioned existing DBs or unsafe permissions. Do not put this directory in the shared IPC/files mount.

On Docker/Linux, the browser container runs as UID 1002:GID 10000. An administrator can precreate a private host directory, assign that owner and permissions, and set `AGBR_ACTION_JOURNAL_HOST_DIR` to its absolute path. Then use the explicit Compose override together with the same deployment configuration:
```sh
docker compose -f docker-compose.yml -f deploy/compose.action-journal.yml up -d
```
For native Linux service setup, set `AGBR_ACTION_JOURNAL=1` and `AGBR_ACTION_JOURNAL_DIR=/absolute/private/path`; create/own the directory for the process. Neither path or override is used by default. This overlay was tested for syntax, not deployed to a real Docker host here.

Retention: default TTL 86,400,000 ms (24h), max 30d; default 500 records per owner/session, total 10,000, each configurable to 100,000. Set `AGBR_ACTION_JOURNAL_TTL_MS`, `AGBR_ACTION_JOURNAL_PER_SESSION`, `AGBR_ACTION_JOURNAL_GLOBAL`. New records store their absolute expiration. Opening an existing database applies stricter TTL and quota globally before any read; increasing limits never extends expired/previously stored expiry. Worker sweeps on an interval and before reads/writes. Disable by removing the override / setting the journal off; OFF **does not delete or sweep previously recorded data**. Administrators must separately archive or remove the private DB when the service is stopped, according to policy. Unversioned prototype DBs are refused rather than silently interpreting their old retention. Logical deletion doesn't prove physical erasure, including storage snapshots/backups.

### Disk budget and idle cleanup

`AGBR_ACTION_JOURNAL_MAX_MIB` controls a dedicated journal footprint budget (default 32 MiB, 1–512). The worker uses SQLite's actual page size and verifies an effective main DB page limit of about one third of the selected budget. The remaining space is conservative headroom for rollback journal pages/headers and file allocation overhead. It measures allocated/logical bytes of the DB, rollback journal, WAL and SHM after transactions and idle maintenance; the ordinary configured mode is rollback DELETE, not WAL. Internally `stats().storage` reports byte/page limits, sampled footprint, pressure, oldest-record evictions and pages reclaimed; record counts are sampled on startup, internal reads and idle maintenance. The cap can evict older metadata before TTL, and a full disk/message can cause best-effort drops rather than stall browser actions. This is a cap on the managed SQLite files, not on external backups, other filesystem content or exact transient OS-level usage.

New databases use incremental auto-vacuum, exclusive SQLite writer locking, secure-delete and a zero retained journal size limit. Idle expiry maintenance (the existing 60s worker timer) reclaims at most 64 free pages per pass when free pages are ≥8 and at least a quarter of the file; shutdown/startup may reclaim bounded chunks when appropriate. No live DB compression, archive of expired data, manual sidecar deletion or full VACUUM in the service. Older schema-v1 databases created without incremental auto-vacuum reuse their free pages but cannot physically shrink automatically. If an existing DB cannot meet a new page budget after logical retention and bounded reclaim, startup refuses the new config with an explicit offline-maintenance/larger-budget message. Never share a journal directory among service instances. SQLite exclusive locking prevents multiple concurrent writers and the OS releases its locks after crashes; use SQLite's recovery rather than removing hot journals.

See SQLite's official [incremental auto-vacuum](https://sqlite.org/pragma.html#pragma_auto_vacuum), [max page count](https://sqlite.org/pragma.html#pragma_max_page_count), [journal size limit](https://sqlite.org/pragma.html#pragma_journal_size_limit), [secure-delete](https://sqlite.org/pragma.html#pragma_secure_delete) and [rollback journal files](https://sqlite.org/tempfiles.html#rollback_journal). Secure-delete overwrites freed ordinary-table content where SQLite supports it; it is not proof of media erasure or erasure from snapshots/backups.

### Performance and access

SQLite runs in a dedicated worker thread. The main process has a bounded queue (512 message default, up to 64 per transaction, a short 20 ms batching window, immediate flush or full batch); overload can drop metadata rather than block browser actions. Internal `stats()` reports enqueue/drop/queue counts; a partially recorded attempt may remain `attempted`. No complete audit guarantee. Startup failures are explicit; runtime worker failure is recorded in stats and does not stall browser actions. The local metadata-only comparison is available via `node bench/action-journal.mjs`. Test in the real Chromium/Docker deployment with off/on and durable disk, 1/4/8 writers, p95 latency/throughput, RAM, disk and drop count before rollout.

Internal `McpHost.readActionJournal(sessionId, clientId, {limit})` requires the existing session owner and a live session. No sharing, guest access, new principal, resume or restoration of auth state is granted. Classic MCP dispatch internals are not covered by the Code Mode metadata hook.
