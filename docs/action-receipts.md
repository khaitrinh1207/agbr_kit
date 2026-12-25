# Interrupted Code Mode batches

Set `actionReceipt: true` on a browser_execute request. Tool errors carry the
receipt in JSON text. HTTP 409 (takeover), 413 (oversize after execution), and
504 (transport deadline) carry it in JSON-RPC error.data. Default is off.
Successful results are unchanged. For the native JavaScript MCP SDK 1.32.2,
also set `_meta: {"agbr-kit/structured-errors": true}` on the tools/call params
to encode these application errors as HTTP 200 JSON-RPC errors. Read
`McpError.data.httpStatus` and `McpError.data.actionReceipt`, never parse
StreamableHTTPError prose.

completedOps counts RPCs that returned successfully to the host, not website
transactions. unknownOps counts submitted operations that lacked a successful
result when interrupted; uncertain lists up to four allowlisted method names,
one-based dispatch ordinals and state "unknown". Errors may occur after the
website accepted an action. Inspect browser state before retrying missing safe
steps; do not run the entire batch again. The receipt retains no arguments, raw
errors, selectors, URLs, page data, credentials or result payload. It does not
promise exactly-once behavior, rollback or deduplication. Disconnected and
cancelled clients are not promised a receipt. No receipt does not prove nothing
happened.

The request budget covers worker acquisition, script, downloads and summary.
Title is optional in summaries. The independent HTTP backstop allows 250ms of
host grace beyond the clamped budget. Raw browser calls may continue after a
caller stops waiting. Their lease stays held until they settle; use a new
session or wait until the old action is settled. Never forcibly bypass the
writer lease to resume an uncertain action.

### Classic ownership

All Classic tools/call (even reads which might lazily allocate a context or
select a page) acquire the same session writer lease before asynchronous
snapshot/dispatch. Another writer gets 409 session_busy, never a queued action.
tools/list and protocol notifications are unaffected. Parallel operations
within one script or separate sessions are not serialized by this fence.

Cancellation, timeout or HTTP disconnect stops an undispatched Classic call,
but if the original adapter handler already started the lease stays held until
that handler has settled. Takeover may fail rather than grant a second writer.
Inspect current state after uncertain results. Detached background tasks in
arbitrary Classic scripts cannot be attested or undone by a returned result.

Pinned @playwright/mcp 0.0.87 (Playwright Core 1.66.0) returns a Server with a
validated handler already registered. There is no public handler getter.
The host decorates just this handler at initialization to observe its raw
lifetime, never patches vendor files nor bypasses validation. A missing handler
in the default adapter fails closed. Test this compatibility boundary after
SDK upgrades. Compatibility with a synthetic context is not Chromium E2E.
