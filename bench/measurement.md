# Measurement gates

Use an isolated test gateway with the exact release image and working sandbox.
Preflight requires browserReadiness.state=ready and complete coherent resource
telemetry. This is not an independent sandbox attestation; do not relax
sandbox flags for a score. A legacy HTTP 200 does not satisfy the preflight.
Enable AGBR_DIAGNOSTIC_TIMING=1 only in the benchmark configuration (default off).

- Throughput: same image/machine/mode/fixture, run `node bench/bench.mjs --concurrency N --total 100 --diagnostics` 3 times each for 1/4/8 clients. Keep all repeat reports. Require 100% fixture proof of 1 click and 300 cards, tool p95 <2s, peak RAM/SHM <80%, no OOM or leaked dirs/SHM. Report session latency p50/p95/p99 including init, independent fixture and close.
- Resident context evidence: separate `--concurrency 8 --total 8 --hold-contexts-ms 3000 --diagnostics` trial. Each unique document opens one idle benchmark-fixture stream only after its click proof; no periodic heartbeat. A lost stream invalidates continuous evidence. Repeated health samples must confirm eight distinct allocated contexts each with an open page throughout the hold. Slots/admissions alone do not pass.
- Execution evidence: separate throughput trial with `--require-executing` to require observed N busy QuickJS workers, not resident contexts. This is not proof of N simultaneous Playwright RPCs. Sampling may miss very short work; capacity not observed is INCONCLUSIVE.

## Code Mode observation A/B

`bench/observation-ab.mjs` runs the same flows against two source trees. Every
trial is proved by the fixture server and a separate page readback. A wrong
result or missing telemetry (latency, bytes, process-tree PSS) fails the report.
Output holds no scripts, arguments or page content. Round 0 is the cold round.

- In process (isolated, with phase timings): needs `server/node_modules`, a
  sandbox-capable non-root user and `/proc`. Extract the baseline commit to a
  second directory sharing the same `node_modules`, then alternate
  `node bench/observation-ab.mjs --variant baseline --server-dir BASE/server --rounds 30`
  and `--variant candidate --server-dir server --rounds 30` in AB, BA, AB order.
- Through a gateway (end to end, no server-side phases): add `--transport mcp
  --bin bin/agbr --profiles-file FILE --profile local --container agbr-browser
  --health-url http://127.0.0.1:9300/health`. Swap the running server image
  between variants. PSS comes from `docker exec`; without `--container` the
  report fails. In this mode PSS, cgroup and SHM are read only before and after
  each batch, so `peakPssMiB` is the higher of two boundary readings and misses
  spikes; do not compare it with the in-process 200ms samples or use it to clear
  a peak-memory gate. Repeat with `--clients 1|4|8|16`; at 16, queued clients are not
  16 busy workers, so report `health.sessions` next to latency.

`bench/diff-revision.mjs` measures the versioned-delta experiment on synthetic
element lists. It is not part of any SDK response.

### Mixed load and scoped form

Both flows are opt-in; the default flow list does not include them.

- `--flows scoped-form` (any client count): a 32-field form snapshot capped at
  `maxItems: 8` must list fields 0 to 7 in order with exact flags and summarize
  the other 24, with no POST. Frame-prefixed refs (`f1e3`) count as refs.
- `--flows mixed8 --clients 8 --rounds 32` (alone, exactly 8 clients): each
  round client `i` runs slot `(i + round) % 8` of `search, search, find-form,
  find-form, delay200, delay600, fill8, scoped-form`, so 32 warm rounds give
  every agent each slot four times. All clients finish navigating before any
  action starts, and readbacks start after the last action ends. One failed
  setup fails the whole round (`barrier:error` on the other clients).
- `summary.mix` covers warm rounds: `agents[]` (correct, failed, timeouts,
  p50/p95/p99 per agent and per flow), `flows`, `slowestAgentP95Ms` and
  `correctPerMin`, which divides correct trials by the summed action windows
  and is null if any round had none. Compare the slowest agent's p95; do not
  average p95 values.
- Every `batch` line has `startedAtMs` and `endedAtMs` (mixed rounds add
  `actionStartedAtMs`, `actionEndedAtMs`), and `summary.windows.cold|warm` are
  `[start, end]` pairs for the telemetry report below. Between batches the MCP
  mode runs a `docker exec` probe inside the container, so window CPU includes
  it in both variants.

## Executor trial (2, 3 or 4 Code Mode workers)

`bench/executor-trial.mjs` starts the stock browser server with a diagnostic
executor of the requested size; `server/src` is not changed and the product has
no flag for it. Run it only as the browser service of an isolated test stack, in
a Compose override of your own:

```yaml
services:
  agbr-browser:
    command: ["node", "/app/bench/executor-trial.mjs", "2"]
    volumes:
      - /absolute/path/to/bench:/app/bench:ro
    environment:
      AGBR_DIAGNOSTIC_TIMING: "1" # required; the trial exits 2 without it
```

Server logs stay on stderr. Telemetry is JSON lines on stdout: `trial-env`,
`trial-run` (per `browser_execute`: duration and RPC interval unions for
`goto`, `snapshot`, `text`, `click`, `count`, `other`) and `trial-sample` every
200ms (process-tree PSS, cgroup CPU and throttling, working-set and SHM
percentages, workers, busy, queued, RPCs in flight, cumulative counts, phase
timing snapshots when they change). The Compose log driver rotates files, so
follow the log from the start instead of reading it afterwards:

```bash
docker logs -f "$BROWSER" > trial.jsonl 2> trial.err &
START=$(date +%s%3N)
# one benchmark invocation
END=$(date +%s%3N)
sleep 1   # the sample after END closes the window
docker exec -i "$BROWSER" node /app/bench/executor-trial.mjs window "$START" "$END" < trial.jsonl
```

For an `observation-ab.mjs` run, pass `summary.windows.warm` as START and END to
separate warm from cold rounds. Start a new capture after every container
restart: the report reads one server process.

- START and END are plain decimal epoch milliseconds with END after START;
  anything else, or an extra argument, exits 2.
- `usage`: `peakPssMiB`, `cpuMs`, `throttledMs`, `peakMemoryPct`, `peakShmPct`,
  `samples`, `complete`. The report uses the sample on each side of the window.
  `complete` is false (exit status 1) when either side is missing, a sample is
  unreadable, sample times do not increase or are more than 600ms apart, the
  root process changed or a counter went backwards. Re-measure such a run.
- A failed PSS read is retried up to three times, 5ms apart, on the same process
  (same start time). The process is left out only once it has exited (gone,
  zombie, pid reused, or exiting with its memory released); a live one that
  stays unreadable keeps the sample incomplete.
- `runs` holds percentiles over runs that started and ended inside the window.
  RPC unions never add overlapping calls together. Do not subtract them from the
  run time and call the rest CPU.
- `phases` holds count, mean and histogram bucket range for what the window
  added to admission, context, executor wait, run and cleanup timings. They are
  aggregates: do not derive exact percentiles from them.
  `jobsAttributed` is true only when every run had one admission and one context,
  as in `bench.mjs`; reused MCP sessions make it false.

Use the same trial code for A and B. Run A/A first, then 2 against 3 and 2
against 4, checking `peaks.workers` against the requested level.

## Browser memory under pressure

`bench/browser-memory.mjs` holds named contexts open through real `agbr mcp`
processes, pushes memory up until the server refuses, and checks that running
sessions still answer and that admission returns. Use a private trial stack: it
aborts when the stack already has sessions. Run it from a workstation with the
CLI. Docker readings follow `DOCKER_HOST` (for example `ssh://user@host`). Leave
automatic admission enabled to test the [fixed reserves](../docs/configuration.md#server-settings).

```bash
# small host (2 vCPU / 4 GiB): levels 1 and 4, short holds
node bench/browser-memory.mjs --smoke --profile PROFILE --container agbr-browser

# full run: levels 1,4,8,12,16, then up to 4 more, pressure, close half, reopen
node bench/browser-memory.mjs --profile PROFILE --container agbr-browser > memory.json

# same session count over several bridges, with a Live View viewer
node bench/browser-memory.mjs --profile PROFILE --container agbr-browser --bridges 4 --live-view

# 30 minutes of holds (one idle, three load levels, six close/reopen steps)
node bench/browser-memory.mjs --profile PROFILE --container agbr-browser --levels 1,4,8 --extra 0 --cycles 3 --hold-ms 180000 --no-pressure
```

- The default page is `bench/fixture.html`, served on the workstation loopback
  and reached through `--local-ports`. `--fixture-url https://...` uses a public
  page. `--ssh user@host`, `--bin` and `--profiles-file` select the CLI route.
- `--live-view` needs `playwright-core` (`npm ci` in `server/`). `--no-pressure`
  measures levels only, for A/B memory comparisons. `--samples FILE` keeps the
  200ms readings.
- Page growth stops at `--stop-pct` (default 88) of the container limit.
  A missing or stale reading, OOM, restart or container change stops all new
  load. Open sessions are still closed. Reservations can trigger a refusal
  before the working set reaches the admission threshold. If the next growth
  step would pass the stop percentage, the harness skips it. A smaller
  `--pressure-step-mib` can help exercise the refusal safely.
- Readings: `memory.current`, `.max`, `.peak`, `.events` and working set every
  200ms; PSS per process group and session count every second. PSS is never
  added to cgroup usage, and SHM is already part of the working set. The sampler
  runs inside the measured cgroup; its own cost is the `sampler` group.
- `over90` is the time and peak above 90% of the limit. `overAdmission` uses
  the percentage reported by health. In auto mode this rounds down, so it
  can count samples just below the exact byte ceiling. `cgroupPeakMiB` counts from container
  start, not from the start of the run.
- `status` is `FAIL` (exit 1) on OOM, OOM kill, restart, a lost session, a
  refusal slower than 1s, no recovery, an unexpected error or no session served.
  `INCONCLUSIVE` (exit 2) means missing evidence, an early safety stop or no
  refusal in a pressure run. Check for `PASS` (exit 0) in three pressure runs.
  With `--no-pressure`, a pass only covers the selected load and cleanup.
- The report has no URL, profile, host, script or page content.

`e2e/e2e.test.mjs` E2E-16 checks one refusal and recovery with outside ballast.
It fills a browser container, so it is opt-in and takes that container's name (a
bare `1` is rejected):

```bash
AGBR_E2E_MEMORY_PRESSURE=TRIAL_BROWSER_CONTAINER \
  node --test --test-name-pattern=E2E-16 e2e/e2e.test.mjs
```

It refuses a container whose memory limit, age or session count differ from the
gateway's health, and skips when the threshold is above 90. The other E2E tests
use the default container name, hence the name pattern.

## Gateway diagnostics

Diagnostics use two snapshots at run boundaries, the existing 150ms health
poll, and fixed-bucket deltas (not cumulative maxima). Missing or changed
epoch, extra work, invalid histogram, incomplete audit or one sample do not
pass. Strict mode exits nonzero on FAIL or INCONCLUSIVE. Without real
Chromium, fixture/QuickJS integration is only component evidence.
