# Measurement gates

Use an isolated test gateway with the exact release image and working sandbox.
Preflight requires browserReadiness.state=ready and complete coherent resource
telemetry. This is not an independent sandbox attestation; do not relax
sandbox flags for a score. A legacy HTTP 200 does not satisfy the preflight.
Enable AGBR_DIAGNOSTIC_TIMING=1 only in the benchmark configuration (default off).

- Throughput: same image/machine/mode/fixture, run `node bench/bench.mjs --concurrency N --total 100 --diagnostics` 3 times each for 1/4/8 clients. Keep all repeat reports. Require 100% fixture proof of 1 click and 300 cards, tool p95 <2s, peak RAM/SHM <80%, no OOM or leaked dirs/SHM. Report session latency p50/p95/p99 including init, independent fixture and close.
- Resident context evidence: separate `--concurrency 8 --total 8 --hold-contexts-ms 3000 --diagnostics` trial. Each unique document opens one idle benchmark-fixture stream only after its click proof; no periodic heartbeat. A lost stream invalidates continuous evidence. Repeated health samples must confirm eight distinct allocated contexts each with an open page throughout the hold. Slots/admissions alone do not pass.
- Execution evidence: separate throughput trial with `--require-executing` to require observed N busy QuickJS workers, not resident contexts. This is not proof of N simultaneous Playwright RPCs. Sampling may miss very short work; capacity not observed is INCONCLUSIVE.

Diagnostics use two snapshots at run boundaries, the existing 150ms health
poll, and fixed-bucket deltas (not cumulative maxima). Missing or changed
epoch, extra work, invalid histogram, incomplete audit or one sample do not
pass. Strict mode exits nonzero on FAIL or INCONCLUSIVE. Without real
Chromium, fixture/QuickJS integration is only component evidence.
