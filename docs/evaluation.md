# Evaluating Trailglass

Use `eval` (and `eval --compare`) for live 7-scenario TLS enforcement across modes (including `S7 D11 MCP Guard`), `benchmarks/real-world-lab/` for separate OS-process HTTP clients (`curl`, `python3`, `node`) covering both the benign baseline and `--enterprise` verification, `benchmarks/load-test/` for sustained local HTTP reverse-proxy throughput and SSE concurrency sizing, `demo --live` for the interactive HTTP operator workflow and `bench` for offline event processing. All use synthetic traffic on loopback. Production false-positive rates, multi-hop network TLS latency and vendor delivery guarantees remain unmeasured.

## TLS loopback evaluation

After the [source build](../README.md#local-demo), run either the enforce suite or the 3-mode comparison from the repository root:

```sh
./build/trailglass eval
./build/trailglass eval --compare
```

One complete `--compare` run produced the following output. Timings and concurrent request order can vary.

```text
TRAILGLASS · Local TLS comparison · Shadow observes only · Challenge-Only uses PoW
Scenario / metric                         Shadow       Challenge-Only   Trailglass Enforce
──────────────────────────────────────────────────────────────────────────────────────────
                             Sent Hits  429  403  Sent Hits  429  403  Sent Hits  429  403
S1  D08 Path sweep             50   50    0    0    50   35   15    0    50   24   15   11
S2  D09/D07 Tools + JA4_c       5    5    0    0     5    1    4    0     5    1    4    0
S3  D10 Gzip pagination        20   20    0    0    22   20    1    0    22   10    1   10
    Leaked / prevented                  1000 / 0             1000 / 0            500 / 500
    Session webhook                        false                false                 true
S4  D10 GraphQL                 3    3    0    0     3    2    1    0     3    1    1    1
    Delivered / prevented                 32 / 0               32 / 0               1 / 31
S5  D06/D02 Decoy               2    1    0    0     2    1    0    0     2    0    0    1
    Write / replay (hits)      201 (0) / 200 (1)    201 (0) / 200 (1)    201 (0) / 403 (0)
S6  Office NAT + CI            27   27    0    0    27   27    0    0    27   27    0    0
    Benign disrupted                      0 / 27               0 / 27               0 / 27
    P50 / overhead (ms)           0.285 / +0.130       0.267 / +0.145       0.321 / +0.183
S7  D11 MCP Guard               3    3    0    0     3    3    0    0     3    2    0    1
    Sensitive batch / D11    200 / webhook=false  200 / webhook=false   403 / webhook=true
7/7 enforce passed · Hits include replay · Sent includes PoW verification
Measured on local loopback evaluation harness only; validate in shadow mode on production traffic before enforcing.
```

The [harness](../internal/eval/eval.go) creates a fresh TLS Shield listener, counted HTTP origin, temporary file store, journal, local Cloudflare stand-in and webhook receiver per scenario. It loads embedded packs, enables enforcement, simulated writes and network escalation, and sets a one-second coordinator timeout. It checks actual status codes, origin counters and [scenario-specific assertions](../internal/eval/scenarios.go). No external provider, Nginx process, Redis cluster or browser installation participates.

| Scenario | How to interpret the result |
|---|---|
| S1 · Path sweep | The timer runs from the start of the sequential burst through the first 403. It includes earlier round trips. The test verifies an applied mock list item and a generated `geo` row separately. |
| S2 · Toolchains | Five concurrent requests share an exit and vary client headers. A separate classifier check pairs a supplied `JA4_c` sample with a browser claim. No live proxy identification is implied. |
| S3 · Pagination | A session cookie models authenticated access. The Go client emulates browser behavior without running ARTEX, Playwright or Chromium. The client requests 20 gzip pages of 50 customers, solves a proof and retries page 6. The two extra requests explain 22 sent. The test checks the callback after page 10 and before page 11. “Prevented” counts the remaining requested fixture records. |
| S4 · GraphQL | The origin receives the normal query unchanged. Relay edges and nodes count once. Introspection gets a challenge and the 31-alias query gets a block before origin access. |
| S5 · Decoy | One simulated token write returns 201. A second session on another exit presents the Honey-Key. The harness checks both the block and cross-session evidence. |
| S6 · Shared exit | Three browser identities make five requests each. A trusted `authorized_batch` CI client adds twelve export requests. All 27 are compared with direct TLS controls. The exemption is part of the experiment. |
| S7 · MCP | A catalog lookup and a same-session profile request pass. In enforce mode, a batch of five sensitive tool calls receives 403 and triggers one webhook without a persistent session block. |

S6 sorts Shield durations and paired differences (Shield time minus direct TLS time) independently. Each control runs before its paired request. With 27 observations the nearest-rank p99 is the maximum. The reported disruption fraction counts challenges and blocks per fixture request. These requests share sessions and a network. They cannot establish a population rate or a latency service objective.

## External-process client lab (`curl`, `python3`, `node`)

To measure disruption to a fixed set of benign clients and check enforcement outside the Go test harness, run [benchmarks/real-world-lab/run_lab.py](../benchmarks/real-world-lab/run_lab.py). The default run executes 42 real external-process requests per mode sharing `127.0.0.1` across 18 browser-header SPA requests, 6 trusted CI requests and 18 native developer CLI requests (`curl`, `python3` urllib and `node` http with default User-Agents). Pass `--enterprise` to run 10 live enforcement checks (shared-NAT `X-API-Key` isolation, gzip POST GraphQL/MCP, Streamable HTTP MCP SSE, GraphQL GET, CSV/NDJSON streaming D10 cutoff, and declarative exemptions):

```sh
python3 benchmarks/real-world-lab/run_lab.py --binary build/trailglass
python3 benchmarks/real-world-lab/run_lab.py --binary build/trailglass --enterprise
```

See [benchmarks/real-world-lab/report.example.md](../benchmarks/real-world-lab/report.example.md) for the recorded table (**42/42 valid, 100.0% success, 0 HTTP 429, 0 HTTP 403** across Unprotected, Challenge-Only and Trailglass Enforce).

## Sustained HTTP reverse-proxy load test

To measure sustained keep-alive throughput, latency overhead, heap/Sys footprint and concurrent SSE stream non-starvation through the production `shield` reverse proxy, run [benchmarks/load-test](../benchmarks/load-test/README.md):

```sh
go run ./benchmarks/load-test --duration 3s --concurrency 32 --sse-conns 64
```

**Measured environment** — `darwin/arm64` · 10 logical CPUs · `go1.26.4` · `GOMAXPROCS=10` · in-memory store · `3s/case` · 32 concurrent HTTP/1.1 keep-alive clients · 4,935 B JSON (32 customers) / 430 B gzip. Client, origin and Shield share one process on loopback, so heap/Sys includes all three. Every scenario verifies exact D10 inspected record counts and zero `global_budget_exceeded` skips.

| Scenario | RPS | p50 ms | p95 ms | p99 ms | Δ p50 ms | Heap MiB | Sys MiB | Budget skips |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| Direct Origin (5 KB JSON) | 108,516 | 0.219 | 0.792 | 1.144 | +0.000 | 4.2 | 22.5 | 0 |
| Shield Shadow (5 KB JSON, D10 inspect) | 19,509 | 1.396 | 3.488 | 4.655 | +1.177 | 146.5 | 173.8 | 0 |
| Shield Enforce (5 KB JSON, D10 inspect) | 18,210 | 1.468 | 3.815 | 5.193 | +1.248 | 118.1 | 174.0 | 0 |
| Shield Enforce (5 KB gzip JSON, D10 inspect) | 15,632 | 1.755 | 4.473 | 6.212 | +1.536 | 108.7 | 174.3 | 0 |
| Shield Enforce (64 open SSE streams + JSON) | 18,205 | 1.468 | 3.815 | 5.297 | +1.248 | 128.1 | 174.3 | 0 |

Pass `--state-dir` to measure single-node durable file-store throughput with Synchronous Group Commit (on the same host, two-second bursts per case with 32 clients and 32 configured SSE streams measured **1,048–1,080 RPS** with p99 `35.8–44.5 ms` and `0` degraded decisions, compared with `1,558` degraded errors in v6.3.0 before group commit). These short runs start with fresh state. Measure longer runs across multiple windows to size a deployment as the snapshot grows. Pass `--enforce-recovery` to verify sustained multi-window route-scoped `429` enforcement and automatic recovery (on the same host with `--state-dir`, `139,631` denied requests were stopped with `0` origin hits across 3 full limit-and-recovery cycles while the same credential on `/api/orders` and a peer credential on `/api/customers` both succeeded `28/28` with `ActiveBlocks=0`). Pass `--store-url` pointing at a disposable Redis or Valkey instance to include live RESP2 round-trip latency in your own sizing baseline. See [benchmarks/load-test/README.md](../benchmarks/load-test/README.md) for methodology, before/after tables and limits.

## HTTP demo and historical microbenchmarks

Run `./build/trailglass demo --live --no-serve` for a one-shot HTTP check or open the [interactive demo](../README.md#local-demo). The [seeded replay](../README.md#passive-blast-radius-replay) exercises passive plan selection. The microbenchmark and offline tables below come from separate runs.

The loopback demo drives a real shield, a counted HTTP origin, a temporary Nginx map and a local webhook receiver. It checks each response for the origin header and compares the final origin counter with expected admissions. The D05 scenario uses a threshold of 12 distinct objects and 12 denials. It holds the twelfth response in flight until the next object triggers a challenge. Once that denial arrives the following requests are blocked. The demo client independently solves a 14-bit proof and repeats the challenged request with a signed cookie. The cache fixture carries a one-way tag on two HTTP responses and reports the corresponding marker through a trusted observer. Only the labeled office fixtures feed the benign disruption counter.

```sh
go test -count=1 -run=TestDecideLatency -v -bench=BenchmarkShieldDecide ./internal/integration
go test -count=1 -run='^$' -bench=BenchmarkVerifyPoW ./internal/enforce
go test -count=1 -run='^$' -bench=BenchmarkMetricsSnapshot -benchmem ./internal/live
```

| In-process measurement | Observed |
|---|---:|
| Coordinator decision, 319,681 benchmark iterations | 3.422 µs/op |
| Separate nearest-rank p99 over 10,000 decisions | 19.209 µs |
| Successful verification of a 16-bit proof, 1,000,000 iterations | 1.049 µs/op |
| Prometheus `MetricsSnapshot` (empty / 8,192 audit records) | 37.25 / 36.92 ns/op · 0 allocs/op |

The `MetricsSnapshot` benchmark uses the default coordinator without Redis. Redis-backed scrapes also call `Stats()`, which acquires a mutex. Measure them separately under representative store traffic.

The decision benchmark uses one tenant, one session and one repeated object on the allow path. It includes the timing probe. The verifier includes removal of the spent nonce for the next iteration. These measurements exclude solving time, HTTP transit, TLS negotiation and remote adapters. The integration test checks a 1 ms p99 limit. Results vary under load and race instrumentation.

## Offline benchmarks

Each benchmark prints JSON to stdout and a compact summary to stderr. Run the four profiles after building.

```sh
./build/trailglass bench --profile core --sessions 300000 --seed 42
./build/trailglass bench --profile core --sessions 300000 --seed 1337
./build/trailglass bench --profile end_to_end --sessions 30000 --seed 42
./build/trailglass bench --profile saturation --sessions 20000 --seed 42
```

**Measured environment** — Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`. One fresh process per row. The offline profiles use synthetic data and perform no network I/O. Timing and memory vary between runs.

| Profile | Seed | Sessions | Events | Timed ms | Events/s | p50 / p95 / p99 µs ≤ | Peak RSS MiB | Heap in use MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core | 42 | 300,000 | 1,227,400 | 4,199.50 | 292,273 | 3 / 4 / 9 | 81.41 | 39.15 |
| core (holdout) | 1337 | 300,000 | 1,227,400 | 4,259.70 | 288,143 | 3 / 5 / 9 | 87.16 | 39.43 |
| end_to_end | 42 | 30,000 | 122,740 | 2,313.47 | 53,054 | 20 / 25 / 60 | 66.80 | 40.35 |
| saturation | 42 | 20,000 | 81,824 | 261.92 | 312,405 | 3 / 5 / 9 | 35.52 | 8.61 |

Latency numbers are **histogram bucket upper bounds**. The core timer covers the processing loop, synchronous callbacks, measurement overhead and explicit clock advances. Each event latency sample times its processing call, excluding the separate batch clock advances. The `end_to_end` profile also marshals each event to JSON and parses and validates it via `ProcessJSON`. It excludes transport, disk, the console and downstream indexing. All profiles exclude dataset generation and post-decision scoring from elapsed time. Throughput is events divided by timed seconds. Peak RSS is the process high-water mark, including untimed work. Heap in use is a final Go runtime sample.

## Decision quality

| Profile / seed | Policy recall / precision | Session FPR | Link precision / recall | Wrong links, provisional / active | Contamination recall / retained | False revocation rate |
|---|---:|---:|---:|---:|---:|---:|
| core / 42 | 1 / 1 | 0 | 1 / 1 | 4,600 / 0 | 1 / 1 | 0 |
| core / 1337 | 1 / 1 | 0 | 1 / 1 | 4,600 / 0 | 1 / 1 | 0 |
| end_to_end / 42 | 1 / 1 | 0 | 1 / 1 | 460 / 0 | 1 / 1 | 0 |
| saturation / 42 | 1 / 1 | 0 | 1 / 1 | 306 / 0 | 1 / 0.343137 | 0 |

**Provisional links can be wrong.** In the first core run, 4,600 initially plausible links were subsequently revoked. Acting on first sight would lose the benefit of waiting. At saturation, 306 revocations were published, but only 105 of those markers still had contaminated state at decision time. This profile recorded 201 marker evictions and 19,627 evictions each for sessions and actors. Low memory use here comes with lost context.

### Known benign sessions affected per batch

Each cell gives median / p95 / worst across batches, with equal weight per batch. p95 uses nearest rank. With seven batches the p95 is the maximum.

| Profile / seed | Network | Session | Evidence-qualified |
|---|---:|---:|---:|
| core / 42 | 493 / 510 / 517 | 93 / 93 / 93 | 0 / 0 / 0 |
| core / 1337 | 494.5 / 511 / 529 | 93 / 93 / 93 | 0 / 0 / 0 |
| end_to_end / 42 | 494 / 502 / 502 | 93 / 93 / 93 | 0 / 0 / 0 |
| saturation / 42 | 492 / 502 / 502 | 93 / 93 / 93 | 0 / 0 / 0 |

The eager network strategy expands from any session finding to all sessions sharing a signaled network in the observed set. The eager session strategy selects the first D01–D03 signal per session, even if later retracted. Evidence-qualified uses active, unexpired plans with a qualifying same-session policy finding. These are **simulated strategies within Trailglass**. The experiment measures no third-party product.

## Dataset and isolation

The [generator](../internal/bench/generate.go) uses a seeded PCG stream per batch. A core run comprises **100 batches × 3,000 sessions = 300,000 sessions**. Batches have distinct tenants and start one virtual hour apart. Every session receives four baseline requests.

| Sessions per full batch | Role |
|---:|---|
| 1,800 | Ordinary readers, including reused marker recipients |
| 600 | Readers distributed across six shared exits |
| 250 | CI and QA workloads |
| 150 | Authorized agents |
| 100 | Retries with alternating 429 and 503 responses |
| 50 | Link previews and monitoring |
| 46 | Cache fan-out issuers, each with two distinct reader sessions |
| 4 | Progression alone, violation alone, verified flow plus violation, progression plus violation and local intel |

Only three sessions per full batch are policy-positive. Follow-up requests include shared-exit peers. The demo uses a separate [smaller fixture](../internal/bench/demo.go). Partial final batches use cumulative rounding. The saturation run has six full batches plus 2,000 sessions. It reduces global actor and session capacities to 512 each, markers to 32 and dedup IDs to 2,048. The tenant share remains 0.5. All benchmark profiles use a 65,536-record audit limit.

A single engine survives batch boundaries. A fresh simulation and edge collector receive each batch's revisions. The decision snapshot is taken at batch start plus 90 seconds. The clock then advances to plus 45 minutes for expiry. The generator keeps expected detector findings, the expected flow tuple, contaminated marker IDs and session policy labels separate from events. Only events enter the engine. Expected findings are fixture expectations, not an input feature or a per-detector accuracy score. The [scorer](../internal/bench/run.go) joins labels **after** the decision.

## Metric definitions

- **Policy recall** divides violation-labeled sessions affected by the qualified strategy by all violation-labeled sessions. **Precision** divides the same numerator by affected sessions labeled violation or benign. **Session FPR** divides benign sessions affected by all benign sessions. These ratios pool counts across batches.
- **Correct links** are latest `window_complete` edges matching the expected issuer, recipient and marker tuple. **Incorrect active links** count latest provisional or complete edges with a mismatched tuple. **Link precision** divides correct links by correct plus incorrect active links. **Link recall** divides correct links by expected links. Incorrect provisional counts every mismatched provisional publication, even if later revoked.
- **Contamination recall** counts expected contaminated markers with a revoked edge divided by expected contaminated markers. **Retained** uses the same denominator and counts those still marked contaminated at decision. **False revocation rate** divides revoked edges outside the expected contamination set by all revoked edges.
- A zero denominator yields JSON `null`. Unlabeled historical or live sessions are unknown. They do not count as benign. **Requests after decision** counts observed HTTP access events strictly after the applicable simulated decision on the targeted session or network. This cannot establish that an intervention would have stopped those requests.

## What the results support

The input contains explicit trusted violation events aligned with the policy labels. Perfect policy metrics here test the permission boundary and simulation logic. They say little about the correctness of an enterprise's upstream adjudication. The holdout changes random choices under the same generator. It adds no independent traffic source or new attack family. Shared exits, repeated templates and correlated sessions preclude treating all sessions as independent trials.

Before relying on a review, replay a time-separated local sample with independently adjudicated outcomes. Report unknowns, session coverage, missing telemetry, eviction counts and benign impact by workload and tenant. Compare decisions with the controls already in place. See [limitations](limitations.md).
