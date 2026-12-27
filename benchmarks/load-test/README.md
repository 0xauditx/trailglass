# Sustained Shield HTTP load test

Run from the repository root with Go 1.24 or later. The client, origin and
production Shield reverse proxy run in one process over HTTP/1.1 loopback
connections on ephemeral ports. No external services are required.

```sh
go run ./benchmarks/load-test --duration 3s --concurrency 32 --sse-conns 64
go run ./benchmarks/load-test --duration 2s --concurrency 16 --sse-conns 32 --json-out sizing.json
```

The first command shows the defaults. Each of the five cases runs for the
specified duration, plus setup and time to finish outstanding requests.
Use at least one JSON client. The client and stream counts together must fit
Shield's 512 upstream connection limit and the local file descriptor limit.

## Workload

1. Direct origin, a prebuilt 4,935-byte JSON list of 32 synthetic customers.
2. Shadow mode, the same list through Shield with D10 response inspection.
3. Enforce mode, the same list and inspection.
4. Enforce mode, the same JSON precompressed with gzip. The client validates
   the compressed bytes so Shield must inspect gzip on the wire.
5. Enforce mode, uncompressed JSON alongside open MCP event streams.
   Each stream sends a JSON-RPC event and a comment filling the 64 KiB
   inspection prefix before timing starts. The connection stays idle until
   the final event, which the client checks after the JSON run.

Each JSON worker sends one request at a time over reusable connections.
It changes session cookies every seven requests (224 records) to stay below
the default D10 challenge threshold. The harness fails on unexpected HTTP
responses, incorrect inspected record counts, dropped observations, degraded
decisions, store errors or any `global_budget_exceeded` skip.

## Reading the table

- RPS counts completed JSON responses per elapsed second, including the
  final drain. Latencies cover each HTTP call through body validation.
  Percentiles use fixed-size histograms with 1% logarithmic bins. Δ p50
  subtracts the direct identity median, including for the gzip case.
- Heap and Sys are the largest sampled Go `HeapAlloc` and `Sys` values in MiB
  during each run, sampled every 50 ms and at both ends. They include the
  clients and origin. Sys includes memory retained from earlier cases and
  can exceed resident memory.
- The stream case also checks heap growth after garbage collection between
  opening zero and all streams. Its regression allowance is 16 MiB plus
  1 MiB per stream for both HTTP hops and policy state. This check covers
  stream setup. Longer runs also accumulate session and budget state.
- Record the printed Go version, platform, CPU count, GOMAXPROCS and settings
  with results. Compare repeated runs on the same idle host. Production TLS,
  network latency and application work require separate measurements.

## Choosing a store

With neither flag, the harness uses memory (65,536 entries). Choose either
`--state-dir` for local files or `--store-url` for Redis or Valkey. The two
flags are mutually exclusive. Reports omit both the directory and the URL.

### File store

Pass an existing writable parent on the filesystem you want to measure.
Each case gets a fresh `trailglass-load-*` subdirectory, removed on return
even if the case fails. Existing state in the parent is never loaded.
The direct origin bypasses Shield. Shield cases use fresh keys, a 65,536-entry
file store and IP resolver, the budget view, and the default `trailglass init`
fail-open setting and 25 ms admission timeout.

```sh
go run ./benchmarks/load-test --state-dir "${TMPDIR:-/tmp}" --duration 2s --concurrency 1 --sse-conns 8
```

Increase concurrency on the same filesystem to measure write contention.
If decisions degrade, store operations fail or observations drop, the harness
exits nonzero and prints the failing case's RPS, p99 and error counters.
Treat those numbers as diagnostics, not successful throughput.

#### v6.3.0 baseline before Group Commit

One run per setting with the v6.3.0 store and this harness, using a fresh
temporary parent for each run. Platform was darwin/arm64, 10 logical CPUs,
Go 1.26.4, GOMAXPROCS=10, 2s per case, JSON 4,935 B and gzip 430 B.

With 1 client and 8 SSE connections, all five cases passed.

| Scenario | RPS | p50 ms | p95 ms | p99 ms | Δ p50 ms | Heap MiB | Sys MiB | Budget skips |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| Direct Origin (5 KB JSON) | 29728 | 0.032 | 0.044 | 0.099 | +0.000 | 3.4 | 18.5 | 0 |
| Shield Shadow (5 KB JSON, D10 inspect) | 61 | 16.801 | 18.193 | 19.898 | +16.770 | 2.8 | 18.8 | 0 |
| Shield Enforce (5 KB JSON, D10 inspect) | 62 | 16.145 | 18.013 | 19.121 | +16.114 | 3.2 | 19.0 | 0 |
| Shield Enforce (5 KB gzip JSON, D10 inspect) | 62 | 16.145 | 18.193 | 20.097 | +16.114 | 3.0 | 19.0 | 0 |
| Shield Enforce (8 open SSE streams + JSON) | 61 | 16.145 | 18.193 | 20.097 | +16.114 | 4.1 | 19.3 | 0 |

Both higher loads stopped in Shadow before Enforce or SSE ran.
With 8 clients and 8 SSE connections configured, the command reported

```text
Shield Shadow (5 KB JSON, D10 inspect): RPS=184 p99=72.540ms degraded=248 store_errors=248 sync_error=0 settlement_errors=0 observation_drops=0
exit status 1
```

With 32 clients and 32 SSE connections configured, the command reported

```text
Shield Shadow (5 KB JSON, D10 inspect): RPS=828 p99=73.266ms degraded=1558 store_errors=1558 sync_error=0 settlement_errors=0 observation_drops=0
exit status 1
```

### Redis or Valkey

Set `STORE_URL` to an isolated `redis://` or `rediss://` test database.
Use a disposable account because command arguments may be visible locally.
Shield uses the store for live budget reservations,
settlements, restriction sync and nonce storage. Budget keys expire normally.
For long runs generating more sessions within a budget window, use a suitably
provisioned test store.

```sh
go run ./benchmarks/load-test --store-url "${STORE_URL:?set a disposable store URL}" --json-out sizing.json
```

For the separate integration suite, point `TRAILGLASS_REDIS_TEST_URL` at
an **empty, exclusive, disposable instance** with a named ACL user. The tests
read server command statistics and exercise a guarded `FLUSHDB`. Run them
separately from load tests.

```sh
go test -race -v -count=1 -run TestRealRedis ./internal/store
```
