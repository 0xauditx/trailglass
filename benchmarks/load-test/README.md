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

## Redis or Valkey

Set `STORE_URL` to an isolated `redis://` or `rediss://` test database.
Use a disposable account because command arguments may be visible locally.
The report omits the URL. Shield uses the store for live budget reservations,
settlements, restriction sync and nonce storage. Budget keys expire normally.
The default in-memory store caps entries at 65,536. For long runs generating
more sessions within a budget window, use a suitably provisioned test store.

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
