# Trailglass loopback lab · W6

Run from the repository root with Python 3.11+, curl with gzip support and Node.js 18+ on PATH.

```sh
python3 benchmarks/real-world-lab/run_lab.py
```

The example took about two seconds with an existing executable. Allow extra time for a cold build. The runner prefers `build/trailglass`. If absent, it builds a temporary executable inside this directory using the local Go toolchain and cached dependencies with downloads disabled. To select a build and retain per-request results, choose a new output filename (existing files are overwritten).

```sh
python3 benchmarks/real-world-lab/run_lab.py --binary build/trailglass --json-out benchmarks/real-world-lab/results.json
```

## Reading the comparison

The runner starts one synthetic origin, resets counters before each mode and runs the same four concurrent sessions in each round. Direct requests go straight to the origin. The two proxy rounds each start a fresh compiled process with `shield --mode challenge` or `shield --mode enforce --enable-simulated-writes`. The runner shuts down each proxy and closes the origin on exit.

- Three sessions (`curl`, `python3`, `node`) send browser-header SPA requests, three additional sessions (`native-curl`, `native-python3`, `native-node`) send the same requests with each client's native default User-Agent (no override), and a seventh session (`ci`) runs six Python order requests labeled `authorized_batch`. All 42 requests per mode share `127.0.0.1` within the same D09 window so both browser SPA and native developer NAT traffic are verified together.
- Exit 0 requires 42/42 HTTP 200 responses with expected payload checks, 0 HTTP 429s, 0 HTTP 403s, 42 origin hits and 30 customer records in each mode. The lab trusts only `127.0.0.1/32`. Never accept trusted workload labels from untrusted clients in production. A 403 count alone misses other failures. JSON includes the status, validation result, client, path and elapsed milliseconds for every sample. Timing covers the client HTTP operation through body receipt, excluding process startup. Results pool all 24 samples, including failures, with nearest-rank p95. Client timing APIs and decompression costs differ. These small samples cannot establish production latency or general false-positive rates.

## Boundaries

All listeners use ephemeral ports on 127.0.0.1. No external target or real customer data is used. W1–W5 are outside this baseline. It does not measure challenge solving, prevention of data loss or decoy behavior. The report records the version returned by the executable.

To inspect the standalone origin, run `python3 benchmarks/real-world-lab/target_api.py` and use its printed URL. Stop with Ctrl-C. The dashboard accepts the fixed query `{ dashboard { openOrders } }`. Customer and order pages support limits from 1 to 100. Customer responses implement gzip. An explicit bare br token takes precedence and only simulates the header over plain JSON, so automatic Brotli decoding will fail.

GET /__lab_metrics and POST /__lab_reset are uncounted loopback controls. Hits count application GET/POST requests including errors. Records count customer rows after the server writes the body, without proving client consumption. Accounting serializes application responses. Use a private test environment because other local processes can reach the controls.
