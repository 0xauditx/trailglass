# Trailglass loopback lab

Run from the repository root with Python 3.11+, curl with gzip support and Node.js 18+ on PATH. A local Go 1.24+ toolchain is needed if the binary has not been built.

Run the default W6 benign comparison and the separate enterprise checks with these commands, respectively.

```sh
python3 benchmarks/real-world-lab/run_lab.py
python3 benchmarks/real-world-lab/run_lab.py --enterprise
```

The W6 example took about two seconds with an existing executable. Allow extra time for a cold build. The runner prefers `build/trailglass`. If absent, it builds a temporary executable inside this directory using the local Go toolchain and cached dependencies with downloads disabled. To select a build and retain per-request results, choose a new output filename (existing files are overwritten).

```sh
go build -mod=readonly -o build/trailglass ./cmd/trailglass
python3 benchmarks/real-world-lab/run_lab.py --binary build/trailglass --json-out benchmarks/real-world-lab/results.json
python3 benchmarks/real-world-lab/run_lab.py --enterprise --binary build/trailglass --json-out benchmarks/real-world-lab/enterprise.json
```

## W6 comparison

The runner starts one synthetic origin, resets counters before each mode and runs the same seven sessions with up to four concurrent workers in each round. Direct requests go straight to the origin. The two proxy rounds each start a fresh compiled process with `shield --mode challenge` or `shield --mode enforce --enable-simulated-writes`. The runner shuts down each proxy and closes the origin on exit.

- Three sessions (`curl`, `python3`, `node`) send browser-header SPA requests, three additional sessions (`native-curl`, `native-python3`, `native-node`) send the same requests with each client's native default User-Agent (no override), and a seventh session (`ci`) runs six Python order requests labeled `authorized_batch`. All 42 requests per mode share `127.0.0.1` within the same D09 window so both browser SPA and native developer NAT traffic are verified together.
- Exit 0 requires 42/42 HTTP 200 responses with expected payload checks, 0 HTTP 429s, 0 HTTP 403s, 42 origin hits and 30 customer records in each mode. The lab trusts only `127.0.0.1/32`. Never accept trusted workload labels from untrusted clients in production. A 403 count alone misses other failures. JSON includes the status, validation result, client, path and elapsed milliseconds for every sample. Timing covers the client HTTP operation through body receipt, excluding process startup. Results pool all 42 samples, including failures, with nearest-rank p95. Client timing APIs and decompression costs differ. These small samples cannot establish production latency or general false-positive rates.

## Enterprise verification

`--enterprise` launches a fresh `shield --mode enforce --credential-headers default` with a dedicated loopback metrics listener. The runner copies the repository's `behaviors.json` into a temporary rules directory and adjusts the limits there. D10 challenges at 5 records and blocks at 6. The GraphQL alias and MCP batch limits are both 1, so three aliases or three read-only calls exercise the block threshold. These small limits keep the test fast and leave the shipped rules untouched.

| Check | Expected observation |
|---|---|
| Shared NAT | curl uses the same URL and 127.0.0.1 address without sessions or cookies. After three two-record responses, `key-drain` receives 403. Only the synthetic API key changes and `key-clean` receives 200 twice. |
| gzip POST | Python sends GraphQL and Node sends MCP. Each client checks a normal gzip response after decompression. The three-alias query and three-call batch each receive 403. |
| Streamable HTTP MCP SSE | Python sends gzip `POST /mcp` `tools/call` and receives `text/event-stream` JSON-RPC frames (`data: {...}\n\n` + `data: [DONE]`). D10 inspects streamed frames without delaying delivery, counts six rows across two calls, and blocks the third call with 403 before reaching the origin. |
| GraphQL GET | curl sends URL-encoded queries. The dashboard returns 200 and the three-alias query returns 403. |
| CSV and NDJSON | Each response streams three records without a content length. D10 counts six rows across two responses, excluding the CSV header. The next request receives 403 before reaching the origin. |
| Declarative exemption | Only GET requests to `/api/v1/scheduled-export` labeled `scheduled_job` are exempt from D10. Three requests deliver nine rows. With the same key and no workload label, the third request receives 403. |

Exit 0 requires every row to pass. The runner checks the full body of each 200 response, status sequences, origin hits and records, and changes in the proxy's inspection, detector, exemption and degraded-decision counters. The D10 column counts inspected rows, including exempt responses. The budget applies to subsequent requests and does not interrupt a response already in progress. The enterprise JSON includes the expected and observed status per sample and counter changes per check.

## Boundaries

All listeners use ephemeral ports on 127.0.0.1. No external target or real customer data is used. W1–W5 are outside the W6 baseline. These checks do not measure challenge solving, general data-loss prevention or decoy behavior. The report records the version returned by the executable.

To inspect the standalone origin, run `python3 benchmarks/real-world-lab/target_api.py` and use its printed URL. Stop with Ctrl-C. The dashboard accepts the fixed query `{ dashboard { openOrders } }`. Customer and order pages support limits from 1 to 100. Customer responses implement gzip. An explicit bare br token takes precedence and only simulates the header over plain JSON, so automatic Brotli decoding will fail.

GET /__lab_metrics and POST /__lab_reset are uncounted loopback controls. Hits count application GET/POST requests including errors. Records count customer and export rows written by the server. The runner also validates client responses. Accounting serializes application responses. Use a private test environment because other local processes can reach the controls.
