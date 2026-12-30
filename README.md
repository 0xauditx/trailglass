# <img src="docs/assets/logo.svg" width="32" height="25" alt="" /> Trailglass

**Export budgets for HTTP APIs and MCP endpoints.** Stop valid API keys and runaway AI agents from quietly draining your data behind ordinary `HTTP 200` responses.

[![CI](https://img.shields.io/github/actions/workflow/status/0xauditx/trailglass/ci.yml?branch=main&label=CI&color=087F68)](https://github.com/0xauditx/trailglass/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/0xauditx/trailglass?label=release&color=087F68)](https://github.com/0xauditx/trailglass/releases/latest)
[![Go 1.24 · 0 deps](https://img.shields.io/badge/Go-1.24%20%C2%B7%200%20external%20deps-3F3F46)](go.mod)
[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-3F3F46)](LICENSE)

<p>
  <img src="docs/assets/demo.gif" width="100%" alt="Trailglass terminal demo: GET /api/customers pages 1-10 return 200 OK settling 500/500 records; page 11 returns 429 Route limited with Retry-After and 0 origin hits; GET /api/orders for the same key and GET /api/customers for another key still return 200 OK." />
</p>

Traditional rate limiters count **requests per second** — so a leaked API key or over-eager AI agent can paginate at 1 req/s and empty a table without ever triggering a limit. Trailglass watches the response stream and enforces **returned record, page, and byte budgets** per credential and route:

- **REST, GraphQL & streaming exports** — Counts records and wire bytes across JSON, GraphQL (`edges`/`nodes`, alias & introspection limits), Elasticsearch, OData, CSV, NDJSON, and gzip. Normalizes `Accept-Encoding` so Brotli/zstd never silently bypasses counting.
- **Built for AI Agents & MCP** — Caps per-key tool-call velocity, batch sizes, discovery sweeps, and sensitive/blocked tools ([behaviors.json](rules/behaviors.json)), while metering business records inside MCP JSON and Streamable HTTP SSE responses without double-counting dual payloads.
- **Single Go binary · 0 external deps · ~54 µs p50** — Streams responses straight through with a bounded **64 KiB** prefix scan (256 KiB gzip cap) and zero full-body buffering. Supports in-memory, durable file, and Redis / Valkey stores.

<a id="local-demo"></a>

## Quickstart

### Try it in 10 seconds

Run the terminal demo with Docker. No backend or Trailglass installation needed. Its export scenario uses the default identity block (403). The API preset below limits one route (429) in enforce mode.

```sh
docker run --rm ghcr.io/0xauditx/trailglass:6.13.0 demo --live --once
```

For the **interactive console**, use the local binary. The console binds to loopback for safety, so Docker port publishing cannot reach it. [Install](scripts/install.sh) on Linux or macOS and open [127.0.0.1:8787](http://127.0.0.1:8787/).

```sh
curl -fsSL https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"
trailglass demo --live
```

Or build the current checkout with Go 1.24+. Avoid `go install github.com/0xauditx/trailglass/cmd/trailglass@latest`, which can select v1.0.0.

```sh
git clone https://github.com/0xauditx/trailglass.git
cd trailglass && make build
export PATH="$PWD/build:$PATH"
trailglass demo --live
```

Run **Export budget** in each mode. Stop the demo with Ctrl+C.

### Protect your API or MCP server in one command

With your service listening on port 9000, start Shield in one command — no configuration files or `init` step needed.

```sh
trailglass shield --upstream http://127.0.0.1:9000 --max-records 500 --mode enforce
```

Point your client at **`http://127.0.0.1:8080`**, keeping the same path and API key. Shield counts records per credential and route over one minute. Ten responses of 50 records each pass. The next request gets **429** with `Retry-After` before it reaches your service. Use `--window 5m` to change the window.

**Try the [two-tool MCP demo](examples/mcp/).** After `list_customers` reaches 500 records, the same key can still run `tools/list` and `get_order`. Each single tool call has its own budget route, such as `/mcp/tool/list_customers`. Add **`--mcp-error-format jsonrpc`** to let an MCP SDK read the rejection as `McpError` with `error.data.retry_after` over HTTP 200. Add `--console-listen 127.0.0.1:8787` to inspect usage and temporarily allow one tool for one client.

These shortcuts change the running process only. Without a runtime file, `--max-records` selects the API preset. Stop the local proxy before starting the rollout below.

<a id="production-rollout"></a>

<a id="put-it-in-front-of-your-api-shadow-mode-first"></a>

### Roll out to production in shadow mode

With your API running on `:9000`, start Shield on `:8080`. The API preset tracks `Authorization` / `X-API-Key` and scopes limits to each route. For a working upstream, try the [MCP JSON and SSE demo](examples/mcp/).

```sh
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy

trailglass shield --runtime-config ./tg-deploy/runtime.json
```

Keep Shield in `shadow` while it observes representative traffic. Use `trailglass learn` to stage candidate thresholds, stop Shield cleanly to seal the history, then run `trailglass policy review` to check for new denials before switching to `enforce`. Follow the [rollout and rollback commands](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback). For MCP history, include the tool routes you plan to review in `--route-templates`.

### Check a saved response offline

Use the generated configuration and one saved file. Trailglass infers JSON, CSV, NDJSON/JSONL and MCP SSE by extension (or set `--response-content-type` explicitly).

```sh
trailglass rules test --runtime-config ./tg-deploy/runtime.json \
  --path /api/customers --response-body ./response.json --response-copies 10
```

Swap in `./response.csv` or use `--path /mcp --response-body ./response.sse`. Check **Media type** and **Truncated** before relying on a zero count.

## Live operator console

Inspect per-credential export budgets, truncation/skip quality, and latency in real time — and grant expiring single-`(client, route)` temporary allowances directly from any `Limited · 429` row without weakening other routes or protections:

<p>
  <img src="docs/assets/war-room.png" width="100%" alt="Trailglass live operator console showing 3-mode comparison (Shadow 1,000/1,000, Challenge 1,000/1,000, Enforce 500/1,000), route-scoped 429 limits, Allow controls, and 54 µs p50 decision latency." />
</p>

<a id="gateway-capability-matrix"></a>

## Deployment options

| Mode | Records | Bytes | Request & MCP | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Shield proxy** (`shield`) | Full | Full | Full | Drop-in inline reverse proxy |
| **Go middleware** ([example](examples/middleware-go)) | Full | Full | Full | In-process Go `http.Handler` |
| **Envoy** ([example](examples/envoy)) | — | Full | Full | `ext_authz` + Lua observer |
| **Nginx / Traefik** ([Nginx](examples/nginx), [Traefik](examples/traefik)) | Callback | Callback | Full | Request-only or `/v1/observe` |

> [!NOTE]
> A page limit rejects the request that reaches it before forwarding. Record and byte counts settle after delivery and affect **subsequent requests**. Keep per-object authorization and hard query caps at your origin ([operational limits](docs/limitations.md)).

<a id="architecture"></a>

## Go deeper

- **Architecture & security** — [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md) · [Security policy](SECURITY.md)
- **Rollout & operations** — [Deployment guide](docs/integration.md) · [MCP rules](docs/integration.md#mcp-and-json-rpc-20-rules) · [Command reference](docs/integration.md#command-reference) · [Helm values](examples/helm/values-api.yaml) · [Grafana](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)
- **Verification & benchmarks** — Run `trailglass eval --compare` ([evaluation](docs/evaluation.md#tls-loopback-evaluation)), the [external-client lab](benchmarks/real-world-lab/README.md), or the [load & Redis/Valkey recovery test](benchmarks/load-test/README.md)
- <a id="supply-chain-and-distribution"></a>**Supply chain** — Every [release](https://github.com/0xauditx/trailglass/releases) ships with `SHA256SUMS`, provenance attestations, and SPDX ([verification steps](docs/integration.md#supply-chain-and-artifact-verification))
- <a id="passive-blast-radius-replay"></a>**Offline replay** — Simulate containment impact on historical logs with `trailglass demo --seed 42 --no-serve` ([passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay))
- **Contracts & project** — [OpenAPI](schemas/openapi.yaml) · [JSON schemas](schemas/runtime_config.schema.json) · [PR review workflow](examples/ci/policy-review.yml) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
