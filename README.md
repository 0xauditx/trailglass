<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/wordmark-light.svg" />
  <img src="docs/assets/wordmark-light.svg" width="320" alt="Trailglass" />
</picture>

### Export budgets for HTTP APIs and MCP servers.

Stop valid API keys and runaway AI agents from quietly draining your data behind ordinary `HTTP 200` responses.

[![CI](https://img.shields.io/github/actions/workflow/status/0xauditx/trailglass/ci.yml?branch=main&style=flat-square&label=CI&color=0D9488)](https://github.com/0xauditx/trailglass/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/0xauditx/trailglass?style=flat-square&label=release&color=0D9488)](https://github.com/0xauditx/trailglass/releases/latest)
[![Go 1.24 · 0 deps](https://img.shields.io/badge/Go-1.24%20%C2%B7%200%20deps-1E293B?style=flat-square)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-1E293B?style=flat-square)](LICENSE)
[![Discussions](https://img.shields.io/badge/GitHub-Discussions-0F766E?style=flat-square)](https://github.com/0xauditx/trailglass/discussions)

[Quickstart](#quickstart) · [MCP Demo](examples/mcp/) · [How It Works](#architecture) · [Performance](#performance) · [Docs](docs/integration.md)

</div>

<p align="center">
  <img src="docs/assets/mcp-comparison.png" width="100%" alt="Before and after comparison against a 2,000-row SQLite MCP server: without Trailglass an agent exports all 2,000 customers across 40 pages; with Trailglass (--max-records 500) it stops at 500 records on McpError -32029, protecting 1,500 rows while tools/list and get_order keep returning 200 OK." />
</p>

## Why Trailglass?

Traditional rate limiters count **requests per second** — so a leaked API key or an over-eager AI agent can paginate at `1 req/s` and empty a table without ever tripping a limit. Trailglass sits inline in front of your API or MCP server, streams responses straight through, and enforces **returned record, page, and byte budgets** per credential, route, and MCP tool.

| Capability | Traditional RPS Limiter | Trailglass |
| :--- | :---: | :---: |
| Stops slow `1 req/s` table drains behind `HTTP 200` | ❌ | ✅ |
| Counts streamed records (JSON, GraphQL, CSV, NDJSON, SSE) | ❌ | ✅ |
| Isolates MCP budgets per tool (`/mcp/tool/<name>`) | ❌ | ✅ |
| Returns SDK-readable `McpError -32029` with `retry_after` | ❌ | ✅ |
| One-click temporary `Allow` for one `(client, route)` | ❌ | ✅ |
| Safe `Shadow → Learn → Policy review` rollout before enforcing | ❌ | ✅ |

<a id="architecture"></a>

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture.svg" />
  <img src="docs/assets/architecture.svg" width="100%" alt="Trailglass inline proxy sits between AI agents / API clients and upstream MCP servers / HTTP APIs, streaming response prefixes (64 KiB cap) to count records per key and tool before enforcing 429 or McpError -32029 with zero origin code changes." />
</picture>

<a id="local-demo"></a>

## Quickstart

### 1. Protect any API or MCP server in one command

Install the single binary on Linux or macOS, then put Shield in front of any service on `:9000` — no config files or `init` step required:

```sh
curl -fsSL \
  https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts/install.sh | sh
```

```sh
trailglass shield \
  --upstream http://127.0.0.1:9000 \
  --max-records 500 \
  --mode enforce \
  --mcp-error-format jsonrpc \
  --console-listen 127.0.0.1:8787
```

Point your client or AI agent at **`http://127.0.0.1:8080`** using the same path and `Authorization` / `X-API-Key` header:

- **Per-tool isolation** — MCP `tools/call` budgets scope automatically to `/mcp/tool/<name>`. When `list_customers` hits `500/500`, `tools/list` and `get_order` keep returning `200 OK`.
- **Agent-readable refusals** — With `--mcp-error-format jsonrpc`, MCP SDKs receive a structured `McpError -32029` with `retry_after` (omit the flag for standard `HTTP 429`).
- **Live control** — Open **[127.0.0.1:8787](http://127.0.0.1:8787/)** to inspect usage and grant an expiring temporary `Allow` on a single tool or route.

### 2. Try the 10-second demo (no backend required)

Run the **zero-dependency SQLite MCP comparison** (2,000 customers, 500 orders) from a local checkout:

```sh
git clone https://github.com/0xauditx/trailglass.git
cd trailglass && make build
python3 examples/mcp/agent_demo.py
```

Or run the self-contained terminal benchmark directly via Docker:

```sh
docker run --rm ghcr.io/0xauditx/trailglass:6.13.0 \
  demo --live --once
```

<a id="production-rollout"></a>

<a id="put-it-in-front-of-your-api-shadow-mode-first"></a>

### 3. Production rollout (shadow mode first)

For production APIs, start in `shadow` mode, calibrate baselines from live traffic, and replay captured history before enforcing:

```sh
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy

trailglass shield --runtime-config ./tg-deploy/runtime.json
```

Then run `trailglass learn` and `trailglass policy review --fail-on-denial-regression` to verify zero unintended denials ([full rollout & Helm guide](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback)).

<details>
<summary><strong>Offline response testing, interactive demo &amp; install notes</strong></summary>

- **Test any saved JSON, CSV, NDJSON, or MCP SSE file offline** (media type inferred by extension):
  ```sh
  trailglass rules test \
    --runtime-config ./tg-deploy/runtime.json \
    --path /api/customers \
    --response-body ./response.json \
    --response-copies 10
  ```
- **Interactive browser simulator**: Run `trailglass demo --live` locally and open [http://127.0.0.1:8787/](http://127.0.0.1:8787/) (the console binds to loopback for safety, so run the local binary rather than Docker port publishing).
- **Building from source**: Requires Go 1.24+ (zero external dependencies). Add `$PWD/build` to `PATH` after `make build`, and avoid `go install github.com/0xauditx/trailglass/cmd/trailglass@latest` (Go module major-version resolution selects `v1.0.0`).

</details>

## Live operator console

Inspect real-time record and byte budgets per `(client, route)` or `(client, MCP tool)` and grant expiring single-route temporary allowances directly from any `Limited · 429` row:

<p align="center">
  <img src="docs/assets/war-room.png" width="100%" alt="Trailglass live operator console running against the SQLite MCP server: /mcp/tool/list_customers is at 500/500 Limited · 429 with an Allow control, while another key at 250/500, /mcp/tool/get_order at 2/500, and /api/orders at 1/500 remain Allowed at 50 µs p50 decision latency." />
</p>

## Performance

| Metric | Measured Result | Notes |
| :--- | :--- | :--- |
| **Decision latency** | `~54 µs` p50 / `~99 µs` p99 | Zero full-body buffering |
| **External Go dependencies** | `0` | Pure Go 1.24 stdlib single binary |
| **Prefix inspection cap** | `64 KiB` raw / `256 KiB` gzip | Streams straight through to caller |
| **Durable single-node load** | `1,048+ RPS` · `0` degraded | Sync group-commit file store |
| **Distributed state** | Memory · File · Redis / Valkey | Atomic Lua reservation & settlement |

Reproduce locally with `trailglass eval --compare` ([evaluation](docs/evaluation.md#tls-loopback-evaluation)), the [external-client lab](benchmarks/real-world-lab/README.md), or the [load & Redis/Valkey test](benchmarks/load-test/README.md).

<a id="gateway-capability-matrix"></a>

## Deployment options

| Mode | Records | Bytes | Request & MCP | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Shield proxy** (`shield`) | Full | Full | Full | Drop-in inline reverse proxy |
| **Go middleware** ([example](examples/middleware-go)) | Full | Full | Full | In-process Go `http.Handler` |
| **Envoy** ([example](examples/envoy)) | — | Full | Full | `ext_authz` + Lua observer |
| **Nginx / Traefik** ([Nginx](examples/nginx), [Traefik](examples/traefik)) | Callback | Callback | Full | Request-only or `/v1/observe` |

> [!NOTE]
> A page limit rejects the request that reaches it before forwarding. Record and byte counts settle after delivery and stop **subsequent requests**. Keep per-object authorization and hard query caps at your origin ([operational limits](docs/limitations.md)).

## Documentation & project

| Area | Links |
| :--- | :--- |
| **Guides** | [Deployment & Rollout](docs/integration.md) · [MCP Walkthrough](examples/mcp/) · [MCP Rules](docs/integration.md#mcp-and-json-rpc-20-rules) · [CLI Reference](docs/integration.md#command-reference) |
| **Architecture & Security** | [Architecture](docs/architecture.md) · [Threat Model](docs/threat-model.md) · [Operational Limits](docs/limitations.md) · [Security Policy](SECURITY.md) |
| **Operations** | [Helm Values](examples/helm/values-api.yaml) · [Docker Compose](examples/docker-compose/) · [Grafana Dashboard](deploy/grafana/trailglass-dashboard.json) · [Prometheus Alerts](deploy/prometheus/alerts.yml) |
| **Supply Chain & Replay** | <a id="supply-chain-and-distribution"></a>[Releases, SBOM & Attestations](docs/integration.md#supply-chain-and-artifact-verification) · <a id="passive-blast-radius-replay"></a>[Offline Blast-Radius Replay](docs/integration.md#optional-passive-telemetry-and-replay) |
| **Contracts & Community** | [OpenAPI](schemas/openapi.yaml) · [JSON Schemas](schemas/runtime_config.schema.json) · [PR Policy Gate](examples/ci/policy-review.yml) · [Changelog](CHANGELOG.md) · [Discussions](https://github.com/0xauditx/trailglass/discussions) |
