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

### Try the interactive simulator (no backend required)

Build from source with Go 1.24+ (zero external dependencies) — or grab a checksum-verified Linux/macOS binary via [scripts/install.sh](scripts/install.sh) or [Releases](https://github.com/0xauditx/trailglass/releases):

```sh
git clone https://github.com/0xauditx/trailglass.git
cd trailglass && make build
./build/trailglass demo --live
```

Open **[http://127.0.0.1:8787/](http://127.0.0.1:8787/)** and run **API Data Drain (D10)** across `Shadow`, `Challenge`, and `Enforce` modes.

<a id="production-rollout"></a>

### Put it in front of your API (shadow mode first)

Generate an API-safe config (`shadow` mode, `Authorization` / `X-API-Key` tracking, route-scoped `429` limits) and start proxying `:8080 → :9000`:

```sh
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy

trailglass shield --runtime-config ./tg-deploy/runtime.json
```

Before switching to `enforce`, calibrate thresholds with `trailglass learn` and replay captured shadow traffic with `trailglass policy review` to verify zero denial regressions ([full rollout & Kubernetes Helm guide](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback)).

To check how Trailglass counts any single saved JSON, CSV, or MCP SSE response without starting a server:

```sh
trailglass rules test \
  --path /api/customers \
  --response-body ./response.json \
  --response-copies 10
```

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
> Trailglass limits **subsequent requests** after a budget is reached and cannot interrupt an already-streaming response. Keep per-object authorization and hard query caps at your origin ([operational limits](docs/limitations.md)).

<a id="architecture"></a>

## Go deeper

- **Architecture & security** — [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md) · [Security policy](SECURITY.md)
- **Rollout & operations** — [Deployment guide](docs/integration.md) · [MCP rules](docs/integration.md#mcp-and-json-rpc-20-rules) · [Command reference](docs/integration.md#command-reference) · [Helm values](examples/helm/values-api.yaml) · [Grafana](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)
- **Verification & benchmarks** — Run `trailglass eval --compare` ([evaluation](docs/evaluation.md#tls-loopback-evaluation)), the [external-client lab](benchmarks/real-world-lab/README.md), or the [load & Redis/Valkey recovery test](benchmarks/load-test/README.md)
- <a id="supply-chain-and-distribution"></a>**Supply chain** — Every [release](https://github.com/0xauditx/trailglass/releases) ships with `SHA256SUMS`, provenance attestations, and SPDX ([verification steps](docs/integration.md#supply-chain-and-artifact-verification))
- <a id="passive-blast-radius-replay"></a>**Offline replay** — Simulate containment impact on historical logs with `trailglass demo --seed 42 --no-serve` ([passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay))
- **Contracts & project** — [OpenAPI](schemas/openapi.yaml) · [JSON schemas](schemas/runtime_config.schema.json) · [PR review workflow](examples/ci/policy-review.yml) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
