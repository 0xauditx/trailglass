<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-banner-dark.svg">
  <img src="docs/assets/hero-banner.svg" alt="Trailglass — Put a budget on API exports. GET /api/customers hits 500/500 and returns 429 Route limited with Retry-After while GET /api/orders returns 200 OK for the same API key." width="100%">
</picture>

<p align="center">
  <a href="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml"><img src="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/0xauditx/trailglass/releases/latest"><img src="https://img.shields.io/github/v/release/0xauditx/trailglass?label=release&amp;color=087F68" alt="Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.24%20%2F%200%20external%20deps-52525B" alt="Go 1.24 / 0 external deps"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-52525B" alt="Apache-2.0"></a>
</p>

**Stop valid API keys and AI agents from quietly draining your data.**

Trailglass is a single-binary Go reverse proxy (zero external Go dependencies) that puts **export budgets** — returned records, pages, and bytes — on authenticated HTTP APIs and MCP endpoints. It catches low-and-slow scraping and data exfiltration that look like ordinary `HTTP 200` traffic to standard rate limiters.

## Why rate limiting isn't enough

Traditional WAFs and rate limiters count **requests per second**. A compromised API key or runaway AI agent can paginate through `/api/customers` at 1 request/sec and empty your database behind completely normal `200 OK` responses.

| Scenario | Traditional rate limiter / WAF | Trailglass |
|---|---|---|
| Valid API key paginates `/api/customers` at 1 req/s | Lets every `200 OK` through until the table is drained | Counts returned **records & bytes**; returns `429` once the route budget (e.g., 500 records / 60s) is spent |
| One credential exhausts its `/api/customers` budget | IP ban or key-wide block breaks other endpoints or shared-NAT users | Limits **only** `/api/customers` (`429` + `Retry-After`) — `/api/orders` and other API keys stay `200 OK` |
| AI agent floods MCP tools or scrapes over SSE | Blind to JSON-RPC tool names and streaming payloads | Caps tool-call rates, blocks sensitive tools, and meters records inside MCP JSON/SSE responses |

> **Scope note:** Trailglass limits **subsequent requests** after a budget is reached and cannot cut off a response that is already streaming. Keep per-object authorization and hard query caps at your origin ([operational limits](docs/limitations.md)).

<a id="local-demo"></a>

## Try it in 30 seconds (no backend required)

The built-in simulator includes a mock API and live operator console, so you can see route-scoped export budgets in action before touching your own services.

**From source (Go 1.24+, zero external dependencies):**

```sh
git clone https://github.com/0xauditx/trailglass.git && cd trailglass
make build
./build/trailglass demo --live
```

**Or install a checksum-verified release binary (Linux / macOS):**

```sh
curl -fsSL https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts/install.sh | sh
trailglass demo --live
```

Open **[http://127.0.0.1:8787/](http://127.0.0.1:8787/)** and run **API Data Drain (D10)** in `Shadow`, `Challenge`, and `Enforce` modes.

![Trailglass live operator console showing Route limited 429, pagination counts, isolated decoy rows and runtime metrics](docs/assets/war-room.png)

<a id="architecture"></a>

## How it works

Suppose `/api/customers` has a budget of **500 records per 60s** per API key (50 records per page):

| Request | Response | Origin hits | What happened |
|---|---|---|---|
| Key A: `GET /api/customers?page=1..10` | `200 OK` | 10 | Forwarded untouched; Trailglass settles 500 records in the background |
| Key A: `GET /api/customers?page=11` | `429 Too Many Requests` | **0** | Route budget exhausted; returns `Retry-After` without hitting your API |
| Key A: `GET /api/orders` | `200 OK` | 1 | Route-scoped limit leaves unrelated endpoints working for the same key |
| Key B: `GET /api/customers` | `200 OK` | 1 | Budget is isolated per credential, even behind a shared office/NAT IP |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img src="docs/assets/architecture.svg" alt="Page 10 settles at 500/500 records. Page 11 returns 429 Too Many Requests with Retry-After and 0 origin hits, while GET /api/orders returns 200 OK for the same API key." width="100%">
</picture>

Trailglass streams responses straight through without buffering full bodies: it inspects a bounded **64 KiB** raw prefix (up to **256 KiB** expanded for gzip) to count records, releases the buffer immediately on long streams, and meters wire bytes to EOF. See the [architecture guide](docs/architecture.md#d10-admission-and-settlement).

## What Trailglass protects

- **REST & GraphQL APIs** — Counts returned records, pagination steps, and wire bytes across JSON, GraphQL (`edges`/`nodes`, alias and introspection checks), Elasticsearch (`hits.hits`), OData / Microsoft Graph (`value`), CSV (with or without headers), NDJSON, and gzip. Automatically normalizes outbound `Accept-Encoding` (`br`/`zstd` → `gzip`/`identity`) so compression does not silently hide exports.
- **AI Agents & MCP (Model Context Protocol)** — Enforces per-credential `tools/call` and `resources/read` velocity, JSON-RPC batch limits, discovery sweeps (`tools/list`), and sensitive/blocked tool rules ([behaviors.json](rules/behaviors.json)). Meters business records inside MCP `result.structuredContent`, serialized `result.content[].text`, and `result.contents[]` across JSON, gzip, and Streamable HTTP SSE without double-counting dual structured + text payloads.
- **Safe rollout before blocking** — Test any saved response file offline (`trailglass rules test`), observe real traffic in `shadow` mode, auto-calibrate per-route budgets (`trailglass learn`), preview denial regressions on captured history (`trailglass policy review`), and grant expiring single-`(client, route)` temporary allowances from the live console if a legitimate client hits a `429`.

<a id="production-rollout"></a>

## Protect your own API

Start in **shadow mode** (observes exports and logs `would_block` decisions without blocking traffic), calibrate budgets from real traffic, and preview enforcement impact before flipping to `enforce`.

### 1. Bootstrap and run in shadow mode

With your API listening on `http://127.0.0.1:9000` (stop the local demo first to free port `8787`):

```sh
# Generate an API-safe shadow config (credential tracking, route-scoped 429, observe-only warnings)
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy

# Verify configuration and upstream reachability
trailglass doctor --runtime-config ./tg-deploy/runtime.json

# Start proxying traffic on :8080 with the live console on :8787
trailglass shield --runtime-config ./tg-deploy/runtime.json
```

Send requests with `Authorization` or `X-API-Key` through `http://127.0.0.1:8080/` and watch live per-credential usage at [http://127.0.0.1:8787/](http://127.0.0.1:8787/).

### 2. Calibrate and review before switching to `enforce`

While Shield is running in `shadow` mode, generate candidate route budgets from live traffic, then stop Shield cleanly (Ctrl+C) to seal history and replay it offline:

```sh
mkdir -p ./review/candidate
cp -R ./tg-deploy/rules/. ./review/candidate/

# Calibrate per-route limits from observed shadow traffic
trailglass learn --from-console http://127.0.0.1:8787 \
  --rules-dir ./tg-deploy/rules \
  --output ./review/candidate/behaviors.json

# After stopping Shield, replay captured history to catch denial regressions before enforcing
trailglass policy review \
  --history ./tg-deploy/history \
  --candidate-dir ./review/candidate \
  --fail-on-denial-regression --require-complete
```

### 3. Verify any single response offline (no server needed)

Want to check how Trailglass counts your JSON, CSV, or MCP SSE payload before deploying anything?

```sh
trailglass rules test --path /api/customers --response-body ./response.json --response-copies 10
```

Set `--response-content-type` to `text/csv` or `text/event-stream` for CSV or SSE payloads. You can also [test an MCP JSON-RPC request offline](docs/integration.md#mcp-and-json-rpc-20-rules).

> **Defaults vs `--preset api`:** Running bare `trailglass shield --upstream ...` without `init --preset api` uses stricter defaults in `enforce` mode (proof-of-work challenges and identity-wide `403` blocks). For API workloads, start from `init --preset api` (or [examples/helm/values-api.yaml](examples/helm/values-api.yaml) on Kubernetes) and follow the [rollout and rollback guide](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback).

<a id="gateway-capability-matrix"></a>

## Deployment & gateway options

Trailglass can run inline as a reverse proxy (`shield`), as Go middleware, or as a gateway authorization service (`authorize`) behind Envoy, Nginx, or Traefik:

| Integration | Record counting | Byte metering | Request & MCP checks | Notes |
|---|---|---|---|---|
| **Shield reverse proxy** (`trailglass shield`) | Full | Full | Full | Drop-in inline proxy; zero app code changes |
| **Go middleware** ([examples/middleware-go](examples/middleware-go)) | Full | Full | Full | Embeds directly in Go HTTP services |
| **Envoy** ([examples/envoy](examples/envoy)) | Byte-only | Full | Full | Uses `ext_authz` + Lua response reporter |
| **Nginx / Traefik** ([examples/nginx](examples/nginx), [examples/traefik](examples/traefik)) | External observer needed | External observer needed | Full | Request-side checks out of the box; response metering needs a callback to `/v1/observe` |

See the [full gateway matrix](docs/integration.md#gateway-capability-matrix) and [response observation protocol](docs/integration.md#response-observation).

## Benchmarks & verification

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/exfil-comparison-dark.svg">
  <img src="docs/assets/exfil-comparison.svg" alt="Of 1,000 requested records, shadow and challenge-only return 1,000 each. Enforce returns 500." width="100%">
</picture>

Run `trailglass eval --compare` to reproduce the [local TLS evaluation](docs/evaluation.md#tls-loopback-evaluation): out of 1,000 requested records, `shadow` and `challenge` (where an automated client solves the proof of work) both return 1,000, while `enforce` caps delivery at 500 records.

- **External-client lab**: [benchmarks/real-world-lab](benchmarks/real-world-lab/README.md) — tests shared-NAT API key isolation and MCP 2025-06 SSE accounting against a real target API.
- **Load & recovery test**: [benchmarks/load-test](benchmarks/load-test/README.md) — measures sustained throughput, concurrent streams, and multi-window limit/recovery cycles with File, Redis 7, or Valkey 8 stores.

<a id="supply-chain-and-distribution"></a>

<details>
<summary><strong>Supply chain and distribution</strong> — checksums, provenance attestations, SPDX &amp; Helm</summary>

Every [GitHub release](https://github.com/0xauditx/trailglass/releases) publishes `SHA256SUMS`, build provenance attestations, and an SPDX inventory. Follow the [binary, container, and Helm verification steps](docs/integration.md#supply-chain-and-artifact-verification) before deploying to production, and verify the rendered image digest independently of the [Helm chart](docs/integration.md#kubernetes-with-helm) version.

</details>

<a id="passive-blast-radius-replay"></a>

<details>
<summary><strong>Passive Blast-Radius Replay</strong> — optional offline log analysis &amp; containment simulation</summary>

Trailglass also includes an isolated offline log-replay engine that never triggers live blocks. Run `trailglass demo --seed 42 --no-serve` to compare how many sessions each containment strategy would affect, or follow the [passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay) to replay your own logs offline.

</details>

## Documentation & reference

- **Core docs**: [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md) · [Deployment guide](docs/integration.md) · [Command reference](docs/integration.md#command-reference) · [Evaluation](docs/evaluation.md)
- **Schemas & CI**: [OpenAPI](schemas/openapi.yaml) · [Runtime config](schemas/runtime_config.schema.json) · [Behavior rules](schemas/behaviors.schema.json) · [Decision audit](schemas/decision_audit.schema.json) · [Policy review](schemas/policy_review.schema.json) · [PR review workflow](examples/ci/policy-review.yml)
- **Monitoring**: [Grafana dashboard](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)
- **Project**: [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
