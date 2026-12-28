<div align="center">

<img src="docs/assets/logo.svg" width="54" height="42" alt="Trailglass" />

# Trailglass

**Put a record-and-byte budget on HTTP APIs and MCP endpoints.**

A single-binary, zero-dependency Go reverse proxy that stops valid API keys and AI agents<br/>
from quietly draining your data behind ordinary `HTTP 200` responses.

<p>
  <a href="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/0xauditx/trailglass/ci.yml?branch=main&amp;label=CI&amp;color=087F68" alt="CI"></a>
  <a href="https://github.com/0xauditx/trailglass/releases/latest"><img src="https://img.shields.io/github/v/release/0xauditx/trailglass?label=release&amp;color=087F68" alt="Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.24%20%C2%B7%200%20deps-3F3F46" alt="Go 1.24 · 0 deps"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3F3F46" alt="Apache-2.0"></a>
</p>

<p>
  <a href="#local-demo">Try in 30s</a> &nbsp;&middot;&nbsp;
  <a href="#architecture">How it works</a> &nbsp;&middot;&nbsp;
  <a href="#production-rollout">Protect your API</a> &nbsp;&middot;&nbsp;
  <a href="#gateway-capability-matrix">Gateways</a> &nbsp;&middot;&nbsp;
  <a href="#documentation">Docs</a>
</p>

</div>

<br/>

<p align="center">
  <img src="docs/assets/war-room.png" width="100%" alt="Trailglass live operator console showing Shadow 1,000/1,000, Challenge 1,000/1,000, Enforce 500/1,000 and route-scoped 429 limits with 54 µs p50 decision latency." />
</p>

## Why rate limiting isn't enough

Traditional WAFs and rate limiters count **requests per second**. A leaked API key or runaway AI agent can paginate `/api/customers` at 1 req/s and empty your database while every response returns `200 OK`.

| Scenario | Rate limiter / WAF | Trailglass |
| :--- | :--- | :--- |
| Slow pagination with a valid key | Allows every `200 OK` until drained | Counts returned **records & bytes**; returns `429` at the route budget |
| One endpoint hits its export cap | IP or key ban breaks other routes | Limits **only** that route (`429` + `Retry-After`); other routes stay `200` |
| Shared office or NAT exit IP | IP throttle hits unrelated users | Isolates budgets per credential or session |
| AI agent scraping over MCP / SSE | Blind to JSON-RPC tools & payloads | Caps tool rates, blocks sensitive tools, and meters MCP records |

> [!NOTE]
> Trailglass limits **subsequent requests** after a budget is reached and cannot interrupt an already-streaming response. Keep per-object authorization and hard query caps at your origin ([operational limits](docs/limitations.md)).

<a id="architecture"></a>

## How it works

Suppose `/api/customers` has a budget of **500 records per 60s** per API key (50 records per page):

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (API key A)
    participant S as Trailglass Shield
    participant O as Origin API

    C->>S: GET /api/customers?page=10
    S->>O: Reserve 50 records & forward
    O-->>S: 200 OK (50 records)
    S-->>C: Stream response (500 / 500 settled)

    C->>S: GET /api/customers?page=11
    S-->>C: 429 Too Many Requests + Retry-After (0 origin hits)

    C->>S: GET /api/orders
    S->>O: Forward (route-scoped limit)
    O-->>S: 200 OK
    S-->>C: 200 OK (same API key unaffected)
```

Responses stream directly to the client without buffering full bodies: Trailglass inspects a bounded **64 KiB** prefix (up to **256 KiB** expanded for gzip) to count records, releases the buffer immediately on long streams, and meters wire bytes to EOF. See the [architecture guide](docs/architecture.md#d10-admission-and-settlement).

<a id="local-demo"></a>

## Try it in 30 seconds

The built-in simulator includes a mock API and live console — no backend required.

**From source** (Go 1.24+, zero external dependencies):

```sh
git clone https://github.com/0xauditx/trailglass.git
cd trailglass && make build
./build/trailglass demo --live
```

**Or install a checksum-verified binary** (Linux / macOS):

```sh
URL=https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts
curl -fsSL "$URL/install.sh" | sh
trailglass demo --live
```

Open **[http://127.0.0.1:8787/](http://127.0.0.1:8787/)** and click **API Data Drain (D10)** across `Shadow`, `Challenge`, and `Enforce` modes.

## What it protects

- **REST & GraphQL APIs** — Counts records, pagination steps, and wire bytes across JSON, GraphQL (`edges`/`nodes`, alias & introspection checks), Elasticsearch, OData / Microsoft Graph, CSV, NDJSON, and gzip. Automatically normalizes outbound `Accept-Encoding` so Brotli/zstd never silently hides exports.
- **AI Agents & MCP endpoints** — Enforces per-credential tool-call velocity, JSON-RPC batch caps, discovery sweeps, and sensitive/blocked tool policies ([behaviors.json](rules/behaviors.json)). Meters business records inside MCP structured, text, and resource payloads over JSON, gzip, and Streamable HTTP SSE without double-counting dual payloads.
- **Zero-guesswork rollout** — Verify any saved response locally (`rules test`), collect privacy-safe shadow history, auto-calibrate thresholds (`learn`), gate PRs on per-route denial regressions (`policy review`), and grant expiring single-route allowances from the console if a legitimate client hits `429`.

<a id="production-rollout"></a>

## Protect your own API

Start in **shadow mode** (observes traffic without blocking), calibrate limits from real usage, and replay captured history before turning on enforcement.

### 1. Start in shadow mode

With your API running on `http://127.0.0.1:9000` (stop the local demo first to free port `8787`):

```sh
# Bootstrap an API-safe shadow config (route-scoped 429, observe warnings)
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy

trailglass doctor --runtime-config ./tg-deploy/runtime.json
trailglass shield --runtime-config ./tg-deploy/runtime.json
```

Send requests with `Authorization` or `X-API-Key` through `http://127.0.0.1:8080/` and open [http://127.0.0.1:8787/](http://127.0.0.1:8787/) to inspect live usage.

### 2. Calibrate and review before enforcing

While Shield runs in `shadow`, calibrate candidate budgets from live traffic, then stop Shield (`Ctrl+C`) to seal history and verify zero regressions:

```sh
mkdir -p ./review/candidate
cp -R ./tg-deploy/rules/. ./review/candidate/

# Calibrate per-route budgets from live shadow traffic
trailglass learn \
  --from-console http://127.0.0.1:8787 \
  --rules-dir ./tg-deploy/rules \
  --output ./review/candidate/behaviors.json

# After stopping Shield, replay history to catch denial regressions
trailglass policy review \
  --history ./tg-deploy/history \
  --candidate-dir ./review/candidate \
  --fail-on-denial-regression --require-complete
```

### 3. Test a single response offline

Check how Trailglass counts a saved JSON, CSV, or MCP SSE response without starting a server:

```sh
trailglass rules test \
  --path /api/customers \
  --response-body ./response.json \
  --response-copies 10
```

Pass `--response-content-type text/csv` or `text/event-stream` for CSV or SSE payloads, or [test an MCP JSON-RPC request offline](docs/integration.md#mcp-and-json-rpc-20-rules).

> [!TIP]
> Running bare `trailglass shield` without `init --preset api` uses stricter defaults in `enforce` mode (proof-of-work challenges and identity-wide `403` blocks). For API workloads, start with `init --preset api` (or [examples/helm/values-api.yaml](examples/helm/values-api.yaml) on Kubernetes) and follow the [rollout & rollback guide](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback).

<a id="gateway-capability-matrix"></a>

## Deployment options

Run inline as a reverse proxy (`shield`), embed as Go middleware, or deploy as a gateway authorizer (`authorize`):

| Integration | Records | Bytes | Request & MCP | Mode |
| :--- | :---: | :---: | :---: | :--- |
| **Shield proxy** (`trailglass shield`) | Full | Full | Full | Drop-in inline proxy |
| **Go middleware** ([example](examples/middleware-go)) | Full | Full | Full | In-process Go HTTP |
| **Envoy** ([example](examples/envoy)) | — | Full | Full | `ext_authz` + Lua |
| **Nginx / Traefik** ([Nginx](examples/nginx), [Traefik](examples/traefik)) | Callback | Callback | Full | Request-only or `/v1/observe` |

See the [full gateway matrix](docs/integration.md#gateway-capability-matrix) and [response observation protocol](docs/integration.md#response-observation).

## Verification & extras

- **3-mode loopback evaluation** — Run `trailglass eval --compare` to verify 1,000 requested records across modes: `shadow` returns **1,000**, `challenge` (PoW solved) returns **1,000**, and `enforce` caps at **500** ([evaluation](docs/evaluation.md#tls-loopback-evaluation)).
- **Benchmarks** — Run the [external-client lab](benchmarks/real-world-lab/README.md) (shared-NAT isolation & MCP SSE) or the [load & recovery test](benchmarks/load-test/README.md) against File, Redis 7, or Valkey 8.
- <a id="supply-chain-and-distribution"></a>**Supply chain & distribution** — Every [release](https://github.com/0xauditx/trailglass/releases) ships with `SHA256SUMS`, build provenance attestations, and an SPDX inventory ([verification guide](docs/integration.md#supply-chain-and-artifact-verification) · [Helm](docs/integration.md#kubernetes-with-helm)).
- <a id="passive-blast-radius-replay"></a>**Passive blast-radius replay** — Analyze historical logs offline without touching live traffic via `trailglass demo --seed 42 --no-serve` ([passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay)).

## Documentation

| Topic | Links |
| :--- | :--- |
| **Design & security** | [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md) · [Security policy](SECURITY.md) |
| **Operations** | [Deployment guide](docs/integration.md) · [Command reference](docs/integration.md#command-reference) · [Evaluation](docs/evaluation.md) · [Grafana](deploy/grafana/trailglass-dashboard.json) · [Alerts](deploy/prometheus/alerts.yml) |
| **Contracts & CI** | [OpenAPI](schemas/openapi.yaml) · [Runtime config](schemas/runtime_config.schema.json) · [Behaviors](schemas/behaviors.schema.json) · [Policy review](schemas/policy_review.schema.json) · [PR workflow](examples/ci/policy-review.yml) |
| **Project** | [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 License](LICENSE) |
