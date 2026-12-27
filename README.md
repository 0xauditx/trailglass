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

Trailglass puts an export budget on authenticated HTTP APIs and HTTP MCP endpoints. It runs as a single static Go reverse proxy with zero external Go dependencies, observing returned records and bytes so one credential cannot quietly drain a dataset behind ordinary HTTP 200 responses.

## Observe your API

[Install a verified binary](#supply-chain-and-distribution) or [build from source](#local-demo).
With your API listening on port 9000, start Shield in a separate terminal.

```sh
trailglass shield \
  --upstream http://127.0.0.1:9000 \
  --mode shadow \
  --credential-headers default \
  --console-listen 127.0.0.1:8787
```

This quickstart and the API preset both start in **shadow**, which observes exports without blocking. When you switch to **enforce**, the rules differ.

- **Defaults** challenge API clients with proof of work (`pow`) and block the whole identity (`identity`, `403`) at exhaustion.
- **[`init --preset api`](#production-rollout)** records warnings only (`observe`) and limits just the exhausted route (`route`, `429`).

Send requests with `Authorization` or `X-API-Key` through `http://127.0.0.1:8080/`.
Open [http://127.0.0.1:8787/](http://127.0.0.1:8787/) to see per-credential export volume and `would_block` decisions live.

## Verify a response offline

Save an API or MCP response body locally, then check its record count, wire bytes and projected limits without starting a server.

```sh
trailglass rules test --path /api/customers --response-body ./response.json --response-copies 10
```

JSON is the default. For CSV or SSE, set `--response-content-type` to `text/csv` or `text/event-stream`. The projection starts with an empty window and excludes page counts.

## Live console preview

![Trailglass live operator console showing Route limited 429, pagination counts, isolated decoy rows and runtime metrics](docs/assets/war-room.png)

Track live export budgets, route-scoped `429` limits, shadow `would_block` decisions and inspection quality.

## How it works

<a id="architecture"></a>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img src="docs/assets/architecture.svg" alt="Page 10 settles at 500/500 records. Page 11 returns 429 Too Many Requests with Retry-After and 0 origin hits, while GET /api/orders returns 200 OK for the same API key." width="100%">
</picture>

[Shield](docs/architecture.md#d10-admission-and-settlement) inspects a 64 KiB raw prefix, caps gzip expansion at 256 KiB and meters bytes to EOF.
Budgets limit **subsequent requests** and cannot cut off an already-streaming response, so [enforce authorization and export caps at the origin](docs/limitations.md).

## Synthetic comparison

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/exfil-comparison-dark.svg">
  <img src="docs/assets/exfil-comparison.svg" alt="Of 1,000 requested records, shadow and challenge-only return 1,000 each. Enforce returns 500." width="100%">
</picture>

Run `trailglass eval --compare` to reproduce the [local TLS comparison](docs/evaluation.md#tls-loopback-evaluation).
In S3 the client solves the proof of work on page 6. Only enforce stops the export at page 11.

The [external-client lab](benchmarks/real-world-lab/README.md) tests two API keys behind a shared NAT.
After one key receives 403, the other still receives 200 on the same route.
Use the [load test](benchmarks/load-test/README.md) to measure throughput and concurrent streams.

## Local demo

Free port 8787 by stopping the Shield console first. Build from the repository root with Go 1.24+ or run only the last line with an installed binary.

```sh
make build
export PATH="$PWD/build:$PATH"
trailglass demo --live
```

Open [the simulator](http://127.0.0.1:8787/) and run **API Data Drain (D10)** in each mode.

## Gateway capability matrix

Shield and the Go middleware count records and bytes. The Envoy Lua example reports bytes and status only.
Nginx and Traefik need a separate response reporter.
See the [full gateway matrix](docs/integration.md#gateway-capability-matrix) and [callback routing](docs/integration.md#response-observation).

## MCP tool & export budgets

D11 limits tool-call rates and flags sensitive tools in [behaviors.json](rules/behaviors.json), while D10 meters business records returned inside MCP `result.structuredContent`, serialized JSON `result.content[].text` and `result.contents[]` (JSON, NDJSON and CSV) over JSON, gzip and Streamable HTTP SSE without double-counting dual structured + text payloads.
[Test a JSON-RPC request offline](docs/integration.md#mcp-and-json-rpc-20-rules) before deploying.
Method and tool checks require a readable request body.

## Production rollout

Bootstrap an API-friendly deployment (`shadow`, credential correlation, explicit route templates, history capture, route-scoped `429` limits and observe-only API warnings):

```sh
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy
trailglass doctor --runtime-config ./tg-deploy/runtime.json
```

Calibrate overrides with `trailglass learn`, then run `trailglass policy review --history ./tg-deploy/history --candidate-dir ./review/candidate --fail-on-denial-regression --require-complete` to catch per-route/per-client denial regressions, scope escalations (`429 → 403`) and exposure trade-offs before switching to `enforce`.
Once enforcing, operators can filter `Export budgets` by `All`, `Limited` or `Allowed` and grant or revoke a scoped, auditable temporary D10 route allowance directly from a `Limited · 429` row without weakening other routes, GraphQL policy, identity blocks or MCP protections.
For Kubernetes, start from [examples/helm/values-api.yaml](examples/helm/values-api.yaml). Follow the [rollout and rollback guide](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback) to stage rules and verify each replica.

## Supply chain and distribution

Choose a [release](https://github.com/0xauditx/trailglass/releases) and verify its checksums, attestations and SPDX inventory before installing.
Follow the [binary and container verification steps](docs/integration.md#supply-chain-and-artifact-verification).
For [Helm](docs/integration.md#kubernetes-with-helm), check the rendered image digest independently of the chart version.

## Passive Blast-Radius Replay

Run `trailglass demo --seed 42 --no-serve` to compare how many sessions each containment strategy would affect.
The [passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay) shows the expected counts and how to replay your own logs offline.

## Configuration and monitoring

- [OpenAPI](schemas/openapi.yaml) · [Runtime configuration](schemas/runtime_config.schema.json) · [Behavior rules](schemas/behaviors.schema.json)
- [Decision audit schema](schemas/decision_audit.schema.json) · [Policy review schema](schemas/policy_review.schema.json) · [PR review workflow](examples/ci/policy-review.yml)
- [Grafana dashboard](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)

## Reference

- [Architecture](docs/architecture.md) · [Live detectors](docs/integration.md#live-detectors) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md)
- [Deployment guide](docs/integration.md) · [Command reference](docs/integration.md#command-reference) · [Evaluation](docs/evaluation.md)
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
