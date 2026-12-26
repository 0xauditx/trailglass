<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="Trailglass — Stop data exfiltration hiding behind HTTP 200" width="100%">
</p>

<p align="center">
  <a href="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml"><img src="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/0xauditx/trailglass/releases/latest"><img src="https://img.shields.io/github/v/release/0xauditx/trailglass?color=58e4bf&label=release" alt="Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.24-87bbff?logo=go&logoColor=white" alt="Go 1.24"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/external_Go_deps-0-58e4bf" alt="Zero External Go Dependencies"></a>
  <a href="https://github.com/0xauditx/trailglass/pkgs/container/trailglass"><img src="https://img.shields.io/badge/ghcr.io-multi--arch-beacff" alt="GHCR Multi-Arch"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-fac369" alt="Apache-2.0"></a>
</p>

<p align="center">
  <a href="#30-second-interactive-demo"><b>30-Second Demo</b></a> ·
  <a href="#why-trailglass">Why Trailglass</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#mcp--json-rpc-20-guard-d11">MCP Guard (D11)</a> ·
  <a href="#enterprise-drop-in-rollout">Production Rollout</a> ·
  <a href="docs/integration.md">Deployment</a> ·
  <a href="docs/evaluation.md">Benchmarks</a>
</p>

---

**A compromised session or autonomous agent can drain your entire customer table through valid `200 OK` responses — even after solving a browser Proof-of-Work challenge.**

Trailglass is a **single static Go binary with zero external Go dependencies** that sits in front of your REST, GraphQL and MCP APIs (as a TLS reverse proxy or Envoy/Nginx/Traefik gatekeeper), **counts the records each session actually receives in streaming responses**, and cuts off the next request when its budget runs out — without disrupting office NATs, CI jobs, or legitimate users.

<p align="center">
  <img src="docs/assets/war-room.png" alt="Trailglass v5.1 Live War-Room Console with Interactive Attack Simulator, MCP Guard (D11), and D10 Byte/Record Baselines" width="100%">
</p>

## 30-Second Interactive Demo

Install a checksum-verified static binary (`linux`/`darwin`, `amd64`/`arm64`), pull the distroless container, or build from source:

```sh
# 1. Install (verifies SHA256SUMS before extracting)
curl -fsSL https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts/install.sh | sh

# 2. Launch the local War-Room with the interactive Attack-Defense Simulator
trailglass demo --live
```

Open **`http://127.0.0.1:8787/`** on your machine. Click **`▶ API Data Drain (D10)`** in **SHADOW**, switch to **CHALLENGE (PoW)** and click again, then switch to **ENFORCE** and click a third time — watch the exact same 20-page authenticated drain go from **1,000 leaked → 1,000 leaked (PoW solved) → 500 protected (HTTP 403)** live in front of you.

> Prefer containers or building from source? `docker pull ghcr.io/0xauditx/trailglass:latest` or `make build` (Go 1.24+, `go.mod` has **zero `require` statements**).

## Why Trailglass

<p align="center">
  <img src="docs/assets/exfil-comparison.svg" alt="Shadow vs Challenge-Only PoW vs Trailglass Enforce comparison" width="100%">
</p>

| Control you already run | Where its visibility stops | What Trailglass adds inline |
|---|---|---|
| **WAF** | Evaluates one request at a time; every page of an authorized export looks valid (`200 OK`). | **D10 Streaming Circuit Breaker** reserves capacity, counts returned JSON/gzip records across requests, and blocks page `N+1` + fires async session revocation. |
| **PoW / Bot Shields** | Proves a browser ran SHA-256 or solved a widget; grants no limit on how much data that session drains afterward. | A solved pass cookie suppresses repeat challenges while **D10 record budgets and D11 MCP tool limits still enforce**. |
| **Host EDR** | Blind to remote Playwright browsers, cloud attack agents, and external MCP clients. | Inspects TLS `JA4`/`JA4_c`, HTTP/GraphQL/MCP envelopes, and response volumes directly at the HTTP edge. |
| **Static Honeypots** | Isolated lures cannot contain an active production session; hack-back crosses legal boundaries. | **D06 Simulated Writes & Honey-Keys** stay 100% on your infrastructure, isolate synthetic writes even in `shadow`, and trigger scoped local containment on verified replay. |

<details>
<summary><b>See full 3-mode TLS comparison (<code>trailglass eval --compare</code>) and real OS-process benchmark (<code>curl</code> / <code>python3</code> / <code>node</code>)</b></summary>

Run locally anytime:

```sh
trailglass eval --compare
python3 benchmarks/real-world-lab/run_lab.py --binary build/trailglass
```

```text
TRAILGLASS · Local TLS comparison · Shadow observes only · Challenge-Only uses PoW
Scenario / metric                         Shadow       Challenge-Only   Trailglass Enforce
──────────────────────────────────────────────────────────────────────────────────────────
                             Sent Hits  429  403  Sent Hits  429  403  Sent Hits  429  403
S1  D08 Path sweep             50   50    0    0    50   35   15    0    50   24   15   11
S2  D09/D07 Tools + JA4_c       5    5    0    0     5    1    4    0     5    1    4    0
S3  D10 Gzip pagination        20   20    0    0    22   20    1    0    22   10    1   10
    Leaked / prevented                  1000 / 0             1000 / 0            500 / 500
    Session webhook                        false                false                 true
S4  D10 GraphQL                 3    3    0    0     3    2    1    0     3    1    1    1
    Delivered / prevented                 32 / 0               32 / 0               1 / 31
S5  D06/D02 Decoy               2    1    0    0     2    1    0    0     2    0    0    1
    Write / replay (hits)      201 (0) / 200 (1)    201 (0) / 200 (1)    201 (0) / 403 (0)
S6  Office NAT + CI            27   27    0    0    27   27    0    0    27   27    0    0
    Benign disrupted                      0 / 27               0 / 27               0 / 27
    P50 / overhead (ms)           0.285 / +0.130       0.267 / +0.145       0.321 / +0.183
S7  D11 MCP Guard               3    3    0    0     3    3    0    0     3    2    0    1
    Sensitive batch / D11    200 / webhook=false  200 / webhook=false   403 / webhook=true
7/7 enforce passed · Hits include replay · Sent includes PoW verification
Measured on local loopback evaluation harness only; validate in shadow mode on production traffic before enforcing.
```

In the separate external-process lab ([benchmarks/real-world-lab/](benchmarks/real-world-lab/README.md)), **42/42 real `curl`, `python3` and `node` requests** sharing `127.0.0.1` (18 browser-header SPA + 6 trusted CI + 18 native default-UA developer CLI requests) pass **100.0% with 0 HTTP 429s and 0 HTTP 403s** under Unprotected, Challenge-Only and Trailglass Enforce (`~0.5 ms` median proxy delta). Run `python3 benchmarks/real-world-lab/run_lab.py --enterprise` to verify 10 additional live external-process enterprise checks (shared-NAT `X-API-Key` isolation, gzip POST GraphQL/MCP, Streamable HTTP MCP SSE, GraphQL GET, CSV/NDJSON streaming D10 cutoff, and declarative exemptions). See [docs/evaluation.md](docs/evaluation.md) for methodology and synthetic boundaries.

</details>

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Trailglass v4.0 inline data plane architecture" width="100%">
</p>

### Detectors at a glance (`D05`–`D11`)

| Detector | What it catches | Safe-by-default boundary |
|---|---|---|
| **D05 · BOLA / Object Sweep** | High-velocity distinct object ID traversal paired with origin `401`/`403` denials. | Scoped to offending session (never bans office NAT peers). |
| **D06 · Honey-Key & Simulated Writes** | Synthetic read decoys (`/.env`, `/api/v1/mcp/tools`) and write decoys (`POST /api/v1/internal/tokens` → `201` synthetic `tg_hk_` token). | Enabled simulated writes isolate at `0` origin hits **even in `shadow` mode**; cross-worker replay links via D02 with automatic cache-fanout revocation. |
| **D07 · JA4_c Stack Contradiction** | Browser User-Agent claims contradicting TLS `JA4_c` profiles (Go/Python/curl/`go-mitmproxy`-style stacks) or missing browser headers. | Corroboration only — never blocks standalone. |
| **D08 · Path Sweep & Error Velocity** | High-cardinality cleaned paths + origin `4xx`/`500` bursts with automatic `429` discounting. | Needs no URL dictionary; self-throttled `429`s never feed the error counter. |
| **D09 · Multi-Toolchain Concurrency** | Known scanner/agent (`nuclei`, `ffuf`, `sqlmap`, `artex`, `norma`) mixed with a browser/tool behind one exit, or ≥4 distinct non-browser tool families in 5 min. | Challenge-only; normal developer office NATs (`Chrome` + `Firefox` + `curl` + `python3` + `node`) are **not** challenged. |
| **D10 · Streaming Exfil & GraphQL Breaker** | Streaming JSON, `text/csv`, `application/x-ndjson`, **Streamable HTTP / SSE (`text/event-stream` JSON/JSON-RPC frames for MCP `2025-03-26`)**, and gzip record/byte counting (custom `collection_keys`, optional `challenge_bytes`/`block_bytes`, bounded gzip POST + GraphQL `GET` query inspection, `Accept-Encoding` `br`/`zstd` normalized to `gzip`), pagination velocity, GraphQL introspection & alias bombs. | Window-bound idempotent budget leases pinned to the request rule snapshot across `SIGHUP`; settles outside the droppable telemetry queue; zero-delay chunk forwarding on SSE; `64 KiB` raw / `256 KiB` gzip prefix cap (`16 MiB` global limiter). |
| **D11 · MCP / JSON-RPC 2.0 Guard** | Tool-level governance for HTTP MCP / JSON-RPC 2.0 endpoints (`/mcp`, `/rpc`, `/jsonrpc`, `/messages`, custom `--mcp-paths`, or `MCP-Protocol-Version` headers, including gzip POST and Streamable HTTP SSE): batch-array bombs, `tools/list` recon bursts, `resources/read` & `prompts/get` metering, runaway `tools/call` loops, sensitive-tool budgets, explicit `blocked_tools`, and auxiliary `Mcp-Session-Id` HMAC tracking. | Bounded `16 KiB` body peek preserving exact POST bytes; per-RPC enforcement without session-wide bans; single-request D11 webhook alerts; never logs raw tool parameters or emits high-cardinality tool labels. |

## MCP / JSON-RPC 2.0 Guard (D11)

Enterprise AI gateways expose MCP tool servers over HTTP. Configure per-session tool budgets and sensitive/blocked tool rules declaratively in [rules/behaviors.json](rules/behaviors.json) and dry-test requests in `<1 ms`:

```sh
# Inspect active rule packs (profiles, D08–D11 limits, decoy routes, SHA-256 hash)
trailglass rules list

# Dry-test a request (including GraphQL / MCP POST bodies) against active packs in <1 ms
trailglass rules test --method POST --path /mcp \
  --header "Content-Type: application/json" \
  --body '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"export_customers"}}'
```

## Enterprise Drop-In Rollout

Go from zero to production in five commands — **zero restart required** when rotating TLS certificates, updating rules, or rotating SIEM audit logs:

```sh
# 1. Generate runtime.json, 0600 versioned keys.json, and editable rules/
trailglass init --upstream http://127.0.0.1:9000 --out ./tg-deploy

# 2. Pre-flight check: config, rules, keys, Redis ACL/mTLS/CA, audit_log, metrics_listen, exemption expiry & upstream decoy probes
trailglass doctor --runtime-config ./tg-deploy/runtime.json

# 3. Run in shadow mode with secret-file Redis, read-only metrics listener & SIEM audit log
trailglass shield --runtime-config ./tg-deploy/runtime.json \
  --store-url-file /var/run/trailglass/store/url \
  --metrics-listen :9090 \
  --credential-headers default \
  --audit-log ./tg-deploy/decisions.jsonl

# 4. Auto-calibrate per-route D10 budgets (auto-skips routes with >20% truncated responses)
trailglass learn --from-console http://127.0.0.1:8787 --output ./tg-deploy/behaviors.learned.json
mv ./tg-deploy/behaviors.learned.json ./tg-deploy/rules/behaviors.json

# 5. Zero-downtime reload: atomically reloads rules (pinned per in-flight request), TLS certs, and reopens --audit-log
kill -HUP <shield-pid>
```

- **Stateless APIs & Trust Isolation**: Opt-in `--credential-headers default` (or custom header lists) hashes `Authorization: Bearer` / `X-API-Key` with a purpose-separated HMAC into `ScopeCredential` — isolating office NAT peers and tracking rotating IPs while strictly preventing unverified credentials from triggering CAEP/IdP session revocation.
- **Declarative Fine-Grained Exemptions**: Define auditable `exemptions[]` in [rules/behaviors.json](rules/behaviors.json) (AND-matched on method, path/prefix, source CIDR at Edge, workload class, detector IDs, and optional RFC3339 expiry). Matched decisions emit `exemption_id` into the SIEM NDJSON audit log without forwarding raw IPs downstream or ever bypassing active blocks, `D03`, or `D06`.
- **Enterprise Redis / Valkey**: Mount credentials via `--store-url-file` (zero `argv`/env exposure), tune `--store-pool-size` (1–128), configure private PKI / client mTLS (`--store-ca-file`, `--store-tls-cert`, `--store-tls-key`), isolate outages with a built-in fast-fail circuit breaker, and sync multi-replica blocks via an O(delta) versioned Redis journal (`1-RTT` idle polls with automatic 30s reconciliation).
- **Kubernetes, Upstream mTLS & Zero-Drop Draining**: Dedicated read-only `--metrics-listen :9090` serves `/metrics`, `/healthz` (liveness), and `/readyz` (flips `503 draining` immediately on `SIGTERM` with configurable `--drain-delay` and `--shutdown-timeout`) while keeping the operator console strictly loopback-only. Shield supports private upstream CA & client mTLS (`--upstream-ca-file`, `--upstream-tls-cert`, `--upstream-tls-key`), `--preserve-host`, and low-cardinality upstream error classification (`trailglass_live_upstream_errors_total{reason="dns|connect|tls|timeout|canceled|other"}`). Import [deploy/grafana/trailglass-dashboard.json](deploy/grafana/trailglass-dashboard.json) (11 panels) and [deploy/prometheus/alerts.yml](deploy/prometheus/alerts.yml).
- **Existing Gateways (Envoy / Nginx / Traefik / Go)**: Use `trailglass authorize` with full v5.1 `/v1/observe` parity (records, bytes, truncation, exemptions, pinned snapshots), the [Envoy Lua response observer](examples/envoy/ext_authz_observe.yaml), or the zero-dependency [Go HTTP middleware](examples/middleware-go/gateway.go).
- **Deployment templates**: [Helm chart](charts/trailglass/values.yaml) · [Docker Compose + Valkey](examples/docker-compose/docker-compose.shield.yml) · [Hardened systemd unit](examples/systemd/trailglass.service) · [Envoy / Nginx / Traefik adapters](docs/integration.md#gateway-authorization).

<details>
<summary><b>CLI Reference & Passive Blast-Radius Replay</b></summary>

### Passive Blast-Radius Replay

Replay historical canonical, Nginx, Envoy, AWS ALB or Cloudflare logs offline to compare network vs session vs evidence-qualified containment before turning on enforcement:

```sh
trailglass demo --seed 42 --no-serve
```

```text
TRAILGLASS · enterprise-demo · seed 42 · 1024 sessions · PASSIVE / DRY RUN
01  Session A → B across exits · verified flow + independent policy violation · B only
02  Session C → D / E / F · marker_fanout_warning · contaminated link revoked
Strategy                Affected    Benign  Violations   Unknown Requests after
network                      384       383           1         0             6
session                        3         2           1         0             6
evidence_qualified             1         0           1         0             1
```

### Commands

| Command | Purpose |
|---|---|
| `init` | Create a private deployment directory (`runtime.json`, `0600` `keys.json`, editable `rules/`) |
| `doctor` | Pre-flight validator for config, rules, `0600` keys, Redis/Valkey ACL, TLS expiry and upstream decoy route probes |
| `rules list` / `rules test` | Print active rule pack hash/limits or dry-test HTTP/JA4 metadata offline in `<1 ms` |
| `learn` | Generate `rules.Compile`-validated D10 `route_overrides` from shadow `/api/live/profile` |
| `shield` | Inline HTTP/TLS reverse proxy (`--tls-cert`/`--tls-key` with `SIGHUP` hot-reload, `--audit-log FILE\|-`, `--console-listen`) |
| `authorize` | Inline gatekeeper for `envoy`, `nginx` or `traefik` with `/v1/observe` response accounting |
| `remediate` | Async Cloudflare Rules Lists, Nginx `geo`/`map`, CAEP session revocation and Slack/Feishu/webhook dispatcher (`--dry-run` default) |
| `eval` | Run local TLS verification suite (`--compare` for Shadow vs Challenge-Only vs Enforce, `--json`, `--output FILE`) |
| `demo` | `--live` for interactive War-Room + Attack-Defense Simulator (`--no-serve` for CI burst), or `--seed 42` for passive replay |
| `ingest` / `replay` / `serve` | Offline/streaming log ingestion (`canonical`, `nginx`, `envoy`, `nginx_combined`, `aws_alb`, `cloudflare_json`) and blast-radius replay |
| `bench` | 300k-session synthetic core/end-to-end/saturation benchmark (`--profile`, `--sessions`, `--seed`) |
| `marker mint` / `verify` | Signed cross-session flow markers (`pkg/marker`) |
| `version` | Print build version, commit, build time and Go runtime JSON |

Exit codes: `0` success, `2` invalid arguments/input, `3` failed verification, `1` other errors.

</details>

## Documentation & Resources

- [Deployment & operations guide](docs/integration.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Evaluation & benchmarks](docs/evaluation.md) · [Operational limits](docs/limitations.md)
- [External-process real-client lab](benchmarks/real-world-lab/README.md) · [Grafana dashboard](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 License](LICENSE)
