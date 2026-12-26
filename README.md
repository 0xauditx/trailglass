# Trailglass — Real-Time Agentic Attack Behavioral IPS & API Exfiltration Circuit Breaker

Stop autonomous attacks on HTTP APIs as they unfold, from high-cardinality path sweeps and mixed toolchains to authenticated headless browsers draining records through successful requests. Single static Go binary, **zero external Go dependencies**, runs alongside your existing WAF, EDR and application authorization.

![Trailglass Live Shield War-Room Console](docs/assets/war-room.png)

| Protection | What happens on live traffic |
|---|---|
| **Real-Time Shield** · `shield` | Reverse proxy HTTP or terminate TLS. Challenge suspicious behavior, isolate decoys and block a session behind a shared exit. |
| **Gateway Gatekeeper** · `authorize` | Return inline decisions to Envoy, Nginx or Traefik. Pair with trusted response observations for record accounting. |
| **Response-Aware API Exfiltration Circuit Breaker** · D10 | Reserve capacity before admission, count records in streaming JSON or gzip responses and stop subsequent REST or GraphQL requests even after proof of work succeeds. |
| **Community Rule Packs & Dry-Test CLI** · [rules/](rules/behaviors.json) | Tune behavior, client profiles and simulated routes in JSON. Inspect or test rules with `trailglass rules list\|test` and hot-reload rules, TLS certs and audit logs via `SIGHUP`. |
| **Observability & SIEM Audit** · [deploy/](deploy/grafana/trailglass-dashboard.json) | Emit opaque SIEM/ECS NDJSON decision logs (`--audit-log`), low-cardinality per-detector Prometheus metrics, Grafana dashboard and Alertmanager rules. |
| **Active Dynamic Remediation** · `remediate` | Dispatch scoped blocks to Cloudflare Rules Lists or Nginx `geo`, request session revocation and notify responders. External writes require explicit opt-in. |

[Quickstart](#quickstart) · [Deployment](docs/integration.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Evaluation](docs/evaluation.md) · [Limitations](docs/limitations.md)

## Why Trailglass exists

A valid session can request page after page of customer data. Every response can be `200 OK`. An automated client such as a Playwright-controlled browser can complete a JavaScript proof of work and keep reading. The useful question for an intrusion prevention system (IPS) is **how much data has this session already received, and should the next page reach the origin?**

| Existing control | Where visibility or authority ends | What Trailglass adds |
|---|---|---|
| Web application firewall (WAF) | A per-request rule can accept every page of an authorized export. | D10 accounts for response volume across requests by scope and route. |
| Endpoint detection and response (EDR) | A remote browser may run on hardware outside the defender’s control. | The HTTP edge sees requests, denials and returned records. |
| Proof-of-work (PoW) bot shields such as Anubis | A solved challenge demonstrates computational work. It confers no entitlement to bulk access. | A pass can suppress a repeat challenge while the record budget still applies. |
| Static detection rule repositories | Rules need an execution engine, state and an enforcement point. | Live workers evaluate windows and apply scoped decisions inline. |
| Honeypots and active countermeasures | An isolated lure alone cannot restrict a production session. Acting on third-party systems can exceed legal authority. | Synthetic routes stay on infrastructure you control. Verified Honey-Key submissions can trigger local containment. No hack-back. |

### Three signals worth separating

- **D08 · Path Sweep & Error-Velocity.** Count distinct cleaned paths and selected origin errors together. No enterprise URL dictionary is required. Discounting 429s prevents throttling from feeding the error counter.
- **D09 · Multi-Toolchain Concurrency.** Detect a known security scanner or automated agent mixed with a browser or other tooling behind one exit, or four distinct non-browser tool families within five minutes. Normal office NAT traffic (`Chrome`, `Firefox`, `curl`, `python3`, `node` without scanner/agent signals) is not challenged. D09 can challenge only. Separately, D07 can flag a browser claim paired with the supplied `go-mitmproxy`-style `JA4_c` sample `ab7e3b40a677`. The sample cannot identify a tool or authorize a block.
- **D10 · API Exfiltration.** In the [TLS evaluation](docs/evaluation.md#tls-loopback-evaluation), the client solved the challenge on page 6. Page 10 brought delivery to 500 records and triggered a webhook before page 11. The remaining 500 records stayed at the origin. This is a circuit breaker. Bytes already streamed cannot be recalled.

## Quickstart

Install a checksum-verified static binary (`linux`/`darwin`, `amd64`/`arm64`), pull the multi-arch container image, or build locally with Go 1.24+ ([go.mod](go.mod) has zero external requirements):

```sh
# Option 1: verified static binary (checks SHA256SUMS before extracting)
curl -fsSL https://raw.githubusercontent.com/0xauditx/trailglass/main/scripts/install.sh | sh

# Option 2: multi-arch distroless OCI image
docker pull ghcr.io/0xauditx/trailglass:latest

# Option 3: build from source
make build
export PATH="$PWD/build:$PATH"
```

Run the 3-mode TLS loopback comparison (`Shadow` vs `Challenge-Only PoW` vs `Trailglass Enforce`) and the 10-scenario live HTTP demo locally:

```sh
trailglass eval --compare
trailglass demo --live --no-serve
```

`eval --compare` runs six TLS scenarios across all three modes on loopback, showing concretely why Proof-of-Work alone (`Challenge-Only`) still leaks all 1,000/1,000 paginated customer records after one solved challenge while `Trailglass Enforce` stops delivery at 500/1,000 with 0/27 benign disruptions. See the [evaluation guide](docs/evaluation.md#tls-loopback-evaluation) and the separate external-process `curl`/`python3`/`node` lab ([benchmarks/real-world-lab/](benchmarks/real-world-lab/README.md), **42/42 valid, 0 HTTP 429/403** across browser SPA, trusted CI and native developer NAT traffic).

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
6/6 enforce passed · Hits include replay · Sent includes PoW verification
Measured on local loopback evaluation harness only; validate in shadow mode on production traffic before enforcing.
```

`demo --live --no-serve` runs a 10-scenario HTTP demonstration covering D05, D06 (Honey-Key + Simulated Write), D08, D09, D10 (gzip pagination + GraphQL batch), PoW recovery, cache fanout auto-revocation and operator unblock:

```text
TRAILGLASS · LIVE SHIELD · loopback HTTP
PASS  Office NAT + CI + AI   24/24 HTTP 200 · 0 disruptions
PASS  A  Honey-key replay    200 decoy → 403 block · 0 origin hits · workers linked
PASS  B  D05 object sweep    12 origin denials → 429 proof → session block
PASS  C  Browser recovery    14-bit proof → 303 pass cookie → 200 products
PASS  D  Cache fanout        1 link revoked · both readers allowed
PASS  E  Operator unblock    403 → 200 · Nginx entry removed
PASS  F  D06 simulated write 201 synthetic key · 0 origin hits
PASS  G  D08 path sweep      404 → 429 → 403 · active session block
PASS  H  D09 toolchain       4 concurrent clients → 429 challenge
PASS  I  D10 gzip + GraphQL  500/600 delivered · page 11 → 403 · 31 aliases → 403 (0 origin hits)
10/10 passed · 92 origin hits · 5 webhook deliveries · 0 degraded
```

These are synthetic checks. Neither run measures a production false-positive rate. For the interactive version run `trailglass demo --live` and open `http://127.0.0.1:8787/` on a trusted machine. The demo grants local visitors access to disposable fixtures. Stop with Ctrl-C.

### Enterprise drop-in rollout (init → doctor → shadow → learn → enforce)

Generate a private deployment directory (`runtime.json`, `0600` versioned `keys.json` and editable `rules/`), validate upstream reachability and decoy non-collision before serving traffic, then calibrate per-route D10 budgets automatically from observed shadow traffic:

```sh
# 1. Initialize config, 0600 keystore and rule packs
trailglass init --upstream http://127.0.0.1:9000 --out ./tg-deploy

# 2. Run pre-flight checks (config, keys, Redis, TLS, upstream & decoy collision probes)
trailglass doctor --runtime-config ./tg-deploy/runtime.json

# 3. Start Shield in shadow mode with SIEM decision audit logging
trailglass shield --runtime-config ./tg-deploy/runtime.json --audit-log ./tg-deploy/decisions.jsonl

# 4. Calibrate per-route D10 exfiltration budgets from shadow traffic & hot-reload atomically
#    (SIGHUP reloads rules, rotates TLS certificates, and reopens --audit-log with zero downtime)
trailglass learn --from-console http://127.0.0.1:8787 --output ./tg-deploy/behaviors.learned.json
mv ./tg-deploy/behaviors.learned.json ./tg-deploy/rules/behaviors.json
kill -HUP <shield-pid>

# 5. Dry-test any request metadata against active rule packs in <1 ms
trailglass rules test --rules-dir ./tg-deploy/rules --ua "Mozilla/5.0 Chrome/131" \
  --ja4 "t13d1516h2_8daaf6152771_ab7e3b40a677" --method POST --path /api/v1/internal/tokens --enable-simulated-writes
```

Review `would_action` on the loopback console (`http://127.0.0.1:8787/`) before advancing from `shadow` to `challenge` to `enforce`. **Opted-in simulated writes are isolated even in shadow.** Leave them disabled until `trailglass doctor` confirms zero route collisions.

### Deploy and operate

Use [one runtime configuration](examples/config/trailglass.runtime.example.json) with `--runtime-config`. Choose a private `--state-dir` for a versioned `0600` keystore and single-writer file storage. For replicas, provision matching keys and a standalone Redis or Valkey endpoint via `--store-url` (supports both legacy `redis://:pass@host:6379/0` and Redis 6+ / Valkey ACL `rediss://user:pass@host:6379/0`). Import the [Grafana dashboard](deploy/grafana/trailglass-dashboard.json) and [Prometheus alert rules](deploy/prometheus/alerts.yml) to monitor per-detector hits, D10 records/skips, decision latency and audit log health.

Follow the [rollout guide](docs/integration.md) for [Helm](charts/trailglass/values.yaml), [systemd](examples/systemd/trailglass.service), [Valkey + Shield Compose](examples/docker-compose/docker-compose.shield.yml) and [dynamic external blocking](docs/integration.md#dynamic-remediation).

## Pre-Deployment Shadow Validation & Blast-Radius Replay

Use live shadow decisions to tune protections. Separately, replay historical evidence to compare the reach of network, session and evidence-qualified plans. Only an independent trusted policy violation can qualify a session for replay review. Shared marker links can be revoked when a cache distributes the same response. Replay never dispatches a block.

```sh
./build/trailglass demo --seed 42 --no-serve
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

Here a network action would affect 383 labeled benign sessions. The qualified plan selects only B. See the [offline benchmark methodology](docs/evaluation.md#offline-benchmarks) for `bench` throughput, eviction effects and label assumptions.

## CLI reference

Use `trailglass shield --help` or `trailglass authorize --help` for deployment flags. `version` takes no flags. Default addresses are numeric loopback IPs.

| Command | Flags and behavior |
|---|---|
| `init` | Create a deployment directory with `runtime.json`, `0600` `keys.json` and editable `rules/` |
| `doctor` | Pre-flight validator for config, rules, `0600` keys, Redis, TLS expiry and read-only decoy collision probes |
| `learn` | Read shadow route profiles from `/api/live/profile` (or `--from-file`) and emit validated `behaviors.json` overrides |
| `rules list` | Print active rule pack version, SHA-256 hash, profiles, D08–D10 thresholds and decoy routes (`--rules-dir`, `--json`) |
| `rules test` | Dry-test HTTP method, path, UA, headers and JA4 against active rule packs (`--rules-dir`, `--enable-simulated-writes`, `--json`) |
| `eval` | Run the TLS loopback suite. Use `--compare` for Shadow vs Challenge-Only vs Enforce, `--json` for stdout or `--output FILE` |
| `version` | Print version, commit, build time and Go runtime metadata as JSON |
| `demo` | `--live` for 10-scenario loopback HTTP or `--seed 42` for passive replay, `--listen 127.0.0.1:8787`, `--no-serve` to exit after the report |
| `ingest` | Shared input flags below, plus `--follow` for an existing regular file |
| `replay` | Shared input flags, `--report FILE` for the three simulations, `--export-out FILE` and `--export-format canonical` for plan revisions |
| `serve` | `--listen 127.0.0.1:8787`, `--ingest-listen 127.0.0.1:8788`, `--ingest-token-file FILE`, `--config FILE`, `--output FILE` for findings |
| `bench` | `--profile core`, `--sessions 300000`, `--seed 42`, `--output FILE` for JSON. Profiles are `core`, `end_to_end` and `saturation` |
| `marker mint` | `--key-file FILE --tenant ID --purpose ID`, optional `--ttl 15m`. `--generate-keys` with just a new key file creates keys only. Mint writes a sensitive token to stdout |
| `marker verify` | `--key-file FILE --tenant ID --purpose ID`, `--input FILE` (default stdin). Prints verification and a reference on success |
| `shield` | `--upstream URL`, `--listen 127.0.0.1:8080`, optional `--tls-cert FILE --tls-key FILE` (hot-reloaded on `SIGHUP`), `--audit-log FILE\|-`, `--console-listen ADDR`, `--operator-token-file FILE`, `--fail-open=true` |
| `authorize` | `--listen 127.0.0.1:8790`, `--adapter envoy\|nginx\|traefik`, `--token-file FILE` required off loopback and for observations |
| `remediate` | `--config FILE --input FILE\|- --journal FILE`, defaults to `--dry-run`, requires `--enable-apply` for writes |

### Shared flags for ingest and replay

| Flag | Meaning |
|---|---|
| `--input FILE` | Required. Use `-` for stdin except with follow |
| `--format canonical` | Accepts `canonical`, `nginx`, `envoy`, `nginx_combined`, `aws_alb` or `cloudflare_json` |
| `--config FILE` | Local JSON [configuration](examples/config/trailglass.example.json). Omitted fields use defaults |
| `--output FILE` | Findings JSONL, default stdout |
| `--strict` | Stop on the first malformed line. Otherwise count and skip malformed lines |
| `--tenant local` | Gateway tenant, independent of Host or authority |
| `--network-key-file FILE` | Gateway HMAC key, 32–4096 bytes. Default is ephemeral per invocation |
| `--trusted-gateway` | Read optional gateway marker and tripwire fields with observed trust only |

Export formats are `canonical`, `nginx`, `envoy_rbac`, `cloudflare_waf` and `webhook`. New analysis outputs are created exclusively with mode 0600. Keep output destinations distinct. JSON results go to stdout by default and operational summaries to stderr. Exit codes are 0 for success, 2 for invalid arguments or input, 3 for failed verification and 1 for other errors.

## Project resources

- [Deployment guide](docs/integration.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md)
- [Schemas](docs/architecture.md#json-contracts) · [Gateway example](examples/envoy/ext_authz.yaml) · [Evaluation methodology](docs/evaluation.md)
- [Security and private reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
