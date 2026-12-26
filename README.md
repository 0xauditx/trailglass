# Trailglass — Real-Time Agentic Attack Behavioral IPS & API Exfiltration Circuit Breaker

Stop autonomous attacks on HTTP APIs as they unfold, from high-cardinality path sweeps and mixed toolchains to authenticated headless browsers draining records through successful requests. Single static Go binary, **zero external Go dependencies**, runs alongside your existing WAF, EDR and application authorization.

![Trailglass Live Shield War-Room Console](docs/assets/war-room.png)

| Protection | What happens on live traffic |
|---|---|
| **Real-Time Shield** · `shield` | Reverse proxy HTTP or terminate TLS. Challenge suspicious behavior, isolate decoys and block a session behind a shared exit. |
| **Gateway Gatekeeper** · `authorize` | Return inline decisions to Envoy, Nginx or Traefik. Pair with trusted response observations for record accounting. |
| **Response-Aware API Exfiltration Circuit Breaker** · D10 | Reserve capacity before admission, count records in streaming JSON or gzip responses and stop subsequent REST or GraphQL requests even after proof of work succeeds. |
| **Community Rule Packs** · [rules/](rules/behaviors.json) | Tune behavior, client profiles and simulated routes in JSON. Reload validated changes with `SIGHUP` while serving traffic. |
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
- **D09 · Multi-Toolchain Concurrency.** Detect bursts of different tool families behind one exit. Browser diversity alone is insufficient under the defaults. D09 can challenge only. Separately, D07 can flag a browser claim paired with the supplied `go-mitmproxy`-style `JA4_c` sample `ab7e3b40a677`. The sample cannot identify a tool or authorize a block.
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

Run the TLS loopback evaluation and interactive HTTP demo locally:

```sh
trailglass eval
trailglass demo --live --no-serve
```

`eval` exercises six TLS scenarios on loopback. The [evaluation guide](docs/evaluation.md#tls-loopback-evaluation) explains the measurements from this run.

```text
TRAILGLASS · Local loopback evaluation · TLS · enforce
Test  Scenario                  Sent Origin 429 403  Measurements
PASS  S1 D08 Path sweep           50     24  15  11  first block #40 in 19.375 ms, dynamic IP remediated=true
PASS  S2 D09/D07 Tools + JA4_c     5      2   3   0  proxy suspected=true, JA4_c fixture mismatch=true
PASS  S3 D10 Gzip pagination      22     10   1  10  500/1000 records delivered, 500 prevented, response webhook=true
PASS  S4 D10 GraphQL               3      1   1   1  introspection=429, batch origin hits=0, body preserved=true
PASS  S5 D06/D02 Decoy             2      0   0   1  write=201, replay=403, cross-worker evidence=true
PASS  S6 Office NAT + CI          27     27   0   0  benign disrupted=0/27 (0.00% false positives)
S6 p50/p99 · through Shield 0.257/1.455 ms · overhead vs direct TLS 0.114/0.610 ms
6/6 passed · Sent includes verification traffic · Origin counts upstream hits
Measured on local loopback evaluation harness only; validate in shadow mode on production traffic before enforcing.
```

`demo --live --no-serve` runs a separate HTTP demonstration and exits after printing the results.

```text
TRAILGLASS · LIVE SHIELD · loopback HTTP
PASS  Office NAT + CI + AI   24/24 HTTP 200 · 0 disruptions
PASS  A  Honey-key replay    200 decoy → 403 block · 0 origin hits · workers linked
PASS  B  D05 object sweep    12 origin denials → 429 proof → session block
PASS  C  Browser recovery    14-bit proof → 303 pass cookie → 200 products
PASS  D  Cache fanout        1 link revoked · both readers allowed
PASS  E  Operator unblock    403 → 200 · Nginx entry removed
6/6 passed · 55 origin hits · 2 webhook deliveries · 0 degraded
```

These are synthetic checks. Neither run measures a production false-positive rate. For the interactive version run `trailglass demo --live` and open `http://127.0.0.1:8787/` on a trusted machine. The demo grants local visitors access to disposable fixtures. Stop with Ctrl-C.

### Enterprise drop-in rollout (init → doctor → shadow → learn → enforce)

Generate a private deployment directory (`runtime.json`, `0600` versioned `keys.json` and editable `rules/`), validate upstream reachability and decoy non-collision before serving traffic, then calibrate per-route D10 budgets automatically from observed shadow traffic:

```sh
# 1. Initialize config, 0600 keystore and rule packs
trailglass init --upstream http://127.0.0.1:9000 --out ./tg-deploy

# 2. Run pre-flight checks (config, keys, Redis, TLS, upstream & decoy collision probes)
trailglass doctor --runtime-config ./tg-deploy/runtime.json

# 3. Start Shield in shadow mode (normalizes Accept-Encoding br/zstd -> gzip by default)
trailglass shield --runtime-config ./tg-deploy/runtime.json

# 4. Calibrate per-route D10 exfiltration budgets from shadow traffic & hot-reload atomically
trailglass learn --from-console http://127.0.0.1:8787 --output ./tg-deploy/behaviors.learned.json
mv ./tg-deploy/behaviors.learned.json ./tg-deploy/rules/behaviors.json
kill -HUP <shield-pid>
```

Review `would_action` on the loopback console (`http://127.0.0.1:8787/`) before advancing from `shadow` to `challenge` to `enforce`. **Opted-in simulated writes are isolated even in shadow.** Leave them disabled until `trailglass doctor` confirms zero route collisions.

### Deploy and operate

Use [one runtime configuration](examples/config/trailglass.runtime.example.json) with `--runtime-config`. Choose a private `--state-dir` for a versioned `0600` keystore and single-writer file storage. For replicas, provision matching keys and a standalone Redis or Valkey endpoint via `--store-url`. Restriction reads use a local cache. Budget reservations still contact the store.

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
| `eval` | Run the TLS loopback suite. Use `--json` for stdout or `--output FILE` for a new report |
| `version` | Print version, commit, build time and Go runtime metadata as JSON |
| `demo` | `--live` for loopback HTTP or `--seed 42` for passive replay, `--listen 127.0.0.1:8787`, `--no-serve` to exit after the report |
| `ingest` | Shared input flags below, plus `--follow` for an existing regular file |
| `replay` | Shared input flags, `--report FILE` for the three simulations, `--export-out FILE` and `--export-format canonical` for plan revisions |
| `serve` | `--listen 127.0.0.1:8787`, `--ingest-listen 127.0.0.1:8788`, `--ingest-token-file FILE`, `--config FILE`, `--output FILE` for findings |
| `bench` | `--profile core`, `--sessions 300000`, `--seed 42`, `--output FILE` for JSON. Profiles are `core`, `end_to_end` and `saturation` |
| `marker mint` | `--key-file FILE --tenant ID --purpose ID`, optional `--ttl 15m`. `--generate-keys` with just a new key file creates keys only. Mint writes a sensitive token to stdout |
| `marker verify` | `--key-file FILE --tenant ID --purpose ID`, `--input FILE` (default stdin). Prints verification and a reference on success |
| `shield` | `--upstream URL`, `--listen 127.0.0.1:8080`, optional `--tls-cert FILE --tls-key FILE`, `--console-listen ADDR` for the loopback war room, optional `--operator-token-file FILE`, `--fail-open=true` |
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
