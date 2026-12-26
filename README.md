# Trailglass v1.0

**Real-Time Autonomous Attack Shield, Gateway Gatekeeper & Containment Simulation Engine**

Trailglass protects HTTP APIs against behaviors associated with autonomous systems such as ARTEX, Cairn, PentAGI and ARTEMIS. Inspect suspected object sweeps, challenge a client, isolate synthetic credential routes and contain a single session behind a shared exit. HTTP behavior alone cannot identify a particular tool or operator.

| Command | Purpose |
|---|---|
| `shield` | Proxy HTTP and TLS traffic, stream decisions to a local SOC console and enforce scoped restrictions |
| `authorize` | Return inline decisions to Envoy, Nginx and Traefik |
| `remediate` | Dispatch audited Cloudflare list changes, IdP session revocations, alerts and blockfile updates with explicit opt-in |
| `replay` | Compare containment strategies on recorded evidence and produce review-only plans |

Consider a worker that receives information in one session and another that presents it through a different exit. Now consider a shared cache that accidentally distributes the same response. Trailglass records the apparent connection, revises it as evidence arrives, and shows which sessions each proposed response would affect. **In replay, only an independently confirmed policy violation can qualify a session for review.**

[Quickstart](#60-second-quickstart) · [Integration](docs/integration.md) · [Threat model](docs/threat-model.md) · [Evaluation](docs/evaluation.md) · [Limitations](docs/limitations.md)

## Four guarantees

- **Passive by default.** The analysis commands read telemetry. The separate `shield` and `authorize` commands start in shadow mode and require an explicit mode change to enforce decisions.
- **Contamination-aware correlation.** New marker links are provisional. Excess fan-out revokes them, including links that already completed their observation window.
- **Explainable evidence.** Inspect detector, trust level, reason codes, revisions and references back to source events. Missing history is explicitly flagged where detected.
- **Reproducible containment simulation.** Replay a fixed event stream and configuration against three strategies. Every plan is a dry run requiring approval.

## 60-second quickstart

From a checkout with Go 1.24+ and Make, build the single binary. No external Go modules, accounts or services are required.

```sh
make build
export PATH="$PWD/build:$PATH"
trailglass demo --live
```

Open [the live SOC console](http://127.0.0.1:8787/). Review the linked and revoked worker pairs, inspect a decision, unblock Worker_2 and switch between shadow, challenge and enforce. The demo grants local operators access to its disposable fixtures. All requests stay on loopback. Stop with Ctrl-C.

For the checked burst alone, run `trailglass demo --live --no-serve`. This is the measured output.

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

The demo counts every origin hit and verifies every expected bypass of the origin. Cache readers receive a tag derived from a synthetic credential. A trusted observer reports the matching marker. The readers never submit it for authentication. [Evaluation](docs/evaluation.md) explains the timing of the denial and challenge.

### Seeded replay

```sh
trailglass demo --seed 42
```

Open [the local Web Console](http://127.0.0.1:8787/) and stop the demo with Ctrl-C. For a terminal-only run add `--no-serve`. The following is the observed stdout from the synthetic demo on Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`.

```text
TRAILGLASS · enterprise-demo · seed 42 · 1024 sessions · PASSIVE / DRY RUN
01  Session A → B across exits · verified flow + independent policy violation · B only
02  Session C → D / E / F · marker_fanout_warning · contaminated link revoked
Strategy                Affected    Benign  Violations   Unknown Requests after
network                      384       383           1         0             6
session                        3         2           1         0             6
evidence_qualified             1         0           1         0             1
```

1. In the **Evidence Graph**, select the verified flow from A to B across exits. B has its own policy violation. A stays outside the plan.
2. Follow C's marker in the **Evidence Timeline**. Reuse across D, E and F triggers a fan-out warning and automatic revocation. Examine the reasons and event references.
3. Compare the **three-strategy blast-radius simulator** rows. In this fixture, a network restriction would include 383 known benign sessions. The evidence-qualified review targets B alone.
4. Open **Review Export** to preview canonical JSON, Nginx comments, Envoy RBAC, Cloudflare WAF or webhook review data. Nothing is installed or sent.

## How it fits

```text
 Nginx / Envoy JSON logs       Canonical JSONL or HTTP NDJSON
           |                         ^              |
           v                         |              v
    gateway adapters         optional app       validator
           |                 + pkg/marker           |
           +-----------------------+----------------+
                                   v
                     tenant-scoped event history
                                   |
             progression / marker graph / tripwire / intel
                                   |
                    findings and evidence revisions
                                   |
                   independent session policy check
                                   |
                   dry-run plans + impact simulator
                                   |
                local console / reports / review files
```

The diagram shows the shared engine. `ingest` streams findings, `replay` computes offline reports and `serve` hosts the HTTP receiver and console. [Architecture](docs/architecture.md) describes ordering, retention and [JSON contracts](schemas/).

| Control | Typical observation or decision point | Role alongside Trailglass |
|---|---|---|
| Trailglass | Request facts, response observations and session-level evidence | Apply scoped live defenses or simulate interventions offline |
| WAF | HTTP request or response at a gateway | Apply inline HTTP policies and provide access telemetry |
| EDR | Processes, files and activity on endpoints | Supply host context and endpoint response capabilities |
| Static SIEM rules | Configured conditions over collected records | Alert on defined matches and retain investigation history |
| Standalone honeypots | Interaction with a monitored decoy | Supply observations for independent review |
| CrowdSec-style IP bouncers | Enforcement component consuming address-based decisions | Apply network decisions where configured |

Use existing WAF and endpoint controls alongside the shield. Cloudflare integration updates a dedicated list used by an existing rule.

## Measured performance

Local `Decide` averaged **3.422 µs** with a **19.209 µs p99** in a separate 10,000-call sample. Successful PoW verification averaged **1.049 µs** including replay-cache reset. These in-process timings exclude the network, client computation and remote adapter delivery.

**Synthetic workload only.** One run per profile and seed on Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`. Latencies are histogram upper bounds. The core benchmark times in-memory processing and clock advancement. `end_to_end` adds JSON serialization, parsing and validation. Neither measures network service throughput.

| Profile | Seed | Sessions | Events | Timed ms | Events/s | p50 / p95 / p99 µs ≤ | Peak RSS MiB | Heap in use MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core | 42 | 300,000 | 1,227,400 | 4,199.50 | 292,273 | 3 / 4 / 9 | 81.41 | 39.15 |
| core (holdout) | 1337 | 300,000 | 1,227,400 | 4,259.70 | 288,143 | 3 / 5 / 9 | 87.16 | 39.43 |
| end_to_end | 42 | 30,000 | 122,740 | 2,313.47 | 53,054 | 20 / 25 / 60 | 66.80 | 40.35 |
| saturation | 42 | 20,000 | 81,824 | 261.92 | 312,405 | 3 / 5 / 9 | 35.52 | 8.61 |

Both core runs measured policy recall and precision of 1, session false-positive rate of 0 and 4,600 incorrect provisional links with zero incorrect active links at decision. The generator supplies explicit trusted policy violations. **These observations do not establish a production false-positive rate.** Under saturation, all 306 expected contaminations triggered revocations, while only 34.31% remained in memory at decision. See [dataset, metrics, collateral impact and reproduction commands](docs/evaluation.md).

## Adopt in two stages

### Day 1 — read existing events

Start with a [synthetic canonical stream](examples/config/review.jsonl). Use fresh report and export filenames.

```sh
trailglass replay --input examples/config/review.jsonl --strict \
  --config examples/config/trailglass.example.json \
  --report impact.json --export-format canonical --export-out review.jsonl
```

Then connect [Nginx](examples/nginx/), [Envoy](examples/envoy/) or canonical JSONL via `ingest`. For live HTTP NDJSON run `trailglass serve` and post canonical events to `http://127.0.0.1:8788/v1/events`. The console is on loopback port 8787. A Linux [Compose sidecar](examples/docker-compose/) is also available. Gateway observations alone produce no policy plan. Keep trust assignment and pseudonymization under your control.

### Day 2 — add verified information flow

Use [pkg/marker](pkg/marker/) and the [Go middleware example](examples/middleware-go/) on selected authenticated routes. Issue signed opaque markers with private, non-storable responses. Verify returns in the intended tenant and purpose. Emit only pseudonymous references. Monitor delivery loss, unexpected fan-out and retractions before using links as context. See the [integration guide](docs/integration.md) for collector configuration, key handling and the review workflow.

## CLI reference

Use `trailglass <command> --help` for command-specific flags. `version` takes no flags. Default addresses are numeric loopback IPs.

| Command | Flags and behavior |
|---|---|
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

### Real-time protection

Start on an isolated listener with a local origin. Review `would_action` in the snapshot before enabling challenges or blocks.

```sh
trailglass shield --upstream http://127.0.0.1:9000 --mode shadow --session-cookie sid --console-listen 127.0.0.1:8791
```

The shield prints its ephemeral operator credential once to stderr unless a token file is supplied. The live demo alone offers automatic local sign-in. Both `shield` and `authorize` support `--remediate-config FILE` with a second explicit `--enable-apply` for external actions. [Read the deployment guide](docs/integration.md#v10-live-http-protection) before enabling writes. Session revocation cannot be undone.

Both commands accept `--tenant`, the existing engine `--config`, and `--mode`. In `shadow`, business requests including decoy paths continue to the origin. In `challenge`, the service issues proofs of work, isolates registered decoys and counts hard blocks as `would_block`. In `enforce`, hard blocks return 403. Check for route conflicts before opting into `--decoy-paths default` or supplying a comma-separated list. Reserve `/__trailglass/pow/verify` for proof submissions. Use HTTPS outside loopback.

Use `--session-cookie` for HMAC pseudonyms or configure `--session-header`, `--actor-header` and `--workload-header` with `--trusted-proxies` CIDRs. Trusted peers must overwrite these headers and forwarded metadata. Without a session identity, clients with the same network, JA4 and user-agent class share a bucket. Proofs, passes, Honey-Keys, audit and block state are process-local. Route related requests to one instance. Restarts invalidate these credentials and clear state.

Send GET or POST to `/v1/authorize` or append `/envoy`, `/nginx` or `/traefik`. Forward the original method, URI, protocol and client address from a trusted gateway. Keep the authorization service private. With a token file, inject its Bearer credential on every subrequest, including the verification endpoint. Set `X-Trailglass-Auth: Bearer <GATEWAY_TOKEN>` separately to preserve the client Authorization header for honey-key detection. Never expose the service token to clients. Forward challenge responses and verification cookies to the browser. Map Nginx 403 with `X-Trailglass-Action: challenge` to 429. A decoy authorization returns 403 to prevent origin access.

POST authenticated JSON to `/v1/observe` using `request_id` and `session_ref` from `X-Trailglass-Request` and `X-Trailglass-Session`, plus `status`, `route_group`, `route_template` and `object_id` as applicable. For anonymous clients, send `fingerprint_ref` from `X-Trailglass-Fingerprint` in place of `session_ref`. Only a trusted policy source should set `trusted_violation` and `policy_violation_ref`. A 202 acknowledges receipt. Monitor `observation_drops` for queue saturation.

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

- [Documentation](docs/) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md)
- [Schemas](schemas/) · [Integration examples](examples/) · [Evaluation methodology](docs/evaluation.md)
- [Security and private reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
