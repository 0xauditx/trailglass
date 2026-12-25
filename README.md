# Trailglass

*Know who you'd block before you block them.*

Trailglass is an open-source, passive behavioral evidence correlation and containment simulation engine for HTTP APIs. It helps enterprise defenders investigate autonomous AI-driven attacks and automated multi-worker campaigns while measuring the risk of blocking legitimate users behind a shared IP.

Consider a worker that receives information in one session and another that presents it through a different exit. Now consider a shared cache that accidentally distributes the same response. Trailglass records the apparent connection, revises it as evidence arrives, and shows which sessions each proposed response would affect. **Only an independently confirmed policy violation can qualify a session for review.**

ARTEX, Cairn, PentAGI and ARTEMIS illustrate the autonomous systems in the threat model. Trailglass examines observable behavior. It cannot identify a specific tool, operator or AI model from HTTP traffic alone.

[Quickstart](#60-second-quickstart) · [Integration](docs/integration.md) · [Threat model](docs/threat-model.md) · [Evaluation](docs/evaluation.md) · [Limitations](docs/limitations.md)

## Four guarantees

- **Passive by default.** Read existing telemetry. No inline traffic interception, response enforcement, outbound webhook delivery or production control-plane credentials.
- **Contamination-aware correlation.** New marker links are provisional. Excess fan-out revokes them, including links that already completed their observation window.
- **Explainable evidence.** Inspect detector, trust level, reason codes, revisions and references back to source events. Missing history is explicitly flagged where detected.
- **Reproducible containment simulation.** Replay a fixed event stream and configuration against three strategies. Every plan is a dry run requiring approval.

## 60-second quickstart

From a checkout with Go 1.24+ and Make, build the single binary. No external Go modules, accounts or services are required.

```sh
make build
export PATH="$PWD/build:$PATH"
trailglass demo --seed 42
```

Open [the local Web Console](http://127.0.0.1:8787/) and stop the demo with Ctrl-C. For a terminal-only run add `--no-serve`. The following is the observed stdout from the synthetic demo on Apple M4 (10 CPU cores, 16 GB unified memory), macOS 26.5.2 (25F84, Darwin 25.5.0, arm64), Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`.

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
| Trailglass | Post-request events and session-level evidence | Revise correlations and simulate the scope of a decision |
| WAF | HTTP request or response at a gateway | Apply inline HTTP policies and provide access telemetry |
| EDR | Processes, files and activity on endpoints | Supply host context and endpoint response capabilities |
| Static SIEM rules | Configured conditions over collected records | Alert on defined matches and retain investigation history |
| Standalone honeypots | Interaction with a monitored decoy | Supply observations for independent review |
| CrowdSec-style IP bouncers | Enforcement component consuming address-based decisions | Apply network decisions where configured |

These are architectural roles. Actual configurations vary. Trailglass has no WAF or EDR enforcement component.

## Measured performance

**Synthetic workload only.** One run per profile and seed on Apple M4 (10 CPU cores, 16 GB unified memory), macOS 26.5.2 (25F84, Darwin 25.5.0, arm64), Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`. Latencies are histogram upper bounds. The core benchmark times in-memory processing and clock advancement. `end_to_end` adds JSON serialization, parsing and validation. Neither measures network service throughput.

| Profile | Seed | Sessions | Events | Timed ms | Events/s | p50 / p95 / p99 µs ≤ | Peak RSS MiB | Heap in use MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core | 42 | 300,000 | 1,227,400 | 4,065.63 | 301,896 | 3 / 4 / 8 | 82.14 | 38.80 |
| core (holdout) | 1337 | 300,000 | 1,227,400 | 4,008.65 | 306,188 | 3 / 4 / 8 | 79.91 | 58.26 |
| end_to_end | 42 | 30,000 | 122,740 | 2,259.02 | 54,333 | 20 / 25 / 50 | 67.47 | 35.88 |
| saturation | 42 | 20,000 | 81,824 | 256.62 | 318,858 | 3 / 5 / 9 | 37.55 | 8.39 |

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
| `demo` | `--seed 42`, `--listen 127.0.0.1:8787`, `--no-serve` to exit after the report |
| `ingest` | Shared input flags below, plus `--follow` for an existing regular file |
| `replay` | Shared input flags, `--report FILE` for the three simulations, `--export-out FILE` and `--export-format canonical` for plan revisions |
| `serve` | `--listen 127.0.0.1:8787`, `--ingest-listen 127.0.0.1:8788`, `--ingest-token-file FILE`, `--config FILE`, `--output FILE` for findings |
| `bench` | `--profile core`, `--sessions 300000`, `--seed 42`, `--output FILE` for JSON. Profiles are `core`, `end_to_end` and `saturation` |
| `marker mint` | `--key-file FILE --tenant ID --purpose ID`, optional `--ttl 15m`. `--generate-keys` with just a new key file creates keys only. Mint writes a sensitive token to stdout |
| `marker verify` | `--key-file FILE --tenant ID --purpose ID`, `--input FILE` (default stdin). Prints verification and a reference on success |

### Shared flags for ingest and replay

| Flag | Meaning |
|---|---|
| `--input FILE` | Required. Use `-` for stdin except with follow |
| `--format canonical` | Accepts `canonical`, `nginx` or `envoy` |
| `--config FILE` | Local JSON [configuration](examples/config/trailglass.example.json). Omitted fields use defaults |
| `--output FILE` | Findings JSONL, default stdout |
| `--strict` | Stop on the first malformed line. Otherwise count and skip malformed lines |
| `--tenant local` | Gateway tenant, independent of Host or authority |
| `--network-key-file FILE` | Gateway HMAC key, 32–4096 bytes. Default is ephemeral per invocation |
| `--trusted-gateway` | Read optional gateway marker and tripwire fields with observed trust only |

Export formats are `canonical`, `nginx`, `envoy_rbac`, `cloudflare_waf` and `webhook`. Named output files are created exclusively with mode 0600. Keep output destinations distinct. JSON results go to stdout by default and operational summaries to stderr. Exit codes are 0 for success, 2 for invalid arguments or input, 3 for failed verification and 1 for other errors.

## Project resources

- [Documentation](docs/) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operational limits](docs/limitations.md)
- [Schemas](schemas/) · [Integration examples](examples/) · [Evaluation methodology](docs/evaluation.md)
- [Security and private reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
