<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="Trailglass — Budgeting data returned by successful HTTP requests" width="100%">
</p>

**Trailglass is a response-aware, best-effort HTTP API & MCP exfiltration budget controller.** It ships as a single static Go binary with zero external Go dependencies.

Record inspection reads at most **64 KiB of the raw response prefix** and expands gzip to at most **256 KiB**, while byte metering continues through the stream. Budgets limit **subsequent requests** and cannot interrupt an already-streaming response, so enforce authorization and export caps at the origin.

<p align="center">
  <a href="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml"><img src="https://github.com/0xauditx/trailglass/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/0xauditx/trailglass/releases/latest"><img src="https://img.shields.io/github/v/release/0xauditx/trailglass?color=58e4bf&label=release" alt="Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.24-87bbff?logo=go&logoColor=white" alt="Go 1.24"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/external_Go_deps-0-58e4bf" alt="Zero External Go Dependencies"></a>
  <a href="https://github.com/0xauditx/trailglass/pkgs/container/trailglass"><img src="https://img.shields.io/badge/ghcr.io-multi--arch-beacff" alt="GHCR Multi-Arch"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-fac369" alt="Apache-2.0"></a>
</p>

<p align="center">
  <a href="#local-demo">Local demo</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#gateway-capability-matrix">Gateway capabilities</a> ·
  <a href="#production-rollout">Production rollout</a> ·
  <a href="#supply-chain-and-distribution">Distribution</a> ·
  <a href="docs/integration.md">Deployment</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

## Local demo

Build from the repository root with Go 1.24+ or [install a verified binary](#supply-chain-and-distribution) and run only the last command.

```sh
make build
export PATH="$PWD/build:$PATH"
trailglass demo --live
```

Open `http://127.0.0.1:8787/` and run **API Data Drain (D10)** in each mode. In this synthetic example a client requests 20 pages of 50 records each. In `shadow` the client receives all 1,000 records. In `challenge` it solves a proof of work and continues. In `enforce` the server returns HTTP 403 for the next page after 500 records. Page sizes, concurrent requests and incomplete inspection can change the outcome on real traffic.

<p align="center">
  <img src="docs/assets/war-room.png" alt="Trailglass operator console showing the simulator, MCP decisions and D10 record and byte baselines" width="100%">
</p>

## Why Trailglass

An authenticated client can export a dataset one ordinary `200 OK` page at a time. A successful proof of work tells you little about the volume that client has already received. Trailglass uses the observed volume and the estimated cost of the next request to decide whether to admit it.

<p align="center">
  <img src="docs/assets/exfil-comparison.svg" alt="Synthetic pagination results in shadow, challenge and enforce modes" width="100%">
</p>

Run `trailglass eval --compare` for seven local TLS scenarios. See the [evaluation methods and results](docs/evaluation.md) for the separate [external-client lab](benchmarks/real-world-lab/README.md) and the limits of those measurements.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Trailglass inline data plane and response-aware circuit breaker" width="100%">
</p>

`D05`–`D11` are live inline detectors. `D01`–`D04` are the [offline log-replay detectors](docs/threat-model.md#replay-detector-permissions).

| Detector | Signal | Operational boundary |
|---|---|---|
| D05 · Object sweep | Many distinct objects and origin denials on a route | Requires reliable identity and response status. |
| D06 · Honey-Key | Presentation of a verified synthetic credential | Enabled simulated writes stay isolated even in `shadow`. Reserve their paths first. |
| D07 · Stack mismatch | Browser claims inconsistent with TLS or HTTP signals | Corroborating evidence only. |
| D08 · Path sweep | Distinct paths and error bursts | The default rules discount 429 responses. |
| D09 · Tool concurrency | Several client families sharing an exit | Challenge only. Shared networks can combine unrelated clients. |
| D10 · Export budget | Pagination, records, bytes and GraphQL query signals | Requests already in flight can exceed a threshold together. |
| D11 · MCP | Discovery bursts, batch size, tool calls, resource reads and prompt retrieval | Method and tool checks require a readable request body. |

### Gateway capability matrix

| Integration | Request path | D10 response accounting | Deployment requirements |
|---|---|---|---|
| `trailglass shield` | Inline reverse proxy with native TLS JA4 fingerprinting and optional simulated writes | Streaming records and bytes for JSON, CSV, NDJSON and JSON-framed SSE, including gzip | Route traffic through Shield. No origin code changes. Terminate client TLS here for original JA4. |
| [Go HTTP middleware](examples/middleware-go/gateway.go) | Inline authorization before the handler | Streaming JSON/gzip record and byte inspection with asynchronous `/v1/observe` | Integrate the wrapper into the Go application and monitor dropped reports. |
| [Envoy ext_authz + Lua](examples/envoy/ext_authz_observe.yaml) | Request authorization through [ext_authz](examples/envoy/ext_authz.yaml) | **Byte-only** asynchronous `/v1/observe` with status | Set `challenge_bytes` and `block_bytes` for Envoy-only D10. Record counts need a custom filter or application instrumentation. |
| [Nginx auth_request](examples/nginx/auth_request.conf) | D05–D09 request signals, D11 header/path signals and active blocks | No built-in response observation | Add external `/v1/observe` instrumentation for response-aware D10. |
| [Traefik ForwardAuth](examples/traefik/forward_auth.yaml) | D05–D09 request signals, D11 header/path signals and active blocks | No built-in response observation | Add external `/v1/observe` instrumentation for response-aware D10. |

Send each observation to the **same `trailglass authorize` instance** that admitted the request. The pending request map is process-local even with shared Redis. D05 denials and D08 error counts also need response status. See [gateway authorization](docs/integration.md#gateway-authorization) and [inspection limits](docs/limitations.md).

## MCP / JSON-RPC 2.0 Guard (D11)

Configure tool budgets and sensitive or blocked tool names in [rules/behaviors.json](rules/behaviors.json). Test the checkout’s rules against a synthetic request before deployment.

```sh
trailglass rules list --rules-dir ./rules
trailglass rules test --rules-dir ./rules --method POST --path /mcp \
  --header "Content-Type: application/json" \
  --body '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"export_customers"}}'
```

## Production rollout

Stop the demo to free port 8787. Start with one Shield process and an isolated origin. Check the generated identity settings, trusted proxies and decoy routes against that origin before routing real traffic. Keep external actions disabled.

```sh
trailglass init --upstream http://127.0.0.1:9000 --mode shadow --out ./tg-deploy
trailglass doctor --runtime-config ./tg-deploy/runtime.json
trailglass shield --runtime-config ./tg-deploy/runtime.json
```

**Stage and review.** After representative shadow traffic, use a second shell as the service account with `trailglass` on its PATH. Keep one writer and use the same filesystem for staging and live rules. The explicit base directory preserves `exemptions[]`, MCP rules and existing thresholds outside the calibrated D10 record and page limits. Review legitimate exports and skipped or truncated routes before accepting any change.

```sh
set -eu
live=./tg-deploy/rules
review=$(mktemp -d ./tg-deploy/review.XXXXXX)
cp -R "$live" "$review/previous"
cp -R "$review/previous" "$review/candidate"
trailglass learn --rules-dir ./tg-deploy/rules \
  --from-console http://127.0.0.1:8787 \
  --output "$review/candidate/behaviors.json"
diff -u "$review/previous/behaviors.json" "$review/candidate/behaviors.json" || test "$?" -eq 1
trailglass rules list --rules-dir "$review/candidate"
```

**Publish only after approval.** Save the review directory and candidate SHA-256. In the same shell, set `SHIELD_PID` to the verified positive process ID of this Shield instance. Stop if the live files changed. The same-filesystem rename replaces one complete file atomically.

```sh
: "${SHIELD_PID:?Set SHIELD_PID to the running Shield PID}"
test "$SHIELD_PID" -gt 0
diff -r "$review/previous" "$live"
mv "$review/candidate/behaviors.json" "$live/behaviors.json"
kill -HUP "$SHIELD_PID"
```

Check stderr and compare `rules_hash` at `/api/live/snapshot` with the candidate SHA-256. Exercise a normal request and a known over-budget fixture in shadow. Advance to `challenge` and then `enforce` only after the [rollout checks](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback) pass.

**Roll back.** Switch the operator console to `shadow` immediately if legitimate requests are affected. Restore the reviewed backup and check its hash after reloading.

```sh
trailglass rules list --rules-dir "$review/previous"
cp "$review/previous/behaviors.json" "$review/restore"
mv "$review/restore" "$live/behaviors.json"
kill -HUP "$SHIELD_PID"
```

Mode changes are local to a process. Repeat on each replica and reconcile any external actions separately. See [state and keys](docs/integration.md#select-state-and-keys), [Helm](charts/trailglass/values.yaml), [Compose with Valkey](examples/docker-compose/docker-compose.shield.yml) and [systemd](examples/systemd/trailglass.service).

## Supply chain and distribution

For the **v6.2.0 release**, use the [release assets](https://github.com/0xauditx/trailglass/releases) once published. The [installer](scripts/install.sh) checks the selected Linux or macOS archive against `SHA256SUMS` before extraction. For a manual install, use an empty directory and an authenticated GitHub CLI. This example targets Linux amd64.

```sh
set -eu
archive=trailglass_6.2.0_linux_amd64.tar.gz
sbom=trailglass_6.2.0.spdx.json
gh release download v6.2.0 --repo 0xauditx/trailglass -p "$archive" -p "$sbom" -p SHA256SUMS
gh attestation verify SHA256SUMS --repo 0xauditx/trailglass
for asset in "$archive" "$sbom"; do
  expected=$(awk -v file="$asset" '$2 == file {print $1}' SHA256SUMS)
  test "${#expected}" -eq 64
  printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -
done
gh attestation verify "$archive" --repo 0xauditx/trailglass
tar -xzf "$archive" trailglass
mkdir -p "$HOME/.local/bin"
install -m 0755 trailglass "$HOME/.local/bin/trailglass"
```

Review the **SPDX software bill of materials (SBOM)** for component inventory. Verify the GHCR image separately. The OCI chart version selects the chart package only. Check the [chart settings](docs/integration.md#kubernetes-with-helm) and confirm the rendered image matches the verified digest before installing.

```sh
set -eu
gh attestation verify oci://ghcr.io/0xauditx/trailglass:6.2.0 --repo 0xauditx/trailglass
helm install trailglass oci://ghcr.io/0xauditx/charts/trailglass --version 6.2.0
```

Stop on missing or failed verification. See [artifact verification](docs/integration.md#supply-chain-and-artifact-verification) and the [container startup change](CHANGELOG.md).

## Passive Blast-Radius Replay

Compare network, session and evidence-qualified containment strategies on a seeded synthetic dataset. To replay your own logs, follow the [passive replay guide](docs/integration.md#optional-passive-telemetry-and-replay).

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

<details>
<summary>Command reference</summary>

| Command | Purpose |
|---|---|
| `init` | Create a private deployment directory (`runtime.json`, `0600` `keys.json`, editable `rules/`) |
| `doctor` | Pre-flight validator for config, rules, `0600` keys, Redis/Valkey ACL, TLS expiry and upstream decoy route probes |
| `rules list` / `rules test` | Print active rule pack hash/limits or dry-test HTTP/JA4 metadata offline |
| `learn` | Generate validated D10 route overrides from a shadow profile using the deployed `--rules-dir` |
| `shield` | Inline HTTP/TLS reverse proxy (`--tls-cert`/`--tls-key` with `SIGHUP` hot-reload, `--audit-log FILE\|-`, `--console-listen`) |
| `authorize` | Authorize gateway requests and accept response facts from a separate `/v1/observe` reporter |
| `remediate` | Async Cloudflare Rules Lists, Nginx `geo`/`map`, CAEP session revocation and Slack/Feishu/webhook dispatcher (`--dry-run` default) |
| `eval` | Run local TLS verification suite (`--compare` for Shadow vs Challenge-Only vs Enforce, `--json`, `--output FILE`) |
| `demo` | `--live` for the interactive operator console (`--no-serve` for CI burst), or `--seed 42` for passive replay |
| `ingest` / `replay` / `serve` | Offline/streaming log ingestion (`canonical`, `nginx`, `envoy`, `nginx_combined`, `aws_alb`, `cloudflare_json`) and blast-radius replay |
| `bench` | 300k-session synthetic core/end-to-end/saturation benchmark (`--profile`, `--sessions`, `--seed`) |
| `marker mint` / `verify` | Signed cross-session flow markers (`pkg/marker`) |
| `version` | Print build version, commit, build time and Go runtime JSON |

Exit codes: `0` success, `2` invalid arguments/input, `3` failed verification, `1` other errors.

</details>

## Documentation & Resources

- [Changelog](CHANGELOG.md) · [OpenAPI](schemas/openapi.yaml) · [Runtime configuration schema](schemas/runtime_config.schema.json) · [Behavior rules schema](schemas/behaviors.schema.json) · [Decision audit schema](schemas/decision_audit.schema.json)
- [Deployment & operations guide](docs/integration.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Evaluation & benchmarks](docs/evaluation.md) · [Operational limits](docs/limitations.md)
- [Load test](benchmarks/load-test/README.md) · [External-process client lab](benchmarks/real-world-lab/README.md) · [Grafana dashboard](deploy/grafana/trailglass-dashboard.json) · [Prometheus alerts](deploy/prometheus/alerts.yml)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 License](LICENSE)
