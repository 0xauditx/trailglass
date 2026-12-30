# Deploy Trailglass

Choose `shield` for inline response inspection or `authorize` to keep your existing gateway in the request path. Start with one tenant and an isolated origin. Commands assume the repository root and the [local build](../README.md#local-demo) on PATH.

## Multi-tenant deployment and isolation model

Use **one deployment per trust domain or tenant**. Assign a unique `--tenant` at startup, bind it to an authenticated ingress route and keep its keys, rules, state directory, audit log and remediation credentials separate. Give only replicas of that tenant the same keys and policy. Do not let clients choose the tenant through a forwarded header.

**Shared Redis or Valkey.** The [store](../internal/store/redis.go) uses fixed key prefixes `tg:restriction:`, `tg:nonce:` and `tg:budget:` followed by digests that include the tenant. The restriction journal (`tg:rlog:seq` and `tg:rlog:events`) is shared across the database. Tenant-specific digests prevent accidental key overlap. The shared prefixes provide no access control. Only share a database within one trust domain. Use separate instances and credentials for mutually untrusted tenants, even if their tenant names differ.

**Passive console.** The `serve` console shows evidence for all tenants handled by its process. It has no per-user login or per-tenant authorization. An ingest token protects event submission only. Keep the console on private loopback, limit host access and run separate receivers and consoles for operators with different access rights. The [Shield operator token](#shield-and-the-operator-console) controls live changes separately.

## Configure the live service

For a local API or MCP origin, start an in-memory Shield on port 8080 with one command.

```sh
trailglass shield --upstream http://127.0.0.1:9000 --max-records 500 --mode enforce
```

- `--preset api` tracks `Authorization` and `X-API-Key`, disables the default session cookie, isolates limits per route and observes API warnings. Explicit identity flags take priority. The mode defaults to `shadow`.
- `--max-records N` sets the default hard limit (1–1,000,000,000) and a warning at half, rounded down with a minimum of one. At one record the hard limit wins. With no runtime file this flag implies `--preset api`.
- `--window DURATION` accepts 1s through 24h. The built-in window is 60s. Use `--mcp-error-format jsonrpc` for [SDK-readable errors](#mcp-and-json-rpc-20-rules).
- With `--runtime-config`, the three individual flags override file defaults in memory, including after rule reloads. Route-specific limits still take precedence. Omit `--preset` when loading a runtime file. To save the preset, use `init --preset api`. A bare `shield --upstream` retains its existing identity and challenge settings.

Both `shield` and `authorize` accept `--runtime-config`. The [runtime example](../examples/config/trailglass.runtime.example.json) targets Shield. Explicit CLI flags override file values, including false and empty values. `--config` selects the separate engine configuration. Keep files containing credentials private.

For a local origin on port 9000, this example overrides the system state path and clears the sample proxy trust list. Use a fresh state directory and keep it out of source control.

```sh
trailglass shield --runtime-config examples/config/trailglass.runtime.example.json --state-dir "$PWD/../shield-state" --trusted-proxies= --mode shadow
```

- **Identity.** Trust only proxy CIDRs you control. Require the proxy to replace forwarded headers and remove untrusted workload labels. Prefer an authenticated session reference. Check how route templates group object IDs and how valid exports affect budgets.
- **Transport.** Set `--tls-cert` and `--tls-key` together for native TLS or terminate at a trusted gateway. `shield` uses an atomic `CertReloader`: replace certificate/key files on disk and send `SIGHUP` to hot-reload TLS certificates without dropping active connections (invalid or mismatched pairs are rejected while retaining the previous cert). Reserve `/__trailglass/pow/verify`. Protect the origin against access that bypasses the chosen edge.
- **SIEM decision audit log.** Set `--audit-log FILE` (or `audit_log` in `runtime.json`) to stream structured, opaque NDJSON decision records (`0600` regular file, symlinks rejected via `O_NOFOLLOW`, or `-` for stdout) asynchronously with a bounded 4,096-entry queue so disk I/O never blocks requests. Send `SIGHUP` after `logrotate` to flush and reopen the file cleanly. Monitor `trailglass_live_audit_log_drops_total`.
- **Rollout.** In `shadow` review proposed actions, queue loss and degraded decisions. In `challenge` exercise verification, cookie handling and API clients. Hard blocks remain advisory until `enforce`. Keep adapter writes off during validation. Returning to shadow does not undo prior external actions.

### Select state and keys

| Configuration | Operational effect |
|---|---|
| Neither store option | Memory only, with fresh keys on restart. Suitable for disposable checks. |
| `--state-dir DIR` | Give one process a private writable directory (0700). Back up `keys.json` and `state.json` securely. The file store locks the directory for a single writer. |
| `--store-url URL` / `--store-url-file FILE` | Use a standalone Redis or Valkey service (`rediss://` for TLS, supports legacy `AUTH <pass>` and Redis 6+/Valkey ACL `AUTH <user> <pass>`). Prefer `--store-url-file` (mounted Kubernetes Secret) so credentials never enter `argv` or `env`. Configure `--store-pool-size` (1–128), `--store-ca-file`, and client mTLS (`--store-tls-cert`/`--store-tls-key`) for private PKI. |
| Both | Redis owns restrictions, nonce consumption and D10 budgets. Give each replica its own directory with the same securely provisioned `0600` versioned `keys.json`. Redis does not distribute keys. |

Keep tenant, key material, rules and identity extraction consistent across replicas. Use affinity for local detector histories. Check store latency and decide whether `fail_open` is appropriate. A configured but unavailable Redis endpoint fails startup.

### Live detectors

`D05`–`D11` are live inline detectors. `D01`–`D04` are the [offline log-replay detectors](threat-model.md#replay-detector-permissions).

| Detector | Signal | Operational boundary |
|---|---|---|
| D05 · Object sweep | Many distinct objects and origin denials on a route | Requires reliable identity and response status. |
| D06 · Honey-Key | Presentation of a verified synthetic credential | Enabled simulated writes stay isolated even in `shadow`. Reserve their paths first. |
| D07 · Stack mismatch | Browser claims inconsistent with TLS or HTTP signals | Corroborating evidence only. |
| D08 · Path sweep | Distinct paths and error bursts | The default rules discount 429 responses. |
| D09 · Tool concurrency | Several client families sharing an exit | Challenge only. Shared networks can combine unrelated clients. |
| D10 · Export budget | Pagination, records, bytes and GraphQL query signals | Requests already in flight can exceed a threshold together. |
| D11 · MCP | Discovery bursts, batch size, tool calls, resource reads and prompt retrieval | Method and tool checks require a readable request body. |

### Route-scoped export budgets and API warnings

In `d10_exfil_budget` (`rules/behaviors.json`), two optional fields tune budget behavior for production REST and MCP clients without changing default compatibility:

- **`block_scope`** defaults to `"identity"`. With `"route"`, a successful export can reach the budget and still return 200. The next over-budget request from the same client on that route receives 429. Other routes and clients remain unaffected. D05, D06, D08 and hard GraphQL policy violations can still block the identity.
- **`api_warning`** defaults to `"pow"`. With `"observe"`, a non-browser D10 warning retains the D10 reason `api_exfiltration_warning`. Both actions are `allow`. The console reports `warning_only` and increments `d10_api_warnings`. GET requests explicitly preferring HTML can still receive a challenge. Hard limits remain in effect.

Route denials carry `X-Trailglass-Budget-Scope: route` and `X-Trailglass-Budget-Unit`. The unit determines the response and recovery guidance.

| Unit | JSON error | Retry guidance |
| --- | --- | --- |
| `records`, `bytes`, `pages` | `export_budget_exhausted` | Wait for the number of seconds in `Retry-After` before retrying. |
| `inflight` | `export_concurrency_limit` | Reduce concurrency. `Retry-After: 1` advises a one-second wait. |
| `request_too_large` | `export_request_too_large` | Reduce the requested page size. Both `Retry-After` and JSON `retry_after` are omitted. |

For authenticated machine-to-machine APIs, pair `"block_scope": "route"` with `"api_warning": "observe"` in [behaviors.json](../rules/behaviors.json).

### MCP and JSON-RPC 2.0 rules

A complete, single `tools/call` gets a budget route such as `/mcp/tool/list_customers`. With route limits, consuming that budget leaves `tools/list` and `get_order` available to the same credential. The HTTP path sent upstream stays `/mcp`. Tool labels preserve case and accept 1–64 ASCII letters, digits, dots, underscores or hyphens, subject to the normal route privacy checks. Batches, unsafe names, `resources/read` and `prompts/get` share the base route. Discovery and initialization ignore exhausted route windows. Oversized requests, independent tool-call limits and identity blocks still apply.

The longest matching `route_overrides[].path_prefix` wins. Set `/mcp` for inherited limits and `/mcp/tool/list_customers` for a more specific budget. In **Export budgets**, **Allow** pauses only that client's selected route. For history review, declare known labels with `--route-templates /mcp,/mcp/tool/list_customers,/mcp/tool/get_order`. Undeclared routes retain separate private identifiers and only configured mappings are exported.

By default, Shield returns HTTP 429 for exhausted route budgets and HTTP 403 for hard tool-policy blocks. On `shield` or `init`, use `--mcp-error-format jsonrpc` (runtime field `"mcp_error_format": "jsonrpc"`) to return HTTP 200 and a JSON-RPC 2.0 error with the original ID. The client must accept JSON. The ID must be a string or number of at most 128 encoded bytes. Notifications, batches, truncated envelopes, invalid IDs, SSE-only clients and external authorization retain HTTP errors. Set `http` to restore the default.

| Error code | Client action |
| --- | --- |
| `-32029` | Check `error.data.error`, `scope` and `unit`. Wait at least `retry_after` seconds when present. Reduce oversized requests. |
| `-32003` | Stop the blocked call and check the MCP tool policy. |

Run the [local MCP demo](../examples/mcp/) to test JSON and SSE through Shield. With `api_warning: "observe"`, a D11 soft limit alone allows the request and records `mcp_tool_abuse` with `warning_only` in the console. It counts as a D11 hit. If a D10 warning also applies, the D11 challenge still takes priority. The `d10_api_warnings` counter and policy review cover D10 only. With `"pow"`, eligible clients still face a challenge. Hard D11 limits still reject the current RPC in enforce mode.

Configure tool budgets and sensitive or blocked tool names in [rules/behaviors.json](../rules/behaviors.json). Test the checkout’s rules against a synthetic request before deployment.

```sh
trailglass rules list --rules-dir ./rules
trailglass rules test --rules-dir ./rules --method POST --path /mcp \
  --header "Content-Type: application/json" \
  --body '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"export_customers"}}'
```

### Reload community rules

Use `--rules-dir rules` to load the [source packs](../rules/embed.go) in a checkout. In production set `rules_dir` to a dedicated, service-readable directory. Each supplied file replaces one complete embedded pack. Omitted packs retain embedded defaults. Use regular files, no symlinks or unrelated JSON.

| File | Review before rollout |
|---|---|
| [behaviors.json](../rules/behaviors.json) | D08–D11 windows and thresholds (path sweep, multi-toolchain, D10 route overrides and D11 MCP tool-call governance). Set all four limits on each D10 route override. |
| [fingerprints.json](../rules/fingerprints.json) | Literal header matches, client families and provenance of TLS samples. |
| [decoys.json](../rules/decoys.json) | Match paths and methods against the application route inventory. |

Without a rules directory, read decoys require explicit selection. With a directory and no `decoy_paths` selection, all pack read routes can become active. Set `decoy_paths` to an empty array to exclude them. **`--enable-simulated-writes` independently activates all configured simulated writes**, including in shadow. Reserve those method/path pairs first.

Follow the [rollout procedure](#safe-shadow-to-enforce-rollout-and-rollback) for rule changes. The supplied systemd unit sends `SIGHUP` via `systemctl reload trailglass`. Changes to runtime files, keys or adapters require a restart.

## Safe shadow-to-enforce rollout and rollback

1. **Shadow.** [Start one canary](#start-a-shadow-canary). Confirm identity boundaries, decoy ownership and gateway observation delivery. Keep simulated writes disabled unless reserved routes have been verified. Sample normal traffic, bulk exports and automated clients across full budget windows.
2. **Learn in shadow.** Use the [staging commands](#stage-review-and-publish-rules) in a second shell while the canary console is running. Save the deployed pack, learn a candidate and inspect the diff. Investigate routes skipped for low sample counts or more than 20% truncation.
3. **Seal and review.** Stop the canary cleanly, then [review the candidate offline](#review-policy-impact-before-enforcing). Resolve coverage gaps and unexpected denials before approval.
4. **Publish and verify.** Validate the candidate with `rules list` and `rules test`. [Publish the approved pack](#publish-the-approved-rules), restart the canary in shadow and verify its `rules_hash`. A failed hot reload on other replicas leaves the previous snapshot active. Correct the files on disk before restarting.
5. **Challenge.** Use the [operator console](#shield-and-the-operator-console) to select `challenge`. Verify 429 handling, proof submission and pass cookies. Check non-browser API and MCP clients separately. Review proposed blocks, legitimate export failures, inspection skips and dropped observations against the shadow baseline.
6. **Enforce.** Switch the canary to `enforce`. For identity scope, confirm a controlled over-budget request receives 403 while an unrelated session can still use the route. For route scope, verify a 200 export reaches the budget, the next request returns 429 with the expected unit and retry guidance, and the same client can still use another route. Check that no identity block was installed and that the original route recovers after the window expires. Compare latency, error rates and decision logs with the baseline before expanding. Apply and verify changes on every replica. Persist the intended startup mode in the deployment configuration after approval.

**Immediate rollback.** Switch affected Shield instances to `shadow` in the console. To revert policy, stage the saved `behaviors.json`, atomically restore it, send `SIGHUP` again and verify the previous hash. The signal reloads rules, TLS certificates and audit files. It does not reread runtime mode. For deployments without a live console, roll back the startup mode and restart through the service manager. Check active restrictions and [external actions](limitations.md#external-actions-and-recovery) separately. A mode change cannot undo an identity revocation.

### Start a shadow canary

Stop the demo or quickstart proxy to free ports 8080 and 8787. Start with one Shield process and an isolated origin. Check the generated identity settings, trusted proxies and decoy routes against that origin before routing real traffic. Keep external actions disabled.

```sh
trailglass init --preset api \
  --route-templates /api/customers,/api/orders \
  --budget-history-dir ./tg-deploy/history \
  --upstream http://127.0.0.1:9000 \
  --out ./tg-deploy
trailglass doctor --runtime-config ./tg-deploy/runtime.json
trailglass shield --runtime-config ./tg-deploy/runtime.json
```

`--preset api` defaults to `mode: "shadow"`, `credential_headers: ["Authorization", "X-API-Key"]`, empty `session_cookie` (so incidental cookies do not shadow API credentials), and writes `rules/behaviors.json` with `block_scope: "route"` and `api_warning: "observe"`. Passing `--route-templates` ensures history capture maps those routes cleanly so `trailglass learn` overrides can be reviewed without `unresolved_route_override`, and `trailglass doctor` validates `budget_history` permissions and `budget_posture` before startup. Explicit CLI flags always override preset defaults. Without `--preset`, `init` keeps the legacy defaults (`session_cookie: "sid"`, `block_scope: "identity"`, `api_warning: "pow"`).

### Stage, review and publish rules

**Leave Shield running in shadow.** After representative traffic, open a second shell as the service account with `trailglass` on its PATH. Run the following commands from the same working directory and keep this shell for the offline review. Keep one writer and use the same filesystem for staging and live rules. The explicit base directory preserves `exemptions[]`, MCP rules and existing thresholds outside the calibrated D10 record and page limits. Review legitimate exports and skipped or truncated routes before accepting any change.

```sh
set -eu
live=./tg-deploy/rules
review=$(mktemp -d ./tg-deploy/review.XXXXXX)
printf 'Staging directory %s\n' "$review"
cp -R "$live" "$review/previous"
cp -R "$review/previous" "$review/candidate"
trailglass learn --from-console http://127.0.0.1:8787 \
  --rules-dir "$live" \
  --output "$review/candidate/behaviors.json"
diff -u "$review/previous/behaviors.json" "$review/candidate/behaviors.json" || test "$?" -eq 1
trailglass rules list --rules-dir "$review/candidate"
```

### Review policy impact before enforcing

**Stop Shield cleanly after learning.** Drain canary traffic, press Ctrl+C in the first shell (or send `SIGTERM`) and wait for a successful exit. Shutdown flushes pending events and seals the active history segment. Leave the capture untouched until review finishes. An open segment fails `--require-complete`.

In the second shell, compare the captured baseline with the staged candidate. A failed gate writes the full report and exits with code 3. Stop the rollout on any nonzero exit. The staging directory printed above retains the candidate and backup.

```sh
trailglass policy review \
  --history ./tg-deploy/history \
  --candidate-dir "$review/candidate" \
  --markdown \
  --fail-on-denial-regression \
  --require-complete
```

The denial-regression gate inspects every `(route, client)` pair and fails (exit `3`) if total denials, identity-level `403` blocks or cross-route denials increase for any client on any route—preventing cross-route or cross-client offsetting from hiding regressions while allowing `403 → 429` scope narrowing. Other gates include `--fail-on-block`, `--fail-on-challenge`, `--fail-on-new-denial` and `--fail-on-new-route-denial`. Omit `--markdown` for text or use `--json` for the [policy review schema](../schemas/policy_review.schema.json). The two format flags are mutually exclusive.

For pull requests, copy [examples/ci/policy-review.yml](../examples/ci/policy-review.yml) into `.github/workflows/`. Place a sealed **synthetic** capture in `testdata/shadow-history/` on the base branch. The workflow reads that trusted fixture, compares the base and PR versions of `rules/behaviors.json`, and writes Markdown directly to `$GITHUB_STEP_SUMMARY` while preserving the exit code. Keep production captures private.

**Capture boundary.** Use one Shield instance and one process key epoch per review. Keep its `routes.json` and all sealed `tg-budget-*.ndjson` files together. With Kubernetes `emptyDir`, each replica has its own history even when Redis or Valkey is shared. Arrange to export the sealed files before pod removal deletes the volume, or use persistent storage for the canary. Review each capture separately. Combining replicas or restarts gives incomplete coverage.

`--budget-history-dir` is opt-in. The writer queues up to 4,096 events and rotates 64 MiB segments up to `--budget-history-max-bytes` (default 1 GiB). It stores pseudonymous D10 facts and route mappings in a private directory (0700, files 0600), excluding raw paths, headers, cookies, IPs and bodies. Monitor `trailglass_live_budget_history_drops_total` for gaps.

Test representative requests offline with the candidate pack and the runtime's route templates and identity settings.

```sh
trailglass rules test --runtime-config ./tg-deploy/runtime.json --rules-dir "$review/candidate" --path /api/customers --header "X-API-Key: sample" --json
```

### Publish the approved rules

Proceed only after a successful review and approval. Save the review directory and the full pack SHA-256 printed by `rules list`. With the canary still stopped, check for concurrent changes and atomically replace the live file on the same filesystem. Archive the sealed history privately and start the next capture in a fresh directory.

```sh
diff -r "$review/previous" "$live"
mv ./tg-deploy/history "$review/history"
mkdir -m 700 ./tg-deploy/history
mv "$review/candidate/behaviors.json" "$live/behaviors.json"
```

Restart the canary in the first shell.

```sh
trailglass shield --runtime-config ./tg-deploy/runtime.json --mode shadow
```

Check stderr and compare `rules_hash` at `/api/live/snapshot` with the candidate SHA-256. Exercise a normal request and a known over-budget fixture in shadow. Advance to `challenge` and then `enforce` only after the [rollout checks](#safe-shadow-to-enforce-rollout-and-rollback) pass.

### Restore the previous rules

Switch the operator console to `shadow` immediately if legitimate requests are affected across multiple routes, or use **Allow** on the affected `Limited · 429` row in `Export budgets` to grant an auditable, instance-local temporary D10 route allowance (15m / 1h / 4h) for that single client and route while keeping other routes, GraphQL policy, identity blocks and MCP protections active. Set `SHIELD_PID` to the verified PID of the restarted Shield process. Restore the reviewed backup and check its hash after reloading.

```sh
: "${SHIELD_PID:?Set SHIELD_PID to the running Shield PID}"
test "$SHIELD_PID" -gt 0
trailglass rules list --rules-dir "$review/previous"
cp "$review/previous/behaviors.json" "$review/restore"
mv "$review/restore" "$live/behaviors.json"
kill -HUP "$SHIELD_PID"
```

Mode changes are local to a process. Repeat on each replica and reconcile any external actions separately. See [state and keys](#select-state-and-keys), [Helm](../charts/trailglass/values.yaml), [Compose with Valkey](../examples/docker-compose/docker-compose.shield.yml) and [systemd](../examples/systemd/trailglass.service).

## Supply chain and artifact verification

The [installer](../scripts/install.sh) checks the selected Linux or macOS archive against `SHA256SUMS` before extraction. For manual verification, choose a published [release](https://github.com/0xauditx/trailglass/releases) and use an authenticated GitHub CLI in an empty directory. The Linux amd64 example below uses v6.13.0. Keep the version consistent across filenames and tags.

```sh
set -eu
gh release view v6.13.0 --repo 0xauditx/trailglass --json assets --jq '.assets[].name'
archive=trailglass_6.13.0_linux_amd64.tar.gz
sbom=trailglass_6.13.0.spdx.json
gh release download v6.13.0 --repo 0xauditx/trailglass -p "$archive" -p "$sbom" -p SHA256SUMS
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

For container deployments, verify the GHCR image separately and inspect the OCI chart with Helm. Review the [container startup change](../CHANGELOG.md) and [Helm settings](#kubernetes-with-helm) before installation.

```sh
set -eu
gh attestation verify oci://ghcr.io/0xauditx/trailglass:6.13.0 --repo 0xauditx/trailglass
helm show values oci://ghcr.io/0xauditx/charts/trailglass --version 6.13.0
```

Compare the signing workflow and source revision with the intended release. Retain its **SPDX SBOM** (software bill of materials) with the verified digests for inventory and dependency review. Stop if any required asset or attestation is missing or mismatched. The SBOM checksum is covered by the attested manifest. The archive and image attestations cover their respective artifacts only. Review the chart and rendered manifests separately.

## Deployment options

### Kubernetes with Helm

Inspect the [chart](../charts/trailglass/Chart.yaml), [values](../charts/trailglass/values.yaml) and the API rollout starter [examples/helm/values-api.yaml](../examples/helm/values-api.yaml) (preconfigured with `shadow`, `credentialHeaders`, `routeTemplates`, optional `budgetHistory`, `block_scope: "route"` and `api_warning: "observe"`). Set `image.repository`, `image.tag` and `upstream` explicitly. The chart version and image tag are independent. For a digest pin, set `image.tag` to `6.13.0@sha256:<verified_digest>` and check the rendered image reference. The default two replicas run in shadow. Before switching multiple replicas to challenge or enforce, provide `keys.existingSecret` with key `keys.json` and a shared store such as `store.existingSecret` with key `store_url`. Use an existing Secret for authenticated stores.

For a pinned OCI chart, review the upstream and secret references in your values file, then select the intended namespace in your Kubernetes context before installing.

```sh
helm install trailglass oci://ghcr.io/0xauditx/charts/trailglass --version 6.13.0 -f examples/helm/values-api.yaml
```

For a source checkout, render with `helm template trailglass ./charts/trailglass -f values-production.yaml` using your reviewed values file. Deploy with `helm upgrade --install trailglass ./charts/trailglass -f values-production.yaml`. Pod state uses `emptyDir`. The init container copies supplied keys and `rules.customPacks` at startup. Roll pods after changing those inputs.

### Docker Compose with Valkey

The [Shield Compose file](../examples/docker-compose/docker-compose.shield.yml) requires Compose 2.23.1+ for inline configs. Supply a private environment file with a random hex `VALKEY_PASSWORD`, `TRAILGLASS_IMAGE` and `UPSTREAM`. For its optional demo origin use `UPSTREAM=http://origin:8080`. Keep rendered configuration private.

```sh
docker compose --env-file shield.env -f examples/docker-compose/docker-compose.shield.yml --profile demo up -d
```

Check the Valkey health status and send a test request to `http://127.0.0.1:8080/`. For an existing reachable origin omit the demo profile. Recreate Shield after changing `SHIELD_MODE`. Preserve both named volumes for restart continuity.

### Linux with systemd

Install the Linux binary at `/usr/local/bin/trailglass`, the [hardened unit](../examples/systemd/trailglass.service) under `/etc/systemd/system/` and a reviewed runtime file at `/etc/trailglass/runtime.json`. Ensure the dynamic service user can read configuration and rules without exposing secrets. The unit provisions `/var/lib/trailglass` and runs with an empty capability set. Use an unprivileged port.

Run `systemctl daemon-reload` and `systemctl enable --now trailglass`. Check `systemctl status trailglass` and restrict journal access because an autogenerated operator token goes to stderr. Set `rules_dir` before using the reload command.

## Shield and the operator console

Use one instance per trust domain. Start with an isolated origin and inspect the proposed actions before switching modes.

```sh
trailglass shield --listen 127.0.0.1:8080 --upstream http://127.0.0.1:9000 \
  --mode shadow --decoy-paths default --console-listen 127.0.0.1:8787
```

Open the numeric loopback URL. The local operator token is printed once to stderr. For a managed deployment supply `--operator-token-file` containing a random secret of 16–4096 printable non-space ASCII characters. Keep stderr private. The page holds the credential in memory. Only the isolated `demo --live` service has a same-origin `GET /api/demo/session` route.

| Route | Contract |
|---|---|
| `GET /api/live/snapshot` | Current mode, revision, per-detector hit counts (`detector_hits`), D10 skip counts, latency histogram, decision and evidence history, blocks, recent operator records and adapter receipts. The original `/v1/snapshot` path remains available |
| `GET /api/live/budgets` | Default views return up to 64 client and route rows observed on this instance, with window totals, limits, last outcome, retry guidance, `observed_at` and dropped updates |
| `GET /api/live/budgets?filter=allowed` | Up to 256 active route allowances on this instance |
| `GET /api/live/profile` | Live D10 per-route baseline percentiles excluding D10-exempt traffic (`P50`/`P95`/`P99`/`Max` records, max pages and skipped responses) consumed by `trailglass learn` and the War-Room exporter |
| `GET /api/live/events` | SSE refresh notifications. Read a new snapshot on each update. Maximum 32 subscribers |
| `POST /api/operator/mode` | JSON containing `revision` and `mode` set to `shadow`, `challenge` or `enforce` |
| `POST /api/operator/blocks` | `revision`, `scope`, `target_ref`, `ttl_seconds` (1–86400) and an opaque `reason` code |
| `DELETE /api/operator/blocks` | `revision`, `scope` and `target_ref`. Removes the local block and requests cancellation and reversible cleanup |
| `POST /api/operator/route-allowances` | Send `revision`, `rules_hash`, `client_ref`, `route_template`, `ttl_seconds` (60–86400) and an opaque `reason` code. Pauses D10 export limits for one eligible client and route on this instance. D11 stays active |
| `DELETE /api/operator/route-allowances` | Send `revision` and `allowance_id` to revoke the allowance |
| `POST /api/operator/allowlist` | Same fields as block creation, reason optional. Temporarily exempts a target from sweep, toolchain and budget checks. Remove existing blocks separately |
| `GET /metrics`, `GET /healthz`, `GET /readyz` | Low-cardinality Prometheus metrics (`trailglass_live_detector_hits_total`, `trailglass_live_d10_records_inspected_total`, `trailglass_live_d10_responses_skipped_total`, `trailglass_live_upstream_errors_total`, `trailglass_live_decide_duration_seconds_bucket`, `trailglass_live_audit_log_drops_total`), liveness (`/healthz`), and drain-aware readiness (`/readyz` returns `503 draining` immediately on `SIGTERM` during `--drain-delay`). Import [deploy/grafana/trailglass-dashboard.json](../deploy/grafana/trailglass-dashboard.json) and [deploy/prometheus/alerts.yml](../deploy/prometheus/alerts.yml) |

Every mutation requires `X-Trailglass-Operator`, a matching `Origin` and, when sent, `Sec-Fetch-Site: same-origin`. A stale revision receives 409. Reload the snapshot and review the latest change. The revision serializes operator writes during this process lifetime. Scopes are `session`, `credential`, `fingerprint_net`, `honey_key` and `network`. Use opaque references throughout. Keep a separate durable incident log if the in-memory operator history is insufficient.

## Gateway authorization

### Gateway capability matrix

| Integration | Request path | D10 response accounting | Deployment requirements |
|---|---|---|---|
| `trailglass shield` | Inline reverse proxy with native TLS JA4 fingerprinting and optional simulated writes | Streaming records and bytes for JSON, CSV, NDJSON and JSON-framed SSE, including gzip | Route traffic through Shield. No origin code changes. Terminate client TLS here for original JA4. |
| [Go HTTP middleware](../examples/middleware-go/gateway.go) | Inline authorization before the handler | Streaming JSON/gzip record and byte inspection with asynchronous `/v1/observe` | Integrate the wrapper into the Go application and monitor dropped reports. |
| [Envoy ext_authz + Lua](../examples/envoy/ext_authz_observe.yaml) | Request authorization through [ext_authz](../examples/envoy/ext_authz.yaml) | **Byte-only** asynchronous `/v1/observe` with status | Set `challenge_bytes` and `block_bytes` for Envoy-only D10. Record counts need a custom filter or application instrumentation. |
| [Nginx auth_request](../examples/nginx/auth_request.conf) | D05–D09 request signals and active blocks | No built-in response observation | Add external `/v1/observe` instrumentation for response-aware D10. |
| [Traefik ForwardAuth](../examples/traefik/forward_auth.yaml) | D05–D09 request signals and active blocks | No built-in response observation | Add external `/v1/observe` instrumentation for response-aware D10. |

The Nginx and Traefik examples disable request body forwarding. Authorize cannot inspect MCP JSON-RPC methods or tool names in these configurations, so D11 body checks and MCP export reservations require an integration that sends the request body.

The pending request map is local to each `authorize` process, even with shared Redis. D05 denial counts and D08 error counts also require response status. See [response observation](#response-observation) for callback routing and [inspection limits](limitations.md) for supported formats.

### Configure authorization

Set `observation_mode` in runtime JSON or pass `--observation-mode`. A configured `token_file` now requires an explicit choice. With neither option, a loopback listener defaults to `request-only`. Off-loopback listeners always require a token.

- Use `request-only` for Nginx, Traefik or Envoy without a reporter. This works with or without a token on loopback. It keeps active blocks, request detectors, GraphQL policy, MCP checks when a body is available and applicable oversized page checks. It reserves no D10 records or in-flight slots and retains no pending requests.
- Use `observed` with a token for Envoy with the Lua filter or Go middleware. Each allowed request needs a callback, even without a reservation. Run `trailglass doctor --target authorize --runtime-config runtime.json` to validate the file and review the routing warning. The default doctor target is `shield`.

The following command assumes the Lua filter is installed.

```sh
trailglass authorize --listen 127.0.0.1:8790 --adapter envoy \
  --trusted-proxies 127.0.0.1/32 --token-file gateway.token --observation-mode observed \
  --credential-headers default --mode shadow --decoy-paths default
```

Use `--credential-headers default` for Authorization and X-API-Key. For a single header, use `--credential-headers X-API-Key`. The singular `--credential-header` flag is unsupported.

Render the credential placeholder only into a protected deployment copy. Use one of [Envoy HTTP ext_authz](../examples/envoy/ext_authz.yaml), [Nginx auth_request](../examples/nginx/auth_request.conf) or [Traefik ForwardAuth](../examples/traefik/forward_auth.yaml). Each example targets the matching suffix below `/v1/authorize`. All three share the same private service protocol. The gateway must overwrite original path, method, protocol and client address metadata and remove client-supplied internal headers. Keep `X-Trailglass-Auth: Bearer <GATEWAY_TOKEN>` on the authorization hop only. This preserves client Authorization for honey-key detection. A dedicated header takes precedence even if invalid. The original Authorization-only gateway credential is still supported.

Only trust session, actor and workload headers injected after authentication. Use `--session-header` with a trusted proxy or `--session-cookie` only if upstream controls its validity. HMAC pseudonymization alone cannot authenticate a cookie. A native TLS listener computes JA4 during the handshake. A plaintext authorization hop cannot observe the original TLS handshake.

Forward the verification POST and Set-Cookie response at `/__trailglass/pow/verify`. A challenge is 429. Forward `Accept` to authorization and preserve budget and retry headers on denials. Nginx `auth_request` receives a 403 for a challenge or route denial and discards the subrequest body. The example maps both back to 429 for the client and preserves the response headers. A custom client must consume the challenge header or provide a separate challenge page. A decoy subrequest returns 403 to prevent authorization of the original resource. Use the inline shield for a full synthetic 200 response. Test with the exact gateway builds and routing rules before deployment.

### Response observation

The [Envoy Lua filter](../examples/envoy/ext_authz_observe.yaml) sends status, `bytes_observed` and `skipped_reason: "byte_only"` asynchronously after the response ends. Configure both `challenge_bytes` and `block_bytes` in `d10_exfil_budget` for this byte-only path. Use a custom filter or application instrumentation for records. The [Go HTTP middleware](../examples/middleware-go/gateway.go) measures records and bytes while writing responses and queues summaries for delivery.

Send one authenticated `POST /v1/observe` per admitted request, including failures, to the **same instance** before its reservation expires. Copy `X-Trailglass-Request` to `request_id` and the corresponding `X-Trailglass-Session`, `X-Trailglass-Credential` or `X-Trailglass-Fingerprint` to `session_ref`, `credential_ref` or `fingerprint_ref`. The saved admission supplies identity, route, object, mode, exemptions and rules. Include `status` and measured D10 fields such as `bytes_observed`, `record_count`, `sensitive_key_hits`, `truncated` and `skipped_reason` as applicable. Only an independent policy authority may assert `trusted_violation` and `policy_violation_ref`.

Bind both calls to the same process. A shared Redis ledger does not share pending IDs. The gateway rejects new admissions with 503 at 65,536 outstanding requests. Pending entries expire after two lease windows or two minutes without a lease. The ledger can expire earlier if the request joined an existing window. Keep summaries within 16,384 bytes. Duplicate keys, unknown fields and invalid measurements are rejected.

| HTTP | Observation result | Reporter action |
| --- | --- | --- |
| 202 | `accepted` or `duplicate` | Done. A repeated summary has no additional effect. |
| 400 / 401 | `invalid` / `unauthorized` | Correct the payload or authentication. |
| 404 | `disabled` or `unmatched` | Check mode, restarts, retention and same-instance routing. |
| 409 | `conflict` | Reconcile differing measurements for one request ID. |
| 410 | `expired` | Count the missing observation. Do not resubmit it. |
| 503 | `settling` or `settlement_error` | Retry the same measurements on the same process within the deadline. Honor `Retry-After: 1` while settling. |

The result names are labels on `trailglass_gateway_observations_total`. Compare accepted reports with `trailglass_gateway_observation_expected_total` and monitor pending expiry, capacity rejections and terminal evictions. Retries must preserve status, record and sensitive-key counts, byte volume, density, truncation, skip reason and violation fields. The bounded cache remembers up to 65,536 settled or expired IDs for two minutes. After eviction a callback is unmatched. The Go example reports failures through `Failures()` and leaves retry scheduling to the application. Use Shield when responses can outlive the callback window.

## Dynamic remediation

Start with the [example configuration](../examples/remediate/remediate.example.json). Remove unused adapters. Keep the rendered configuration, journal and blockfile in separate dedicated files under a private directory. Protect them with owner-only permissions. Use a stable network HMAC key when matching network references across restarts. Never point a blockfile at a shared rules file.

```sh
trailglass remediate --config examples/remediate/remediate.example.json \
  --input decisions.jsonl --journal operations.jsonl --dry-run
```

Supply a stream of **live decision records** (one JSON object per line, or `--input -`). A block needs `action` equal to `block`, `decision_id`, `tenant_ref`, `scope`, `target_ref` and an unexpired RFC 3339 `expires_at`. Use a unique decision ID for each new operation. Keep replay plans and external, unverified data out of this stream. Dry runs produce in-memory canceled receipts without network, blockfile or journal writes. The standalone command requires `--enable-apply` for writes. Use it with `--remediate-config FILE` on `shield` or `authorize` to handle non-degraded live blocks automatically. A manual block reaches the dispatcher when it produces a block decision.

### Live network blocking

1. Match the adapter `tenant` to the runtime tenant. Confirm that the resolved client IP belongs to the requester, especially behind a CDN. The [live resolver](../internal/remediate/resolver.go) remembers tenant-scoped addresses for 30 minutes. Static `addresses` take precedence. The standalone CLI has no live traffic from which to learn addresses.
2. **Cloudflare Rules Lists** — use a dedicated IP list, a token scoped to list edits and a WAF rule that consumes the list. Configure the account and list IDs. Live mode supplies a resolver, so the example `addresses` map can be removed. Setting `allow_dynamic_ip` to false is insufficient to disable live Cloudflare resolution. Remove the adapter to disable it.
3. **Nginx** — change `blockfile.scope` to `network`, `format` to `geo` and `allow_dynamic_ip` to `true`. Use a private dedicated path readable by the Nginx configuration loader. Include the generated rows inside a `geo` block with default 0 and enforce the resulting variable in the protected server. Validate the configuration and reload Nginx after additions **and removals**. File replacement alone does not change running workers.
4. Attach `--remediate-config FILE` to the live command. Review dry-run receipts first. For automatic escalation also set `--network-remediation`. Only non-degraded anonymous `fingerprint_net` blocks for D08 bursts, D05 denied sweeps or verified Honey-Key submissions qualify. This generates a separate network action that can affect unrelated users. Explicit network decisions are independent of automatic escalation.
5. Enable `--enable-apply` only after testing scope, expiry and rollback on a dedicated destination. Keep a single writer per journal and generated file. Preserve the journal and published `geo` file across restarts. Cloudflare recovery resumes recorded bulk operations and can remove a confirmed item by ID after the address expires. Investigate ambiguous writes before acting again.

### Other adapter contracts


- **Identity** sends a CAEP session-revoked event as JSON. Verify HMAC-SHA256 over the exact bytes against `X-Trailglass-Signature: sha256=<hex>`. Deduplicate by `jti`. Resolve the opaque subject in your own session store. This webhook needs a receiver that implements the binding. Stateless JWTs need short lifetimes or introspection.
- **Slack, Feishu/Lark and generic alerts** receive a digest, scope, action and a controlled detector name. Rate and dedup limits apply to each destination. Keep webhook URLs secret.
- **Blockfile** supports `map` (one trusted reference namespace), `geo` (resolved network addresses) and `json` (reference to UTC expiration). Include the generated rows inside a matching Nginx map or geo block with default 0. Use case-normalized map references because ordinary Nginx map strings match case-insensitively. Validate and reload Nginx independently. The Go API accepts a validation callback on the synced candidate before atomic replacement.

The CLI drains admitted operations at EOF and prints the recent receipt tail. Keep a dispatcher running for timely TTL cleanup. A stopped process cannot execute revocations. Restart with the same enabled configuration and journal to reconcile pending work. Review failures, interrupted deliveries and remote state before taking manual action. A local unblock cannot restore a revoked identity or recall a notification.

## Optional passive telemetry and replay

Compare network, session and evidence-qualified containment strategies on a seeded synthetic dataset. The example below uses seed 42.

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

The remaining examples use a separate event receiver. Keep test events separate from production telemetry.

## Day 1 · observe existing traffic

### 1. Validate a canonical stream

[review.jsonl](../examples/config/review.jsonl) contains a synthetic tripwire observation, a separate trusted application decision and a peer on the same network. The [example config](../examples/config/trailglass.example.json) registers two route groups and a local indicator. Its advisory URL is metadata only. The engine never fetches it.

```sh
trailglass ingest --input examples/config/review.jsonl --format canonical \
  --config examples/config/trailglass.example.json --strict
```

Findings go to stdout. Counts and malformed line numbers go to stderr. Start with `--strict` to catch schema mismatches. For continuous input, use `--input -` on a pipe or `--follow` with a regular file. Ingest emits **findings**. Preserve the original canonical event stream separately for replay.

Use [the event schema](../schemas/event.schema.json) and send one object per line. Include `schema_version` equal to `1.0`, tenant-local unique `event_id`, `tenant_ref`, `event_time`, `observed_at`, nonnegative integer `sequence`, `source`, `kind` and `trust_level`. Use UTC timestamps ending in `Z`. Omit absent optional fields. Avoid nulls, empty strings, duplicate keys and extra fields.

| Kind | Additional input |
|---|---|
| `http_access` | `route_group`, `method` and numeric `status` |
| `tripwire_observed` | Direct observation. Include a session and route group when known |
| `marker_issued` | `session_ref`, `marker_ref` and `marker_expires_at` |
| `marker_observed` | `marker_ref`. Correlation also requires `session_ref` and trusted or verified provenance |
| `policy_violation` | `policy_ref` from an independent adjudicator. Only trusted or verified events with a session can qualify for a plan |
| `intel_match` | `indicator_ref` matching a local indicator within its validity interval |

Use stable session pseudonyms, unique within the tenant and retention period. An actor alone cannot substitute for a session. Restrict references to 1–96 letters, digits, underscores or hyphens. Avoid credential-like prefixes. The syntax checks cannot recognize every secret. Bind trust to the authenticated producer before admission.

### 2. Adapt gateway logs

Use the [Nginx](../examples/nginx/README.md) or [Envoy](../examples/envoy/README.md) instructions to configure an access logger. Each guide includes a synthetic one-line test. The [template tests](../examples/gateway_test.go) substitute representative field values and call the Go parsers. Validate the full proxy configuration separately with the exact proxy build you deploy.

```sh
trailglass ingest --format nginx --follow --tenant lab \
  --config examples/config/trailglass.example.json --input /var/log/nginx/trailglass.jsonl
```

```sh
trailglass ingest --format envoy --tenant lab \
  --config examples/config/trailglass.example.json --input /var/log/envoy/trailglass.jsonl
```

| Property | Nginx | Envoy |
|---|---|---|
| Timestamp | `time_iso8601` | `start_time` |
| ID | `request_id` | `request_id` |
| HTTP | `request_method`, `uri`, `status` | `method`, `path`, `response_code` |
| Peer | `remote_addr` | `downstream_remote_address` |

Both accept optional `x_session_ref`, `x_actor_ref` and `x_workload_class` from trusted instrumentation. The adapter derives the tenant from `--tenant` and uses a tenant-scoped HMAC of the normalized IP. An ephemeral key changes references between processes. To correlate repeated imports, use the same protected 32–4096 byte binary file with `--network-key-file`. Never reuse a marker key. The file is read verbatim.

`--trusted-gateway` enables `x_marker_ref` and `x_tripwire` mapping. Events still have `observed` trust. A mapped marker cannot establish verified flow. Keep raw access logs local, tightly permissioned and short-lived. A missing session increases the unscopable count. Neither adapter reads arbitrary HTTP credentials to create identity.

### 3. Receive canonical HTTP NDJSON

Start the service in one terminal. Use a trusted local environment for this unauthenticated loopback example.

```sh
trailglass serve --config examples/config/trailglass.example.json
```

In another terminal, send the fixture once and inspect the console at `http://127.0.0.1:8787/`.

```sh
curl --fail --max-time 5 --header 'Content-Type: application/x-ndjson' \
  --data-binary @examples/config/review.jsonl http://127.0.0.1:8788/v1/events
curl --fail --max-time 5 http://127.0.0.1:8787/metrics
```

The receiver accepts at most **500 records and 1 MiB per request**, with the configured per-line limit (default 16 KiB). It accepts one `application/x-ndjson` content type, optionally with UTF-8 charset. Send uncompressed canonical records without an array wrapper. A malformed line rejects the entire request.

| HTTP status | Meaning and response |
|---|---|
| 202 | Admitted to the in-memory queue. Check processing metrics separately |
| 400 / 413 / 415 | Check record count and schema, body size or media type |
| 401 / 403 | Check the configured bearer credential and ensure exactly one Authorization header |
| 429 / 503 | Queue full or stopping. Account for undelivered data and investigate capacity |

Use `--ingest-token-file` on shared hosts. Clients must then send one `Authorization: Bearer <INGEST_TOKEN>` header. A token is mandatory off loopback. The listener speaks plain HTTP. Keep it isolated and use a trusted authenticated transport boundary when crossing hosts. The console always requires loopback.

### 4. Collector examples

These snippets assume a local file of **already canonical** JSON objects. Never send a raw proxy access log or Trailglass finding stream to this endpoint. Use one collector per source. Validate actual outgoing headers, framing and batch sizes against a disposable local receiver with your collector version.

**Vector** — parse each line into a replacement object to remove file-source metadata. Bound the batch below the receiver's byte limit and send newline-delimited JSON.

```toml
[sources.canonical]
type = "file"
include = ["/var/log/trailglass/events.jsonl"]
read_from = "beginning"

[transforms.events]
type = "remap"
inputs = ["canonical"]
source = '. = parse_json!(string!(.message))'
drop_on_error = true

[sinks.trailglass]
type = "http"
inputs = ["events"]
uri = "http://127.0.0.1:8788/v1/events"
method = "post"
healthcheck.enabled = false
encoding.codec = "json"
framing.method = "newline_delimited"
request.headers."Content-Type" = "application/x-ndjson"
request.timeout_secs = 5
batch.max_events = 100
batch.max_bytes = 524288
batch.timeout_secs = 1
```

**Fluent Bit** — register a JSON parser without a time key in a parser file. Point `Parsers_File` at it. Suppress the output timestamp so no unknown fields are added.

```ini
[PARSER]
    Name    trailglass_json
    Format  json
```

```ini
[SERVICE]
    Parsers_File  parsers.conf
    Flush         1

[INPUT]
    Name          tail
    Path          /var/log/trailglass/events.jsonl
    Parser        trailglass_json
    Tag           canonical
    Read_from_Head On

[OUTPUT]
    Name                     http
    Match                    canonical
    Host                     127.0.0.1
    Port                     8788
    URI                      /v1/events
    Format                   json_lines
    Json_Date_Key            false
    Allow_Duplicated_Headers Off
    Header                   Content-Type application/x-ndjson
```

Fluent Bit flushes chunks. The flush interval alone does not cap records or bytes. Use the direct example only for small bounded inputs. For sustained traffic enforce both limits in a batching stage before HTTP admission. Verify one Content-Type header, monitor collector parse errors and rejected chunks, and compare sent counts with `trailglass_events_processed_total`. Metrics also expose queue drops, duplicates, unscopable events, evictions and marker revocations.

## Day 2 · instrument selected authenticated responses

1. Provision separate signing and reference keys of at least 32 random bytes each. Keep them in a secret store. `marker.New` takes the active key ID, signing key map and reference key. Retain old signing keys until outstanding markers expire. Retaining the reference key preserves the reference namespace.
2. Mount the [Go middleware](../examples/middleware-go/middleware.go) after authentication on selected non-streaming HTTPS handlers. Its `New` accepts a marker service, one tenant pseudonym, a context lookup returning a server-generated session pseudonym or an empty string, and a loopback `netip.AddrPort`. Wrap the handler with `Wrap`. Reserve the cookie name. Do not use raw session IDs, request headers or identity tokens as references.
3. The wrapper verifies incoming cookies against tenant, purpose and expiry. It issues a fresh signed marker on eligible 2xx responses and sets `Cache-Control: private, no-store` and `Vary: Cookie, Authorization` at header commit. It uses a Secure, HttpOnly, host-only SameSite=Strict cookie. Check cache behavior at each intermediary. Never use a marker for authentication.
4. Only `Service.Reference` values enter the two canonical event kinds. One worker sends one NDJSON event per POST with a two-second timeout, no redirects and a 64-event queue. It targets the default unauthenticated loopback receiver. For a token-protected receiver provision a dedicated ingest credential in the sender. Never forward the application's Authorization header.
5. Monitor `Dropped()`. Queue overflow or delivery failure loses telemetry. A failed admission to the local queue suppresses issuance. Shut down HTTP handlers first, then call `Close()` to drain the queue. This example has no durable spool. Run `go test -race ./examples/middleware-go/...` to exercise it.

For a local key lifecycle check, run in a protected directory with a fresh key filename. The pipe keeps the raw marker off the terminal.

```sh
trailglass marker mint --generate-keys --key-file lab.key
trailglass marker mint --key-file lab.key --tenant lab --purpose api_flow |
  trailglass marker verify --key-file lab.key --tenant lab --purpose api_flow
```

## Review a dry run

Replay a finite canonical stream combining independent policy decisions and observations using consistent tenant and session pseudonyms. Select one input format per invocation.

```sh
trailglass replay --input examples/config/review.jsonl --strict \
  --config examples/config/trailglass.example.json --output findings.jsonl \
  --report strategies.json --export-format webhook --export-out review.jsonl
```

The fixture demonstrates why a network decision can reach a peer. Without labels the affected sessions are **unknown**. Check missing identities and incomplete evidence before comparing strategies. Named files must be new. Replay exports plan revisions, including historical updates. Group by plan ID, inspect the latest revision, verify the independent policy basis, check state and expiry against the intended decision time, and obtain human approval through your existing process.

The console previews selected active plans at the current watermark. Nginx output contains comments. Canonical, Envoy RBAC, Cloudflare WAF and webhook reviews are JSON. No endpoint is contacted by export. See [security](../SECURITY.md) and [operational limits](limitations.md).

## Command reference

| Command | Purpose |
|---|---|
| `init` | Create a private deployment directory (`runtime.json`, `0600` `keys.json`, editable `rules/`; pass `--preset api` for route-scoped `429` + `observe` API defaults) |
| `doctor` | Pre-flight validator for config, rules, `0600` keys, Redis/Valkey ACL, TLS expiry and upstream decoy route probes |
| `rules list` / `rules test` | Print active rule pack hash/limits or dry-test HTTP/JA4 metadata offline (supports `--runtime-config` for custom route templates and identity scope) |
| `learn` | Generate validated D10 route overrides from a shadow profile using the deployed `--rules-dir` |
| `policy review` | Replay captured `--budget-history-dir` metering facts offline to compare baseline vs candidate enforce impact, newly blocked identities, exposure trade-off and CI gates |
| `shield` | Inline HTTP/TLS reverse proxy (`--tls-cert`/`--tls-key` with `SIGHUP` hot-reload, `--audit-log FILE\|-`, `--budget-history-dir DIR`, `--console-listen`) |
| `authorize` | Authorize gateway requests and accept response facts from a separate `/v1/observe` reporter |
| `remediate` | Async Cloudflare Rules Lists, Nginx `geo`/`map`, CAEP session revocation and Slack/Feishu/webhook dispatcher (`--dry-run` default) |
| `eval` | Run local TLS verification suite (`--compare` for Shadow vs Challenge-Only vs Enforce, `--json`, `--output FILE`) |
| `demo` | `--live` for the interactive operator console (`--no-serve` for CI burst), or `--seed 42` for passive replay |
| `ingest` / `replay` / `serve` | Offline/streaming log ingestion (`canonical`, `nginx`, `envoy`, `nginx_combined`, `aws_alb`, `cloudflare_json`) and blast-radius replay |
| `bench` | 300k-session synthetic core/end-to-end/saturation benchmark (`--profile`, `--sessions`, `--seed`) |
| `marker mint` / `verify` | Signed cross-session flow markers (`pkg/marker`) |
| `version` | Print build version, commit, build time and Go runtime JSON |

Commands return `0` on success, `2` for invalid arguments or input, `3` for failed verification and `1` for other errors.
