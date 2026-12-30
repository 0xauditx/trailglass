# Changelog

This log follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). It highlights user-visible changes and upgrade decisions. Release dates follow the repository’s Git tags.

## v6.13.0 — 2026-12-30

### Added

- **Per-tool MCP export budget isolation (`/mcp/tool/<tool_name>`)**: Single validated MCP `tools/call` requests now meter export budgets under `<base_route>/tool/<tool_name>` while inheriting `<base_route>` or default limits. Exhausting one tool (such as `list_customers`) no longer blocks `tools/list`, `initialize`, or peer tools (such as `get_order`) for the same credential, and temporary operator allowances can restore a single tool without widening other routes.
- **Optional SDK-readable JSON-RPC 2.0 MCP denial responses (`--mcp-error-format jsonrpc` / `mcp_error_format`)**: When explicitly enabled on direct Shield proxy requests carrying a valid single JSON-RPC `id`, export budget exhaustion (`-32029`) and MCP tool policy blocks (`-32003`) return structured JSON-RPC 2.0 errors over HTTP `200` with `Retry-After` and structured `error.data`, allowing official MCP SDKs to surface `McpError` instead of transport exceptions. Default HTTP `429`/`403` behavior and external gateway `authorize` contracts remain unchanged.
- **One-command zero-config Shield startup (`--max-records`, `--window`, `--preset api`, `--mcp-error-format`)**: Protect a local HTTP API or MCP server directly with `trailglass shield --upstream http://127.0.0.1:9000 --max-records 500 --mode enforce` without running `init` first. Passing `--max-records` without `--runtime-config` automatically selects in-memory API-safe defaults (`Authorization`/`X-API-Key` identity, route-scoped `429` limits, `api_warning: "observe"`).
- **Zero-dependency SQLite MCP demo & before/after comparison (`examples/mcp/`)**: Added an in-memory SQLite MCP server (2,000 synthetic customers and 500 orders) and `examples/mcp/agent_demo.py` demonstrating a paginating agent draining all 2,000 records directly vs stopping cleanly at 500 records on `McpError -32029` while `tools/list` and `get_order` keep working.

### Changed

- **Extension-based media type inference in `trailglass rules test`**: When `--response-content-type` is omitted, `.csv` (`text/csv`), `.sse` (`text/event-stream`), and `.ndjson`/`.jsonl` (`application/x-ndjson`) files are inferred automatically, text output reports the effective `Media type`, and zero-record truncated results display a format diagnostic hint.
- **Respect `api_warning: "observe"` for standalone MCP soft limits**: When `api_warning` is set to `"observe"`, standalone MCP soft-threshold hits log advisory warnings instead of issuing browser SHA-256 proof-of-work challenges to machine clients, while keeping all hard blocks (`block_tool_calls`, `sensitive_tool_block_calls`, `block_resource_reads`, `blocked_tools`, oversized batches) intact.
- **Plain-language Live Console & sharper CLI UX**: Replaced internal detector codes (`D05`–`D11`) in primary Live Console headings, buttons, and filters with plain-language labels, rendered non-response pre-origin blocks as `No response` instead of `0 / 500` progress bars, prevented duplicate route-allowance form submissions, moved core export and MCP rules (including `sensitive_tools`) to the top of `trailglass rules list`, added actionable privacy-safe CLI error messages for missing/invalid flags across `doctor`, `init`, `shield`, and `authorize`, and added sample-count details to `trailglass learn`.
- **10-second Quickstart**: Updated `README.md` with a one-line Docker terminal demo, one-line binary installer, copy-paste-safe PATH setup, and a note on `go install ...@latest` major-version behavior.

## v6.12.0 — 2026-12-27

### Added

- **Offline API & MCP response verification in `trailglass rules test`**: Added `--response-body <file>` (regular local files up to 16 MiB, streaming through the exact production `inspect.WrapBody` pipeline), `--response-content-type`, `--response-content-encoding` and `--response-copies` (`1..10000`). Reports observed record count, wire bytes, sensitive key hits/density, truncation/skip status, effective route limits and empty-window D10 threshold projections (`challenge_at_copy`, `block_at_copy`, `threshold`, `trigger`, `subsequent_status`, `pages_modeled: false`) in both 80-column text and `--json` without echoing response contents or local file paths.
- **Core accounting consistency & parity test suite**: Added 20 offline-vs-Shield parity cases across JSON, Elasticsearch, OData, GraphQL, CSV (`header=present` / `header=absent`), NDJSON, gzip, `br`/`zstd`, MCP 2025-06 (`structuredContent`, `content[].text`, dual dedup, `contents[]`, SSE), chunk-boundary invariance (1/7/64/4096-byte reads), clipped MCP mid-string recovery and Gateway canonical observation digest invariance (`202` duplicate vs `409` conflict).

### Changed

- **Actionable, privacy-safe CLI flag diagnostics (`cmd/trailglass/main.go`)**: Replaced opaque `invalid arguments or input` errors on flag parse failures with safe command-scoped hints (including explicit messages when Shield-only flags such as `--budget-history-dir` or `--console-listen` are passed to `authorize`) without ever printing raw user flag values, preserving exit code `2`.
- **Makefile version injection & unified CI fuzz target**: `make build` now injects `main.version`, `main.commit` and `main.buildTime` with clean fallbacks when `.git` is absent, and `.github/workflows/ci.yml` invokes `make fuzz` directly so fuzz targets stay in sync.
- **Sharper README Day-1 onboarding**: Clarified the difference between default quickstart rules (`identity` / `pow` when enforcing) and `init --preset api` (`route` `429` / `observe` warnings) and added a one-command offline response verification snippet above the console preview.

## v6.11.0 — 2026-12-27

### Added

- **Explicit Gateway `authorize` observation mode (`--observation-mode request-only | observed`)**: Added `observation_mode` to `runtime.json` (`schemas/runtime_config.schema.json`) and `trailglass authorize`:
  - `request-only` (default when `--token-file` is omitted) disables D10 budget reservations, `max_inflight_per_scope` slot consumption, pending tracking and `/v1/observe` (`404`), eliminating silent 8-request serial self-DoS on Nginx/Traefik deployments without a response observer while preserving all request-side checks (active blocks, D05–D09, D11 MCP, GraphQL and oversized `PageSize`).
  - Passing `--token-file` without declaring `--observation-mode` now fails startup with an explicit migration error so existing Envoy Lua / Go middleware users never silently lose response metering.
  - `observed` mode requires `--token-file` and registers every allowed request in a pre-capacity-checked (`65,536` cap, `503` on saturation) pending tracker with a stoppable periodic expiry sweeper.
- **Strict, correlated, idempotent `/v1/observe` settlement (`internal/gateway/pending.go`, `observe.go`)**:
  - Removed the unsafe unmatched-fallback `coord.Observe(v)` path so duplicate, expired (`410`), unmatched/wrong-replica (`404`) or conflicting (`409`) callbacks never double-count or fabricate restrictions.
  - Added distinguishable ledger settlement outcomes (`applied`, `already_consumed`, `expired`, `error`) across Memory, File and Redis/Valkey Lua stores so store failures keep the entry retryable and return `503` instead of a false `202`.
  - Bounded `recentTerminal` cache (`65,536` entries, 2m TTL) stores only canonical measurement SHA-256 digests for idempotent `202` duplicates and `409` conflict detection.
- **Gateway observability, `byte_only` skip reason & `doctor --target authorize`**:
  - Added zero-alloc Gateway Prometheus metrics (`trailglass_gateway_observation_expected_total`, `trailglass_gateway_observations_total{result=...}`, `trailglass_gateway_pending`, `trailglass_gateway_pending_expired_total`, `trailglass_gateway_pending_capacity_rejections_total`, `trailglass_gateway_terminal_evictions_total`, `trailglass_gateway_observation_enabled`), Grafana panels and Prometheus alerts.
  - Added `"byte_only"` skip reason (`examples/envoy/ext_authz_observe.yaml` + `deploy/prometheus/alerts.yml`) so intentional Envoy byte-only metering no longer trips `TrailglassHighInspectionSkipRate`.
  - Added `trailglass doctor --target shield|authorize` checking `gateway_auth`, `gateway_adapter`, `gateway_observation`, `gateway_affinity` and `budget_posture`.

### Fixed

- **Fixed Go HTTP/1 reverse-proxy POST-body close race aborting Streamable HTTP SSE streams (`internal/shield/proxy.go`, golang/go#83619)**: Enabled full-duplex mode (`http.NewResponseController(w).EnableFullDuplex()`) on applicable HTTP/1 requests with a positive `Content-Length` so a fast streaming origin cannot trigger `net/http` to drain and close the inbound body under `http.Transport`'s final EOF probe (`http: invalid Read on closed Body` / mid-prefix `unexpected EOF`). Added a deterministic concurrent chunked SSE + JSON regression test (`TestProxyConcurrentChunkedSSEAndJSON`).
- Cleaned up Envoy, Nginx, Traefik and Go middleware examples to declare explicit observation modes, drop unused upstream identity forwarding on request-only adapters, and classify Go middleware observation delivery failures.

## v6.10.0 — 2026-12-27

### Added

- **MCP Export Accounting (`internal/inspect/mcp.go`)**: Added JSON-RPC 2.0 gated response inspection for standard MCP 2025-06 payloads across direct JSON, gzip JSON and Streamable HTTP SSE (`text/event-stream`):
  - Counts business records inside `result.structuredContent` (standalone business JSON root honoring `collection_keys`, `$.value[]`, `$.hits.hits[]` and GraphQL `edges`/`nodes`), serialized JSON `result.content[].text`, embedded `type: "resource"` blocks and `result.contents[]` (`application/json`, `application/*+json`, NDJSON and `text/csv` including `header=absent`).
  - Enforces wire-order-independent structured-first precedence when both `structuredContent` and `content[].text` are returned, preventing double-counting.
  - Shares the parent scanner's bounded prefix (64 KiB raw / 256 KiB gzip), global memory limiter (16 MiB), token cap (16,384) and depth cap (32), recovering complete records from mid-string clipped prefixes while signaling `Truncated: true` honestly to `profile`, `learn` and `policy review`.
  - Leaves non-JSON-RPC REST APIs containing `content`/`contents` keys and non-data blocks (plain prose, images, audio, base64 blobs) untouched.
- **Shared-store MCP export reservation eligibility**: Added explicit `mcp_export` / `mcp_non_export` signals (`internal/budget/decision.go`, `internal/live/behavior.go`) so `POST /mcp` `tools/call` and `resources/read` participate in shared Redis/Valkey/File budget reservation and settlement while control calls (`initialize`, `ping`, `tools/list`, `resources/list`, notifications) do not consume export reservations.
- **Bumped `history.InspectionVersion` to `"3"`**: Legacy `"1"` and `"2"` captures remain readable and flag `inspection_semantics_changed` under `--require-complete`.
- **Expanded external real-client lab & differential parity tests**: Added MCP 2025-06 SSE (`read_structured` and `read_text`) verification to `benchmarks/real-world-lab/run_lab.py` (12/12 PASS) and extended `TestPolicyReviewDifferential`, route-429 isolation, temporary route-allowance + D11 independence, and shared-store MCP settlement tests.

### Fixed

- Isolated the strict `1ms` p99 gate in `TestDecideLatency` to non-race builds (`internal/integration/latency_norace_test.go`, `latency_race_test.go`) while keeping the full 10,000-call functional check under `-race`, eliminating noisy-VM `-race` CI jitter.
- Updated `docs/integration.md` to document `POST`/`DELETE /api/operator/route-allowances`, the 256-row `?filter=allowed` cap, `--credential-headers` in the `authorize` example, and accurate body-off Nginx/Traefik MCP inspection limits.

## v6.9.0 — 2026-12-27

### Added

- **Per-`(route, client)` denial regression CI gate (`--fail-on-denial-regression`)**: Added structured `denial_regression` metrics (`net_denials`, `increased_denials`, `increased_identity_blocks`, `increased_cross_route_denials`, `regressed_pairs`, and `regressed_routes` on `Report`) to `trailglass policy review`, `schemas/policy_review.schema.json`, 80-column text and `--markdown` outputs, and updated `examples/ci/policy-review.yml` to gate PRs on `--fail-on-denial-regression --require-complete`. Fails with exit code `3` whenever any `(route, client)` pair suffers more denials, escalates from route `429` to identity `403`, or gains cross-route denials—immune to cross-route or cross-client net offsetting while allowing `403 → 429` narrowing.
- **Enterprise export counting accuracy**: Added RFC 4180 `text/csv; header=absent` support (case-insensitive, quoted and multi-parameter via `mime.ParseMediaType` without treating data rows as sensitive header names) and root-scoped Elasticsearch (`$.hits.hits[]`, ignoring `total.value`) and OData / Microsoft Graph (`$.value[]`) envelope counting in default collection-key mode (explicit `collection_keys` overrides cleanly; arbitrary nested `metadata.value[]` arrays never false-positive).
- **Honest skipped-response calibration guard**: Added an independent `>20% skipped` check (overflow-safe `uint64` arithmetic) and `--allow-skipped` flag to `trailglass learn`, parent-prefix protection so calibrating a broader prefix cannot silently tighten a skipped child route, legacy profile compatibility (`inspection quality unknown`), and matching `>20% skipped` badges and summary counts in the Live Console `Route baselines` table.
- **Inspection semantics versioning in budget history**: Added `inspection_version: "2"` to `history.Policy` (reading pre-v6.9.0 captures seamlessly as `"1"`) and flagged `inspection_semantics_changed` in `policy review` coverage so `--require-complete` prompts a fresh shadow capture after upgrading inspection semantics.

### Fixed

- Fixed a gzip exact-limit false truncation bug in `internal/inspect/body.go` using a 1-byte EOF probe at `MaxDecompressedBytes` without expanding retained buffers.
- Fixed NDJSON trailing-line counting in `internal/inspect/json.go` using `prefixResult.beforeEOF` so a trailing JSON object without a terminating newline is only counted on clean EOF, never on clipped prefixes.

## v6.8.0 — 2026-12-27

### Added

- **Route 429 Incident Response & Temporary Route Allowances**: Added bounded, TTL-expiring, instance-local temporary D10 route allowances (`internal/live/route_allowances.go`, cap 256 active entries, `credential` and `session` scopes, 60s–24h TTL) pinned once at `Admit` so operators can restore a single legitimate client on one `Limited · 429` route without weakening other routes, peer clients, GraphQL policy (`GraphQLReason()`), active identity blocks or D11 MCP protections.
- **Privacy-safe operator API & OpenAPI contract**: Added `POST /api/operator/route-allowances` (resolving salted `client_ref` inside `budgetView` with `revision` and `rules_hash` conflict checks, never exposing raw `target_ref`) and `DELETE /api/operator/route-allowances` (revoking strictly by `allowance_id` even after budget-window eviction or `SIGHUP` rule reload), plus `route_allowance_id` in decision audit logs (`schemas/decision_audit.schema.json`), `route_allowance_hits` / `active_route_allowances` in Prometheus `/metrics` and Grafana, and `route_allowance_scope: "instance_local"` in `/api/live/snapshot`.
- **Server-derived live limit states & filters**: Added `limit_state` (`limited`, `retry_available`, `request_too_large`, `budget_reached`, `would_limit`, `temporarily_allowed`), `retry_remaining_seconds`, `can_allow` and `?filter=all|limited|allowed` to `GET /api/live/budgets` (filtering `limited` before the 64-row cap and synthesizing `no_recent_observations` rows for active allowances).
- **Honest `policy review` history marking**: Recorded `route_allowance_applied` (`omitempty`, preserving v1.0 wire compatibility for normal captures) in budget history and marked reviews containing manual overrides as incomplete (`temporary_route_allowance`) with request counts in JSON, text and Markdown reports.

### Changed

- Upgraded the `Export budgets` table in the Live Console (`internal/console/live.html`, `docs/assets/war-room.png`) with centered `All` / `Limited` / `Allowed` filter pills, inline `Limited · 429` + `Allow` and `Temporarily allowed` + `Revoke` controls, a restrained confirmation modal with explicit blast-radius and instance-local scope disclosure, centered empty states, single-line `Client` column alignment and dark-mode-aligned toast notifications.
- Migrated GitHub Actions workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `examples/ci/policy-review.yml`) to Node 24-native major tags (`actions/checkout@v7`, `actions/setup-go@v7`, `actions/attest-build-provenance@v4`, `docker/*@v4/@v6/@v7`, `azure/setup-helm@v5`).

## v6.7.0 — 2026-12-27

### Added

- **GitHub-Flavored Markdown policy review & PR workflow**: Added `--markdown` (mutually exclusive with `--json`) to `trailglass policy review` with safe route-template escaping and gate verdicts, plus a least-privilege `examples/ci/policy-review.yml` pull-request workflow that verifies a pinned release, isolates base history from PR changes, writes the Markdown review to `$GITHUB_STEP_SUMMARY` and preserves exit code `3` on gate failure.
- **Full Day-2 Grafana & Prometheus observability alignment**: Expanded `deploy/grafana/trailglass-dashboard.json` (14 panels) to visualize `would_block`, `would_challenge`, `d10_api_warnings`, `d10_budget_reached`, `d10_route_denials`, `d10_identity_blocks` and `budget_history_drops`, and added an automated metric drift test (`cmd/trailglass/metrics_test.go`) validating all 31 referenced `trailglass_live_*` metrics against Shield's real `/metrics` output.
- **Live Redis 7 & Valkey 8 multi-window recovery CI**: Added `benchmarks/load-test --enforce-recovery --store-url` to the `.github/workflows/ci.yml` Valkey 8 and Redis 7 ACL matrix so every push verifies 3 full limit-and-recovery cycles, cross-route isolation and peer isolation against real shared stores.
- **100% direct unit test coverage for `internal/budget`** (`internal/budget/decision_test.go`).

### Changed

- Split `deploy/prometheus/alerts.yml` D10 alerting into `TrailglassD10IdentityBlock` (`severity: critical`), `TrailglassD10RouteDenialBurst` (`>= 20` route-scoped `429`s in 5m, `severity: warning`) and `TrailglassBudgetHistoryDrops` (`severity: warning`) so a single working route-scoped `429` no longer pages critical.

### Fixed

- Fixed the shadow-learn-seal-review step sequence in `docs/integration.md` (run `learn` against the live console before stopping Shield to seal history for `policy review`) and documented single-instance sealed-history boundaries for multi-replica Kubernetes deployments.
- Fixed `benchmarks/load-test` to set `opts.StoreBackend = "redis"` when `--store-url` is supplied.

## v6.6.0 — 2026-12-27

### Added

- **Per-route attribution and route-level CI gate in `trailglass policy review`**: Added `routes[]` (per-route baseline vs candidate impact, `newly_denied_identities`, `additional_records_permitted`, `additional_bytes_permitted`), top-level `newly_denied_route_identities`, an 80-column `Affected routes` terminal table and `--fail-on-new-route-denial` (exit code `3` when a candidate limits a credential on a route that was previously unaffected, even if that credential was already limited on another route).
- **First-run safe API rollout workflow**: Added `--route-templates` and `--budget-history-dir` flags to `trailglass init`, added `budget_history` (directory `0700` / symlink / empty-template warning) and `budget_posture` (effective `block_scope`, `api_warning`, identity chain warnings) checks to `trailglass doctor`, added an actionable remediation hint on `unresolved_route_override` in `policy review`, and verified the full `init → doctor → shield → learn → policy review --require-complete` pipeline end-to-end.
- **Multi-window route enforcement and recovery load mode (`--enforce-recovery`)** in `benchmarks/load-test`: Verified 3 full limit-and-recovery cycles on the durable file store (`139,631` denied requests stopped with `0` origin hits while `/api/orders` for the same credential and `/api/customers` for a peer credential stayed `28/28` `200 OK` with `ActiveBlocks=0`, `Degraded=0`, `store_errors=0`).
- **Helm `budgetHistory` support and `examples/helm/values-api.yaml`** production API rollout template, validated with `helm lint` and `TestHelmEnterpriseRuntime`.

### Changed

- Upgraded `trailglass demo --live` to recognize and showcase route-scoped `429` limits (`Retry-After`, `0` origin hits) alongside unaffected cross-route `/api/orders` and peer credential traffic.
- Sorted active enforced denials (`Route limited · 429`, `Identity blocked · 403`) above passive `Budget reached` rows in `/api/live/budgets` and tightened live console table cell wrapping.
- Refreshed all three dual-theme editorial SVG pairs (`hero-banner`, `architecture`, `exfil-comparison`), `docs/assets/war-room.png`, `README.md` and root CLI `--help` quick-start examples around the API-safe route-scoped `429` rollout story.

## v6.5.0 — 2026-12-27

### Added

- **Pre-Enforce Policy Review (`trailglass policy review`)** backed by an opt-in, bounded, privacy-safe metering history capture (`--budget-history-dir` / `--budget-history-max-bytes` on `shield`, default disabled with zero extra allocations on the hot path). Captures ordered D10 request/reserve/settle/observe facts with independent HMAC-SHA256 route and identity IDs and an auto-generated `routes.json` manifest (explicit `route_templates`, matched `route_overrides` prefixes or `unmapped`—never raw paths, headers, cookies, IPs or bodies).
- Shared deterministic D10 evaluator (`internal/budget`) and deterministic fixed-window replay ledger (`internal/store/replay.go`) reused by both live `Shield` and offline `internal/review`, verified with request-for-request differential parity testing (`TestPolicyReviewDifferential`) across baseline enforce, candidate enforce and shadow capture replay.
- Machine-readable `schemas/policy_review.schema.json` contract, calm 80-column human report (Observed traffic, Baseline vs Candidate enforce impact, semantic policy diff, newly blocked identities, additional records/bytes permitted and coverage completeness), and CI gate flags (`--fail-on-block`, `--fail-on-challenge`, `--fail-on-new-denial`, `--require-complete` returning exit code `3`).
- `trailglass init --preset api` generating an API-friendly `shadow` deployment with `credential_headers: ["Authorization", "X-API-Key"]`, empty `session_cookie`, `block_scope: "route"` and `api_warning: "observe"` (explicit flags override preset defaults; existing `init` without `--preset` unchanged).
- `trailglass rules test --runtime-config FILE` for offline single-request verification using runtime `route_templates`, `graphql_paths`, `mcp_paths`, decoys and identity scope prediction (zero secrets echoed, zero Redis/state side effects).

### Changed

- Enhanced `trailglass learn` stderr output with a concise 80-column footer showing calibrated, skipped and high-truncation counts plus active `block_scope`, `api_warning`, preserved byte policy and base rule source.
- Exported `trailglass_live_budget_history_drops_total` on Shield's `/metrics` listeners when history capture is configured.

### Fixed

- Drained the `POST /mcp` request body and flushed the final SSE chunk in `benchmarks/load-test/main.go` to eliminate a Linux loopback `closeAfterReply` TCP reset flake in `TestLoadSmoke`.

## v6.4.1 — 2026-12-27

### Fixed

- Separated settled delivery counts from outstanding concurrent reservations in the memory, file and Redis/Valkey budget stores (`internal/store/{memory,file,redis}.go`) with seamless backward-compatible snapshot and live Redis window upgrades. Concurrent reservations that settle below the hard limit no longer trigger phantom persistent identity blocks.
- Fixed `api_warning: "observe"` decision classification so API advisory requests remain `allow` / `allow` (recording `outcome: "warning_only"` and `trailglass_live_d10_api_warnings_total` instead of false `would_challenge` counts) while keeping `api_exfiltration_warning` intact for audit consumers.
- Pinned admission `Mode` through both `Shield` and `authorize` settlement so a delayed response from a request admitted in `shadow` or `challenge` cannot install a persistent identity block or trigger remediation after a mode switch to `enforce`.
- Separated completed `200 OK` budget-reached responses (`trailglass_live_d10_budget_reached_total`) from actual denials (`trailglass_live_d10_route_denials_total`, `trailglass_live_d10_identity_blocks_total` and `trailglass_live_d10_exfil_blocks_total`) so Prometheus alerts do not page on completed deliveries.
- Excluded D10-exempt traffic from `Coordinator.Profile()` so scheduled exempt exports do not skew `trailglass learn` baselines.
- Forwarded `Accept`, `Retry-After`, `X-Trailglass-Budget-Scope` and `X-Trailglass-Budget-Unit` across the Go middleware, Envoy, Nginx (mapping route denials back to `429`) and Traefik examples, and unified browser vs API content negotiation in `enforce.PrefersHTML`.
- Fixed the live console truncation warning threshold (`truncated > floor(complete / 4)` matching `trailglass learn`), replaced hardcoded mode-confirmation text with actual `block_ttl_seconds` and `shared_store` scope, added distinct `Warning only`, `Budget reached`, `Route limited · 429` and `Identity blocked · 403` outcomes plus pagination counts, synced the budget timestamp from `/api/live/budgets`, and updated `schemas/openapi.yaml` to `6.4.1`.
- Checked HTTP status codes before reading response bodies in `benchmarks/load-test` so non-200 denials report exact status codes instead of `unexpected EOF`, and clarified benchmark scope in `benchmarks/load-test/README.md`, `docs/evaluation.md` and `docs/integration.md`.

## v6.4.0 — 2026-12-27

### Added

- Route-scoped D10 export budgets (`block_scope: "route" | "identity"`, default `"identity"`) and non-browser API warning mode (`api_warning: "observe" | "pow"`, default `"pow"`) in `d10_exfil_budget` (`rules/behaviors.json`, `schemas/behaviors.schema.json`, `schemas/openapi.yaml` 6.4.0). Exhausting a route-scoped budget returns HTTP `429 Too Many Requests` with `Retry-After`, `X-Trailglass-Budget-Scope: route`, `X-Trailglass-Budget-Unit` and structured JSON (`export_budget_exhausted`, `export_concurrency_limit`, `export_request_too_large`) without blocking other routes or other credentials, and recovers automatically when the budget window resets.
- Synchronous Group Commit (`batchLimit = 64`) in the single-node file store (`internal/store/file.go`), preserving `fsync`-before-ack crash durability while scaling 32 concurrent HTTP clients + 32 open SSE streams from `1,558` degraded store-timeout errors in v6.3.0 to **1,048–1,080 RPS with zero degraded decisions**.
- Realistic `--state-dir` single-node file-store mode and before/after tables in `benchmarks/load-test/`.

### Changed

- Replaced the `context.WithValue` output-pointer and dot-delimited lease string between `internal/live`, `internal/shield` and `internal/gateway` with a strongly-typed `Admission` struct (`internal/live/admission.go`), and extended `store.BudgetGrant` (including the Redis/Valkey Lua `budgetScript`) with `Reason` and `RetryAfter` in the same atomic round trip.
- Decoupled both `/metrics` endpoints from tenant shard locks and audit ring cloning via lock-free atomic counters and `MetricsSnapshot()` (`36.9–37.3 ns/op · 0 B/op · 0 allocs/op` even at 8,192 audit records).
- Unified the browser challenge and block pages (`internal/enforce/blockpage.go`) with the v6.3+ monochrome editorial palette and horizontal budget-gauge emblem across light and dark modes.

## v6.3.0 — 2026-12-27

### Added

- `GET /api/live/budgets` on the loopback console backed by an independent, bounded, zero-allocation-when-disabled rolling observation view reporting uncapped observed records, bytes, inspection quality and last decision per route and client.
- `trailglass_live_would_block_total` and `trailglass_live_would_challenge_total` Prometheus metrics plus `would_challenge` in live snapshots.
- Calm 80-column stderr startup summary for `trailglass shield` showing active mode, bound listeners, identity correlation (with explicit `--credential-headers default` guidance) and default budget limits.
- Dual light and dark editorial SVG diagrams (`hero-banner`, `architecture`, `exfil-comparison`) with `<source srcset>` validation in `scripts/check_links.py`.

### Changed

- Redesigned the live operator console (`internal/console/live.html`) with automatic light/dark monochrome styling, export-budget-first layout, explicit revision-safe mode-change confirmation and unified demo metrics.
- Focused `README.md` around real-upstream shadow onboarding while moving full gateway matrices, rollout runbooks and supply-chain verification into `docs/integration.md`.
- Reformatted `trailglass rules list` to display configured byte limits and fit 80-column terminals cleanly, moved `demo --live --once` out of global `init()` argument rewriting, and unified the one-shot pagination demo to 500 / 1,000 records.

### Fixed

- Fixed Shadow mode visibility in the live console: the default `Interventions` stream filter now displays `would_block` and `would_challenge` decisions alongside enforced actions, and evidence details show both actual and enforce-mode actions.
- Removed the duplicate browser-side policy recommendation calculator so `trailglass learn` remains the single validated source of candidate `route_overrides`.

## v6.2.0 — 2026-12-27

### Added

- OpenAPI and JSON Schema contracts for the HTTP API, runtime configuration, behavior rules and decision audit events.
- A Shield load-test harness, Redis integration checks, OCI Helm packages, an SPDX software bill of materials and provenance attestations for release archives and `SHA256SUMS`.
- Command help via `trailglass <command> --help` and a warning when `learn` writes from embedded defaults to an existing file or a `behaviors.json` destination.
- A [gateway capability matrix](README.md#gateway-capability-matrix) and a [rollout and rollback runbook](docs/integration.md#safe-shadow-to-enforce-rollout-and-rollback).

### Changed

- The Dockerfile default `CMD` changes from `["serve"]` to `["--help"]`. Starting the image without arguments prints help and exits.

### Fixed

- The [learning example](README.md#production-rollout) now loads the deployed rule packs, validates a staged candidate and retains a rollback copy. The previous example could replace local policy with embedded defaults.
- Corrected stale architecture labels, demo links and the description of Envoy's byte-only response reporting.

### Upgrade & Compatibility Notes

- Set an explicit command in container deployments. Use `serve` to keep the previous passive receiver behavior, `shield` for the proxy or `authorize` for a gateway. Supply the corresponding runtime flags and check readiness before routing traffic.
- Review the [distribution instructions](README.md#supply-chain-and-distribution) against the published assets before upgrading.

## v6.1.0 — 2026-12-27

### Added

- Private upstream CAs, client mTLS, `--preserve-host`, classified upstream failure metrics and drain-aware `/readyz`.

### Changed

- Redis replicas read restriction changes from a bounded journal with periodic reconciliation. SSE inspection processes frames incrementally.

### Fixed

- Saturated inspection prefixes release their memory reservation while long-lived responses continue streaming.

### Upgrade & Compatibility Notes

- Use `/readyz` for traffic admission and `/healthz` for liveness. Allow time for both the drain delay and shutdown timeout before terminating a pod.

## v6.0.0 — 2026-12-27

### Added

- D10 inspection of JSON-framed SSE for Streamable HTTP MCP, D11 `prompts/get` metering and ten external-process lab checks.

### Changed

- `doctor` checks audit output, metrics listeners, store TLS material and exemption expiry.

### Upgrade & Compatibility Notes

- Recheck MCP budgets in shadow. Plain-text SSE does not provide countable JSON records.

## v5.1.0 — 2026-12-26

### Added

- GraphQL GET inspection, an Envoy Lua byte reporter and a Go middleware reporter for records and bytes.
- Audit `exemption_id`, console baseline export and Grafana panels for store health, settlement errors and exemptions.

### Changed

- Gateway observations carry byte counts and inspection quality. Helm and `init` expose credential headers, custom paths, audit output and Redis TLS settings.

### Upgrade & Compatibility Notes

- Route observations to the authorizing process. Configure byte thresholds for the supplied Envoy reporter or provide a record counter.

## v5.0.0 — 2026-12-26

### Added

- CSV and NDJSON inspection, byte budgets, custom collection keys, gzip POST inspection and configurable GraphQL and MCP paths.
- MCP resource-read metering, session correlation, request-body rule tests, declarative exemptions and Redis pooling, mTLS and circuit breaking.

### Changed

- Learning skips routes with more than 20% truncated inspected responses by default and preserves byte policy during record calibration.

### Upgrade & Compatibility Notes

- Set `challenge_bytes` and `block_bytes` together. Review exemption scope and expiry before enabling a new pack.

## v4.1.0 — 2026-12-26

### Added

- Opt-in credential scoping for stateless APIs, `--store-url-file`, a dedicated metrics listener and Helm secret references.

### Fixed

- D10 pins each request to a rule snapshot and uses window-bound, idempotent reservations. Observation queue loss no longer discards settlement.
- Single-request block notifications are handled separately from persistent restrictions.

### Upgrade & Compatibility Notes

- Credential fingerprints help group usage. Only authenticated session bindings should authorize identity revocation.

## v4.0.0 — 2026-12-26

### Added

- D11 HTTP MCP and JSON-RPC controls for tool calls, discovery and batches, plus an interactive console simulator.

### Upgrade & Compatibility Notes

- Check MCP paths and tool names against the application inventory. Keep tool authorization at the server.

## v3.0.0 — 2026-12-26

### Added

- `rules list`, `rules test`, structured decision audit logs, Prometheus alerts and a Grafana dashboard.

### Changed

- `SIGHUP` also reloads Shield TLS certificates and reopens audit output.

### Upgrade & Compatibility Notes

- Grant the service access to replacement certificates and audit files. Verify the active rule hash after a reload.

## v2.1.0 — 2026-12-26

### Added

- `init`, `doctor` and `learn`, checksum-verified binary installation and multi-architecture container distribution.

### Changed

- Shield normalizes `Accept-Encoding` on supported requests to favor inspectable responses.

## v2.0.0 — 2026-12-26

### Added

- D08 path sweeps, D09 tool-family concurrency, D10 streaming JSON/gzip record budgets, GraphQL checks and reloadable JSON rule packs.

### Upgrade & Compatibility Notes

- Review pagination and export behavior before enforcing. A request already streaming can deliver more records than estimated.

## v1.0.0 — 2026-12-26

### Added

- Inline HTTP/TLS `shield`, gateway `authorize`, scoped restrictions, challenges and opt-in `remediate` adapters.

### Upgrade & Compatibility Notes

- Live commands start in shadow by default. Passive replay plans remain review-only and cannot trigger external actions.
