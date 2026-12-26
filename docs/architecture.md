# Architecture

Trailglass v1.0 separates passive replay and review from live HTTP enforcement. The engine has no network client, enforcement interface or persistence layer. The [CLI](../cmd/trailglass/) chooses an input adapter, owns the engine and sends results to a file, stdout or the local console.

## Passive data paths

| Entry point | Order and lifetime | Output |
|---|---|---|
| `ingest` | Line order. Follow keeps a partial record across EOF and drains a renamed file before switching | Finding revisions as JSONL |
| `replay` | Finite input, stable sort by `observed_at`, `sequence`, `tenant_ref`, `event_id` | Findings, optional strategy report and plan revision stream |
| `serve` | HTTP handlers validate whole batches, then one worker consumes queued batches in admission order | Findings, read-only snapshots, metrics and review previews |
| `demo` / `bench` | Seeded local generators drive the same detection logic | Labeled demonstration or benchmark results |

The [gateway adapter](../internal/ingest/nginx.go) converts supported paths to route groups and IPs to tenant-scoped HMAC references. The [canonical parser](../internal/event/event.go) enforces exact keys, type and kind constraints, rejects duplicates and bounds each record to 16,384 bytes or a smaller configured limit. In-memory events pass normalization too. Gateway entries always have observed trust.

## Single-owner processing

1. `Engine.Process` normalizes the event and advances virtual time. Due marker transitions can publish revisions before this event is admitted.
2. The store deduplicates by tenant and event ID for a bounded interval. An ignored duplicate can still advance the clock. Accepted events update actor and session histories. Missing identities never share an anonymous history.
3. Detectors evaluate the available history. A trusted marker can add an edge between sessions. Edges publish matching flow findings. Changes generate revisions, preserving the earlier explanation in the audit stream.
4. `engine.Qualified` checks a trusted, high-confidence, active D03 violation with a valid policy and session reference. Plans are scoped to tenant, session and policy version. A completed flow may enrich an existing plan. It cannot extend that plan's TTL or propagate a violation to a peer.
5. The simulator consumes revisions and computes sets of affected sessions at a watermark. The [evaluation guide](evaluation.md) defines each strategy and metric.

The caller serializes `Process`, `AdvanceClock` and `Snapshot`. The engine has no background worker. Live HTTP admission uses a queue of 32 batches. Full queues return 429. A 202 acknowledges admission to memory, with no persistence guarantee. On normal shutdown the server closes admission, drains accepted batches and closes event streams.

### Time and reproducibility

`event_time` is when the producer says the action occurred. It drives progression order, marker issuance, observation bounds and indicator validity. `observed_at` is the producer's observation time. It advances a monotonically increasing watermark used for expiration, publication and simulation. Canonical timestamps use UTC with a trailing `Z` and normalize to whole milliseconds. The gateway adapter converts its single timestamp to UTC for both fields and uses sequence zero.

In streaming mode, late arrivals cannot rewind the clock. Lateness and out-of-order counters are distinct. A backward timestamp in history can flag incomplete evidence. The live worker advances from the latest source watermark using elapsed local time during idle periods. File ingest advances on incoming events. CLI replay stops at the last observation. It does not mature a provisional link by silently adding time. The Go replay API also accepts an inclusive cutoff.

For repeatable offline results, use the same ordered inputs, timestamps, configuration, gateway key and binary. The replay sort retains original order on exact ties. Live producers may race to enqueue batches. A fixed random seed reproduces a benchmark population, not a runtime or memory measurement.

## Retention and pressure

[State caches](../internal/state/cache.go) use a map, one least-recently-used list per tenant and a deadline heap with one entry per resident key. The tenant quota is the larger of one and the rounded-down product of capacity and `max_tenant_share`. Capacity pressure replaces the incoming tenant's least recently used item. If the cache is full and that tenant has no victim, admission is refused.

| Default bound | Scope |
|---|---|
| 65,536 each | Active actors, sessions and markers, in separate caches |
| 131,072 | Deduplication IDs |
| 16 | Recent summaries per actor or session in a ring |
| 8 | Incident edges per session, also the default retained observations per marker |
| 8,192 | Pending marker observations |
| 8,192 each | Audit tails for findings, edges and plans |
| 32 | Maximum evidence references per plan |

The loss ledger flags incomplete histories. Session generations stop a reused identifier from inheriting an old flow. Marker eviction records bounded loss information. Audit lookup losses and displaced audit records both increment audit eviction counts. Capacity limits are counts, not a process memory ceiling. Offline replay retains the input and simulation sets, and file export collects plan revisions. Size finite replay jobs separately.

### Publication and reads

[Sink](../internal/engine/audit.go) calls `OnFinding`, `OnEdge` and `OnPlan` synchronously in publication order with independent copies. Avoid engine reentry. A slow callback delays processing. Use an explicitly bounded handoff with visible loss accounting for external storage. Snapshots clone retained records, oldest revision first. Consumers should retain identifiers and revisions, handle retractions and check expiry.

Live simulation uses at most the most recent 8,192 accepted events within session TTL. The console projects up to 96 finding revisions, 64 edge revisions, 64 active plans and 128 selected events. Lifetime counters can span a larger interval. `GET /api/events` sends refresh notifications and heartbeats. Clients read `/api/snapshot` separately. Slow clients can be disconnected. The console also serves `/healthz`, `/metrics` and `/api/export?format=canonical`.

## JSON contracts

The draft 2020-12 schemas describe individual objects. Validate the appropriate element within a stream or array. Runtime checks additionally enforce ordering between fields, size limits and trust-dependent behavior.

| Contract | Interpretation |
|---|---|
| [Event](../schemas/event.schema.json) | Canonical v1.0 input, one object per line |
| [Evidence edge](../schemas/evidence_edge.schema.json) | Directed marker flow with issue and observation references |
| [Finding](../schemas/finding.schema.json) | Detector decision, trust, reasons, evidence and eligibility |
| [Containment plan](../schemas/containment_plan.schema.json) | Canonical session review with version, expiry and mandatory approval |
| [Simulation report](../schemas/simulation_report.schema.json) | One strategy's counts, scope and evaluation mode |

Target-specific review wrappers add presentation fields or comments. They are not accepted as canonical inputs. See [integration](integration.md) and [threat model](threat-model.md).

## v1.0 request path

`shield` terminates HTTP or TLS, extracts trusted identity and request facts, then asks a tenant-sharded coordinator for a decision. Only allowed traffic reaches the reverse proxy. Response observations share the tenant FIFO with subsequent requests. `authorize` uses the same edge for gateway subrequests and accepts authenticated response observations separately. The local decision budget defaults to 25 ms. Saturation increments degraded or drop counters. Verified restrictions and decoy handling remain local during overload.

A worker owns each tenant's engine, object window and detector signals. Session keys and anonymous network-plus-fingerprint keys have distinct namespaces. An authenticated client is evaluated against its session and explicit network restrictions. D05 tracks distinct objects and observed denials within a route template. D06 validates tenant-bound synthetic credentials. A successful proof grants a time-limited pass for the same scope. The audit ring carries opaque evidence references and native JA4 when available. Requests per second use ten 100 ms buckets.

The live console reads bounded snapshots over loopback. SSE invalidations trigger new reads. State-changing requests use an operator credential and a revision check serialized with the append to a 256-entry operator audit tail. The passive console and seeded demo retain their own read-only handlers.

### Adapter lifecycle

A block callback submits work to a queue of at most 1,024 entries. Between 1 and 32 workers execute adapters outside the decision path. Each adapter has its own breaker. The default is five consecutive failures followed by a 30-second cooldown and one half-open probe. A shared bounded HTTP transport rejects redirects and limits response bodies. Network destinations require HTTPS except literal loopback.

With apply enabled, a single writer owns an append-only 0600 JSONL journal. A worker syncs pending intent before I/O and syncs the outcome afterward. Admission alone is volatile. Action IDs bind the adapter, tenant, scope, target and decision. A bounded index retains up to 65,536 operations for idempotency and cleanup. The recent receipt view holds 256 transitions. File recovery seeds all active entries before atomic publication. Cloudflare removal checks the ownership comment and recorded ID. Uncertain irreversible deliveries require manual reconciliation. Operator cancellation suppresses queued applies and schedules cleanup for reversible operations, including an apply that completes during cancellation. Expiry never restores an identity.
