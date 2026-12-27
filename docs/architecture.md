# Trailglass architecture

The [CLI](../cmd/trailglass/realtime.go) runs either an inline reverse proxy (`shield`) or a private gateway decision service (`authorize`). Both use the same policy engine. Only the proxy sees the origin response stream directly.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <img src="assets/architecture.svg" width="100%" alt="Shield streams page 10, settles the 500-record budget and denies page 11 without contacting the origin.">
</picture>

```text
 embedded rules/ + --rules-dir ── startup / SIGHUP ──► validated snapshot
                                                            │
 client ─► Shield ──────────────┐                           ▼
 gateway ─► authorize ──────────┴─► identity, JA4 / JA4_c, request hints
                                              │
                                              ▼
                                  tenant worker + policy ◄── local restrictions
                                    │         │                      ▲
                   challenge / block / decoy  │ allow                │ async sync
                                              ▼                      │
                                        proxy or gateway      internal/store
                                              │               memory / file /
                                              ▼               Redis or Valkey
                                            origin                   ▲
                                              │                      │
 Shield stream ─► internal/inspect ┐          │                      │
 gateway ───────► /v1/observe ─────┴─ response facts ─► settle ──────┘
                                                        │
                          IPResolver ─► dispatcher ◄── worker
                                            │
                                    journal + adapters
                                            │
                        Cloudflare / Nginx / identity / notifications
```

## Request admission

1. [Rules](../internal/rules/rules.go) compile embedded JSON plus whole-file overrides. Each request uses the same snapshot from admission through response settlement, even during a `SIGHUP` reload. Failed reloads retain the previous rules.
2. [The edge](../internal/shield/identity.go) scopes references by tenant, extracts trusted identity, hashes cleaned paths and normalizes route templates. It records the observed client address in a bounded, process-local `IPResolver`. Native TLS supplies JA4. D07 correlates its `JA4_c` component with HTTP claims.
3. The [coordinator](../internal/live/coordinator.go) routes requests and observations through a tenant worker. Sessions and anonymous network-plus-fingerprint targets occupy separate namespaces. D05 tracks objects and denials, D06 verifies synthetic credentials, D08 counts distinct paths and errors, and D09 counts tool families by network. [Policy](../internal/enforce/policy.go) resolves the proposed and actual actions for the current mode.
4. Only allowed requests proceed. A gateway receives a decision and correlation headers. Shield forwards the request itself. The operator console reads bounded snapshots and uses revision checks to serialize changes.

## D10 admission and settlement

[Request inspection](../internal/inspect/request.go) derives pagination hints and examines up to 16 KiB for GraphQL signals while preserving the request body. [D10](../internal/live/behavior.go) tracks distinct pagination steps and observed records in local sliding windows. The longest matching route prefix selects budget overrides.

For eligible GET and POST requests in Shield and observed gateway mode, the coordinator reserves the requested page size (at least one) and an in-flight slot by tenant, scope and route before forwarding. This store call runs outside the worker. A solved proof cannot turn a refused reservation into an unbudgeted admission in enforce mode. Degraded operation and trusted exemptions have [separate limits](limitations.md).

[Response inspection](../internal/inspect/body.go) copies a bounded prefix as the proxy reads. The original stream continues to the client. For HTTP/1 requests with a positive Content-Length, Shield enables full duplex so forwarding a fast response cannot close the request body before the transport finishes reading. Custom response writers should expose the underlying writer through `Unwrap` for Go’s response controller. Inspection releases the prefix buffer as soon as it fills. Byte metering continues until EOF or close. The coordinator settles the record reservation before queuing the observation for local window updates. A new enforce-mode block can enqueue an asynchronous action on the threshold response, even if no further request arrives. Queue pressure can drop observations or actions.

In `request-only` mode the gateway runs request policy, including applicable oversized page checks, with no lease or pending entry. In `observed` mode it claims capacity before admission, releases it on denial and saves the original admission for every allow. The limit of 65,536 includes admissions in progress and requests being settled.

[The observer](../internal/gateway/observe.go) requires same-instance routing. A single caller moves a local request from pending or retryable to settling under a lock. Ledger I/O and worker handoff run outside the lock. Memory, file and Redis distinguish applied, already consumed, expired and error. A lost commit reply can leave a retryable request with a consumed lease. The matching retry completes the outstanding local handoff once. Failed attempts retain the original deadline and measurement digest. A periodic sweep expires abandoned requests.

The terminal cache stores up to 65,536 IDs for two minutes with state, expiry and a SHA-256 digest of normalized measurements. No raw body or header is retained. Matching duplicates return 202 without a second observation. Conflicts, expired IDs and unknown IDs never reach the worker. See [callback results](integration.md#response-observation).

## State ownership

| State | Owner and lifetime |
|---|---|
| Network, PoW and Honey-Key material | Ephemeral by default. `--state-dir` loads or creates versioned `keys.json` with mode `0600`. |
| Restrictions, spent nonces, D10 reservations and settlements | [internal/store](../internal/store/store.go) selects memory, a locked single-writer `state.json` snapshot, or standalone Redis/Valkey over RESP2. `--store-url` takes precedence for these records. |
| Restriction lookup | [SyncedBlocks](../internal/store/sync.go) serves local reads and queues mutations. Remote visibility lags. Nonce consumption and budget operations still involve the selected store. |
| Detector histories, gateway pending requests, operator history, resolver and action queues | Process-local. Preserve traffic affinity and monitor drops, even with shared storage. |

## Adapter lifecycle

The [action dispatcher](../internal/live/actions.go) can send an additional network decision for selected anonymous blocks when enabled. Dynamic address resolution uses the live tenant and network reference. The resolver is separate from the recovery journal.

A block callback submits work to a queue of at most 1,024 entries. Between 1 and 32 workers execute adapters outside the decision path. Each adapter has its own breaker. The default is five consecutive failures followed by a 30-second cooldown and one half-open probe. A shared bounded HTTP transport rejects redirects and limits response bodies. Network destinations require HTTPS except literal loopback.

With apply enabled, a single writer owns an append-only 0600 JSONL journal. A worker syncs pending intent before I/O and syncs the outcome afterward. Admission alone is volatile. Action IDs bind the adapter, tenant, scope, target and decision. A bounded index retains up to 65,536 operations for idempotency and cleanup. The recent receipt view holds 256 transitions. File recovery seeds all active entries before atomic publication. Cloudflare checkpoints the bulk `OperationID` and records the owned `ItemID` for cleanup. Dynamic Nginx recovery matches published rows to journal entries by reference and expiry. Uncertain irreversible deliveries require manual reconciliation. Operator cancellation suppresses queued applies and schedules cleanup for reversible operations, including an apply that completes during cancellation. Expiry never restores an identity.

## Pre-deployment analysis

The passive engine has no enforcement interface. Its plan revisions never enter the live dispatcher.

## Passive data paths

| Entry point | Order and lifetime | Output |
|---|---|---|
| `ingest` | Line order. Follow keeps a partial record across EOF and drains a renamed file before switching | Finding revisions as JSONL |
| `replay` | Finite input, stable sort by `observed_at`, `sequence`, `tenant_ref`, `event_id` | Findings, optional strategy report and plan revision stream |
| `serve` | HTTP handlers validate whole batches, then one worker consumes queued batches in admission order | Findings, read-only snapshots, metrics and review previews |
| `demo --seed 42` / `bench` | Seeded local generators drive the same detection logic | Labeled demonstration or benchmark results |

The [gateway adapter](../internal/ingest/nginx.go) converts supported paths to route groups and IPs to tenant-scoped HMAC references. The [canonical parser](../internal/event/event.go) enforces exact keys, type and kind constraints, rejects duplicates and bounds each record to 16,384 bytes or a smaller configured limit. In-memory events pass normalization too. Gateway entries always have observed trust.

## Single-owner event processing

1. `Engine.Process` normalizes the event and advances virtual time. Due marker transitions can publish revisions before this event is admitted.
2. The store deduplicates by tenant and event ID for a bounded interval. An ignored duplicate can still advance the clock. Accepted events update actor and session histories. Missing identities never share an anonymous history.
3. Detectors evaluate the available history. A trusted marker can add an edge between sessions. Edges publish matching flow findings. Changes generate revisions, preserving the earlier explanation in the audit stream.
4. `engine.Qualified` checks a trusted, high-confidence, active D03 violation with a valid policy and session reference. Plans are scoped to tenant, session and policy version. A completed flow may enrich an existing plan. It cannot extend that plan's TTL or propagate a violation to a peer.
5. The simulator consumes revisions and computes sets of affected sessions at a watermark. The [evaluation guide](evaluation.md) defines each strategy and metric.

The caller serializes `Process`, `AdvanceClock` and `Snapshot`. The engine has no background worker. Passive HTTP event admission uses a queue of 32 batches. Full queues return 429. A 202 acknowledges admission to memory, with no persistence guarantee. On normal shutdown the server closes admission, drains accepted batches and closes event streams.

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
