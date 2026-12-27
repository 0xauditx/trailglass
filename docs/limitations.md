# Operational limits

## What can reach the origin or client

**D10 limits continued delivery. It cannot guarantee zero disclosure.** The request estimate can differ from the returned page size. Responses already in flight can cross a threshold together. The client may receive the entire threshold response before the worker settles usage. Enforce absolute export limits, field filtering and per-object permissions at the origin.

| Boundary | Consequence and operator check |
|---|---|
| Streaming inspection | [Default limits](../internal/inspect/body.go) are 64 KiB of raw prefix and up to 256 KiB expanded for gzip. A global 16 MiB reservation cap covers active inspection prefixes in one process, excluding other allocations. As soon as a long-lived stream (such as SSE, NDJSON, or CSV) saturates its 64 KiB prefix, Trailglass immediately finalizes prefix inspection and releases the buffer and `Limiter` slot back to other requests while continuing byte metering until close. Exhaustion skips inspection without waiting. |
| Content encoding and type | Identity and gzip are supported for `application/json`, `application/*+json`, `text/csv`, `application/x-ndjson`, `application/ndjson`, and JSON-framed `text/event-stream` (Streamable HTTP / MCP `2025-03-26` SSE events with `data:` JSON payloads and `[DONE]` markers, forwarded without waiting for a complete event; plain-text SSE without JSON frames is still recorded under `SkippedReason: "sse"`). Streaming byte metering (`BytesObserved`) tracks all forwarded response bytes even past the 64 KiB inspection cap. By default Shield normalizes outbound `Accept-Encoding` (`br`, `zstd`, `deflate` -> `gzip` or `identity`) on `GET`/`POST` requests so Brotli-preferring origins do not silently bypass D10. If normalization is disabled (`normalize_accept_encoding: false`) or an origin ignores `Accept-Encoding` and sends `br`/`zstd`, record inspection is skipped and recorded in `/api/live/profile`. |
| Record meaning | [The scanner](../internal/inspect/json.go) counts complete collection elements matching `collection_keys` (configurable in `behaviors.json`). Truncated, malformed or unfamiliar payloads can undercount; `trailglass learn` flags and skips routes with >20% truncated responses unless `--allow-truncated` is passed. Optional `challenge_bytes`/`block_bytes` enforce raw byte budgets alongside record budgets. |
| GraphQL & MCP | The edge examines a bounded 16 KiB raw prefix (and bounded gzip decompression up to 64 KiB) of eligible POST bodies while preserving original compressed/uncompressed bytes for upstream forwarding. Persisted queries and complex schemas still benefit from origin-side authorization. |
| Gateway observations | `request-only` has no response accounting or in-flight limit. In `observed` mode send callbacks to the **same instance**. Restarts, misrouting or cache eviction can produce 404 even with shared Redis. Missing callbacks can leave leases until expiry. A known expiry returns 410, changed measurements 409 and a busy or failed settlement 503. The 65,536-slot limit can reject new admissions with 503. The [Envoy Lua example](../examples/envoy/ext_authz_observe.yaml) reports bytes only (`byte_only`). See [delivery and retry limits](integration.md#response-observation). |
| Overload | The default coordinator timeout is 25 ms. Fail-open degradation can admit traffic without a reservation. Test store failure and queue saturation before choosing a failure policy. |
| Identity and shared exits | An unvalidated cookie is a client claim. NAT can merge unrelated traffic. Upstream TLS termination obscures the original JA4. Audit exemptions and monitor legitimate automation separately. |

## Restarts and replicas

- **Memory** loses restrictions, consumed nonces, budgets and ephemeral key material on restart. **File storage** persists these through a private `--state-dir`. It supports one writer. Snapshot writes have a cost that grows with retained state.
- **Shared storage** uses the built-in RESP2 client against one standalone Redis or Valkey endpoint. Redis Cluster routing and Sentinel discovery are unsupported. Store durability and availability depend on that deployment. Provision matching `keys.json` separately. A shared database alone cannot synchronize signing keys.
- **Consistency** varies by operation. Restriction reads use a non-blocking local cache. Queued changes may be lost before persistence or arrive late on another replica. Nonce and budget operations can incur network latency. Local detector windows, pending observations, evidence, operator history and mode changes do not replicate. Keep related requests together and roll configuration across all processes.

## External actions and recovery

The in-memory `IPResolver` expires observations after 30 minutes and loses them at restart or eviction. A new dynamic IP action needs a current mapping. The journal records operation state independently. Cloudflare can resume a recorded `OperationID` or remove a previously confirmed `ItemID` without a fresh IP observation. An interrupted write with no confirmed ownership can require manual reconciliation.

Keep the dedicated Nginx `geo` file with the journal. Recovery can reuse a published row with matching reference and expiry for that operation only. Protect the file as raw IP data. Validate and reload Nginx separately after changes.

Switching to shadow does not remove external changes. A running dispatcher and working adapters are needed for expiry cleanup. Check queue drops, breaker failures, unresolved receipts and actual remote state. Retain active journal entries during offline maintenance. A local journal and an external API cannot commit atomically. Successful HTTP delivery alone cannot confirm session revocation.

## Passive analysis and evaluation

| Boundary | Consequence | Operator check |
|---|---|---|
| Post-request observation | A request may have completed before its event arrives. Simulated later requests are counterfactual counts | Keep existing prevention and incident response controls in place |
| HTTP visibility | Automation, people and legitimate agents can produce similar sequences. A flow identifies information movement, not AI involvement or common ownership | Corroborate with application, identity and endpoint evidence |
| Shared infrastructure | NAT links unrelated sessions. One leaked response can look like a valid handoff. Large fan-out can also mask real links | Investigate cache behavior and review independent policy evidence |
| Upstream trust | Producers choose canonical trust levels. A compromised writer can fabricate sessions and violations | Separate writers by trust domain and protect the ingest boundary |
| Privacy | Source logs can contain raw paths and addresses. Opaque strings can still be credentials. Pseudonyms can be correlated over time | Pseudonymize upstream, control key scope and retention, inspect representative outgoing records |
| Missing identity | Session-less events cannot be assigned to a shared anonymous session. Network simulations need network references | Review identity coverage and unscopable counts before interpreting small impact |
| Time and loss | Clock skew, delivery order, full queues, restarts and missing issuance events change available evidence | Check timestamps, collector loss, late arrivals, duplicates and incomplete histories |
| Memory pressure | Deduplication, marker history, session histories and audit tails are bounded. A duplicate outside retention may be processed again | Monitor evictions and size for the busiest tenant. Archive revisions independently |
| Live view | Simulation covers at most 8,192 recent accepted events inside session TTL. The console displays smaller subsets and may omit earlier evidence | Use a retained canonical stream for historical replay. Plan for memory proportional to the finite replay input |
| Storage and access | A 202 response acknowledges an in-memory queue. The passive console has no user authentication and serves all tenants in the process | Restrict local access and provide separate durable retention and [tenant isolation](integration.md#multi-tenant-deployment-and-isolation-model) |
| Evaluation | Synthetic cohorts include explicit policy signals. Real workloads have different base rates, label quality and cache behavior | Validate in shadow mode on independent, locally adjudicated data |

A zero **known benign affected** count can mean that no labels were supplied. Check **unknown affected** alongside it. The synthetic [evaluation](evaluation.md) cannot establish a production false-positive rate or predict outage prevention.
