# Threat model

## Scenario and assets

An enterprise API serves people, CI jobs, authorized agents, monitors and retries behind shared exits. An autonomous campaign may split discovery, access attempts and privilege-boundary activity across workers, sessions and networks. Defenders need to protect the API **and** maintain availability for unrelated tenants and users. The evidence stream itself contains sensitive relationships.

Trailglass assumes an operator controls the gateway, application instrumentation, policy adjudicator, clocks and ingest boundary. Remote clients can influence requests and move information between sessions. Shared infrastructure can also redistribute information unintentionally. A compromised producer can fabricate trusted events. The receiver validates syntax and optional bearer credentials but does not attest to a producer's claim of trust.

## Live enforcement authority

Model the remote client as capable of using valid credentials, running a full browser, solving proof of work and distributing requests across workers. HTTP observations cannot establish AI involvement, operator identity or malicious intent. Protect object access, session integrity and service availability independently.

`shadow` records proposed actions. `challenge` also challenges eligible clients and isolates read decoys, while proposed hard blocks still pass. `enforce` applies hard blocks with HTTP 403. **Enabled simulated writes are isolated in every mode.** A successful proof suppresses eligible challenges for its scope. Application authorization and hard limits still apply.

### Detection and decision boundaries

These are the [shipped thresholds](../rules/behaviors.json). Review them against legitimate bulk exports, QA tools and shared offices before enforcing.

| Signal | Evidence | Authority and possible confusion |
|---|---|---|
| D05 · Object sweep | Distinct objects and denials within a route template | Can challenge or block a denied sweep. A malformed client or stale permissions can also produce denials. Keep per-object authorization at the origin. |
| D06 · Honey-Key submission | A client presents a valid tenant-bound synthetic credential | Can block the submitting scope. Viewing or sharing a decoy response alone does not establish submission. D02 fan-out revocation cannot undo independent D06 evidence. |
| D07 · Stack contradiction | Browser claims conflict with observed TLS or HTTP signals | Corroboration only. No standalone block or attribution. |
| D08 · Path sweep and error velocity | Within 60 seconds, 25 distinct cleaned paths **and** 10 errors trigger a challenge. 40 paths **and** 20 errors trigger a block. | Works without route names. Counts 400, 401, 403, 404, 405 and 500 from observations. Default 429 discount avoids feedback from throttling. Outages and broken links can raise error counts. |
| D09 · Multi-toolchain concurrency | Within five minutes on one network, either a known scanner or agent family (`scanner_*` / `agent_*`) mixed with a browser or another automation family, or four distinct non-browser tool families | Challenge only. Browser families do not count toward the non-browser threshold, so normal office NAT traffic (`Chrome`, `Firefox`, `curl`, `python3`, `node`) without scanner or agent signals is not challenged. Temporal overlap still does not prove coordination. |
| D10 · API exfiltration | Per scope and route over 60 seconds, 250 records or 15 distinct pagination steps warn, 500 records or 30 steps block. Reservations also limit concurrent requests to eight per scope and route. | A successful response can trigger a block and asynchronous action before another request. Legitimate exports can cross the same thresholds. Sensitive field names provide context, with no independent blocking authority. |
| D10 · GraphQL | Introspection or more than 15 aliases warns. More than 30 aliases blocks. `graphql_block_introspection` can make introspection a block. | Request heuristics supplement server-side query cost, authorization and depth limits. Developer tooling can legitimately introspect. |
| D11 · MCP / JSON-RPC 2.0 guard | On MCP/JSON-RPC HTTP endpoints (`/mcp`, `/rpc`, `/jsonrpc`, `/messages` or `MCP-Protocol-Version`/`Mcp-Session-Id` headers), bounded `16 KiB` body peek enforces per-scope `tools/call` velocity (`30` warn / `60` block per 60s), `tools/list` / `resources/list` / `prompts/list` discovery sweeps (`6` warn), JSON-RPC batch-array limits (`10` warn / `20` block), sensitive-tool call budgets (`5` block) and exact `blocked_tools`. | Never logs raw tool arguments and never exposes tool names as Prometheus metric labels. Supplement with server-side MCP tool authorization and least-privilege credentials. |

### Identity and TLS provenance

Prefer a validated session. Anonymous clients share a bucket by tenant, network, JA4 and user-agent class. A session avoids unrelated anonymous fingerprint blocks but remains subject to explicit network restrictions. Never let clients supply trusted workload labels. In particular, `authorized_batch` bypasses behavioral checks and reservations. Restrict that label to authenticated jobs with separate export controls.

JA4 describes the TLS ClientHello seen at the listener. A terminating proxy can replace the original handshake. Shared libraries, corporate inspection and upgrades can all change the relationship between TLS and HTTP. The [fingerprint pack](../rules/fingerprints.json) includes `ab7e3b40a677` as a supplied `go-mitmproxy`-style `JA4_c` observation. Its provenance is not independently verified. A browser claim can produce a mismatch, and automation hints can raise proxy suspicion. Neither establishes which proxy, framework or user sent a request.

### Simulated write isolation

Reserve explicit method/path pairs in [decoys.json](../rules/decoys.json) and enable `--enable-simulated-writes` only after verifying no business route overlaps. Packs support POST, PUT and PATCH. The bundled write examples use POST. Matching uses the cleaned path and method. Unmatched requests follow normal policy.

For an isolated write, Shield returns a synthetic 201 with a fresh Honey-Key, or denies the request. It neither forwards the write to the origin nor persists the submitted payload. A gateway decoy decision uses 403 so a successful subrequest cannot authorize a real write. Require the gateway to respect denials and review its failure policy and access logging. The isolation guarantee does not extend to direct origin access or upstream logging.

### Operator and network authority

Keep operator credentials and loopback access private. Demo sign-in is for disposable fixtures. Treat rule changes and adapter configuration as privileged policy changes. Separate gateway, signing and adapter credentials.

External writes require an enabled adapter and explicit apply permission. Automatic network escalation additionally requires `--network-remediation` and a non-degraded anonymous fingerprint block for a D08 burst, D05 denied sweep or verified Honey-Key submission. D09 challenges, JA4 mismatches and D10 session blocks cannot trigger this escalation. An explicit network block is a separate authority. Validate forwarded client addresses before allowing dynamic resolution. A mistaken network block can deny an entire office.

Restrict egress and list ownership, keep an independent incident log and test [recovery](integration.md#dynamic-remediation). A session revocation cannot be undone by clearing a local block.

## Replay detector permissions

| Detector | Evidence and constraints | Can start a plan? | Effect on an existing plan |
|---|---|---|---|
| D01 · progression | Ordered, rapid multi-stage HTTP behavior within a session | No | Investigative context only |
| D02 · information flow | Trusted or verified issue and observation in distinct sessions, or a fan-out warning | No | Completed flow can corroborate the recipient's plan. Revocation or incomplete history removes that corroboration |
| D03 · tripwire / policy | Registered HTTP route or explicit tripwire is observational. A separate trusted or verified `policy_violation` produces a high-confidence finding | Only an active confirmed violation with valid policy and session references | Another qualifying finding may renew that session's plan |
| D04 · local intelligence | Configured indicator matching `intel_match`, valid at both event time and watermark | No | Context only |

The [qualification predicate](../internal/engine/detectors.go) checks the finding itself. A supplied eligibility flag alone carries no authority. Incomplete history warrants investigation. It does not erase an independent policy decision. Replay plans have no execution authority.

D01's defaults require discovery or metadata, then config, admin or sensitive access, then auth or a privilege boundary, within two minutes. It requires three distinct groups, at least two distinct groups with status 400 or higher and three groups with non-retry activity. Retry-tagged requests and 429/503 responses do not contribute to the non-retry count. Recognized health, monitoring and link-preview workloads are excluded. A sequence can be legitimate even when it satisfies all these conditions.

## Automatic Contamination Guard

A signed marker authenticates an opaque value scoped to a tenant and purpose. Its presence elsewhere is evidence that information traveled. It says nothing conclusive about who carried it.

```text
registered -> provisional -> window_complete
                    |                |
                    +----------------+----> contaminated  (revoke)
                    |                |
                    +----------------+----> incomplete    (retract)

registered, provisional, window_complete, contaminated, incomplete -> expired
```

- **Registered.** A trusted issuance binds a reference to an issuer session and its current residency. Effective expiry is the earlier of the supplied expiration and issuance plus the configured lifetime (default 15 minutes).
- **Provisional.** A distinct eligible receiving session creates an edge. Repeat sightings in the same session and returns to the issuer do not increase fan-out. An observation arriving before issuance can wait in a bounded pending queue for up to the allowed ingestion lateness (default 10 seconds).
- **Window complete.** The observation window ends one minute after issuance by default, capped at expiry. A first eligible observation after this boundary can complete immediately. Completion is still revisable through the remaining marker lifetime.
- **Contaminated.** By default, one additional session is allowed. A second distinct recipient triggers `marker_fanout_warning` and revokes prior edges. Their findings are retracted. The marker cannot form new links during the remaining retained lifetime.
- **Incomplete.** Lost or conflicting issuer history, missing session generations, overdue pending observations or exhausted edge capacity can invalidate the inference. This can also happen before an edge exists. Incomplete edges retract their findings. Loss of context is not proof of contamination.
- **Expired.** The graph stops tracking the live relationship. Previously published revisions remain subject to audit retention. Expiry is not a new finding of wrongdoing.

### Adversarial fan-out and shared-cache bleed

| Observation | Plausible explanations | Defensive response |
|---|---|---|
| One return in another session | Worker handoff, legitimate user transition, or an isolated cache leak | Review the source and recipient independently |
| Many distinct recipients | Deliberate redistribution or a shared response served to unrelated clients | Revoke links, inspect response cache controls and CDN behavior, retain the warning |
| No return or missing history | No transfer, lost telemetry, expired marker or pressure on bounded state | Record uncertainty and check delivery and eviction counters |

Deliberate fan-out can suppress useful correlations. This is an explicit trade-off against implicating unrelated recipients. A single contaminated return can remain indistinguishable from valid flow. D02 never transfers a violation or decides scope alone.

## Privacy and trust boundaries

- Assign tenant and session references in trusted code. Use scoped, keyed pseudonyms with separate keys for separate purposes. Do not accept self-declared client identities, workload classes or trust levels.
- Keep raw cookies, bearer values, marker tokens, request bodies, paths and query strings outside canonical telemetry. The gateway source files still contain IPs and paths. Protect them before ingestion. Pseudonyms remain linkable data.
- Keep signing and reference keys outside logs, images and configuration examples. The application verifies the raw marker. The engine receives only a reference and the producer's trust assertion.
- Limit access to loopback listeners, stored findings, replay inputs and exports. A local writer can claim any tenant. Separate trust domains before submitting canonical records.

## Non-goals

Trailglass does not perform tool attribution, probe external systems or retaliate. The simulator estimates scope on observed traffic. Independent authorization and incident response remain necessary. See [limitations](limitations.md) and [security](../SECURITY.md).
