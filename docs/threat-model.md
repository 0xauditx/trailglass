# Threat model

## Scenario and assets

An enterprise API serves people, CI jobs, authorized agents, monitors and retries behind shared exits. An autonomous campaign may split discovery, access attempts and privilege-boundary activity across workers, sessions and networks. Defenders need to protect the API **and** maintain availability for unrelated tenants and users. The evidence stream itself contains sensitive relationships.

Trailglass assumes an operator controls the gateway, application instrumentation, policy adjudicator, clocks and ingest boundary. Remote clients can influence requests and move information between sessions. Shared infrastructure can also redistribute information unintentionally. A compromised producer can fabricate trusted events. The receiver validates syntax and optional bearer credentials but does not attest to a producer's claim of trust.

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

## Live authority and abuse boundaries

ARTEX, Cairn, PentAGI and ARTEMIS motivate the multi-worker threat model. HTTP evidence alone cannot attribute a request to any of them. Exercise the system against authorized, labeled traffic before enforcement.

- In shadow mode application traffic reaches the origin, including configured decoy paths. Never put genuine secrets there. Challenge mode serves synthetic responses on registered paths and can require proof for D01 and D05. Enforcement adds local blocks for active restrictions, independent policy violations, denied sweeps and verified honey-key submissions. D07 header mismatch alone cannot block.
- D05 defaults to more than 12 distinct objects and at least five denials in 30 seconds for a denied sweep. This approximates possible object-level authorization abuse. The application must still authorize every object. A proof changes challenge eligibility only.
- D06 distinguishes a verified credential submission from a cache observer seeing a marker. D02 revokes contaminated links. It cannot clear a separate D06 submission or restore a revoked session.
- The operator API changes real policy. Isolate loopback access, guard the token and protect logs. Demo mode deliberately gives local visitors a session for synthetic data. Keep it isolated.
- Outbound adapters can affect availability. Scope authorization to a single dedicated list, session receiver or file, keep signing and gateway credentials separate, and require an explicit network mapping before any IP change. Limit egress to approved receivers. Review ambiguous deliveries and expired changes against the remote system.

## Non-goals

Trailglass does not perform tool attribution, probe external systems or retaliate. The simulator estimates scope on observed traffic. Independent authorization and incident response remain necessary. See [limitations](limitations.md) and [security](../SECURITY.md).
