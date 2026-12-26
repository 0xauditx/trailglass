# Operational limits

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
| Storage and access | A 202 response acknowledges an in-memory queue. The passive console has no user authentication and serves all tenants in the process | Restrict local access and provide separate durable retention and tenant isolation |
| Evaluation | Synthetic cohorts include explicit policy signals. Real workloads have different base rates, label quality and cache behavior | Validate in shadow mode on independent, locally adjudicated data |

A zero **known benign affected** count can mean that no labels were supplied. Check **unknown affected** alongside it. The synthetic [evaluation](evaluation.md) cannot establish a production false-positive rate or predict outage prevention.

## v1.0 live boundaries

- Real-time state is local to a process. Route related requests consistently. Restarting loses local blocks, temporary exemptions, operator history and ephemeral proof and honey-key secrets. The remediation journal restores adapter state only.
- Shared fingerprints can affect unrelated anonymous clients. TLS termination upstream hides native JA4. Client-supplied identity hints can be inaccurate. Inspect denial labels and route templates before switching to enforcement.
- Switching to shadow stops new hard blocks. Previously applied external changes remain until removed or expired. Fresh independent evidence may block an unblocked target again.
- TTL cleanup requires a running dispatcher and a working adapter. Network errors, breaker rejection and crashes can leave external changes outstanding. Check failed receipts, queue drops, disk capacity and remote state. Journal growth requires managed offline retention. Keep unresolved entries and active IDs. Delivery to external APIs cannot be made atomic with a local file sync.
- Nginx changes require a separate validated reload. A receiver must translate identity references to real sessions. A successful webhook response confirms delivery at the HTTP layer only. The integration suite exercises local stand-ins and gateway wire contracts. It does not certify vendor accounts or third-party proxy binaries.
