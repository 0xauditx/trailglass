# Evaluating Trailglass

The experiment asks how many labeled benign sessions each of three decisions would touch under a specified mix of shared networks, automation and marker contamination. It also measures in-process event processing. **All data are synthetic. Population-level production false-positive rates are unknown.**

## Reproduce the measurements

From the repository root, use a fresh output location. Each benchmark prints JSON to stdout and a compact summary to stderr. `--output` accepts a new JSON file. `make bench` runs the same four profiles.

```sh
CGO_ENABLED=0 go build -trimpath -o /tmp/trailglass ./cmd/trailglass
/tmp/trailglass demo --seed 42 --no-serve
/tmp/trailglass bench --profile core --sessions 300000 --seed 42
/tmp/trailglass bench --profile core --sessions 300000 --seed 1337
/tmp/trailglass bench --profile end_to_end --sessions 30000 --seed 42
/tmp/trailglass bench --profile saturation --sessions 20000 --seed 42
rm -f /tmp/trailglass
```

**Measured environment** — Apple M4 (10 CPU cores, 16 GB unified memory), macOS 26.5.2 (25F84, Darwin 25.5.0, arm64), Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`. One fresh process per row. No network traffic or live incident data. Timing and memory vary between runs.

| Profile | Seed | Sessions | Events | Timed ms | Events/s | p50 / p95 / p99 µs ≤ | Peak RSS MiB | Heap in use MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core | 42 | 300,000 | 1,227,400 | 4,065.63 | 301,896 | 3 / 4 / 8 | 82.14 | 38.80 |
| core (holdout) | 1337 | 300,000 | 1,227,400 | 4,008.65 | 306,188 | 3 / 4 / 8 | 79.91 | 58.26 |
| end_to_end | 42 | 30,000 | 122,740 | 2,259.02 | 54,333 | 20 / 25 / 50 | 67.47 | 35.88 |
| saturation | 42 | 20,000 | 81,824 | 256.62 | 318,858 | 3 / 5 / 9 | 37.55 | 8.39 |

Latency numbers are **histogram bucket upper bounds**. The core timer covers the processing loop, synchronous callbacks, measurement overhead and explicit clock advances. Each event latency sample times its processing call, excluding the separate batch clock advances. The `end_to_end` profile also marshals each event to JSON and parses and validates it via `ProcessJSON`. It excludes transport, disk, the console and downstream indexing. All profiles exclude dataset generation and post-decision scoring from elapsed time. Throughput is events divided by timed seconds. Peak RSS is the process high-water mark, including untimed work. Heap in use is a final Go runtime sample.

## Decision quality

| Profile / seed | Policy recall / precision | Session FPR | Link precision / recall | Wrong links, provisional / active | Contamination recall / retained | False revocation rate |
|---|---:|---:|---:|---:|---:|---:|
| core / 42 | 1 / 1 | 0 | 1 / 1 | 4,600 / 0 | 1 / 1 | 0 |
| core / 1337 | 1 / 1 | 0 | 1 / 1 | 4,600 / 0 | 1 / 1 | 0 |
| end_to_end / 42 | 1 / 1 | 0 | 1 / 1 | 460 / 0 | 1 / 1 | 0 |
| saturation / 42 | 1 / 1 | 0 | 1 / 1 | 306 / 0 | 1 / 0.343137 | 0 |

**Provisional links can be wrong.** In the first core run, 4,600 initially plausible links were subsequently revoked. Acting on first sight would lose the benefit of waiting. At saturation, 306 revocations were published, but only 105 of those markers still had contaminated state at decision time. This profile recorded 201 marker evictions and 19,627 evictions each for sessions and actors. Low memory use here comes with lost context.

### Known benign sessions affected per batch

Each cell gives median / p95 / worst across batches, with equal weight per batch. p95 uses nearest rank. With seven batches the p95 is the maximum.

| Profile / seed | Network | Session | Evidence-qualified |
|---|---:|---:|---:|
| core / 42 | 493 / 510 / 517 | 93 / 93 / 93 | 0 / 0 / 0 |
| core / 1337 | 494.5 / 511 / 529 | 93 / 93 / 93 | 0 / 0 / 0 |
| end_to_end / 42 | 494 / 502 / 502 | 93 / 93 / 93 | 0 / 0 / 0 |
| saturation / 42 | 492 / 502 / 502 | 93 / 93 / 93 | 0 / 0 / 0 |

The eager network strategy expands from any session finding to all sessions sharing a signaled network in the observed set. The eager session strategy selects the first D01–D03 signal per session, even if later retracted. Evidence-qualified uses active, unexpired plans with a qualifying same-session policy finding. These are **simulated strategies within Trailglass**. The experiment measures no third-party product.

## Dataset and isolation

The [generator](../internal/bench/generate.go) uses a seeded PCG stream per batch. A core run comprises **100 batches × 3,000 sessions = 300,000 sessions**. Batches have distinct tenants and start one virtual hour apart. Every session receives four baseline requests.

| Sessions per full batch | Role |
|---:|---|
| 1,800 | Ordinary readers, including reused marker recipients |
| 600 | Readers distributed across six shared exits |
| 250 | CI and QA workloads |
| 150 | Authorized agents |
| 100 | Retries with alternating 429 and 503 responses |
| 50 | Link previews and monitoring |
| 46 | Cache fan-out issuers, each with two distinct reader sessions |
| 4 | Progression alone, violation alone, verified flow plus violation, progression plus violation and local intel |

Only three sessions per full batch are policy-positive. Follow-up requests include shared-exit peers. The demo uses a separate [smaller fixture](../internal/bench/demo.go). Partial final batches use cumulative rounding. The saturation run has six full batches plus 2,000 sessions. It reduces global actor and session capacities to 512 each, markers to 32 and dedup IDs to 2,048. The tenant share remains 0.5. All benchmark profiles use a 65,536-record audit limit.

A single engine survives batch boundaries. A fresh simulation and edge collector receive each batch's revisions. The decision snapshot is taken at batch start plus 90 seconds. The clock then advances to plus 45 minutes for expiry. The generator keeps expected detector findings, the expected flow tuple, contaminated marker IDs and session policy labels separate from events. Only events enter the engine. Expected findings are fixture expectations, not an input feature or a per-detector accuracy score. The [scorer](../internal/bench/run.go) joins labels **after** the decision.

## Metric definitions

- **Policy recall** divides violation-labeled sessions affected by the qualified strategy by all violation-labeled sessions. **Precision** divides the same numerator by affected sessions labeled violation or benign. **Session FPR** divides benign sessions affected by all benign sessions. These ratios pool counts across batches.
- **Correct links** are latest `window_complete` edges matching the expected issuer, recipient and marker tuple. **Incorrect active links** count latest provisional or complete edges with a mismatched tuple. **Link precision** divides correct links by correct plus incorrect active links. **Link recall** divides correct links by expected links. Incorrect provisional counts every mismatched provisional publication, even if later revoked.
- **Contamination recall** counts expected contaminated markers with a revoked edge divided by expected contaminated markers. **Retained** uses the same denominator and counts those still marked contaminated at decision. **False revocation rate** divides revoked edges outside the expected contamination set by all revoked edges.
- A zero denominator yields JSON `null`. Unlabeled historical or live sessions are unknown. They do not count as benign. **Requests after decision** counts observed HTTP access events strictly after the applicable simulated decision on the targeted session or network. This cannot establish that an intervention would have stopped those requests.

## What the results support

The input contains explicit trusted violation events aligned with the policy labels. Perfect policy metrics here test the permission boundary and simulation logic. They say little about the correctness of an enterprise's upstream adjudication. The holdout changes random choices under the same generator. It adds no independent traffic source or new attack family. Shared exits, repeated templates and correlated sessions preclude treating all sessions as independent trials.

Before relying on a review, replay a time-separated local sample with independently adjudicated outcomes. Report unknowns, session coverage, missing telemetry, eviction counts and benign impact by workload and tenant. Compare decisions with the controls already in place. See [limitations](limitations.md).
