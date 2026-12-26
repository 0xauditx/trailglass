# Evaluating Trailglass

The experiment asks how many labeled benign sessions each of three decisions would touch under a specified mix of shared networks, automation and marker contamination. It also measures in-process event processing. **All data are synthetic. Population-level production false-positive rates are unknown.**

## Live HTTP and local latency

The loopback demo drives a real shield, a counted HTTP origin, a temporary Nginx map and a local webhook receiver. It checks each response for the origin header and compares the final origin counter with expected admissions. The D05 scenario uses a threshold of 12 distinct objects and 12 denials. It holds the twelfth response in flight until the next object triggers a challenge. Once that denial arrives the following requests are blocked. The browser independently solves a 14-bit proof and repeats the challenged request with a signed cookie. The cache fixture carries a one-way tag on two HTTP responses and reports the corresponding marker through a trusted observer. Only the labeled office fixtures feed the benign disruption counter.

```sh
go test -count=1 -run=TestDecideLatency -v -bench=BenchmarkShieldDecide ./internal/integration
go test -count=1 -run='^$' -bench=BenchmarkVerifyPoW ./internal/enforce
```

| In-process measurement | Observed |
|---|---:|
| Coordinator decision, 319,681 benchmark iterations | 3.422 µs/op |
| Separate nearest-rank p99 over 10,000 decisions | 19.209 µs |
| Successful verification of a 16-bit proof, 1,000,000 iterations | 1.049 µs/op |

The decision benchmark uses one tenant, one session and one repeated object on the allow path. It includes the timing probe. The verifier includes removal of the spent nonce for the next iteration. These measurements exclude solving time, HTTP transit, TLS negotiation and remote adapters. The integration test checks a 1 ms p99 limit. Results vary under load and race instrumentation.

## Reproduce the measurements

From the repository root, use a fresh output location. Each benchmark prints JSON to stdout and a compact summary to stderr. `--output` accepts a new JSON file. `make bench` runs the same four profiles.

```sh
CGO_ENABLED=0 go build -trimpath -o /tmp/trailglass ./cmd/trailglass
/tmp/trailglass demo --seed 42 --no-serve
/tmp/trailglass demo --live --no-serve
/tmp/trailglass bench --profile core --sessions 300000 --seed 42
/tmp/trailglass bench --profile core --sessions 300000 --seed 1337
/tmp/trailglass bench --profile end_to_end --sessions 30000 --seed 42
/tmp/trailglass bench --profile saturation --sessions 20000 --seed 42
rm -f /tmp/trailglass
```

**Measured environment** — Go 1.26.4 darwin/arm64, `CGO_ENABLED=0` and `-trimpath`. One fresh process per row. The offline profiles use synthetic data and perform no network I/O. Timing and memory vary between runs.

| Profile | Seed | Sessions | Events | Timed ms | Events/s | p50 / p95 / p99 µs ≤ | Peak RSS MiB | Heap in use MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core | 42 | 300,000 | 1,227,400 | 4,199.50 | 292,273 | 3 / 4 / 9 | 81.41 | 39.15 |
| core (holdout) | 1337 | 300,000 | 1,227,400 | 4,259.70 | 288,143 | 3 / 5 / 9 | 87.16 | 39.43 |
| end_to_end | 42 | 30,000 | 122,740 | 2,313.47 | 53,054 | 20 / 25 / 60 | 66.80 | 40.35 |
| saturation | 42 | 20,000 | 81,824 | 261.92 | 312,405 | 3 / 5 / 9 | 35.52 | 8.61 |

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

## Verification output

All commands below exited with status 0. The dependency assertion, formatting check, vet, build and binary cleanup produced no output. The package results include Go's cache markers. Adapters and HTTP fixtures used loopback only. The microbenchmark CPU label is omitted.

<details>
<summary>Module, formatting, vet, race and coverage</summary>

```sh
go mod edit -json | python3 -c "import sys,json; assert len(json.load(sys.stdin).get('Require') or [])==0"
gofmt -l .
go vet ./...
go test -race ./...
go test -cover ./...
```

```text
ok  	github.com/0xauditx/trailglass/cmd/trailglass	1.861s
ok  	github.com/0xauditx/trailglass/examples	(cached)
ok  	github.com/0xauditx/trailglass/examples/config	(cached)
ok  	github.com/0xauditx/trailglass/examples/middleware-go	(cached)
ok  	github.com/0xauditx/trailglass/internal/bench	(cached)
ok  	github.com/0xauditx/trailglass/internal/config	(cached)
ok  	github.com/0xauditx/trailglass/internal/console	1.609s
ok  	github.com/0xauditx/trailglass/internal/enforce	(cached)
ok  	github.com/0xauditx/trailglass/internal/engine	(cached)
ok  	github.com/0xauditx/trailglass/internal/event	(cached)
ok  	github.com/0xauditx/trailglass/internal/evidence	(cached)
ok  	github.com/0xauditx/trailglass/internal/fingerprint	(cached)
ok  	github.com/0xauditx/trailglass/internal/gateway	1.503s
ok  	github.com/0xauditx/trailglass/internal/ingest	(cached)
ok  	github.com/0xauditx/trailglass/internal/integration	3.465s
ok  	github.com/0xauditx/trailglass/internal/live	1.870s
ok  	github.com/0xauditx/trailglass/internal/livedemo	3.671s
ok  	github.com/0xauditx/trailglass/internal/observability	(cached)
ok  	github.com/0xauditx/trailglass/internal/policy	(cached)
ok  	github.com/0xauditx/trailglass/internal/remediate	6.468s
ok  	github.com/0xauditx/trailglass/internal/replay	(cached)
ok  	github.com/0xauditx/trailglass/internal/shield	2.332s
ok  	github.com/0xauditx/trailglass/internal/state	(cached)
ok  	github.com/0xauditx/trailglass/pkg/marker	(cached)
ok  	github.com/0xauditx/trailglass/cmd/trailglass	0.344s	coverage: 59.0% of statements
ok  	github.com/0xauditx/trailglass/examples	(cached)	coverage: [no statements]
ok  	github.com/0xauditx/trailglass/examples/config	(cached)	coverage: [no statements]
ok  	github.com/0xauditx/trailglass/examples/middleware-go	(cached)	coverage: 88.7% of statements
ok  	github.com/0xauditx/trailglass/internal/bench	(cached)	coverage: 92.8% of statements
ok  	github.com/0xauditx/trailglass/internal/config	(cached)	coverage: 92.3% of statements
ok  	github.com/0xauditx/trailglass/internal/console	0.175s	coverage: 92.6% of statements
ok  	github.com/0xauditx/trailglass/internal/enforce	(cached)	coverage: 85.1% of statements
ok  	github.com/0xauditx/trailglass/internal/engine	(cached)	coverage: 94.8% of statements
ok  	github.com/0xauditx/trailglass/internal/event	(cached)	coverage: 96.8% of statements
ok  	github.com/0xauditx/trailglass/internal/evidence	(cached)	coverage: 89.8% of statements
ok  	github.com/0xauditx/trailglass/internal/fingerprint	(cached)	coverage: 95.1% of statements
ok  	github.com/0xauditx/trailglass/internal/gateway	0.425s	coverage: 79.0% of statements
ok  	github.com/0xauditx/trailglass/internal/ingest	(cached)	coverage: 88.0% of statements
ok  	github.com/0xauditx/trailglass/internal/integration	1.833s	coverage: [no statements]
ok  	github.com/0xauditx/trailglass/internal/live	0.853s	coverage: 92.0% of statements
ok  	github.com/0xauditx/trailglass/internal/livedemo	2.577s	coverage: 75.4% of statements
ok  	github.com/0xauditx/trailglass/internal/observability	(cached)	coverage: 98.1% of statements
ok  	github.com/0xauditx/trailglass/internal/policy	(cached)	coverage: 88.8% of statements
ok  	github.com/0xauditx/trailglass/internal/remediate	5.172s	coverage: 60.2% of statements
ok  	github.com/0xauditx/trailglass/internal/replay	(cached)	coverage: 80.0% of statements
ok  	github.com/0xauditx/trailglass/internal/shield	0.988s	coverage: 76.8% of statements
ok  	github.com/0xauditx/trailglass/internal/state	(cached)	coverage: 86.5% of statements
ok  	github.com/0xauditx/trailglass/pkg/marker	(cached)	coverage: 88.0% of statements
```

</details>

<details>
<summary>Six fuzz targets</summary>

```sh
go test -fuzz=FuzzParseEvent -fuzztime=2s ./internal/event
go test -fuzz=FuzzJA4 -fuzztime=2s ./internal/fingerprint
go test -fuzz=FuzzVerifyPoW -fuzztime=2s ./internal/enforce
go test -fuzz=FuzzParseNginxCombined -fuzztime=2s ./internal/ingest
go test -fuzz=FuzzParseAWSALB -fuzztime=2s ./internal/ingest
go test -fuzz=FuzzParseCloudflareJSON -fuzztime=2s ./internal/ingest
```

```text
fuzz: elapsed: 0s, gathering baseline coverage: 0/198 completed
fuzz: elapsed: 0s, gathering baseline coverage: 198/198 completed, now fuzzing with 10 workers
fuzz: elapsed: 3s, execs: 194626 (64852/sec), new interesting: 17 (total: 215)
fuzz: elapsed: 3s, execs: 194626 (0/sec), new interesting: 17 (total: 215)
PASS
ok  	github.com/0xauditx/trailglass/internal/event	3.499s
fuzz: elapsed: 0s, gathering baseline coverage: 0/75 completed
fuzz: elapsed: 0s, gathering baseline coverage: 75/75 completed, now fuzzing with 10 workers
fuzz: elapsed: 3s, execs: 58453 (19477/sec), new interesting: 28 (total: 103)
fuzz: elapsed: 3s, execs: 58453 (0/sec), new interesting: 28 (total: 103)
PASS
ok  	github.com/0xauditx/trailglass/internal/fingerprint	3.735s
fuzz: elapsed: 0s, gathering baseline coverage: 0/13 completed
fuzz: elapsed: 0s, gathering baseline coverage: 13/13 completed, now fuzzing with 10 workers
fuzz: elapsed: 2s, execs: 372039 (178389/sec), new interesting: 3 (total: 16)
PASS
ok  	github.com/0xauditx/trailglass/internal/enforce	2.558s
fuzz: elapsed: 0s, gathering baseline coverage: 0/45 completed
fuzz: elapsed: 0s, gathering baseline coverage: 45/45 completed, now fuzzing with 10 workers
fuzz: elapsed: 2s, execs: 353533 (163212/sec), new interesting: 52 (total: 97)
PASS
ok  	github.com/0xauditx/trailglass/internal/ingest	2.973s
fuzz: elapsed: 0s, gathering baseline coverage: 0/18 completed
fuzz: elapsed: 0s, gathering baseline coverage: 18/18 completed, now fuzzing with 10 workers
fuzz: elapsed: 3s, execs: 160939 (53627/sec), new interesting: 47 (total: 65)
fuzz: elapsed: 3s, execs: 160939 (0/sec), new interesting: 47 (total: 65)
PASS
ok  	github.com/0xauditx/trailglass/internal/ingest	3.600s
fuzz: elapsed: 0s, gathering baseline coverage: 0/98 completed
fuzz: elapsed: 0s, gathering baseline coverage: 98/98 completed, now fuzzing with 10 workers
fuzz: elapsed: 3s, execs: 181084 (60350/sec), new interesting: 44 (total: 142)
fuzz: elapsed: 3s, execs: 181084 (0/sec), new interesting: 44 (total: 142)
PASS
ok  	github.com/0xauditx/trailglass/internal/ingest	3.604s
```

</details>

<details>
<summary>Local decision and proof verification</summary>

```sh
go test -count=1 -run=TestDecideLatency -v -bench=BenchmarkShieldDecide ./internal/integration
go test -count=1 -run='^$' -bench=BenchmarkVerifyPoW ./internal/enforce
```

```text
=== RUN   TestDecideLatency
    realtime_test.go:482: local Decide p99 = 19.209µs (n=10000)
--- PASS: TestDecideLatency (0.05s)
goos: darwin
goarch: arm64
pkg: github.com/0xauditx/trailglass/internal/integration
BenchmarkShieldDecide
BenchmarkShieldDecide-10    	  319681	      3422 ns/op
PASS
ok  	github.com/0xauditx/trailglass/internal/integration	1.650s
goos: darwin
goarch: arm64
pkg: github.com/0xauditx/trailglass/internal/enforce
BenchmarkVerifyPoW-10    	 1000000	      1049 ns/op
PASS
ok  	github.com/0xauditx/trailglass/internal/enforce	4.298s
```

</details>

<details>
<summary>Static build, both demos and the 300,000-session run</summary>

```sh
CGO_ENABLED=0 go build -trimpath -o /tmp/trailglass-v1 ./cmd/trailglass
/tmp/trailglass-v1 demo --seed 42 --no-serve
/tmp/trailglass-v1 demo --live --no-serve
/tmp/trailglass-v1 bench --profile core --sessions 300000 --seed 42
rm -f /tmp/trailglass-v1
```

```text
TRAILGLASS · enterprise-demo · seed 42 · 1024 sessions · PASSIVE / DRY RUN
01  Session A → B across exits · verified flow + independent policy violation · B only
02  Session C → D / E / F · marker_fanout_warning · contaminated link revoked
Strategy                Affected    Benign  Violations   Unknown Requests after
network                      384       383           1         0             6
session                        3         2           1         0             6
evidence_qualified             1         0           1         0             1
TRAILGLASS · LIVE SHIELD · loopback HTTP
PASS  Office NAT + CI + AI   24/24 HTTP 200 · 0 disruptions
PASS  A  Honey-key replay    200 decoy → 403 block · 0 origin hits · workers linked
PASS  B  D05 object sweep    12 origin denials → 429 proof → session block
PASS  C  Browser recovery    14-bit proof → 303 pass cookie → 200 products
PASS  D  Cache fanout        1 link revoked · both readers allowed
PASS  E  Operator unblock    403 → 200 · Nginx entry removed
6/6 passed · 55 origin hits · 2 webhook deliveries · 0 degraded
{
  "profile": "core",
  "seed": 42,
  "sessions": 300000,
  "batches": 100,
  "events": 1227400,
  "elapsed_ms": 4199.499371,
  "throughput_events_per_sec": 292272.9334062805,
  "latency_us": {
    "p50": 3,
    "p95": 4,
    "p99": 9
  },
  "peak_rss_mib": 81.40625,
  "heap_alloc_mib": 37.46265411376953,
  "heap_inuse_mib": 39.1484375,
  "sys_mib": 82.6780014038086,
  "policy_recall": 1,
  "policy_precision": 1,
  "session_fpr": 0,
  "link_precision": 1,
  "link_recall": 1,
  "contamination_recall": 1,
  "contamination_retained_at_decision_time": 1,
  "false_revocation_rate": 0,
  "incorrect_provisional_links": 4600,
  "incorrect_active_links_at_decision_time": 0,
  "collateral_impact": {
    "evidence_qualified": {
      "median": 0,
      "p95": 0,
      "worst": 0
    },
    "network": {
      "median": 493,
      "p95": 510,
      "worst": 517
    },
    "session": {
      "median": 93,
      "p95": 93,
      "worst": 93
    }
  },
  "counters": {
    "audit_evictions": 0,
    "unscopable_events": 0,
    "events_processed": 1227400,
    "duplicates_dropped": 0,
    "actor_evictions": 0,
    "session_evictions": 0,
    "marker_evictions": 0,
    "tenant_quota_evictions": 0,
    "late_events": 0,
    "out_of_order_events": 0,
    "marker_correlation_revocations": 4600
  },
  "disclosure": "Observed result on synthetic dataset only; population-level production FPR is not established."
}
core · seed 42 · 300000 sessions / 1227400 events · 4199.50 ms · 292273 events/s
p50/p95/p99 ≤ 3/4/9 µs · peak RSS 81.41 MiB · heap in use 39.15 MiB
Policy recall/precision 1/1 · session FPR 0 · link precision/recall 1/1
Contamination recall 1 · retained at decision 1 · false revocation rate 0 · incorrect provisional/active 4600/0
network              benign median/p95/worst 493/510/517
session              benign median/p95/worst 93/93/93
evidence_qualified   benign median/p95/worst 0/0/0
Observed result on synthetic dataset only; population-level production FPR is not established.
```

</details>
