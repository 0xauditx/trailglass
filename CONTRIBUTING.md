# Contributing to Trailglass

We welcome bug fixes, synthetic test cases and community rule packs. Trailglass is **100% defensive (blue team only)**. Keep contributions focused on inline HTTP API and MCP protection, passive log replay, explainable evidence and reproducible simulation. Do not submit offensive payloads, evasion instructions or real traffic. Please use [private reporting](SECURITY.md) for vulnerabilities.

## Contribute a community rule pack

Have an observation but no patch yet? Open a **Community rule pack** issue with the source, a synthetic example and a benign comparison.

1. Edit an existing JSON file under [rules/](rules/). The loader recognizes only these three filenames. Follow the surrounding schema and use a unique ID for each new profile.
   - [fingerprints.json](rules/fingerprints.json) holds TLS `ja4_c` samples and HTTP family matches. Use narrow literal matches and keep severity `corroborating`.
   - [behaviors.json](rules/behaviors.json) defines windows, thresholds and route overrides. Explain the chosen limits and test both sides of each boundary.
   - [decoys.json](rules/decoys.json) describes simulated routes. Use synthetic responses only.
2. Document provenance in the PR and in the profile’s `source` field where supported. Give the client, library versions, configuration and sample size. Distinguish observations from cited reports and synthetic fixtures. State what you could not verify.
3. Add synthetic tests for a match and a benign control. Describe likely false positives, such as unrelated clients sharing a TLS library or users sharing an exit address. A fingerprint alone cannot identify an agent, authorize action or justify blocking.
4. Run `go test ./internal/rules ./internal/integration` to check rule loading and behavior, then run `make verify` from the repository root. Include the results in your PR.

## Local development

Use Go 1.24 or later and Make on a supported Unix-like development host. Race tests need a Go race-enabled platform, a C toolchain and local loopback sockets. No external service, proxy installation or container runtime is needed for the Go suite.

| Command | Purpose |
|---|---|
| `make build` | Build the CGO-disabled CLI at `build/trailglass` |
| `make test` / `make race` | Run the complete test suite normally or with race detection |
| `make cover` | Report statement coverage by package |
| `make fuzz` | Run short fuzz sessions for parsers and verification |
| `make lint` | Check zero module requirements, formatting and vet diagnostics |
| `make verify` | Run lint, tests, race detection, coverage, fuzzing, build, demos, evaluation and a seeded benchmark |
| `make demo` | Open the demo listener on loopback. Stop with Ctrl-C |
| `make bench` | Run both core seeds plus JSON and saturation profiles |
| `make clean` | Remove the Make-built binary |

Run `gofmt -w` on changed Go files, then `make verify`. CI runs on pushes and pull requests. Benchmark timings vary. Compare deterministic counts separately from runtime and memory.

## Review standards

- **Zero external Go dependencies.** Use the standard library and existing packages. Keep `go.mod` free of `require` entries, including indirect and test dependencies.
- **Coverage bar.** Exercise changed behavior and failure paths. Aim to maintain or improve statement coverage in every touched package. Explain any decrease in the pull request. CI reports package coverage and does not enforce a numeric floor.
- Add a focused regression test for each fix. Include invalid input, tenant isolation, expiry, pressure and retractions where relevant. For parser changes include fuzz seeds. For concurrent code test shutdown, overload and the race detector.
- Keep evidence and authorization separate. Tests for new signals should prove they cannot silently expand policy eligibility. Preserve mandatory dry-run and approval fields.
- Update schemas, integration examples and English documentation when contracts change. Use synthetic records only. Verify golden changes against the generator and explain why they changed.
- Include the problem, intended behavior, affected surfaces, test commands and results in the pull request. For measured claims include CPU, OS, Go version, flags, profile, sessions, seed and limitations. Keep raw credentials, identifying environment details and generated binaries out of contributions.

The [architecture](docs/architecture.md), [threat model](docs/threat-model.md) and [evaluation](docs/evaluation.md) are the starting points for design changes.
