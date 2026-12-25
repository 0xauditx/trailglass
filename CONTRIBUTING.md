# Contributing to Trailglass

Keep changes focused on passive defense, explainable evidence and reproducible simulation. Please use [private reporting](SECURITY.md) for vulnerabilities.

## Local development

Use Go 1.24 or later and Make on a supported Unix-like development host. Race tests need a Go race-enabled platform, a C toolchain and local loopback sockets. No external service, proxy installation or container runtime is needed for the Go suite.

| Command | Purpose |
|---|---|
| `make build` | Build the CGO-disabled CLI at `build/trailglass` |
| `make test` / `make race` | Run the complete test suite normally or with race detection |
| `make cover` | Report statement coverage by package |
| `make fuzz` | Run three short parser fuzz sessions |
| `make lint` | Check zero module requirements, formatting and vet diagnostics |
| `make verify` | Run local checks, build, terminal demo and seeded smoke benchmark |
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
