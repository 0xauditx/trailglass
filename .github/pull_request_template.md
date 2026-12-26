## What changed and why?

Describe the problem, expected behavior and affected users. Link the issue if available.

## Verification

List commands, results and any checks you skipped. Explain coverage decreases.

- [ ] `go.mod` has zero requirements, including test and indirect dependencies.
- [ ] I ran `make verify` and included the results above.
- [ ] For rule changes, I documented provenance and false positives, tested matching and benign cases, and ran `go test ./internal/rules ./internal/integration`.
- [ ] Fixtures and output are synthetic or sanitized. No secrets, raw traffic or identifying details are included.
- [ ] The change is defensive only. It includes no offensive payloads and preserves approval and dry-run boundaries.
