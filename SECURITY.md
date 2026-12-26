# Security policy

Trailglass v1.0 is defensive software. Inline enforcement and explicitly enabled remediation can interrupt access. Authorize only the individual actions needed for a dedicated list, receiver or file. Never grant general firewall or account administration rights.

## Report a vulnerability privately

Use the repository's [private vulnerability reporting page](https://github.com/0xauditx/trailglass/security/advisories/new) if available. If private reporting is unavailable, ask a maintainer for a private channel without posting technical details publicly. Do not open a public issue or pull request containing sensitive details.

Include the affected version or revision, platform, affected component, expected and observed behavior, impact and a minimal local reproduction with synthetic data. Remove keys, tokens, addresses, hostnames, user identifiers, raw access logs and other customer information. Coordinate disclosure with the maintainers. Test only in isolated environments you control.

## Deployment boundaries

- **Loopback-only defaults.** The console binds to `127.0.0.1:8787` and refuses non-loopback addresses. Ingest defaults to `127.0.0.1:8788`. Any process able to reach these listeners may read the console or submit events unless isolated or protected at the appropriate boundary.
- **Authenticate writers.** Use `--ingest-token-file` for shared environments. Off-loopback ingest requires a token. HTTP is unencrypted. Restrict network access and provide authenticated encryption outside the service when required. Bearer authentication does not enforce tenant or event permissions.
- **Protect provenance.** A canonical producer can assert `trusted` or `verified`. Accept policy decisions only from authorized application components. Gateway observations, intel and marker flow alone cannot create a plan.
- **Replay only.** Plans and simulations require `dry_run: true` and `requires_approval: true`. The webhook format serializes a review. Replay never sends or installs it. Do not wire exports directly into enforcement.
- **Minimize sensitive data.** Keep keys outside the repository and image. Separate signing, reference and network pseudonymization keys. Exclude raw tokens, cookies, credentials and bodies from logs and telemetry. Restrict metrics, reports and pseudonymous evidence as sensitive data.
- **Preserve availability.** Use bounded collectors, monitor queue rejection and evidence loss, and test the overload policy before placing the shield inline. The optional application middleware must never make authorization decisions.

Read the [threat model](docs/threat-model.md) and [limitations](docs/limitations.md) before deployment.

## Active deployments

Protect the operator token file and stderr. Live console reads are local and operator writes require authentication. The live demo exposes a local demo credential for its disposable fixtures. Never forward the console through a public proxy. Restrict the authorization endpoint to trusted gateways, overwrite forwarded identity fields and inject the gateway credential only on private subrequests.

Keep the remediation configuration and append-only journal in a private directory. Dry run is the default. Scope outbound network access and protect signing keys, webhook URLs and Cloudflare credentials. A session revocation is irreversible. Check receipts before assuming a remote change succeeded. See [integration](docs/integration.md) for rollback and recovery boundaries.
