# Trailglass · W6 benign traffic

Loopback HTTP only (127.0.0.1), synthetic data, binary version `dev`. No external targets or adversarial workloads. Each mode shares one network across 18 browser-header SPA requests, 6 trusted CI requests and 18 native requests (curl, Python urllib and Node http, with no User-Agent override).

| W6 metric | Unprotected | Challenge-Only (PoW) | Trailglass Enforce |
|---|---:|---:|---:|
| Valid responses | 42/42 | 42/42 | 42/42 |
| Success rate | 100.0% | 100.0% | 100.0% |
| Browser SPA valid | 18 | 18 | 18 |
| Native developer NAT valid | 18 | 18 | 18 |
| HTTP 429 responses | 0 | 0 | 0 |
| HTTP 403 responses | 0 | 0 | 0 |
| Origin hits | 42 | 42 | 42 |
| Customer records served | 30 | 30 | 30 |
| Median (ms) | 2.224 | 2.513 | 2.565 |
| p95 (ms) | 6.854 | 7.367 | 7.484 |

---

# Trailglass · Enterprise verification (`--enterprise`)

Enforce on `127.0.0.1` · D10 budget 6 records · synthetic data only · real external `curl`, `python3`, and `node` processes.

| Check | Client | HTTP sequence | Origin hits | D10 rows | Exemptions | Result |
|---|---|---|---:|---:|---:|---|
| Shared NAT · key-drain | curl | 200 → 200 → 200 → 403 | 3 | 6 | 0 | PASS |
| Shared NAT · key-clean | curl | 200 → 200 | 2 | 4 | 0 | PASS |
| gzip POST GraphQL · normal / aliases | python3 | 200 → 403 | 1 | 0 | 0 | PASS |
| gzip POST MCP · normal / batch | node | 200 → 403 | 1 | 0 | 0 | PASS |
| Streamable HTTP MCP SSE | python3 | 200 → 200 → 403 | 2 | 6 | 0 | PASS |
| GET GraphQL · normal / aliases | curl | 200 → 403 | 1 | 0 | 0 | PASS |
| CSV stream | curl | 200 → 200 → 403 | 2 | 6 | 0 | PASS |
| NDJSON stream | curl | 200 → 200 → 403 | 2 | 6 | 0 | PASS |
| Scheduled export · exempt | curl | 200 → 200 → 200 | 3 | 9 | 3 | PASS |
| Scheduled export · ordinary | curl | 200 → 200 → 403 | 2 | 6 | 0 | PASS |
