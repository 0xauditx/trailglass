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
