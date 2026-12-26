# Integration guide

Start with one tenant, an isolated receiver and a short retention window. Commands assume the repository root and a CLI on PATH as in the [quickstart](../README.md#60-second-quickstart). Keep test data separate from production telemetry.

## Day 1 · observe existing traffic

### 1. Validate a canonical stream

[review.jsonl](../examples/config/review.jsonl) contains a synthetic tripwire observation, a separate trusted application decision and a peer on the same network. The [example config](../examples/config/trailglass.example.json) registers two route groups and a local indicator. Its advisory URL is metadata only. The engine never fetches it.

```sh
trailglass ingest --input examples/config/review.jsonl --format canonical \
  --config examples/config/trailglass.example.json --strict
```

Findings go to stdout. Counts and malformed line numbers go to stderr. Start with `--strict` to catch schema mismatches. For continuous input, use `--input -` on a pipe or `--follow` with a regular file. Ingest emits **findings**. Preserve the original canonical event stream separately for replay.

Use [the event schema](../schemas/event.schema.json) and send one object per line. Include `schema_version` equal to `1.0`, tenant-local unique `event_id`, `tenant_ref`, `event_time`, `observed_at`, nonnegative integer `sequence`, `source`, `kind` and `trust_level`. Use UTC timestamps ending in `Z`. Omit absent optional fields. Avoid nulls, empty strings, duplicate keys and extra fields.

| Kind | Additional input |
|---|---|
| `http_access` | `route_group`, `method` and numeric `status` |
| `tripwire_observed` | Direct observation. Include a session and route group when known |
| `marker_issued` | `session_ref`, `marker_ref` and `marker_expires_at` |
| `marker_observed` | `marker_ref`. Correlation also requires `session_ref` and trusted or verified provenance |
| `policy_violation` | `policy_ref` from an independent adjudicator. Only trusted or verified events with a session can qualify for a plan |
| `intel_match` | `indicator_ref` matching a local indicator within its validity interval |

Use stable session pseudonyms, unique within the tenant and retention period. An actor alone cannot substitute for a session. Restrict references to 1–96 letters, digits, underscores or hyphens. Avoid credential-like prefixes. The syntax checks cannot recognize every secret. Bind trust to the authenticated producer before admission.

### 2. Adapt gateway logs

Use the [Nginx](../examples/nginx/) or [Envoy](../examples/envoy/) instructions to configure an access logger. Each guide includes a synthetic one-line test. The [template tests](../examples/gateway_test.go) substitute representative field values and call the Go parsers. Validate the full proxy configuration separately with the exact proxy build you deploy.

```sh
trailglass ingest --format nginx --follow --tenant lab \
  --config examples/config/trailglass.example.json --input /var/log/nginx/trailglass.jsonl
```

```sh
trailglass ingest --format envoy --tenant lab \
  --config examples/config/trailglass.example.json --input /var/log/envoy/trailglass.jsonl
```

| Property | Nginx | Envoy |
|---|---|---|
| Timestamp | `time_iso8601` | `start_time` |
| ID | `request_id` | `request_id` |
| HTTP | `request_method`, `uri`, `status` | `method`, `path`, `response_code` |
| Peer | `remote_addr` | `downstream_remote_address` |

Both accept optional `x_session_ref`, `x_actor_ref` and `x_workload_class` from trusted instrumentation. The adapter derives the tenant from `--tenant` and uses a tenant-scoped HMAC of the normalized IP. An ephemeral key changes references between processes. To correlate repeated imports, use the same protected 32–4096 byte binary file with `--network-key-file`. Never reuse a marker key. The file is read verbatim.

`--trusted-gateway` enables `x_marker_ref` and `x_tripwire` mapping. Events still have `observed` trust. A mapped marker cannot establish verified flow. Keep raw access logs local, tightly permissioned and short-lived. A missing session increases the unscopable count. Neither adapter reads arbitrary HTTP credentials to create identity.

### 3. Receive canonical HTTP NDJSON

Start the service in one terminal. Use a trusted local environment for this unauthenticated loopback example.

```sh
trailglass serve --config examples/config/trailglass.example.json
```

In another terminal, send the fixture once and inspect the [console](http://127.0.0.1:8787/).

```sh
curl --fail --max-time 5 --header 'Content-Type: application/x-ndjson' \
  --data-binary @examples/config/review.jsonl http://127.0.0.1:8788/v1/events
curl --fail --max-time 5 http://127.0.0.1:8787/metrics
```

The receiver accepts at most **500 records and 1 MiB per request**, with the configured per-line limit (default 16 KiB). It accepts one `application/x-ndjson` content type, optionally with UTF-8 charset. Send uncompressed canonical records without an array wrapper. A malformed line rejects the entire request.

| HTTP status | Meaning and response |
|---|---|
| 202 | Admitted to the in-memory queue. Check processing metrics separately |
| 400 / 413 / 415 | Check record count and schema, body size or media type |
| 401 / 403 | Check the configured bearer credential and ensure exactly one Authorization header |
| 429 / 503 | Queue full or stopping. Account for undelivered data and investigate capacity |

Use `--ingest-token-file` on shared hosts. Clients must then send one `Authorization: Bearer <INGEST_TOKEN>` header. A token is mandatory off loopback. The listener speaks plain HTTP. Keep it isolated and use a trusted authenticated transport boundary when crossing hosts. The console always requires loopback.

### 4. Collector examples

These snippets assume a local file of **already canonical** JSON objects. Never send a raw proxy access log or Trailglass finding stream to this endpoint. Use one collector per source. Validate actual outgoing headers, framing and batch sizes against a disposable local receiver with your collector version.

**Vector** — parse each line into a replacement object to remove file-source metadata. Bound the batch below the receiver's byte limit and send newline-delimited JSON.

```toml
[sources.canonical]
type = "file"
include = ["/var/log/trailglass/events.jsonl"]
read_from = "beginning"

[transforms.events]
type = "remap"
inputs = ["canonical"]
source = '. = parse_json!(string!(.message))'
drop_on_error = true

[sinks.trailglass]
type = "http"
inputs = ["events"]
uri = "http://127.0.0.1:8788/v1/events"
method = "post"
healthcheck.enabled = false
encoding.codec = "json"
framing.method = "newline_delimited"
request.headers."Content-Type" = "application/x-ndjson"
request.timeout_secs = 5
batch.max_events = 100
batch.max_bytes = 524288
batch.timeout_secs = 1
```

**Fluent Bit** — register a JSON parser without a time key in a parser file. Point `Parsers_File` at it. Suppress the output timestamp so no unknown fields are added.

```ini
[PARSER]
    Name    trailglass_json
    Format  json
```

```ini
[SERVICE]
    Parsers_File  parsers.conf
    Flush         1

[INPUT]
    Name          tail
    Path          /var/log/trailglass/events.jsonl
    Parser        trailglass_json
    Tag           canonical
    Read_from_Head On

[OUTPUT]
    Name                     http
    Match                    canonical
    Host                     127.0.0.1
    Port                     8788
    URI                      /v1/events
    Format                   json_lines
    Json_Date_Key            false
    Allow_Duplicated_Headers Off
    Header                   Content-Type application/x-ndjson
```

Fluent Bit flushes chunks. The flush interval alone does not cap records or bytes. Use the direct example only for small bounded inputs. For sustained traffic enforce both limits in a batching stage before HTTP admission. Verify one Content-Type header, monitor collector parse errors and rejected chunks, and compare sent counts with `trailglass_events_processed_total`. Metrics also expose queue drops, duplicates, unscopable events, evictions and marker revocations.

## Day 2 · instrument selected authenticated responses

1. Provision separate signing and reference keys of at least 32 random bytes each. Keep them in a secret store. `marker.New` takes the active key ID, signing key map and reference key. Retain old signing keys until outstanding markers expire. Retaining the reference key preserves the reference namespace.
2. Mount the [Go middleware](../examples/middleware-go/middleware.go) after authentication on selected non-streaming HTTPS handlers. Its `New` accepts a marker service, one tenant pseudonym, a context lookup returning a server-generated session pseudonym or an empty string, and a loopback `netip.AddrPort`. Wrap the handler with `Wrap`. Reserve the cookie name. Do not use raw session IDs, request headers or identity tokens as references.
3. The wrapper verifies incoming cookies against tenant, purpose and expiry. It issues a fresh signed marker on eligible 2xx responses and sets `Cache-Control: private, no-store` and `Vary: Cookie, Authorization` at header commit. It uses a Secure, HttpOnly, host-only SameSite=Strict cookie. Check cache behavior at each intermediary. Never use a marker for authentication.
4. Only `Service.Reference` values enter the two canonical event kinds. One worker sends one NDJSON event per POST with a two-second timeout, no redirects and a 64-event queue. It targets the default unauthenticated loopback receiver. For a token-protected receiver provision a dedicated ingest credential in the sender. Never forward the application's Authorization header.
5. Monitor `Dropped()`. Queue overflow or delivery failure loses telemetry. A failed admission to the local queue suppresses issuance. Shut down HTTP handlers first, then call `Close()` to drain the queue. This example has no durable spool. Run `go test -race ./examples/middleware-go/...` to exercise it.

For a local key lifecycle check, run in a protected directory with a fresh key filename. The pipe keeps the raw marker off the terminal.

```sh
trailglass marker mint --generate-keys --key-file lab.key
trailglass marker mint --key-file lab.key --tenant lab --purpose api_flow |
  trailglass marker verify --key-file lab.key --tenant lab --purpose api_flow
```

## Review a dry run

Replay a finite canonical stream combining independent policy decisions and observations using consistent tenant and session pseudonyms. Select one input format per invocation.

```sh
trailglass replay --input examples/config/review.jsonl --strict \
  --config examples/config/trailglass.example.json --output findings.jsonl \
  --report strategies.json --export-format webhook --export-out review.jsonl
```

The fixture demonstrates why a network decision can reach a peer. Without labels the affected sessions are **unknown**. Check missing identities and incomplete evidence before comparing strategies. Named files must be new. Replay exports plan revisions, including historical updates. Group by plan ID, inspect the latest revision, verify the independent policy basis, check state and expiry against the intended decision time, and obtain human approval through your existing process.

The console previews selected active plans at the current watermark. Nginx output contains comments. Canonical, Envoy RBAC, Cloudflare WAF and webhook reviews are JSON. No endpoint is contacted by export. See [security](../SECURITY.md) and [operational limits](limitations.md).

## v1.0 live HTTP protection

Use one instance per trust domain. Start with an isolated origin and inspect the proposed actions before switching modes.

```sh
trailglass shield --listen 127.0.0.1:8080 --upstream http://127.0.0.1:9000 \
  --mode shadow --decoy-paths default --console-listen 127.0.0.1:8787
```

Open the numeric loopback URL. The local operator token is printed once to stderr. For a managed deployment supply `--operator-token-file` containing a random secret of 16–4096 printable non-space ASCII characters. Keep stderr private. The page holds the credential in memory. Only the isolated `demo --live` service has a same-origin `GET /api/demo/session` route.

| Route | Contract |
|---|---|
| `GET /api/live/snapshot` | Current mode, revision, decision and evidence history, blocks, recent operator records and adapter receipts. The original `/v1/snapshot` path remains available |
| `GET /api/live/events` | SSE refresh notifications. Read a new snapshot on each update. Maximum 32 subscribers |
| `POST /api/operator/mode` | JSON containing `revision` and `mode` set to `shadow`, `challenge` or `enforce` |
| `POST /api/operator/blocks` | `revision`, `scope`, `target_ref`, `ttl_seconds` (1–86400) and an opaque `reason` code |
| `DELETE /api/operator/blocks` | `revision`, `scope` and `target_ref`. Removes the local block and requests cancellation and reversible cleanup |
| `POST /api/operator/allowlist` | Same fields as block creation, reason optional. Temporarily exempts a target from D05. Remove existing blocks separately |
| `GET /metrics`, `GET /healthz` | Prometheus counters and liveness |

Every mutation requires `X-Trailglass-Operator`, a matching `Origin` and, when sent, `Sec-Fetch-Site: same-origin`. A stale revision receives 409. Reload the snapshot and review the latest change. The revision serializes operator writes during this process lifetime. Scopes are `session`, `fingerprint_net`, `honey_key` and `network`. Use opaque references throughout. Keep a separate durable incident log if the in-memory operator history is insufficient.

### Private authorization service

```sh
trailglass authorize --listen 127.0.0.1:8790 --adapter envoy \
  --trusted-proxies 127.0.0.1/32 --token-file gateway.token \
  --mode shadow --decoy-paths default
```

Render the credential placeholder only into a protected deployment copy. Use one of [Envoy HTTP ext_authz](../examples/envoy/ext_authz.yaml), [Nginx auth_request](../examples/nginx/auth_request.conf) or [Traefik ForwardAuth](../examples/traefik/forward_auth.yaml). Each example targets the matching suffix below `/v1/authorize`. All three share the same private service protocol. The gateway must overwrite original path, method, protocol and client address metadata and remove client-supplied internal headers. Keep `X-Trailglass-Auth: Bearer <GATEWAY_TOKEN>` on the authorization hop only. This preserves client Authorization for honey-key detection. A dedicated header takes precedence even if invalid. The original Authorization-only gateway credential is still supported.

Only trust session, actor and workload headers injected after authentication. Use `--session-header` with a trusted proxy or `--session-cookie` only if upstream controls its validity. HMAC pseudonymization alone cannot authenticate a cookie. A native TLS listener computes JA4 during the handshake. A plaintext authorization hop cannot observe the original TLS handshake.

Forward the verification POST and Set-Cookie response at `/__trailglass/pow/verify`. A challenge is 429. Nginx auth_request needs the 403 mapping in the example and discards the subrequest body. A custom client must consume the challenge header or provide a separate challenge page. A decoy subrequest returns 403 to prevent authorization of the original resource. Use the inline shield for a full synthetic 200 response. Test with the exact gateway builds and routing rules before deployment.

For response-aware detection have trusted instrumentation POST JSON to `/v1/observe` with the gateway credential. Preserve the original authorization response's `X-Trailglass-Request` as `request_id` and either `X-Trailglass-Session` as `session_ref` or `X-Trailglass-Fingerprint` as `fingerprint_ref`. A network-only observation uses the network-only fingerprint bucket. Include `status`, `route_template` and `object_id` for D05. The minimal examples perform request authorization only. A separate application policy authority must validate any `trusted_violation` and `policy_violation_ref` before reporting them. Monitor observation drops.

### Remediation

Start with the [example configuration](../examples/remediate/remediate.example.json). Remove unused adapters. Keep the rendered configuration, journal and blockfile in separate dedicated files under a private directory. Protect them with owner-only permissions. Use a stable network HMAC key when matching network references across restarts. Never point a blockfile at a shared rules file.

```sh
trailglass remediate --config examples/remediate/remediate.example.json \
  --input decisions.jsonl --journal operations.jsonl --dry-run
```

Supply a stream of **live decision records** (one JSON object per line, or `--input -`). A block needs `action` equal to `block`, `decision_id`, `tenant_ref`, `scope`, `target_ref` and an unexpired RFC 3339 `expires_at`. Use a unique decision ID for each new operation. Keep replay plans and external, unverified data out of this stream. Dry runs produce in-memory canceled receipts without network, blockfile or journal writes. Only the explicit `--enable-apply` flag enables adapter writes. Use it with `--remediate-config FILE` on `shield` or `authorize` to handle non-degraded live blocks automatically. A manual block reaches the dispatcher when it produces a block decision.

- **Cloudflare** requires a dedicated IP list, scoped edit permission and explicit tenant-local network reference to IP mappings. A WAF rule must already consume that list. The adapter checks existing items and records the created item ID. Keep the mapping, account and list stable for outstanding operations.
- **Identity** sends a CAEP session-revoked event as JSON. Verify HMAC-SHA256 over the exact bytes against `X-Trailglass-Signature: sha256=<hex>`. Deduplicate by `jti`. Resolve the opaque subject in your own session store. This webhook needs a receiver that implements the binding. Stateless JWTs need short lifetimes or introspection.
- **Slack, Feishu/Lark and generic alerts** receive a digest, scope, action and a controlled detector name. Rate and dedup limits apply to each destination. Keep webhook URLs secret.
- **Blockfile** supports `map` (one trusted reference namespace), `geo` (network scope with explicit addresses) and `json` (reference to UTC expiration). Include the generated rows inside a matching Nginx map or geo block with default 0. Use case-normalized map references because ordinary Nginx map strings match case-insensitively. Validate and reload Nginx independently. The Go API accepts a validation callback on the synced candidate before atomic replacement.

The CLI drains admitted operations at EOF and prints the recent receipt tail. Keep a dispatcher running for timely TTL cleanup. A stopped process cannot execute revocations. Restart with the same enabled configuration and journal to reconcile pending work. Review failures, interrupted deliveries and remote state before taking manual action. A local unblock cannot restore a revoked identity or recall a notification.
