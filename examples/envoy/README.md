# Envoy access logs

Merge [envoy.yaml](envoy.yaml) into the HTTP connection manager's v3 `typed_config`. If an access logger already exists, append the file logger to its list. Supply a writable log directory and validate the complete bootstrap with `envoy --mode validate -c bootstrap.yaml` against your installed build before rollout.

Use a trusted edge that generates a unique request ID. Check the connection manager's edge and trusted-hop settings. Strip client-supplied IDs before this boundary if they might be preserved. The optional dynamic metadata fields are for a trusted application or authentication filter in the `trailglass` namespace. Leave them absent if unavailable. No session reference means no session-level correlation.

The snippet requires support for `REQ_WITHOUT_QUERY` and logs a path without query arguments. The file still contains raw paths and downstream addresses. Restrict access and retention. Requests without a usable ID, method, path, IP or HTTP status (including response code 0) cannot be normalized. Monitor malformed counts.

From the repository root, with the CLI on PATH, try a synthetic line first.

```sh
printf '%s\n' '{"start_time":"2026-01-01T00:00:00.000Z","request_id":"abc123","method":"GET","path":"/tripwire/admin","response_code":404,"downstream_remote_address":"192.0.2.10","x_session_ref":"s_demo","x_actor_ref":"-","x_workload_class":"human"}' |
  trailglass ingest --format envoy --input - --strict --tenant lab --config examples/config/trailglass.example.json
```

Then read a file or add `--follow` for continuous observation.

```sh
trailglass ingest --format envoy --input /var/log/envoy/trailglass.jsonl \
  --tenant lab --config examples/config/trailglass.example.json
```

The parser accepts numeric or quoted status codes. It derives tenant identity from the CLI, ignores authority and pseudonymizes the IP locally. Gateway events stay observed. To preview an Envoy-oriented review with a separate trusted policy event, run the synthetic example below using a new destination.

```sh
trailglass replay --strict --input examples/config/review.jsonl \
  --config examples/config/trailglass.example.json \
  --export-format envoy_rbac --export-out envoy.review.jsonl
```

This is review JSON. It contains no deployable RBAC configuration. See the [integration guide](../../docs/integration.md) for the trust boundary.

## Inline authorization and response bytes

Use [ext_authz.yaml](ext_authz.yaml) as the local v3 bootstrap. Insert the list item from [ext_authz_observe.yaml](ext_authz_observe.yaml) into `http_filters` immediately **after** `envoy.filters.http.ext_authz` and **before** the router. Use an Envoy build with the Lua filter and `dynamic_metadata_from_headers`. Render all token placeholders from the same secret into a protected copy. Validate the merged bootstrap with `envoy --mode validate -c bootstrap.yaml` before loading it.

Keep the `trailglass` cluster pointed at one local Trailglass instance with the Envoy peer configured as trusted. Both calls must reach that instance because pending reservations live in memory. The request filter buffers up to 16 KiB plus one lookahead byte for POST inspection. Scope it to the API routes that need this buffering.

The authorization response supplies `X-Trailglass-Request` and one of `X-Trailglass-Session`, `X-Trailglass-Credential` or `X-Trailglass-Fingerprint`. Envoy forwards them to Lua as per-stream metadata. Keep them out of client responses, origin headers and access logs. The filter counts response chunks without buffering the export, then asynchronously posts the status and observed bytes to `/v1/observe` with a 500 ms timeout. It sends no body content.

This example reports `skipped_reason=other` because it does no record parsing. Use one reporter per request. Use Shield or the [Go middleware](../middleware-go/gateway.go) for record and sensitive-field budgets. Aborted or long-lived streams may never report. Monitor cluster errors and timeouts because the asynchronous Lua call does not inspect the 202 acknowledgement.
