# Nginx access logs

Include [nginx.conf](nginx.conf) in the existing `http {}` context. Ensure the worker can write the log and the collector can read it. A server or location with its own `access_log` overrides inheritance, so add the named log there too if needed. Validate with `nginx -t` before reloading through normal change control.

The JSON format uses Nginx's generated request ID, local ISO timestamp with offset, method, normalized URI without arguments, status and peer IP. The file still contains **raw addresses and paths**. Restrict permissions and retention. Only configure real-IP rewriting for known proxies.

Optional `X-Session-Ref`, `X-Actor-Ref` and `X-Workload-Class` come from a trusted **upstream response**. Use only server-generated pseudonyms and categories. Never echo client values. The snippet hides these headers on proxied responses. Without them, Nginx logs a dash and Trailglass leaves the fields unset. Missing sessions cannot be targeted.

## Observe

From the repository root, with the built CLI on PATH, run against an existing regular file.

```sh
trailglass ingest --format nginx --follow --input /var/log/nginx/trailglass.jsonl \
  --tenant lab --config examples/config/trailglass.example.json
```

Follow reads from the beginning, polls for writes and handles rotation. Stop with Ctrl-C. For a local parser check without Nginx, pipe one synthetic line instead.

```sh
printf '%s\n' '{"time_iso8601":"2026-01-01T00:00:00+00:00","request_id":"abc123","request_method":"GET","uri":"/tripwire/admin","status":"404","remote_addr":"192.0.2.10","x_session_ref":"s_demo","x_actor_ref":"-","x_workload_class":"human"}' |
  trailglass ingest --format nginx --input - --strict --tenant lab --config examples/config/trailglass.example.json
```

## Review

Replay a **closed copy** of the log for an impact report. Use the same protected `--network-key-file` on both runs if network references must match across processes. Output paths must be new.

```sh
trailglass replay --format nginx --input access.snapshot.jsonl --tenant lab \
  --config examples/config/trailglass.example.json --report impact.json \
  --export-format nginx --export-out gateway.review
```

An empty review is expected for gateway-only input. Even a registered tripwire cannot authorize a plan. For a nonempty dry run, use this synthetic canonical stream with a separate application policy decision.

```sh
trailglass replay --input examples/config/review.jsonl --strict \
  --config examples/config/trailglass.example.json \
  --export-format nginx --export-out application.review
```

The file contains comments only. Review the session, evidence, revision and expiry with the application owner. Never install it as a rule.
