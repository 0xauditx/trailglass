# Local sidecar on Linux

Run these commands from this directory on a trusted Linux host with Docker Engine and Compose v2. The build needs the two base images named in the [Dockerfile](../../Dockerfile) available to the builder. For offline use, preload both images. Ensure the non-root container user can read the example config and both ports are free.

```sh
docker compose config
docker compose up --build -d
curl --fail --max-time 3 http://127.0.0.1:8787/healthz
curl --fail --max-time 3 -H 'Content-Type: application/x-ndjson' \
  --data-binary @../config/review.jsonl http://127.0.0.1:8788/v1/events
docker compose logs trailglass
```

Open <http://127.0.0.1:8787/> to inspect the synthetic example. Stop with `docker compose down`. Findings go to stdout. Protect the runtime's log storage. No state volume is created.

**Why host networking?** The console rejects non-loopback binds. A bridge port mapping cannot reach a listener bound only to the container's own loopback. Host networking shares the Linux host's network namespace so both sockets bind directly to host loopback. No ports are published on external interfaces. This shares access with other local processes and reduces network isolation. Use a dedicated trusted host. This example assumes native Linux host networking.

The [config](../config/trailglass.example.json) is mounted read-only. For a real deployment isolate local writers or mount a protected token file and add `--ingest-token-file` with matching client authentication. Keep the console private. A token does not provide transport encryption or per-tenant authorization.
