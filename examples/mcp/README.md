# Stop one MCP export and keep the session usable

Use Python 3, curl and a current Trailglass checkout. Run the blocks from the repository root. The [SQLite demo server](server.py) creates an in-memory database with **2,000 synthetic customers** and **500 orders** (zero external dependencies, loopback only).

### Fast before/after comparison (1 command)

Build once and run [agent_demo.py](agent_demo.py). It runs the same paginating agent directly against SQLite (draining all 2,000 customers) and then through Trailglass (`--max-records 500 --mode enforce --mcp-error-format jsonrpc`), stopping cleanly at 500 records while `tools/list` and `get_order` keep working:

```sh
make build
python3 examples/mcp/agent_demo.py
```

### Manual walkthrough (step by step)

### 1. Start the example server

```sh
python3 examples/mcp/server.py
```

### 2. Start Shield in another terminal

Run this command for standard HTTP errors.

```sh
./build/trailglass shield --upstream http://127.0.0.1:9000 --max-records 500 --mode enforce
```

To try SDK-readable errors, stop Shield with Ctrl+C and restart with the extra flag. Restarting resets these in-memory budgets.

```sh
./build/trailglass shield --upstream http://127.0.0.1:9000 --max-records 500 --mode enforce --mcp-error-format jsonrpc
```

### 3. Run this block once per mode in a third terminal

Use the same synthetic key throughout. Finish within 60 seconds. The demo selects the first media type in `Accept`, so calls 6–10 also exercise streaming SSE responses.

```sh
accept='application/json, text/event-stream'
mcp_request() {
  curl -sS --max-time 5 -H 'X-API-Key: demo' -H "Accept: $accept" \
    -H 'Content-Type: application/json' -H 'MCP-Protocol-Version: 2025-06-18' \
    --data "$1" -o "${2:-/dev/null}" -w ' HTTP %{http_code}\n' http://127.0.0.1:8080/mcp
}
mcp_request '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}'
mcp_request '{"jsonrpc":"2.0","method":"notifications/initialized"}'
for n in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$n" = 6 ]; then accept='text/event-stream, application/json'; fi
  printf 'list_customers %s' "$n"
  mcp_request '{"jsonrpc":"2.0","id":"call-'"$n"'","method":"tools/call","params":{"name":"list_customers","arguments":{"page":'"$n"'}}}'
done
printf 'list_customers 11\n'
mcp_request '{"jsonrpc":"2.0","id":"call-11","method":"tools/call","params":{"name":"list_customers","arguments":{"page":11}}}' -
accept='application/json, text/event-stream'
printf 'tools/list\n'
mcp_request '{"jsonrpc":"2.0","id":12,"method":"tools/list"}' -
printf 'get_order\n'
mcp_request '{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":1}}}' -
```

| Request | Default HTTP errors | JSON-RPC errors |
| --- | --- | --- |
| Initialize, then notify | 200, 202 | 200, 202 |
| `list_customers` 1–10 | 200 × 10, 500 records | 200 × 10, 500 records |
| `list_customers` 11 | 429, `export_budget_exhausted` | 200, ID `call-11`, error `-32029` |
| `tools/list` | 200, both tools | 200, both tools |
| `get_order` | 200, one order | 200, one order |

Shield counts each 50-record result once even though the server sends both structured data and a text copy. Only `/mcp/tool/list_customers` is exhausted. The HTTP endpoint stays `/mcp`.

For an interactive check, append `--console-listen 127.0.0.1:8787` when starting Shield. Open [Export budgets](http://127.0.0.1:8787/), choose **Allow** on the limited customer row and use the operator token printed by Shield. Repeat call 11 to see a successful response. Stop both processes with Ctrl+C.

### Handle errors in an agent

Python MCP SDK 1.28.0 raises `McpError` for the JSON-RPC refusal. Read `exc.error.data["retry_after"]` and wait before retrying a safe operation. A narrower query (such as filtering `list_customers` by `region`) may help when the window reopens. For `-32003`, stop and check the tool policy. With default HTTP errors, handle 429 and `Retry-After` or 403 before decoding JSON-RPC. Never blindly replay a tool call.
