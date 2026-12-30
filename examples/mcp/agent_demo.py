"""End-to-end before/after demo: runaway AI agent vs Trailglass MCP export budget.

Starts the loopback SQLite MCP server (2,000 customers, 500 orders) and compares:
  1. Direct agent access (no Trailglass): agent paginates all 40 pages and drains all 2,000 customers.
  2. Through Trailglass (--max-records 500 --mode enforce --mcp-error-format jsonrpc):
     agent stops at 500 records on McpError -32029, while tools/list and get_order keep working.

Run from the repository root after `make build`:
  python3 examples/mcp/agent_demo.py
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "build" / "trailglass"
SERVER = ROOT / "examples" / "mcp" / "server.py"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def rpc_call(url, payload, api_key="agent-demo-key"):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-06-18",
            "X-API-Key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode()
            return resp.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as err:
        body = err.read().decode()
        return err.code, (json.loads(body) if body else None)


def run_agent(url, label):
    rpc_call(
        url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo-agent", "version": "1.0"}},
        },
    )
    rpc_call(url, {"jsonrpc": "2.0", "method": "notifications/initialized"})

    total_records = 0
    pages_fetched = 0
    stop_reason = "drained entire table"
    retry_after = None

    for page in range(1, 50):
        status, msg = rpc_call(
            url,
            {
                "jsonrpc": "2.0",
                "id": f"cust-{page}",
                "method": "tools/call",
                "params": {"name": "list_customers", "arguments": {"page": page}},
            },
        )
        if status != 200:
            stop_reason = f"HTTP {status} ({(msg or {}).get('error', 'blocked')})"
            break
        if msg and "error" in msg:
            err = msg["error"]
            retry_after = (err.get("data") or {}).get("retry_after")
            stop_reason = f"McpError {err.get('code')}: {err.get('message')}"
            break
        structured = ((msg or {}).get("result") or {}).get("structuredContent") or {}
        items = structured.get("items") or []
        total_records += len(items)
        pages_fetched += 1
        if not structured.get("has_more"):
            break

    # Verify session usability after list_customers finishes or stops
    list_status, list_msg = rpc_call(url, {"jsonrpc": "2.0", "id": "list", "method": "tools/list"})
    tools = [t["name"] for t in (((list_msg or {}).get("result") or {}).get("tools") or [])]

    order_status, order_msg = rpc_call(
        url,
        {"jsonrpc": "2.0", "id": "ord-1", "method": "tools/call", "params": {"name": "get_order", "arguments": {"order_id": 1}}},
    )
    order_items = ((((order_msg or {}).get("result") or {}).get("structuredContent") or {}).get("items") or [])

    return {
        "label": label,
        "pages": pages_fetched,
        "records": total_records,
        "protected": 2000 - total_records,
        "stop_reason": stop_reason,
        "retry_after": retry_after,
        "tools_ok": list_status == 200 and len(tools) == 2,
        "order_ok": order_status == 200 and len(order_items) == 1,
    }


def main():
    if not BINARY.exists():
        print("Build Trailglass first: make build", file=sys.stderr)
        return 1

    upstream_port = free_port()
    proxy_port = free_port()

    env = os.environ.copy()
    env["MCP_DEMO_PORT"] = str(upstream_port)
    env["MCP_DEMO_QUIET"] = "1"

    srv = subprocess.Popen([sys.executable, str(SERVER)], env=env)
    shield = None
    try:
        wait_port(upstream_port)
        direct = run_agent(f"http://127.0.0.1:{upstream_port}/mcp", "Without Trailglass")

        shield = subprocess.Popen(
            [
                str(BINARY),
                "shield",
                "--listen",
                f"127.0.0.1:{proxy_port}",
                "--upstream",
                f"http://127.0.0.1:{upstream_port}",
                "--max-records",
                "500",
                "--mode",
                "enforce",
                "--mcp-error-format",
                "jsonrpc",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port(proxy_port)
        guarded = run_agent(f"http://127.0.0.1:{proxy_port}/mcp", "With Trailglass (500/min)")

        print("\nSQLite CRM (2,000 customers, 500 orders) — Runaway Agent Comparison\n")
        for r in (direct, guarded):
            print(f"[{r['label']}]")
            print(f"  Customers exported : {r['records']} / 2000 ({r['pages']} pages)")
            print(f"  Records protected  : {r['protected']}")
            print(f"  Stopped because    : {r['stop_reason']}")
            print(f"  Session still OK   : tools/list={r['tools_ok']} · get_order={r['order_ok']}\n")
        return 0
    finally:
        if shield is not None:
            shield.terminate()
            shield.wait(timeout=5)
        srv.terminate()
        srv.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
