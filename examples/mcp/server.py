"""Loopback-only, zero-dependency SQLite-backed MCP Streamable HTTP demo server.

Populates an in-memory SQLite database with 2,000 synthetic customer records
and 500 orders so you can test realistic paginated AI agent queries against
Trailglass without installing external packages or exposing real data.
"""

import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

VERSION = "2025-06-18"
PAGE_SIZE = 50
REGIONS = ("us-west", "us-east", "eu-central", "ap-east")

TOOLS = [
    {
        "name": "list_customers",
        "description": "List paginated synthetic customers from SQLite (50 per page, optional region filter).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "minimum": 1, "default": 1},
                "region": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_order",
        "description": "Return a single synthetic order by order_id (defaults to 1).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "integer", "minimum": 1, "default": 1},
            },
            "additionalProperties": False,
        },
    },
]


def init_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            region TEXT NOT NULL,
            tier TEXT NOT NULL
        );
        CREATE TABLE orders (
            order_id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL,
            total_cents INTEGER NOT NULL,
            status TEXT NOT NULL
        );
        """
    )
    customers = [
        (
            i,
            f"Customer {i:04d}",
            f"customer{i:04d}@example.test",
            REGIONS[(i - 1) % len(REGIONS)],
            "enterprise" if i % 5 == 0 else "standard",
        )
        for i in range(1, 2001)
    ]
    orders = [
        (
            i,
            ((i - 1) % 2000) + 1,
            19900 + (i % 7) * 5000,
            "paid" if i % 4 else "pending",
        )
        for i in range(1, 501)
    ]
    db.executemany("INSERT INTO customers VALUES (?, ?, ?, ?, ?)", customers)
    db.executemany("INSERT INTO orders VALUES (?, ?, ?, ?)", orders)
    db.commit()
    return db


DB = init_db()


def query_customers(page=1, region=""):
    offset = (page - 1) * PAGE_SIZE
    if region:
        rows = DB.execute(
            "SELECT id, name, email, region, tier FROM customers WHERE region = ? ORDER BY id LIMIT ? OFFSET ?",
            (region, PAGE_SIZE, offset),
        ).fetchall()
        total = DB.execute("SELECT COUNT(*) FROM customers WHERE region = ?", (region,)).fetchone()[0]
    else:
        rows = DB.execute(
            "SELECT id, name, email, region, tier FROM customers ORDER BY id LIMIT ? OFFSET ?",
            (PAGE_SIZE, offset),
        ).fetchall()
        total = 2000
    items = [dict(r) for r in rows]
    return {
        "page": page,
        "page_size": PAGE_SIZE,
        "total_matching": total,
        "has_more": offset + len(items) < total,
        "items": items,
    }


def query_order(order_id=1):
    row = DB.execute(
        "SELECT order_id, customer_id, total_cents, status FROM orders WHERE order_id = ?",
        (order_id,),
    ).fetchone()
    if row is None:
        return {"items": []}
    return {"items": [dict(row)]}


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, fmt, *args):
        if os.environ.get("MCP_DEMO_QUIET") != "1":
            super().log_message(fmt, *args)

    def reply(self, status, message=None, sse=False):
        body = b"" if message is None else json.dumps(message, allow_nan=False).encode()
        if sse:
            body = b"event: message\ndata: " + body + b"\n\n"
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.reply(200 if self.path in ("/", "/api/orders") else 404)

    def do_GET(self):
        if self.path == "/api/orders":
            self.reply(200, query_order(1))
        else:
            self.reply(405 if self.path == "/mcp" else 404)

    def do_POST(self):
        if self.path != "/mcp":
            return self.reply(404)
        if "Origin" in self.headers:
            return self.reply(403)
        if self.headers.get_content_type() != "application/json":
            return self.reply(415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 16384:
                return self.reply(400)
            request = json.loads(self.rfile.read(length))
        except (ValueError, RecursionError):
            return self.reply(400)
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return self.reply(400)

        method = request.get("method")
        if method == "notifications/initialized":
            return self.reply(202)
        request_id = request.get("id")
        if type(request_id) not in (str, int):
            return self.reply(400)
        response = {"jsonrpc": "2.0", "id": request_id}
        if method == "initialize":
            response["result"] = {
                "protocolVersion": VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sqlite-crm-demo", "version": "1.0"},
            }
        elif method == "tools/list":
            response["result"] = {"tools": TOOLS}
        elif method == "tools/call":
            params = request.get("params")
            name = params.get("name") if isinstance(params, dict) else None
            args = params.get("arguments", {}) if isinstance(params, dict) else None
            if not isinstance(args, dict):
                response["error"] = {"code": -32602, "message": "arguments must be an object"}
            elif name == "list_customers":
                page = args.get("page", 1)
                region = args.get("region", "")
                if type(page) is not int or page < 1 or not isinstance(region, str) or set(args) - {"page", "region"}:
                    response["error"] = {"code": -32602, "message": "Expected optional integer page >= 1 and string region"}
                else:
                    data = query_customers(page=page, region=region)
                    response["result"] = {
                        "structuredContent": data,
                        "content": [{"type": "text", "text": json.dumps(data)}],
                    }
            elif name == "get_order":
                order_id = args.get("order_id", 1)
                if type(order_id) is not int or order_id < 1 or set(args) - {"order_id"}:
                    response["error"] = {"code": -32602, "message": "Expected optional integer order_id >= 1"}
                else:
                    data = query_order(order_id=order_id)
                    response["result"] = {
                        "structuredContent": data,
                        "content": [{"type": "text", "text": json.dumps(data)}],
                    }
            else:
                response["error"] = {"code": -32602, "message": "Unknown tool name"}
        else:
            response["error"] = {"code": -32601, "message": "Method not found"}
        # Clients advertise both formats. This demo selects the first one.
        sse = self.headers.get("Accept", "").lower().startswith("text/event-stream")
        self.reply(200, response, sse)


if __name__ == "__main__":
    port = int(os.environ.get("MCP_DEMO_PORT", "9000"))
    with HTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"SQLite MCP demo listening on http://127.0.0.1:{port}/mcp (2,000 customers, 500 orders)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("SQLite MCP demo stopped.")
