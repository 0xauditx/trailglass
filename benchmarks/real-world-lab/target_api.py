"""Synthetic HTTP origin for the Trailglass loopback lab."""
import gzip
import io
import json
import threading
import zlib
from socketserver import TCPServer
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
DASHBOARD_QUERY = "{ dashboard { openOrders } }"
SCHEDULED = "/api/v1/scheduled-export"


class Origin(ThreadingHTTPServer):
    daemon_threads = False

    def server_bind(self):
        # HTTPServer normally performs a reverse DNS lookup here.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def __init__(self):
        self.lock = threading.Lock()
        self.hits = self.records = 0
        super().__init__((HOST, 0), Handler)


class Handler(BaseHTTPRequestHandler):
    timeout = 4

    def log_message(self, *args):
        pass  # Keep the benchmark report free of access logs.

    def reply(self, obj, status=200, *, customers=None, control=False, compress=False):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if customers is not None or compress:
            accepts = [v.strip().lower() for v in self.headers.get("Accept-Encoding", "").split(",")]
            self.send_header("Vary", "Accept-Encoding")
            if "br" in accepts:
                self.send_header("Content-Encoding", "br")  # Header simulation only.
            elif "gzip" in accepts:
                body = gzip.compress(body, mtime=0)
                self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if not control:
            self.server.records += customers or 0

    def export(self, csv):
        # Close-delimited HTTP/1.0 stream, with no Content-Length or page hints.
        self.send_response(200)
        self.send_header("Content-Type", "text/csv" if csv else "application/x-ndjson")
        self.end_headers()
        if csv:
            self.wfile.write(b"id,name\n")
        for i in range(1, 4):
            row = f"{i},demo{i}" if csv else json.dumps({"id": i, "name": f"demo{i}"})
            self.wfile.write((row + "\n").encode())
            self.server.records += 1

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 8192:
            raise ValueError
        data = self.rfile.read(length)
        if self.headers.get("Content-Encoding") == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = stream.read(8193)
            if len(data) > 8192:
                raise ValueError
        return json.loads(data)

    def do_GET(self):
        self.route(False)

    def do_POST(self):
        self.route(True)

    def route(self, post):
        url = urlsplit(self.path)
        server = self.server
        if (post, url.path) in ((False, "/__lab_metrics"), (True, "/__lab_reset")):
            with server.lock:
                if post:
                    server.hits = server.records = 0
                metrics = dict(origin_hits=server.hits, records_delivered_by_origin=server.records)
            return self.reply(metrics, control=True)

        compressed = self.headers.get("Content-Encoding") == "gzip"
        if post and url.path in ("/graphql", "/mcp"):
            try:
                query = self.read_json()
            except (ValueError, gzip.BadGzipFile, EOFError, zlib.error):
                query = None
        # Serialize accounting through the final write so metrics cannot race it.
        with server.lock:
            server.hits += 1
            if url.path == "/graphql":
                if not post:
                    query = {"query": parse_qs(url.query).get("query", [None])[0]}
                if query == {"query": DASHBOARD_QUERY}:
                    return self.reply({"data": {"dashboard": {"openOrders": 7}}}, compress=post and compressed)
                return self.reply({"errors": [{"message": "Unsupported operation"}]}, 400)
            if post and url.path == "/mcp":
                if compressed and query == {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}:
                    return self.reply({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}, compress=True)
                calls = {2: "read_catalog", 3: "read_structured", 4: "read_text"}
                for request_id, name in calls.items():
                    if not compressed or query != {"jsonrpc": "2.0", "id": request_id,
                                                   "method": "tools/call", "params": {"name": name}}:
                        continue
                    rows = [{"id": i, "email": f"demo{i}@example.invalid"} for i in range(1, 4)]
                    result = {"items": rows}
                    if request_id != 2:
                        if self.headers.get("Mcp-Protocol-Version") != "2025-06-18":
                            return self.reply({"error": "Missing protocol version"}, 400)
                        payload = {"value": rows}
                        text = json.dumps(payload, separators=(",", ":"))
                        result = {"content": [{"type": "text", "text": text}]}
                        if name == "read_structured":
                            result["structuredContent"] = payload
                    envelope = {"jsonrpc": "2.0", "id": request_id, "result": result}
                    frame = json.dumps(envelope, separators=(",", ":"))
                    sse = f"event: message\ndata: {frame}\n\ndata: [DONE]\n\n".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Content-Encoding", "gzip")
                    gz = gzip.compress(sse, mtime=0)
                    self.send_header("Content-Length", str(len(gz)))
                    self.end_headers()
                    self.wfile.write(gz)
                    self.server.records += len(rows)
                    return
                return self.reply({"error": "Unsupported operation"}, 400)
            if not post:
                if url.path in ("/api/v1/export.csv", "/api/v1/stream.ndjson", SCHEDULED):
                    return self.export(csv=url.path.endswith(".csv"))
                if url.path == "/api/v2/health":
                    return self.reply({"status": "ok"})
                if url.path == "/api/v2/profile":
                    return self.reply({"name": "Demo", "role": "analyst"})
                if url.path in ("/api/v2/customers", "/api/v2/orders"):
                    params = parse_qs(url.query, keep_blank_values=True)
                    try:
                        page = int(params.get("page", ["1"])[0])
                        limit = int(params.get("limit", ["10"])[0])
                        if not (1 <= page <= 100000 and 1 <= limit <= 100):
                            raise ValueError
                    except ValueError:
                        return self.reply({"error": "Invalid pagination"}, 400)
                    ids = range((page - 1) * limit + 1, page * limit + 1)
                    if url.path.endswith("/orders"):
                        return self.reply({"orders": [{"id": i, "status": "paid"} for i in ids]})
                    rows = [dict(id=i, email=f"demo{i}@example.invalid",
                                 phone=f"+1-202-555-01{i % 100:02}", balance=i % 97)
                            for i in ids]
                    return self.reply({"customers": rows}, customers=limit)
            self.reply({"error": "Not Found"}, 404)


if __name__ == "__main__":
    with Origin() as server:
        print(f"http://{HOST}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
