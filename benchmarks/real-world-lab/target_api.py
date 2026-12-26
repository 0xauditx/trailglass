"""Synthetic HTTP origin for the Trailglass loopback lab."""
import gzip
import json
import threading
from socketserver import TCPServer
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"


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

    def reply(self, obj, status=200, *, customers=None, control=False):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if customers is not None:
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

        if post and url.path == "/graphql":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError
                query = json.loads(self.rfile.read(length))
            except ValueError:
                query = None
        # Serialize accounting through the final write so metrics cannot race it.
        with server.lock:
            server.hits += 1
            if post and url.path == "/graphql":
                if query == {"query": "{ dashboard { openOrders } }"}:
                    return self.reply({"data": {"dashboard": {"openOrders": 7}}})
                return self.reply({"errors": [{"message": "Unsupported operation"}]}, 400)
            if not post:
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
