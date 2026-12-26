"""W6 benign loopback baseline. All measured requests run in external processes."""
import argparse
import http.client
import json
import math
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext

sys.dont_write_bytecode = True
from target_api import HOST, Origin

ROOT = Path(__file__).resolve().parents[2]
ENV = {k: v for k, v in os.environ.items()
       if not k.lower().endswith("_proxy") and k not in ("NODE_OPTIONS", "NODE_USE_ENV_PROXY")}
MODES = {"Unprotected": None, "Challenge-Only (PoW)": "challenge", "Trailglass Enforce": "enforce"}
DASHBOARD = '{"query":"{ dashboard { openOrders } }"}'
SPA = ["/api/v2/health", "/api/v2/profile", "/api/v2/orders?page=1&limit=5",
       "/graphql", "/api/v2/customers?page=1&limit=5", "/api/v2/profile"]
CI = [f"/api/v2/orders?page={i}&limit=10" for i in range(1, 7)]

PYTHON = """
import urllib.request, urllib.error, sys, time, json, gzip
url, headers, body = sys.argv[1:]
request = urllib.request.Request(url, body.encode() or None, json.loads(headers))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
start = time.perf_counter()
try:
    response = opener.open(request, timeout=3)
except urllib.error.HTTPError as e:
    response = e
with response:
    data = response.read()
    elapsed = time.perf_counter() - start
    if response.headers.get('Content-Encoding') == 'gzip':
        data = gzip.decompress(data)
    print(response.status, elapsed)
    print(data.decode())
"""
NODE = """
const [url, headers, body] = process.argv.slice(1);
const start = performance.now();
const req = require('node:http').request(url, {
  method: body ? 'POST' : 'GET', headers: JSON.parse(headers), agent: false
}, res => {
  const chunks = [];
  res.on('data', chunk => chunks.push(chunk));
  res.on('end', () => {
    console.log(res.statusCode, (performance.now()-start)/1000);
    const buffer = Buffer.concat(chunks);
    console.log((res.headers['content-encoding'] === 'gzip'
      ? require('node:zlib').gunzipSync(buffer) : buffer).toString());
  });
});
req.setTimeout(3000, () => req.destroy(new Error('timeout')));
req.end(body);
"""


def execute(args, timeout=6):
    return subprocess.run(args, cwd=ROOT, env=ENV, timeout=timeout, check=True,
                          capture_output=True, text=True).stdout.strip()


def control(port, reset=False):
    conn = http.client.HTTPConnection(HOST, port, timeout=4)
    try:
        conn.request("POST" if reset else "GET", "/__lab_reset" if reset else "/__lab_metrics")
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("origin metrics unavailable")
        return json.load(response)
    finally:
        conn.close()


@contextmanager
def shield(binary, origin, mode):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    args = [binary, "shield", "--listen", f"{HOST}:{port}", "--upstream",
            f"http://{HOST}:{origin}", "--mode", mode, "--trusted-proxies", "127.0.0.1/32",
            "--session-header", "X-Lab-Session",
            "--workload-header", "X-Lab-Workload"]
    if mode == "enforce":
        args.append("--enable-simulated-writes")
    proc = subprocess.Popen(args, cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    break
            except ConnectionRefusedError:
                time.sleep(0.02)
        else:
            raise RuntimeError(f"{mode} shield failed to start")
        yield port
        if proc.poll() is not None:
            raise RuntimeError("shield exited during measurement")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
                raise


def sample(port, client, path):
    tool = "python3" if client == "ci" else client.removeprefix("native-")
    url = f"http://{HOST}:{port}{path}"
    body = DASHBOARD if path == "/graphql" else ""
    headers = {"X-Lab-Session": client, "Accept-Encoding": "gzip", "Accept": "application/json"}
    if client == "ci":
        headers["X-Lab-Workload"] = "authorized_batch"
    elif not client.startswith("native-"):
        headers["User-Agent"] = "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    if body:
        headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    if tool == "curl":
        args = ["curl", "-q", "--noproxy", "*", "--compressed", "-sS", "--max-time", "3"]
        for key, value in headers.items():
            args.extend(["-H", f"{key}: {value}"])
        if body:
            args.extend(["--data", body])
        output = execute(args + ["-w", "\\n%{http_code} %{time_total}", url])
        data, meta = output.rsplit("\n", 1)
    else:
        args = ["node", "-e", NODE] if tool == "node" else ["python3", "-I", "-c", PYTHON]
        meta, _, data = execute(args + [url, json.dumps(headers), body]).partition("\n")
    status, seconds = meta.split()
    ok = False
    if status == "200":
        payload = json.loads(data)
        endpoint = path.split("?")[0].split("/")[-1]
        if endpoint in ("orders", "customers"):
            ok = len(payload.get(endpoint, [])) == (10 if client == "ci" else 5)
        elif endpoint == "graphql":
            ok = payload.get("data") == {"dashboard": {"openOrders": 7}}
        elif endpoint == "health":
            ok = payload.get("status") == "ok"
        else:
            ok = payload.get("role") == "analyst"
    return dict(client=client, tool=tool, path=path, status=int(status), ok=ok,
                ms=float(seconds) * 1000)


def benchmark(binary, origin):
    results = {}
    for name, mode in MODES.items():
        control(origin, reset=True)
        with shield(binary, origin, mode) if mode else nullcontext(origin) as port:
            def visit(client):
                return [sample(port, client, path) for path in (CI if client == "ci" else SPA)]

            # Keep the same loopback network and D09 window for both groups.
            clients = ["curl", "python3", "node", "ci", "native-curl", "native-python3", "native-node"]
            with ThreadPoolExecutor(max_workers=4) as pool:
                rows = [row for group in pool.map(visit, clients)
                        for row in group]
            metrics = control(origin)
        times = sorted(row["ms"] for row in rows)
        results[name] = dict(**metrics, samples=rows, successes=sum(r["ok"] for r in rows),
                             median_ms=statistics.median(times),
                             p95_ms=times[math.ceil(len(times) * .95) - 1])
    return results


def report(results, version):
    print("# Trailglass · W6 benign traffic\n")
    print(f"Loopback HTTP only (127.0.0.1), synthetic data, binary version `{version}`. "
          "No external targets or adversarial workloads. Each mode shares one network across "
          "18 browser-header SPA requests, 6 trusted CI requests and 18 native requests "
          "(curl, Python urllib and Node http, with no User-Agent override).\n")
    print("| W6 metric | " + " | ".join(results) + " |")
    print("|---|---:|---:|---:|")
    for label, fmt in [
        ("Valid responses", lambda r: f"{r['successes']}/{len(r['samples'])}"),
        ("Success rate", lambda r: f"{100*r['successes']/len(r['samples']):.1f}%"),
        ("Browser SPA valid", lambda r: sum(s["ok"] for s in r["samples"] if s["client"] in ("curl", "python3", "node"))),
        ("Native developer NAT valid", lambda r: sum(s["ok"] for s in r["samples"] if s["client"].startswith("native-"))),
        ("HTTP 429 responses", lambda r: sum(s["status"] == 429 for s in r["samples"])),
        ("HTTP 403 responses", lambda r: sum(s["status"] == 403 for s in r["samples"])),
        ("Origin hits", lambda r: r["origin_hits"]),
        ("Customer records served", lambda r: r["records_delivered_by_origin"]),
        ("Median (ms)", lambda r: f"{r['median_ms']:.3f}"),
        ("p95 (ms)", lambda r: f"{r['p95_ms']:.3f}"),
    ]:
        print(f"| {label} | " + " | ".join(str(fmt(r)) for r in results.values()) + " |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve() if args.binary else ROOT / "build/trailglass"
    if not args.binary and not binary.exists():
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as scratch:
            binary = Path(scratch).resolve() / "trailglass"
            subprocess.run(["go", "build", "-mod=readonly", "-o", binary, "./cmd/trailglass"],
                           cwd=ROOT, env=dict(ENV, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local"),
                           timeout=120, check=True)
            return run(binary, args.json_out)
    return run(binary, args.json_out)


def run(binary, json_out):
    version = json.loads(execute([binary, "version"]))["version"]
    with Origin() as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            results = benchmark(binary, server.server_port)
        finally:
            server.shutdown()
            worker.join()
    report(results, version)
    if json_out:
        json_out.write_text(json.dumps(dict(version=version, modes=results), indent=2) + "\n")
    return int(any(r["successes"] != 42 or r["origin_hits"] != 42 or
                   r["records_delivered_by_origin"] != 30 for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
