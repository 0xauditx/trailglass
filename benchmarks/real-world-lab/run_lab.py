"""Run the W6 baseline or enterprise checks with external loopback clients."""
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
from urllib.parse import urlencode

sys.dont_write_bytecode = True
from target_api import DASHBOARD_QUERY, HOST, SCHEDULED, Origin

ROOT = Path(__file__).resolve().parents[2]
ENV = {k: v for k, v in os.environ.items()
       if not k.lower().endswith("_proxy") and k not in ("NODE_OPTIONS", "NODE_USE_ENV_PROXY")}
MODES = {"Unprotected": None, "Challenge-Only (PoW)": "challenge", "Trailglass Enforce": "enforce"}
DASHBOARD = json.dumps({"query": DASHBOARD_QUERY}, separators=(",", ":"))
SPA = ["/api/v2/health", "/api/v2/profile", "/api/v2/orders?page=1&limit=5",
       "/graphql", "/api/v2/customers?page=1&limit=5", "/api/v2/profile"]
CI = [f"/api/v2/orders?page={i}&limit=10" for i in range(1, 7)]

PYTHON = """
import urllib.request, urllib.error, sys, time, json, gzip
url, headers, body = sys.argv[1:]
headers = json.loads(headers)
compressed = headers.get('Content-Encoding') == 'gzip'
request = urllib.request.Request(url, gzip.compress(body.encode()) if compressed else body.encode() or None, headers)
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
    if compressed and response.status == 200 and response.headers.get('Content-Encoding') != 'gzip':
        raise ValueError('expected gzip response')
    if response.headers.get('Content-Encoding') == 'gzip':
        data = gzip.decompress(data)
    print(response.status, elapsed)
    print(data.decode())
"""
NODE = """
const [url, rawHeaders, body] = process.argv.slice(1);
const headers = JSON.parse(rawHeaders);
const compressed = headers['Content-Encoding'] === 'gzip';
const payload = compressed ? require('node:zlib').gzipSync(body) : body;
if (compressed) headers['Content-Length'] = payload.length;
const start = performance.now();
const req = require('node:http').request(url, {
  method: body ? 'POST' : 'GET', headers, agent: false
}, res => {
  const chunks = [];
  res.on('data', chunk => chunks.push(chunk));
  res.on('end', () => {
    if (compressed && res.statusCode === 200 && res.headers['content-encoding'] !== 'gzip')
      throw new Error('expected gzip response');
    console.log(res.statusCode, (performance.now()-start)/1000);
    const buffer = Buffer.concat(chunks);
    console.log((res.headers['content-encoding'] === 'gzip'
      ? require('node:zlib').gunzipSync(buffer) : buffer).toString());
  });
});
req.setTimeout(3000, () => req.destroy(new Error('timeout')));
req.end(payload);
"""


def execute(args, timeout=6):
    return subprocess.run(args, cwd=ROOT, env=ENV, timeout=timeout, check=True,
                          capture_output=True, text=True).stdout.removesuffix("\n")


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
def shield(binary, origin, mode, *, rules=None):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        metrics_port = None
        if rules:
            with socket.socket() as metrics:
                metrics.bind((HOST, 0))
                metrics_port = metrics.getsockname()[1]
    args = [binary, "shield", "--listen", f"{HOST}:{port}", "--upstream",
            f"http://{HOST}:{origin}", "--mode", mode, "--trusted-proxies", "127.0.0.1/32",
            "--workload-header", "X-Lab-Workload"]
    if mode == "enforce":
        args.append("--enable-simulated-writes")
    if rules:
        args.extend(["--credential-headers", "default", "--rules-dir", rules,
                     "--metrics-listen", f"{HOST}:{metrics_port}"])
    else:
        args.extend(["--session-header", "X-Lab-Session"])
    proc = subprocess.Popen(args, cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        for listener in (port, metrics_port) if rules else (port,):
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, listener), timeout=0.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.02)
            else:
                raise RuntimeError(f"{mode} shield failed to start")
        yield port, metrics_port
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


def request(port, tool, path, headers, body=""):
    url = f"http://{HOST}:{port}{path}"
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
    return int(status), float(seconds) * 1000, data


def sample(port, client, path):
    tool = "python3" if client == "ci" else client.removeprefix("native-")
    body = DASHBOARD if path == "/graphql" else ""
    headers = {"X-Lab-Session": client, "Accept-Encoding": "gzip", "Accept": "application/json"}
    if client == "ci":
        headers["X-Lab-Workload"] = "authorized_batch"
    elif not client.startswith("native-"):
        headers["User-Agent"] = "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    if body:
        headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    status, ms, data = request(port, tool, path, headers, body)
    ok = False
    if status == 200:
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
    return dict(client=client, tool=tool, path=path, status=status, ok=ok, ms=ms)


def benchmark(binary, origin):
    results = {}
    for name, mode in MODES.items():
        control(origin, reset=True)
        with shield(binary, origin, mode) if mode else nullcontext((origin, None)) as (port, _):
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


def enterprise_metrics(port):
    status, _, data = request(port, "curl", "/metrics", {})
    if status != 200:
        raise RuntimeError("shield metrics unavailable")
    values = dict(line.split() for line in data.splitlines() if line and not line.startswith("#"))
    prefix = "trailglass_live_"
    counters = {name: int(values[f"{prefix}{name}_total"]) for name in
                ("d10_records_inspected", "d10_exfil_blocks", "exemption_hits", "degraded")}
    for detector in ("D10", "D11"):
        counters[detector] = int(values.get(f'{prefix}detector_hits_total{{detector="{detector}"}}', 0))
    return counters


def enterprise(binary, origin):
    # Use small, fixed synthetic fixtures and lower only the lab thresholds.
    pack = json.loads((ROOT / "rules/behaviors.json").read_text())
    pack["d10_exfil_budget"].update(challenge_records=5, block_records=6, graphql_max_aliases=1)
    pack["d11_mcp_guard"]["max_batch_size"] = 1
    pack["exemptions"] = [dict(id="scheduled", methods=["GET"], paths=[SCHEDULED],
                               workload_classes=["scheduled_job"], detectors=["D10"],
                               reason="Synthetic scheduled report")]
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "behaviors.json").write_text(json.dumps(pack))
        with shield(binary, origin, "enforce", rules=directory) as (port, metrics):
            return verify_enterprise(port, metrics, origin)


def verify_enterprise(port, metrics, origin):
    results = []
    previous = enterprise_metrics(metrics)

    def verify(name, tool, key, steps, expected_body, *, records=0, detector="", scheduled=False):
        nonlocal previous
        control(origin, reset=True)
        headers = {"X-API-Key": key, "Accept-Encoding": "gzip"}
        if scheduled:
            headers["X-Lab-Workload"] = "scheduled_job"
        samples = []
        for path, body, expected in steps:
            if body:
                headers.update({"Content-Type": "application/json", "Content-Encoding": "gzip"})
            if path == "/mcp":
                headers.update({"Mcp-Protocol-Version": "2025-06-18", "Accept": "application/json, text/event-stream"})
            status, ms, data = request(port, tool, path, headers, body)
            ok = status == expected and (status != 200 or data == expected_body)
            samples.append(dict(status=status, expected=expected, ok=ok, ms=ms))
        observed = control(origin)
        current = enterprise_metrics(metrics)
        delta = {k: value - previous[k] for k, value in current.items()}
        previous = current
        allowed = sum(s["expected"] == 200 for s in samples)
        ok = (all(s["ok"] for s in samples) and observed["origin_hits"] == allowed
              and observed["records_delivered_by_origin"] == records == delta["d10_records_inspected"]
              and delta["exemption_hits"] == (allowed if scheduled else 0)
              and delta["degraded"] == 0 and (not detector or delta[detector] > 0))
        results.append(dict(name=name, tool=tool, samples=samples, ok=ok, **observed, **delta))

    # Identical client, network, URL and headers except for X-API-Key. No session.
    customers = "/api/v2/customers?limit=2"
    customer_body = ('{"customers":[{"id":1,"email":"demo1@example.invalid","phone":"+1-202-555-0101","balance":1},'
                     '{"id":2,"email":"demo2@example.invalid","phone":"+1-202-555-0102","balance":2}]}')
    verify("Shared NAT · key-drain", "curl", "key-drain",
           [(customers, "", code) for code in (200, 200, 200, 403)], customer_body,
           records=6, detector="d10_exfil_blocks")
    verify("Shared NAT · key-clean", "curl", "key-clean",
           [(customers, "", 200)] * 2, customer_body, records=4)

    dashboard = '{"data":{"dashboard":{"openOrders":7}}}'
    aliases = "{ a:dashboard { openOrders } b:dashboard { openOrders } c:dashboard { openOrders } }"
    verify("gzip POST GraphQL · normal / aliases", "python3", "gql-post",
           [("/graphql", DASHBOARD, 200), ("/graphql", json.dumps({"query": aliases}), 403)],
           dashboard, detector="D10")
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    batch = [dict(rpc, id=i) for i in range(1, 4)]
    verify("gzip POST MCP · normal / batch", "node", "mcp-post",
           [("/mcp", json.dumps(rpc), 200), ("/mcp", json.dumps(batch), 403)],
           '{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}', detector="D11")
    sse_call = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_catalog"}})
    sse_body = ("event: message\n"
                'data: {"jsonrpc":"2.0","id":2,"result":{"items":['
                '{"id":1,"email":"demo1@example.invalid"},'
                '{"id":2,"email":"demo2@example.invalid"},'
                '{"id":3,"email":"demo3@example.invalid"}]}}\n\n'
                "data: [DONE]\n\n")
    verify("Streamable HTTP MCP SSE", "python3", "mcp-sse",
           [("/mcp", sse_call, 200), ("/mcp", sse_call, 200), ("/mcp", sse_call, 403)],
           sse_body, records=6, detector="d10_exfil_blocks")
    # Each export delivers three rows. The structured result also carries
    # the 2025-06 compatibility mirror and must still need two deliveries.
    payload = {"value": [{"id": i, "email": f"demo{i}@example.invalid"} for i in range(1, 4)]}
    for request_id, name in [(3, "read_structured"), (4, "read_text")]:
        call = json.dumps(dict(rpc, id=request_id, method="tools/call", params={"name": name}))
        result = {"content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}]}
        if name == "read_structured":
            result["structuredContent"] = payload
        frame = json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}, separators=(",", ":"))
        verify(f"MCP 2025-06 SSE · {name}", "python3", name,
               [("/mcp", call, code) for code in (200, 200, 403)],
               f"event: message\ndata: {frame}\n\ndata: [DONE]\n\n", records=6, detector="d10_exfil_blocks")
    verify("GET GraphQL · normal / aliases", "curl", "gql-get",
           [("/graphql?" + urlencode({"query": query}), "", code)
            for query, code in [(DASHBOARD_QUERY, 200), (aliases, 403)]], dashboard, detector="D10")

    csv = "id,name\n1,demo1\n2,demo2\n3,demo3\n"
    ndjson = ''.join(f'{{"id": {i}, "name": "demo{i}"}}\n' for i in range(1, 4))
    for label, key, path, body, scheduled in [
        ("CSV stream", "csv", "/api/v1/export.csv", csv, False),
        ("NDJSON stream", "ndjson", "/api/v1/stream.ndjson", ndjson, False),
        ("Scheduled export · exempt", "job", SCHEDULED, ndjson, True),
        ("Scheduled export · ordinary", "job", SCHEDULED, ndjson, False),
    ]:
        verify(label, "curl", key, [(path, "", code) for code in (200, 200, 200 if scheduled else 403)],
               body, records=9 if scheduled else 6, scheduled=scheduled,
               detector="" if scheduled else "d10_exfil_blocks")
    return results


def enterprise_report(results, version):
    print("# Trailglass · Enterprise verification\n")
    print(f"Enforce on {HOST} · binary `{version}` · D10 budget 6 records · synthetic data only.\n")
    print("| Check | Client | HTTP sequence | Origin hits | D10 rows | Exemptions | Result |")
    print("|---|---|---|---:|---:|---:|---|")
    for row in results:
        codes = " → ".join(str(s["status"]) for s in row["samples"])
        print(f"| {row['name']} | {row['tool']} | {codes} | {row['origin_hits']} | "
              f"{row['d10_records_inspected']} | {row['exemption_hits']} | {'PASS' if row['ok'] else 'FAIL'} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--enterprise", action="store_true", help="run enterprise verification instead of W6")
    args = parser.parse_args()
    binary = args.binary.resolve() if args.binary else ROOT / "build/trailglass"
    if not args.binary and not binary.exists():
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as scratch:
            binary = Path(scratch).resolve() / "trailglass"
            subprocess.run(["go", "build", "-mod=readonly", "-o", binary, "./cmd/trailglass"],
                           cwd=ROOT, env=dict(ENV, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local"),
                           timeout=120, check=True)
            return run(binary, args.json_out, args.enterprise)
    return run(binary, args.json_out, args.enterprise)


def run(binary, json_out, enterprise_mode=False):
    version = json.loads(execute([binary, "version"]))["version"]
    with Origin() as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            suite = enterprise if enterprise_mode else benchmark
            results = suite(binary, server.server_port)
        finally:
            server.shutdown()
            worker.join()
    if enterprise_mode:
        enterprise_report(results, version)
        if json_out:
            json_out.write_text(json.dumps(dict(version=version, checks=results), indent=2) + "\n")
        return int(not all(row["ok"] for row in results))
    report(results, version)
    if json_out:
        json_out.write_text(json.dumps(dict(version=version, modes=results), indent=2) + "\n")
    return int(any(r["successes"] != 42 or r["origin_hits"] != 42 or
                   r["records_delivered_by_origin"] != 30 for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
