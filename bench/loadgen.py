"""QuicRelease load / attack harness (dev tool, not shipped).

Targets the LOCAL QuicRelease daemon only (127.0.0.1). Never point this at a
public host: the point is to measure our own daemon, not Cloudflare.

Modes:
  flood       -- HTTP/1.1 keep-alive request flood against a site
  connchurn   -- connection open/close churn (accept-path stress)
  slowloris   -- slow header trickle (header_read_timeout check)
  bigheader   -- oversized / many headers
  bigbody     -- large request bodies (proxy + static)
  rangebomb   -- many-range and malformed Range requests
  traversal   -- path traversal matrix against the static site
  injection   -- SQLi/XSS/CRLF/header-injection matrix (static + proxy)
  wsflood     -- many WebSocket connections held open against the proxy
  control     -- control API abuse (auth, huge JSON, bad names)

All modes print one JSON object with metrics on the last line.
"""

import argparse
import asyncio
import json
import random
import socket
import string
import subprocess
import time

RESULT = {}


def pct(values, p):
    if not values:
        return None
    values = sorted(values)
    k = max(0, min(len(values) - 1, int(round((p / 100.0) * (len(values) - 1)))))
    return values[k]


def sample_proc(pid, stop, samples):
    while not stop.is_set():
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; if($p){{Write-Output ('{{0}} {{1}}' -f $p.WorkingSet64, $p.CPU)}}"],
                capture_output=True, text=True, errors="replace", timeout=20,
            ).stdout.split()
            if len(out) == 2:
                samples.append((time.time(), int(out[0]), float(out[1])))
        except Exception:
            pass
        stop.wait(1.0)


def summarize_proc(samples):
    if len(samples) < 2:
        return {}
    mem = [s[1] for s in samples]
    t0, _, c0 = samples[0]
    t1, _, c1 = samples[-1]
    dur = max(t1 - t0, 0.001)
    return {
        "mem_max_mb": round(max(mem) / 1048576, 1),
        "mem_end_mb": round(mem[-1] / 1048576, 1),
        "cpu_cores_busy_avg": round((c1 - c0) / dur, 2),
    }


async def read_response(reader):
    """Read one HTTP/1.1 response. Returns (status, headers_dict, body_bytes)."""
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            hdrs[k.lower()] = v.strip()
    body = b""
    if "content-length" in hdrs:
        need = int(hdrs["content-length"])
        while len(body) < need:
            chunk = await reader.read(need - len(body))
            if not chunk:
                break
            body += chunk
    elif hdrs.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size_line = await reader.readuntil(b"\r\n")
            size = int(size_line.strip().split(b";")[0], 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                break
            body += await reader.readexactly(size)
            await reader.readexactly(2)
    return status, hdrs, body


def req_bytes(host, path, method="GET", headers=None, body=b""):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: keep-alive",
             f"Content-Length: {len(body)}" if body else "Content-Length: 0"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


async def flood(args, metrics):
    host, port = args.target
    lat, statuses, errors = [], {}, 0
    stop_at = time.time() + args.duration

    async def worker():
        nonlocal errors
        while time.time() < stop_at:
            try:
                reader, writer = await asyncio.open_connection(host, port)
                while time.time() < stop_at:
                    t0 = time.perf_counter()
                    writer.write(req_bytes(args.host, args.path))
                    await writer.drain()
                    status, _, _ = await asyncio.wait_for(read_response(reader), timeout=10)
                    lat.append(time.perf_counter() - t0)
                    statuses[status] = statuses.get(status, 0) + 1
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                errors += 1
                await asyncio.sleep(0.05)

    t0 = time.time()
    await asyncio.gather(*[worker() for _ in range(args.concurrency)])
    dur = time.time() - t0
    total = sum(statuses.values())
    metrics.update({
        "requests": total,
        "rps": round(total / dur, 1),
        "errors": errors,
        "statuses": {str(k): v for k, v in sorted(statuses.items())},
        "p50_ms": round(1000 * pct(lat, 50), 2) if lat else None,
        "p95_ms": round(1000 * pct(lat, 95), 2) if lat else None,
        "p99_ms": round(1000 * pct(lat, 99), 2) if lat else None,
    })


async def connchurn(args, metrics):
    host, port = args.target
    ok, err = 0, 0
    stop_at = time.time() + args.duration

    async def worker():
        nonlocal ok, err
        while time.time() < stop_at:
            try:
                reader, writer = await asyncio.open_connection(host, port)
                writer.write(req_bytes(args.host, args.path))
                await writer.drain()
                await asyncio.wait_for(read_response(reader), timeout=10)
                writer.close()
                ok += 1
            except Exception:
                err += 1

    t0 = time.time()
    await asyncio.gather(*[worker() for _ in range(args.concurrency)])
    metrics.update({"connections_ok": ok, "connections_err": err,
                    "conns_per_sec": round(ok / (time.time() - t0), 1)})


async def slowloris(args, metrics):
    host, port = args.target
    writers = []

    async def one():
        try:
            _, w = await asyncio.open_connection(host, port)
            w.write(f"GET / HTTP/1.1\r\nHost: {args.host}\r\nX-a: {random.random()}\r\n".encode())
            await w.drain()
            writers.append(w)
        except Exception:
            pass

    await asyncio.gather(*[one() for _ in range(args.concurrency)])
    opened = len(writers)
    still_open = 0
    deadline = time.time() + args.duration
    while time.time() < deadline:
        for w in list(writers):
            if w.is_closing() or w.transport is None or w.transport.is_closing():
                writers.remove(w)
                continue
            try:
                w.write(f"X-{random.randint(0, 9999)}: {random.random()}\r\n".encode())
                await w.drain()
            except Exception:
                writers.remove(w)
        still_open = max(still_open, len(writers))
        await asyncio.sleep(2)
    metrics.update({"opened": opened, "max_still_open": still_open,
                    "final_open": len(writers),
                    "note": "header_read_timeout=10s should close these"})
    for w in writers:
        try:
            w.close()
        except Exception:
            pass


async def raw_exchange(args, payload, read_timeout=10):
    host, port = args.target
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(payload)
    await writer.drain()
    try:
        status, hdrs, body = await asyncio.wait_for(read_response(reader), timeout=read_timeout)
        result = (status, hdrs, body)
    except Exception as e:
        result = ("ERR", {"error": type(e).__name__}, b"")
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return result


async def bigheader(args, metrics):
    cases = {
        "single_1mb_header": req_bytes(args.host, "/", headers={"X-Big": "a" * (1024 * 1024)}),
        "many_16kb_headers": req_bytes(args.host, "/", headers={f"X-H{i}": "b" * 16384 for i in range(100)}),
        "long_request_line": (b"GET /" + b"a" * (1024 * 1024) + b" HTTP/1.1\r\nHost: " + args.host.encode() + b"\r\n\r\n"),
    }
    results = {}
    for name, payload in cases.items():
        status, hdrs, body = await raw_exchange(args, payload, read_timeout=20)
        results[name] = {"status": status, "bytes": len(body)}
    metrics.update(results)


async def bigbody(args, metrics):
    host, port = args.target
    size = args.size_mb * 1024 * 1024
    chunk = b"x" * 65536
    results = {}
    for path, label, host_hdr in [("/upload", "proxy", args.proxy_host), ("/", "static", args.static_host)]:
        reader, writer = await asyncio.open_connection(host, port)
        head = (f"POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Length: {size}\r\n"
                f"Connection: close\r\n\r\n").encode()
        writer.write(head)
        t0 = time.time()
        sent = 0
        try:
            while sent < size:
                writer.write(chunk)
                await writer.drain()
                sent += len(chunk)
            await writer.drain()
            status, _, body = await asyncio.wait_for(read_response(reader), timeout=60)
            results[label] = {"sent_mb": args.size_mb, "status": status, "resp_bytes": len(body),
                              "secs": round(time.time() - t0, 2)}
        except Exception as e:
            results[label] = {"sent_mb": round(sent / 1048576, 1), "error": type(e).__name__,
                              "secs": round(time.time() - t0, 2)}
        writer.close()
    metrics.update(results)


async def rangebomb(args, metrics):
    statuses = {}
    cases = [
        "bytes=" + ",".join(f"0-{i}" for i in range(1000)),
        "bytes=-1",
        "bytes=99999999999-",
        "bytes=abc-def",
        "bytes=5-1",
        "bytes=0-0",
    ]
    for rng in cases:
        status, hdrs, body = await raw_exchange(args, req_bytes(args.host, "/big.bin", headers={"Range": rng}))
        statuses[rng[:24]] = {"status": status, "bytes": len(body),
                              "content_range": hdrs.get("content-range", "")}
    metrics.update({"cases": statuses})


TRAVERSALS = [
    "/../secret.txt", "/..%2fsecret.txt", "/%2e%2e/secret.txt", "/%2e%2e%5csecret.txt",
    "/a/../../secret.txt", "/a/%2e%2e/%2e%2e/secret.txt", "/%252e%252e/secret.txt",
    "/..\\secret.txt", "/....//secret.txt", "/%c0%ae%c0%ae/secret.txt",
    "/C:/Windows/win.ini", "/%5c..%5csecret.txt",
]


async def traversal(args, metrics):
    results = {}
    for p in TRAVERSALS:
        payload = req_bytes(args.host, p)
        try:
            status, hdrs, body = await raw_exchange(args, payload)
        except Exception as e:
            results[p] = {"error": type(e).__name__}
            continue
        leak = b"root:" in body or b"[extensions]" in body or b"secret" in body
        results[p] = {"status": status, "bytes": len(body), "leak_marker": leak}
    # control: the real file must still be reachable
    status, _, body = await raw_exchange(args, req_bytes(args.host, "/big.bin"))
    results["control_big.bin"] = {"status": status, "bytes": len(body)}
    metrics.update(results)


INJECTIONS = [
    "' OR '1'='1",
    "1; DROP TABLE sites;--",
    "<script>alert(1)</script>",
    "../../etc/passwd",
    "%0d%0aX-Injected: yes",
    "\r\nX-Injected: yes",
    "${jndi:ldap://127.0.0.1:1389/a}",
    "{{7*7}}",
    "$(id)",
    "`id`",
]


async def injection(args, metrics):
    results = {}
    for i, payload in enumerate(INJECTIONS):
        path = "/q?p=" + payload.replace(" ", "%20").replace("\r\n", "%0d%0a")
        for label, host in [("static", args.static_host), ("proxy", args.proxy_host)]:
            try:
                status, hdrs, body = await raw_exchange(args, req_bytes(host, path, headers={"X-User": payload.replace("\r", "").replace("\n", "")}))
            except Exception as e:
                results[f"{i}:{label}"] = {"payload": payload, "error": type(e).__name__}
                continue
            injected_header = any("x-injected" == k for k in hdrs)
            results[f"{i}:{label}"] = {
                "payload": payload,
                "status": status,
                "header_injection": injected_header,
                "body_has_payload": payload.encode() in body if payload.isascii() else None,
            }
    # proxy header trust: spoofed XFF must be replaced with peer
    status, _, body = await raw_exchange(args, req_bytes(args.proxy_host, "/trust", headers={"X-Forwarded-For": "1.2.3.4", "CF-Connecting-IP": "5.6.7.8"}))
    try:
        seen = json.loads(body.decode()).get("headers", {})
    except Exception:
        seen = {}
    results["header_trust"] = {
        "status": status,
        "xff_seen_by_upstream": seen.get("x-forwarded-for"),
        "forwarded_host": seen.get("x-forwarded-host"),
    }
    metrics.update(results)


async def wsflood(args, metrics):
    host, port = args.target
    opened, held, failed = 0, [], 0

    async def one():
        nonlocal opened, failed
        try:
            reader, writer = await asyncio.open_connection(host, port)
            key = "dGhlIHNhbXBsZSBub25jZQ=="
            writer.write((f"GET /ws HTTP/1.1\r\nHost: {args.host}\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
            if b"101" in head.split(b"\r\n")[0]:
                opened += 1
                held.append((reader, writer))
            else:
                failed += 1
        except Exception:
            failed += 1

    await asyncio.gather(*[one() for _ in range(args.concurrency)])
    await asyncio.sleep(args.duration)
    alive = sum(1 for r, w in held if not r.at_eof())
    metrics.update({"ws_opened": opened, "ws_failed": failed, "ws_alive_after_hold": alive, "hold_secs": args.duration})
    for _, w in held:
        try:
            w.close()
        except Exception:
            pass


async def control(args, metrics):
    import urllib.request
    import urllib.error
    token = open(args.token_file, encoding="utf-8").read().strip()
    base = f"http://{args.target[0]}:{args.target[1]}"

    def call(method, path, body=None, auth=True, headers=None):
        req = urllib.request.Request(base + path, method=method)
        if auth:
            req.add_header("Authorization", f"Bearer {token}")
        if body is not None:
            req.data = body if isinstance(body, bytes) else json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, r.read()[:200].decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read()[:200].decode(errors="replace")
        except Exception as e:
            return "ERR", type(e).__name__

    results = {
        "no_auth": call("GET", "/control/v1/status", auth=False)[0],
        "wrong_token": call("GET", "/control/v1/status", headers={"Authorization": "Bearer wrong"})[0],
        "ok": call("GET", "/control/v1/status")[0],
        "huge_json_1mb": call("PUT", "/control/v1/sites/bomb", body=b'{"host":"' + b"a" * (1024 * 1024) + b'","kind":"static"}')[0],
        "bad_json": call("PUT", "/control/v1/sites/x1", body=b"{not json")[0],
        "traversal_site_name": call("PUT", "/control/v1/sites/..%2f..%2fevil", body={"host": "e.example.com", "kind": "static"})[0],
        "unknown_site": call("GET", "/control/v1/sites/nosuch/releases")[0],
        "unknown_version": call("POST", "/control/v1/sites/p1test/activate", body={"version": "nosuch"})[0],
        "rollback_first": call("POST", "/control/v1/sites/p1test/rollback", body={})[0],
        "bad_kind": call("PUT", "/control/v1/sites/x2", body={"host": "x2.example.com", "kind": "evil"})[0],
        "host_conflict": call("PUT", "/control/v1/sites/x3", body={"host": "p1test.example.com", "kind": "static"})[0],
        "path_traversal_api": call("GET", "/control/v1/sites/..%2f..%2ftoken/releases")[0],
    }
    # cleanup any registered test sites
    for s in ["bomb", "x1", "x2"]:
        call("DELETE", f"/control/v1/sites/{s}")
    metrics.update(results)


MODES = {
    "flood": flood, "connchurn": connchurn, "slowloris": slowloris, "bigheader": bigheader,
    "bigbody": bigbody, "rangebomb": rangebomb, "traversal": traversal, "injection": injection,
    "wsflood": wsflood, "control": control,
}


async def amain(args):
    host, port_s = args.target.split(":")
    args.target = (host, int(port_s))
    metrics = {"mode": args.mode, "target": f"{host}:{port_s}", "host_header": args.host,
               "concurrency": args.concurrency, "duration": args.duration}
    pid = None
    if args.daemon_pid:
        pid = int(args.daemon_pid)
    stop, samples = None, []
    task = None
    if pid:
        import threading
        stop = threading.Event()
        task = threading.Thread(target=sample_proc, args=(pid, stop, samples), daemon=True)
        task.start()
    t0 = time.time()
    try:
        await MODES[args.mode](args, metrics)
    finally:
        metrics["wall_secs"] = round(time.time() - t0, 2)
        if stop is not None:
            stop.set()
            task.join(timeout=10)
            metrics.update(summarize_proc(samples))
    print(json.dumps(metrics, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=sorted(MODES))
    ap.add_argument("--target", default="127.0.0.1:12900")
    ap.add_argument("--host", default="loadtest.example.com", help="Host header for the static site")
    ap.add_argument("--static-host", default="loadtest.example.com")
    ap.add_argument("--proxy-host", default="loadecho.example.com")
    ap.add_argument("--path", default="/")
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--size-mb", type=int, default=64)
    ap.add_argument("--daemon-pid", default="")
    ap.add_argument("--token-file", default="")
    args = ap.parse_args()
    asyncio.run(amain(args))


if __name__ == "__main__":
    main()
