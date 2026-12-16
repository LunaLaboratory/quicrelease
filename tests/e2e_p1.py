"""QuicRelease P1 end-to-end verification harness (dev tool, not shipped).

Prerequisites: `cargo build` and `cargo build --example h3get` have been run.
Steps: init -> serve -> site add -> publish/activate (static, ETag 304) ->
rollback toggle -> control auth -> proxy echo -> WebSocket passthrough echo ->
HTTP/3 static via examples/h3get. Exits non-zero on first failure.
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "debug" / "quicrelease.exe"
H3GET = ROOT / "target" / "debug" / "examples" / "h3get.exe"


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label, flush=True)
    if not cond:
        raise AssertionError(label)


PORT_HTTP1 = 13900
PORT_CONTROL = 13901
PORT_H3 = 13903


def raw_http1(host_header, path, extra_headers=None, port=PORT_HTTP1):
    headers = {"Host": host_header, "Connection": "close"}
    if extra_headers:
        headers.update(extra_headers)
    lines = [f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()] + ["", ""]
    req = "\r\n".join(lines).encode()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(req)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split()[1])
    hdrs = {}
    for line in head.decode("iso-8859-1").split("\r\n")[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            hdrs[k.lower()] = v.strip()
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        out = b""
        rest = body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.strip() or b"0", 16)
            if size == 0:
                break
            out += rest[:size]
            rest = rest[size + 2:]
        body = out
    return status, hdrs, body


def ws_roundtrip():
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        "GET /chat HTTP/1.1\r\n"
        "Host: p1ws.example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    with socket.create_connection(("127.0.0.1", PORT_HTTP1), timeout=10) as s:
        s.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += s.recv(4096)
        head = resp.decode("iso-8859-1")
        check("101" in head.splitlines()[0], "ws handshake 101 via daemon proxy")
        check("sec-websocket-accept:" in head.lower(), "ws accept header present")
        payload = b"hello-ws"
        mask = os.urandom(4)
        frame = bytes([0x81, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        s.sendall(frame)

        def read_exact(n):
            data = b""
            while len(data) < n:
                chunk = s.recv(n - len(data))
                if not chunk:
                    raise ConnectionError("ws eof")
                data += chunk
            return data

        h = read_exact(2)
        length = h[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", read_exact(2))[0]
        body = read_exact(length)
        check(body == payload, f"ws echo payload roundtrip ({body!r})")


def main():
    check(BIN.exists(), f"daemon binary exists ({BIN})")
    check(H3GET.exists(), f"h3get example exists ({H3GET})")
    tmp = Path(tempfile.mkdtemp(prefix="qr-p1-e2e-"))
    localappdata = tmp / "localappdata"
    localappdata.mkdir(parents=True)
    env = dict(os.environ)
    env["LOCALAPPDATA"] = str(localappdata)
    procs = []

    def cli(*args, expect=0):
        r = subprocess.run([str(BIN), *args], capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=60)
        print(f"$ quicrelease {' '.join(args)} -> rc={r.returncode}")
        print((r.stdout + r.stderr).strip()[:600])
        check(r.returncode == expect, f"cli {' '.join(args)} rc={expect}")
        return r

    try:
        cli("init")
        cfg_file = localappdata / "quicrelease" / "quicrelease.toml"
        cfg_text = cfg_file.read_text(encoding="utf-8")
        cfg_text = (cfg_text.replace("127.0.0.1:12900", f"127.0.0.1:{PORT_HTTP1}")
                    .replace("127.0.0.1:12901", f"127.0.0.1:{PORT_CONTROL}")
                    .replace("127.0.0.1:12903", f"127.0.0.1:{PORT_H3}"))
        cfg_file.write_text(cfg_text, encoding="utf-8")
        token_file = localappdata / "quicrelease" / "control.token"
        check(cfg_file.exists() and token_file.exists(), "init created config+token")
        token = token_file.read_text().strip()

        log_path = tmp / "daemon.log"
        log_f = open(log_path, "wb")
        serve_env = dict(env)
        serve_env["RUST_LOG"] = "debug"
        serve = subprocess.Popen([str(BIN), "serve"], stdout=log_f, stderr=log_f, env=serve_env, cwd=str(ROOT))
        procs.append(serve)

        def control_get(path, with_token=True):
            req = urllib.request.Request(f"http://127.0.0.1:{PORT_CONTROL}{path}")
            if with_token:
                req.add_header("Authorization", f"Bearer {token}")
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()

        deadline = time.time() + 20
        health_ok = False
        while time.time() < deadline:
            try:
                code, _ = control_get("/healthz", with_token=False)
                health_ok = code == 200
                if health_ok:
                    break
            except Exception:
                pass
            time.sleep(0.3)
        check(health_ok, "control /healthz 200")

        code, body = control_get("/control/v1/status", with_token=False)
        check(code == 401, "control status without token -> 401")
        code, body = control_get("/control/v1/status")
        check(code == 200 and "p1test" not in body, "control status with token -> 200")

        cli("site", "add", "p1test", "--host", "p1test.example.com", "--kind", "static")
        www1 = tmp / "www1"; www2 = tmp / "www2"
        www1.mkdir(); www2.mkdir()
        (www1 / "index.html").write_text("<h1>P1 v1</h1>\n", encoding="utf-8")
        (www2 / "index.html").write_text("<h1>P1 v2</h1>\n", encoding="utf-8")

        cli("publish", "p1test", str(www1), "--version", "v1")
        cli("activate", "p1test", "v1")
        status, hdrs, body = raw_http1("p1test.example.com", "/")
        check(status == 200 and b"P1 v1" in body, "static v1 served")
        etag = hdrs.get("etag", "")
        check(etag.startswith('"'), f"etag present ({etag})")
        status, _, _ = raw_http1("p1test.example.com", "/", {"If-None-Match": etag})
        check(status == 304, "If-None-Match -> 304")

        cli("publish", "p1test", str(www2), "--version", "v2")
        cli("activate", "p1test", "v2")
        _, _, body = raw_http1("p1test.example.com", "/")
        check(b"P1 v2" in body, "static v2 after activate")

        cli("rollback", "p1test")
        _, _, body = raw_http1("p1test.example.com", "/")
        check(b"P1 v1" in body, "rollback -> v1")
        cli("rollback", "p1test")
        _, _, body = raw_http1("p1test.example.com", "/")
        check(b"P1 v2" in body, "second rollback toggles -> v2")

        echo = subprocess.Popen([sys.executable, str(ROOT / "tests" / "echo_upstream.py"), "18080"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(echo)
        time.sleep(1)
        cli("site", "add", "p1echo", "--host", "p1echo.example.com", "--kind", "proxy")
        cli("publish", "p1echo", "--proxy", "--upstream", "http://127.0.0.1:18080", "--version", "v1")
        cli("activate", "p1echo", "v1")
        status, _, body = raw_http1("p1echo.example.com", "/abc?x=1", {"X-Forwarded-For": "9.9.9.9"})
        payload = json.loads(body.decode())
        check(status == 200 and payload["upstream"] == "echo-upstream-18080", "proxy echo upstream reached")
        check(payload["headers"].get("x-forwarded-for") == "127.0.0.1", "proxy XFF stripped+reset to peer")
        check(payload["headers"].get("x-forwarded-host") == "p1echo.example.com", "proxy XFH set")
        # multiple Set-Cookie headers from the upstream must survive the proxy
        with socket.create_connection(("127.0.0.1", PORT_HTTP1), timeout=10) as s:
            s.sendall(b"GET /cookies HTTP/1.1\r\nHost: p1echo.example.com\r\nConnection: close\r\n\r\n")
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = s.recv(4096)
                if not chunk:
                    break
                raw += chunk
        n_cookie = raw.lower().count(b"set-cookie:")
        check(n_cookie == 2, f"proxy preserves multiple Set-Cookie headers (got {n_cookie})")

        ws_echo = subprocess.Popen([sys.executable, str(ROOT / "tests" / "ws_echo_upstream.py"), "18081"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(ws_echo)
        time.sleep(1)
        cli("site", "add", "p1ws", "--host", "p1ws.example.com", "--kind", "proxy")
        cli("publish", "p1ws", "--proxy", "--upstream", "http://127.0.0.1:18081", "--version", "v1")
        cli("activate", "p1ws", "v1")
        ws_roundtrip()

        r = subprocess.run([str(H3GET), f"127.0.0.1:{PORT_H3}", f"p1test.example.com:{PORT_H3}", "/"],
                           capture_output=True, text=True, timeout=30)
        check(r.returncode == 0 and "P1 v2" in r.stdout, "http3 static serves current version (v2 after toggle)")

        print("E2E P1 ALL PASS")
        return 0
    except Exception as e:
        print(f"E2E FAILED: {e}")
        try:
            print("--- daemon log tail ---")
            print((tmp / "daemon.log").read_text(errors="replace")[-3000:])
        except Exception:
            pass
        return 1
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
