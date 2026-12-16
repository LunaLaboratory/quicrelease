"""Tiny echo upstream for QuicRelease P0 proxy/header verification.

Usage: python tests/echo_upstream.py [port]
Responds to any method with a JSON body describing method, path and headers.
Binds only to 127.0.0.1. Not part of the shipped binary.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        payload = {
            "method": self.command,
            "path": self.path,
            "headers": {k: v for k, v in self.headers.items()},
            "body_len": len(body),
            "body_text": body.decode("utf-8", errors="replace"),
            "upstream": "echo-upstream-18080",
        }
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        # two Set-Cookie headers: a proxy must NOT collapse them into one
        self.send_header("Set-Cookie", "echo_a=1; Path=/")
        self.send_header("Set-Cookie", "echo_b=2; Path=/")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_HEAD = _handle

    def log_message(self, fmt, *args):
        sys.stderr.write("echo-upstream: " + (fmt % args) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"echo upstream listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()
