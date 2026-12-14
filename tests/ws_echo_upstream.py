"""Minimal RFC6455 WebSocket echo upstream for QuicRelease P1 verification.

Usage: python tests/ws_echo_upstream.py [port]
Binds only to 127.0.0.1. Handles one connection at a time. Not shipped code.
"""
import base64
import hashlib
import socket
import struct
import sys

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("eof")
        data += chunk
    return data


def read_frame(conn):
    head = read_exact(conn, 2)
    fin = head[0] & 0x80
    opcode = head[0] & 0x0F
    masked = head[1] & 0x80
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", read_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", read_exact(conn, 8))[0]
    mask = read_exact(conn, 4) if masked else None
    payload = read_exact(conn, length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload


def send_frame(conn, opcode, payload):
    header = bytes([0x80 | opcode])
    ln = len(payload)
    if ln < 126:
        header += bytes([ln])
    elif ln < 65536:
        header += bytes([126]) + struct.pack(">H", ln)
    else:
        header += bytes([127]) + struct.pack(">Q", ln)
    conn.sendall(header + payload)


def handle(conn):
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk:
            return
        req += chunk
    headers = {}
    for line in req.decode("iso-8859-1").split("\r\n")[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            headers[k.lower()] = v.strip()
    key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    )
    conn.sendall(resp.encode())
    while True:
        _fin, opcode, payload = read_frame(conn)
        if opcode == 8:
            send_frame(conn, 8, payload)
            return
        if opcode == 9:
            send_frame(conn, 10, payload)
            continue
        send_frame(conn, 1, payload)


def serve_conn(conn):
    try:
        handle(conn)
    except Exception as e:  # noqa: BLE001
        print(f"ws echo handler ended: {e}", file=sys.stderr, flush=True)
    finally:
        conn.close()


def main():
    import threading

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18081
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(128)
    print(f"ws echo upstream listening on 127.0.0.1:{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve_conn, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
