# Operations

## Running the daemon

```powershell
quicrelease init          # once: config, token, data layout
quicrelease serve         # foreground; Ctrl-C (or Ctrl-Break) drains and exits
```

For a background deployment, start it detached and log to a file, for example:

```powershell
$exe = "$env:LOCALAPPDATA\quicrelease\quicrelease.exe"
$log = "$env:LOCALAPPDATA\quicrelease\daemon.log"
Start-Process -FilePath $exe -ArgumentList "serve" -WindowStyle Hidden -RedirectStandardError $log
```

To survive logons, register a per-user Run key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) pointing at a small script that runs `serve` when the port is not already listening. A native Windows service is planned later; the daemon is designed so a service entry can reuse the same `run(config)` path.

Logs: tracing output on stderr (`RUST_LOG=debug` for more), audit records in `data_dir/logs/releases.jsonl` (append-only JSONL).

## Publishing and reverting

```powershell
quicrelease publish <site> <dir> --version <version>          # static
quicrelease publish <site> --proxy --upstream http://127.0.0.1:3000 --version <version>
quicrelease activate <site> <version>
quicrelease rollback <site>                                    # toggle current/previous
quicrelease list <site>
quicrelease status
```

`publish` writes into the store directly (single-node). `activate`/`rollback`/`list`/`status`/`site` use the control API, so the daemon must be running (exit code 3 otherwise).

Updates never restart the tunnel: ingress is fixed at the daemon port, and activation swaps the in-memory routing table.

## HTTP/3

- Default: loopback only (`127.0.0.1:12903/udp`) for direct/local testing. A client needs to speak HTTP/3 and trust the certificate.
- `Alt-Svc` is emitted on HTTP/1.1 responses, but note that Cloudflare removes origin `Alt-Svc` headers: through a Cloudflare Tunnel, browsers still use HTTP/1.1 to the origin even if the edge speaks HTTP/3 to visitors. HTTP/3 to the origin is for direct connections.
- Certificates: set `[tls] cert_file/key_file` (PEM chain + PKCS#8/SEC1/RSA key). Without them a self-signed cert (SAN `localhost`) is generated at startup - for development only.
- Public binding (non-loopback) additionally requires `allow_public_http3 = true` and configured TLS files, and logs a warning. Decide this consciously - it exposes the UDP port.

## Upgrading

```powershell
# stop the running daemon (single instance is enforced by data_dir/daemon.lock)
Stop-Process -Id (Get-Content "$env:LOCALAPPDATA\quicrelease\data\daemon.lock")
# replace the binary, keep data_dir and config
Copy-Item .\target\release\quicrelease.exe "$env:LOCALAPPDATA\quicrelease\quicrelease.exe" -Force
# start again
```

The store and `current.json` are forward compatible within the same layout; the daemon rebuilds routing from disk at startup.

## Troubleshooting

| Symptom | Check |
|---|---|
| All wildcard hosts return 502 | Is the daemon running? Tunnel ingress points at `127.0.0.1:12900`, which is down. Start `serve`. |
| Unknown subdomain returns 404 | Expected: the host is not registered (`site add` first). |
| `control API unreachable` (exit 3) | Daemon not running, or `listen.control` differs from what the CLI config says. |
| `another daemon instance is running` | `data_dir/daemon.lock`; stop the running daemon (stale locks are taken over automatically with a warning). |
| `upstream must be 127.0.0.1 literal` | Proxy upstreams must be `http://127.0.0.1:<port>`, and not the daemon's own ports. |
| Activate fails with 422 | Run `list <site>`: the release may be incomplete (interrupted publish) or hashes mismatched. Re-publish with a new version. |
| HTTP/3 does not connect | UDP port free? Certificate trusted? Is the client HTTP/3-capable? The daemon logs `http3 listening` at startup. |

Health: `GET http://127.0.0.1:12901/healthz` (no auth) returns `{"status":"ok","version":"..."}`.
