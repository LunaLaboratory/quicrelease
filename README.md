# QuicRelease

Publish web content, switch versions and roll back **without restarting your tunnel, reverse proxy or edge**.

QuicRelease is a small Rust daemon + CLI that owns a fixed local port behind your tunnel (for example Cloudflare Tunnel) and routes requests by `Host` header to versioned releases it manages itself. Updating a site is `publish` + `activate`; reverting is `rollback`. The edge configuration never changes.

- **No edge restarts for content updates**: ingress stays fixed (`*.example.com -> 127.0.0.1:12900`); routing and versions live inside the daemon.
- **Atomic switches**: the routing table is an immutable snapshot swapped with `arc-swap`; in-flight requests finish on the old version.
- **Static sites and reverse proxy** are both first-class (proxy targets are restricted to loopback literals, with WebSocket byte-passthrough on HTTP/1.1).
- **HTTP/1.1 and HTTP/3**: one routing core, served over `hyper` (HTTP/1.1) and `quinn` + `h3` (HTTP/3, direct connections; loopback by default).
- **Rollback is a toggle**: `current`/`previous` are persisted in `current.json`; a second rollback re-applies.

## Quick start

```powershell
# 1. create config, token and data layout (default: %LOCALAPPDATA%\quicrelease)
quicrelease init

# 2. run the daemon (HTTP/1.1 :12900, control API :12901, HTTP/3 :12903/udp)
quicrelease serve

# 3. register a site and publish a first release
quicrelease site add blog --host blog.example.com --kind static
quicrelease publish blog .\dist --version 20261215-01
quicrelease activate blog 20261215-01

# 4. update / revert
quicrelease publish blog .\dist2 --version 20261215-02
quicrelease activate blog 20261215-02
quicrelease rollback blog
```

Point your tunnel ingress at `http://127.0.0.1:12900` (with a wildcard hostname if you want new subdomains to require no edge changes) and you are done.

Proxy sites:

```powershell
quicrelease site add app --host app.example.com --kind proxy
quicrelease publish app --proxy --upstream http://127.0.0.1:3000 --version v1
quicrelease activate app v1
```

## Documentation

- [docs/architecture.md](docs/architecture.md) - components, routing, release store, request flow
- [docs/configuration.md](docs/configuration.md) - `quicrelease.toml`, site manifests, release snapshots
- [docs/operations.md](docs/operations.md) - running as a background process, publish/rollback procedure, HTTP/3 notes, troubleshooting

## Status

v0.1: single-node operation, HTTP/1.1 serving, HTTP/3 serving, static + reverse proxy (WebSocket passthrough on HTTP/1.1), versioned releases with atomic activation and toggle rollback, token-protected control API, JSONL audit log.

## Development

```powershell
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

End-to-end checks: `python tests/e2e_p1.py` (needs `cargo build` and `cargo build --example h3get` first). Load/attack harness: `python bench/loadgen.py --help`.

## License

Mono Artifact License (MAL) v1.0. See [LICENSE](LICENSE) and the [mal/](mal/) package.
