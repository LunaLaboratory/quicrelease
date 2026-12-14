# Changelog

## v0.1 (2026-12-15)

First release.

- Daemon `quicrelease serve`: Host-based routing, HTTP/1.1 (hyper) and HTTP/3 (quinn + h3) listeners sharing one routing core, graceful shutdown (Ctrl-C / Ctrl-Break, drain with 10s cap).
- Release store: staging -> hash manifest -> manifest-last completion -> atomic rename; per-release snapshot (`release.toml`) for proxy and static options; `current.json` with `current`/`previous` and toggle rollback; trash-based GC that never blocks the daemon.
- Sites: `static` (ETag, If-None-Match/If-Modified-Since, single Range, SPA fallback option, directory redirect, streaming file bodies) and `proxy` (loopback-literal upstream validation, hop-by-hop stripping both ways, trusted forwarded headers, streaming bodies, WebSocket byte-passthrough on HTTP/1.1).
- Control API on a separate loopback listener: status, release listing, site register/remove, activate, rollback; Bearer token with constant-time comparison and mtime-based rotation.
- CLI: `init`, `serve`, `publish`, `activate`, `rollback`, `list`, `status`, `site add|remove`.
- Audit log: append-only JSONL (`publish` written by the CLI, the rest by the daemon).
- Single-instance daemon lock, startup integrity checks (stale locks, staging debris, audit tail repair), path-traversal protection (encoded separators, canonical prefix check), Windows reserved-name validation for sites and versions.
- Tests: unit (host normalization, ranges, name/upstream validation), end-to-end script (`tests/e2e_p1.py`) covering publish/activate/rollback, 304, proxy header trust, WebSocket echo roundtrip and HTTP/3 static serving, plus a load/attack harness (`bench/loadgen.py`).
