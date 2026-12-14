# Architecture

## Overview

```text
client -> tunnel/edge (optional) -> cloudflared/ingress -> 127.0.0.1:12900 (HTTP/1.1)
                                                   or  -> 127.0.0.1:12903 (HTTP/3, direct)
                                                              |
                                                     quicrelease daemon
                                                     - Host -> site -> active release
                                                     - static file serving
                                                     - reverse proxy (loopback upstreams)
                                                     - control API on 127.0.0.1:12901
                                                              |
                                                     data_dir/sites/<site>/...
```

The daemon owns one fixed local port. Everything about *what* is served lives inside it, so the tunnel configuration stays constant: updating a site, adding a subdomain (with a wildcard ingress) or rolling back never touches the edge.

## Components

| Component | Responsibility |
|---|---|
| `quicreleased` (the `serve` subcommand) | HTTP/1.1 + HTTP/3 listeners, routing, static/proxy handling, control API, audit log |
| `quicrelease` CLI | `init`, `serve`, `publish`, `activate`, `rollback`, `list`, `status`, `site add/remove` |
| Release store (`data_dir/sites/<site>/`) | site manifest, versioned releases, `current.json` |
| Routing table | immutable snapshot (`ArcSwap`), rebuilt from the store on every change |

## Routing

1. The authority (`Host` for HTTP/1.1, `:authority` for HTTP/3) is normalized: lowercase, port removed, trailing dot stripped.
2. Exact host match in the routing table; optional `catch_all_host` fallback; otherwise `404`.
3. Each host maps to an immutable `SiteRoute` holding the active release: a static root directory or a validated proxy upstream. A request clones the `Arc` once at the start and completes against that version even if the table is swapped meanwhile.

The routing table is rebuilt (not mutated) whenever a site is registered, activated or rolled back. Rebuild failures (for example an invalid upstream) keep the site out of the table and are audited.

## Release lifecycle

```text
publish:  copy -> files/ (staged)  ->  hash manifest  ->  release.toml + manifest.toml (last)
          ->  rename staging -> releases/<version>/
activate: verify manifest + snapshot (+ re-hash files for static)
          ->  write current.json (current <- version, previous <- old current)
          ->  rebuild routing table  ->  audit  ->  GC
rollback: swap current <-> previous (toggle) -> rebuild -> audit
GC:       keep active + previous + newest N -> rename to .trash -> delete
```

`manifest.toml` is written last, so an interrupted publish is never activatable and its staging debris is removed at the next daemon start.

## Serving paths

- **HTTP/1.1** (`hyper`): one task per TCP connection, header read timeout, optional upgrades enabled for WebSocket passthrough. Static bodies stream from the file with `Range` support; proxy bodies stream both ways.
- **HTTP/3** (`quinn` + `h3`): the same routing core and site handlers. Responses are sent with `send_response` + `send_data` frames. WebSocket over HTTP/3 is not supported (404); request bodies are collected (bounded by design at v0.1).

Both listeners share the routing table, so activation applies to both immediately.

## Concurrency

- A single daemon-wide async lock serializes activate/rollback/site changes.
- CLI publishes are serialized per version with a lock file (stale locks are reclaimed by age).
- Readers never lock: they load the current routing snapshot.
- HTTP/3 proxy work and HTTP/1.1 connections run as independent tasks; upstream failures are scoped to one request (502/504).

## Security model

- All listeners bind `127.0.0.1` by default; public HTTP/3 binding requires an explicit opt-in plus a configured certificate.
- Control API requires `Authorization: Bearer <token>` (constant-time comparison, token file can be rotated without restart).
- Proxy upstreams must be `http://127.0.0.1:<port>` literals and cannot point at the daemon's own ports.
- Static paths reject `..` segments, backslash separators and anything resolving outside the release directory (canonicalized prefix check).
- Site/version names are restricted (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`, no Windows reserved names).
- Audit records never contain secrets.
