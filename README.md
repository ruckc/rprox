# rprox

A simple, Caddy-inspired HTTP and WebSocket reverse proxy written in Rust, managed with [mise](https://mise.jdx.dev).

## Features

- **Simple to start**: run directly via CLI flags (`rprox --listen :8080 --to 127.0.0.1:3000`) or with a readable TOML config (`rprox.toml`).
- **Short & long-lived HTTP**: zero-buffering streaming request/response proxying (supports SSE, chunked streaming, and large transfers) with connection pooling.
- **WebSockets & HTTP upgrades**: transparent HTTP/1.1 `Upgrade` / `101 Switching Protocols` proxying with full-duplex tunneling and bidirectional activity-aware idle timeouts.
- **Host & path routing**: exact host, wildcard host (`*.example.com`), longest path-prefix matching with segment boundaries, and optional `strip_prefix`.
- **Load balancing**: lock-free round-robin across multiple upstreams per route.
- **Per-route timeouts**: separate `connect`, `response_header`, `idle`, and optional total `request` timeouts so short-lived APIs and long-lived streams/WebSockets coexist cleanly.
- **Standard proxy behavior**: hop-by-hop header stripping, `X-Forwarded-For` / `X-Forwarded-Host` / `X-Forwarded-Proto`, optional `preserve_host`, custom request/response header overrides, and graceful shutdown.

## Tooling with `mise`

Install the pinned Rust toolchain (with `clippy` and `rustfmt`) and run common tasks via `mise`:

```bash
mise install
mise run build
mise run test
mise run lint
mise run check
mise run validate
```

Run `rprox` directly through `mise`:

```bash
mise run run -- --listen :8080 --to 127.0.0.1:3000
```

## Quick Start

### 1. Quick CLI mode (no config file needed)

Proxy a single upstream:

```bash
rprox --listen :8080 --to 127.0.0.1:3000
```

Round-robin across multiple upstreams with custom timeouts:

```bash
rprox \
  --listen 127.0.0.1:8080 \
  --to 127.0.0.1:3001 \
  --to 127.0.0.1:3002 \
  --connect-timeout 3s \
  --response-header-timeout 15s \
  --idle-timeout 5m
```

### 2. TOML config mode

Copy `rprox.example.toml` to `rprox.toml` and run:

```bash
cp rprox.example.toml rprox.toml
rprox
```

Or pass an explicit path and validate before starting:

```bash
rprox --config rprox.example.toml --validate
rprox --config rprox.example.toml
```

## Configuration Reference

See [rprox.example.toml](./rprox.example.toml) for a complete annotated example.

### Timeout semantics

| Field | Default | Applies to |
| --- | --- | --- |
| `connect` | `5s` | TCP connection establishment to upstream |
| `response_header` | `30s` | Time from sending request until upstream response headers arrive (does not cut off streaming bodies or WebSockets once started) |
| `idle` | `60s` | Pooled keep-alive connections, time between chunks on streaming HTTP bodies, and bidirectional inactivity on WebSocket tunnels (`"0s"` or `"none"` disables) |
| `request` | unset (`none`) | Optional end-to-end total HTTP request timeout for short-lived endpoints |

### Route matching precedence

1. **Exact host** (e.g. `api.localhost`)
2. **Wildcard host** (e.g. `*.preview.localhost`, longer suffix wins)
3. **Catch-all** (no `host` specified)
4. Within equal host precedence, **longest matching path prefix** wins (with segment boundary matching so `/api` matches `/api` and `/api/v1` but not `/apiv2`), breaking ties by config order.

## Container Image & CI/CD

Every push to `main` runs [.github/workflows/ci.yml](./.github/workflows/ci.yml) on `enzarb` GitHub Actions runners (`runs-on: enzarb`) to:

1. Run formatting, Clippy lints, unit/integration tests, and config validation via `mise`.
2. Automatically compute the next semantic version from commits since the last `v*` tag (via [.github/scripts/next-version.sh](./.github/scripts/next-version.sh)), create the annotated git tag (`vX.Y.Z`), and publish a GitHub Release with generated release notes:
   - `feat!:` / `<type>!:` or `BREAKING CHANGE:` footer -> **major** bump
   - `feat:` / `feat(scope):` -> **minor** bump
   - Any other commit (`fix:`, `perf:`, `refactor:`, `docs:`, `chore:`, etc.) -> **patch** bump
3. Build and publish the container image to GitHub Container Registry (`ghcr.io/ruckc/rprox`) tagged with `X.Y.Z`, `X.Y`, `X`, `latest`, and `sha-<commit>`.

Run from GHCR in quick CLI mode:

```bash
docker run --rm -p 8080:8080 ghcr.io/ruckc/rprox:latest \
  --listen :8080 \
  --to host.docker.internal:3000
```

Or mount a TOML configuration file:

```bash
docker run --rm -p 8080:8080 \
  -v "$(pwd)/rprox.toml:/etc/rprox/rprox.toml:ro" \
  ghcr.io/ruckc/rprox:latest \
  --config /etc/rprox/rprox.toml
```

Build the container locally with `mise`:

```bash
mise run docker-build
```
