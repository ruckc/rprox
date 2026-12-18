# rprox

A simple, Caddy-inspired HTTP/1.1, HTTP/2, HTTP/3, and WebSocket reverse proxy written in Rust, managed with [mise](https://mise.jdx.dev) and shipped as a minimal distroless container.

## Features

- **Simple to start**: run directly via CLI flags (`rprox --listen :8080 --to 127.0.0.1:3000`) or with a readable TOML config (`rprox.toml`).
- **HTTP/1.1, HTTP/2, and HTTP/3 (QUIC)**:
  - Plain TCP accepts both HTTP/1.1 (with WebSockets) and cleartext HTTP/2 (`h2c`).
  - TLS mode serves HTTPS with ALPN `h2` / `http/1.1` on TCP and HTTP/3 (`h3` over QUIC/UDP) on the same port, advertising `Alt-Svc: h3=":PORT"; ma=86400` automatically.
  - Supports static PEM certificates (`cert`/`key`) or instant in-memory self-signed certificates (`--tls-self-signed`) for local development.
- **Short & long-lived HTTP**: zero-buffering streaming request/response proxying (supports SSE, chunked streaming, and large transfers) with connection pooling and `http://`, `https://`, `h2`, and `h2c` upstreams.
- **WebSockets & HTTP upgrades**: transparent HTTP/1.1 `Upgrade` / `101 Switching Protocols` proxying (over both `ws://` and `wss://`) with full-duplex tunneling and bidirectional activity-aware idle timeouts.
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

Plain HTTP (HTTP/1.1 + HTTP/2 `h2c` + WebSockets):

```bash
rprox --listen :8080 --to 127.0.0.1:3000
```

HTTPS with HTTP/2 + HTTP/3 using an instant self-signed certificate:

```bash
rprox --listen :8443 --to 127.0.0.1:3000 --tls-self-signed
```

HTTPS with PEM certificates and round-robin load balancing:

```bash
rprox \
  --listen :8443 \
  --tls-cert /etc/rprox/cert.pem \
  --tls-key /etc/rprox/key.pem \
  --to http://127.0.0.1:3001 \
  --to http://127.0.0.1:3002 \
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
| `connect` | `5s` | TCP/TLS connection establishment to upstream |
| `response_header` | `30s` | Time from sending request until upstream response headers arrive (does not cut off streaming bodies or WebSockets once started) |
| `idle` | `60s` | Pooled keep-alive connections, time between chunks on streaming HTTP bodies, bidirectional inactivity on WebSocket tunnels, and QUIC idle timeout (`"0s"` or `"none"` disables) |
| `request` | unset (`none`) | Optional end-to-end total HTTP request timeout for short-lived endpoints |

### Route matching precedence

1. **Exact host** (e.g. `api.localhost`)
2. **Wildcard host** (e.g. `*.preview.localhost`, longer suffix wins)
3. **Catch-all** (no `host` specified)
4. Within equal host precedence, **longest matching path prefix** wins (with segment boundary matching so `/api` matches `/api` and `/api/v1` but not `/apiv2`), breaking ties by config order.

## Distroless Container Images, cert-manager & FIPS 140-3

`rprox` is packaged as two minimal non-root distroless images on `gcr.io/distroless/cc-debian13:nonroot` (no shell, minimal attack surface):

- **Standard** (`Dockerfile`): AWS-LC cryptography with post-quantum TLS 1.3 (`X25519MLKEM768`) — published as `ghcr.io/ruckc/rprox:latest`, `:X.Y.Z`, `:X.Y`, `:X`, `:sha-<commit>`.
- **FIPS 140-3** (`Dockerfile.fips`): built with `--no-default-features --features fips` (AWS-LC FIPS 140-3 validated cryptographic module + `rustls/fips` strict compliance checks on TCP TLS, HTTP/3 QUIC, and upstream TLS) — published as `ghcr.io/ruckc/rprox:latest-fips`, `:X.Y.Z-fips`, `:X.Y-fips`, `:X-fips`, `:sha-<commit>-fips`.

### External TLS certificates (cert-manager / Kubernetes)

Containers are designed to receive TLS certificates from **cert-manager** (or any provider writing `tls.crt` and `tls.key`):

- Mount your `kubernetes.io/tls` Secret at `/etc/rprox/tls` (auto-detected automatically) or point `tls.cert_dir` / `RPROX_TLS_CERT_DIR` / `--tls-cert-dir` at your mount path.
- `rprox` polls the mounted `tls.crt` / `tls.key` files (default every `30s`, configurable via `tls.reload_interval` / `RPROX_TLS_RELOAD_INTERVAL`) and **hot-reloads rotated certificates in-place** across both TCP TLS (HTTP/1.1, HTTP/2, WSS) and QUIC (HTTP/3) without restarting or dropping active connections — handling Kubernetes kubelet `..data` symlink swaps cleanly.

Example container run with cert-manager / mounted certs (expose both TCP and UDP for HTTP/3):

```bash
docker run --rm \
  -p 8443:8443/tcp \
  -p 8443:8443/udp \
  -v /path/to/tls-secret:/etc/rprox/tls:ro \
  -v "$(pwd)/rprox.toml:/etc/rprox/rprox.toml:ro" \
  ghcr.io/ruckc/rprox:latest \
  --config /etc/rprox/rprox.toml
```

Run the **FIPS 140-3** image:

```bash
docker run --rm \
  -p 8443:8443/tcp \
  -p 8443:8443/udp \
  -v /path/to/tls-secret:/etc/rprox/tls:ro \
  ghcr.io/ruckc/rprox:latest-fips \
  --listen :8443 \
  --to http://backend:3000
```

Build locally with `mise`:

```bash
mise run docker-build
mise run docker-build-fips
```

### Security & Supply-Chain Checks

Both local development (via `mise`) and CI (`runs-on: enzarb`) enforce defense-in-depth security checks:

- **Trivy (`trivy.yaml`)**: scans the repository, `Cargo.lock`, Dockerfiles (misconfigurations & secrets), and built distroless container images (blocking GHCR publishing on fixable `HIGH`/`CRITICAL` CVEs or secrets) while uploading SARIF reports to GitHub Code Scanning.
- **RustSec & Supply Chain (`deny.toml`)**: `cargo-deny` and `cargo-audit` verify `Cargo.lock` against the RustSec advisory database, enforce OSI-permissive license compliance, ban wildcard deps, and restrict crate sources to `crates.io`.
- **Dockerfile linting (`.hadolint.yaml`)**: `hadolint` validates both `Dockerfile` and `Dockerfile.fips` (both run as explicit non-root numeric UID/GID `65532:65532` on `gcr.io/distroless/cc-debian13:nonroot`).
- **SBOM & SLSA Provenance**: every published standard and `-fips` image generates an SPDX SBOM and signs both SLSA Build Provenance and SPDX SBOM attestations to `ghcr.io`.
- **Daily scheduled rescans**: [.github/workflows/security.yml](./.github/workflows/security.yml) rescans the repo and published `:latest` / `:latest-fips` images daily at `06:00 UTC`.

Run all repository security checks locally:

```bash
mise run security
mise run docker-build && mise run trivy-image
```

Verify provenance of a published GHCR image:

```bash
gh attestation verify oci://ghcr.io/ruckc/rprox:latest --owner ruckc
```

### CI/CD

Every push to `main` runs [.github/workflows/ci.yml](./.github/workflows/ci.yml) on `enzarb` GitHub Actions runners (`runs-on: enzarb`) to:

1. Run formatting, Clippy lints, unit/integration tests, and config validation via `mise`.
2. Run repository security checks (`cargo-deny`, `cargo-audit`, `hadolint`, `trivy fs`).
3. Automatically compute the next semantic version from commits since the last `v*` tag (via [.github/scripts/next-version.sh](./.github/scripts/next-version.sh)), create the annotated git tag (`vX.Y.Z`), and publish a GitHub Release with generated release notes:
   - `feat!:` / `<type>!:` or `BREAKING CHANGE:` footer -> **major** bump
   - `feat:` / `feat(scope):` -> **minor** bump
   - Any other commit (`fix:`, `perf:`, `refactor:`, `docs:`, `chore:`, etc.) -> **patch** bump
4. Build both standard and `-fips` distroless images for `linux/amd64` and `linux/arm64` (the Dockerfiles cross-compile on the build host's native platform, so no QEMU/binfmt is required), scan each with Trivy (gating push on fixable `HIGH`/`CRITICAL` CVEs), generate SPDX SBOMs, push to `ghcr.io/ruckc/rprox`, and attach SLSA Build Provenance + SBOM attestations.
