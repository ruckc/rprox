# syntax=docker/dockerfile:1

FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app

# Pre-build dependencies in a dedicated layer for faster rebuilds.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    echo 'fn main() {}' > src/main.rs && \
    echo '' > src/lib.rs && \
    cargo build --release --locked && \
    rm -rf src \
      target/release/.fingerprint/rprox-* \
      target/release/deps/rprox* \
      target/release/deps/librprox* \
      target/release/rprox*

COPY src ./src
ARG RPROX_VERSION=""
ENV RPROX_VERSION=${RPROX_VERSION}
RUN touch src/lib.rs src/main.rs && \
    cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="rprox" \
      org.opencontainers.image.source="https://github.com/ruckc/rprox" \
      org.opencontainers.image.description="A simple, Caddy-inspired HTTP/1.1, HTTP/2, HTTP/3, and WebSocket reverse proxy in Rust" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /app/target/release/rprox /usr/local/bin/rprox

# Explicit numeric non-root UID/GID (distroless `nonroot`) for Kubernetes runAsNonRoot compliance.
USER 65532:65532

# Mount cert-manager / Kubernetes TLS Secret (`tls.crt`, `tls.key`) at /etc/rprox/tls
# (auto-detected with zero-downtime hot-reload) or specify RPROX_TLS_CERT_DIR.
EXPOSE 8080/tcp 8443/tcp 8443/udp
ENTRYPOINT ["/usr/local/bin/rprox"]
