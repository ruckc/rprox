# syntax=docker/dockerfile:1

# The builder always runs on the build host's native platform and cross-compiles for
# TARGETPLATFORM, so multi-arch images (linux/amd64, linux/arm64) build without QEMU.
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS builder
WORKDIR /app

ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Resolve the Rust target triple and install a cross C toolchain (needed by aws-lc-sys)
# when the target architecture differs from the build host.
RUN case "${TARGETARCH}" in \
      amd64) target=x86_64-unknown-linux-gnu; gnu=x86-64-linux-gnu; pkg=gcc-x86-64-linux-gnu; libc=libc6-dev-amd64-cross ;; \
      arm64) target=aarch64-unknown-linux-gnu; gnu=aarch64-linux-gnu; pkg=gcc-aarch64-linux-gnu; libc=libc6-dev-arm64-cross ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    echo "${target}" > /rust-target && \
    if [ "$(rustc -vV | sed -n 's/^host: //p')" != "${target}" ]; then \
      apt-get update && \
      apt-get install -y --no-install-recommends "${pkg}" "${libc}" && \
      rm -rf /var/lib/apt/lists/* && \
      rustup target add "${target}" && \
      triple="${target//-/_}" && \
      { echo "export CC_${triple}=${gnu}-gcc"; \
        echo "export AR_${triple}=${gnu}-ar"; \
        echo "export CARGO_TARGET_${triple^^}_LINKER=${gnu}-gcc"; } > /cross-env; \
    else \
      touch /cross-env; \
    fi

# Pre-build dependencies in a dedicated layer for faster rebuilds.
COPY Cargo.toml Cargo.lock ./
RUN . /cross-env && target="$(cat /rust-target)" && \
    mkdir -p src && \
    echo 'fn main() {}' > src/main.rs && \
    echo '' > src/lib.rs && \
    cargo build --release --locked --target "${target}" && \
    rm -rf src \
      "target/${target}/release/.fingerprint/rprox-"* \
      "target/${target}/release/deps/rprox"* \
      "target/${target}/release/deps/librprox"* \
      "target/${target}/release/rprox"*

COPY src ./src
ARG RPROX_VERSION=""
ENV RPROX_VERSION=${RPROX_VERSION}
RUN . /cross-env && target="$(cat /rust-target)" && \
    touch src/lib.rs src/main.rs && \
    cargo build --release --locked --target "${target}" && \
    cp "target/${target}/release/rprox" /app/rprox

FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

LABEL org.opencontainers.image.title="rprox" \
      org.opencontainers.image.source="https://github.com/ruckc/rprox" \
      org.opencontainers.image.description="A simple, Caddy-inspired HTTP/1.1, HTTP/2, HTTP/3, and WebSocket reverse proxy in Rust" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /app/rprox /usr/local/bin/rprox

# Explicit numeric non-root UID/GID (distroless `nonroot`) for Kubernetes runAsNonRoot compliance.
USER 65532:65532

# Mount cert-manager / Kubernetes TLS Secret (`tls.crt`, `tls.key`) at /etc/rprox/tls
# (auto-detected with zero-downtime hot-reload) or specify RPROX_TLS_CERT_DIR.
EXPOSE 8080/tcp 8443/tcp 8443/udp
ENTRYPOINT ["/usr/local/bin/rprox"]
