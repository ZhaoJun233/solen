FROM rust:1.95.0-slim-bookworm@sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082 AS sources
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/solen_core/Cargo.toml crates/solen_core/
COPY crates/solen_control/Cargo.toml crates/solen_control/
COPY crates/solen_storage/Cargo.toml crates/solen_storage/
COPY crates/solen_engine/Cargo.toml crates/solen_engine/
COPY crates/solen_channels/Cargo.toml crates/solen_channels/
COPY crates/solen_plugins/Cargo.toml crates/solen_plugins/
COPY crates/solen_providers/Cargo.toml crates/solen_providers/
COPY crates/solen_cli/Cargo.toml crates/solen_cli/
COPY crates/solen_server/Cargo.toml crates/solen_server/
# Resolve the locked graph without ever compiling placeholder workspace sources.
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-gnu ;; \
        arm64) target=aarch64-unknown-linux-gnu ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    printf '%s\n' "$target" > /build/rust-target && \
    for crate in crates/*; do mkdir "$crate/src" && touch "$crate/src/lib.rs" "$crate/src/main.rs"; done && \
    mkdir crates/solen_server/tests && \
    touch crates/solen_server/tests/e2e_phase3b_feishu.rs crates/solen_server/tests/e2e_phase3b_qq_official.rs && \
    cargo fetch --locked --target "$target" && rm -r crates/*/src crates/solen_server/tests
COPY crates/ crates/
ARG SOLEN_CARGO_FLAGS=""
RUN case "$SOLEN_CARGO_FLAGS" in ""|--no-default-features) ;; *) exit 1 ;; esac && \
    install -d -o 65532 -g 65532 -m 0700 /rootfs/data /rootfs/backups && \
    install -d -o 65532 -g 65532 -m 0755 /rootfs/etc/solen

FROM sources AS headless-builder
# Keep both binaries and the unpacked arm64 runtime below the 50 MiB limit.
RUN --network=none if [ "$TARGETARCH" = arm64 ]; then export CARGO_PROFILE_RELEASE_OPT_LEVEL=z; fi && \
    cargo build --target "$(cat /build/rust-target)" \
    --offline --release --locked --bin solend --bin solen $SOLEN_CARGO_FLAGS && \
    install -d /out && \
    install -m 0755 "target/$(cat /build/rust-target)/release/solend" \
        "target/$(cat /build/rust-target)/release/solen" /out/

FROM node:22.22.2-bookworm-slim@sha256:9f6d5975c7dca860947d3915877f85607946403fc55349f39b4bc3688448bb6e AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --replace-registry-host=always --registry=https://registry.npmjs.org
COPY frontend/ ./
COPY assets/brand/ ../assets/brand/
RUN --network=none npm run build && cd dist && sha256sum -c assets-manifest.sha256

FROM scratch AS manifest
COPY --from=frontend-builder /build/frontend/dist/assets-manifest.sha256 /

FROM sources AS web-builder
COPY --from=frontend-builder /build/frontend/dist frontend/dist
# Scope static CRT to target binaries. Host build scripts and proc macros remain dynamic.
RUN --network=none RUSTFLAGS='-C target-feature=+crt-static' cargo build --target "$(cat /build/rust-target)" \
    --offline --release --locked --bin solend --bin solen $SOLEN_CARGO_FLAGS --features solen_server/web-ui && \
    cd "target/$(cat /build/rust-target)/release" && \
    for bin in solend solen; do readelf -l "$bin" > /tmp/headers && ! grep -q INTERP /tmp/headers || exit 1; done && \
    wc -c build/solen_control-*/out/web_assets.rs build/solen_control-*/out/web-ui/* && \
    install -d /out && \
    install -m 0755 solend solen /out/

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS web
COPY --from=web-builder /rootfs/ /
COPY --from=web-builder /out/solend /out/solen /usr/local/bin/
LABEL org.opencontainers.image.title="Solen" \
      org.opencontainers.image.description="Lightweight self-hosted AI messaging bot daemon (solend) and CLI (solen)" \
      org.opencontainers.image.source="https://github.com/ZhaoJun233/solen" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
ENV SOLEN_DATA_DIR=/data SOLEN_CONFIG=/etc/solen/config.toml SOLEN_BIND_HOST=0.0.0.0 \
    SOLEN_PORT=18245 TZ=Asia/Shanghai
USER 65532:65532
WORKDIR /data
EXPOSE 18245
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/solen", "status", "--probe", "healthz"]
ENTRYPOINT ["/usr/local/bin/solend"]

# Keep unqualified builds headless, including Compose.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS headless
COPY --from=headless-builder /rootfs/ /
COPY --from=headless-builder /out/solend /out/solen /usr/local/bin/
LABEL org.opencontainers.image.title="Solen" \
      org.opencontainers.image.description="Lightweight self-hosted AI messaging bot daemon (solend) and CLI (solen)" \
      org.opencontainers.image.source="https://github.com/ZhaoJun233/solen" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
ENV SOLEN_DATA_DIR=/data SOLEN_CONFIG=/etc/solen/config.toml SOLEN_BIND_HOST=0.0.0.0 \
    SOLEN_PORT=18245 TZ=Asia/Shanghai
USER 65532:65532
WORKDIR /data
EXPOSE 18245
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/solen", "status", "--probe", "healthz"]
ENTRYPOINT ["/usr/local/bin/solend"]
