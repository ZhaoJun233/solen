FROM rust:1.95.0-slim-bookworm AS builder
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
RUN for crate in crates/*; do mkdir "$crate/src" && touch "$crate/src/lib.rs" "$crate/src/main.rs"; done && \
    cargo fetch --locked --target x86_64-unknown-linux-gnu && rm -r crates/*/src
COPY crates/ crates/
ARG SOLEN_CARGO_FLAGS=""
RUN cargo build --release --locked --bin solend --bin solen ${SOLEN_CARGO_FLAGS} && \
    install -d -o 65532 -g 65532 -m 0700 /rootfs/data && \
    install -d -o 65532 -g 65532 -m 0755 /rootfs/etc/solen

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=builder --chown=65532:65532 /rootfs/ /
COPY --from=builder /build/target/release/solend /build/target/release/solen /usr/local/bin/
ENV SOLEN_DATA_DIR=/data SOLEN_CONFIG=/etc/solen/config.toml SOLEN_BIND_HOST=0.0.0.0 \
    SOLEN_PORT=18245 TZ=Asia/Shanghai
USER 65532:65532
WORKDIR /data
EXPOSE 18245
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/solen", "status", "--probe", "healthz"]
ENTRYPOINT ["/usr/local/bin/solend"]
