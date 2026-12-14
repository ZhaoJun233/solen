<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/solen-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/solen-light.svg" />
    <img src="assets/brand/solen-light.svg" alt="Solen" width="96" />
  </picture>
</p>

<h1 align="center">Solen</h1>

<p align="center">
  <strong>Quiet relay, gated action.</strong><br />
  Self-hosted, modular, multi-channel Agent daemon and controlled workbench in Rust.
</p>

<p align="center">
  English | <a href="README.zh.md">简体中文</a>
</p>

---

## Overview

**Solen** (枢联) is an independent personal Rust rewrite of a multi-channel Agent runtime designed for low-memory (`~1 GiB RAM`) Linux hosts and personal self-hosting:

- **Single-binary daemon (`solend`)** built on Rust Edition 2024 (`MSRV 1.95.0`), Axum `0.8`, and selective product-neutral primitives from `AsterForge` (`runtime`, `logging`, `panic`, `observability`, `metrics`, `utils`).
- **Fail-Closed by default**: loopback bind by default, memory-only control-plane tokens, strict compile-time zero-`unsafe` / zero-panic workspace lint floor, and explicit approval gates.
- **Layered, acyclic workspace**: strict Layer 0 → Layer 3 crate boundaries enforced automatically in CI via `scripts/check-crate-layers.py`.
- **Dual-track CLR-free extensibility** *(Phase 2)*: language-agnostic out-of-process Plugin Protocol v2 (wire-compatible with legacy Python API 2 stdio JSON-RPC 2.0), Streamable HTTP MCP, and Rust-native feature modules.
- **Embedded Web Console** *(Phase 4)*: single-binary `rust-embed` delivery with strict `404 no-store` on missing assets.
- **Offline read-only legacy migration** *(Phase 5)*: `solen migrate-from-botagent` imports legacy `botagent.db` (Schema `v20`) without mutating source files.

## Workspace Layout

| Layer | Crate | Role |
| :---: | :--- | :--- |
| **L0** | `solen_core` | Pure domain types, config model, redaction, and port traits (zero IO/DB/HTTP) |
| **L1** | `solen_storage` | SQLite WAL persistence, secrets envelope, and hot-backup adapters |
| **L1** | `solen_channels` | Multi-channel adapters (OneBot v11, QQ Official, Feishu, Local, Owner Workspace) |
| **L1** | `solen_plugins` | Out-of-process Plugin Protocol v2, MCP client, and Rust-native feature modules |
| **L2** | `solen_engine` | Model router, reply pacing, layered memory, persistent Agent sessions, and scheduler |
| **L2** | `solen_control` | Axum `0.8` HTTP control plane (`/healthz`, `/readyz`, `/metrics`, ZBA v1, embedded Web UI) |
| **L3** | `solen_server` | Daemon entrypoint binary (`solend`) wired to `AsterRuntime` |
| **L3** | `solen_cli` | Management & offline migration CLI binary (`solen`) |

## Quick Start (Phase 0 Baseline)

```bash
# Format, lint, layer check, and test
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check-crate-layers.py

# Run the daemon (defaults to 127.0.0.1:18245)
cp config.example.toml config.toml
cargo run -p solen_server --bin solend

# Inspect CLI commands
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## Documentation

- [Rust Migration Plan](docs/architecture/RUST-MIGRATION-PLAN.md)
- [RFC 0001: Architecture Baseline](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Brand & Visual Guide](docs/brand/BRAND-GUIDE.md)
- [Engineering Rules (`AGENTS.md`)](AGENTS.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
