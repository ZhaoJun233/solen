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
  Self-hosted, headless, modular multi-channel Bot assistant in Rust.
</p>

<p align="center">
  English | <a href="README.zh.md">简体中文</a>
</p>

---

## Overview

**Solen** (枢联) is an independent personal Rust multi-channel Bot assistant engineered for low-memory (`~1 GiB RAM`) Linux hosts and personal self-hosting:

- **Two lean binaries (`solend` + `solen`)** built on Rust Edition 2024 (`MSRV 1.95.0`), Axum `0.8`, SeaORM `2` (SQLite WAL), and selective product-neutral primitives from `AsterForge` (`runtime`, `logging`, `panic`, `observability`, `metrics`, `utils`).
- **Fail-Closed by default**: loopback bind by default, three-tier RBAC (`Owner` / `Admin` / `Member` + explicit `Blocked`) with read/write tool gating, strict `official:` trust-domain isolation, and compile-time zero-`unsafe` / zero-panic workspace lint floor.
- **9-crate acyclic layered workspace**: strict Layer 0 → Layer 3 boundaries (with isolated Layer 1 `solen_providers` and zero-IO Layer 2 `solen_engine`) enforced automatically in CI via `scripts/check-crate-layers.py`.
- **Headless by default (`/api/v1/*`)**: default and `minimal` builds ship zero frontend bundle, no Node/Vite build, and no embedded assets; `/healthz` / `/readyz` / `/metrics` + concise REST admin endpoints + OpenAPI 3.1, preserving `/web/assets/*` `404 no-store` guardrails. An explicit opt-in `web-ui` feature variant (`web` / `web-minimal`) serves a lightweight same-origin console at `/ui/` under [RFC 0003](docs/rfcs/0003-solen-optional-web-ui.md).
- **Native Rust tools + standard MCP**: focused built-in tools (`websearch`, `fetch_doc`, optional `reminder`) and SSRF-guarded Streamable HTTP / optional stdio MCP behind a single `ToolProvider` abstraction.
- **Selective read-only legacy migration**: `solen migrate-from-botagent` reads legacy `botagent.db` (`v20`) in strict read-only mode to import core bot data without mutating source files.

## Product Preview

`Vue 3` · `TypeScript` · `Tailwind CSS` · `Reka UI` · `Vite`

Captured from the optional `web-ui` build of `solend` using synthetic data.

| Runtime overview | Runtime overview · dark |
| --- | --- |
| ![Runtime overview in light mode](docs/assets/ui/overview-light.png) | ![Runtime overview in dark mode](docs/assets/ui/overview-dark.png) |
| **Channels and models** | **Conversation settings** |
| ![Channel isolation and model providers](docs/assets/ui/topology-light.png) | ![Conversation list and reply settings](docs/assets/ui/conversations-light.png) |

## Workspace Layout

| Layer | Crate | Role |
| :---: | :--- | :--- |
| **L0** | `solen_core` | Pure domain models, multimodal blocks, typed errors, RBAC policy, config DTOs, redaction, and port traits (zero IO) |
| **L1** | `solen_storage` | SQLite WAL persistence (`10 + 1` tables), dual-track secrets, hot backups, and read-only legacy migration guards |
| **L1** | `solen_providers` | Multi-provider LLM HTTP/SSE routing, failover, circuit breaker, and token accounting |
| **L1** | `solen_channels` | Messaging channel adapters (`OneBot v11`, `Local`, followed by `Feishu` & `QQ Official`) |
| **L1** | `solen_plugins` | Unified `ToolProvider` host (native Rust tools + SSRF-guarded MCP client) |
| **L2** | `solen_engine` | Pure Bot runtime (7-stage pipeline, per-conversation Actor/Mailbox, pacing, bounded memory) |
| **L2** | `solen_control` | Axum `0.8` headless HTTP control plane (`/healthz`, `/readyz`, `/metrics`, webhooks, `/api/v1/*`) |
| **L3** | `solen_server` | Daemon entrypoint binary (`solend`) wired to `AsterRuntime` |
| **L3** | `solen_cli` | Management & offline read-only migration CLI binary (`solen`) |

## Quick Start (Phase 0.5 Baseline)

```bash
# Format, lint, layer check (with negative self-tests), and test
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-crate-layers.py
python3 scripts/test_check_crate_layers.py

# Run the daemon (defaults to 127.0.0.1:18245)
cp config.example.toml config.toml
cargo run -p solen_server --bin solend

# Inspect CLI commands
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## Documentation

- [Pure Bot Architecture Plan (v1.0)](docs/architecture/PURE-BOT-ARCHITECTURE-PLAN.md)
- [RFC 0003: Optional `web-ui` Variant](docs/rfcs/0003-solen-optional-web-ui.md)
- [RFC 0002: Pure Bot Assistant Architecture](docs/rfcs/0002-solen-pure-bot-architecture.md)
- [RFC 0001: Historical Phase 0 Baseline](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Brand & Visual Guide](docs/brand/BRAND-GUIDE.md)
- [Engineering Rules (`AGENTS.md`)](AGENTS.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
