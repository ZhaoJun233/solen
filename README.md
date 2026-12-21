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

**Solen** (枢联) is an independent personal Rust multi-channel Bot assistant engineered for low-memory (`~1 GiB RAM`) Linux hosts and personal self-hosting. The default distribution is a pure headless daemon (`solend`) plus its operator CLI (`solen`):

- **Two lean binaries (`solend` + `solen`)** built on Rust Edition 2024 (`MSRV 1.95.0`), Axum `0.8`, SeaORM `2` (SQLite WAL), and 11 pinned `AsterForge` shared service crates: `aster_forge_config`, `aster_forge_crypto`, `aster_forge_db`, `aster_forge_db_migration`, `aster_forge_http`, `aster_forge_logging`, `aster_forge_metrics`, `aster_forge_observability`, `aster_forge_panic`, `aster_forge_runtime`, `aster_forge_utils`.
- **Fail-Closed by default**: loopback bind by default, strict `official:` trust-domain isolation, compile-time zero-`unsafe` / zero-panic workspace lint floor, and three-tier RBAC (`Owner` / `Admin` / `Member` + explicit `Blocked`) with read/write tool gating for the chat message plane.
- **9-crate acyclic layered workspace**: strict Layer 0 → Layer 3 boundaries (with isolated Layer 1 `solen_providers` and zero-IO Layer 2 `solen_engine`) enforced automatically in CI via `scripts/check-crate-layers.py`.
- **Headless by default**: default and `minimal` builds ship zero frontend bundle, no Node/Vite build, and no embedded assets. The control plane serves `/healthz`, `/readyz`, `/metrics`, platform webhook / reverse WebSocket mounts, and an 18-operation / 13-path JSON route manifest (including `/api/v1/*` with OpenAPI 3.1), preserving the `/web/assets/*` `404 no-store` guardrail. An explicit opt-in `web-ui` feature variant (`web` / `web-minimal`) adds a lightweight same-origin console — see [docs/web-ui.md](docs/web-ui.md) and [RFC 0003](docs/rfcs/0003-solen-optional-web-ui.md).
- **Four implemented channels, isolated**: `Local`, `OneBot v11`, `Feishu`, and `QQ Official`. `QQ Official` is disabled by default (`enabled = false`) and keeps the hardened `official:` trust domain.
- **Native Rust tools + standard MCP**: built-in tools `websearch`, `fetch_doc`, `memory_write` (non-read-only, locked to the current conversation scope), and optional `reminder`; a single `ToolProvider` abstraction fronts SSRF-guarded Streamable HTTP / optional stdio MCP.
- **Selective read-only legacy migration**: `solen migrate-from-botagent` reads legacy `botagent.db` (`v14..=v20`) in strict read-only mode to import core bot data without mutating source files. Command details and the receipt contract live in [docs/migration.md](docs/migration.md).

## Security Model

- **Control plane (`/api/v1/*`)**: a single-operator shared Bearer management plane. One control token grants full administrative power (status, conversations, access rules, secrets, reminders, MCP reload). It is not a per-user authorization boundary; bind it to loopback or place it behind a trusted same-origin HTTPS proxy, and rotate the token on compromise.
- **Chat message plane**: three-tier RBAC (`Owner` / `Admin` / `Member`, plus explicit `Blocked`) decides which channel principals may converse and which tools they may call; read-only tools are opt-in per rule, and non-read-only tools (such as `memory_write`) require `Owner` / `Admin` or an explicit direct allowlist.
- **OneBot reverse WebSocket token**: the reverse-WebSocket endpoint accepts the OneBot `access_token` either as an `Authorization: Bearer` header or as a URL query parameter for protocol compatibility. Reverse proxies commonly log raw request URIs, so a query token can leak into access logs; prefer the Authorization header and configure the reverse proxy to log only route templates (never raw URIs or queries).
- **Raw SQL exemption**: the FTS5 virtual table (`memory_facts_fts`) and its external-content sync triggers are created with static raw SQLite DDL executed through `aster_forge_db::ExecuteSql::execute_sql` inside forward-only migrations, because SeaORM / SeaQuery cannot model `CREATE VIRTUAL TABLE ... USING fts5` or `CREATE TRIGGER` statements. No runtime data path interpolates values into raw SQL.

## Workspace Layout

| Layer | Crate | Role |
| :---: | :--- | :--- |
| **L0** | `solen_core` | Pure domain models, multimodal blocks, typed errors, RBAC policy, config DTOs, redaction, and port traits (zero IO) |
| **L1** | `solen_storage` | SQLite WAL persistence (`10 + 1` tables), dual-track secrets, `VACUUM INTO` hot backups, and read-only legacy migration (`v14..=v20`) guards |
| **L1** | `solen_providers` | Multi-provider LLM HTTP/SSE routing, failover, circuit breaker, and token accounting |
| **L1** | `solen_channels` | Four channel adapters: `Local`, `OneBot v11`, `Feishu`, and `QQ Official` (`official:` isolation, disabled by default) |
| **L1** | `solen_plugins` | Unified `ToolProvider` host (native Rust tools + SSRF-guarded MCP client) |
| **L2** | `solen_engine` | Pure Bot runtime (7-stage pipeline, per-conversation Actor/Mailbox, pacing, bounded memory) |
| **L2** | `solen_control` | Axum `0.8` headless HTTP control plane (`/healthz`, `/readyz`, `/metrics`, platform webhooks, 18 operations / 13 paths, OpenAPI 3.1) plus opt-in `web-ui` static mount |
| **L3** | `solen_server` | Daemon entrypoint binary (`solend`) wired to `AsterRuntime` |
| **L3** | `solen_cli` | Operator CLI binary (`solen`: `config check`, `chat`, `secrets`, `backup`, `status`, read-only `migrate-from-botagent`) |

## Quick Start

```bash
# Format, guards, and tests (CI runs the locked offline variants on Linux)
cargo fmt --all --check
python3 -B scripts/check-crate-layers.py
python3 -B scripts/check-file-length.py
python3 -B -m unittest discover -v -s scripts -p 'test_*.py'
cargo fetch --locked
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline

# Run the headless daemon (defaults to 127.0.0.1:18245)
cp config.example.toml config.toml
cargo run -p solen_server --bin solend

# Inspect CLI commands
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## Documentation

- [Optional Web UI Console](docs/web-ui.md) — screenshots, frontend stack, and `web-ui` build
- [Legacy Migration Guide](docs/migration.md) — `solen migrate-from-botagent` (`v14..=v20`)
- [Pure Bot Architecture Plan (v1.0)](docs/architecture/PURE-BOT-ARCHITECTURE-PLAN.md)
- [RFC 0004: Local UDS Isolation and SQLite v4 Budget Ledger](docs/rfcs/0004-solen-v010-uds-and-budget-v4.md)
- [RFC 0003: Optional `web-ui` Variant](docs/rfcs/0003-solen-optional-web-ui.md)
- [RFC 0002: Pure Bot Assistant Architecture](docs/rfcs/0002-solen-pure-bot-architecture.md)
- [RFC 0001: Historical Phase 0 Baseline](docs/rfcs/0001-solen-rust-architecture-baseline.md)
- [Brand & Visual Guide](docs/brand/BRAND-GUIDE.md)
- [Engineering Rules (`AGENTS.md`)](AGENTS.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
