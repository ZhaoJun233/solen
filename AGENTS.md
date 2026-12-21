# AGENTS.md — Solen Engineering Standards & Guardrails

> **Scope**: Independent personal Rust repository `ZhaoJun233/solen` (Solen / 枢联). Not affiliated with `AsterCommunity` org governance, websites, or team identity platforms.

---

## 1. Non-Negotiable Privacy & Security Rules

1. **Zero real chat content or personal data**: Never commit, log, or embed real chat messages, QQ/Feishu IDs, nicknames, domains, IPs, tokens, or secrets. All tests and fixtures must use synthetic placeholders (`10001`, `example.com`, `test-token`).
2. **Fail-Closed by default**:
   - Control plane binds `127.0.0.1` by default.
   - Unknown config keys, unconfigured auth tokens, invalid migration sources, or missing release frontend assets must refuse to start or return explicit error status.
   - Secrets never appear in `Debug`/`Display` output, logs, snapshots, or plaintext settings tables.
3. **Control plane vs chat-plane authorization**:
   - `/api/v1/*` is a **single-operator shared Bearer full-power management plane**: one control token authorizes every management operation (status, conversations, access rules, secrets, reminders, MCP reload). It is not a per-user authorization boundary; hold the token only in memory or an operator-supplied environment variable, keep the listener on loopback or behind a trusted same-origin HTTPS proxy, and rotate it on compromise.
   - Three-tier RBAC (`Owner` / `Admin` / `Member`, plus explicit `Blocked`) governs the **chat message plane** and tool gating: read-only tools are opt-in per rule, non-read-only tools require `Owner` / `Admin` or an explicit direct allowlist, and unknown principals/channels default to deny.
   - `official:` trust-domain isolation (ASCII case-insensitive) is non-negotiable: no unsolicited interjection, no cross-channel memory/reminder reads, no role escalation, no direct allowlisting, and read-only/removable tools only.
4. **OneBot reverse WebSocket query token risk**: the reverse-WebSocket endpoint accepts the OneBot `access_token` as an `Authorization: Bearer` header or, for compatibility, as a URL query parameter. Reverse proxies commonly log raw URIs, so query tokens can leak into access logs. Prefer the Authorization header and log only route templates — never raw URIs, queries, authorization headers, or bodies.
5. **Raw SQL exemption (FTS5 / triggers)**: `memory_facts_fts` (external-content FTS5 virtual table) and its `memory_facts_ai` / `memory_facts_ad` / `memory_facts_au` sync triggers are created with fixed-constant schema/FTS5/trigger DDL executed through `aster_forge_db::ExecuteSql::execute_sql` inside forward-only migrations, because SeaORM / SeaQuery cannot model `CREATE VIRTUAL TABLE ... USING fts5` or `CREATE TRIGGER` statements. Parameterized raw SQL statements that bind values (for example dedup pruning in `crates/solen_storage/src/store.rs` and row inserts in `crates/solen_storage/src/legacy_migrate/publish.rs`) use `?` placeholders with bound parameters and never interpolate runtime data; all remaining queries use the typed SeaORM/SeaQuery database layer.
6. **Read-only legacy migration**: `solen migrate-from-botagent` supports legacy `botagent.db` schema `v14..=v20`, must only open the legacy database in read-only mode, and writes exclusively to a fresh target directory.

---

## 2. Rust Code & Architecture Standards

1. **Toolchain & Edition**: Rust Edition `2024`, MSRV `1.95.0` (`rust-toolchain.toml`), Workspace `resolver = "3"`.
2. **Zero `unsafe` & Zero Production Panic**:
   - Workspace root `Cargo.toml` (`[workspace.lints]`) enforces `unsafe_code = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `indexing_slicing = "deny"`, `string_slice = "deny"`, `arithmetic_side_effects = "deny"`, `exit = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`, `dbg_macro = "deny"`, `allow_attributes = "deny"`, and `allow_attributes_without_reason = "deny"`.
   - Every crate root (`src/lib.rs` and `src/main.rs`) enforces `#![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]` in the crate prologue (with a narrow allowlist for `clap::Parser` roots using `deny(...)` because `clap_derive` emits `#[allow(clippy::restriction)]`); `scripts/check-crate-layers.py` enforces the crate prologue and bans all manual `allow`/`expect`/`warn` suppressions of these lints across every `src/**/*.rs` file.
3. **Time & Logging Hygiene**:
   - Never call `SystemTime::now()` or `chrono::Utc::now()` directly in business code; inject `aster_forge_utils::time::TimeSource` (or `aster_forge_db::clock::Clock`).
   - All server/library logs go through `aster_forge_logging::{info!, warn!, error!, debug!, trace!}`.
4. **Strict Layered Crate DAG (enforced by `scripts/check-crate-layers.py`)**:
   - **Layer 0**: `solen_core` (pure domain models, multimodal blocks, error taxonomy, RBAC policy, config DTOs, redaction, and port traits — zero IO/DB/HTTP/framework dependencies).
   - **Layer 1**: `solen_storage`, `solen_providers`, `solen_channels`, `solen_plugins` (depend only on `solen_core`; no peer dependencies).
   - **Layer 2**: `solen_engine`, `solen_control` (depend only on `solen_core`; no peer dependencies; zero direct DB/network IO).
   - **Layer 3**: `solen_server` (`solend`), `solen_cli` (`solen`) — composition roots.
5. **File length guard**: every `crates/**/*.rs` file must stay at or below 1000 lines (`scripts/check-file-length.py`); historical over-limit files are recorded in an exact-line `LEGACY_WHITELIST` ratchet where any growth, missing/stale entry, or entry at or below the limit fails closed. Never raise the whitelist or add a new over-limit file.
6. **Comments**: High signal-to-noise only (explain *Why*, invariants, security boundaries, or protocol quirks — never restate obvious code).

---

## 3. Mandatory Verification Before Commit / PR

Mirror the CI gate. Run from the repository root after `cargo fetch --locked`:

```bash
cargo fmt --all --check
python3 -B scripts/check-crate-layers.py
python3 -B scripts/check-file-length.py
# Runs the layer guard, file-length guard, deploy-script and musl-smoke contract tests.
python3 -B -m unittest discover -v -s scripts -p 'test_*.py'

# Headless variants: default and minimal (--no-default-features)
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline --no-default-features -- -D warnings
cargo test --workspace --locked --offline --no-default-features

# Optional web-ui variants (build frontend/dist first: cd frontend && npm ci && npm run build)
cargo clippy --workspace --all-targets --locked --offline --features solen_server/web-ui -- -D warnings
cargo test --workspace --locked --offline --features solen_server/web-ui
cargo clippy --workspace --all-targets --locked --offline --no-default-features --features solen_server/web-ui -- -D warnings
cargo test --workspace --locked --offline --no-default-features --features solen_server/web-ui

# Dependency policy: both configurations are mandatory in CI
cargo deny check
cargo deny check --features solen_server/web-ui
```

For `frontend/` changes, also run:

```bash
cd frontend
npm ci --replace-registry-host=always
npm run typecheck
npm run test:unit
npm run build
npm run check:openapi
npm run check:budget
npm run test:e2e
```

**Platform coverage**: CI verifies **Linux only** (`ubuntu-latest`). Windows-specific `cfg(windows)` branches and macOS are not executed in CI; changes touching them require local verification on that platform and explicit disclosure in the PR/commit summary. Never weaken, skip, or suppress failing gates to make a check pass.
