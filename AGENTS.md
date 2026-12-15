# AGENTS.md — Solen Engineering Standards & Guardrails

> **Scope**: Independent personal Rust repository `ZhaoJun233/solen` (Solen / 枢联). Not affiliated with `AsterCommunity` org governance, websites, or team identity platforms.

---

## 1. Non-Negotiable Privacy & Security Rules

1. **Zero real chat content or personal data**: Never commit, log, or embed real chat messages, QQ/Feishu IDs, nicknames, domains, IPs, tokens, or secrets. All tests and fixtures must use synthetic placeholders (`10001`, `example.com`, `test-token`).
2. **Fail-Closed by default**:
   - Control plane binds `127.0.0.1` by default.
   - Unknown config keys, unconfigured auth tokens, invalid migration sources, or missing release frontend assets must refuse to start or return explicit error status.
   - Secrets never appear in `Debug`/`Display` output, logs, snapshots, or plaintext settings tables.
3. **Read-only legacy migration**: `solen migrate-from-botagent` must only open legacy `botagent.db` in read-only mode and write exclusively to a fresh target directory.

---

## 2. Rust Code & Architecture Standards

1. **Toolchain & Edition**: Rust Edition `2024`, MSRV `1.95.0` (`rust-toolchain.toml`), Workspace `resolver = "3"`.
2. **Zero `unsafe` & Zero Production Panic**:
   - Workspace root `Cargo.toml` (`[workspace.lints]`) enforces `unsafe_code = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `indexing_slicing = "deny"`, `string_slice = "deny"`, `arithmetic_side_effects = "deny"`, `exit = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`, `dbg_macro = "deny"`, `allow_attributes = "deny"`, and `allow_attributes_without_reason = "deny"` (verified by `aster-automation` `workspaceLintFloor`).
   - Every crate root (`src/lib.rs` and `src/main.rs`) enforces `#![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]` in the crate prologue (with a narrow allowlist for `clap::Parser` roots using `deny(...)` because `clap_derive` emits `#[allow(clippy::restriction)]`); `scripts/check-crate-layers.py` enforces the crate prologue and bans all manual `allow`/`expect`/`warn` suppressions of these lints across every `src/**/*.rs` file.
3. **Time & Logging Hygiene**:
   - Never call `SystemTime::now()` or `chrono::Utc::now()` directly in business code; inject `aster_forge_utils::time::TimeSource` (or `aster_forge_db::clock::Clock`).
   - All server/library logs go through `aster_forge_logging::{info!, warn!, error!, debug!, trace!}`.
4. **Strict Layered Crate DAG (enforced by `scripts/check-crate-layers.py`)**:
   - **Layer 0**: `solen_core` (pure domain models, multimodal blocks, error taxonomy, RBAC policy, config DTOs, redaction, and port traits — zero IO/DB/HTTP/framework dependencies).
   - **Layer 1**: `solen_storage`, `solen_providers`, `solen_channels`, `solen_plugins` (depend only on `solen_core`; no peer dependencies).
   - **Layer 2**: `solen_engine`, `solen_control` (depend only on `solen_core`; no peer dependencies; zero direct DB/network IO).
   - **Layer 3**: `solen_server` (`solend`), `solen_cli` (`solen`) — composition roots.
5. **Comments**: High signal-to-noise only (explain *Why*, invariants, security boundaries, or protocol quirks — never restate obvious code).

---

## 3. Mandatory Verification Before Commit / PR

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check-crate-layers.py
```

If `cargo-deny` is installed, also run:

```bash
cargo deny check
```
