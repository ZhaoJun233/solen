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

## Solen v0.1.0 overview

**Solen** (枢联) is an independent personal Rust multi-channel Bot assistant engineered for low-memory (`~1 GiB RAM`) Linux hosts and personal self-hosting. The default distribution is a pure headless daemon (`solend`) plus its operator CLI (`solen`):

- **Two lean binaries (`solend` + `solen`)** built on Rust Edition 2024 (`MSRV 1.95.0`), Axum `0.8`, SeaORM `2` (SQLite WAL), and 10 pinned `AsterForge` crates as direct dependencies: `aster_forge_crypto`, `aster_forge_db`, `aster_forge_db_migration`, `aster_forge_http`, `aster_forge_logging`, `aster_forge_metrics`, `aster_forge_observability`, `aster_forge_panic`, `aster_forge_runtime`, `aster_forge_utils`.
- **Fail-Closed by default**: loopback bind by default, strict `official:` trust-domain isolation, compile-time zero-`unsafe` / zero-panic workspace lint floor, and three-tier RBAC (`Owner` / `Admin` / `Member` + explicit `Blocked`) with read/write tool gating for the chat message plane.
- **9-crate acyclic layered workspace**: strict Layer 0 → Layer 3 boundaries (with isolated Layer 1 `solen_providers` and zero-IO Layer 2 `solen_engine`) enforced automatically in CI via `scripts/check-crate-layers.py`.
- **Headless by default**: default and `minimal` builds ship zero frontend bundle, no Node/Vite build, and no embedded assets. The control plane serves `/healthz`, `/readyz`, `/metrics`, platform webhook / reverse WebSocket mounts, and an 18-operation / 13-path JSON route manifest (including `/api/v1/*` with OpenAPI 3.1), preserving the `/web/assets/*` `404 no-store` guardrail. An explicit opt-in `web-ui` feature variant (`web` / `web-minimal`) adds a lightweight same-origin console — see [docs/web-ui.md](docs/web-ui.md).
- **Four implemented channels, isolated**: `Local`, `OneBot v11`, `Feishu`, and `QQ Official`. `QQ Official` is disabled by default (`enabled = false`) and keeps the hardened `official:` trust domain.
- **Native Rust tools + standard MCP**: built-in tools `websearch`, `fetch_doc`, `memory_write` (non-read-only, locked to the current conversation scope), and optional `reminder`; a single `ToolProvider` abstraction fronts SSRF-guarded Streamable HTTP / optional stdio MCP.

## Configuration

- **Provider URLs**: Solen appends missing protocol paths to the path component of `base_url`, preserves query parameters and rejects `#fragment`. Gemini supports SSE only: use a path prefix to switch models. A full `/models/{model}:streamGenerateContent` endpoint fixes the model; the provider default and every route candidate using that endpoint must match. `:generateContent` and conflicting `alt` values are rejected.
- **Time limits**: `engine.turn_budget_secs` (default `60`) limits each chat turn. Each background summary gets a separate deadline of the same duration once it acquires a concurrency slot. All segments, recompression and route attempts share that deadline; heartbeats do not extend it.
- **Hard token limits** are off by default. Under `[budget]`, set `daily_token_budget` (UTC day) and `per_call_max_output_tokens` together. Add `per_turn_max_tokens` to cap cumulative usage across attempts in one turn.
- **Feishu** accepts signed callbacks with `mode = "webhook"` (default). For an outbound WebSocket with no public callback route, set `mode = "long_connection"` under `[channels.feishu]`. The `ws_*` settings control timeouts, message sizes, heartbeats and reconnection.
- **Inbound rate limits** apply separately to each sender in each conversation. Under `[engine]`, `rate_limit_burst = 10` allows a burst of ten messages and `rate_limit_refill_per_sec = 1` restores one slot per second.

## Security Model

- **Control plane (`/api/v1/*`)**: a single-operator shared Bearer management plane. One control token grants full administrative power (status, conversations, access rules, secrets, reminders, MCP reload). It is not a per-user authorization boundary; bind it to loopback or place it behind a trusted same-origin HTTPS proxy, and rotate the token on compromise.
- **Chat message plane**: three-tier RBAC (`Owner` / `Admin` / `Member`, plus explicit `Blocked`) decides which channel principals may converse and which tools they may call; read-only tools are opt-in per rule, and non-read-only tools (such as `memory_write`) require `Owner` / `Admin` or an explicit direct allowlist.
- **OneBot reverse WebSocket token**: the reverse-WebSocket endpoint accepts the OneBot `access_token` either as an `Authorization: Bearer` header or as a URL query parameter for protocol compatibility. Reverse proxies commonly log raw request URIs, so a query token can leak into access logs; prefer the Authorization header and configure the reverse proxy to log only route templates (never raw URIs or queries).
- **Raw SQL exemption**: the FTS5 virtual table (`memory_facts_fts`) and its external-content sync triggers are created with static raw SQLite DDL executed through `aster_forge_db::ExecuteSql::execute_sql` inside forward-only migrations, because SeaORM / SeaQuery cannot model `CREATE VIRTUAL TABLE ... USING fts5` or `CREATE TRIGGER` statements. No runtime data path interpolates values into raw SQL.

## Workspace Layout

| Layer | Crate | Role |
| :---: | :--- | :--- |
| **L0** | `solen_core` | Pure domain models, multimodal blocks, typed errors, RBAC policy, config DTOs, redaction, and port traits (zero IO) |
| **L1** | `solen_storage` | SQLite WAL persistence (12 core tables plus `scheduled_jobs` with `reminders`), dual-track secrets, `VACUUM INTO` hot backups, and read-only legacy migration (`v14..=v20`) guards |
| **L1** | `solen_providers` | Multi-provider LLM HTTP/SSE routing, failover, circuit breaker, and token accounting |
| **L1** | `solen_channels` | Four channel adapters: `Local`, `OneBot v11`, `Feishu`, and `QQ Official` (`official:` isolation, disabled by default) |
| **L1** | `solen_plugins` | Unified `ToolProvider` host (native Rust tools + SSRF-guarded MCP client) |
| **L2** | `solen_engine` | Pure Bot runtime (7-stage pipeline, per-conversation Actor/Mailbox, pacing, bounded memory) |
| **L2** | `solen_control` | Axum `0.8` headless HTTP control plane (`/healthz`, `/readyz`, `/metrics`, platform webhooks, 18 operations / 13 paths, OpenAPI 3.1) plus opt-in `web-ui` static mount |
| **L3** | `solen_server` | Daemon entrypoint binary (`solend`) wired to `AsterRuntime` |
| **L3** | `solen_cli` | Operator CLI binary (`solen`: `init`, `doctor`, `status`, `rbac`, `config check`, `chat`, `secrets`, `backup`, read-only `migrate-from-botagent`) |

## Quick Start (5 minutes, no compiler)

Both paths are **zero-build**: no Rust toolchain, Node, or local compilation. Choose one:

| Path | Requires | Distribution |
| :--- | :--- | :--- |
| **A — Prebuilt static `musl` package** | Linux `x86_64` or `aarch64` | Headless `solend` + `solen` (static binaries, `config.example.toml`, README, licenses) |
| **B — GHCR image + root `docker-compose.yml`** | Linux with Docker Engine + Compose v2 | Multi-arch headless image (`linux/amd64`, `linux/arm64`) |

Default packages and images are **fully headless**. The optional `web-ui` console is a separate opt-in build (`--features web-ui`) that needs Node/Vite and is not part of either zero-build path — see [docs/web-ui.md](docs/web-ui.md). External LLM credentials are needed for model-backed replies, not for setup or diagnostics; the OneBot, Feishu, and QQ Official channels are disabled by default and require their own credentials (see [config.example.toml](config.example.toml)).

### Path A — Prebuilt static musl package (Linux)

```bash
# 1. Download the v0.1.0 static musl package for your CPU architecture (set ARCH=aarch64 on arm64)
ARCH=x86_64
base="https://github.com/ZhaoJun233/solen/releases/download/v0.1.0"
curl -fLO "$base/solen-v0.1.0-linux-${ARCH}-musl.tar.gz"
curl -fLO "$base/SHA256SUMS"
awk -v asset="solen-v0.1.0-linux-${ARCH}-musl.tar.gz" '$2 == asset {print $1 "  " asset}' SHA256SUMS | sha256sum -c - || exit 1
tar -xzf "solen-v0.1.0-linux-${ARCH}-musl.tar.gz"
cd "solen-v0.1.0-linux-${ARCH}-musl"

# 2. Offline init (no network): config.toml, 0700 data dir, master.key, initial owner rule
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
./solen init --non-interactive --owner cli-owner --config ./config.toml --data-dir ./solen-data
./solen doctor --offline --config ./config.toml

# 3. Start the headless daemon on 127.0.0.1:18245
./solend --config ./config.toml &

# Wait for /readyz before running online probes (avoids startup race in pasted scripts)
for _ in $(seq 1 50); do curl -fsS http://127.0.0.1:18245/readyz > /dev/null 2>&1 && break; sleep 0.2; done
curl -fsS http://127.0.0.1:18245/readyz > /dev/null

# 4. Online diagnostics (doctor over UDS) and status (loopback HTTP)
./solen doctor --config ./config.toml
./solen status --probe healthz
./solen status

# 5. Online hot backup (UDS), explicit local-session rule (loopback HTTP control plane), and local chat (UDS)
./solen backup --config ./config.toml --output "$PWD/solen-backup.db"
./solen rbac set --config ./config.toml --scope-key local:cli --principal-id cli-owner --role owner
# ./solen chat --config ./config.toml --message "hello solen"
```

- `solen chat` requires an upstream LLM provider: pass `--provider-id default --provider-base-url https://llm.example.com/v1 --provider-model your-model --provider-api-key-ref '${LLM_API_KEY}'` to `solen init` and export `LLM_API_KEY`. Without a provider, `init`, `doctor`, `status`, `rbac`, and `backup` still work.
- Online `solen doctor`, `backup`, and `chat` use the Linux UDS socket `<data_dir>/run/solen.sock` (mode `0700`/`0600`, same-UID `SO_PEERCRED`). Online `solen rbac` talks to the loopback HTTP control plane (`/api/v1/access-rules`) using `SOLEN_CONTROL_TOKEN`. On Windows or non-Linux hosts the UDS path is unavailable; use `solen chat --standalone` for the explicit offline zero-tool single-process mode.

- `solen chat --message` writes a complete normal reply to stdout and exits 0 only on success. Rejection, timeout, backpressure, cancellation, internal error, safety fallback, incomplete delivery, duplicate input and suppression produce a diagnostic on stderr and a nonzero exit code. Do not automatically retry duplicates. Interactive chat reports a failed turn and continues reading input.
- Local CLI sessions cannot create reminders because they have no persistent push destination. Existing local reminders are retained and will not be replayed to the CLI. The scheduler can still claim and advance them on schedule. A run record does not prove delivery. List and cancel pending or recurring local reminders, then recreate any you need in a channel that can receive them.

### Path B — GHCR image + root `docker-compose.yml` (Linux + Docker)

For chat, export LLM_API_KEY and substitute your provider URL and model. Replace the default init command in step 2 with this command.

`docker compose run --rm solen-init init --non-interactive --owner cli-owner --config /etc/solen/config.toml --data-dir /data --bind-host 0.0.0.0 --port 18245 --provider-id default --provider-base-url https://llm.example.com/v1 --provider-model your-model --provider-api-key-ref '${LLM_API_KEY}'`

```bash
# 1. Fetch the v0.1.0 Compose template (no clone or build required)
curl -fLO https://raw.githubusercontent.com/ZhaoJun233/solen/v0.1.0/docker-compose.yml

# 2. First boot: same image, entrypoint overridden to `solen`, UID 65532, dedicated writable volumes
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
# ghcr.io/zhaojun233/solen:${SOLEN_VERSION:-v0.1.0}
docker compose run --rm solen-init

# 3. Start the read-only daemon; only 127.0.0.1:18245 is published
docker compose up -d --wait

# 4. Online operations and local chat inside the running container (UDS for doctor/backup/chat)
docker compose exec solen solen doctor
docker compose exec solen solen status
docker compose exec solen solen rbac set --scope-key local:cli --principal-id cli-owner --role owner
name="solen-backup-$(date +%s).db"
install -d -m 0700 "$HOME/solen-backups" &&
docker compose exec solen solen backup --output "/backups/$name" &&
docker compose cp "solen:/backups/$name" "$HOME/solen-backups/$name" &&
chmod 0600 "$HOME/solen-backups/$name" &&
sqlite3 -readonly "$HOME/solen-backups/$name" 'PRAGMA integrity_check;'
# docker compose exec solen solen chat --message "hello solen"
```

- Expect `ok` from the host SQLite CLI. Only the daemon mounts `solen-backups` at `/backups` (65532:65532, directory `0700`, files `0600`). Use a fresh name each time. Existing targets and paths under `/data` are rejected. The volume survives container replacement and `docker compose down`. `docker compose down -v` deletes the backup, data and config volumes. Keep a verified private copy off the volume.
- The `solen` service is hardened (`user: 65532:65532`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `mem_limit: 128m`), mounts the config volume `:ro`, and uses a project-scoped network isolated from any shared stack. See [deploy/README.md](deploy/README.md) for the legacy cutover template, systemd unit, and image build details.

## Build from Source

```bash
# Format, guards, and tests (CI runs the locked offline variants on Linux)
cargo fmt --all --check
python3 -B scripts/check-crate-layers.py
python3 -B scripts/check-file-length.py
python3 -B -m unittest discover -v -s scripts -p 'test_*.py'
cargo fetch --locked
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline

# Run the headless daemon from source (defaults to 127.0.0.1:18245)
cp config.example.toml config.toml
# config.example.toml references ${SOLEN_CONTROL_TOKEN}; /api/v1/* requires this token.
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
cargo run -p solen_server --bin solend -- --config config.toml

# Inspect CLI commands
cargo run -p solen_cli --bin solen -- --help
cargo run -p solen_cli --bin solen -- config check --config config.example.toml
```

## Documentation

- [Deployment & Compose Guide](deploy/README.md) — multi-arch image build, root `docker-compose.yml`, systemd unit, and legacy cutover scripts
- [Optional Web UI Console](docs/web-ui.md) — screenshots, frontend stack, and `web-ui` build
- [Legacy Migration Guide](docs/migration.md) — `solen migrate-from-botagent` (`v14..=v20`)
- [Project decisions](docs/decisions.md) (Chinese)
- [Brand & Visual Guide](docs/brand/BRAND-GUIDE.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
