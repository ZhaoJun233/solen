# Optional Web UI Console

Vue 3 · TypeScript · Tailwind CSS · Reka UI · Vite

Solen's default build and the `--no-default-features` (`minimal`) build are **fully headless**: no frontend is compiled, no static assets are embedded, and no Node/Vite build or network dependency is introduced. The console is an explicit opt-in `web-ui` feature variant (`web` / `web-minimal`) mounted at `/ui/` with Hash routing and a deterministic `/web/assets/{*path}` static handler, as defined by [RFC 0003](rfcs/0003-solen-optional-web-ui.md) (limited amendment to [RFC 0002](rfcs/0002-solen-pure-bot-architecture.md) §2.1).

## Product Preview

Captured from the optional `web-ui` build of `solend` using synthetic data.

| Runtime overview | Runtime overview · dark |
| --- | --- |
| ![Runtime overview in light mode](assets/ui/overview-light.png) | ![Runtime overview in dark mode](assets/ui/overview-dark.png) |
| **Channels and models** | **Conversation settings** |
| ![Channel isolation and model providers](assets/ui/topology-light.png) | ![Conversation list and reply settings](assets/ui/conversations-light.png) |

## Build and run

The `v0.1.0` prebuilt static `musl` packages and the default `ghcr.io/zhaojun233/solen` images are headless and contain no console; `web-ui` is an independent opt-in build.

From the repository root:

```bash
cd frontend
npm ci
npm run build
cd ..
cargo build -p solen_server --features web-ui --locked
cargo run -p solen_server --bin solend --features web-ui
```

- Default and `minimal` builds never compile the frontend or read `frontend/dist`; when `web-ui` is enabled, `solen_control`'s `build.rs` verifies the manifest hashes and path boundaries or aborts the build.
- `/api/v1/*` remains a single-operator shared Bearer management plane (see [AGENTS.md](../AGENTS.md)); the console keeps the token in memory only and never persists it.
- Headless builds keep the `/web/assets/*` `404` + `Cache-Control: no-store` guardrail.

## Boundaries (RFC 0003)

- **Read-only observability plus controlled lightweight governance**: no online chat, no message replay, no browser-initiated `solend` restart/upgrade, and no raw host log reading.
- **No long-term memory content**: the browser never requests `/api/v1/memory/facts`; reminder details render only once the server-side redacted metadata projection is ready.
- **No tool catalog endpoint**: `GET /api/v1/tools` is not added; tools in the `official:` domain are read-only / removable only.
- **Channel isolation**: `OneBot`, `Feishu`, and `QQ Official` are displayed and filtered independently, and `official:` protections are unchanged.
- **Same-origin, strict CSP, memory-only bearer token**: no plugin marketplace, no online static config rewriting, and no browser self-maintenance.

## Frontend development and screenshots

See [frontend/README.md](../frontend/README.md) for typecheck, unit tests, OpenAPI drift checks, gzip budget checks, and the E2E suite. To refresh the four 1440 × 900 screenshots under `docs/assets/ui/`, run from `frontend/` with `SOLEN_PREVIEW_DIR=../docs/assets/ui npm run test:e2e`; `SOLEN_HEADED=1` shows the browser window.
