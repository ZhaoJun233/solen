# Optional Web UI Console

Vue 3 · TypeScript · Tailwind CSS · Reka UI · Vite

Solen's default and `--no-default-features` (`minimal`) builds are **fully headless**. They skip frontend compilation and embedded assets, so they require no Node.js, Vite, or network access for the UI. Enable `web-ui` (`web` or `web-minimal`) to serve the console at `/ui/` with hash routing and static assets at `/web/assets/{*path}`.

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
read -rsp 'Control token: ' SOLEN_CONTROL_TOKEN && echo
export SOLEN_CONTROL_TOKEN
target/debug/solend
```

At the hidden Bash prompt, paste a fresh 64-character random hex token from your password manager. With the default configuration, open `http://127.0.0.1:18245/ui/` and enter the same token to unlock the console. Without a configured token, protected API calls return `503 control_auth_unconfigured`. Keep the token out of URLs and shell history. Run `unset SOLEN_CONTROL_TOKEN` after shutdown.

- Default and `minimal` builds never compile the frontend or read `frontend/dist`; when `web-ui` is enabled, `solen_control`'s `build.rs` verifies the manifest hashes and path boundaries or aborts the build.
- The [security model](../README.md#security-model) gives a single operator full control of `/api/v1/*` through a shared Bearer token. The console keeps the token in memory only.
- Headless builds keep the `/web/assets/*` `404` + `Cache-Control: no-store` guardrail.

## Boundaries

- **Read-only observability plus controlled lightweight governance**: no online chat, no message replay, no browser-initiated `solend` restart/upgrade, and no raw host log reading.
- **No long-term memory content**: the browser never requests `/api/v1/memory/facts`; reminder details render only once the server-side redacted metadata projection is ready.
- **No tool catalog endpoint**: `GET /api/v1/tools` is not added; tools in the `official:` domain are read-only / removable only.
- **Channel isolation**: `OneBot`, `Feishu`, and `QQ Official` are displayed and filtered independently, and `official:` protections are unchanged.
- **Same-origin, strict CSP, memory-only bearer token**: no plugin marketplace, no online static config rewriting, and no browser self-maintenance.

## Frontend development and screenshots

See [frontend/README.md](../frontend/README.md) for typecheck, unit tests, OpenAPI drift checks, gzip budget checks, and the E2E suite. To refresh the four 1440 × 900 screenshots under `docs/assets/ui/`, run from `frontend/` with `SOLEN_PREVIEW_DIR=../docs/assets/ui npm run test:e2e`; `SOLEN_HEADED=1` shows the browser window.
