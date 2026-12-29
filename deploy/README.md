# Deployment (Linux)

Solen's default distribution is the headless daemon. The repository root ships `docker-compose.yml`, a zero-build stack for the published multi-arch (`linux/amd64`, `linux/arm64`) GHCR image. This directory holds the single-arch `deploy/docker-compose.solen.yml` template, the systemd unit, and the legacy BotAgent cutover scripts. See [docs/migration.md](../docs/migration.md) for the offline `solen migrate-from-botagent` CLI (`botagent.db` `v14..=v20`) and [docs/web-ui.md](../docs/web-ui.md) for the opt-in `web-ui` variant (default and `minimal` builds are fully headless).

## Root zero-build stack (`docker-compose.yml`)

The root template requires no compiler or hand-written config. It references `ghcr.io/zhaojun233/solen:${SOLEN_VERSION:-v0.1.0}` (override `SOLEN_VERSION` to pin another tag), creates a project-scoped default network, publishes only `127.0.0.1:${SOLEN_PORT:-18245}:18245`, and applies `user: 65532:65532`, `read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 128m`, and `pids_limit: 128` to both services.

- `solen-init` (one-shot, profile `init`) overrides the entrypoint to `/usr/local/bin/solen` and runs `solen init --non-interactive --owner cli-owner` as UID `65532` into the dedicated `solen-config` and `solen-data` volumes. It never runs during `docker compose up`.
- `solen` runs `solend` read-only with `solen-config:/etc/solen:ro` and `solen-data:/data` writable for SQLite WAL and the `0700` run directory and `0600` `run/solen.sock` UDS.
- `SOLEN_CONTROL_TOKEN` is required (`/api/v1/*` is a single-operator shared Bearer full-power management plane; generate it with `openssl rand -hex 32`). `LLM_API_KEY` is optional and only needed when `solen init` is given provider flags; OneBot, Feishu, and QQ Official channels stay disabled unless configured with their own credentials.
- After `docker compose up -d --wait`, run `solen doctor`, `status`, `rbac`, `backup`, and `chat` with `docker compose exec solen solen ...`; `doctor`, `backup`, and `chat` use the container-local UDS socket, while `status` probes the loopback HTTP endpoint.

```bash
export SOLEN_CONTROL_TOKEN="$(openssl rand -hex 32)"
docker compose run --rm solen-init
docker compose up -d --wait
docker compose exec solen solen doctor
```

## Upgrades, backups and recovery

Use a literal filesystem path for `storage.data_dir`, not a SQLite URL. `%20` means the three characters `%20`, not a space. If startup detects a possible database at a decoded path, stop all writers and preserve both directories for comparison. Do not merge them automatically.

1. Before upgrading, run `solen backup` to a new file outside the data directory. Check that `sqlite3 -readonly BACKUP 'PRAGMA integrity_check;'` returns `ok`. The snapshot covers only the database. Securely retain the configuration and matching `master.key` or external `SOLEN_MASTER_KEY` separately.
2. Stop `solend` before restoring. Graceful shutdown attempts a `TRUNCATE` WAL checkpoint, but readers can prevent completion. Check the shutdown logs and preserve the old directory intact, including any WAL. Never copy just the live `solen.db` or pair a restored snapshot with old WAL files.
3. Restore the verified snapshot as `solen.db` in a fresh directory owned by the service account (`0700` directory, `0600` database and key file). Restore the matching key and point the configuration at that directory. Run `solen doctor --offline` with that configuration before startup, then `solen doctor` and `solen status` after startup. For rollback, use the pre-upgrade snapshot with the previous version.

## Local image and legacy cutover prerequisites

Build on CI or a development machine, never on the small production host. Load the verified image locally and set `SOLEN_IMAGE` to its immutable ID. Use a trusted Linux host with Bash, Docker, GNU coreutils, awk, flock and curl. Use plain absolute paths without spaces or symlinks. Reserve a dedicated work directory in a trusted parent. The selected non-root UID:GID must already have read access to the source files and search access to their directories. Never change legacy permissions or mount legacy data for writing. Run all steps as the same operator.

## Fresh deployment boundary

For a fresh non-migrated service using `deploy/docker-compose.solen.yml`, use a **dedicated external network**, a pre-created data directory (mode `0700`), and a copy of the example config. The checked-in template defaults `SOLEN_DOCKER_NETWORK` to the legacy stack's shared network and `SOLEN_IMAGE` to `solen:local`; override both before use: create a dedicated external network, set `SOLEN_DOCKER_NETWORK` to that network, and set `SOLEN_IMAGE` to the verified immutable image ID. Never attach a fresh Solen service to the legacy shared network.

Copy `.env.solen.example` outside version control, mode `0600`. Supply a fresh random control token (e.g. 32 random bytes encoded as hex) via a secret manager. `/api/v1/*` is a single-operator shared Bearer full-power management plane: keep the published port on host loopback or behind a trusted same-origin HTTPS proxy, and recreate the container after token rotation. The systemd alternative uses a dedicated non-root `solen` account and a mode `0600` `/etc/solen/solen.env` containing only the token and environment references.

## Legacy cutover from BotAgent (retained)

For migration use the scripts instead of Compose. Export `LEGACY_DB`, `LEGACY_ENV`, `LEGACY_APP_CONTAINER`, `LEGACY_HEALTH_PORT`, `SOLEN_WORK_DIR`, `SOLEN_IMAGE`, `SOLEN_CONTROL_TOKEN` and optionally `SOLEN_UID_GID`, `SOLEN_DOCKER_NETWORK`, `SOLEN_PORT`, `SOLEN_GRACE_SECONDS`. The legacy environment must map to an enabled OneBot configuration. Provide referenced `ONEBOT_ACCESS_TOKEN`, `BOTAGENT_API_KEY` or `OPENAI_API_KEY` separately as needed. Never reuse a legacy panel token. Check the shadow report for additional required environment references before scheduling cutover. The offline migration step accepts legacy `botagent.db` schema versions `v14..=v20`.

1. Run `bash deploy/scripts/prepare-solen-host.sh`. Default identity is `65532:65532`; without root use `export SOLEN_UID_GID="$(id -u):$(id -g)"` as a non-root Docker operator.
2. Run `bash deploy/scripts/cutover-from-botagent.sh --stage shadow-dryrun --snapshot-db /offline/copy.db` against an independent frozen backup. The shadow has no external network and uses internal port 18246. Review the migration report under `staging/shadow-*`.
3. Freeze all other writers and keep inbound traffic paused. Run `bash deploy/scripts/cutover-from-botagent.sh --stage cutover`. The script stops the legacy writer and migrates afresh. Allow downtime for the full database copy. Verify readiness and OneBot before resuming traffic.
4. To revert, pause traffic and run `bash deploy/scripts/rollback-to-botagent.sh` with the same working directory and environment. This retains the stopped release and its data. New writes are not replayed to the legacy database. A hash mismatch requires manual investigation. Archive the private state and stopped container before another cutover. After an interrupted migration inspect any pending state before recovery; never execute state as shell code. Automatic recovery before state publication uses the original container ID and frozen hash in memory. Cutover creates the destination without starting it and records both full container IDs before startup. Rollback requires the new eight-field format and independent name and release-label matches; use the matching script for older releases. A missing, renamed, replaced or duplicated destination requires manual recovery. If another container occupies the name or the old identity differs, resolve that conflict manually first.

Before switching features, stop the process and take an offline backup. Both variants recognize existing core and full histories. A fresh minimal database has no job table; first full startup creates it. A minimal startup preserves existing jobs without running them. Review outstanding jobs before enabling reminders again. Minimal imports do not import legacy jobs retroactively. Restore the backup for a downgrade to a previous release.

Legacy cron defaults to Asia/Shanghai. The importer translates hour sets and shifts unrestricted-month weekday schedules (including ranges, lists and Sunday 7) to the previous UTC day when needed. Only successful conversions count toward `cron_timezone_converted_notice`. Unsupported time zones and complex shifts are stored disabled (`cron_timezone_review_disabled`); review the original schedule and recreate it in UTC before use.

## Build and verify a release

Use BuildKit on Linux amd64. Plain `docker build .` selects the headless target. For a specific release run `docker build --platform linux/amd64 --target TARGET -t solen:ci-smoke .` with the corresponding build argument before the final dot.

| Variant | Target | Build argument | Expect reminders | Expect Web UI |
| --- | --- | --- | --- | --- |
| default | headless | none | true | false |
| minimal | headless | `--build-arg SOLEN_CARGO_FLAGS=--no-default-features` | false | false |
| web | web | none | true | true |
| web-minimal | web | `--build-arg SOLEN_CARGO_FLAGS=--no-default-features` | false | true |

Headless builds skip Node and contain no UI. Web builds use the pinned Node image, verify every asset and copy only the two statically linked executables and runtime directories into distroless/static. Both targets use UID 65532. Supply `--read-only` at runtime and keep the data mount writable. The container listens on all interfaces. Compose publishes only on host loopback. Isolate the container network and expose the control plane only through a trusted same-origin HTTPS proxy or trusted tunnel. Keep `/ui/`, `/web/assets/` and `/api/v1/` off public webhook routes. Log only route templates, excluding raw URIs, queries, authorization headers and bodies: the OneBot reverse WebSocket endpoint accepts `access_token` as a URL query parameter for compatibility, so raw URI logging would leak it — prefer the Authorization header.

On GitHub-hosted Linux runners, run e.g. `bash deploy/scripts/ci-smoke.sh web --expect-reminders true --expect-web-ui true`. Positional variants retain their defaults. For web builds export the matching manifest with `docker build --target manifest --output type=local,dest=frontend/dist .` in a clean checkout or set `SOLEN_MANIFEST` to its exported path. Use only the synthetic fixture. The smoke checks the 200 metadata or 501 disabled response, redirect, CSP, cache policy, gzip and asset hashes. It requires an image under 50 MiB and three positive one-second VmRSS samples below 51200 KiB after the assets and status refresh. The reported idle peak excludes sustained load and other container memory. CI compares image, executable and idle RSS differences for each pair. The image delta includes the different runtime bases and linking modes.
