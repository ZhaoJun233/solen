# Legacy Migration Guide (`solen migrate-from-botagent`)

`solen migrate-from-botagent` performs an offline, selective, **read-only** migration from a legacy BotAgent database (`botagent.db`, schema `v14..=v20`) and an optional legacy `.env` file (`BOTAGENT_*`) into a fresh Solen data directory.

## Scope and guarantees

- **Supported source versions**: `botagent.db` `PRAGMA user_version` must be within `v14..=v20` (inclusive). Older or newer versions, corrupted databases (`PRAGMA integrity_check` not `ok`), missing required columns, or conflicting output paths fail closed before any target write.
- **Strictly read-only source**: the legacy database is opened read-only and never mutated. The receipt records source SHA-256 digests before and after, the isolated snapshot digest, and `source_unchanged`.
- **Fresh target only**: `--output-dir` must be a non-existent directory in an independent subtree outside the source database's parent directory tree: it must not equal or live under `dirname(source-db)`, must not be an ancestor containing the source database, and must not contain `..` components. Apply stages and verifies a complete target before publishing it atomically under `--output-dir`. The root contains `config.toml`, `migration-report.json` and the `data/` directory with `data/solen.db` and, when generated locally, `data/master.key`. On Unix the root and `data/` use mode `0700` and these files use `0600`.
- **Target schema vs imported tables**: Solen creates the 11 core target tables (`meta`, `settings`, `secrets`, `model_providers`, `conversations`, `messages`, `conversation_summaries`, `memory_facts`, `access_rules`, `inbound_dedup`, `token_budget_attempts`) plus `scheduled_jobs` only when built with the `reminders` feature. Legacy rows are actually copied into `meta`, `settings`, `secrets`, `model_providers`, `conversations`, `messages`, `memory_facts`, `access_rules`, and `inbound_dedup`, plus `scheduled_jobs` when `reminders` is enabled; `conversation_summaries` and `token_budget_attempts` start empty and receive no legacy rows. Retired workbench, CAS configuration, entertainment/plugin tables, and heavy archives are intentionally skipped and reported per table.
- **Secrets**: unknown secret envelopes abort apply by default (`FailClosed`); `--skip-unreadable-secrets` is an explicit operator opt-out. The receipt lists credential names only, never values.
- **History**: archived history is excluded by default; `--include-archived` imports archived history while still excluding recalls.
- **No network**: migration is fully offline and performs no remote calls.

## Usage

```bash
# Read-only preflight (default): validate schema, counts and mapping without writing target files.
# The output directory must not exist and must live outside /path/to/legacy/.
solen migrate-from-botagent \
  --source-db /path/to/legacy/botagent.db \
  --source-env /path/to/legacy/.env \
  --output-dir /path/to/fresh-solen-data

# Apply: write a fresh target directory after verification
solen migrate-from-botagent \
  --source-db /path/to/legacy/botagent.db \
  --source-env /path/to/legacy/.env \
  --output-dir /path/to/fresh-solen-data \
  --apply

# Optional flags
#   --include-archived            import archived history (recalls still excluded)
#   --skip-unreadable-secrets     warn and skip unknown secret envelopes instead of aborting apply
#   --format json                 complete machine-readable receipt (default: text summary)
```

- `--source-db` (required): path to the legacy `botagent.db`; opened strictly read-only.
- `--source-env` (optional): path to the legacy `.env` with `BOTAGENT_*` variables mapped into `config.toml`.
- `--output-dir` (required): fresh directory for the new `solen.db` and `config.toml`; it must not exist and must sit outside the source database's parent directory tree (for example, `/path/to/fresh-solen-data` beside `/path/to/legacy/`).
- `--dry-run` (default) / `--apply`: explicit preflight vs. apply; the two flags conflict.
- `--include-archived`, `--skip-unreadable-secrets`, `--format text|json`: optional behavior and receipt format.

## Receipt and verification

The complete deterministic receipt (`migration-report.json` in apply mode, or stdout otherwise) is emitted by `--format json`; the default `--format text` prints only a summary (scope, schema and digests, non-core source tables, per-target counters, and warnings, per `crates/solen_cli/src/lib.rs:462-514`). The JSON receipt contains:

- source schema version and source/snapshot SHA-256 digests with `source_unchanged`;
- per-target table reconciliation (`migrated_rows`, `skipped_rows`, `deduplicated_rows`, `conflict_resolved_rows`);
- complete source table inventory (core / auxiliary / retired / absent / unknown, with counts only);
- metadata key and environment variable inventories by mapped / retired / unknown names (no values);
- migrated and skipped credential names plus structured warning counters.

No receipt field carries chat content, secret values, or arbitrary filesystem paths.

## Related documentation

- [Deployment and legacy cutover scripts](../deploy/README.md)
