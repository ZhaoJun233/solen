# Legacy Migration Guide (`solen migrate-from-botagent`)

`solen migrate-from-botagent` performs an offline, selective, **read-only** migration from a legacy BotAgent database (`botagent.db`, schema `v14..=v20`) and an optional legacy `.env` file (`BOTAGENT_*`) into a fresh Solen data directory.

## Scope and guarantees

- **Supported source versions**: `botagent.db` `PRAGMA user_version` must be within `v14..=v20` (inclusive). Older or newer versions, corrupted databases (`PRAGMA integrity_check` not `ok`), missing required columns, or conflicting output paths fail closed before any target write.
- **Strictly read-only source**: the legacy database is opened read-only and never mutated. The receipt records source SHA-256 digests before and after, the isolated snapshot digest, and `source_unchanged`.
- **Fresh target only**: the output directory must not coincide with the source database or its parent directory, and an existing output path is rejected. Apply stages and verifies a complete target before publishing it atomically as `solen.db`, `config.toml`, and `migration-report.json` (mode `0600`).
- **Core data only**: imports the 10 core Solen tables (`meta`, `settings`, `secrets`, `model_providers`, `conversations`, `messages`, `conversation_summaries`, `memory_facts`, `access_rules`, `inbound_dedup`) plus optional `scheduled_jobs` when the `reminders` feature is enabled. Retired workbench, CAS configuration, entertainment/plugin tables, and heavy archives are intentionally skipped and reported per table.
- **Secrets**: unknown secret envelopes abort apply by default (`FailClosed`); `--skip-unreadable-secrets` is an explicit operator opt-out. The receipt lists credential names only, never values.
- **History**: archived history is excluded by default; `--include-archived` imports archived history while still excluding recalls.
- **No network**: migration is fully offline and performs no remote calls.

## Usage

```bash
# Read-only preflight (default): validate schema, counts and mapping without writing target files
solen migrate-from-botagent \
  --source-db /path/to/botagent.db \
  --source-env /path/to/.env \
  --output-dir /path/to/fresh-solen-data

# Apply: write a fresh target directory after verification
solen migrate-from-botagent \
  --source-db /path/to/botagent.db \
  --source-env /path/to/.env \
  --output-dir /path/to/fresh-solen-data \
  --apply

# Optional flags
#   --include-archived            import archived history (recalls still excluded)
#   --skip-unreadable-secrets     warn and skip unknown secret envelopes instead of aborting apply
#   --format json                 machine-readable receipt (default: text)
```

- `--source-db` (required): path to the legacy `botagent.db`; opened strictly read-only.
- `--source-env` (optional): path to the legacy `.env` with `BOTAGENT_*` variables mapped into `config.toml`.
- `--output-dir` (required): fresh directory for the new `solen.db` and `config.toml`.
- `--dry-run` (default) / `--apply`: explicit preflight vs. apply; the two flags conflict.
- `--include-archived`, `--skip-unreadable-secrets`, `--format text|json`: optional behavior and receipt format.

## Receipt and verification

The deterministic receipt (`migration-report.json` in apply mode, or stdout otherwise) contains:

- source schema version and source/snapshot SHA-256 digests with `source_unchanged`;
- per-target table reconciliation (`migrated_rows`, `skipped_rows`, `deduplicated_rows`, `conflict_resolved_rows`);
- complete source table inventory (core / auxiliary / retired / absent / unknown, with counts only);
- metadata key and environment variable inventories by mapped / retired / unknown names (no values);
- migrated and skipped credential names plus structured warning counters.

No receipt field carries chat content, secret values, or arbitrary filesystem paths.

## Related documentation

- [Deployment and legacy cutover scripts](../deploy/README.md)
- [RFC 0002: Pure Bot Assistant Architecture](rfcs/0002-solen-pure-bot-architecture.md)
- [Pure Bot Architecture Plan](architecture/PURE-BOT-ARCHITECTURE-PLAN.md)
