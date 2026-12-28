//! Layer 1 storage kernel for Solen (`solen.db`, `SQLite` WAL dual-pool, AEAD secrets, `aster-fs`
//! exclusive instance lock, `VACUUM INTO` hot backups, TOML/env config loading, and selective
//! read-only migration preflight).

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

pub mod config_error;
pub mod legacy_migrate;
pub mod lock;
pub mod migration;
pub mod secrets;
pub mod store;

use solen_core::config::{ConfigError, EnvOverrides, PortPolicy, SolenConfig, StorageConfig};
use solen_core::migration::{LegacyMigrationSpec, MigrationSpecError};
use solen_core::ports::{ReadinessProbe, StoragePort};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub use legacy_migrate::{LegacyMigrationError, migrate_from_botagent};
pub use lock::{INSTANCE_LOCK_FILENAME, InstanceLock, LockError, restrict_file_permissions_0600};
pub use migration::{CURRENT_SCHEMA_VERSION, META_KEY_SCHEMA_VERSION, SolenMigrator};
pub use secrets::{
    ENV_MASTER_KEY, EnvLookupFn, MASTER_KEY_FILENAME, MasterKeySource, SecretCipher,
    SecretEnvelopeError, resolve_env_secret_ref,
};
pub use store::{DEFAULT_READER_POOL_SIZE, SolenStorage, StorageError, StorageOpenOptions};

/// Resolved filesystem layout under `<data_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageLayout {
    data_dir: PathBuf,
    database_path: PathBuf,
    database_display: String,
}

impl StorageLayout {
    /// Builds a [`StorageLayout`] from validated [`StorageConfig`].
    #[must_use]
    pub fn from_config(config: &StorageConfig) -> Self {
        let database_path = config.database_path();
        let database_display = database_path.display().to_string();
        Self {
            data_dir: config.data_dir.clone(),
            database_path,
            database_display,
        }
    }

    /// Returns the runtime data root directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the active `SQLite` file path (`<data_dir>/solen.db`).
    #[must_use]
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }
}

impl StoragePort for StorageLayout {
    fn database_location(&self) -> &str {
        &self.database_display
    }
}

impl ReadinessProbe for StorageLayout {
    fn component_name(&self) -> &'static str {
        "storage"
    }

    fn is_ready(&self) -> bool {
        !self.data_dir.as_os_str().is_empty()
    }
}

/// Errors produced when reading, parsing, or validating [`SolenConfig`] in Layer 1.
#[derive(Debug, Error)]
pub enum ConfigLoadError {
    /// Failed to read configuration file from disk.
    #[error("failed to read config file '{path}': {source}")]
    ReadFile {
        /// File path that could not be read.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax or unknown field (Fail-Closed).
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(config_error::TomlLocation),
    /// Pure domain validation or `SOLEN_*` override error.
    #[error(transparent)]
    Validate(#[from] ConfigError),
}

/// Errors produced when validating a legacy migration plan on disk.
#[derive(Debug, Error)]
pub enum MigrationPreflightError {
    /// Static contract validation failed.
    #[error(transparent)]
    InvalidSpec(#[from] MigrationSpecError),
    /// Legacy source database file does not exist or is not a regular file.
    #[error("legacy source database '{path}' does not exist or is not a file")]
    MissingSourceDb {
        /// Missing source path.
        path: PathBuf,
    },
    /// Optional legacy `.env` file was specified but does not exist.
    #[error("legacy source env file '{path}' does not exist or is not a file")]
    MissingSourceEnv {
        /// Missing env file path.
        path: PathBuf,
    },
}

/// Captures supported `SOLEN_*` overrides from the current process environment (Layer 1 IO).
#[must_use]
pub fn env_overrides_from_process() -> EnvOverrides {
    EnvOverrides {
        bind_host: std::env::var("SOLEN_BIND_HOST").ok(),
        port: std::env::var("SOLEN_PORT").ok(),
        data_dir: std::env::var("SOLEN_DATA_DIR").ok(),
        log_level: std::env::var("SOLEN_LOG_LEVEL").ok(),
        control_token_ref: std::env::var("SOLEN_CONTROL_TOKEN_REF").ok(),
        control_token: std::env::var("SOLEN_CONTROL_TOKEN").ok(),
    }
}

/// Parses optional raw TOML content (or defaults when `None`), applies `SOLEN_*` overrides,
/// and validates all invariants.
///
/// # Errors
/// Returns [`ConfigLoadError`] on TOML parse, override, or validation failure.
pub fn load_config_from_str(
    raw_toml: Option<&str>,
    env: &EnvOverrides,
    port_policy: PortPolicy,
) -> Result<SolenConfig, ConfigLoadError> {
    let parsed = match raw_toml {
        Some(raw) => toml::from_str::<SolenConfig>(raw)?,
        None => SolenConfig::default(),
    };
    Ok(parsed.finalize(env, port_policy)?)
}

/// Loads [`SolenConfig`] from an optional TOML file on disk, applies `SOLEN_*` overrides, and
/// validates all invariants.
///
/// # Errors
/// Returns [`ConfigLoadError`] on file read, TOML parse, env override, or validation failure.
pub fn load_config_file(
    path: Option<&Path>,
    env: &EnvOverrides,
    port_policy: PortPolicy,
) -> Result<SolenConfig, ConfigLoadError> {
    let raw = path
        .map(|p| {
            std::fs::read_to_string(p).map_err(|source| ConfigLoadError::ReadFile {
                path: p.to_owned(),
                source,
            })
        })
        .transpose()?;
    let config = load_config_from_str(raw.as_deref(), env, port_policy)?;
    legacy_migrate::check_destination(path, env, &config)?;
    Ok(config)
}

/// Resolves a possibly non-existent filesystem path by canonicalizing its deepest existing ancestor.
pub(crate) fn resolve_path_without_creating(path: &Path) -> Result<PathBuf, std::io::Error> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = absolute.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !current.exists() {
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
    }
    let mut resolved = if current.exists() {
        std::fs::canonicalize(current)?
    } else {
        current.to_path_buf()
    };
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

/// Read-only preflight check for `solen migrate-from-botagent`.
///
/// # Errors
/// Returns [`MigrationPreflightError`] when paths fail validation, collide with the source
/// database or its parent directory, or when source files are missing.
pub fn preflight_legacy_migration(
    spec: &LegacyMigrationSpec,
) -> Result<(), MigrationPreflightError> {
    spec.validate()?;
    if !spec.source_db.is_file() {
        return Err(MigrationPreflightError::MissingSourceDb {
            path: spec.source_db.clone(),
        });
    }
    if let Some(env_path) = &spec.source_env
        && !env_path.is_file()
    {
        return Err(MigrationPreflightError::MissingSourceEnv {
            path: env_path.clone(),
        });
    }
    if let (Ok(canonical_source), Ok(resolved_out)) = (
        std::fs::canonicalize(&spec.source_db),
        resolve_path_without_creating(&spec.output_dir),
    ) {
        let target_db = resolved_out.join(solen_core::DATABASE_FILENAME);
        let same_parent = canonical_source
            .parent()
            .is_some_and(|parent| parent == resolved_out.as_path());
        if resolved_out == canonical_source || target_db == canonical_source || same_parent {
            return Err(MigrationPreflightError::InvalidSpec(
                MigrationSpecError::OutputConflictsWithSource,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    use aster_forge_crypto::MasterKey;
    use aster_forge_utils::time::SystemClock;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    use solen_core::channel::{ChannelKind, ConversationKey};
    use solen_core::config::{EnvOverrides, PortPolicy, ProviderProtocol, StorageConfig};
    use solen_core::migration::{LegacyMigrationSpec, MigrationMode};
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, ConfigRepo, ConversationRecord, ConversationRepo,
        ConversationSummary, DedupRepo, DedupStatus, MemoryFact, MemoryRepo, ModelProviderRecord,
        ModelProviderRepo, ReadinessProbe, SecretStore, SecretValue, StoragePort, StoredMessage,
    };
    use tempfile::TempDir;

    use super::{
        ConfigLoadError, LockError, MasterKeySource, MigrationPreflightError, SecretCipher,
        SolenStorage, StorageError, StorageLayout, StorageOpenOptions, load_config_from_str,
        preflight_legacy_migration,
    };

    fn test_master_key() -> MasterKey {
        MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
    }

    #[test]
    fn layout_resolves_solen_db() {
        let layout = StorageLayout::from_config(&StorageConfig {
            data_dir: PathBuf::from("runtime-test"),
        });
        assert_eq!(layout.data_dir(), PathBuf::from("runtime-test").as_path());
        assert!(layout.database_location().ends_with("solen.db"));
        assert!(layout.is_ready());
    }

    #[test]
    fn toml_loader_accepts_example_and_rejects_unknown_fields_fail_closed() {
        let valid_toml = r#"
[server]
bind_host = "127.0.0.1"
port = 18245

[storage]
data_dir = "./data"

[logging]
level = "info"

[[logging.outputs]]
kind = "console"
format = "text"
"#;
        let cfg = load_config_from_str(
            Some(valid_toml),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        );
        assert!(cfg.is_ok(), "example config should parse: {cfg:?}");

        let unknown = load_config_from_str(
            Some("[server]\nunknown_flag = true\n"),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        );
        assert!(matches!(unknown, Err(ConfigLoadError::ParseToml(_))));
    }

    #[test]
    fn preflight_rejects_missing_legacy_db() {
        let spec = LegacyMigrationSpec {
            source_db: PathBuf::from("nonexistent-botagent-10001.db"),
            source_env: None,
            output_dir: PathBuf::from("out-solen-10001"),
            mode: MigrationMode::DryRun,
        };
        assert!(matches!(
            preflight_legacy_migration(&spec),
            Err(MigrationPreflightError::MissingSourceDb { .. })
        ));

        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let same_dir = LegacyMigrationSpec {
            source_db: manifest,
            source_env: None,
            output_dir: PathBuf::from("."),
            mode: MigrationMode::DryRun,
        };
        assert!(matches!(
            preflight_legacy_migration(&same_dir),
            Err(MigrationPreflightError::InvalidSpec(
                solen_core::migration::MigrationSpecError::OutputConflictsWithSource
            ))
        ));
    }

    #[tokio::test]
    async fn wal_dual_pool_pragmas_and_concurrent_writes_have_zero_sqlite_busy() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");

        assert!(storage.is_ready());
        assert!(storage.is_read_write_split());

        // Verify WAL mode and foreign_keys pragma.
        let mode_row = storage
            .writer()
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "PRAGMA journal_mode;",
            ))
            .await
            .expect("journal_mode query")
            .expect("journal_mode row");
        let mode: String = mode_row.try_get_by_index(0).expect("mode str");
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let conv_key = ConversationKey::parse("local:stress-10001").expect("key");
        storage
            .upsert(&ConversationRecord {
                conversation_key: conv_key.clone(),
                channel_kind: ChannelKind::Local,
                title_masked: "stress".to_owned(),
                persona_id: None,
                model_override: None,
                pacing_json: None,
                muted: false,
                last_active_unix: 1_700_000_000,
            })
            .await
            .expect("upsert conv");

        // Concurrent write stress: 48 tasks writing simultaneously through single writer.
        let mut handles = Vec::new();
        for idx in 0_i64..48_i64 {
            let store = storage.clone();
            let key = conv_key.clone();
            handles.push(tokio::spawn(async move {
                let msg = StoredMessage {
                    id: 0,
                    conversation_key: key,
                    platform_msg_id: Some(format!("msg-{idx}")),
                    sender_id: format!("user-{idx}"),
                    sender_name: "synthetic".to_owned(),
                    role: "user".to_owned(),
                    content: format!("payload-{idx}"),
                    is_self: false,
                    created_unix: 1_700_000_000_i64.saturating_add(idx),
                };
                store.append_message(&msg).await
            }));
        }
        for handle in handles {
            let res = handle.await.expect("join write task");
            assert!(res.is_ok(), "concurrent write failed: {res:?}");
        }

        let recent = storage
            .recent_messages(&conv_key, 100)
            .await
            .expect("read recent");
        assert_eq!(recent.len(), 48);

        // Conditional unique index rejects duplicate non-null platform_msg_id.
        let dup = storage
            .append_message(&StoredMessage {
                id: 0,
                conversation_key: conv_key.clone(),
                platform_msg_id: Some("msg-0".to_owned()),
                sender_id: "user-0".to_owned(),
                sender_name: "synthetic".to_owned(),
                role: "user".to_owned(),
                content: "dup".to_owned(),
                is_self: false,
                created_unix: 1_700_000_999,
            })
            .await;
        assert!(dup.is_err(), "duplicate platform_msg_id must fail");

        storage
            .checkpoint_and_close()
            .await
            .expect("checkpoint close");
    }

    #[tokio::test]
    async fn instance_lock_rejects_double_open_and_newer_schema_version_fails_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let opts = StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        };
        let first = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts.clone())
            .await
            .expect("first open");

        // Second concurrent open on the same data_dir must fail closed with AlreadyLocked.
        let second =
            SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts.clone()).await;
        assert!(
            matches!(
                second,
                Err(StorageError::Lock(LockError::AlreadyLocked { .. }))
            ),
            "expected AlreadyLocked, got: {second:?}"
        );

        // Bump meta.schema_version to 99 to simulate a DB created by a newer binary.
        first
            .writer()
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "UPDATE meta SET value = '99' WHERE key = 'schema_version'",
            ))
            .await
            .expect("bump schema_version");
        first.checkpoint_and_close().await.expect("close first");

        let reopened = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts).await;
        assert!(
            matches!(
                reopened,
                Err(StorageError::SchemaVersionTooNew {
                    found: 99,
                    supported: crate::CURRENT_SCHEMA_VERSION
                })
            ),
            "expected SchemaVersionTooNew, got: {reopened:?}"
        );
    }

    #[tokio::test]
    async fn secrets_aead_roundtrip_dual_track_env_and_zero_plaintext_leakage() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let mut fake_env = BTreeMap::new();
        fake_env.insert(
            "SYNTHETIC_API_KEY".to_owned(),
            "sk-env-secret-10001".to_owned(),
        );
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                env_lookup: Some(SecretCipher::map_env_lookup(fake_env)),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let secret = SecretValue::new("sk-db-supersecret-10001");
        assert!(!format!("{secret:?}").contains("supersecret"));
        storage
            .put("openai_primary", &secret, 1_700_000_000)
            .await
            .expect("put secret");

        // Raw DB envelope must NEVER contain plaintext secret.
        let raw_row = storage
            .reader()
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT envelope FROM secrets WHERE name = ?",
                vec!["openai_primary".into()],
            ))
            .await
            .expect("query raw envelope")
            .expect("envelope row");
        let raw_envelope: String = raw_row.try_get_by_index(0).expect("envelope string");
        assert!(!raw_envelope.contains("supersecret"));
        assert!(!raw_envelope.contains("10001"));

        // Decrypt roundtrip.
        let resolved = storage
            .resolve("openai_primary")
            .await
            .expect("resolve db secret")
            .expect("some secret");
        assert_eq!(resolved.expose(), "sk-db-supersecret-10001");

        // Dual-track `${ENV_VAR}` resolution.
        let from_env = storage
            .resolve("${SYNTHETIC_API_KEY}")
            .await
            .expect("resolve env secret")
            .expect("some env secret");
        assert_eq!(from_env.expose(), "sk-env-secret-10001");

        let names = storage.list_names().await.expect("list names");
        assert_eq!(names, vec!["openai_primary".to_owned()]);

        storage
            .delete("openai_primary")
            .await
            .expect("delete secret");
        assert!(
            storage
                .resolve("openai_primary")
                .await
                .expect("resolve deleted")
                .is_none()
        );

        storage.checkpoint_and_close().await.expect("close");
    }

    async fn assert_hostile_queries(storage: &SolenStorage, private_scope: ConversationKey) {
        // Adversarial NUL / control-byte queries must never fail with SQLite Error 1.
        for hostile in [
            "a\0b",
            "abc\0def",
            "\0\0\0",
            "\"a\0b\"",
            "coffee\0",
            "foo\x01bar\x07baz",
        ] {
            let res = storage
                .search_facts(&private_scope, hostile, 10)
                .await
                .expect("hostile NUL/control query must not trigger sqlite error");
            assert!(res.iter().all(|f| f.scope_key == private_scope));
        }
        let nul_coffee = storage
            .search_facts(&private_scope, "cof\0fee", 10)
            .await
            .expect("NUL-stripped coffee search");
        assert_eq!(nul_coffee.len(), 1);
    }

    #[tokio::test]
    async fn fts5_memory_is_strictly_isolated_by_scope_key() {
        use solen_core::error::SolenError;
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let private_scope = ConversationKey::parse("group:10001").expect("private");
        let other_group = ConversationKey::parse("group:10002").expect("other group");
        let official_scope = ConversationKey::parse("official:group:10001").expect("official");

        storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: private_scope.clone(),
                subject_id: Some("u1".to_owned()),
                category: "preference".to_owned(),
                content: "User prefers pour-over Ethiopian coffee beans".to_owned(),
                updated_unix: 1_700_000_010,
            })
            .await
            .expect("write private fact");
        storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: other_group,
                subject_id: Some("u2".to_owned()),
                category: "preference".to_owned(),
                content: "User prefers dark roast coffee in group two".to_owned(),
                updated_unix: 1_700_000_020,
            })
            .await
            .expect("write other group fact");
        let denied = storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: official_scope.clone(),
                subject_id: Some("u3".to_owned()),
                category: "preference".to_owned(),
                content: "Official channel mentions coffee schedule".to_owned(),
                updated_unix: 1_700_000_030,
            })
            .await
            .expect_err("official write");
        assert!(matches!(
            denied,
            SolenError::PolicyDenied {
                reason: "official_memory_write_forbidden",
                ..
            }
        ));
        storage.writer().execute_raw(Statement::from_string(DatabaseBackend::Sqlite,
            "INSERT INTO memory_facts(scope_key,category,content,updated_unix) VALUES('official:group:10001','preference','historical coffee',1700000030)"
        )).await.expect("legacy fact");

        // Search inside `group:10001` must return ONLY its own fact (zero cross-group or official: leak).
        let hits = storage
            .search_facts(&private_scope, "coffee", 10)
            .await
            .expect("fts5 search");
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits.first().map(|f| f.scope_key.as_str()),
            Some("group:10001")
        );

        for result in [
            storage.search_facts(&official_scope, "coffee", 10).await,
            storage.list_facts(&official_scope, 10).await,
        ] {
            assert!(matches!(
                result,
                Err(SolenError::PolicyDenied {
                    reason: "official_memory_read_forbidden",
                    ..
                })
            ));
        }

        assert_hostile_queries(&storage, private_scope).await;
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn atomic_alias_dedup_race_no_partial_writes_and_exact_release() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let keys = ["event:a".to_owned(), "message:b".to_owned()];
        let aliases = ["event:c".to_owned(), "message:b".to_owned()];
        let ch = ChannelKind::Feishu;
        let (first, second) = tokio::join!(
            storage.record_if_all_new(ch, &keys, 201),
            storage.record_if_all_new(ch, &keys, 201)
        );
        assert!(matches!(
            (first.expect("first"), second.expect("second")),
            (DedupStatus::Fresh, DedupStatus::Duplicate)
                | (DedupStatus::Duplicate, DedupStatus::Fresh)
        ));
        assert_eq!(
            storage
                .record_if_all_new(ch, &aliases, 202)
                .await
                .expect("alias"),
            DedupStatus::Duplicate
        );
        storage
            .release_keys_if_seen(ch, &keys, 202)
            .await
            .expect("different timestamp");
        assert_eq!(
            storage
                .record_if_new(ch, "event:c", 202)
                .await
                .expect("no partial"),
            DedupStatus::Fresh
        );
        assert_eq!(storage.prune_before(202).await.expect("both retained"), 2);
        storage
            .release_keys_if_seen(ch, &aliases, 202)
            .await
            .expect("release");
        assert_eq!(storage.prune_before(203).await.expect("released"), 0);

        storage.checkpoint_and_close().await.expect("close");
    }
    #[tokio::test]
    async fn core_repos_dedup_config_access_and_providers_roundtrip() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let private_scope = ConversationKey::parse("group:10001").expect("private");
        assert_eq!(
            storage
                .record_if_new(ChannelKind::Local, "evt-1", 100)
                .await
                .expect("fresh dedup"),
            DedupStatus::Fresh
        );
        assert_eq!(
            storage
                .record_if_new(ChannelKind::Local, "evt-1", 101)
                .await
                .expect("dup dedup"),
            DedupStatus::Duplicate
        );
        assert_eq!(storage.prune_before(200).await.expect("prune"), 1);
        storage
            .set_setting("global", "reply_mode", &serde_json::json!("concise"), 100)
            .await
            .expect("set setting");
        assert_eq!(
            storage
                .get_setting("global", "reply_mode")
                .await
                .expect("get setting"),
            Some(serde_json::json!("concise"))
        );

        storage
            .upsert_rule(&AccessRule {
                scope_key: private_scope.as_str().to_owned(),
                principal_id: "u1".to_owned(),
                role: PrincipalRole::Admin,
                direct_allowlisted: false,
                allowed_tools: vec!["websearch".to_owned()],
                updated_unix: 100,
            })
            .await
            .expect("upsert rule");
        let resolved_rule = storage
            .resolve_access(&private_scope, "u1")
            .await
            .expect("resolve rule")
            .expect("rule exists");
        assert_eq!(resolved_rule.role, PrincipalRole::Admin);

        storage
            .upsert_provider(&ModelProviderRecord {
                id: "openai-primary".to_owned(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: "https://api.example.com/v1".to_owned(),
                default_model: "gpt-4o-mini".to_owned(),
                api_key_ref: Some("${OPENAI_API_KEY}".to_owned()),
                priority: 10,
                supports_vision: true,
                enabled: true,
                updated_unix: 100,
            })
            .await
            .expect("upsert provider");
        assert_eq!(
            storage
                .list_enabled_providers()
                .await
                .expect("list providers")
                .len(),
            1
        );
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn summary_watermark_is_monotone_and_activity_preserves_mute() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open");
        let key = ConversationKey::parse("local:summary").expect("key");
        storage
            .touch(&key, ChannelKind::Local, "scope".to_owned(), 1)
            .await
            .expect("create");
        storage
            .set_muted(&key, solen_core::ports::MuteState::Muted)
            .await
            .expect("mute");
        storage
            .touch(&key, ChannelKind::Local, "stale".to_owned(), 2)
            .await
            .expect("activity");
        let current = storage.get(&key).await.expect("read").expect("scope");
        assert!(current.muted);
        assert_eq!(current.last_active_unix, 2);
        assert_eq!(current.title_masked, "scope");
        for (id, text) in [(8, "new"), (4, "old"), (8, "equal")] {
            storage
                .upsert_summary(&ConversationSummary {
                    conversation_key: key.clone(),
                    summary_text: text.to_owned(),
                    covered_until_msg_id: id,
                    updated_unix: id,
                })
                .await
                .expect("save");
        }
        let saved = storage
            .get_summary(&key)
            .await
            .expect("read")
            .expect("summary");
        assert_eq!(saved.covered_until_msg_id, 8);
        assert_eq!(saved.summary_text, "new");
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn vacuum_into_hot_backup_preserves_integrity_and_blocks_overwrite() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let private_scope = ConversationKey::parse("group:10001").expect("private");
        storage
            .upsert(&ConversationRecord {
                conversation_key: private_scope.clone(),
                channel_kind: ChannelKind::QqPrivate,
                title_masked: "g1".to_owned(),
                persona_id: None,
                model_override: None,
                pacing_json: None,
                muted: false,
                last_active_unix: 100,
            })
            .await
            .expect("upsert conv");
        storage
            .upsert_summary(&ConversationSummary {
                conversation_key: private_scope.clone(),
                summary_text: "Discussed coffee".to_owned(),
                covered_until_msg_id: 5,
                updated_unix: 105,
            })
            .await
            .expect("upsert summary");
        assert_eq!(
            storage
                .get_summary(&private_scope)
                .await
                .expect("get summary")
                .map(|s| s.covered_until_msg_id),
            Some(5)
        );
        storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: private_scope.clone(),
                subject_id: Some("u1".to_owned()),
                category: "note".to_owned(),
                content: "Backup verification coffee note".to_owned(),
                updated_unix: 106,
            })
            .await
            .expect("write fact");

        let overwrite_err = storage.backup_to(storage.layout().database_path()).await;
        assert!(matches!(
            overwrite_err,
            Err(StorageError::InvalidBackupTarget { .. })
        ));
        let backup_dir = TempDir::new().expect("backup dir");
        let backup_file = backup_dir.path().join("solen.db");
        storage
            .backup_to(&backup_file)
            .await
            .expect("online VACUUM INTO backup");
        assert!(backup_file.is_file());
        storage.checkpoint_and_close().await.expect("close primary");

        let restored = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: backup_dir.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("reopen backup db");
        let restored_hits = restored
            .search_facts(&private_scope, "coffee", 10)
            .await
            .expect("search in backup");
        assert_eq!(restored_hits.len(), 1);
        restored.checkpoint_and_close().await.expect("close backup");
    }

    #[tokio::test]
    async fn backup_rejects_wal_sidecar_paths_including_windows_case_variants() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        for name in ["solen.db-wal", "solen.db-shm", "solen.db-journal"] {
            assert!(matches!(
                storage.backup_to(&tmp.path().join(name)).await,
                Err(StorageError::InvalidBackupTarget { .. })
            ));
        }
        #[cfg(windows)]
        for name in [
            "SOLEN.DB",
            "SOLEN.DB-WAL",
            "SOLEN.DB-SHM",
            "SOLEN.DB-JOURNAL",
        ] {
            assert!(matches!(
                storage.backup_to(&tmp.path().join(name)).await,
                Err(StorageError::InvalidBackupTarget { .. })
            ));
        }
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn reader_pool_applies_all_pragmas_on_every_connection() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                reader_pool_size: 4,
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let mut tasks = Vec::with_capacity(4);
        for _ in 0..4 {
            let reader = storage.reader().clone();
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                use sea_orm::sqlx::Row as _;
                let pool = reader.get_sqlite_connection_pool();
                let mut conn = pool.acquire().await.expect("acquire reader conn");
                // Hold all 4 pool connections simultaneously so each slot is distinct.
                b.wait().await;
                let busy: i64 = sea_orm::sqlx::query("PRAGMA busy_timeout;")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("busy_timeout")
                    .get(0);
                let query_only: i64 = sea_orm::sqlx::query("PRAGMA query_only;")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("query_only")
                    .get(0);
                let temp_store: i64 = sea_orm::sqlx::query("PRAGMA temp_store;")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("temp_store")
                    .get(0);
                let mmap_size: i64 = sea_orm::sqlx::query("PRAGMA mmap_size;")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("mmap_size")
                    .get(0);
                (busy, query_only, temp_store, mmap_size)
            }));
        }
        for handle in tasks {
            let (busy, query_only, temp_store, mmap_size) = handle.await.expect("join reader task");
            assert_eq!(busy, 5_000);
            assert_eq!(query_only, 1);
            assert_eq!(temp_store, 2);
            assert_eq!(mmap_size, 33_554_432);
        }
        storage.checkpoint_and_close().await.expect("close");
    }

    #[cfg(feature = "reminders")]
    async fn seed_reminder_test_jobs(
        storage: &SolenStorage,
        conv_a: &ConversationKey,
        conv_b: &ConversationKey,
    ) {
        use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};

        let jobs = [
            NewScheduledJob {
                id: "job-once-1".to_owned(),
                conversation_key: conv_a.clone(),
                created_by: "owner".to_owned(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 1_000,
                payload_text: "Take break".to_owned(),
                now_unix: 900,
            },
            NewScheduledJob {
                id: "job-cron-1".to_owned(),
                conversation_key: conv_a.clone(),
                created_by: "owner".to_owned(),
                schedule_kind: ScheduleKind::Cron,
                cron_expr: Some("*/15 * * * *".to_owned()),
                next_run_at: 900,
                payload_text: "Check status".to_owned(),
                now_unix: 800,
            },
            NewScheduledJob {
                id: "job-b-1".to_owned(),
                conversation_key: conv_b.clone(),
                created_by: "owner".to_owned(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 2_000,
                payload_text: "Other conversation reminder".to_owned(),
                now_unix: 900,
            },
        ];
        for job in &jobs {
            storage.create_job(job).await.expect("create job");
        }
        let mut legacy = jobs
            .into_iter()
            .find(|j| j.schedule_kind == ScheduleKind::Cron)
            .expect("cron");
        legacy.id = "legacy".into();
        legacy.conversation_key = ConversationKey::parse("OffICial:group:10001").expect("key");
        assert!(matches!(
            storage.create_job(&legacy).await,
            Err(solen_core::error::SolenError::PolicyDenied {
                reason: "official_reminder_forbidden",
                ..
            })
        ));
        storage.writer().execute_raw(Statement::from_string(DatabaseBackend::Sqlite,
            "INSERT INTO scheduled_jobs(id,conversation_key,created_by,schedule_kind,cron_expr,next_run_at,payload_text,enabled,created_at,updated_at) SELECT 'legacy','OffICial:group:10001',created_by,schedule_kind,cron_expr,next_run_at,payload_text,enabled,created_at,updated_at FROM scheduled_jobs WHERE id='job-cron-1'"
        )).await.expect("seed legacy cron");
    }

    #[cfg(feature = "reminders")]
    #[tokio::test]
    async fn scheduled_jobs_persist_across_restart_isolate_conversations_and_claim_atomically() {
        use solen_core::ports::ReminderStorePort;

        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let opts = StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        };
        let storage = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts.clone())
            .await
            .expect("open storage");

        let conv_a = ConversationKey::parse("local:rem-a").expect("conv a");
        let conv_b = ConversationKey::parse("local:rem-b").expect("conv b");
        seed_reminder_test_jobs(&storage, &conv_a, &conv_b).await;

        storage
            .checkpoint_and_close()
            .await
            .expect("close before restart");
        let reopened = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts)
            .await
            .expect("reopen storage");

        assert_eq!(
            reopened
                .list_jobs_for_conversation(&conv_a)
                .await
                .expect("list conv_a")
                .len(),
            2
        );
        assert!(
            !reopened
                .cancel_job_for_conversation(&conv_a, "job-b-1", 950)
                .await
                .expect("cross-conv cancel")
        );
        assert!(
            reopened
                .cancel_job_for_conversation(&conv_b, "job-b-1", 950)
                .await
                .expect("owner conv cancel")
        );
        assert!(
            reopened
                .list_jobs_for_conversation(&conv_b)
                .await
                .expect("list conv_b")
                .is_empty()
        );

        assert_eq!(
            reopened
                .claim_due_jobs(1_000, 10)
                .await
                .expect("claim due")
                .len(),
            2
        );
        assert!(
            reopened
                .claim_due_jobs(1_000, 10)
                .await
                .expect("no double fire")
                .is_empty()
        );

        let remaining_a = reopened
            .list_jobs_for_conversation(&conv_a)
            .await
            .expect("remaining conv_a");
        assert_eq!(remaining_a.len(), 1);
        assert_eq!(
            remaining_a.first().map(|j| (j.id.as_str(), j.next_run_at)),
            Some(("job-cron-1", 1_800))
        );
        assert!(reopened.reader().query_one_raw(Statement::from_string(DatabaseBackend::Sqlite,
            "SELECT id FROM scheduled_jobs WHERE id='legacy' AND enabled=0 AND updated_at=1000 AND last_run_at IS NULL AND next_run_at=900"
        )).await.expect("check disabled").is_some());
        let second_cron = reopened
            .claim_due_jobs(1_800, 10)
            .await
            .expect("second cron");
        assert_eq!(second_cron.first().map(|j| j.next_run_at), Some(2_700));
        reopened.checkpoint_and_close().await.expect("final close");
    }

    #[tokio::test]
    async fn revocation_watermarks_are_monotonic_and_persistent() {
        use solen_core::ports::RevocationStore;
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let opts = StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        };
        let storage = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts.clone())
            .await
            .expect("open");
        storage
            .advance_revocation("official:group:g", 500)
            .await
            .expect("advance");
        storage
            .advance_revocation("official:group:g", 300)
            .await
            .expect("lower watermark ignored");
        storage
            .advance_revocation("official:dm:u", 100)
            .await
            .expect("advance dm");
        let expected = vec![
            ("official:dm:u".to_owned(), 100),
            ("official:group:g".to_owned(), 500),
        ];
        assert_eq!(storage.load_revocations().await.expect("load"), expected);
        storage.checkpoint_and_close().await.expect("close");
        let reopened = SolenStorage::open_with_options(&cfg, Arc::new(SystemClock), opts)
            .await
            .expect("reopen");
        assert_eq!(reopened.load_revocations().await.expect("reload"), expected);
        reopened
            .writer()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO settings(scope_key,key,value_json,updated_unix) VALUES(?,?,?,?)",
                vec![
                    crate::store::REVOCATION_SCOPE.into(),
                    "official:group:bad".into(),
                    "not-json".into(),
                    1_i64.into(),
                ],
            ))
            .await
            .expect("corrupt watermark");
        assert!(
            reopened.load_revocations().await.is_err(),
            "corrupt watermarks must fail closed"
        );
        reopened.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn commit_revisions_advance_for_secrets_rules_and_conversations() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let storage = SolenStorage::open_with_options(
            &cfg,
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");

        let secret_0 = storage.credential_revision().expect("tracked");
        storage
            .put("revFixture", &SecretValue::new("original"), 1)
            .await
            .expect("put");
        let secret_1 = storage.credential_revision().expect("tracked");
        storage.delete("revFixture").await.expect("delete");
        let secret_2 = storage.credential_revision().expect("tracked");
        storage
            .put("revFixture", &SecretValue::new("original"), 2)
            .await
            .expect("restore");
        let secret_3 = storage.credential_revision().expect("tracked");
        assert!(secret_0 < secret_1 && secret_1 < secret_2 && secret_2 < secret_3);

        let key = ConversationKey::parse("local:rev-10001").expect("key");
        let access_0 = storage.access_revision().await.expect("access revision");
        let rule = AccessRule {
            scope_key: key.as_str().to_owned(),
            principal_id: "*".into(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix: 1,
        };
        storage.upsert_rule(&rule).await.expect("upsert rule");
        let access_1 = storage.access_revision().await.expect("access revision");
        assert_ne!(access_0, access_1);
        assert!(
            storage
                .delete_rule(key.as_str(), "*")
                .await
                .expect("delete rule")
        );
        let access_2 = storage.access_revision().await.expect("access revision");
        assert_ne!(access_1, access_2);

        let conv_0 = storage
            .conversation_revision(&key)
            .await
            .expect("revision")
            .expect("tracked");
        storage
            .touch(&key, ChannelKind::Local, "fixture".into(), 10)
            .await
            .expect("touch");
        let conv_1 = storage
            .conversation_revision(&key)
            .await
            .expect("revision")
            .expect("tracked");
        let mut record = storage.get(&key).await.expect("get").expect("record");
        record.pacing_json = Some("{}".into());
        storage.upsert(&record).await.expect("upsert");
        let conv_2 = storage
            .conversation_revision(&key)
            .await
            .expect("revision")
            .expect("tracked");
        storage
            .set_muted(&key, solen_core::ports::MuteState::Muted)
            .await
            .expect("mute");
        let conv_3 = storage
            .conversation_revision(&key)
            .await
            .expect("revision")
            .expect("tracked");
        assert!(conv_0 < conv_1 && conv_1 < conv_2 && conv_2 < conv_3);
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn queued_secret_writes_advance_commit_revision_only_on_commit() {
        use aster_forge_db::transaction::{begin_write, rollback};
        use std::task::{Context, Poll, Waker};

        let tmp = TempDir::new().expect("tempdir");
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");
        let initial = SecretValue::new("initial");
        storage.put("fixture", &initial, 10).await.expect("put");
        let revision_1 = storage.credential_revision().expect("tracked");

        let mut context = Context::from_waker(Waker::noop());
        let hold = begin_write(storage.writer()).await.expect("hold writer");
        let mut queued_put = Box::pin(storage.put("fixture", &initial, 11));
        assert!(matches!(
            std::future::Future::poll(queued_put.as_mut(), &mut context),
            Poll::Pending
        ));
        // Queued writes are not commits: reads still see the old value and the old revision.
        assert_eq!(storage.credential_revision(), Some(revision_1));
        assert!(
            storage
                .resolve("fixture")
                .await
                .expect("resolve")
                .is_some_and(|value| value.expose() == "initial")
        );
        let never = SecretValue::new("never");
        let mut dropped_put = Box::pin(storage.put("fixture", &never, 12));
        assert!(matches!(
            std::future::Future::poll(dropped_put.as_mut(), &mut context),
            Poll::Pending
        ));
        drop(dropped_put);
        assert_eq!(storage.credential_revision(), Some(revision_1));

        rollback(hold).await.expect("release writer");
        queued_put.await.expect("same-value put");
        assert!(
            storage
                .resolve("fixture")
                .await
                .expect("resolve")
                .is_some_and(|value| value.expose() == "initial")
        );
        let revision_2 = storage.credential_revision().expect("tracked");
        assert!(revision_2 > revision_1);

        let hold = begin_write(storage.writer()).await.expect("hold writer");
        let mut queued_delete = Box::pin(storage.delete("fixture"));
        assert!(matches!(
            std::future::Future::poll(queued_delete.as_mut(), &mut context),
            Poll::Pending
        ));
        assert_eq!(storage.credential_revision(), Some(revision_2));
        assert!(
            storage
                .resolve("fixture")
                .await
                .expect("resolve")
                .is_some_and(|value| value.expose() == "initial")
        );
        rollback(hold).await.expect("release writer");
        queued_delete.await.expect("delete");
        assert!(storage.resolve("fixture").await.expect("resolve").is_none());
        let revision_3 = storage.credential_revision().expect("tracked");
        assert!(revision_3 > revision_2);

        // Restoring the original value still advances the commit revision.
        storage.put("fixture", &initial, 12).await.expect("restore");
        assert!(
            storage
                .resolve("fixture")
                .await
                .expect("resolve")
                .is_some_and(|value| value.expose() == "initial")
        );
        let revision_4 = storage.credential_revision().expect("tracked");
        assert!(revision_4 > revision_3);

        // Rejected writes leave the committed revision untouched.
        assert!(storage.put("invalid name ", &initial, 13).await.is_err());
        assert!(storage.delete("${INVALID}").await.is_err());
        assert_eq!(storage.credential_revision(), Some(revision_4));
        storage.checkpoint_and_close().await.expect("close");
    }

    struct WriteWakeup(tokio::sync::Notify);
    impl std::task::Wake for WriteWakeup {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }
    async fn poll_until_commit_gate<F: std::future::Future + ?Sized>(
        mut future: std::pin::Pin<&mut F>,
        gate: &crate::store::test_support::CommitGate,
    ) {
        let notify = Arc::new(WriteWakeup(tokio::sync::Notify::new()));
        loop {
            {
                let waker = std::task::Waker::from(Arc::clone(&notify));
                let mut context = std::task::Context::from_waker(&waker);
                assert!(
                    std::future::Future::poll(future.as_mut(), &mut context).is_pending(),
                    "credential write completed before the commit gate released"
                );
            }
            if gate.entered() {
                return;
            }
            tokio::select! {
                () = notify.0.notified() => {}
                () = gate.wait_entered() => {}
            }
        }
    }
    async fn durable_credential_revision(storage: &SolenStorage) -> u64 {
        storage
            .get_setting("credential_revisions", "revision")
            .await
            .expect("durable revision")
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn dropped_committed_writes_sync_revision_while_cancelled_and_failed_writes_do_not() {
        use aster_forge_db::transaction::{begin_write, rollback};
        use std::future::Future;
        use std::task::{Context, Poll};

        use crate::store::test_support::CommitGate;

        let tmp = TempDir::new().expect("tempdir");
        let mut storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");
        let original = SecretValue::new("original");
        storage.put("fixture", &original, 10).await.expect("seed");
        let initial = durable_credential_revision(&storage).await;

        // Same-value write driven until the commit is durable and paused before its in-memory
        // revision update, then dropped without polling the write future again.
        let gate = CommitGate::new();
        storage.set_commit_gate(Some(Arc::clone(&gate)));
        let mut put = Box::pin(storage.put("fixture", &original, 11));
        poll_until_commit_gate(put.as_mut(), &gate).await;
        let after_same = durable_credential_revision(&storage).await;
        assert_eq!(after_same, initial + 1);
        drop(put);
        gate.release();
        tokio::time::timeout(std::time::Duration::from_secs(10), gate.wait_completed())
            .await
            .expect("commit gate completion");
        storage.set_commit_gate(None);
        assert_eq!(storage.credential_revision(), Some(after_same));
        assert!(
            storage
                .resolve("fixture")
                .await
                .expect("resolve")
                .is_some_and(|value| value.expose() == "original")
        );

        // Queued cancellation never reaches commit and must not advance the revision.
        let hold = begin_write(storage.writer()).await.expect("hold writer");
        let mut cancelled = Box::pin(storage.delete("fixture"));
        assert!(matches!(
            Future::poll(
                cancelled.as_mut(),
                &mut Context::from_waker(std::task::Waker::noop())
            ),
            Poll::Pending
        ));
        drop(cancelled);
        rollback(hold).await.expect("release writer");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(storage.credential_revision(), Some(after_same));
        assert!(storage.resolve("fixture").await.expect("resolve").is_some());

        // Delete committed through the same dropped-acknowledgement path still becomes visible.
        let gate = CommitGate::new();
        storage.set_commit_gate(Some(Arc::clone(&gate)));
        let mut delete = Box::pin(storage.delete("fixture"));
        poll_until_commit_gate(delete.as_mut(), &gate).await;
        let after_delete = durable_credential_revision(&storage).await;
        assert_eq!(after_delete, after_same + 1);
        drop(delete);
        gate.release();
        tokio::time::timeout(std::time::Duration::from_secs(10), gate.wait_completed())
            .await
            .expect("commit gate completion");
        storage.set_commit_gate(None);
        assert_eq!(storage.credential_revision(), Some(after_delete));
        assert!(storage.resolve("fixture").await.expect("resolve").is_none());

        // Rejected transactions roll back without advancing the revision.
        storage
            .writer()
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "CREATE TRIGGER fail_rev BEFORE UPDATE ON settings \
                 WHEN OLD.scope_key='credential_revisions' \
                 BEGIN SELECT RAISE(ABORT, 'synthetic'); END",
            ))
            .await
            .expect("trigger");
        let rejected = SecretValue::new("never");
        assert!(storage.put("fixture", &rejected, 12).await.is_err());
        assert!(storage.delete("fixture").await.is_err());
        assert_eq!(storage.credential_revision(), Some(after_delete));
        assert!(storage.resolve("fixture").await.expect("resolve").is_none());
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn credential_commit_window_exposes_unstable_revision_until_applied() {
        use crate::store::CREDENTIAL_REVISION_UNSTABLE;
        use crate::store::test_support::CommitGate;

        let tmp = TempDir::new().expect("tempdir");
        let mut storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");
        let original = SecretValue::new("original");
        storage.put("fixture", &original, 10).await.expect("seed");
        let stable = storage.credential_revision().expect("tracked");
        assert_ne!(stable, CREDENTIAL_REVISION_UNSTABLE);

        let gate = CommitGate::new();
        storage.set_commit_gate(Some(Arc::clone(&gate)));
        let mut put = Box::pin(storage.put("fixture", &original, 11));
        poll_until_commit_gate(put.as_mut(), &gate).await;
        let durable = durable_credential_revision(&storage).await;
        assert_eq!(durable, stable + 1);
        // Durable revision is visible while the in-memory revision is still behind; the
        // unstable marker must prevent caches from trusting pre-commit observations.
        assert_eq!(
            storage.credential_revision(),
            Some(CREDENTIAL_REVISION_UNSTABLE)
        );
        drop(put);
        gate.release();
        tokio::time::timeout(std::time::Duration::from_secs(10), gate.wait_completed())
            .await
            .expect("commit gate completion");
        storage.set_commit_gate(None);
        assert_eq!(storage.credential_revision(), Some(durable));

        // Rejected transactions roll back without exposing or advancing the revision.
        storage
            .writer()
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "CREATE TRIGGER fail_rev BEFORE UPDATE ON settings \
                 WHEN OLD.scope_key='credential_revisions' \
                 BEGIN SELECT RAISE(ABORT, 'synthetic'); END",
            ))
            .await
            .expect("trigger");
        assert!(storage.put("fixture", &original, 12).await.is_err());
        assert!(storage.delete("fixture").await.is_err());
        assert_eq!(storage.credential_revision(), Some(durable));
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn close_gate_rejects_new_operations_before_pool_shutdown_completes() {
        use aster_forge_db::transaction::{begin_write, rollback};

        let tmp = TempDir::new().expect("tempdir");
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");
        let survivor = storage.clone();
        let rule = AccessRule {
            scope_key: "feishu:group:room".to_owned(),
            principal_id: "*".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 100,
        };
        survivor.upsert_rule(&rule).await.expect("seed rule");
        assert_eq!(survivor.list_rules().await.expect("read rules").len(), 1);

        // Hold the sole writer connection so close blocks after engaging the gate.
        let held = begin_write(storage.writer()).await.expect("hold writer");
        let closer = storage.clone();
        let close_task = tokio::spawn(async move { closer.checkpoint_and_close().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while survivor.list_rules().await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("close gate engaged while writer lease is held");
        assert!(survivor.list_rules().await.is_err());
        let write = AccessRule {
            principal_id: "ou_other".to_owned(),
            ..rule.clone()
        };
        assert!(survivor.upsert_rule(&write).await.is_err());
        assert!(survivor.resolve("fixture").await.is_err());
        assert!(!survivor.is_ready());

        rollback(held).await.expect("release writer");
        tokio::time::timeout(std::time::Duration::from_secs(5), close_task)
            .await
            .expect("close bounded")
            .expect("close join")
            .expect("close result");
        assert!(survivor.upsert_rule(&write).await.is_err());
        assert!(survivor.list_rules().await.is_err());
        assert!(matches!(
            survivor
                .backup_to(&tmp.path().join("rejected-backup.db"))
                .await,
            Err(StorageError::Closed)
        ));
    }

    #[tokio::test]
    async fn credential_revision_survives_reopen() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
        };
        let open = || {
            SolenStorage::open_with_options(
                &cfg,
                Arc::new(SystemClock),
                StorageOpenOptions {
                    master_key: MasterKeySource::Explicit(test_master_key()),
                    ..StorageOpenOptions::default()
                },
            )
        };
        let storage = open().await.expect("open solen storage");
        let value = SecretValue::new("initial");
        storage.put("fixture", &value, 10).await.expect("put");
        let committed = storage.credential_revision().expect("tracked");
        assert!(committed > 0);
        storage.checkpoint_and_close().await.expect("close");

        let reopened = open().await.expect("reopen solen storage");
        assert_eq!(reopened.credential_revision(), Some(committed));
        reopened
            .put("fixture", &value, 11)
            .await
            .expect("same-value put");
        let advanced = reopened.credential_revision().expect("tracked");
        assert!(advanced > committed);
        reopened.checkpoint_and_close().await.expect("close");
    }
}

#[cfg(test)]
mod r9_storage_regressions {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};
    use std::time::Duration;

    use aster_forge_db::transaction::{begin_write, rollback};
    use aster_forge_utils::time::SystemClock;
    use solen_core::channel::{ChannelKind, ConversationKey};
    use solen_core::config::StorageConfig;
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, ConfigRepo, ConversationPatch, ConversationRepo, FieldPatch,
        MuteState, SecretStore, SecretValue,
    };
    use tempfile::TempDir;
    use tokio::sync::Notify;

    use crate::store::test_support::CommitGate;

    use super::{MasterKeySource, SolenStorage, StorageOpenOptions};

    struct PollWake(Notify);

    impl Wake for PollWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    async fn open_storage() -> (TempDir, SolenStorage) {
        let tmp = TempDir::new().expect("tempdir");
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(
                    aster_forge_crypto::MasterKey::new(
                        "solen-synthetic-master-key-10001-abcdef0123456789",
                    )
                    .expect("valid key"),
                ),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open solen storage");
        (tmp, storage)
    }

    async fn durable_credential_revision(storage: &SolenStorage) -> u64 {
        storage
            .get_setting("credential_revisions", "revision")
            .await
            .expect("durable revision")
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    }

    enum Visible<'a> {
        Muted(&'a ConversationKey),
        Patched(&'a ConversationKey, &'a str),
        Rule(&'a ConversationKey, &'a str, PrincipalRole),
        RuleGone(&'a ConversationKey, &'a str),
    }

    async fn is_visible(storage: &SolenStorage, check: &Visible<'_>) -> bool {
        match check {
            Visible::Muted(key) => storage
                .get(key)
                .await
                .ok()
                .flatten()
                .is_some_and(|record| record.muted),
            Visible::Patched(key, persona) => storage
                .get(key)
                .await
                .ok()
                .flatten()
                .is_some_and(|record| record.persona_id.as_deref() == Some(*persona)),
            Visible::Rule(key, principal, role) => storage
                .resolve_access(key, principal)
                .await
                .ok()
                .flatten()
                .is_some_and(|rule| rule.role == *role),
            Visible::RuleGone(key, principal) => storage
                .resolve_access(key, principal)
                .await
                .ok()
                .flatten()
                .is_none(),
        }
    }

    fn arm_commit_gate(storage: &mut SolenStorage) -> Arc<CommitGate> {
        let gate = CommitGate::new();
        storage.set_commit_gate(Some(Arc::clone(&gate)));
        gate
    }

    // Polls the mutation until its durable commit is paused at the test-only commit gate before
    // the in-memory policy revision settles, so dropping it deterministically loses the tail.
    async fn drive_pending_until<F: Future + ?Sized>(
        storage: &SolenStorage,
        mut future: Pin<&mut F>,
        check: &Visible<'_>,
        gate: &CommitGate,
    ) {
        let notify = Arc::new(PollWake(Notify::new()));
        loop {
            {
                let waker = Waker::from(Arc::clone(&notify));
                assert!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending(),
                    "mutation completed before the commit gate entered"
                );
            }
            if gate.entered() {
                break;
            }
            tokio::select! {
                () = notify.0.notified() => {}
                () = gate.wait_entered() => {}
            }
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("bounded deadline");
        while !is_visible(storage, check).await {
            assert!(
                tokio::time::Instant::now() < deadline,
                "mutation did not become visible"
            );
            tokio::task::yield_now().await;
        }
    }

    fn assert_unstable(mut token: impl FnMut() -> Option<u64>, baseline: u64) {
        let first = token().expect("unstable token");
        let second = token().expect("unstable token");
        assert_ne!(first, baseline);
        assert_ne!(first, second);
    }

    fn assert_stable_changed(mut token: impl FnMut() -> Option<u64>, baseline: u64) -> u64 {
        let first = token().expect("stable token");
        let second = token().expect("stable token");
        assert_eq!(first, second);
        assert_ne!(first, baseline);
        first
    }

    #[tokio::test]
    async fn unconfirmed_credential_commit_stays_unstable_until_durable_readback() {
        let (_tmp, mut storage) = open_storage().await;
        let value = SecretValue::new("same");
        storage.put("fixture", &value, 10).await.expect("seed");
        let initial = durable_credential_revision(&storage).await;

        // A detached commit task queued on a separate runtime that is dropped before it runs
        // leaves the armed ticket unconfirmed even though the durable revision advanced. The gate
        // keeps the write pending until the runtime is dropped regardless of SQLite scheduling.
        let gate = CommitGate::new();
        storage.set_commit_gate(Some(Arc::clone(&gate)));
        let delayed = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("delayed runtime");
        let mut put = Box::pin(storage.put("fixture", &value, 11));
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("bounded deadline");
        loop {
            let notify = Arc::new(PollWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&notify));
            let polled = {
                let _entered = delayed.enter();
                put.as_mut().poll(&mut Context::from_waker(&waker))
            };
            assert!(
                polled.is_pending(),
                "commit completed before delayed executor drop"
            );
            let wait_durable = async {
                loop {
                    if durable_credential_revision(&storage).await == initial.saturating_add(1) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                () = notify.0.notified() => {}
                () = wait_durable => break,
                () = tokio::time::sleep_until(deadline) => panic!("credential commit did not become durable"),
            }
            if durable_credential_revision(&storage).await == initial.saturating_add(1) {
                break;
            }
        }
        drop(put);
        assert!(delayed.metrics().num_alive_tasks() > 0);
        tokio::task::spawn_blocking(move || drop(delayed))
            .await
            .expect("drop delayed runtime");
        storage.set_commit_gate(None);

        assert_eq!(
            storage.credential_revision(),
            Some(crate::store::CREDENTIAL_REVISION_UNSTABLE)
        );
        let durable = durable_credential_revision(&storage).await;
        assert_eq!(durable, initial.saturating_add(1));
        assert!(storage.resolve("fixture").await.expect("resolve").is_some());
        assert_eq!(storage.credential_revision(), Some(durable));
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn dropped_policy_mutations_stay_unstable_until_readback() {
        let (_tmp, mut storage) = open_storage().await;
        let key = ConversationKey::parse("feishu:group:room").expect("key");
        storage
            .touch(&key, ChannelKind::Feishu, "fixture".into(), 100)
            .await
            .expect("touch");
        let conv_baseline = storage
            .sync_conversation_revision(&key)
            .expect("conversation token");
        let rules_baseline = storage.sync_access_revision().expect("access token");

        let gate = arm_commit_gate(&mut storage);
        let mut write = storage.set_muted(&key, MuteState::Muted);
        drive_pending_until(&storage, write.as_mut(), &Visible::Muted(&key), &gate).await;
        assert_unstable(|| storage.sync_conversation_revision(&key), conv_baseline);
        drop(write);
        storage.set_commit_gate(None);
        assert_unstable(|| storage.sync_conversation_revision(&key), conv_baseline);
        assert!(storage.get(&key).await.expect("get").expect("record").muted);
        let mute_revision =
            assert_stable_changed(|| storage.sync_conversation_revision(&key), conv_baseline);

        let patch = ConversationPatch {
            persona_id: FieldPatch::Set("persona-fixture".into()),
            ..ConversationPatch::default()
        };
        let gate = arm_commit_gate(&mut storage);
        let mut write = storage.patch_conversation(&key, &patch);
        drive_pending_until(
            &storage,
            write.as_mut(),
            &Visible::Patched(&key, "persona-fixture"),
            &gate,
        )
        .await;
        assert_unstable(|| storage.sync_conversation_revision(&key), mute_revision);
        drop(write);
        storage.set_commit_gate(None);
        assert_unstable(|| storage.sync_conversation_revision(&key), mute_revision);
        assert_eq!(
            storage
                .get(&key)
                .await
                .expect("get")
                .expect("record")
                .persona_id
                .as_deref(),
            Some("persona-fixture")
        );
        let patch_revision =
            assert_stable_changed(|| storage.sync_conversation_revision(&key), mute_revision);

        let rule = AccessRule {
            scope_key: key.as_str().into(),
            principal_id: "ou_user".into(),
            role: PrincipalRole::Admin,
            direct_allowlisted: false,
            allowed_tools: vec!["lookup".into()],
            updated_unix: 100,
        };
        let gate = arm_commit_gate(&mut storage);
        let mut write = storage.upsert_rule(&rule);
        drive_pending_until(
            &storage,
            write.as_mut(),
            &Visible::Rule(&key, "ou_user", PrincipalRole::Admin),
            &gate,
        )
        .await;
        assert_unstable(|| storage.sync_access_revision(), rules_baseline);
        drop(write);
        storage.set_commit_gate(None);
        assert_unstable(|| storage.sync_access_revision(), rules_baseline);
        assert!(
            storage
                .list_rules()
                .await
                .expect("list rules")
                .iter()
                .any(|rule| rule.principal_id == "ou_user" && rule.role == PrincipalRole::Admin)
        );
        let rule_revision =
            assert_stable_changed(|| storage.sync_access_revision(), rules_baseline);

        let gate = arm_commit_gate(&mut storage);
        let mut write = storage.delete_rule(key.as_str(), "ou_user");
        drive_pending_until(
            &storage,
            write.as_mut(),
            &Visible::RuleGone(&key, "ou_user"),
            &gate,
        )
        .await;
        assert_unstable(|| storage.sync_access_revision(), rule_revision);
        drop(write);
        storage.set_commit_gate(None);
        assert_unstable(|| storage.sync_access_revision(), rule_revision);
        assert!(storage.list_rules().await.expect("list rules").is_empty());
        let _delete_revision =
            assert_stable_changed(|| storage.sync_access_revision(), rule_revision);
        assert_ne!(patch_revision, mute_revision);
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn cancelled_uncommitted_policy_mutations_do_not_advance_or_poison() {
        let (_tmp, storage) = open_storage().await;
        let key = ConversationKey::parse("feishu:group:room").expect("key");
        storage
            .touch(&key, ChannelKind::Feishu, "fixture".into(), 100)
            .await
            .expect("touch");
        let conv_baseline = storage
            .sync_conversation_revision(&key)
            .expect("conversation token");
        let rules_baseline = storage.sync_access_revision().expect("access token");

        let held = begin_write(storage.writer()).await.expect("hold writer");
        let mut write = storage.set_muted(&key, MuteState::Muted);
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_unstable(|| storage.sync_conversation_revision(&key), conv_baseline);
        drop(write);
        rollback(held).await.expect("release writer");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            storage.sync_conversation_revision(&key),
            Some(conv_baseline)
        );
        assert!(!storage.get(&key).await.expect("get").expect("record").muted);

        let held = begin_write(storage.writer()).await.expect("hold writer");
        let rule = AccessRule {
            scope_key: key.as_str().into(),
            principal_id: "ou_user".into(),
            role: PrincipalRole::Admin,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 100,
        };
        let mut write = storage.upsert_rule(&rule);
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_unstable(|| storage.sync_access_revision(), rules_baseline);
        drop(write);
        rollback(held).await.expect("release writer");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(storage.sync_access_revision(), Some(rules_baseline));
        assert!(storage.list_rules().await.expect("list rules").is_empty());
        storage.checkpoint_and_close().await.expect("close");
    }
}
