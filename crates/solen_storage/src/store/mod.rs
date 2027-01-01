//! `SQLite` WAL dual-pool persistence kernel implementing all Layer 0 storage ports.

mod access;
mod admin;
mod backup;
mod budget;
mod conversations;
#[cfg(test)]
pub(crate) use conversations::RETRY_GUARDED_WRITE;
mod dedup;
mod memory;
pub(crate) mod paths;
mod providers;
#[cfg(test)]
mod regression_tests;
#[cfg(feature = "reminders")]
mod reminders;
mod revisions;
mod secrets;
mod settings;
#[cfg(test)]
mod storage_tests;
#[cfg(test)]
pub(crate) use revisions::test_support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aster_forge_db::clock::{Clock, WaitBound};
use aster_forge_db::{DatabaseConfig, DatabaseErrorKind, DbError, DbOpenError};
use aster_forge_db_migration::ForgeMigrationsError;
use aster_forge_utils::time::TimeSource;
use aster_forge_utils::url::CredentialedUrl;
use sea_orm::sqlx;
use sea_orm::{
    ConnectOptions, ConnectionTrait, DatabaseBackend, DatabaseConnection, SqlxSqliteConnector,
    Statement, Value as SeaValue,
};
use solen_core::channel::ChannelKind;
use solen_core::config::StorageConfig;
use solen_core::error::SolenError;
use solen_core::ports::{ReadinessProbe, StoragePort};
use thiserror::Error;

use crate::StorageLayout;
use crate::lock::{InstanceLock, LockError};
use crate::migration::{CURRENT_SCHEMA_VERSION, read_schema_version, record_schema_version};
use crate::secrets::{EnvLookupFn, MasterKeySource, SecretCipher, SecretEnvelopeError};

use revisions::{CredentialRevisionState, PolicyRevisionState, read_secret_revision};

/// Settings-table scope holding durable channel revocation watermarks (no extra table).
pub(crate) const REVOCATION_SCOPE: &str = "channel_revocations";
/// Revision value exposed while a credential commit is in flight before its outcome is applied
/// to memory. Token caches must treat this as unstable and refuse to publish refresh results.
pub(crate) const CREDENTIAL_REVISION_UNSTABLE: u64 = u64::MAX;

/// Default `SQLite` read-only connection pool size (`mode=ro`, `query_only=ON`).
pub const DEFAULT_READER_POOL_SIZE: u32 = 4;

// The upstream writer hook owns WAL, NORMAL, foreign keys and the 15 s busy timeout.
const READER_PRAGMAS: &[&str] = &[
    "PRAGMA busy_timeout = 5000;",
    "PRAGMA synchronous = NORMAL;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA query_only = ON;",
    "PRAGMA temp_store = MEMORY;",
    "PRAGMA mmap_size = 33554432;",
];

/// Options controlling how [`SolenStorage`] opens `<data_dir>/solen.db`.
#[derive(Clone)]
pub struct StorageOpenOptions {
    /// Master key loading strategy for AEAD secret sealing.
    pub master_key: MasterKeySource,
    /// Optional environment variable lookup override (defaults to process env).
    pub env_lookup: Option<EnvLookupFn>,
    /// Maximum read-only connections in the split reader pool (clamped to `>= 1`).
    pub reader_pool_size: u32,
}

impl Default for StorageOpenOptions {
    fn default() -> Self {
        Self {
            master_key: MasterKeySource::EnvOrKeyFile,
            env_lookup: None,
            reader_pool_size: DEFAULT_READER_POOL_SIZE,
        }
    }
}

impl std::fmt::Debug for StorageOpenOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageOpenOptions")
            .field("master_key", &self.master_key)
            .field("has_custom_env_lookup", &self.env_lookup.is_some())
            .field("reader_pool_size", &self.reader_pool_size)
            .finish()
    }
}

/// Errors produced when opening, migrating, backing up, or closing [`SolenStorage`].
#[derive(Debug, Error)]
pub enum StorageError {
    /// Exclusive single-instance lock could not be acquired.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// AEAD master key or secret cipher setup failed.
    #[error(transparent)]
    Secrets(#[from] SecretEnvelopeError),
    /// Database schema version is newer than this binary supports (Fail-Closed).
    #[error(
        "database schema_version {found} is newer than supported version {supported}; refusing to start (Fail-Closed)"
    )]
    SchemaVersionTooNew {
        /// Schema version found in `meta`.
        found: u32,
        /// Highest schema version supported by this binary.
        supported: u32,
    },
    /// Database connection opening failed.
    #[error("failed to open sqlite database: {0}")]
    Open(#[source] Box<DbOpenError>),
    /// Forward migration execution failed.
    #[error("database migration failed: {0}")]
    Migration(#[source] Box<ForgeMigrationsError>),
    /// `SQLite` could not execute the shutdown checkpoint.
    #[error("WAL checkpoint execution failed: {0}")]
    Checkpoint(#[source] sqlx::Error),
    /// Runtime SQL execution or pool operation failed.
    #[error("database operation failed: {0}")]
    Database(#[source] Box<DbError>),
    /// Invalid hot-backup destination path (empty, existing, or colliding with active database).
    #[error("invalid backup destination '{path}': {reason}")]
    InvalidBackupTarget {
        /// Rejected target path.
        path: PathBuf,
        /// Safe validation reason.
        reason: &'static str,
    },
    /// Filesystem permission hardening or parent directory creation failed.
    #[error("storage filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Clock returned an unstorable timestamp.
    #[error("invalid wall clock reading: {0}")]
    Clock(#[from] aster_forge_utils::time::TimestampProblem),
    /// Storage operation refused because shutdown has begun and the instance is closed.
    #[error("storage is closed")]
    Closed,
    /// Post-backup `PRAGMA integrity_check(1)` failed and the corrupt artifact was removed.
    #[error("backup integrity verification failed for '{path}': {detail}")]
    BackupIntegrity {
        /// Backup artifact path.
        path: PathBuf,
        /// Safe diagnostic detail.
        detail: String,
    },
}

#[derive(Clone)]
struct StorageHandles {
    active: paths::ActiveFile,
    writer: DatabaseConnection,
    reader: DatabaseConnection,
    split_reader: bool,
}

impl StorageHandles {
    const fn writer(&self) -> &DatabaseConnection {
        &self.writer
    }

    const fn reader(&self) -> &DatabaseConnection {
        &self.reader
    }

    const fn is_sqlite_read_write_split(&self) -> bool {
        self.split_reader
    }

    async fn close(self) -> Result<(), StorageError> {
        // Close the read-only reader pool before the writer pool so the read-write connection is
        // last: `SQLite` deletes `-wal`/`-shm` on the final writer close, which fails on Windows
        // if a reader still has the shared-memory file mapped.
        let reader_res = if self.split_reader {
            self.reader.close().await.map_err(driver_close_error)
        } else {
            Ok(())
        };
        let writer_res = self.writer.close().await.map_err(driver_close_error);
        reader_res?;
        writer_res
    }
}

/// Active `SQLite` WAL dual-pool storage kernel holding the single-instance lock and AEAD cipher.
#[derive(Clone)]
pub struct SolenStorage {
    layout: StorageLayout,
    handles: StorageHandles,
    clock: Clock,
    pub(crate) cipher: SecretCipher,
    _instance_lock: Arc<InstanceLock>,
    ready: Arc<AtomicBool>,
    // In-process monotonic commit revisions so caches can reject stale credentials and policies.
    credential_revisions: Arc<Mutex<CredentialRevisionState>>,
    // Irreversible shutdown gate: once set, every operation on any clone fails closed.
    closed: Arc<AtomicBool>,
    // Serializes hot backup workers so concurrent calls cannot interleave VACUUM/publication.
    backup_gate: Arc<tokio::sync::Mutex<()>>,
    access_revision_state: Arc<Mutex<PolicyRevisionState>>,
    conversation_revisions: Arc<Mutex<BTreeMap<String, PolicyRevisionState>>>,
    #[cfg(test)]
    commit_gate: Option<Arc<test_support::CommitGate>>,
}

impl std::fmt::Debug for SolenStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SolenStorage")
            .field("database_path", &self.layout.database_path())
            .field("split_reader", &self.handles.is_sqlite_read_write_split())
            .field("ready", &self.ready.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl SolenStorage {
    /// Opens `<data_dir>/solen.db` with default options (`aster-fs` lock, WAL dual-pool, migrations,
    /// schema-version Fail-Closed check, and AEAD secret cipher).
    ///
    /// # Errors
    /// Returns [`StorageError`] on lock contention, newer schema version, weak master key, or DB fault.
    pub async fn open(
        config: &StorageConfig,
        time_source: Arc<dyn TimeSource>,
    ) -> Result<Self, StorageError> {
        Self::open_with_options(config, time_source, StorageOpenOptions::default()).await
    }

    /// Opens `<data_dir>/solen.db` with explicit [`StorageOpenOptions`].
    ///
    /// # Errors
    /// Returns [`StorageError`] on lock contention, newer schema version, weak master key, or DB fault.
    pub async fn open_with_options(
        config: &StorageConfig,
        time_source: Arc<dyn TimeSource>,
        options: StorageOpenOptions,
    ) -> Result<Self, StorageError> {
        let layout = paths::layout(&config.data_dir)?;
        let instance_lock = Arc::new(InstanceLock::acquire(layout.data_dir())?);
        let cipher =
            SecretCipher::initialize(layout.data_dir(), &options.master_key, options.env_lookup)?;

        let (active, db_url) = paths::prepare_database(layout.database_path())?;
        let db_cfg = DatabaseConfig {
            url: CredentialedUrl::from(db_url),
            pool_size: options.reader_pool_size.max(1),
            retry_count: 3,
        };

        let writer = db_cfg
            .opener()
            .open()
            .await
            .map_err(|err| StorageError::Open(Box::new(err)))?;

        active.check()?;
        if let Err(err) = paths::verify(writer.writer(), layout.database_path()).await {
            let _closed = writer.close().await;
            return Err(err);
        }

        // Fail-Closed check before touching any DDL when an existing DB is from a newer binary.
        match read_schema_version(writer.writer()).await {
            Ok(Some(found)) if found > CURRENT_SCHEMA_VERSION => {
                let _closed = writer.close().await;
                return Err(StorageError::SchemaVersionTooNew {
                    found,
                    supported: CURRENT_SCHEMA_VERSION,
                });
            }
            Ok(_) => {}
            Err(err) => {
                let _closed = writer.close().await;
                return Err(StorageError::Database(Box::new(DbError::Driver(
                    aster_forge_db::DriverError::new(aster_forge_db::DriverStage::Operation, err),
                ))));
            }
        }

        // Fail-Closed when existing ciphertext was sealed under a different key.
        if let Err(err) = verify_existing_secret_envelopes(writer.writer(), &cipher).await {
            let _closed = writer.close().await;
            return Err(err);
        }

        let clock = Clock::new(time_source);
        if let Err(err) = crate::migration::migrate(writer.writer(), clock.clone()).await {
            let _closed = writer.close().await;
            return Err(StorageError::Migration(Box::new(err)));
        }

        let now_unix = clock.now_unlocked(WaitBound::NoLock)?.timestamp();
        if let Err(err) = record_schema_version(writer.writer(), now_unix).await {
            let _closed = writer.close().await;
            return Err(StorageError::Database(Box::new(DbError::Driver(
                aster_forge_db::DriverError::new(aster_forge_db::DriverStage::Operation, err),
            ))));
        }

        let initial_secret_revision = match read_secret_revision(writer.writer()).await {
            Ok(revision) => revision,
            Err(err) => {
                let _closed = writer.close().await;
                return Err(err);
            }
        };

        // Open a dedicated read-only (`mode=ro`) pool whose `after_connect` hook applies all
        // reader PRAGMAs (`busy_timeout`, `query_only`, `temp_store`, `mmap_size`, ...) to every
        // connection opened or recycled by the pool.
        let reader_conn =
            match open_sqlite_reader_pool(layout.database_path(), options.reader_pool_size.max(1))
                .await
            {
                Ok(conn) => conn,
                Err(err) => {
                    let _closed = writer.close().await;
                    return Err(err);
                }
            };
        let handles = StorageHandles {
            active,
            writer: writer.writer().clone(),
            reader: reader_conn,
            split_reader: true,
        };

        aster_forge_logging::info!(
            db_path = %layout.database_path().display(),
            split_reader = handles.is_sqlite_read_write_split(),
            schema_version = CURRENT_SCHEMA_VERSION,
            "solen storage initialized"
        );

        Ok(Self {
            layout,
            handles,
            clock,
            cipher,
            _instance_lock: instance_lock,
            ready: Arc::new(AtomicBool::new(true)),
            credential_revisions: Arc::new(Mutex::new(CredentialRevisionState::new(
                initial_secret_revision,
            ))),
            closed: Arc::new(AtomicBool::new(false)),
            backup_gate: Arc::new(tokio::sync::Mutex::new(())),
            access_revision_state: Arc::new(Mutex::new(PolicyRevisionState::default())),
            conversation_revisions: Arc::new(Mutex::new(BTreeMap::new())),
            #[cfg(test)]
            commit_gate: None,
        })
    }

    /// Returns the resolved filesystem layout.
    #[must_use]
    pub const fn layout(&self) -> &StorageLayout {
        &self.layout
    }

    /// Returns `true` when the file-backed `SQLite` split reader pool is active.
    #[must_use]
    pub fn is_read_write_split(&self) -> bool {
        self.handles.is_sqlite_read_write_split()
    }

    /// Returns the single writer connection (primarily for diagnostic verification).
    #[must_use]
    pub fn writer(&self) -> &DatabaseConnection {
        self.handles.writer()
    }

    /// Returns the read-only reader pool connection.
    #[must_use]
    pub fn reader(&self) -> &DatabaseConnection {
        self.handles.reader()
    }

    /// Returns the shared validated [`Clock`].
    #[must_use]
    pub const fn clock(&self) -> &Clock {
        &self.clock
    }

    pub(super) fn ensure_open(&self) -> Result<(), SolenError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SolenError::Permanent {
                component: "storage",
                detail: "storage_closed".to_owned(),
            });
        }
        Ok(())
    }

    /// Irreversibly closes the storage gate and marks readiness false.
    ///
    /// Safe to call repeatedly; after the first call every operation on any clone fails closed.
    pub fn close_gate(&self) {
        self.closed.store(true, Ordering::Release);
        self.ready.store(false, Ordering::Release);
    }

    async fn truncate_wal(&self) -> Result<(i64, i64, i64), sqlx::Error> {
        let mut writer = self
            .handles
            .writer()
            .get_sqlite_connection_pool()
            .acquire()
            .await?;
        // The gate is closed. Limit only this final lease so SQLite can report busy
        // before the default shutdown grace expires, even with a pinned snapshot.
        sqlx::query("PRAGMA busy_timeout = 1000")
            .execute(&mut *writer)
            .await?;
        sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&mut *writer)
            .await
    }

    /// Closes the storage gate, checkpoints `WAL`, and closes both writer and reader pools.
    ///
    /// The gate is engaged before any await so surviving clones reject new reads and writes
    /// immediately even when an outstanding lease delays pool closure past the caller's bound.
    ///
    /// # Errors
    /// Returns [`StorageError`] if checkpointing or closing either pool fails.
    pub async fn checkpoint_and_close(self) -> Result<(), StorageError> {
        self.close_gate();
        let checkpoint_res = self.truncate_wal().await.map_err(StorageError::Checkpoint);
        if let Ok((busy, log, checkpointed)) = &checkpoint_res
            && (*busy != 0 || *log != 0 || *checkpointed != 0)
        {
            // A successful TRUNCATE returns (0, 0, 0), even after copying frames.
            aster_forge_logging::warn!(
                busy = *busy,
                log = *log,
                checkpointed = *checkpointed,
                "WAL checkpoint incomplete during storage shutdown"
            );
        }
        let close_res = self.handles.close().await;
        match (checkpoint_res, close_res) {
            (Ok(_checkpointed), close) => close,
            (Err(err), Ok(())) => {
                aster_forge_logging::warn!(
                    error = %err,
                    "failed to truncate WAL checkpoint while closing storage"
                );
                Err(err)
            }
            (Err(err), Err(close_err)) => {
                aster_forge_logging::warn!(
                    error = %err,
                    close_error = %close_err,
                    "failed to truncate WAL checkpoint and close storage pools"
                );
                Err(err)
            }
        }
    }
}

impl StoragePort for SolenStorage {
    fn database_location(&self) -> &str {
        self.layout.database_location()
    }
}

impl ReadinessProbe for SolenStorage {
    fn component_name(&self) -> &'static str {
        "storage"
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

pub(super) async fn open_sqlite_reader_pool(
    db_path: &Path,
    pool_size: u32,
) -> Result<DatabaseConnection, StorageError> {
    let reader_url = paths::url(db_path, "ro")?;
    let mut opt = ConnectOptions::new(reader_url);
    opt.max_connections(pool_size.max(1))
        .min_connections(1)
        .sqlx_logging(false)
        .test_before_acquire(true)
        .map_sqlx_sqlite_pool_opts(|pool_options| {
            pool_options.after_connect(|conn, _meta| {
                Box::pin(async move {
                    use sea_orm::sqlx::Executor as _;
                    for pragma in READER_PRAGMAS {
                        conn.execute(*pragma).await?;
                    }
                    Ok(())
                })
            })
        });
    let reader = SqlxSqliteConnector::connect(opt)
        .await
        .map_err(driver_op_error)?;
    paths::verify(&reader, db_path).await?;
    Ok(reader)
}

/// Verifies every pre-existing encrypted secret row under the active master key so a key
/// mismatch fails closed when the storage opens instead of silently corrupting later writes.
async fn verify_existing_secret_envelopes(
    db: &DatabaseConnection,
    cipher: &SecretCipher,
) -> Result<(), StorageError> {
    let table = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'secrets'",
        ))
        .await
        .map_err(driver_op_error)?;
    let Some(table) = table else {
        return Ok(());
    };
    let table_count: i64 = table.try_get_by_index(0).map_err(driver_op_error)?;
    if table_count == 0 {
        return Ok(());
    }
    let rows = db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT name, envelope FROM secrets",
        ))
        .await
        .map_err(driver_op_error)?;
    for row in rows {
        let name: String = row.try_get_by_index(0).map_err(driver_op_error)?;
        let envelope: String = row.try_get_by_index(1).map_err(driver_op_error)?;
        cipher
            .verify_existing_envelope(&name, &envelope)
            .map_err(StorageError::Secrets)?;
    }
    Ok(())
}

/// Opens a side-effect-free read-only connection for inspection and backup verification.
/// `immutable=1` prevents `SQLite` from creating `-shm`/`-wal` sidecars on Windows and Unix.
pub(super) async fn open_sqlite_immutable_connection(
    db_path: &Path,
) -> Result<sea_orm::sqlx::SqliteConnection, sea_orm::sqlx::Error> {
    use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
    let options = SqliteConnectOptions::new()
        .filename(paths::absolute(db_path)?)
        .read_only(true)
        .immutable(true)
        .create_if_missing(false);
    SqliteConnection::connect_with(&options).await
}

fn opt_str_value(opt: Option<String>) -> SeaValue {
    SeaValue::String(opt)
}

fn parse_channel_kind(raw: &str) -> Result<ChannelKind, SolenError> {
    match raw {
        "qq_private" => Ok(ChannelKind::QqPrivate),
        "qq_official" => Ok(ChannelKind::QqOfficial),
        "feishu" => Ok(ChannelKind::Feishu),
        "local" => Ok(ChannelKind::Local),
        other => Err(SolenError::Internal {
            component: "storage",
            detail: format!("unknown channel_kind '{other}'"),
        }),
    }
}

pub(crate) fn driver_db_err(err: sea_orm::DbErr) -> DbError {
    DbError::Driver(aster_forge_db::DriverError::new(
        aster_forge_db::DriverStage::Operation,
        err,
    ))
}

pub(super) fn driver_op_error(err: sea_orm::DbErr) -> StorageError {
    StorageError::Database(Box::new(driver_db_err(err)))
}

fn driver_close_error(err: sea_orm::DbErr) -> StorageError {
    StorageError::Database(Box::new(DbError::Driver(aster_forge_db::DriverError::new(
        aster_forge_db::DriverStage::Close,
        err,
    ))))
}

fn map_sea_err(err: sea_orm::DbErr) -> SolenError {
    map_db_err(&driver_db_err(err))
}

fn map_db_err(err: &DbError) -> SolenError {
    if err.is_retryable() {
        return SolenError::Transient {
            component: "storage",
            detail: err.to_string(),
        };
    }
    match err.database_error_kind() {
        Some(
            DatabaseErrorKind::UniqueConstraint
            | DatabaseErrorKind::ForeignKeyConstraint
            | DatabaseErrorKind::IntegrityConstraint,
        ) => SolenError::Permanent {
            component: "storage",
            detail: err.to_string(),
        },
        _ => SolenError::Internal {
            component: "storage",
            detail: err.to_string(),
        },
    }
}

fn map_secret_err(err: SecretEnvelopeError) -> SolenError {
    match err {
        SecretEnvelopeError::InvalidSecretRef { detail } => SolenError::Permanent {
            component: "storage",
            detail,
        },
        SecretEnvelopeError::InvalidMasterKey(problem) => SolenError::Permanent {
            component: "storage",
            detail: problem.to_string(),
        },
        SecretEnvelopeError::MissingMasterKeyForExistingDatabase { .. }
        | SecretEnvelopeError::ExistingSecretKeyMismatch { .. } => SolenError::Permanent {
            component: "storage",
            detail: err.to_string(),
        },
        SecretEnvelopeError::KeyFileIo { .. }
        | SecretEnvelopeError::Crypto(_)
        | SecretEnvelopeError::EnvelopeDecrypt { .. }
        | SecretEnvelopeError::InvalidUtf8 => SolenError::Internal {
            component: "storage",
            detail: err.to_string(),
        },
    }
}
