//! `SQLite` WAL dual-pool persistence kernel implementing all Layer 0 storage ports.

mod admin;
use admin::{decode_conversation, decode_facts, page_limit};
use solen_core::ports::{ConversationListQuery, ConversationPage, ConversationPatch};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use aster_forge_db::clock::{Clock, WaitBound};
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{
    Attempt, TransactionEffects, TransactionOutcome, with_transaction_effects_retrying,
    with_transaction_retrying,
};
use aster_forge_db::{DatabaseConfig, DatabaseErrorKind, DbError, DbOpenError, ExecuteSql as _};
use aster_forge_db_migration::ForgeMigrationsError;
use aster_forge_utils::time::TimeSource;
use aster_forge_utils::url::CredentialedUrl;
use sea_orm::{
    ConnectOptions, ConnectionTrait, DatabaseBackend, DatabaseConnection, SqlxSqliteConnector,
    Statement, Value as SeaValue,
};
use serde_json::Value as JsonValue;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{ProviderProtocol, StorageConfig};
#[cfg(feature = "reminders")]
use solen_core::cron::CronExpr;
use solen_core::error::SolenError;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BoxFuture, ConfigRepo, ConversationRecord, ConversationRepo,
    ConversationSummary, DedupRepo, DedupStatus, MemoryFact, MemoryRepo, ModelProviderRecord,
    ModelProviderRepo, ReadinessProbe, RevocationStore, SecretStore, SecretValue, StoragePort,
    StoredMessage,
};
#[cfg(feature = "reminders")]
use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind, ScheduledJob};
use thiserror::Error;

use crate::StorageLayout;
use crate::lock::{InstanceLock, LockError, restrict_file_permissions_0600};
use crate::migration::{CURRENT_SCHEMA_VERSION, read_schema_version, record_schema_version};
use crate::secrets::{EnvLookupFn, MasterKeySource, SecretCipher, SecretEnvelopeError};

/// Default `SQLite` read-only connection pool size (`mode=ro`, `query_only=ON`).
pub const DEFAULT_READER_POOL_SIZE: u32 = 4;

const WRITER_PRAGMAS: &[&str] = &[
    "PRAGMA journal_mode = WAL;",
    "PRAGMA synchronous = NORMAL;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA busy_timeout = 5000;",
    "PRAGMA journal_size_limit = 16777216;",
    "PRAGMA temp_store = MEMORY;",
    "PRAGMA mmap_size = 33554432;",
];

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
}

#[derive(Clone)]
struct StorageHandles {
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
        // Close both pools concurrently so one stuck lease cannot keep the other pool accepting
        // new operations; each pool rejects new acquisitions as soon as its close starts.
        let reader_fut = async move {
            if self.split_reader {
                self.reader.close().await.map_err(driver_close_error)
            } else {
                Ok(())
            }
        };
        let writer_fut = async move { self.writer.close().await.map_err(driver_close_error) };
        let (reader_res, writer_res) = tokio::join!(reader_fut, writer_fut);
        reader_res?;
        writer_res
    }
}

/// Credential commit revision with in-flight and unconfirmed commit tracking.
struct CredentialRevisionState {
    revision: u64,
    pending: u64,
    // Target revisions of armed commits whose outcome was dropped or unknown until a durable read
    // confirms durable progress reached them.
    unresolved: BTreeSet<u64>,
}

impl CredentialRevisionState {
    const fn new(revision: u64) -> Self {
        Self {
            revision,
            pending: 0,
            unresolved: BTreeSet::new(),
        }
    }

    fn is_unstable(&self) -> bool {
        self.pending != 0 || !self.unresolved.is_empty()
    }
}

/// Policy revision with pending and unreconciled commit tracking.
#[derive(Default)]
struct PolicyRevisionState {
    epoch: u64,
    pending: u64,
    unreconciled: u64,
    unstable_sequence: u64,
}

impl PolicyRevisionState {
    // Unstable tokens change on every read so callers can never equate two observations taken
    // while a policy mutation is pending or unconfirmed.
    fn sync_token(&mut self) -> u64 {
        if self.pending == 0 && self.unreconciled == 0 {
            return self.epoch;
        }
        self.unstable_sequence = self.unstable_sequence.wrapping_add(1);
        u64::MAX.wrapping_sub(self.unstable_sequence)
    }

    fn reconcile_read(&mut self) {
        if self.pending == 0 {
            self.unreconciled = 0;
        }
    }
}

#[derive(Clone)]
pub(super) enum PolicyRevisionTarget {
    Access,
    Conversation(String),
}

#[derive(Clone, Copy)]
pub(super) enum PolicyCommitChange {
    Changed,
    Unchanged,
}

pub(super) struct PolicyCommitPending {
    storage: SolenStorage,
    target: PolicyRevisionTarget,
    armed: bool,
    settled: bool,
}

impl PolicyCommitPending {
    fn begin(storage: SolenStorage, target: PolicyRevisionTarget) -> Self {
        storage.begin_policy_commit(&target);
        Self {
            storage,
            target,
            armed: false,
            settled: false,
        }
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn settle(&mut self, outcome: TransactionOutcome, change: PolicyCommitChange) {
        if self.settled {
            return;
        }
        self.settled = true;
        match outcome {
            TransactionOutcome::Committed => {
                self.storage.finish_policy_commit(&self.target, change);
            }
            TransactionOutcome::RolledBack => {
                self.storage.abort_policy_commit(&self.target);
            }
            TransactionOutcome::CommitOutcomeUnknown => {
                self.storage.abandon_policy_commit(&self.target);
            }
        }
    }
}

impl Drop for PolicyCommitPending {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if self.armed {
            // The transaction boundary may have committed; keep the policy token invalid until a
            // trusted persistent read confirms the committed state.
            self.storage.abandon_policy_commit(&self.target);
        } else {
            // Cancelled before the callback returned Ok: the transaction rolls back uncommitted.
            self.storage.abort_policy_commit(&self.target);
        }
    }
}

/// Transaction effects for conversation and access-rule mutations.
pub(super) struct PolicyCommitEffects {
    pending: PolicyCommitPending,
    change: PolicyCommitChange,
}

impl PolicyCommitEffects {
    pub(super) fn new(storage: SolenStorage, target: PolicyRevisionTarget) -> Self {
        Self {
            pending: PolicyCommitPending::begin(storage, target),
            change: PolicyCommitChange::Unchanged,
        }
    }

    /// Arm the commit ticket right before the callback returns `Ok` so the boundary commit and
    /// its in-memory revision update are covered by the unstable marker.
    pub(super) fn complete_attempt(&mut self, change: PolicyCommitChange) {
        self.change = change;
        self.pending.arm();
    }
}

impl TransactionEffects for PolicyCommitEffects {
    async fn finish(mut self, outcome: TransactionOutcome) {
        // Test-only: pause a durable policy commit before its in-memory revision settles.
        #[cfg(test)]
        let gate = match &outcome {
            TransactionOutcome::Committed => self.pending.storage.commit_gate.clone(),
            TransactionOutcome::RolledBack | TransactionOutcome::CommitOutcomeUnknown => None,
        };
        #[cfg(test)]
        if let Some(gate) = gate.as_ref() {
            gate.hold().await;
        }
        let change = self.change;
        self.pending.settle(outcome, change);
        #[cfg(test)]
        if let Some(gate) = gate.as_ref() {
            gate.complete();
        }
    }
}

pub(super) enum PolicyMutationError {
    Db(DbError),
    Solen(SolenError),
}

impl From<DbError> for PolicyMutationError {
    fn from(err: DbError) -> Self {
        Self::Db(err)
    }
}

impl PolicyMutationError {
    pub(super) fn is_retryable(&self) -> bool {
        match self {
            Self::Db(err) => err.is_retryable(),
            Self::Solen(err) => err.is_retryable(),
        }
    }

    pub(super) fn into_solen(self) -> SolenError {
        match self {
            Self::Db(err) => map_db_err(&err),
            Self::Solen(err) => err,
        }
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
        let layout = StorageLayout::from_config(config);
        let instance_lock = Arc::new(InstanceLock::acquire(layout.data_dir())?);
        let cipher =
            SecretCipher::initialize(layout.data_dir(), &options.master_key, options.env_lookup)?;

        let db_url = sqlite_file_url(layout.database_path());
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

        if let Err(err) = apply_pragmas(writer.writer(), WRITER_PRAGMAS).await {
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

        restrict_file_permissions_0600(layout.database_path())?;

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

    fn credential_state(&self) -> std::sync::MutexGuard<'_, CredentialRevisionState> {
        self.credential_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Reconciles the in-memory revision from a trusted single-snapshot durable read.
    pub(super) fn apply_secret_revision(&self, raw: &str) -> Result<(), SolenError> {
        let revision = parse_secret_revision(raw)?;
        let mut state = self.credential_state();
        state.revision = state.revision.max(revision);
        state.unresolved.retain(|target| *target > revision);
        Ok(())
    }

    fn begin_credential_commit(&self) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_add(1);
    }

    fn complete_credential_commit(&self, revision: u64) {
        let mut state = self.credential_state();
        let applied = state.revision.max(revision);
        state.revision = applied;
        state.unresolved.retain(|value| *value > applied);
        state.pending = state.pending.saturating_sub(1);
    }

    fn leave_credential_unresolved(&self, revision: u64) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_sub(1);
        state.unresolved.insert(revision);
    }

    fn abort_credential_commit(&self) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_sub(1);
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

    fn with_policy_state(
        &self,
        target: &PolicyRevisionTarget,
        update: impl FnOnce(&mut PolicyRevisionState),
    ) {
        match target {
            PolicyRevisionTarget::Access => {
                let mut state = self
                    .access_revision_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                update(&mut state);
            }
            PolicyRevisionTarget::Conversation(key) => {
                let mut revisions = self
                    .conversation_revisions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let state = revisions.entry(key.clone()).or_default();
                update(state);
            }
        }
    }

    fn begin_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_add(1);
        });
    }

    fn finish_policy_commit(&self, target: &PolicyRevisionTarget, change: PolicyCommitChange) {
        self.with_policy_state(target, |state| {
            if matches!(change, PolicyCommitChange::Changed) {
                state.epoch = state.epoch.saturating_add(1);
            }
            state.pending = state.pending.saturating_sub(1);
            state.unreconciled = 0;
        });
    }

    fn abort_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_sub(1);
        });
    }

    fn abandon_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_sub(1);
            state.unreconciled = state.unreconciled.saturating_add(1);
            state.epoch = state.epoch.saturating_add(1);
        });
    }

    fn reconcile_conversation_read(&self, key: &str) {
        let mut revisions = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = revisions.get_mut(key) {
            state.reconcile_read();
        }
    }

    fn reconcile_access_read(&self) {
        let mut state = self
            .access_revision_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.reconcile_read();
    }

    /// Creates an atomic online hot backup at `target` via `VACUUM INTO ?`.
    ///
    /// Refuses empty paths, existing files/directories, NUL bytes, or paths colliding with the
    /// active `solen.db` (or its `-wal` / `-shm` sidecar files).
    ///
    /// # Errors
    /// Returns [`StorageError`] on invalid destination path or `SQLite` backup failure.
    pub async fn backup_to(&self, target: &Path) -> Result<PathBuf, StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Closed);
        }
        let validated = validate_backup_target(self.layout.database_path(), target)?;
        if let Some(parent) = validated.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let target_utf8 = validated
            .to_str()
            .ok_or_else(|| StorageError::InvalidBackupTarget {
                path: target.to_path_buf(),
                reason: "target path must be valid UTF-8",
            })?;
        self.handles
            .writer()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "VACUUM INTO ?",
                vec![target_utf8.into()],
            ))
            .await
            .map_err(driver_op_error)?;
        restrict_file_permissions_0600(&validated)?;
        aster_forge_logging::info!(backup_path = %validated.display(), "completed online sqlite hot backup");
        Ok(validated)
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
        let checkpoint_res = self
            .handles
            .writer()
            .execute_sql("PRAGMA wal_checkpoint(PASSIVE);")
            .await
            .map_err(driver_op_error);
        let close_res = self.handles.close().await;
        checkpoint_res?;
        close_res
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

impl ConversationRepo for SolenStorage {
    fn list_conversations<'a>(
        &'a self,
        query: &'a ConversationListQuery,
    ) -> BoxFuture<'a, Result<ConversationPage, SolenError>> {
        Box::pin(admin::page(self, query))
    }
    fn patch_conversation<'a>(
        &'a self,
        key: &'a ConversationKey,
        patch: &'a ConversationPatch,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        Box::pin(admin::patch(self, key, patch))
    }
    fn get<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT conversation_key, channel_kind, title_masked, persona_id, \
                     model_override, pacing_json, muted, last_active_unix \
                     FROM conversations WHERE conversation_key = ?",
                    vec![key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            self.reconcile_conversation_read(key.as_str());
            row.as_ref().map(decode_conversation).transpose()
        })
    }

    fn upsert<'a>(
        &'a self,
        record: &'a ConversationRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if !record
                .conversation_key
                .matches_channel_trust_domain(record.channel_kind)
            {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "conversation_key_trust_domain_mismatch",
                });
            }
            let record = record.clone();
            let target_key = record.conversation_key.as_str().to_owned();
            let effects_storage = self.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let record = record.clone();
                    Box::pin(async move {
                        let muted_int: i64 = i64::from(record.muted);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversations \
                             (conversation_key, channel_kind, title_masked, persona_id, model_override, pacing_json, muted, last_active_unix) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET \
                                channel_kind = excluded.channel_kind, \
                                title_masked = excluded.title_masked, \
                                persona_id = excluded.persona_id, \
                                model_override = excluded.model_override, \
                                pacing_json = excluded.pacing_json, \
                                muted = excluded.muted, \
                                last_active_unix = excluded.last_active_unix",
                            vec![
                                record.conversation_key.as_str().into(),
                                record.channel_kind.as_str().into(),
                                record.title_masked.into(),
                                opt_str_value(record.persona_id),
                                opt_str_value(record.model_override),
                                opt_str_value(record.pacing_json),
                                muted_int.into(),
                                record.last_active_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn set_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: solen_core::ports::MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let target_key = key.as_str().to_owned();
            let effects_storage = self.clone();
            let muted_int = i64::from(state == solen_core::ports::MuteState::Muted);
            let query_key = key.as_str().to_owned();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let query_key = query_key.clone();
                    Box::pin(async move {
                        let rows = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE conversations SET muted = ? WHERE conversation_key = ?",
                                vec![muted_int.into(), query_key.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        if rows.rows_affected() == 0 {
                            return Err(PolicyMutationError::Solen(SolenError::Permanent {
                                component: "storage",
                                detail: "conversation not found".to_owned(),
                            }));
                        }
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn touch<'a>(
        &'a self,
        key: &'a ConversationKey,
        channel: ChannelKind,
        title: String,
        now: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if !key.matches_channel_trust_domain(channel) {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "conversation_key_trust_domain_mismatch",
                });
            }
            let target_key = key.as_str().to_owned();
            let query_key = key.as_str().to_owned();
            let effects_storage = self.clone();
            let query_title = title.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let query_key = query_key.clone();
                    let query_title = query_title.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversations (conversation_key, channel_kind, title_masked, muted, last_active_unix) VALUES (?, ?, ?, 0, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET last_active_unix = excluded.last_active_unix",
                            vec![
                                query_key.into(),
                                channel.as_str().into(),
                                query_title.into(),
                                now.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT 1 FROM messages WHERE conversation_key = ? AND platform_msg_id = ?",
                    vec![key.as_str().into(), platform_id.into()],
                ))
                .await
                .map(|row| row.is_some())
                .map_err(map_sea_err)
        })
    }

    fn append_message<'a>(
        &'a self,
        message: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<i64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let message = message.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let message = message.clone();
                    Box::pin(async move {
                        let is_self_int: i64 = i64::from(message.is_self);
                        let row = txn
                            .query_one_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT INTO messages \
                                 (conversation_key, platform_msg_id, sender_id, sender_name, role, content, is_self, created_unix) \
                                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                                 RETURNING id",
                                vec![
                                    message.conversation_key.as_str().into(),
                                    opt_str_value(message.platform_msg_id),
                                    message.sender_id.into(),
                                    message.sender_name.into(),
                                    message.role.into(),
                                    message.content.into(),
                                    is_self_int.into(),
                                    message.created_unix.into(),
                                ],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let Some(row) = row else {
                            return Err(DbError::Inferred {
                                kind: DatabaseErrorKind::IntegrityConstraint,
                                what: "insert message returned no id",
                            });
                        };
                        let id: i64 = row.try_get_by_index(0).map_err(driver_db_err)?;
                        Ok::<i64, DbError>(id)
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn recent_messages<'a>(
        &'a self,
        key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, platform_msg_id, sender_id, sender_name, \
                     role, content, is_self, created_unix \
                     FROM messages WHERE conversation_key = ? \
                     ORDER BY id DESC LIMIT ?",
                    vec![key.as_str().into(), limit_i64.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows.into_iter().rev() {
                result.push(decode_message_row(&row)?);
            }
            Ok(result)
        })
    }

    fn messages_after<'a>(
        &'a self,
        key: &'a ConversationKey,
        after_id: i64,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, platform_msg_id, sender_id, sender_name, \
                     role, content, is_self, created_unix \
                     FROM messages WHERE conversation_key = ? AND id > ? \
                     ORDER BY id ASC LIMIT ?",
                    vec![key.as_str().into(), after_id.into(), limit_i64.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows {
                result.push(decode_message_row(&row)?);
            }
            Ok(result)
        })
    }
    fn conversation_revision(
        &self,
        key: &ConversationKey,
    ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
        let open = self.ensure_open();
        let revision = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key.as_str())
            .map_or(0, |state| state.epoch);
        Box::pin(async move {
            open?;
            Ok(Some(revision))
        })
    }
    fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
        self.ensure_open().ok()?;
        let mut revisions = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(
            revisions
                .get_mut(key.as_str())
                .map_or(0, PolicyRevisionState::sync_token),
        )
    }
}

impl MemoryRepo for SolenStorage {
    fn list_facts<'a>(
        &'a self,
        scope_key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_read_forbidden",
                });
            }
            let rows=self.reader().query_all_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
                "SELECT id, scope_key, subject_id, category, content, updated_unix FROM memory_facts WHERE scope_key = ? ORDER BY updated_unix DESC, id DESC LIMIT ?",
                [scope_key.as_str().into(),page_limit(limit)?.into()])).await.map_err(map_sea_err)?;
            decode_facts(&rows)
        })
    }
    fn get_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT conversation_key, summary_text, covered_until_msg_id, updated_unix \
                     FROM conversation_summaries WHERE conversation_key = ?",
                    vec![key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let raw_key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
            let summary_text: String = row.try_get_by_index(1).map_err(map_sea_err)?;
            let covered_until_msg_id: i64 = row.try_get_by_index(2).map_err(map_sea_err)?;
            let updated_unix: i64 = row.try_get_by_index(3).map_err(map_sea_err)?;
            let conversation_key =
                ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
                    component: "storage",
                    detail: format!("corrupt summary key: {err}"),
                })?;
            Ok(Some(ConversationSummary {
                conversation_key,
                summary_text,
                covered_until_msg_id,
                updated_unix,
            }))
        })
    }

    fn upsert_summary<'a>(
        &'a self,
        summary: &'a ConversationSummary,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let summary = summary.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let summary = summary.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversation_summaries \
                             (conversation_key, summary_text, covered_until_msg_id, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET \
                                summary_text = excluded.summary_text, \
                                covered_until_msg_id = excluded.covered_until_msg_id, \
                                updated_unix = excluded.updated_unix \
                             WHERE excluded.covered_until_msg_id > conversation_summaries.covered_until_msg_id",
                            vec![
                                summary.conversation_key.as_str().into(),
                                summary.summary_text.into(),
                                summary.covered_until_msg_id.into(),
                                summary.updated_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn delete_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let key_str = key.as_str().to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let key_str = key_str.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "DELETE FROM conversation_summaries WHERE conversation_key = ?",
                            vec![key_str.into()],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn write_fact<'a>(&'a self, fact: &'a MemoryFact) -> BoxFuture<'a, Result<i64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if fact.scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_write_forbidden",
                });
            }
            let fact = fact.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let fact = fact.clone();
                    Box::pin(async move {
                        let row = txn
                            .query_one_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT INTO memory_facts \
                                 (scope_key, subject_id, category, content, updated_unix) \
                                 VALUES (?, ?, ?, ?, ?) \
                                 RETURNING id",
                                vec![
                                    fact.scope_key.as_str().into(),
                                    opt_str_value(fact.subject_id),
                                    fact.category.into(),
                                    fact.content.into(),
                                    fact.updated_unix.into(),
                                ],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let Some(row) = row else {
                            return Err(DbError::Inferred {
                                kind: DatabaseErrorKind::IntegrityConstraint,
                                what: "insert memory_fact returned no id",
                            });
                        };
                        let id: i64 = row.try_get_by_index(0).map_err(driver_db_err)?;
                        Ok::<i64, DbError>(id)
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn search_facts<'a>(
        &'a self,
        scope_key: &'a ConversationKey,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_read_forbidden",
                });
            }
            let limit_i64 = page_limit(limit)?;
            if query.len() > 256 {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "Search query exceeds 256 bytes".into(),
                });
            }
            let sanitized = sanitize_search_query(query);
            if sanitized.is_empty() {
                return Ok(Vec::new());
            }
            // Trigram FTS5 indexes sequences >= 3 chars; shorter terms fall back to escaped LIKE
            // while preserving the exact same `mf.scope_key = ?` isolation boundary.
            let rows = if sanitized.chars().count() >= 3 {
                let fts_query = build_fts5_phrase_query(&sanitized);
                self.handles
                    .reader()
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT mf.id, mf.scope_key, mf.subject_id, mf.category, mf.content, mf.updated_unix \
                         FROM memory_facts_fts fts \
                         JOIN memory_facts mf ON mf.id = fts.rowid \
                         WHERE memory_facts_fts MATCH ? AND mf.scope_key = ? \
                         ORDER BY bm25(memory_facts_fts), mf.updated_unix DESC \
                         LIMIT ?",
                        vec![fts_query.into(), scope_key.as_str().into(), limit_i64.into()],
                    ))
                    .await
                    .map_err(map_sea_err)?
            } else {
                let pattern = format!("%{}%", escape_like_pattern(&sanitized));
                self.handles
                    .reader()
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT id, scope_key, subject_id, category, content, updated_unix \
                         FROM memory_facts \
                         WHERE scope_key = ? \
                           AND (content LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\') \
                         ORDER BY updated_unix DESC \
                         LIMIT ?",
                        vec![
                            scope_key.as_str().into(),
                            pattern.clone().into(),
                            pattern.into(),
                            limit_i64.into(),
                        ],
                    ))
                    .await
                    .map_err(map_sea_err)?
            };
            decode_facts(&rows)
        })
    }
}

impl DedupRepo for SolenStorage {
    fn record_if_all_new<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let keys = keys
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if keys.is_empty() {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "empty dedup key set".to_owned(),
                });
            }
            with_transaction_retrying(self.handles.writer(), &RetryConfig::deadlock(), |Attempt{txn,..}| {
 let keys=keys.clone();
 Box::pin(async move {
 for key in &keys {
 if txn.query_one_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,"SELECT 1 FROM inbound_dedup WHERE channel_kind = ? AND event_key = ?",vec![channel.as_str().into(),key.clone().into()])).await.map_err(driver_db_err)?.is_some(){return Ok::<_,DbError>(DedupStatus::Duplicate);}
 }
 for key in keys {
 txn.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,"INSERT INTO inbound_dedup (channel_kind,event_key,seen_unix) VALUES (?,?,?)",vec![channel.as_str().into(),key.into(),seen_unix.into()])).await.map_err(driver_db_err)?;
 }
 Ok(DedupStatus::Fresh)
 })},DbError::is_retryable).await.map_err(|err|map_db_err(&err))
        })
    }
    fn release_keys_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let keys = keys.to_vec();
            with_transaction_retrying(self.handles.writer(), &RetryConfig::deadlock(), |Attempt{txn,..}| {
 let keys=keys.clone();
 Box::pin(async move {
 for key in keys {
 txn.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,"DELETE FROM inbound_dedup WHERE channel_kind = ? AND event_key = ? AND seen_unix = ?",vec![channel.as_str().into(),key.into(),seen_unix.into()])).await.map_err(driver_db_err)?;
 }
 Ok::<_,DbError>(())
 })},DbError::is_retryable).await.map_err(|err|map_db_err(&err))
        })
    }

    fn record_if_new<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let event_key = event_key.to_owned();
            let inserted = with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let event_key = event_key.clone();
                    Box::pin(async move {
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT OR IGNORE INTO inbound_dedup (channel_kind, event_key, seen_unix) \
                                 VALUES (?, ?, ?)",
                                vec![channel.as_str().into(), event_key.into(), seen_unix.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<u64, DbError>(res.rows_affected())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            Ok(if inserted > 0 {
                DedupStatus::Fresh
            } else {
                DedupStatus::Duplicate
            })
        })
    }

    fn release_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.handles.writer().execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "DELETE FROM inbound_dedup WHERE channel_kind = ? AND event_key = ? AND seen_unix = ?",
                vec![channel.as_str().into(), event_key.into(), seen_unix.into()],
            )).await.map_err(map_sea_err)?;
            Ok(())
        })
    }

    fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    Box::pin(async move {
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM inbound_dedup WHERE seen_unix < ?",
                                vec![cutoff_unix.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<u64, DbError>(res.rows_affected())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }
}

/// Settings-table scope holding durable channel revocation watermarks (no extra table).
pub(crate) const REVOCATION_SCOPE: &str = "channel_revocations";

impl RevocationStore for SolenStorage {
    fn load_revocations(&self) -> BoxFuture<'_, Result<Vec<(String, i64)>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT key, value_json FROM settings WHERE scope_key = ? ORDER BY key",
                    vec![REVOCATION_SCOPE.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
                let raw: String = row.try_get_by_index(1).map_err(map_sea_err)?;
                let value =
                    serde_json::from_str::<i64>(&raw).map_err(|_err| SolenError::Internal {
                        component: "storage",
                        detail: "corrupt revocation watermark".to_owned(),
                    })?;
                out.push((key, value));
            }
            Ok(out)
        })
    }

    fn advance_revocation<'a>(
        &'a self,
        conversation_key: &'a str,
        event_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let conversation_key = conversation_key.to_owned();
            let value_json = format!("{event_unix}");
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let conversation_key = conversation_key.clone();
                    let value_json = value_json.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO settings (scope_key, key, value_json, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(scope_key, key) DO UPDATE SET \
                                value_json = CASE \
                                  WHEN CAST(settings.value_json AS INTEGER) >= CAST(excluded.value_json AS INTEGER) \
                                  THEN settings.value_json ELSE excluded.value_json END, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                REVOCATION_SCOPE.into(),
                                conversation_key.into(),
                                value_json.into(),
                                event_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }
}

impl ConfigRepo for SolenStorage {
    fn get_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<JsonValue>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
                    vec![scope_key.into(), key.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let raw: String = row.try_get_by_index(0).map_err(map_sea_err)?;
            let parsed =
                serde_json::from_str::<JsonValue>(&raw).map_err(|err| SolenError::Internal {
                    component: "storage",
                    detail: format!("corrupt setting JSON: {err}"),
                })?;
            Ok(Some(parsed))
        })
    }

    fn set_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
        value: &'a JsonValue,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let serialized = serde_json::to_string(value).map_err(|err| SolenError::Permanent {
                component: "storage",
                detail: format!("failed to serialize setting JSON: {err}"),
            })?;
            let scope_key = scope_key.to_owned();
            let key = key.to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let scope_key = scope_key.clone();
                    let key = key.clone();
                    let serialized = serialized.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO settings (scope_key, key, value_json, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(scope_key, key) DO UPDATE SET \
                                value_json = excluded.value_json, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                scope_key.into(),
                                key.into(),
                                serialized.into(),
                                updated_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }
}

/// Settings-table scope holding the durable credential commit revision. The row advances inside
/// the same `SQLite` transaction as the secret write so snapshots observe value and revision together.
const SECRET_REVISION_SCOPE: &str = "credential_revisions";
const SECRET_REVISION_KEY: &str = "revision";

/// Revision value exposed while a credential commit is in flight before its outcome is applied
/// to memory. Token caches must treat this as unstable and refuse to publish refresh results.
pub(crate) const CREDENTIAL_REVISION_UNSTABLE: u64 = u64::MAX;

fn corrupt_secret_revision() -> SolenError {
    SolenError::Internal {
        component: "storage",
        detail: "corrupt credential revision".to_owned(),
    }
}

fn parse_secret_revision(raw: &str) -> Result<u64, SolenError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_err| corrupt_secret_revision())
}

fn storage_db_error(err: sea_orm::DbErr) -> StorageError {
    StorageError::Database(Box::new(driver_db_err(err)))
}

async fn read_secret_revision(db: &DatabaseConnection) -> Result<u64, StorageError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
            vec![SECRET_REVISION_SCOPE.into(), SECRET_REVISION_KEY.into()],
        ))
        .await
        .map_err(storage_db_error)?;
    let Some(row) = row else {
        return Ok(0);
    };
    let raw: String = row.try_get_by_index(0).map_err(storage_db_error)?;
    parse_secret_revision(&raw)
        .map_err(|err| storage_db_error(sea_orm::DbErr::Custom(err.to_string())))
}

/// Advances the durable credential commit revision inside `txn` and returns the new value.
pub(super) async fn advance_secret_revision(
    txn: &sea_orm::DatabaseTransaction,
    updated_unix: i64,
) -> Result<u64, DbError> {
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
            vec![SECRET_REVISION_SCOPE.into(), SECRET_REVISION_KEY.into()],
        ))
        .await
        .map_err(driver_db_err)?;
    let next = match row {
        Some(row) => {
            let raw: String = row.try_get_by_index(0).map_err(driver_db_err)?;
            let current = raw
                .trim()
                .parse::<u64>()
                .map_err(|_err| DbError::Inferred {
                    kind: DatabaseErrorKind::IntegrityConstraint,
                    what: "corrupt credential revision",
                })?;
            current
                .checked_add(1)
                .filter(|next| *next != CREDENTIAL_REVISION_UNSTABLE)
                .ok_or_else(|| DbError::Inferred {
                    kind: DatabaseErrorKind::IntegrityConstraint,
                    what: "credential revision overflow",
                })?
        }
        None => 1,
    };
    let next_raw = next.to_string();
    txn.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO settings (scope_key, key, value_json, updated_unix) VALUES (?, ?, ?, ?) \
         ON CONFLICT(scope_key, key) DO UPDATE SET \
            value_json = excluded.value_json, \
            updated_unix = excluded.updated_unix",
        vec![
            SECRET_REVISION_SCOPE.into(),
            SECRET_REVISION_KEY.into(),
            next_raw.clone().into(),
            updated_unix.into(),
        ],
    ))
    .await
    .map_err(driver_db_err)?;
    Ok(next)
}

/// SQL for the two credential mutations; shared with `admin::delete_secret_checked`.
const SECRET_PUT_SQL: &str = "INSERT INTO secrets (name, envelope, updated_unix) VALUES (?, ?, ?) \
     ON CONFLICT(name) DO UPDATE SET \
        envelope = excluded.envelope, \
        updated_unix = excluded.updated_unix";
const SECRET_DELETE_SQL: &str = "DELETE FROM secrets WHERE name = ?";

type SecretWriteFuture = Pin<Box<dyn Future<Output = Result<u64, SolenError>> + Send>>;

/// RAII bracket around the credential commit window: armed right before the transaction
/// callback returns `Ok` (so the boundary's `commit()` is covered) and settled once the outcome
/// and any new revision have been applied to memory. Dropping an unarmed ticket clears nothing;
/// dropping an armed ticket whose outcome was never applied keeps the revision unstable until a
/// trusted durable read confirms the committed revision.
struct CredentialCommitPending {
    storage: SolenStorage,
    revision: Option<u64>,
    outcome: Option<TransactionOutcome>,
    settled: bool,
}

impl CredentialCommitPending {
    const fn new(storage: SolenStorage) -> Self {
        Self {
            storage,
            revision: None,
            outcome: None,
            settled: false,
        }
    }

    fn arm(&mut self, revision: u64) {
        if self.revision.is_none() {
            self.storage.begin_credential_commit();
            self.revision = Some(revision);
        }
    }

    fn settle_committed(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if let Some(revision) = self.revision {
            self.storage.complete_credential_commit(revision);
        }
    }

    fn settle_unresolved(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if let Some(revision) = self.revision {
            self.storage.leave_credential_unresolved(revision);
        }
    }

    fn settle_rolled_back(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if self.revision.is_some() {
            self.storage.abort_credential_commit();
        }
    }
}

impl Drop for CredentialCommitPending {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let Some(revision) = self.revision else {
            return;
        };
        match self.outcome {
            Some(TransactionOutcome::Committed) => {
                self.storage.complete_credential_commit(revision);
            }
            Some(TransactionOutcome::RolledBack) => {
                self.storage.abort_credential_commit();
            }
            Some(TransactionOutcome::CommitOutcomeUnknown) | None => {
                self.storage.leave_credential_unresolved(revision);
            }
        }
    }
}

/// Applies the revision from inside the transaction boundary so outcomes that did not commit
/// (rollback or unknown) never advance the in-memory revision.
struct SecretCommitEffects {
    revision: Option<u64>,
    pending: CredentialCommitPending,
}

impl TransactionEffects for SecretCommitEffects {
    async fn finish(mut self, outcome: TransactionOutcome) {
        match outcome {
            TransactionOutcome::Committed => {
                if self.revision.is_none() {
                    self.pending.settle_rolled_back();
                    return;
                }
                // Test-only: pause a durable commit before its in-memory revision lands. Record
                // the committed outcome only after the pause so cancellation here stays
                // unresolved instead of settling a revision that was never applied.
                #[cfg(test)]
                let gate = self.pending.storage.commit_gate.clone();
                #[cfg(test)]
                if let Some(gate) = gate.as_ref() {
                    gate.hold().await;
                }
                self.pending.outcome = Some(TransactionOutcome::Committed);
                // Clear only after applying the committed revision so readers never observe a
                // stable revision that predates an acknowledged commit.
                self.pending.settle_committed();
                #[cfg(test)]
                if let Some(gate) = gate.as_ref() {
                    gate.complete();
                }
            }
            TransactionOutcome::RolledBack => self.pending.settle_rolled_back(),
            TransactionOutcome::CommitOutcomeUnknown => self.pending.settle_unresolved(),
        }
    }
}

/// Cancellation-safe handoff for a credential write.
///
/// While `committing` is false the transaction is still abortable (queued waits and failed
/// statements roll back when the caller future is dropped). Once the callback has returned `Ok`
/// and the commit await is entered, a detached task drives the remainder of the boundary, so a
/// caller that drops or stops polling after the commit was issued cannot leave the in-memory
/// revision behind the durable one.
struct SecretWriteTask {
    inner: Option<SecretWriteFuture>,
    receiver: Option<tokio::sync::oneshot::Receiver<Result<u64, SolenError>>>,
    committing: Arc<AtomicBool>,
}

impl Future for SecretWriteTask {
    type Output = Result<u64, SolenError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            if this.inner.is_some() {
                let polled = this.inner.as_mut().map(|inner| inner.as_mut().poll(cx));
                match polled {
                    Some(Poll::Ready(result)) => {
                        this.inner = None;
                        return Poll::Ready(result);
                    }
                    Some(Poll::Pending) if this.committing.load(Ordering::Acquire) => {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            if let Some(inner) = this.inner.take() {
                                let (sender, receiver) = tokio::sync::oneshot::channel();
                                let task = async move {
                                    let result = inner.await;
                                    drop(sender.send(result));
                                };
                                drop(handle.spawn(task));
                                this.receiver = Some(receiver);
                            }
                            continue;
                        }
                        return Poll::Pending;
                    }
                    Some(Poll::Pending) | None => return Poll::Pending,
                }
            }
            if this.receiver.is_some() {
                let polled = this
                    .receiver
                    .as_mut()
                    .map(|receiver| Pin::new(receiver).poll(cx));
                match polled {
                    Some(Poll::Ready(Ok(result))) => {
                        this.receiver = None;
                        return Poll::Ready(result);
                    }
                    Some(Poll::Ready(Err(_))) => {
                        this.receiver = None;
                        return Poll::Ready(Err(SolenError::Internal {
                            component: "storage",
                            detail: "credential commit task ended without a result".to_owned(),
                        }));
                    }
                    Some(Poll::Pending) => return Poll::Pending,
                    None => {}
                }
            }
            return Poll::Ready(Err(SolenError::Internal {
                component: "storage",
                detail: "credential write polled after completion".to_owned(),
            }));
        }
    }
}

impl Drop for SecretWriteTask {
    fn drop(&mut self) {
        let Some(mut inner) = self.inner.take() else {
            return;
        };
        if !self.committing.load(Ordering::Acquire) {
            // Never reached commit: dropping rolls back or cancels the queued writer.
            return;
        }
        // Commit was already issued: finish the boundary, synchronously when the outcome is
        // ready, otherwise on a detached task that outlives this dropped future.
        let mut context = Context::from_waker(std::task::Waker::noop());
        if inner.as_mut().poll(&mut context).is_ready() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            drop(handle.spawn(async move {
                drop(inner.await);
            }));
        }
    }
}

impl SolenStorage {
    #[cfg(test)]
    pub(crate) fn set_commit_gate(&mut self, gate: Option<Arc<test_support::CommitGate>>) {
        self.commit_gate = gate;
    }

    async fn commit_secret_mutation(
        &self,
        sql: &'static str,
        args: Vec<SeaValue>,
        updated_unix: i64,
    ) -> Result<u64, SolenError> {
        self.ensure_open()?;
        let committing = Arc::new(AtomicBool::new(false));
        let database = self.handles.writer().clone();
        let effects_storage = self.clone();
        let operation_committing = Arc::clone(&committing);
        let inner: SecretWriteFuture = Box::pin(async move {
            let outcome = with_transaction_effects_retrying(
                &database,
                &RetryConfig::deadlock(),
                move || SecretCommitEffects {
                    revision: None,
                    pending: CredentialCommitPending::new(effects_storage.clone()),
                },
                move |Attempt { txn, effects, .. }| {
                    let args = args.clone();
                    let committing = Arc::clone(&operation_committing);
                    Box::pin(async move {
                        committing.store(false, Ordering::Release);
                        let result = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                sql,
                                args,
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let revision = advance_secret_revision(txn, updated_unix).await?;
                        effects.revision = Some(revision);
                        // Register the in-flight commit before returning Ok so the boundary's
                        // commit() call is always covered by the unstable marker.
                        effects.pending.arm(revision);
                        committing.store(true, Ordering::Release);
                        Ok(result.rows_affected())
                    })
                },
                |error: &DbError| error.is_retryable(),
            )
            .await;
            outcome.map_err(|error| map_db_err(&error))
        });
        SecretWriteTask {
            inner: Some(inner),
            receiver: None,
            committing,
        }
        .await
    }
}

impl SecretStore for SolenStorage {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let parsed = SecretCipher::parse_env_reference(secret_ref).map_err(map_secret_err)?;
            if let Some(env_var) = parsed {
                return Ok(self.cipher.lookup_env(env_var));
            }
            let name = SecretCipher::validate_secret_name(secret_ref).map_err(map_secret_err)?;
            // One statement reads the envelope and commit revision from the same read snapshot.
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT (SELECT envelope FROM secrets WHERE name = ?), \
                            (SELECT value_json FROM settings WHERE scope_key = ? AND key = ?)",
                    vec![
                        name.into(),
                        SECRET_REVISION_SCOPE.into(),
                        SECRET_REVISION_KEY.into(),
                    ],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            if let Some(raw) = row
                .try_get_by_index::<Option<String>>(1)
                .map_err(map_sea_err)?
            {
                self.apply_secret_revision(&raw)?;
            }
            let envelope: Option<String> = row.try_get_by_index(0).map_err(map_sea_err)?;
            let Some(envelope) = envelope else {
                return Ok(None);
            };
            let secret = self.cipher.open(name, &envelope).map_err(map_secret_err)?;
            Ok(Some(secret))
        })
    }

    fn put<'a>(
        &'a self,
        name: &'a str,
        value: &'a SecretValue,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let valid_name = SecretCipher::validate_secret_name(name)
                .map_err(map_secret_err)?
                .to_owned();
            let envelope = self
                .cipher
                .seal(&valid_name, value)
                .map_err(map_secret_err)?;
            self.commit_secret_mutation(
                SECRET_PUT_SQL,
                vec![valid_name.into(), envelope.into(), updated_unix.into()],
                updated_unix,
            )
            .await?;
            Ok(())
        })
    }

    fn delete<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.delete_secret_checked(name).await.map(|_| ())
        })
    }

    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT name FROM secrets ORDER BY name ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            let mut names = Vec::with_capacity(rows.len());
            for row in rows {
                names.push(row.try_get_by_index::<String>(0).map_err(map_sea_err)?);
            }
            Ok(names)
        })
    }

    fn credential_revision(&self) -> Option<u64> {
        let state = self.credential_state();
        if state.is_unstable() {
            return Some(CREDENTIAL_REVISION_UNSTABLE);
        }
        Some(state.revision)
    }
}

impl AccessRuleRepo for SolenStorage {
    fn delete_rule<'a>(
        &'a self,
        scope_key: &'a str,
        principal_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let effects_storage = self.clone();
            let query_scope = scope_key.to_owned();
            let query_principal = principal_id.to_owned();
            with_transaction_effects_retrying(
                self.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(effects_storage.clone(), PolicyRevisionTarget::Access)
                },
                move |Attempt { txn, effects, .. }| {
                    let query_scope = query_scope.clone();
                    let query_principal = query_principal.clone();
                    Box::pin(async move {
                        let result = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM access_rules WHERE scope_key = ? AND principal_id = ?",
                                [query_scope.into(), query_principal.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let removed = result.rows_affected() > 0;
                        effects.complete_attempt(if removed {
                            PolicyCommitChange::Changed
                        } else {
                            PolicyCommitChange::Unchanged
                        });
                        Ok::<bool, PolicyMutationError>(removed)
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }
    fn resolve_access<'a>(
        &'a self,
        key: &'a ConversationKey,
        principal_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            // Deterministic precedence: exact (scope, principal) > (scope, *) > (*, principal) > (*, *).
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix \
                     FROM access_rules \
                     WHERE (scope_key = ? OR scope_key = '*') \
                       AND (principal_id = ? OR principal_id = '*') \
                     ORDER BY \
                       CASE WHEN scope_key = ? THEN 0 ELSE 1 END, \
                       CASE WHEN principal_id = ? THEN 0 ELSE 1 END \
                     LIMIT 1",
                    vec![
                        key.as_str().into(),
                        principal_id.into(),
                        key.as_str().into(),
                        principal_id.into(),
                    ],
                ))
                .await
                .map_err(map_sea_err)?;
            self.reconcile_access_read();
            row.map(|r| decode_access_rule(&r)).transpose()
        })
    }

    fn upsert_rule<'a>(&'a self, rule: &'a AccessRule) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let tools_json = serde_json::to_string(&rule.allowed_tools).map_err(|err| {
                SolenError::Permanent {
                    component: "storage",
                    detail: format!("failed to serialize allowed_tools: {err}"),
                }
            })?;
            let rule = rule.clone();
            let effects_storage = self.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(effects_storage.clone(), PolicyRevisionTarget::Access)
                },
                move |Attempt { txn, effects, .. }| {
                    let rule = rule.clone();
                    let tools_json = tools_json.clone();
                    Box::pin(async move {
                        let role_str = role_to_str(rule.role);
                        let direct_int: i64 = i64::from(rule.direct_allowlisted);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO access_rules \
                             (scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix) \
                             VALUES (?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(scope_key, principal_id) DO UPDATE SET \
                                role = excluded.role, \
                                direct_allowlisted = excluded.direct_allowlisted, \
                                allowed_tools_json = excluded.allowed_tools_json, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                rule.scope_key.into(),
                                rule.principal_id.into(),
                                role_str.into(),
                                direct_int.into(),
                                tools_json.into(),
                                rule.updated_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix \
                     FROM access_rules ORDER BY scope_key ASC, principal_id ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            self.reconcile_access_read();
            let mut rules = Vec::with_capacity(rows.len());
            for row in rows {
                rules.push(decode_access_rule(&row)?);
            }
            Ok(rules)
        })
    }

    fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rules = self.list_rules().await?;
            let fingerprint = solen_core::ports::access_rules_fingerprint(&rules);
            let epoch = self
                .access_revision_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .epoch;
            Ok(fingerprint ^ epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        })
    }

    fn sync_access_revision(&self) -> Option<u64> {
        self.ensure_open().ok()?;
        let mut state = self
            .access_revision_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(state.sync_token())
    }
}

impl ModelProviderRepo for SolenStorage {
    fn upsert_provider<'a>(
        &'a self,
        provider: &'a ModelProviderRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let provider = provider.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let provider = provider.clone();
                    Box::pin(async move {
                        let priority_i64 = i64::from(provider.priority);
                        let vision_i64 = i64::from(provider.supports_vision);
                        let enabled_i64 = i64::from(provider.enabled);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO model_providers \
                             (id, kind, base_url, default_model, api_key_ref, priority, supports_vision, enabled, updated_unix) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(id) DO UPDATE SET \
                                kind = excluded.kind, \
                                base_url = excluded.base_url, \
                                default_model = excluded.default_model, \
                                api_key_ref = excluded.api_key_ref, \
                                priority = excluded.priority, \
                                supports_vision = excluded.supports_vision, \
                                enabled = excluded.enabled, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                provider.id.into(),
                                provider.kind.as_str().into(),
                                provider.base_url.into(),
                                provider.default_model.into(),
                                opt_str_value(provider.api_key_ref),
                                priority_i64.into(),
                                vision_i64.into(),
                                enabled_i64.into(),
                                provider.updated_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn list_enabled_providers(
        &self,
    ) -> BoxFuture<'_, Result<Vec<ModelProviderRecord>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT id, kind, base_url, default_model, api_key_ref, priority, supports_vision, enabled, updated_unix \
                     FROM model_providers WHERE enabled = 1 ORDER BY priority ASC, id ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let id: String = row.try_get_by_index(0).map_err(map_sea_err)?;
                let kind_raw: String = row.try_get_by_index(1).map_err(map_sea_err)?;
                let kind =
                    ProviderProtocol::parse_str(&kind_raw).ok_or_else(|| SolenError::Internal {
                        component: "storage",
                        detail: format!("unknown provider protocol '{kind_raw}'"),
                    })?;
                let base_url: String = row.try_get_by_index(2).map_err(map_sea_err)?;
                let default_model: String = row.try_get_by_index(3).map_err(map_sea_err)?;
                let api_key_ref: Option<String> = row.try_get_by_index(4).map_err(map_sea_err)?;
                let priority_raw: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
                let priority = u16::try_from(priority_raw).unwrap_or(u16::MAX);
                let supports_vision: i64 = row.try_get_by_index(6).map_err(map_sea_err)?;
                let enabled: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
                let updated_unix: i64 = row.try_get_by_index(8).map_err(map_sea_err)?;
                out.push(ModelProviderRecord {
                    id,
                    kind,
                    base_url,
                    default_model,
                    api_key_ref,
                    priority,
                    supports_vision: supports_vision != 0,
                    enabled: enabled != 0,
                    updated_unix,
                });
            }
            Ok(out)
        })
    }
}

#[cfg(feature = "reminders")]
impl ReminderStorePort for SolenStorage {
    fn create_job<'a>(
        &'a self,
        job: &'a NewScheduledJob,
    ) -> BoxFuture<'a, Result<ScheduledJob, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if job.conversation_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_reminder_forbidden",
                });
            }
            if job.schedule_kind == ScheduleKind::Cron {
                let expr = job
                    .cron_expr
                    .as_deref()
                    .ok_or_else(|| SolenError::Permanent {
                        component: "storage",
                        detail: "cron scheduled job missing cron_expr".to_owned(),
                    })?;
                let _parsed = CronExpr::parse(expr).map_err(|err| SolenError::Permanent {
                    component: "storage",
                    detail: format!("invalid cron_expr: {err}"),
                })?;
            }
            let record = ScheduledJob {
                id: job.id.clone(),
                conversation_key: job.conversation_key.clone(),
                created_by: job.created_by.clone(),
                schedule_kind: job.schedule_kind,
                cron_expr: job.cron_expr.clone(),
                next_run_at: job.next_run_at,
                payload_text: job.payload_text.clone(),
                enabled: true,
                last_run_at: None,
                created_at: job.now_unix,
                updated_at: job.now_unix,
            };
            let to_insert = record.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let row = to_insert.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO scheduled_jobs \
                             (id, conversation_key, created_by, schedule_kind, cron_expr, \
                              next_run_at, payload_text, enabled, last_run_at, created_at, updated_at) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)",
                            vec![
                                row.id.into(),
                                row.conversation_key.as_str().into(),
                                row.created_by.into(),
                                row.schedule_kind.as_str().into(),
                                opt_str_value(row.cron_expr),
                                row.next_run_at.into(),
                                row.payload_text.into(),
                                row.created_at.into(),
                                row.updated_at.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            Ok(record)
        })
    }

    fn list_jobs_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Vec<ScheduledJob>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, created_by, schedule_kind, cron_expr, \
                     next_run_at, payload_text, enabled, last_run_at, created_at, updated_at \
                     FROM scheduled_jobs \
                     WHERE conversation_key = ? AND enabled = 1 \
                     ORDER BY next_run_at ASC, id ASC",
                    vec![conversation_key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut jobs = Vec::with_capacity(rows.len());
            for row in rows {
                jobs.push(decode_scheduled_job(&row)?);
            }
            Ok(jobs)
        })
    }

    fn cancel_job_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
        job_id: &'a str,
        now_unix: i64,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let conv = conversation_key.as_str().to_owned();
            let id = job_id.to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let conv = conv.clone();
                    let id = id.clone();
                    Box::pin(async move {
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE scheduled_jobs \
                                 SET enabled = 0, updated_at = ? \
                                 WHERE id = ? AND conversation_key = ? AND enabled = 1",
                                vec![now_unix.into(), id.into(), conv.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<bool, DbError>(res.rows_affected() > 0)
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn claim_due_jobs(
        &self,
        now_unix: i64,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ScheduledJob>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let (claimed, disabled) = with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    Box::pin(async move {
                        // Single-writer BEGIN IMMEDIATE transaction guarantees atomic claim + advance,
                        // eliminating duplicate firing across concurrent ticks or process restarts.
                        let rows = txn
                            .query_all_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "SELECT id, conversation_key, created_by, schedule_kind, cron_expr, \
                                 next_run_at, payload_text, enabled, last_run_at, created_at, updated_at \
                                 FROM scheduled_jobs \
                                 WHERE enabled = 1 AND next_run_at <= ? \
                                 ORDER BY next_run_at ASC, id ASC LIMIT ?",
                                vec![now_unix.into(), limit_i64.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;

                        let mut claimed = Vec::with_capacity(rows.len());
                        let mut disabled = 0usize;
                        for row in rows {
                            let mut job = decode_scheduled_job_db(&row)?;
                            if job.conversation_key.is_official() {
                                txn.execute_raw(Statement::from_sql_and_values(
                                    DatabaseBackend::Sqlite,
                                    "UPDATE scheduled_jobs SET enabled = 0, updated_at = ? WHERE id = ? AND enabled = 1",
                                    [now_unix.into(), job.id.into()],
                                )).await.map_err(driver_db_err)?;
                                disabled = disabled.saturating_add(1);
                                continue;
                            }
                            let next = match job.schedule_kind {
                                ScheduleKind::Once => None,
                                ScheduleKind::Cron => job.cron_expr.as_deref()
                                    .and_then(|raw| CronExpr::parse(raw).ok())
                                    .and_then(|expr| expr.next_after(now_unix)),
                            };
                            job.enabled = next.is_some();
                            job.next_run_at = next.unwrap_or(job.next_run_at);
                            job.last_run_at = Some(now_unix);
                            job.updated_at = now_unix;
                            txn.execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE scheduled_jobs SET enabled = ?, next_run_at = ?, last_run_at = ?, updated_at = ? WHERE id = ? AND enabled = 1",
                                [job.enabled.into(), job.next_run_at.into(), now_unix.into(), now_unix.into(), job.id.clone().into()],
                            )).await.map_err(driver_db_err)?;
                            claimed.push(job);
                        }
                        Ok::<_, DbError>((claimed, disabled))
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            if disabled > 0 {
                aster_forge_logging::warn!(
                    disabled_legacy_official_jobs = disabled,
                    "disabled legacy official reminders"
                );
            }
            Ok(claimed)
        })
    }
}

#[cfg(feature = "reminders")]
fn decode_scheduled_job(row: &sea_orm::QueryResult) -> Result<ScheduledJob, SolenError> {
    let id: String = row.try_get_by_index(0).map_err(map_sea_err)?;
    let raw_key: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let created_by: String = row.try_get_by_index(2).map_err(map_sea_err)?;
    let kind_raw: String = row.try_get_by_index(3).map_err(map_sea_err)?;
    let cron_expr: Option<String> = row.try_get_by_index(4).map_err(map_sea_err)?;
    let next_run_at: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
    let payload_text: String = row.try_get_by_index(6).map_err(map_sea_err)?;
    let enabled_int: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
    let last_run_at: Option<i64> = row.try_get_by_index(8).map_err(map_sea_err)?;
    let created_at: i64 = row.try_get_by_index(9).map_err(map_sea_err)?;
    let updated_at: i64 = row.try_get_by_index(10).map_err(map_sea_err)?;
    let conversation_key = ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
        component: "storage",
        detail: format!("corrupt reminder conversation_key: {err}"),
    })?;
    let schedule_kind = ScheduleKind::parse_str(&kind_raw).ok_or_else(|| SolenError::Internal {
        component: "storage",
        detail: format!("unknown schedule_kind '{kind_raw}'"),
    })?;
    Ok(ScheduledJob {
        id,
        conversation_key,
        created_by,
        schedule_kind,
        cron_expr,
        next_run_at,
        payload_text,
        enabled: enabled_int != 0,
        last_run_at,
        created_at,
        updated_at,
    })
}

#[cfg(feature = "reminders")]
fn decode_scheduled_job_db(row: &sea_orm::QueryResult) -> Result<ScheduledJob, DbError> {
    decode_scheduled_job(row).map_err(|err| {
        driver_db_err(sea_orm::DbErr::Custom(format!(
            "failed to decode scheduled_jobs row: {err}"
        )))
    })
}

async fn open_sqlite_reader_pool(
    db_path: &Path,
    pool_size: u32,
) -> Result<DatabaseConnection, StorageError> {
    let reader_url = sqlite_reader_url(db_path);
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
    SqlxSqliteConnector::connect(opt)
        .await
        .map_err(driver_op_error)
}

async fn apply_pragmas(db: &DatabaseConnection, pragmas: &[&str]) -> Result<(), StorageError> {
    for pragma in pragmas {
        db.execute_sql(pragma).await.map_err(driver_op_error)?;
    }
    Ok(())
}

fn sqlite_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    format!("sqlite://{raw}?mode=rwc")
}

fn sqlite_reader_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    format!("sqlite://{raw}?mode=ro")
}

fn validate_backup_target(active_db: &Path, target: &Path) -> Result<PathBuf, StorageError> {
    if target.as_os_str().is_empty() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path must not be empty",
        });
    }
    if target.to_string_lossy().contains('\0') {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path contains NUL byte",
        });
    }
    if target.exists() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup destination already exists; specify a fresh file path",
        });
    }
    let resolved_target = crate::resolve_path_without_creating(target)?;
    let resolved_active = crate::resolve_path_without_creating(active_db)?;
    let active_wal = PathBuf::from(format!("{}-wal", resolved_active.display()));
    let active_shm = PathBuf::from(format!("{}-shm", resolved_active.display()));
    let active_journal = PathBuf::from(format!("{}-journal", resolved_active.display()));
    if paths_refer_to_same_file(&resolved_target, &resolved_active)
        || paths_refer_to_same_file(&resolved_target, &active_wal)
        || paths_refer_to_same_file(&resolved_target, &active_shm)
        || paths_refer_to_same_file(&resolved_target, &active_journal)
    {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup destination must not overwrite the active database or WAL sidecars",
        });
    }
    Ok(resolved_target)
}

fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        let normalize = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        normalize(left) == normalize(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn opt_str_value(opt: Option<String>) -> SeaValue {
    SeaValue::String(opt)
}

/// Removes NUL bytes (which truncate C strings inside `SQLite` FTS5) and replaces other ASCII/Unicode
/// control characters with spaces so user search terms never trigger FTS5 syntax errors.
fn sanitize_search_query(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\0' {
            continue;
        }
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.trim().to_owned()
}

fn build_fts5_phrase_query(raw: &str) -> String {
    let escaped = raw.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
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

const fn role_to_str(role: PrincipalRole) -> &'static str {
    match role {
        PrincipalRole::Owner => "owner",
        PrincipalRole::Admin => "admin",
        PrincipalRole::Member => "member",
        PrincipalRole::Blocked => "blocked",
    }
}

fn parse_role(raw: &str) -> Result<PrincipalRole, SolenError> {
    match raw {
        "owner" => Ok(PrincipalRole::Owner),
        "admin" => Ok(PrincipalRole::Admin),
        "member" => Ok(PrincipalRole::Member),
        "blocked" => Ok(PrincipalRole::Blocked),
        other => Err(SolenError::Internal {
            component: "storage",
            detail: format!("unknown principal role '{other}'"),
        }),
    }
}

fn decode_message_row(row: &sea_orm::QueryResult) -> Result<StoredMessage, SolenError> {
    let id: i64 = row.try_get_by_index(0).map_err(map_sea_err)?;
    let raw_key: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let platform_msg_id: Option<String> = row.try_get_by_index(2).map_err(map_sea_err)?;
    let sender_id: String = row.try_get_by_index(3).map_err(map_sea_err)?;
    let sender_name: String = row.try_get_by_index(4).map_err(map_sea_err)?;
    let role: String = row.try_get_by_index(5).map_err(map_sea_err)?;
    let content: String = row.try_get_by_index(6).map_err(map_sea_err)?;
    let is_self_int: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
    let created_unix: i64 = row.try_get_by_index(8).map_err(map_sea_err)?;
    let conversation_key = ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
        component: "storage",
        detail: format!("corrupt message conversation_key: {err}"),
    })?;
    Ok(StoredMessage {
        id,
        conversation_key,
        platform_msg_id,
        sender_id,
        sender_name,
        role,
        content,
        is_self: is_self_int != 0,
        created_unix,
    })
}

fn decode_access_rule(row: &sea_orm::QueryResult) -> Result<AccessRule, SolenError> {
    let scope_key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
    let principal_id: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let role_raw: String = row.try_get_by_index(2).map_err(map_sea_err)?;
    let direct_int: i64 = row.try_get_by_index(3).map_err(map_sea_err)?;
    let tools_raw: String = row.try_get_by_index(4).map_err(map_sea_err)?;
    let updated_unix: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
    let allowed_tools: Vec<String> =
        serde_json::from_str(&tools_raw).map_err(|err| SolenError::Internal {
            component: "storage",
            detail: format!("corrupt access_rules.allowed_tools_json: {err}"),
        })?;
    Ok(AccessRule {
        scope_key,
        principal_id,
        role: parse_role(&role_raw)?,
        direct_allowlisted: direct_int != 0,
        allowed_tools,
        updated_unix,
    })
}

pub(crate) fn driver_db_err(err: sea_orm::DbErr) -> DbError {
    DbError::Driver(aster_forge_db::DriverError::new(
        aster_forge_db::DriverStage::Operation,
        err,
    ))
}

fn driver_op_error(err: sea_orm::DbErr) -> StorageError {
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
        SecretEnvelopeError::KeyFileIo { .. }
        | SecretEnvelopeError::Crypto(_)
        | SecretEnvelopeError::InvalidUtf8 => SolenError::Internal {
            component: "storage",
            detail: err.to_string(),
        },
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use tokio::sync::watch;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum GateState {
        Armed,
        Entered,
        Released,
        Completed,
    }

    /// Test-only pause between a durable credential commit and its in-memory revision update.
    ///
    /// Lets the dropped-future regression hold a write pending at the commit boundary
    /// deterministically instead of depending on `SQLite` worker thread scheduling.
    pub(crate) struct CommitGate {
        state: watch::Sender<GateState>,
        receiver: watch::Receiver<GateState>,
    }

    impl CommitGate {
        pub(crate) fn new() -> Arc<Self> {
            let (state, receiver) = watch::channel(GateState::Armed);
            Arc::new(Self { state, receiver })
        }

        pub(crate) fn entered(&self) -> bool {
            !matches!(*self.receiver.borrow(), GateState::Armed)
        }

        pub(crate) async fn wait_entered(&self) {
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| !matches!(*state, GateState::Armed))
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(crate) fn release(&self) {
            self.state.send_replace(GateState::Released);
        }

        pub(crate) async fn wait_completed(&self) {
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| *state == GateState::Completed)
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(super) async fn hold(&self) {
            self.state.send_replace(GateState::Entered);
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| matches!(*state, GateState::Released | GateState::Completed))
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(super) fn complete(&self) {
            self.state.send_replace(GateState::Completed);
        }
    }
}
