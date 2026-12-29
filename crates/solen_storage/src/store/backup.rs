//! Online hot backups with post-write integrity verification and strictly read-only inspection.

mod snapshot;
mod staging;
mod wal;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(test)]
use sea_orm::DatabaseConnection;
use sea_orm::sqlx::{Connection as _, Row as _, SqliteConnection};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::ports::{StorageInspection, StorageInspectionStatus};

use crate::migration::CURRENT_SCHEMA_VERSION;

use super::{
    SolenStorage, StorageError, StorageHandles, driver_op_error, open_sqlite_immutable_connection,
};
#[cfg(test)]
use snapshot::DatabaseSignature;
use snapshot::DatabaseSnapshot;

#[cfg(test)]
use tokio::sync::oneshot;

#[cfg(test)]
pub(super) struct PostVacuumHook {
    reached: oneshot::Sender<PathBuf>,
    resume: oneshot::Receiver<()>,
    worker: oneshot::Sender<tokio::task::JoinHandle<()>>,
}

impl SolenStorage {
    /// Creates an atomic online hot backup at `target` via `VACUUM INTO ?`.
    ///
    /// Refuses empty paths, existing files/directories, NUL bytes, or paths colliding with the
    /// active `solen.db` (or its `-wal` / `-shm` sidecar files). Each call reserves a private
    /// staging directory beside `target`, exclusively creates and pins `backup.sqlite` before
    /// `VACUUM INTO` writes into it, snapshots the source logical content before and after the
    /// copy, fingerprints the created object, verifies read-only `PRAGMA integrity_check(1)` plus
    /// source snapshot consistency, and publishes it with a non-overwriting hard link from the
    /// detached worker task before notifying the caller.
    /// Concurrent calls serialize on one worker gate. Cancellation before publication is observed
    /// by the worker, which then removes only objects it exclusively created and still owns. No
    /// caller poll is needed between verification and publication, so scheduling delays cannot
    /// swap the published file.
    ///
    /// # Errors
    /// Returns [`StorageError`] on invalid destination path, `SQLite` backup failure, publish
    /// collision, staging identity mismatch, or post-write integrity verification failure.
    pub async fn backup_to(&self, target: &Path) -> Result<PathBuf, StorageError> {
        self.backup_to_inner(
            target,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn backup_to_with_post_vacuum_hook(
        &self,
        target: &Path,
        hook: Option<PostVacuumHook>,
    ) -> Result<PathBuf, StorageError> {
        self.backup_to_inner(target, hook).await
    }

    async fn backup_to_inner(
        &self,
        target: &Path,
        #[cfg(test)] post_vacuum_hook: Option<PostVacuumHook>,
    ) -> Result<PathBuf, StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Closed);
        }
        self.handles.active.check()?;
        let validated = validate_backup_target(self.layout.database_path(), target)?;
        let stage_parent = validated
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stage_dir = staging::create_private_staging_dir(stage_parent)?;
        let stage_file = stage_dir.join(staging::STAGE_FILE_NAME);
        let Some(stage_utf8) = stage_file.to_str().map(ToOwned::to_owned) else {
            if let Err(err) = std::fs::remove_dir(&stage_dir) {
                aster_forge_logging::warn!(
                    stage_dir = %stage_dir.display(),
                    error = %err,
                    "failed to remove backup staging directory"
                );
            }
            return Err(StorageError::InvalidBackupTarget {
                path: target.to_path_buf(),
                reason: "target path must be valid UTF-8",
            });
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let handles = self.handles.clone();
        let backup_gate = Arc::clone(&self.backup_gate);
        let worker_stage_dir = stage_dir.clone();
        let worker_stage_file = stage_file.clone();
        let worker_target = validated.clone();
        let worker_cancelled = Arc::clone(&cancelled);
        let (sender, receiver) = tokio::sync::oneshot::channel::<Result<PathBuf, StorageError>>();
        #[cfg(test)]
        let (worker_tx, pause) = post_vacuum_hook
            .map(|hook| (hook.worker, (hook.reached, hook.resume)))
            .unzip();
        let worker = tokio::spawn(async move {
            let _backup_gate = backup_gate.lock().await;
            let mut guard = staging::StagingGuard::begin(&worker_stage_dir, &worker_stage_file);
            let outcome = run_backup_worker(
                &handles,
                &worker_stage_file,
                &stage_utf8,
                &worker_target,
                &worker_cancelled,
                &mut guard,
                #[cfg(test)]
                pause,
            )
            .await;
            match outcome {
                Ok(()) => {
                    // Finish staging cleanup before waking the caller: the target and absence of
                    // staging artifacts are already final when the caller's waker fires.
                    drop(guard);
                    drop(sender.send(Ok(worker_target)));
                }
                Err(mut failure) => {
                    guard.fail(&mut failure);
                    drop(sender.send(Err(failure)));
                }
            }
        });
        let cancel_guard = CancelOnDrop::new(Arc::clone(&cancelled));
        #[cfg(test)]
        if let Some(tx) = worker_tx {
            tx.send(worker).map_err(|_handle| {
                StorageError::Io(io::Error::other("backup worker observer closed"))
            })?;
        }
        #[cfg(not(test))]
        drop(worker);
        let reply = receiver.await;
        cancel_guard.disarm();
        match reply {
            Ok(Ok(path)) => {
                aster_forge_logging::info!(
                    backup_path = %path.display(),
                    "completed verified online sqlite hot backup"
                );
                Ok(path)
            }
            Ok(Err(failure)) => Err(failure),
            Err(_closed) => Err(StorageError::Io(io::Error::other(
                "backup staging worker ended without a result",
            ))),
        }
    }

    /// Inspects `<data_dir>/solen.db` strictly read-only with zero filesystem side effects.
    ///
    /// Never creates `data_dir`, `solen.lock`, or `master.key`, never writes `WAL`, and never
    /// runs migrations. When `solen.db` has live `-wal`/`-shm` sidecars the database and `-wal`
    /// sidecar are copied into an isolated system temp directory (without carrying over stale
    /// `-shm` index state) and read through the normal `SQLite` WAL view so un-checkpointed commits
    /// (and corrupt WAL bytes) are observed without touching `data_dir`; otherwise `immutable=1`
    /// reads the single file. Missing data directory or
    /// database file reports [`StorageInspectionStatus::Uninitialized`]; an unreadable,
    /// integrity-failing, or corrupt-WAL snapshot reports [`StorageInspectionStatus::Corrupted`];
    /// otherwise `meta.schema_version` is classified against [`CURRENT_SCHEMA_VERSION`].
    pub async fn inspect_readonly(data_dir: &Path) -> StorageInspection {
        let data_dir = match super::paths::data_dir(data_dir) {
            Ok(dir) => dir,
            Err(err) => {
                return inspection_with_detail(
                    StorageInspectionStatus::Corrupted,
                    None,
                    err.to_string(),
                );
            }
        };
        let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
        if !data_dir.is_dir() {
            return inspection_with_detail(
                StorageInspectionStatus::Uninitialized,
                None,
                "data directory does not exist",
            );
        }
        if !database_path.exists() {
            return inspection_with_detail(
                StorageInspectionStatus::Uninitialized,
                None,
                "database file does not exist",
            );
        }
        if !database_path.is_file() {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                "database path is not a regular file",
            );
        }
        if has_wal_sidecar(&database_path) {
            return wal::inspect_wal_snapshot(&database_path).await;
        }
        let mut connection = match open_sqlite_immutable_connection(&database_path).await {
            Ok(connection) => connection,
            Err(err) => {
                return inspection_with_detail(
                    StorageInspectionStatus::Corrupted,
                    None,
                    format!("failed to open database read-only: {err}"),
                );
            }
        };
        let inspection = inspect_open_database(&mut connection).await;
        if let Err(err) = connection.close().await {
            aster_forge_logging::warn!(
                error = %err,
                "failed to close read-only storage inspection connection"
            );
        }
        inspection
    }
}

/// Arms the worker's cancellation flag if the caller drops the backup future before completion.
struct CancelOnDrop {
    cancelled: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDrop {
    fn new(cancelled: Arc<AtomicBool>) -> Self {
        Self {
            cancelled,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled.store(true, Ordering::Release);
        }
    }
}

async fn run_backup_worker(
    handles: &StorageHandles,
    stage_file: &Path,
    stage_utf8: &str,
    target: &Path,
    cancelled: &AtomicBool,
    guard: &mut staging::StagingGuard,
    #[cfg(test)] pause: Option<(oneshot::Sender<PathBuf>, oneshot::Receiver<()>)>,
) -> Result<(), StorageError> {
    // Exclusively create and pin the staging object before SQLite ever touches the path.
    guard.create_stage_file()?;
    ensure_not_cancelled(cancelled)?;
    handles.active.check()?;
    let pre_snapshot = snapshot::read_source_snapshot(handles.writer()).await?;
    ensure_not_cancelled(cancelled)?;
    #[cfg(unix)]
    guard.confirm_created_path()?;
    let vacuum = handles
        .writer()
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "VACUUM INTO ?",
            vec![stage_utf8.into()],
        ))
        .await;
    // SQLite can reject a substituted file before the normal fingerprint check.
    #[cfg(unix)]
    if vacuum.is_err() {
        guard.confirm_created_path()?;
    }
    vacuum.map_err(driver_op_error)?;
    ensure_not_cancelled(cancelled)?;
    #[cfg(test)]
    if let Some((reached, resume)) = pause {
        reached
            .send(stage_file.to_owned())
            .map_err(|_path| StorageError::Io(io::Error::other("post-vacuum observer closed")))?;
        resume
            .await
            .map_err(|_closed| StorageError::Io(io::Error::other("post-vacuum resume closed")))?;
        ensure_not_cancelled(cancelled)?;
    }
    let identity = guard.fingerprint_created()?;
    let post_snapshot = snapshot::read_source_snapshot(handles.writer()).await?;
    ensure_not_cancelled(cancelled)?;
    verify_backup_integrity_with(
        stage_file,
        BackupCheck::Snapshot {
            pre: &pre_snapshot,
            post: &post_snapshot,
        },
    )
    .await?;
    ensure_not_cancelled(cancelled)?;
    staging::publish_verified_backup(stage_file, target, &identity, cancelled)?;
    Ok(())
}

fn ensure_not_cancelled(cancelled: &AtomicBool) -> Result<(), StorageError> {
    if cancelled.load(Ordering::Acquire) {
        return Err(staging::cancelled_error());
    }
    Ok(())
}

#[cfg(test)]
async fn read_source_signature(
    connection: &DatabaseConnection,
) -> Result<DatabaseSignature, StorageError> {
    Ok(snapshot::read_source_snapshot(connection).await?.signature)
}

pub(super) fn sidecar_path(database_path: &Path, suffix: &str) -> PathBuf {
    let mut raw = database_path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn has_wal_sidecar(database_path: &Path) -> bool {
    let wal_nonempty = std::fs::metadata(sidecar_path(database_path, "-wal"))
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    let shm_present =
        std::fs::metadata(sidecar_path(database_path, "-shm")).is_ok_and(|meta| meta.is_file());
    wal_nonempty || shm_present
}

pub(super) fn inspection_with_detail(
    status: StorageInspectionStatus,
    schema_version: Option<u32>,
    detail: impl Into<String>,
) -> StorageInspection {
    StorageInspection {
        status,
        schema_version,
        expected_schema_version: CURRENT_SCHEMA_VERSION,
        detail: Some(detail.into()),
    }
}

fn inspection_without_detail(
    status: StorageInspectionStatus,
    schema_version: Option<u32>,
) -> StorageInspection {
    StorageInspection {
        status,
        schema_version,
        expected_schema_version: CURRENT_SCHEMA_VERSION,
        detail: None,
    }
}

pub(super) async fn inspect_open_database(connection: &mut SqliteConnection) -> StorageInspection {
    match run_integrity_check(connection).await {
        Ok(verdict) if verdict.eq_ignore_ascii_case("ok") => {}
        Ok(verdict) => {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                format!("integrity check reported: {verdict}"),
            );
        }
        Err(detail) => {
            return inspection_with_detail(StorageInspectionStatus::Corrupted, None, detail);
        }
    }
    match read_inspected_schema_version(connection).await {
        Ok(Some(version)) if version > CURRENT_SCHEMA_VERSION => inspection_with_detail(
            StorageInspectionStatus::SchemaVersionTooNew,
            Some(version),
            "database schema is newer than this binary supports",
        ),
        Ok(Some(version)) if version < CURRENT_SCHEMA_VERSION => inspection_with_detail(
            StorageInspectionStatus::NeedsMigration,
            Some(version),
            "database schema is older than this binary supports",
        ),
        Ok(Some(version)) => {
            inspection_without_detail(StorageInspectionStatus::Healthy, Some(version))
        }
        Ok(None) => inspection_with_detail(
            StorageInspectionStatus::NeedsMigration,
            None,
            "meta.schema_version is missing",
        ),
        Err(detail) => inspection_with_detail(StorageInspectionStatus::Corrupted, None, detail),
    }
}

async fn run_integrity_check(connection: &mut SqliteConnection) -> Result<String, String> {
    let row = sea_orm::sqlx::query("PRAGMA integrity_check(1);")
        .fetch_one(&mut *connection)
        .await
        .map_err(|err| format!("integrity check failed: {err}"))?;
    row.try_get::<String, _>(0)
        .map_err(|err| format!("integrity check result unreadable: {err}"))
}

async fn read_inspected_schema_version(
    connection: &mut SqliteConnection,
) -> Result<Option<u32>, String> {
    let meta_exists = sea_orm::sqlx::query(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let meta_count: i64 = meta_exists
        .try_get(0)
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    if meta_count == 0 {
        return Ok(None);
    }
    let row = sea_orm::sqlx::query("SELECT value FROM meta WHERE key = ?")
        .bind("schema_version")
        .fetch_optional(&mut *connection)
        .await
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let raw: String = row
        .try_get(0)
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let version = raw
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid meta.schema_version value: {err}"))?;
    Ok(Some(version))
}

#[cfg(test)]
async fn verify_backup_artifact(path: &Path) -> Result<(), StorageError> {
    match verify_backup_integrity(path, None).await {
        Ok(()) => Ok(()),
        Err(failure) => {
            if let Err(remove_err) = std::fs::remove_file(path)
                && remove_err.kind() != io::ErrorKind::NotFound
            {
                aster_forge_logging::warn!(
                    backup_path = %path.display(),
                    error = %remove_err,
                    "failed to delete unverified backup artifact"
                );
            }
            Err(failure)
        }
    }
}

enum BackupCheck<'a> {
    #[cfg(test)]
    IntegrityOnly,
    #[cfg(test)]
    Signature(&'a DatabaseSignature),
    Snapshot {
        pre: &'a DatabaseSnapshot,
        post: &'a DatabaseSnapshot,
    },
}

#[cfg(test)]
async fn verify_backup_integrity(
    path: &Path,
    expected_source: Option<&DatabaseSignature>,
) -> Result<(), StorageError> {
    let check = match expected_source {
        Some(expected) => BackupCheck::Signature(expected),
        None => BackupCheck::IntegrityOnly,
    };
    verify_backup_integrity_with(path, check).await
}

async fn verify_backup_integrity_with(
    path: &Path,
    check: BackupCheck<'_>,
) -> Result<(), StorageError> {
    let mut connection = match open_sqlite_immutable_connection(path).await {
        Ok(connection) => connection,
        Err(err) => {
            return Err(StorageError::BackupIntegrity {
                path: path.to_path_buf(),
                detail: format!("backup could not be opened read-only: {err}"),
            });
        }
    };
    let verdict = run_integrity_check(&mut connection).await;
    let verification = match verdict {
        Ok(text) if text.eq_ignore_ascii_case("ok") => {
            verify_consistent_snapshot(&mut connection, path, check).await
        }
        Ok(text) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail: format!("integrity check reported: {text}"),
        }),
        Err(detail) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail,
        }),
    };
    if let Err(err) = connection.close().await {
        aster_forge_logging::warn!(
            backup_path = %path.display(),
            error = %err,
            "failed to close backup verification connection"
        );
    }
    verification
}

async fn verify_consistent_snapshot(
    connection: &mut SqliteConnection,
    path: &Path,
    check: BackupCheck<'_>,
) -> Result<(), StorageError> {
    let actual = snapshot::read_backup_snapshot(connection)
        .await
        .map_err(|detail| StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail,
        })?;
    let outcome = match check {
        #[cfg(test)]
        BackupCheck::IntegrityOnly => Ok(()),
        #[cfg(test)]
        BackupCheck::Signature(expected) => {
            snapshot::validate_backup_signature(expected, &actual.signature)
        }
        BackupCheck::Snapshot { pre, post } => {
            snapshot::validate_backup_snapshot(pre, post, &actual)
        }
    };
    outcome.map_err(|detail| StorageError::BackupIntegrity {
        path: path.to_path_buf(),
        detail,
    })
}

fn validate_backup_parent(parent: &Path) -> Result<(), StorageError> {
    let meta = std::fs::symlink_metadata(parent)?;
    if !meta.is_dir() {
        return Err(StorageError::InvalidBackupTarget {
            path: parent.to_path_buf(),
            reason: "backup parent must be an existing directory, not a symlink",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // Obtain kernel credentials without creating a probe file in the destination.
        let (socket, _peer) = tokio::net::UnixStream::pair()?;
        let uid = socket.peer_cred()?.uid();
        if (meta.uid() != uid && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
            return Err(StorageError::InvalidBackupTarget {
                path: parent.to_path_buf(),
                reason: "backup parent must be owned by the current user or root and not writable by group or others",
            });
        }
    }
    Ok(())
}

fn validate_backup_target(active_db: &Path, target: &Path) -> Result<PathBuf, StorageError> {
    if target.as_os_str().is_empty() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path must not be empty",
        });
    }
    if super::paths::absolute(target).is_err() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path is invalid or not UTF-8",
        });
    }
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_backup_parent(parent)?;
    if target.try_exists()? || target.is_symlink() {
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

#[cfg(test)]
#[path = "backup_tests.rs"]
mod backup_tests;
#[cfg(test)]
#[path = "backup/r5_tests.rs"]
mod r5_tests;
