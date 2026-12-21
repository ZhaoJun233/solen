//! Online hot backups with post-write integrity verification and strictly read-only inspection.

use std::path::{Path, PathBuf};

use sea_orm::sqlx::{Connection as _, Row as _, SqliteConnection};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::ports::{StorageInspection, StorageInspectionStatus};

use crate::lock::restrict_file_permissions_0600;
use crate::migration::CURRENT_SCHEMA_VERSION;

use super::{SolenStorage, StorageError, driver_op_error, open_sqlite_immutable_connection};

impl SolenStorage {
    /// Creates an atomic online hot backup at `target` via `VACUUM INTO ?`.
    ///
    /// Refuses empty paths, existing files/directories, NUL bytes, or paths colliding with the
    /// active `solen.db` (or its `-wal` / `-shm` sidecar files). The fresh artifact is reopened
    /// read-only for `PRAGMA integrity_check(1)`; a failing or unreadable copy is deleted.
    ///
    /// # Errors
    /// Returns [`StorageError`] on invalid destination path, `SQLite` backup failure, or
    /// post-write integrity verification failure.
    pub async fn backup_to(&self, target: &Path) -> Result<PathBuf, StorageError> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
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
        verify_backup_artifact(&validated).await?;
        aster_forge_logging::info!(
            backup_path = %validated.display(),
            "completed verified online sqlite hot backup"
        );
        Ok(validated)
    }

    /// Inspects `<data_dir>/solen.db` strictly read-only with zero filesystem side effects.
    ///
    /// Never creates `data_dir`, `solen.lock`, or `master.key`, never writes `WAL`, and never
    /// runs migrations. Missing data directory or database file reports
    /// [`StorageInspectionStatus::Uninitialized`]; an unreadable or integrity-failing file
    /// reports [`StorageInspectionStatus::Corrupted`]; otherwise `meta.schema_version` is
    /// classified against [`CURRENT_SCHEMA_VERSION`].
    pub async fn inspect_readonly(data_dir: &Path) -> StorageInspection {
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

fn inspection_with_detail(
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

async fn inspect_open_database(connection: &mut SqliteConnection) -> StorageInspection {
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

/// Verifies a freshly written backup artifact under `PRAGMA integrity_check(1)`; on any
/// failure the suspect artifact is deleted before returning the explicit error.
async fn verify_backup_artifact(path: &Path) -> Result<(), StorageError> {
    match verify_backup_integrity(path).await {
        Ok(()) => Ok(()),
        Err(mut failure) => {
            let removal = std::fs::remove_file(path);
            if let Err(remove_err) = removal
                && remove_err.kind() != std::io::ErrorKind::NotFound
            {
                aster_forge_logging::warn!(
                    backup_path = %path.display(),
                    error = %remove_err,
                    "failed to delete corrupt backup artifact"
                );
                if let StorageError::BackupIntegrity { detail, .. } = &mut failure {
                    detail.push_str("; failed to remove corrupt backup artifact");
                }
            }
            Err(failure)
        }
    }
}

async fn verify_backup_integrity(path: &Path) -> Result<(), StorageError> {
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
    if let Err(err) = connection.close().await {
        aster_forge_logging::warn!(
            backup_path = %path.display(),
            error = %err,
            "failed to close backup verification connection"
        );
    }
    match verdict {
        Ok(text) if text.eq_ignore_ascii_case("ok") => Ok(()),
        Ok(text) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail: format!("integrity check reported: {text}"),
        }),
        Err(detail) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail,
        }),
    }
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

#[cfg(test)]
#[path = "backup_tests.rs"]
mod backup_tests;
