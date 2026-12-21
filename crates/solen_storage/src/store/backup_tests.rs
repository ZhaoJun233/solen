use std::path::Path;
use std::sync::Arc;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::config::StorageConfig;
use solen_core::ports::{StorageInspectionStatus, StoragePort};
use tempfile::TempDir;

use super::{verify_backup_artifact, verify_backup_integrity};
use crate::{
    CURRENT_SCHEMA_VERSION, MasterKeySource, SolenStorage, StorageError, StorageOpenOptions,
};

fn test_master_key() -> MasterKey {
    MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
}

fn storage_config(data_dir: &Path) -> StorageConfig {
    StorageConfig {
        data_dir: data_dir.to_path_buf(),
    }
}

fn open_options() -> StorageOpenOptions {
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(test_master_key()),
        ..StorageOpenOptions::default()
    }
}

async fn open_storage(data_dir: &Path) -> SolenStorage {
    SolenStorage::open_with_options(
        &storage_config(data_dir),
        Arc::new(SystemClock),
        open_options(),
    )
    .await
    .expect("open storage")
}

fn directory_entries(dir: &Path) -> Vec<String> {
    let mut names = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn remove_if_exists(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => panic!("failed to remove {}: {err}", path.display()),
    }
}

async fn raw_sql(database_path: &Path, sql: &'static str) {
    let mut connection =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(database_path))
            .await
            .expect("open raw sqlite");
    sea_orm::sqlx::raw_sql(sql)
        .execute(&mut connection)
        .await
        .expect("execute raw sqlite");
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn backup_artifact_integrity_failure_deletes_corrupt_file() {
    let root = TempDir::new().expect("tempdir");
    let corrupt = root.path().join("corrupt-backup.db");
    std::fs::write(&corrupt, b"not a sqlite database").expect("write corrupt artifact");

    let error = verify_backup_artifact(&corrupt)
        .await
        .expect_err("corrupt artifact must fail verification");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!corrupt.exists(), "corrupt backup artifact must be deleted");
}

#[tokio::test]
async fn backup_to_writes_integrity_verified_artifact() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;

    let backup_dir = TempDir::new().expect("backup dir");
    let target = backup_dir.path().join("verified.db");
    let produced = storage.backup_to(&target).await.expect("verified backup");
    assert_eq!(
        produced.file_name(),
        target.file_name(),
        "backup_to must return the canonicalized artifact path"
    );
    assert!(produced.is_file());
    assert!(target.is_file());
    verify_backup_integrity(&target)
        .await
        .expect("fresh backup artifact must pass integrity_check(1)");

    let corrupt = backup_dir.path().join("bad-copy.db");
    let valid_bytes = std::fs::read(&target).expect("read backup");
    let mut truncated = Vec::with_capacity(valid_bytes.len());
    if let Some(prefix) = valid_bytes.get(..64) {
        truncated.extend_from_slice(prefix);
    }
    std::fs::write(&corrupt, truncated).expect("write truncated artifact");
    let error = verify_backup_artifact(&corrupt)
        .await
        .expect_err("truncated artifact must fail verification");
    assert!(matches!(error, StorageError::BackupIntegrity { .. }));
    assert!(!corrupt.exists());

    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn inspect_readonly_reports_uninitialized_without_creating_files() {
    let root = TempDir::new().expect("tempdir");
    let missing_dir = root.path().join("missing-data");
    let missing = SolenStorage::inspect_readonly(&missing_dir).await;
    assert_eq!(missing.status, StorageInspectionStatus::Uninitialized);
    assert_eq!(missing.schema_version, None);
    assert_eq!(missing.expected_schema_version, CURRENT_SCHEMA_VERSION);
    assert!(!missing.is_healthy());
    assert!(!missing_dir.exists(), "inspect must not create data_dir");

    let empty_dir = root.path().join("empty-data");
    std::fs::create_dir(&empty_dir).expect("create empty dir");
    let empty = SolenStorage::inspect_readonly(&empty_dir).await;
    assert_eq!(empty.status, StorageInspectionStatus::Uninitialized);
    assert_eq!(empty.schema_version, None);
    assert!(directory_entries(&empty_dir).is_empty());
}

#[tokio::test]
async fn inspect_readonly_reports_corrupted_without_touching_file() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("corrupt-data");
    std::fs::create_dir(&data_dir).expect("create dir");
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let garbage = b"this is not a valid sqlite database";
    std::fs::write(&database_path, garbage).expect("write garbage");

    let inspection = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(inspection.status, StorageInspectionStatus::Corrupted);
    assert_eq!(inspection.schema_version, None);
    assert_eq!(inspection.expected_schema_version, CURRENT_SCHEMA_VERSION);
    assert!(inspection.detail.is_some());
    assert_eq!(directory_entries(&data_dir), vec!["solen.db".to_owned()]);
    assert_eq!(
        std::fs::read(&database_path).expect("read garbage database"),
        garbage
    );
}

#[tokio::test]
async fn inspect_readonly_classifies_schema_versions_with_zero_side_effects() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    {
        let storage = open_storage(&data_dir).await;
        assert_eq!(
            storage.layout().database_location(),
            storage.layout().database_path().display().to_string()
        );
        storage.checkpoint_and_close().await.expect("close");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    remove_if_exists(&data_dir.join(crate::INSTANCE_LOCK_FILENAME));
    remove_if_exists(&data_dir.join("master.key"));

    let entries_before = directory_entries(&data_dir);
    let bytes_before = std::fs::read(&database_path).expect("read healthy database");
    let healthy = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(healthy.status, StorageInspectionStatus::Healthy);
    assert_eq!(healthy.schema_version, Some(CURRENT_SCHEMA_VERSION));
    assert_eq!(healthy.expected_schema_version, CURRENT_SCHEMA_VERSION);
    assert!(healthy.is_healthy());
    assert_eq!(
        directory_entries(&data_dir),
        entries_before,
        "healthy inspection must not create lock, key, or WAL files"
    );
    assert_eq!(
        std::fs::read(&database_path).expect("read database after healthy inspect"),
        bytes_before,
        "healthy inspection must not modify the database file"
    );

    raw_sql(
        &database_path,
        "UPDATE meta SET value = '3' WHERE key = 'schema_version'; \
         DROP TABLE token_budget_attempts;",
    )
    .await;
    let entries_v3 = directory_entries(&data_dir);
    let bytes_v3 = std::fs::read(&database_path).expect("read v3 database");
    let needs_migration = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(
        needs_migration.status,
        StorageInspectionStatus::NeedsMigration
    );
    assert_eq!(needs_migration.schema_version, Some(3));
    assert_eq!(
        needs_migration.expected_schema_version,
        CURRENT_SCHEMA_VERSION
    );
    assert!(!needs_migration.is_healthy());
    assert_eq!(directory_entries(&data_dir), entries_v3);
    assert_eq!(
        std::fs::read(&database_path).expect("read v3 database after inspect"),
        bytes_v3,
        "inspection must not run migrations"
    );
    let still_needs_migration = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(
        still_needs_migration.status,
        StorageInspectionStatus::NeedsMigration
    );
    assert_eq!(still_needs_migration.schema_version, Some(3));

    raw_sql(
        &database_path,
        "UPDATE meta SET value = '5' WHERE key = 'schema_version';",
    )
    .await;
    let entries_too_new = directory_entries(&data_dir);
    let too_new = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(too_new.status, StorageInspectionStatus::SchemaVersionTooNew);
    assert_eq!(too_new.schema_version, Some(5));
    assert_eq!(too_new.expected_schema_version, CURRENT_SCHEMA_VERSION);
    assert!(!too_new.is_healthy());
    assert_eq!(directory_entries(&data_dir), entries_too_new);
}
