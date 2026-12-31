use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::config::StorageConfig;
use solen_core::ports::{StorageInspectionStatus, StoragePort};
use tempfile::TempDir;

use super::staging::{STAGE_FILE_NAME, StagingGuard};
use super::{
    DatabaseSignature, read_source_signature, verify_backup_artifact, verify_backup_integrity,
};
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

async fn source_signature(storage: &SolenStorage) -> DatabaseSignature {
    read_source_signature(storage.writer())
        .await
        .expect("read source signature")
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

#[cfg(unix)]
#[tokio::test]
async fn backup_requires_existing_trusted_parent_before_staging() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root.path().join("data")).await;
    let parent = root.path().join("backups");
    let target = parent.join("control.db");
    assert!(storage.backup_to(&target).await.is_err());
    assert!(!parent.exists());
    std::fs::create_dir(&parent).expect("mkdir");
    for mode in [0o777, 0o770] {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).expect("shared");
        assert!(matches!(
            storage.backup_to(&target).await,
            Err(StorageError::InvalidBackupTarget { .. })
        ));
        assert_eq!(std::fs::read_dir(&parent).expect("inspect").count(), 0);
    }
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).expect("private");
    storage.backup_to(&target).await.expect("trusted backup");
    assert!(target.is_file());
}

#[tokio::test]
async fn backup_to_writes_integrity_verified_artifact() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;

    let backup_dir = TempDir::new().expect("backup dir");
    let target = backup_dir.path().join("verified.db");
    let signature = source_signature(&storage).await;
    let produced = storage.backup_to(&target).await.expect("verified backup");
    assert_eq!(
        produced.file_name(),
        target.file_name(),
        "backup_to must return the canonicalized artifact path"
    );
    assert!(produced.is_file());
    assert!(target.is_file());
    verify_backup_integrity(&target, Some(&signature))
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

    let too_new_version = CURRENT_SCHEMA_VERSION.saturating_add(1);
    {
        let mut connection =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&database_path))
                .await
                .expect("open raw sqlite");
        sea_orm::sqlx::query("UPDATE meta SET value = ? WHERE key = 'schema_version'")
            .bind(too_new_version.to_string())
            .execute(&mut connection)
            .await
            .expect("bump schema version");
        connection.close().await.expect("close raw sqlite");
    }
    let entries_too_new = directory_entries(&data_dir);
    let too_new = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(too_new.status, StorageInspectionStatus::SchemaVersionTooNew);
    assert_eq!(too_new.schema_version, Some(too_new_version));
    assert_eq!(too_new.expected_schema_version, CURRENT_SCHEMA_VERSION);
    assert!(!too_new.is_healthy());
    assert_eq!(directory_entries(&data_dir), entries_too_new);
}

#[tokio::test]
async fn backup_to_preserves_preexisting_destination_on_failure() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let destination_dir = TempDir::new().expect("destination dir");
    let target = destination_dir.path().join("existing-backup.db");
    let sentinel = b"synthetic-preexisting-backup-sentinel";
    std::fs::write(&target, sentinel).expect("write pre-existing destination");

    let error = storage
        .backup_to(&target)
        .await
        .expect_err("existing destination must be rejected");
    assert!(
        matches!(error, StorageError::InvalidBackupTarget { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        std::fs::read(&target).expect("reread pre-existing destination"),
        sentinel,
        "cleanup must never delete a destination that existed before backup_to"
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[test]
fn staging_guard_cleans_up_owned_artifacts_on_failure_and_drop() {
    let root = TempDir::new().expect("tempdir");

    let failed_dir = root.path().join("stage-failed");
    std::fs::create_dir(&failed_dir).expect("create failed staging dir");
    let failed = failed_dir.join(STAGE_FILE_NAME);
    {
        let mut guard = StagingGuard::begin(&failed_dir, &failed);
        guard
            .create_stage_file()
            .expect("exclusive create failed staging file");
        std::fs::write(&failed, b"partial-vacuum-or-verify-output")
            .expect("write partial artifact");
        let mut failure = StorageError::BackupIntegrity {
            path: failed.clone(),
            detail: "synthetic integrity failure".to_owned(),
        };
        guard.fail(&mut failure);
    }
    assert!(
        !failed.exists(),
        "explicit failure path must delete the bound unverified artifact"
    );
    assert!(
        !failed_dir.exists(),
        "explicit failure path must remove the empty private staging dir"
    );

    let dropped_dir = root.path().join("stage-dropped");
    std::fs::create_dir(&dropped_dir).expect("create dropped staging dir");
    let dropped = dropped_dir.join(STAGE_FILE_NAME);
    {
        let mut guard = StagingGuard::begin(&dropped_dir, &dropped);
        guard
            .create_stage_file()
            .expect("exclusive create dropped staging file");
        std::fs::write(&dropped, b"partial").expect("write aborted artifact");
    }
    assert!(
        !dropped.exists(),
        "RAII drop path must delete the bound unverified artifact"
    );
    assert!(
        !dropped_dir.exists(),
        "RAII drop path must remove the empty private staging dir"
    );

    // Unbound pre-existing files are never owned and must survive failure cleanup and drop.
    let foreign_dir = root.path().join("stage-foreign");
    std::fs::create_dir(&foreign_dir).expect("create foreign staging dir");
    let foreign = foreign_dir.join(STAGE_FILE_NAME);
    std::fs::write(&foreign, b"foreign").expect("write foreign file");
    let mut failure = StorageError::BackupIntegrity {
        path: foreign.clone(),
        detail: "synthetic integrity failure".to_owned(),
    };
    StagingGuard::begin(&foreign_dir, &foreign).fail(&mut failure);
    assert_eq!(
        std::fs::read(&foreign).expect("read foreign file"),
        b"foreign",
        "unbound foreign file must never be deleted"
    );
    assert!(foreign_dir.is_dir());
}

#[tokio::test]
async fn verify_backup_integrity_rejects_mismatched_source_signature() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let target = backup_dir.path().join("signed.db");
    storage.backup_to(&target).await.expect("backup");
    verify_backup_integrity(&target, Some(&signature))
        .await
        .expect("matching source signature must verify");

    let foreign_app = backup_dir.path().join("foreign-app-id.db");
    std::fs::copy(&target, &foreign_app).expect("copy backup");
    raw_sql(&foreign_app, "PRAGMA application_id = 4242;").await;
    let error = verify_backup_integrity(&foreign_app, Some(&signature))
        .await
        .expect_err("foreign application_id must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );

    let foreign_meta = backup_dir.path().join("foreign-meta.db");
    std::fs::copy(&target, &foreign_meta).expect("copy backup");
    raw_sql(
        &foreign_meta,
        "INSERT INTO meta (key, value, updated_unix) VALUES ('foreign_probe', '1', 0);",
    )
    .await;
    let error = verify_backup_integrity(&foreign_meta, Some(&signature))
        .await
        .expect_err("foreign meta digest must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );

    let foreign_user_version = backup_dir.path().join("foreign-user-version.db");
    std::fs::copy(&target, &foreign_user_version).expect("copy backup");
    raw_sql(&foreign_user_version, "PRAGMA user_version = 7;").await;
    let error = verify_backup_integrity(&foreign_user_version, Some(&signature))
        .await
        .expect_err("foreign user_version must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[cfg(unix)]
#[tokio::test]
async fn backup_to_removes_fresh_artifact_when_vacuum_into_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let locked_dir = root.path().join("readonly-backup-dir");
    std::fs::create_dir(&locked_dir).expect("create backup dir");
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o500))
        .expect("restrict backup dir");
    let target = locked_dir.join("failed.db");

    let outcome = storage.backup_to(&target).await;

    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore backup dir permissions");
    let error = outcome.expect_err("VACUUM INTO into read-only directory must fail");
    assert!(
        !matches!(error, StorageError::InvalidBackupTarget { .. }),
        "expected VACUUM failure, got: {error:?}"
    );
    assert!(
        !target.exists(),
        "failed VACUUM INTO must not leave a target file"
    );
    assert!(directory_entries(&locked_dir).is_empty());
    storage.checkpoint_and_close().await.expect("close");
}

fn poll_once<F: Future>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    future.as_mut().poll(&mut context)
}

fn assert_pending<F: Future>(future: &mut Pin<Box<F>>, label: &str) {
    assert!(
        matches!(poll_once(future), Poll::Pending),
        "{label} backup future must reach Pending before publication"
    );
}

async fn await_backup<F>(future: Pin<Box<F>>) -> Result<std::path::PathBuf, StorageError>
where
    F: Future<Output = Result<std::path::PathBuf, StorageError>>,
{
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("backup future timed out")
}

fn assert_no_staging_leftovers(dir: &Path) {
    let leftovers = directory_entries(dir)
        .into_iter()
        .filter(|name| name.starts_with(".solen-backup") || name.contains(".tmp"))
        .collect::<Vec<_>>();
    assert!(
        leftovers.is_empty(),
        "staging files left behind: {leftovers:?}"
    );
}

#[tokio::test]
async fn backup_to_concurrent_poll_loser_preserves_winner_artifact() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    for round in 0..8 {
        let target = backup_dir.path().join(format!("shared-target-{round}.db"));
        let mut winner = Box::pin(storage.backup_to(&target));
        let mut loser = Box::pin(storage.backup_to(&target));
        assert_pending(&mut winner, "winner");
        assert_pending(&mut loser, "loser");
        let produced = await_backup(winner)
            .await
            .expect("first concurrent backup must publish");
        assert_eq!(produced.file_name(), target.file_name());
        let error = await_backup(loser)
            .await
            .expect_err("second concurrent backup must fail once target is published");
        assert!(
            matches!(error, StorageError::InvalidBackupTarget { .. }),
            "round {round}: unexpected loser error: {error:?}"
        );
        assert!(
            target.is_file(),
            "round {round}: loser failure must not delete winner artifact"
        );
        verify_backup_integrity(&target, Some(&signature))
            .await
            .expect("winner artifact must remain integrity-verified");
        assert_no_staging_leftovers(backup_dir.path());
    }
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn backup_to_failed_cleanup_preserves_externally_planted_target() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let source = backup_dir.path().join("external-verified.db");
    storage
        .backup_to(&source)
        .await
        .expect("create verified external source");
    for round in 0..8 {
        let target = backup_dir.path().join(format!("raced-target-{round}.db"));
        let mut pending = Box::pin(storage.backup_to(&target));
        assert_pending(&mut pending, "pending backup");
        std::fs::hard_link(&source, &target).expect("plant external hard link at target");
        let planted = std::fs::read(&target).expect("read planted target");
        let error = await_backup(pending)
            .await
            .expect_err("backup must fail when an external file occupies target");
        assert!(
            matches!(error, StorageError::InvalidBackupTarget { .. }),
            "round {round}: unexpected error: {error:?}"
        );
        assert!(
            target.is_file(),
            "round {round}: failed cleanup must not delete planted target"
        );
        assert_eq!(
            std::fs::read(&target).expect("reread planted target"),
            planted,
            "round {round}: failed cleanup must not modify planted target"
        );
        assert!(
            source.is_file(),
            "round {round}: external hard-link source must remain"
        );
        verify_backup_integrity(&target, Some(&signature))
            .await
            .expect("planted verified target must stay valid");
        assert_no_staging_leftovers(backup_dir.path());
        remove_if_exists(&target);
    }
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn concurrent_join_backups_yield_exactly_one_winner_without_leftovers() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    for round in 0..12 {
        let target = backup_dir.path().join(format!("joined-target-{round}.db"));
        let (left, right) = tokio::join!(storage.backup_to(&target), storage.backup_to(&target));
        let (winner_path, loser_error) = match (left, right) {
            (Ok(path), Err(error)) | (Err(error), Ok(path)) => (path, error),
            (Ok(_), Ok(_)) => panic!("round {round}: both concurrent backups succeeded"),
            (Err(_), Err(_)) => panic!("round {round}: both concurrent backups failed"),
        };
        assert_eq!(
            winner_path.file_name(),
            target.file_name(),
            "round {round}: winner path must match target"
        );
        assert!(
            matches!(loser_error, StorageError::InvalidBackupTarget { .. }),
            "round {round}: unexpected loser error: {loser_error:?}"
        );
        assert!(
            target.is_file(),
            "round {round}: winner artifact must exist"
        );
        verify_backup_integrity(&target, Some(&signature))
            .await
            .expect("winner artifact must pass integrity_check(1)");
        assert_no_staging_leftovers(backup_dir.path());
    }
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn backup_to_cancelled_during_vacuum_cleans_staging_without_touching_target() {
    use aster_forge_db::ExecuteSql as _;

    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    storage
        .writer()
        .execute_sql(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 200000) \
             INSERT INTO meta(key, value, updated_unix) \
             SELECT 'synthetic-probe-' || x, 'synthetic-value-' || x, 0 FROM cnt",
        )
        .await
        .expect("seed synthetic rows to widen the VACUUM window");
    let backup_dir = TempDir::new().expect("backup dir");
    let mut cancelled_in_flight = 0_usize;

    for round in 0..4 {
        let target = backup_dir.path().join(format!("cancelled-{round}.db"));
        let mut future = Box::pin(storage.backup_to(&target));
        assert_pending(&mut future, "cancelled backup");
        let mut observed_staging = false;
        let mut finished_early = false;
        for _ in 0..2_000 {
            if directory_entries(backup_dir.path())
                .iter()
                .any(|name| name.starts_with(".solen-backup"))
            {
                observed_staging = true;
                break;
            }
            match poll_once(&mut future) {
                Poll::Pending => {}
                Poll::Ready(_) => {
                    finished_early = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if finished_early {
            remove_if_exists(&target);
            assert_no_staging_leftovers(backup_dir.path());
            continue;
        }
        assert!(
            observed_staging,
            "round {round}: VACUUM INTO staging file must appear before publication"
        );
        cancelled_in_flight = cancelled_in_flight.saturating_add(1);
        // Cancel the in-flight backup future while VACUUM INTO is still writing staging.
        drop(future);
        let cleaned = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let leftovers = directory_entries(backup_dir.path());
                if !leftovers
                    .iter()
                    .any(|name| name.starts_with(".solen-backup") || name.contains(".tmp"))
                {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !cleaned {
            let leftovers = directory_entries(backup_dir.path());
            panic!("round {round}: cancelled backup left staging files: {leftovers:?}");
        }
        assert!(
            !target.exists(),
            "round {round}: cancelled backup must never publish its target"
        );
    }

    assert!(
        cancelled_in_flight > 0,
        "at least one round must cancel VACUUM INTO while staging is in flight"
    );
    assert_no_staging_leftovers(backup_dir.path());

    // The storage writer pool stays healthy for a subsequent full backup.
    let signature = source_signature(&storage).await;
    let follow_target = backup_dir.path().join("after-cancel.db");
    storage
        .backup_to(&follow_target)
        .await
        .expect("backup after cancellations must succeed");
    verify_backup_integrity(&follow_target, Some(&signature))
        .await
        .expect("follow-up backup must pass integrity_check(1)");
    assert_no_staging_leftovers(backup_dir.path());
    storage.checkpoint_and_close().await.expect("close");
}
