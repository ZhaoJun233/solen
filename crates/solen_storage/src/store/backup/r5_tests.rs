use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aster_forge_crypto::MasterKey;
use aster_forge_db::ExecuteSql as _;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::Connection as _;
use sea_orm::{ConnectionTrait as _, DatabaseBackend, Statement};
use solen_core::config::StorageConfig;
use tempfile::TempDir;

use super::snapshot::{
    DatabaseSignature, DatabaseSnapshot, SnapshotFloor, validate_backup_signature,
    validate_backup_snapshot,
};
use super::staging::STAGE_FILE_NAME;
use super::verify_backup_integrity;
use crate::{MasterKeySource, SolenStorage, StorageError, StorageOpenOptions};

const SEED_SQL: &str = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 200000) \
     INSERT INTO meta(key, value, updated_unix) \
     SELECT 'synthetic-backup-r6-' || x, 'synthetic-value-' || x, 0 FROM cnt";

fn test_master_key() -> MasterKey {
    MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
}

async fn open_storage(data_dir: &Path) -> SolenStorage {
    SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: data_dir.to_path_buf(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage")
}

async fn source_snapshot(storage: &SolenStorage) -> DatabaseSnapshot {
    super::snapshot::read_source_snapshot(storage.writer())
        .await
        .expect("read source snapshot")
}

async fn seed_rows(storage: &SolenStorage) {
    storage
        .writer()
        .execute_sql(SEED_SQL)
        .await
        .expect("seed synthetic rows");
}

async fn execute(storage: &SolenStorage, sql: &'static str) {
    storage
        .writer()
        .execute_sql(sql)
        .await
        .expect("execute sql");
}

async fn insert_settled_attempt(storage: &SolenStorage, attempt_id: &str, actual_tokens: i64) {
    storage
        .writer()
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO token_budget_attempts (\
                 attempt_id, window_utc_day, status, reserved_tokens, actual_tokens, \
                 provider_id, model, trace_id, created_at, updated_at\
             ) VALUES (?, '2026-12-20', 'settled', 32, ?, 'synthetic-provider', \
                 'synthetic-model', NULL, 100, 101)",
            vec![attempt_id.to_owned().into(), actual_tokens.into()],
        ))
        .await
        .expect("insert settled budget attempt");
}

async fn read_file_snapshot(path: &Path) -> DatabaseSnapshot {
    let mut connection = super::super::open_sqlite_immutable_connection(path)
        .await
        .expect("open immutable backup");
    let snapshot = super::snapshot::read_backup_snapshot(&mut connection)
        .await
        .expect("read backup snapshot");
    connection.close().await.expect("close connection");
    snapshot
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

fn staging_dirs(parent: &Path) -> Vec<PathBuf> {
    let mut dirs = std::fs::read_dir(parent)
        .expect("read parent")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".solen-backup-stage"))
        })
        .collect::<Vec<_>>();
    dirs.sort();
    dirs
}

fn single_staging_dir(parent: &Path) -> PathBuf {
    let mut dirs = staging_dirs(parent);
    assert_eq!(dirs.len(), 1, "expected one staging dir in {parent:?}");
    dirs.remove(0)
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

async fn await_backup<F>(future: Pin<Box<F>>) -> Result<PathBuf, StorageError>
where
    F: Future<Output = Result<PathBuf, StorageError>>,
{
    tokio::time::timeout(Duration::from_mins(1), future)
        .await
        .expect("backup future timed out")
}

fn overwrite_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(bytes)?;
    file.set_len(u64::try_from(bytes.len()).expect("length fits u64"))?;
    file.sync_all()?;
    Ok(())
}

/// Drives the backup worker to a mid-`VACUUM INTO` pause, lets `SQLite`'s worker thread finish the
/// copy while the runtime thread stays blocked, overwrites the staging file with `stale_bytes`,
/// then resumes the worker so it fingerprints and verifies the stale artifact.
async fn inject_stale_backup_during_vacuum(
    storage: &SolenStorage,
    target: &Path,
    stale_bytes: &[u8],
    expected_vacuum_len: u64,
) -> Result<PathBuf, StorageError> {
    let mut future = Box::pin(storage.backup_to(target));
    assert_pending(&mut future, "stale-writeback");
    let round_dir = target.parent().expect("target parent");
    let stage_dir = single_staging_dir(round_dir);
    let stage_file = stage_dir.join(STAGE_FILE_NAME);
    let mut observed_partial = false;
    for _ in 0..5_000_000 {
        if let Ok(metadata) = std::fs::metadata(&stage_file) {
            let len = metadata.len();
            if len > 0 && len < expected_vacuum_len {
                observed_partial = true;
                break;
            }
            if len >= expected_vacuum_len {
                break;
            }
        }
        tokio::task::yield_now().await;
    }
    assert!(
        observed_partial,
        "VACUUM INTO staging must be observed mid-write before write-back"
    );
    // Blocking this single-threaded runtime keeps the worker parked on its VACUUM await while
    // SQLite's dedicated thread finishes writing the staging database.
    let deadline = Instant::now()
        .checked_add(Duration::from_mins(1))
        .expect("deadline fits");
    loop {
        let finished = directory_entries(&stage_dir) == vec![STAGE_FILE_NAME.to_owned()]
            && std::fs::metadata(&stage_file)
                .is_ok_and(|metadata| metadata.len() == expected_vacuum_len);
        if finished {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "VACUUM INTO staging did not finish in time"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    overwrite_in_place(&stage_file, stale_bytes).expect("overwrite staging with stale backup");
    await_backup(future).await
}

#[tokio::test]
async fn backup_to_rejects_stale_backup_with_same_size_meta_and_missing_settled_ledger() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    seed_rows(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let backup_a = backup_dir.path().join("ledger-empty.db");
    storage.backup_to(&backup_a).await.expect("backup a");
    insert_settled_attempt(&storage, "synthetic-attempt-r6-1", 17).await;
    let backup_b = backup_dir.path().join("ledger-settled.db");
    storage.backup_to(&backup_b).await.expect("backup b");
    let bytes_a = std::fs::read(&backup_a).expect("read backup a");
    let bytes_b = std::fs::read(&backup_b).expect("read backup b");
    assert_eq!(
        bytes_a.len(),
        bytes_b.len(),
        "stale and current backups must have equal byte length"
    );
    let snapshot_a = read_file_snapshot(&backup_a).await;
    let snapshot_b = read_file_snapshot(&backup_b).await;
    assert_eq!(
        snapshot_a.signature.application_id,
        snapshot_b.signature.application_id
    );
    assert_eq!(
        snapshot_a.signature.user_version,
        snapshot_b.signature.user_version
    );
    assert_eq!(
        snapshot_a.signature.meta_digest,
        snapshot_b.signature.meta_digest
    );
    assert_ne!(
        snapshot_a.signature.logical_digest, snapshot_b.signature.logical_digest,
        "settled ledger row must change the logical digest"
    );
    assert!(snapshot_a.floor.settled_attempts.is_empty());
    assert_eq!(snapshot_b.floor.settled_attempts.len(), 1);

    let attack_dir = root.path().join("attack-ledger");
    std::fs::create_dir(&attack_dir).expect("attack dir");
    let target = attack_dir.join("target.db");
    let expected_len = u64::try_from(bytes_b.len()).expect("length fits u64");
    let outcome =
        inject_stale_backup_during_vacuum(&storage, &target, &bytes_a, expected_len).await;
    let error = outcome.expect_err("stale backup write-back must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!target.exists(), "stale backup must never be published");
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn backup_to_rejects_stale_backup_with_different_synthetic_schema() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    seed_rows(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let stale_target = backup_dir.path().join("old-schema.db");
    storage
        .backup_to(&stale_target)
        .await
        .expect("old schema backup");
    execute(
        &storage,
        "CREATE TABLE synthetic_extra (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",
    )
    .await;
    execute(
        &storage,
        "INSERT INTO synthetic_extra (id, label) VALUES (1, 'synthetic-label')",
    )
    .await;
    let current_target = backup_dir.path().join("current-schema.db");
    storage
        .backup_to(&current_target)
        .await
        .expect("current schema backup");
    let stale_bytes = std::fs::read(&stale_target).expect("read stale backup");
    let current_bytes = std::fs::read(&current_target).expect("read current backup");
    assert_ne!(
        stale_bytes.len(),
        current_bytes.len(),
        "added synthetic table must change backup length"
    );

    let attack_dir = root.path().join("attack-schema");
    std::fs::create_dir(&attack_dir).expect("attack dir");
    let target = attack_dir.join("target.db");
    let expected_len = u64::try_from(current_bytes.len()).expect("length fits u64");
    let outcome =
        inject_stale_backup_during_vacuum(&storage, &target, &stale_bytes, expected_len).await;
    let error = outcome.expect_err("stale schema write-back must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!target.exists(), "stale backup must never be published");
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn backup_to_accepts_concurrent_settled_budget_commit_during_vacuum() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    seed_rows(&storage).await;
    let before = source_snapshot(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let target = backup_dir.path().join("concurrent.db");
    let mut future = Box::pin(storage.backup_to(&target));
    assert_pending(&mut future, "concurrent");
    let stage_dir = single_staging_dir(backup_dir.path());
    let stage_file = stage_dir.join(STAGE_FILE_NAME);
    let mut observed_vacuum = false;
    for _ in 0..5_000_000 {
        if let Ok(metadata) = std::fs::metadata(&stage_file)
            && metadata.len() > 0
        {
            observed_vacuum = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        observed_vacuum,
        "VACUUM INTO must start before the concurrent commit"
    );
    let writer_storage = storage.clone();
    let writer = tokio::spawn(async move {
        insert_settled_attempt(&writer_storage, "synthetic-concurrent-r6-1", 11).await;
    });
    tokio::task::yield_now().await;
    let produced = await_backup(future)
        .await
        .expect("concurrent settled commit must not fail the backup");
    writer.await.expect("concurrent writer task");
    assert_eq!(produced.file_name(), target.file_name());
    let after = source_snapshot(&storage).await;
    assert_ne!(
        before.signature.logical_digest, after.signature.logical_digest,
        "concurrent commit must change the source logical digest"
    );
    verify_backup_integrity(&target, None)
        .await
        .expect("concurrent backup must pass integrity_check(1)");
    let backup_snapshot = read_file_snapshot(&target).await;
    assert!(
        backup_snapshot.floor.settled_attempts.is_empty(),
        "VACUUM snapshot precedes the blocked concurrent commit"
    );
    assert_eq!(after.floor.settled_attempts.len(), 1);
    storage.checkpoint_and_close().await.expect("close");
}

fn signature(
    application_id: i64,
    user_version: i64,
    schema: u8,
    meta: u8,
    logical: u8,
) -> DatabaseSignature {
    DatabaseSignature {
        application_id,
        user_version,
        schema_ddl_digest: [schema; 32],
        meta_digest: [meta; 32],
        logical_digest: [logical; 32],
    }
}

fn snapshot(signature: DatabaseSignature, floor: SnapshotFloor) -> DatabaseSnapshot {
    DatabaseSnapshot { signature, floor }
}

fn floor(
    token_budget_attempts_max_rowid: i64,
    conversations_max_rowid: i64,
    messages_max_rowid: i64,
    settled_attempts: &[(&str, &str)],
) -> SnapshotFloor {
    let mut settled = settled_attempts
        .iter()
        .map(|(id, tokens)| ((*id).to_owned(), (*tokens).to_owned()))
        .collect::<Vec<_>>();
    settled.sort();
    SnapshotFloor {
        token_budget_attempts_max_rowid,
        conversations_max_rowid,
        messages_max_rowid,
        settled_attempts: settled,
    }
}

#[test]
fn quiescent_snapshot_requires_exact_logical_digest() {
    let base = snapshot(signature(0, 0, 1, 2, 7), floor(1, 0, 0, &[("a", "17")]));
    let mut stale = base.clone();
    stale.signature.logical_digest = [8; 32];
    let error = validate_backup_snapshot(&base, &base, &stale)
        .expect_err("stale quiescent backup must be rejected");
    assert!(error.contains("quiescent"));
    validate_backup_snapshot(&base, &base, &base).expect("exact quiescent snapshot must pass");
}

#[test]
fn quiescent_snapshot_rejects_meta_or_schema_drift() {
    let base = snapshot(signature(0, 0, 1, 2, 7), floor(0, 0, 0, &[]));
    let mut drifted_meta = base.clone();
    drifted_meta.signature.meta_digest = [9; 32];
    assert!(validate_backup_snapshot(&base, &base, &drifted_meta).is_err());
    let mut drifted_schema = base.clone();
    drifted_schema.signature.schema_ddl_digest = [9; 32];
    assert!(validate_backup_snapshot(&base, &base, &drifted_schema).is_err());
    let mut drifted_identity = base.clone();
    drifted_identity.signature.user_version = 6;
    assert!(validate_backup_snapshot(&base, &base, &drifted_identity).is_err());
}

#[test]
fn concurrent_snapshot_accepts_within_floor_bounds_and_rejects_stale_ledger() {
    let pre = snapshot(signature(0, 0, 1, 2, 1), floor(1, 4, 9, &[("a", "17")]));
    let post = snapshot(
        signature(0, 0, 1, 2, 2),
        floor(2, 4, 9, &[("a", "17"), ("b", "9")]),
    );
    let backup = pre.clone();
    validate_backup_snapshot(&pre, &post, &backup)
        .expect("backup carrying the pre-state within pre/post bounds must pass");

    let mut stale = pre.clone();
    stale.signature.logical_digest = [3; 32];
    stale.floor = floor(1, 4, 9, &[]);
    let error = validate_backup_snapshot(&pre, &post, &stale)
        .expect_err("stale backup missing pre-committed ledger must be rejected");
    assert!(error.contains("settled token budget"));

    let mut behind = post.clone();
    behind.signature.logical_digest = [4; 32];
    behind.floor = floor(0, 4, 9, &[("a", "17"), ("b", "9")]);
    assert!(
        validate_backup_snapshot(&pre, &post, &behind).is_err(),
        "backup behind pre max_rowid floor must be rejected"
    );

    let mut ahead = post.clone();
    ahead.signature.logical_digest = [5; 32];
    ahead.floor = floor(3, 4, 9, &[("a", "17"), ("b", "9")]);
    assert!(
        validate_backup_snapshot(&pre, &post, &ahead).is_err(),
        "backup ahead of post max_rowid bound must be rejected"
    );

    let mut drifted_schema = pre.clone();
    drifted_schema.signature.logical_digest = [6; 32];
    drifted_schema.signature.schema_ddl_digest = [9; 32];
    assert!(
        validate_backup_snapshot(&pre, &post, &drifted_schema).is_err(),
        "concurrent backup schema must match pre or post"
    );
}

#[test]
fn backup_signature_requires_exact_identity() {
    let expected = signature(7, 4, 1, 2, 3);
    validate_backup_signature(&expected, &expected).expect("identical signature must pass");
    let mut mismatched = expected.clone();
    mismatched.logical_digest = [4; 32];
    assert!(validate_backup_signature(&expected, &mismatched).is_err());
}
