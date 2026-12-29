use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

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
use super::{PostVacuumHook, verify_backup_integrity};
use crate::{MasterKeySource, SolenStorage, StorageError, StorageOpenOptions};

const SEED_SQL: &str = "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 256) \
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

async fn insert_settled_attempt(
    storage: &SolenStorage,
    attempt_id: &str,
    actual_tokens: i64,
) -> Result<(), StorageError> {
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
        .map_err(super::driver_op_error)?;
    Ok(())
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

enum Injection {
    Stale {
        bytes: Vec<u8>,
        expected_vacuum_len: u64,
    },
    SettledCommit,
}

fn report_timing(start: Instant, seed: Duration, backup: Duration) {
    writeln!(
        io::stderr().lock(),
        "{} seed_rows={seed:?} backup_to={backup:?} total={:?}",
        std::thread::current().name().expect("test name"),
        start.elapsed()
    )
    .expect("report phase times");
}

fn overwrite_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(bytes)?;
    file.set_len(u64::try_from(bytes.len()).expect("length fits u64"))?;
    file.sync_all()?;
    Ok(())
}

async fn prepare_injection(
    storage: &SolenStorage,
    injection: Injection,
    deadline: Instant,
    reached_rx: oneshot::Receiver<PathBuf>,
    resume_tx: oneshot::Sender<()>,
    writer: &mut Option<tokio::task::JoinHandle<io::Result<()>>>,
) -> Result<(), StorageError> {
    let stage_file = timeout_at(deadline, reached_rx)
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    match injection {
        Injection::Stale {
            bytes,
            expected_vacuum_len,
        } => {
            let task = writer.insert(tokio::task::spawn_blocking(move || {
                assert_eq!(
                    std::fs::metadata(&stage_file).expect("stage meta").len(),
                    expected_vacuum_len
                );
                overwrite_in_place(&stage_file, &bytes)
            }));
            let joined = timeout_at(deadline, task).await.map_err(io::Error::other)?;
            *writer = None;
            joined.map_err(io::Error::other)??;
        }
        Injection::SettledCommit => {
            timeout_at(
                deadline,
                insert_settled_attempt(storage, "synthetic-concurrent-r6-1", 11),
            )
            .await
            .map_err(io::Error::other)??;
        }
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "post-vacuum deadline before resume",
        )
        .into());
    }
    resume_tx
        .send(())
        .map_err(|()| io::Error::other("post-vacuum worker closed"))?;
    Ok(())
}

async fn backup_with_injection(
    storage: &SolenStorage,
    target: &Path,
    injection: Injection,
) -> Result<PathBuf, StorageError> {
    let (reached, reached_rx) = oneshot::channel();
    let (resume_tx, resume) = oneshot::channel();
    let (worker_tx, inner_rx) = oneshot::channel();
    let hook = PostVacuumHook {
        reached,
        resume,
        worker: worker_tx,
    };
    let copy = storage.clone();
    let path = target.to_owned();
    let deadline = Instant::now()
        .checked_add(Duration::from_mins(1))
        .expect("deadline fits");
    let mut worker = tokio::spawn(async move {
        copy.backup_to_with_post_vacuum_hook(&path, Some(hook))
            .await
    });
    let mut writer = None;
    // Returning before send drops resume_tx, waking the worker even on a failed injection.
    if let Err(err) = prepare_injection(
        storage,
        injection,
        deadline,
        reached_rx,
        resume_tx,
        &mut writer,
    )
    .await
    {
        // A started blocking write cannot be killed. Drain it outside the success budget.
        let write_result = if let Some(task) = writer {
            Some(task.await)
        } else {
            None
        };
        let outer = worker.await;
        inner_rx
            .await
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        if let Some(result) = write_result {
            result.map_err(io::Error::other)??;
        }
        outer
            .map_err(io::Error::other)?
            .expect_err("worker must reject a missing resume");
        return Err(err);
    }
    // The inner handle is sent synchronously before reaching the hook.
    let inner = inner_rx.await.map_err(io::Error::other)?;
    let joined = match timeout_at(deadline, &mut worker).await {
        Ok(result) => result,
        Err(elapsed) => {
            // Aborting the caller drops CancelOnDrop, not the detached SQLite task.
            worker.abort();
            let outer = worker.await;
            inner.await.map_err(io::Error::other)?;
            if let Err(join_error) = outer {
                assert!(join_error.is_cancelled(), "{join_error}");
            }
            return Err(io::Error::other(elapsed).into());
        }
    };
    inner.await.map_err(io::Error::other)?;
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "backup completion deadline").into());
    }
    joined.map_err(io::Error::other)?
}

#[tokio::test]
async fn backup_to_rejects_stale_backup_with_same_size_meta_and_missing_settled_ledger() {
    let start = Instant::now();
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let seed = Instant::now();
    seed_rows(&storage).await;
    let seed = seed.elapsed();
    let backup_dir = TempDir::new().expect("backup dir");
    let backup_a = backup_dir.path().join("ledger-empty.db");
    storage.backup_to(&backup_a).await.expect("backup a");
    insert_settled_attempt(&storage, "synthetic-attempt-r6-1", 17)
        .await
        .expect("insert settled budget attempt");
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
    let backup = Instant::now();
    let outcome = backup_with_injection(
        &storage,
        &target,
        Injection::Stale {
            bytes: bytes_a,
            expected_vacuum_len: expected_len,
        },
    )
    .await;
    let backup = backup.elapsed();
    let error = outcome.expect_err("stale backup write-back must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!target.exists(), "stale backup must never be published");
    storage.checkpoint_and_close().await.expect("close");
    report_timing(start, seed, backup);
}

#[tokio::test]
async fn backup_to_rejects_stale_backup_with_different_synthetic_schema() {
    let start = Instant::now();
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let seed = Instant::now();
    seed_rows(&storage).await;
    let seed = seed.elapsed();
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
    let backup = Instant::now();
    let outcome = backup_with_injection(
        &storage,
        &target,
        Injection::Stale {
            bytes: stale_bytes,
            expected_vacuum_len: expected_len,
        },
    )
    .await;
    let backup = backup.elapsed();
    let error = outcome.expect_err("stale schema write-back must be rejected");
    assert!(
        matches!(error, StorageError::BackupIntegrity { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!target.exists(), "stale backup must never be published");
    storage.checkpoint_and_close().await.expect("close");
    report_timing(start, seed, backup);
}

#[tokio::test]
async fn backup_to_accepts_concurrent_settled_budget_commit_post_vacuum() {
    let start = Instant::now();
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let seed = Instant::now();
    seed_rows(&storage).await;
    let seed = seed.elapsed();
    let before = source_snapshot(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let target = backup_dir.path().join("concurrent.db");
    let backup = Instant::now();
    let produced = backup_with_injection(&storage, &target, Injection::SettledCommit)
        .await
        .expect("concurrent settled commit must not fail the backup");
    let backup = backup.elapsed();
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
    assert_eq!(
        backup_snapshot.signature.logical_digest,
        before.signature.logical_digest
    );
    assert_eq!(after.floor.settled_attempts.len(), 1);
    storage.checkpoint_and_close().await.expect("close");
    report_timing(start, seed, backup);
}

#[tokio::test]
async fn disconnected_post_vacuum_channels_fail_closed() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root.path().join("data")).await;
    for disconnect_reached in [true, false] {
        let target = root.path().join("unpublished.db");
        let (reached, reached_rx) = oneshot::channel();
        let (resume_tx, resume) = oneshot::channel();
        let (worker, inner_rx) = oneshot::channel();
        let hook = PostVacuumHook {
            reached,
            resume,
            worker,
        };
        let observer = (!disconnect_reached).then_some(reached_rx);
        drop(resume_tx);
        let deadline = Instant::now()
            .checked_add(Duration::from_mins(1))
            .expect("deadline fits");
        let result = timeout_at(
            deadline,
            storage.backup_to_with_post_vacuum_hook(&target, Some(hook)),
        )
        .await;
        inner_rx
            .await
            .expect("inner worker")
            .await
            .expect("inner exit");
        let err = result.expect("deadline").expect_err("closed channel");
        assert!(matches!(err, StorageError::Io(_)));
        if let Some(rx) = observer {
            assert!(rx.await.is_ok());
            assert!(err.to_string().contains("resume closed"));
        } else {
            assert!(err.to_string().contains("observer closed"));
        }
        assert!(!target.exists());
    }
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
