use std::future::Future as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_db::ExecuteSql as _;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::config::StorageConfig;
use tempfile::TempDir;
use tokio::sync::Notify;

use super::super::{DatabaseSignature, read_source_signature, verify_backup_integrity};
use super::{
    STAGE_FILE_NAME, StagingGuard, create_private_staging_dir, open_and_fingerprint,
    publish_verified_backup,
};
use crate::{MasterKeySource, SolenStorage, StorageError, StorageOpenOptions};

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

async fn source_signature(storage: &SolenStorage) -> DatabaseSignature {
    read_source_signature(storage.writer())
        .await
        .expect("read source signature")
}

fn staging_dirs(parent: &Path) -> Vec<PathBuf> {
    let mut dirs = std::fs::read_dir(parent)
        .expect("read backup dir")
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
    assert_eq!(
        dirs.len(),
        1,
        "expected exactly one staging dir in {parent:?}: {dirs:?}"
    );
    dirs.remove(0)
}

async fn write_foreign_database(path: &Path) {
    let mut connection = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true),
    )
    .await
    .expect("open foreign sqlite");
    sea_orm::sqlx::raw_sql(
        "CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL, updated_unix INTEGER NOT NULL); \
         INSERT INTO meta (key, value, updated_unix) VALUES ('schema_version', '4', 0);",
    )
    .execute(&mut connection)
    .await
    .expect("write foreign sqlite tables");
    sea_orm::sqlx::raw_sql("PRAGMA application_id = 4242;")
        .execute(&mut connection)
        .await
        .expect("set foreign application_id");
    connection.close().await.expect("close foreign sqlite");
}

fn assert_no_staging_leftovers(dir: &Path) {
    let leftovers = std::fs::read_dir(dir)
        .expect("read backup dir")
        .filter_map(|entry| {
            entry
                .ok()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
        })
        .filter(|name| name.starts_with(".solen-backup") || name.contains(".tmp"))
        .collect::<Vec<_>>();
    assert!(
        leftovers.is_empty(),
        "staging artifacts left behind: {leftovers:?}"
    );
}

struct NotifyWaker {
    notify: Arc<Notify>,
}

impl Wake for NotifyWaker {
    fn wake(self: Arc<Self>) {
        self.notify.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify.notify_one();
    }
}

fn poll_once<F: Future>(future: &mut std::pin::Pin<Box<F>>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    future.as_mut().poll(&mut context)
}

fn assert_pending<F: Future>(future: &mut std::pin::Pin<Box<F>>, label: &str) {
    assert!(
        matches!(poll_once(future), Poll::Pending),
        "{label} backup future must reach Pending before publication"
    );
}

async fn await_backup<F>(future: std::pin::Pin<Box<F>>) -> Result<PathBuf, StorageError>
where
    F: Future<Output = Result<PathBuf, StorageError>>,
{
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("backup future timed out")
}

#[tokio::test]
async fn backup_to_publishes_inside_worker_before_waking_caller() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    for round in 0..4 {
        let target = backup_dir
            .path()
            .join(format!("scheduled-target-{round}.db"));
        let notify = Arc::new(Notify::new());
        let waker = Waker::from(Arc::new(NotifyWaker {
            notify: Arc::clone(&notify),
        }));
        let mut context = Context::from_waker(&waker);
        let mut future = Box::pin(storage.backup_to(&target));
        match future.as_mut().poll(&mut context) {
            Poll::Pending => {}
            Poll::Ready(outcome) => {
                panic!("round {round}: first poll completed before worker scheduling: {outcome:?}");
            }
        }
        tokio::time::timeout(Duration::from_secs(30), notify.notified())
            .await
            .expect("backup worker must wake the caller");
        // The caller has not been polled again: publication and staging cleanup must already be
        // final the moment the worker's wake fires.
        assert!(
            target.is_file(),
            "round {round}: target must already be published at wake"
        );
        verify_backup_integrity(&target, Some(&signature))
            .await
            .expect("round target must already pass integrity_check(1) at wake");
        assert_no_staging_leftovers(backup_dir.path());

        let produced = tokio::time::timeout(Duration::from_secs(30), future)
            .await
            .expect("await completed backup")
            .expect("completed backup");
        assert_eq!(produced.file_name(), target.file_name());
        assert_no_staging_leftovers(backup_dir.path());
    }
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn publish_rejects_replaced_staged_file_without_deleting_placeholder_or_target() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let reference_dir = root.path().join("reference");
    std::fs::create_dir(&reference_dir).expect("create reference dir");
    let reference_target = reference_dir.join("verified.db");
    storage
        .backup_to(&reference_target)
        .await
        .expect("reference backup");
    let verified_bytes = std::fs::read(&reference_target).expect("read verified backup");

    let stage_parent = root.path().join("dest");
    std::fs::create_dir(&stage_parent).expect("create dest dir");
    let stage_dir = create_private_staging_dir(&stage_parent).expect("private stage dir");
    let stage_file = stage_dir.join(STAGE_FILE_NAME);
    std::fs::write(&stage_file, &verified_bytes).expect("write verified staging file");
    let (_, identity) = open_and_fingerprint(&stage_file).expect("fingerprint verified stage");

    let placeholder = b"foreign";
    assert_eq!(placeholder.len(), 7);
    std::fs::remove_file(&stage_file).expect("remove verified staging file");
    std::fs::write(&stage_file, placeholder).expect("write foreign placeholder");

    let target = stage_parent.join("published.db");
    let mut guard = StagingGuard::begin(&stage_dir, &stage_file);
    let cancelled = AtomicBool::new(false);
    let mut failure = publish_verified_backup(&stage_file, &target, &identity, &cancelled)
        .expect_err("identity mismatch must reject publication");
    assert!(
        matches!(failure, StorageError::BackupIntegrity { .. }),
        "unexpected error: {failure:?}"
    );
    guard.fail(&mut failure);

    assert!(
        !target.exists(),
        "mismatched staging file must never pollute the target"
    );
    assert_eq!(
        std::fs::read(&stage_file).expect("read placeholder"),
        placeholder,
        "foreign placeholder must not be deleted by failure cleanup"
    );
    assert!(
        stage_dir.is_dir(),
        "private stage dir holding a foreign file must not be removed"
    );
    drop(guard);
    assert_eq!(
        std::fs::read(&stage_file).expect("reread placeholder"),
        placeholder
    );
    assert!(!target.exists());
    storage.checkpoint_and_close().await.expect("close");
}

#[test]
fn staging_guard_removes_only_exclusively_created_artifacts() {
    let root = TempDir::new().expect("tempdir");
    let stage_dir = create_private_staging_dir(root.path()).expect("private stage dir");
    let stage_file = stage_dir.join(STAGE_FILE_NAME);
    let mut guard = StagingGuard::begin(&stage_dir, &stage_file);
    guard.create_stage_file().expect("exclusive create");
    std::fs::write(&stage_file, b"synthetic-verified-stage").expect("write stage file");
    guard
        .fingerprint_created()
        .expect("fingerprint created stage file");
    let mut failure = StorageError::BackupIntegrity {
        path: stage_file.clone(),
        detail: "synthetic cleanup".to_owned(),
    };
    guard.fail(&mut failure);
    assert!(!stage_file.exists());
    assert!(!stage_dir.exists());

    // A pre-existing foreign file is never owned: both failure cleanup and a refused exclusive
    // create must leave it and its staging directory untouched.
    let foreign_dir = create_private_staging_dir(root.path()).expect("second private stage dir");
    let foreign_file = foreign_dir.join(STAGE_FILE_NAME);
    std::fs::write(&foreign_file, b"foreign").expect("write foreign file");
    let mut foreign_guard = StagingGuard::begin(&foreign_dir, &foreign_file);
    let mut failure = StorageError::BackupIntegrity {
        path: foreign_file.clone(),
        detail: "synthetic cleanup".to_owned(),
    };
    foreign_guard.fail(&mut failure);
    assert_eq!(
        std::fs::read(&foreign_file).expect("foreign file preserved"),
        b"foreign"
    );
    assert!(
        foreign_dir.is_dir(),
        "staging dir holding a foreign file must remain"
    );

    let mut occupied_guard = StagingGuard::begin(&foreign_dir, &foreign_file);
    let error = occupied_guard
        .create_stage_file()
        .expect_err("occupied staging path must fail closed");
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    drop(occupied_guard);
    assert_eq!(
        std::fs::read(&foreign_file).expect("foreign file still preserved"),
        b"foreign"
    );
}

#[test]
fn private_staging_directories_are_unique_and_owner_only() {
    let root = TempDir::new().expect("tempdir");
    let first = create_private_staging_dir(root.path()).expect("first stage dir");
    let second = create_private_staging_dir(root.path()).expect("second stage dir");
    assert_ne!(first, second);
    let first_name = first
        .file_name()
        .and_then(|name| name.to_str())
        .expect("utf8 staging dir name");
    assert!(
        first_name.starts_with(".solen-backup-stage."),
        "unexpected staging dir name: {first_name}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&first)
            .expect("stage dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "private stage dir must be created 0700");
        let stage_file = first.join(STAGE_FILE_NAME);
        let mut guard = StagingGuard::begin(&first, &stage_file);
        guard
            .create_stage_file()
            .expect("create private stage file");
        let file_mode = std::fs::metadata(&stage_file)
            .expect("stage file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "private stage file must be created 0600");
    }
}

#[tokio::test]
async fn backup_to_rejects_preplaced_stage_placeholder_without_deleting_it() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let placeholder = b"foreign";
    assert_eq!(placeholder.len(), 7);
    let sentinel = b"synthetic-existing-target";

    for round in 0..9_usize {
        let round_dir = backup_dir.path().join(format!("placeholder-{round}"));
        std::fs::create_dir(&round_dir).expect("create round dir");
        let target = round_dir.join("target.db");
        let mut future = Box::pin(storage.backup_to(&target));
        assert_pending(&mut future, "placeholder backup");
        let stage_dir = single_staging_dir(&round_dir);
        let stage_file = stage_dir.join(STAGE_FILE_NAME);
        std::fs::write(&stage_file, placeholder).expect("plant foreign placeholder");

        match round % 3 {
            0 => {
                let error = await_backup(future)
                    .await
                    .expect_err("free target must reject preplaced placeholder");
                assert!(
                    matches!(error, StorageError::Io(_)),
                    "round {round}: unexpected error: {error:?}"
                );
                assert!(!target.exists(), "round {round}: target must not exist");
            }
            1 => {
                std::fs::write(&target, sentinel).expect("occupy target");
                let error = await_backup(future)
                    .await
                    .expect_err("occupied target must reject preplaced placeholder");
                assert!(
                    matches!(error, StorageError::Io(_)),
                    "round {round}: unexpected error: {error:?}"
                );
                assert_eq!(
                    std::fs::read(&target).expect("read occupied target"),
                    sentinel,
                    "round {round}: occupied target must be preserved"
                );
            }
            _ => {
                drop(future);
                let follow = round_dir.join("after-cancel.db");
                let produced = storage
                    .backup_to(&follow)
                    .await
                    .expect("follow-up backup after cancel");
                verify_backup_integrity(&produced, Some(&signature))
                    .await
                    .expect("follow-up backup must verify");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        assert_eq!(
            std::fs::read(&stage_file).expect("foreign placeholder must remain"),
            placeholder,
            "round {round}: foreign placeholder must never be deleted or modified"
        );
        assert!(
            stage_dir.is_dir(),
            "round {round}: staging dir holding foreign placeholder must remain"
        );
    }
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn backup_to_rejects_preplaced_stage_hard_link_to_external_empty_file() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    let backup_dir = TempDir::new().expect("backup dir");
    for round in 0..3_usize {
        let round_dir = backup_dir.path().join(format!("hardlink-{round}"));
        std::fs::create_dir(&round_dir).expect("create round dir");
        let external = round_dir.join("external-empty.bin");
        std::fs::write(&external, b"").expect("create external empty file");
        let target = round_dir.join("target.db");
        let mut future = Box::pin(storage.backup_to(&target));
        assert_pending(&mut future, "hard link backup");
        let stage_dir = single_staging_dir(&round_dir);
        let stage_file = stage_dir.join(STAGE_FILE_NAME);
        std::fs::hard_link(&external, &stage_file).expect("plant hard link to external empty file");
        let error = await_backup(future)
            .await
            .expect_err("hard-linked staging path must be rejected");
        assert!(
            matches!(error, StorageError::Io(_)),
            "round {round}: unexpected error: {error:?}"
        );
        assert_eq!(
            std::fs::metadata(&external)
                .expect("external metadata")
                .len(),
            0,
            "round {round}: external empty file must stay zero bytes"
        );
        assert!(
            std::fs::read(&external)
                .expect("read external file")
                .is_empty(),
            "round {round}: external file must never be written"
        );
        assert!(!target.exists(), "round {round}: target must not exist");
    }
    storage.checkpoint_and_close().await.expect("close");
}

struct ReplacementAttempt {
    swap_attempted: bool,
    blocked_attempts: usize,
    planted_path: Option<PathBuf>,
    outcome: Result<PathBuf, StorageError>,
}

async fn run_replacement_round(
    storage: &SolenStorage,
    round_dir: &Path,
    round: usize,
    foreign_db: &Path,
    placeholder: &[u8],
) -> ReplacementAttempt {
    let target = round_dir.join("target.db");
    let mut future = Box::pin(storage.backup_to(&target));
    assert_pending(&mut future, "replacement backup");
    let mut swap_attempted = false;
    let mut blocked_attempts = 0_usize;
    let mut planted_path = None;
    let mut outcome = None;
    for _ in 0..20_000 {
        if !swap_attempted && let Some(stage_dir) = staging_dirs(round_dir).into_iter().next() {
            let stage_file = stage_dir.join(STAGE_FILE_NAME);
            if std::fs::symlink_metadata(&stage_file).is_ok() {
                let aside = round_dir.join("swapped-aside.sqlite");
                match std::fs::rename(&stage_file, &aside) {
                    Ok(()) => {
                        swap_attempted = true;
                        if round.is_multiple_of(2) {
                            std::fs::copy(foreign_db, &stage_file)
                                .expect("plant foreign database at staging path");
                        } else {
                            std::fs::write(&stage_file, placeholder)
                                .expect("plant placeholder at staging path");
                        }
                        planted_path = Some(stage_file);
                    }
                    Err(_) => {
                        blocked_attempts = blocked_attempts.saturating_add(1);
                    }
                }
            }
        }
        match poll_once(&mut future) {
            Poll::Pending => tokio::time::sleep(Duration::from_millis(1)).await,
            Poll::Ready(result) => {
                outcome = Some(result);
                break;
            }
        }
    }
    ReplacementAttempt {
        swap_attempted,
        blocked_attempts,
        planted_path,
        outcome: outcome.expect("replacement backup must finish"),
    }
}

#[tokio::test]
async fn backup_to_rejects_stage_replacement_with_foreign_database_or_placeholder() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
    storage
        .writer()
        .execute_sql(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 200000) \
             INSERT INTO meta(key, value, updated_unix) \
             SELECT 'synthetic-replace-' || x, 'synthetic-value-' || x, 0 FROM cnt",
        )
        .await
        .expect("seed synthetic rows to widen the VACUUM window");
    let signature = source_signature(&storage).await;
    let backup_dir = TempDir::new().expect("backup dir");
    let foreign_db = backup_dir.path().join("foreign.sqlite");
    write_foreign_database(&foreign_db).await;
    let foreign_bytes = std::fs::read(&foreign_db).expect("read foreign database");
    let placeholder = b"foreign";
    assert_eq!(placeholder.len(), 7);

    for round in 0..3_usize {
        let round_dir = backup_dir.path().join(format!("replace-{round}"));
        std::fs::create_dir(&round_dir).expect("create round dir");
        let target = round_dir.join("target.db");
        let attempt =
            run_replacement_round(&storage, &round_dir, round, &foreign_db, placeholder).await;
        let expected_foreign = if round.is_multiple_of(2) {
            foreign_bytes.as_slice()
        } else {
            placeholder.as_slice()
        };
        if attempt.swap_attempted {
            let error = attempt
                .outcome
                .expect_err("replaced staging must never publish");
            assert!(
                matches!(
                    error,
                    StorageError::BackupIntegrity { .. } | StorageError::Io(_)
                ),
                "round {round}: unexpected error: {error:?}"
            );
            assert!(
                !target.exists(),
                "round {round}: replaced staging must never publish a target"
            );
            let planted = attempt.planted_path.expect("planted path recorded");
            assert_eq!(
                std::fs::read(&planted).expect("read planted foreign file"),
                expected_foreign,
                "round {round}: foreign file must be preserved"
            );
        } else {
            assert!(
                attempt.blocked_attempts > 0,
                "round {round}: replacement must be attempted while staging exists"
            );
            attempt
                .outcome
                .expect("blocked replacement must not fail the backup");
            assert!(target.is_file(), "round {round}: target must exist");
            verify_backup_integrity(&target, Some(&signature))
                .await
                .expect("published backup must match source identity");
            assert_no_staging_leftovers(&round_dir);
        }
        #[cfg(unix)]
        assert!(
            attempt.swap_attempted,
            "round {round}: Unix rename must succeed"
        );
        #[cfg(windows)]
        assert!(
            !attempt.swap_attempted,
            "round {round}: no-delete-share handle must block rename"
        );
    }
    storage.checkpoint_and_close().await.expect("close");
}
