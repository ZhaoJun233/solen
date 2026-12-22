use std::future::Future as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use solen_core::config::StorageConfig;
use tempfile::TempDir;
use tokio::sync::Notify;

use super::super::verify_backup_integrity;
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

#[tokio::test]
async fn backup_to_publishes_inside_worker_before_waking_caller() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("data");
    let storage = open_storage(&data_dir).await;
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
        verify_backup_integrity(&target)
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
    guard.bind_identity(identity.clone());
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
fn staging_guard_removes_only_identity_matching_artifacts() {
    let root = TempDir::new().expect("tempdir");
    let stage_dir = create_private_staging_dir(root.path()).expect("private stage dir");
    let stage_file = stage_dir.join(STAGE_FILE_NAME);
    std::fs::write(&stage_file, b"synthetic-verified-stage").expect("write stage file");
    let (_, identity) = open_and_fingerprint(&stage_file).expect("fingerprint stage file");
    let mut guard = StagingGuard::begin(&stage_dir, &stage_file);
    guard.bind_identity(identity);
    let mut failure = StorageError::BackupIntegrity {
        path: stage_file.clone(),
        detail: "synthetic cleanup".to_owned(),
    };
    guard.fail(&mut failure);
    assert!(!stage_file.exists());
    assert!(!stage_dir.exists());

    let foreign_dir = create_private_staging_dir(root.path()).expect("second private stage dir");
    let foreign_file = foreign_dir.join(STAGE_FILE_NAME);
    std::fs::write(&foreign_file, b"synthetic-verified-stage").expect("write second stage file");
    let (_, foreign_identity) =
        open_and_fingerprint(&foreign_file).expect("fingerprint second stage file");
    std::fs::remove_file(&foreign_file).expect("remove second stage file");
    std::fs::write(&foreign_file, b"foreign").expect("write foreign file");
    let mut foreign_guard = StagingGuard::begin(&foreign_dir, &foreign_file);
    foreign_guard.bind_identity(foreign_identity);
    drop(foreign_guard);
    assert_eq!(
        std::fs::read(&foreign_file).expect("foreign file preserved"),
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
    }
}
