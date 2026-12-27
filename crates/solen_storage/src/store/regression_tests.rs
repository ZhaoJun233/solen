use std::{fs, path::Path, sync::Arc, time::Instant};

use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{self, Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::channel::ChannelKind::{Feishu, Local};
use solen_core::config::{EnvOverrides, PortPolicy, StorageConfig};
use solen_core::ports::{
    DedupRepo,
    DedupStatus::{Duplicate, Fresh},
    StorageInspectionStatus, local_ipc_event_id,
};
use tempfile::TempDir;

use super::{SolenStorage, StorageError, StorageOpenOptions, open_sqlite_immutable_connection};
use crate::{INSTANCE_LOCK_FILENAME, MASTER_KEY_FILENAME, SecretCipher};

async fn open(path: &Path) -> Result<SolenStorage, StorageError> {
    SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: path.to_owned(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            env_lookup: Some(SecretCipher::map_env_lookup(
                std::collections::BTreeMap::new(),
            )),
            reader_pool_size: 1,
            ..StorageOpenOptions::default()
        },
    )
    .await
}

#[tokio::test]
async fn shutdown_reports_pinned_wal_and_preserves_history() {
    for (grace, pinned) in [(10, true), (30, true), (10, false)] {
        let root = TempDir::new().unwrap();
        let db = open(root.path()).await.unwrap();
        let path = db.layout().database_path().to_owned();
        let mut wal_name = path.as_os_str().to_owned();
        wal_name.push("-wal");
        let wal = std::path::PathBuf::from(wal_name);
        let pool = db.writer().get_sqlite_connection_pool();
        sqlx::query("CREATE TABLE sample_history(id INTEGER PRIMARY KEY)")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO sample_history VALUES (1)")
            .execute(pool)
            .await
            .unwrap();
        let mut reader = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(&path).read_only(true),
        )
        .await
        .unwrap();
        let history = "SELECT id FROM sample_history ORDER BY id";
        if pinned {
            sqlx::query("BEGIN").execute(&mut reader).await.unwrap();
            assert_eq!(
                sqlx::query_scalar::<_, i64>(history)
                    .fetch_all(&mut reader)
                    .await
                    .unwrap(),
                [1]
            );
        }
        sqlx::query("INSERT INTO sample_history VALUES (2)")
            .execute(pool)
            .await
            .unwrap();
        assert!(fs::metadata(&wal).unwrap().len() > 0);
        let logs = aster_forge_logging::test_support::CapturedLogs::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(grace),
            logs.capture_future(db.checkpoint_and_close()),
        )
        .await
        .unwrap()
        .unwrap();
        let events = logs.events();
        let checkpoints = events
            .iter()
            .filter(|event| event.field("busy").is_some())
            .collect::<Vec<_>>();
        assert_eq!(checkpoints.len(), usize::from(pinned));
        if pinned {
            let event = checkpoints.first().unwrap();
            let frames = |field| event.field(field).unwrap().parse::<i64>().unwrap();
            assert_eq!(frames("busy"), 1);
            assert!(frames("log") > frames("checkpointed") && frames("checkpointed") >= 0);
            assert!(fs::metadata(&wal).unwrap().len() > 0);
        } else {
            assert!(!wal.exists() || fs::metadata(&wal).unwrap().len() == 0);
        }
        reader.close().await.unwrap();
        let reopened = open(root.path()).await.unwrap();
        let pool = reopened.reader().get_sqlite_connection_pool();
        assert_eq!(
            sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
                .fetch_one(pool)
                .await
                .unwrap(),
            "ok"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(history)
                .fetch_all(pool)
                .await
                .unwrap(),
            [1, 2]
        );
        reopened.checkpoint_and_close().await.unwrap();
    }
}

#[tokio::test]
async fn legacy_local_keys_are_read_only_until_pruned() {
    let root = TempDir::new().unwrap();
    let db = open(root.path()).await.unwrap();
    let a = local_ipc_event_id("local:task", "a-10001").unwrap();
    let b = local_ipc_event_id("local:task-a", "10001").unwrap();
    let old = "local-uds-local:task-a-10001";
    for channel in [Local, Feishu] {
        assert_eq!(db.record_if_new(channel, old, 1).await.unwrap(), Fresh);
    }
    for key in [&a, &b, &a] {
        assert_eq!(db.record_if_new(Local, key, 10).await.unwrap(), Duplicate);
    }
    assert_eq!(db.record_if_new(Feishu, &a, 10).await.unwrap(), Fresh);
    assert_eq!(db.prune_before(2).await.unwrap(), 2);
    let (left, right) = tokio::join!(
        db.record_if_new(Local, &a, 20),
        db.record_if_new(Local, &b, 20)
    );
    assert_eq!((left.unwrap(), right.unwrap()), (Fresh, Fresh));
    db.checkpoint_and_close().await.unwrap();
    let db = open(root.path()).await.unwrap();
    for key in [&b, &a] {
        assert_eq!(db.record_if_new(Local, key, 21).await.unwrap(), Duplicate);
    }
    assert_eq!(db.prune_before(22).await.unwrap(), 3);
    assert_eq!(db.record_if_new(Local, &a, 22).await.unwrap(), Fresh);
    db.checkpoint_and_close().await.unwrap();
}

async fn pragmas(conn: &mut SqliteConnection) -> (String, [i64; 7]) {
    let mode = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let mut values = [0; 7];
    for (slot, name) in values.iter_mut().zip([
        "PRAGMA synchronous",
        "PRAGMA foreign_keys",
        "PRAGMA busy_timeout",
        "PRAGMA journal_size_limit",
        "PRAGMA temp_store",
        "PRAGMA mmap_size",
        "PRAGMA query_only",
    ]) {
        *slot = sqlx::query_scalar(name)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    }
    (mode, values)
}

#[tokio::test]
async fn connection_policy_survives_two_replacements() {
    let root = TempDir::new().unwrap();
    let db = open(root.path()).await.unwrap();
    let mut baseline = None;
    for round in 0..=2 {
        let mut writer = db
            .writer()
            .get_sqlite_connection_pool()
            .acquire()
            .await
            .unwrap();
        let mut reader = db
            .reader()
            .get_sqlite_connection_pool()
            .acquire()
            .await
            .unwrap();
        let write = pragmas(&mut writer).await;
        let read = pragmas(&mut reader).await;
        assert_eq!(write.0, "wal", "round {round}");
        assert_eq!(&write.1[..3], &[1, 1, 15000]);
        assert_eq!(write.1[6], 0);
        assert_eq!(baseline.get_or_insert_with(|| write.clone()), &write);
        assert_eq!(read.0, "wal");
        assert_eq!(&read.1[..3], &[1, 1, 5000]);
        assert_eq!(&read.1[4..], &[2, 33_554_432, 1]);
        let noop = "DELETE FROM inbound_dedup WHERE 0";
        sqlx::query(noop).execute(&mut *writer).await.unwrap();
        assert!(sqlx::query(noop).execute(&mut *reader).await.is_err());
        drop(writer.detach());
        drop(reader.detach());
    }
    db.checkpoint_and_close().await.unwrap();
}

#[tokio::test]
async fn writer_waits_beyond_reader_timeout_during_contention() {
    let root = TempDir::new().unwrap();
    let db = open(root.path()).await.unwrap();
    let mut other = SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(db.layout().database_path()),
    )
    .await
    .unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut other)
        .await
        .unwrap();
    let reader = db.reader().get_sqlite_connection_pool();
    let wait: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(reader)
        .await
        .unwrap();
    assert_eq!(wait, 5000);
    let start = Instant::now();
    let write = sqlx::query("BEGIN IMMEDIATE").execute(db.writer().get_sqlite_connection_pool());
    let read = sqlx::query("SELECT * FROM inbound_dedup").fetch_all(reader);
    let (res, rows) = tokio::join!(write, read);
    assert!(rows.unwrap().is_empty());
    let err = res.unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("5")
    );
    assert!(start.elapsed().as_secs() >= 14);
    other.close().await.unwrap();
    db.checkpoint_and_close().await.unwrap();
}

async fn roundtrip(dir: &Path) {
    let db = open(dir).await.unwrap();
    let file = dir.join(solen_core::DATABASE_FILENAME);
    for artifact in [
        dir.join(INSTANCE_LOCK_FILENAME),
        dir.join(MASTER_KEY_FILENAME),
        file.clone(),
    ] {
        assert!(artifact.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                artifact.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    assert!(matches!(
        open(dir).await,
        Err(StorageError::Lock(crate::LockError::AlreadyLocked { .. }))
    ));
    assert_eq!(db.record_if_new(Local, "example", 1).await.unwrap(), Fresh);
    let query = "SELECT event_key FROM inbound_dedup";
    let key: String = sqlx::query_scalar(query)
        .fetch_one(db.reader().get_sqlite_connection_pool())
        .await
        .unwrap();
    assert_eq!(key, "example");
    let backup = db.backup_to(&dir.join("backup%41 #.db")).await.unwrap();
    let mut copy = open_sqlite_immutable_connection(&backup).await.unwrap();
    let saved: String = sqlx::query_scalar(query)
        .fetch_one(&mut copy)
        .await
        .unwrap();
    assert_eq!(saved, key);
    copy.close().await.unwrap();
    db.checkpoint_and_close().await.unwrap();
    assert_eq!(
        SolenStorage::inspect_readonly(dir).await.status,
        StorageInspectionStatus::Healthy
    );
    let db = open(dir).await.unwrap();
    assert_eq!(
        db.record_if_new(Local, "example", 2).await.unwrap(),
        Duplicate
    );
    db.checkpoint_and_close().await.unwrap();
}

#[tokio::test]
async fn literal_paths_survive_env_restart_and_backup() {
    let root = TempDir::new().unwrap();
    for name in [
        "test%20data",
        "test%41",
        "ordinary space",
        "hash#name",
        "unicode-β",
        #[cfg(unix)]
        "question?name",
    ] {
        let dir = root.path().join(name);
        let neighbor = root
            .path()
            .join(name.replace("%20", " ").replace("%41", "A"));
        if neighbor != dir {
            fs::create_dir(&neighbor).unwrap();
        }
        let env = EnvOverrides {
            data_dir: Some(dir.to_str().unwrap().to_owned()),
            ..EnvOverrides::default()
        };
        let cfg = crate::load_config_from_str(None, &env, PortPolicy::AllowEphemeral).unwrap();
        assert_eq!(cfg.storage.data_dir, dir);
        roundtrip(&cfg.storage.data_dir).await;
        if neighbor != dir {
            assert_eq!(fs::read_dir(neighbor).unwrap().count(), 0);
        }
    }
}

#[test]
fn relative_and_current_directory_are_pinned() {
    if std::env::var_os("SOLEN_TEST_PATH_CHILD").is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                roundtrip(Path::new(".")).await;
                roundtrip(Path::new("relative%20data")).await;
            });
        return;
    }
    let root = TempDir::new().unwrap();
    let cwd = root.path().join("work%41");
    fs::create_dir(&cwd).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(cwd)
        .env("SOLEN_TEST_PATH_CHILD", "1")
        .arg("relative_and_current_directory_are_pinned")
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!root.path().join("workA").exists());
}

#[tokio::test]
async fn misplaced_database_stops_before_any_mutation() {
    let root = TempDir::new().unwrap();
    for (literal, decoded) in [("test%20data", "test data"), ("test%41", "testA")] {
        let neighbor = root.path().join(decoded);
        let dir = root.path().join(literal);
        let db = open(&neighbor).await.unwrap();
        db.checkpoint_and_close().await.unwrap();
        let file = neighbor.join(solen_core::DATABASE_FILENAME);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let before = fs::read(&file).unwrap();
        let perms = file.metadata().unwrap().permissions();
        let count = fs::read_dir(&neighbor).unwrap().count();
        assert!(
            open(&dir)
                .await
                .unwrap_err()
                .to_string()
                .contains("manually verify")
        );
        assert_eq!(
            SolenStorage::inspect_readonly(&dir).await.status,
            StorageInspectionStatus::Corrupted
        );
        assert!(!dir.exists());
        assert_eq!(fs::read(&file).unwrap(), before);
        assert_eq!(file.metadata().unwrap().permissions(), perms);
        assert_eq!(fs::read_dir(&neighbor).unwrap().count(), count);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn backup_refuses_missing_or_replaced_active_database() {
    let root = TempDir::new().unwrap();
    let db = open(root.path()).await.unwrap();
    let path = db.layout().database_path();
    let saved = root.path().join("original.db");
    let target = root.path().join("backup.db");
    fs::rename(path, &saved).unwrap();
    assert!(matches!(
        db.backup_to(&target).await,
        Err(StorageError::Io(_))
    ));
    fs::write(path, b"replacement").unwrap();
    assert!(matches!(
        db.backup_to(&target).await,
        Err(StorageError::Io(_))
    ));
    assert_eq!(fs::read(path).unwrap(), b"replacement");
    assert!(!target.exists());
    fs::rename(saved, path).unwrap();
    db.checkpoint_and_close().await.unwrap();
}

#[tokio::test]
async fn invalid_paths_fail_before_creating_parent() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("absent");
    for name in [
        "invalid\0path",
        #[cfg(windows)]
        "bad?name",
        #[cfg(windows)]
        "NUL.txt",
        #[cfg(windows)]
        "trailing.",
    ] {
        assert!(open(&dir.join(name)).await.is_err());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        assert!(
            open(&dir.join(std::ffi::OsStr::from_bytes(b"bad\xff")))
                .await
                .is_err()
        );
    }
    assert!(!dir.exists());
    assert!(crate::restrict_file_permissions_0600(&dir).is_err());
}
