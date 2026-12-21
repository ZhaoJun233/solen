use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::config::StorageConfig;
use solen_core::ports::{SecretStore as _, SecretValue, StorageInspectionStatus};
use tempfile::TempDir;

use super::{SolenStorage, StorageError, StorageOpenOptions};
use crate::secrets::{
    ENV_MASTER_KEY, MASTER_KEY_FILENAME, MasterKeySource, SecretCipher, SecretEnvelopeError,
};

const SYNTHETIC_KEY_A: &str = "solen-synthetic-master-key-10001-abcdef0123456789";
const SYNTHETIC_KEY_B: &str = "solen-synthetic-master-key-10001-0123456789abcdef";
const SYNTHETIC_SECRET: &str = "synthetic-secret-10001";

fn storage_config(data_dir: &Path) -> StorageConfig {
    StorageConfig {
        data_dir: data_dir.to_path_buf(),
    }
}

fn test_master_key() -> MasterKey {
    MasterKey::new(SYNTHETIC_KEY_A).expect("valid key")
}

async fn open_explicit(data_dir: &Path) -> SolenStorage {
    SolenStorage::open_with_options(
        &storage_config(data_dir),
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage")
}

async fn open_env_or_key_file(
    data_dir: &Path,
    env_key: Option<&str>,
) -> Result<SolenStorage, StorageError> {
    let mut entries = BTreeMap::new();
    if let Some(key) = env_key {
        entries.insert(ENV_MASTER_KEY.to_owned(), key.to_owned());
    }
    SolenStorage::open_with_options(
        &storage_config(data_dir),
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::EnvOrKeyFile,
            env_lookup: Some(SecretCipher::map_env_lookup(entries)),
            ..StorageOpenOptions::default()
        },
    )
    .await
}

fn directory_snapshot(dir: &Path) -> Vec<(String, Vec<u8>, Option<SystemTime>)> {
    let mut entries = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let meta = entry.metadata().ok();
            let modified = meta.as_ref().and_then(|m| m.modified().ok());
            let bytes = std::fs::read(&path).unwrap_or_default();
            (name, bytes, modified)
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    entries
}

#[tokio::test]
async fn missing_local_master_key_refuses_reinit_and_preserves_ciphertext() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("local-key-data");
    {
        let storage = open_env_or_key_file(&data_dir, None)
            .await
            .expect("first open");
        storage
            .put(
                "control_token",
                &SecretValue::new(SYNTHETIC_SECRET),
                1_700_000_000,
            )
            .await
            .expect("put secret");
        storage.checkpoint_and_close().await.expect("close");
    }
    let key_path = data_dir.join(MASTER_KEY_FILENAME);
    let key_bytes = std::fs::read(&key_path).expect("read generated key");
    let held_key = root.path().join("held-master.key");
    std::fs::rename(&key_path, &held_key).expect("move key away");
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let database_bytes = std::fs::read(&database_path).expect("read database");
    let snapshot_before = directory_snapshot(&data_dir);

    let Err(error) = open_env_or_key_file(&data_dir, None).await else {
        panic!("reopen without original master.key must fail closed");
    };
    assert!(
        matches!(
            error,
            StorageError::Secrets(SecretEnvelopeError::MissingMasterKeyForExistingDatabase { .. })
        ),
        "unexpected error: {error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("SOLEN_MASTER_KEY"), "message: {message}");
    assert!(message.contains("master.key"), "message: {message}");
    assert!(
        !key_path.exists(),
        "refusal must not generate a replacement master.key"
    );
    assert_eq!(
        std::fs::read(&held_key).expect("reread held key"),
        key_bytes
    );
    assert_eq!(
        std::fs::read(&database_path).expect("reread database"),
        database_bytes
    );
    assert_eq!(directory_snapshot(&data_dir), snapshot_before);

    std::fs::rename(&held_key, &key_path).expect("restore key");
    let restored = open_env_or_key_file(&data_dir, None)
        .await
        .expect("reopen with original key");
    let resolved = restored
        .resolve("control_token")
        .await
        .expect("resolve secret")
        .expect("secret present");
    assert_eq!(resolved.expose(), SYNTHETIC_SECRET);
    restored
        .checkpoint_and_close()
        .await
        .expect("close restored");
}

#[tokio::test]
async fn missing_external_master_key_refuses_reinit_without_generating_local_key() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("external-key-data");
    {
        let storage = open_env_or_key_file(&data_dir, Some(SYNTHETIC_KEY_A))
            .await
            .expect("first open with external key");
        storage
            .put(
                "control_token",
                &SecretValue::new(SYNTHETIC_SECRET),
                1_700_000_000,
            )
            .await
            .expect("put secret");
        storage.checkpoint_and_close().await.expect("close");
    }
    let key_path = data_dir.join(MASTER_KEY_FILENAME);
    assert!(
        !key_path.exists(),
        "external key must not create master.key"
    );
    let snapshot_before = directory_snapshot(&data_dir);

    let Err(error) = open_env_or_key_file(&data_dir, None).await else {
        panic!("reopen without original external key must fail closed");
    };
    assert!(
        matches!(
            error,
            StorageError::Secrets(SecretEnvelopeError::MissingMasterKeyForExistingDatabase { .. })
        ),
        "unexpected error: {error:?}"
    );
    assert!(
        !key_path.exists(),
        "refusal must not generate a local master.key"
    );
    assert_eq!(directory_snapshot(&data_dir), snapshot_before);

    let restored = open_env_or_key_file(&data_dir, Some(SYNTHETIC_KEY_A))
        .await
        .expect("reopen with original external key");
    let resolved = restored
        .resolve("control_token")
        .await
        .expect("resolve secret")
        .expect("secret present");
    assert_eq!(resolved.expose(), SYNTHETIC_SECRET);
    restored
        .checkpoint_and_close()
        .await
        .expect("close restored");
}

#[tokio::test]
async fn existing_ciphertext_with_mismatched_master_key_fails_closed_on_open() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("mismatch-key-data");
    {
        let storage = open_env_or_key_file(&data_dir, Some(SYNTHETIC_KEY_A))
            .await
            .expect("first open");
        storage
            .put(
                "control_token",
                &SecretValue::new(SYNTHETIC_SECRET),
                1_700_000_000,
            )
            .await
            .expect("put secret");
        storage.checkpoint_and_close().await.expect("close");
    }

    let Err(error) = open_env_or_key_file(&data_dir, Some(SYNTHETIC_KEY_B)).await else {
        panic!("mismatched key must fail closed at open");
    };
    assert!(
        matches!(
            error,
            StorageError::Secrets(SecretEnvelopeError::ExistingSecretKeyMismatch { .. })
        ),
        "unexpected error: {error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("SOLEN_MASTER_KEY"), "message: {message}");
    assert!(message.contains("master.key"), "message: {message}");
    assert!(!message.contains(SYNTHETIC_KEY_A));
    assert!(!message.contains(SYNTHETIC_KEY_B));

    let restored = open_env_or_key_file(&data_dir, Some(SYNTHETIC_KEY_A))
        .await
        .expect("reopen with original key");
    let resolved = restored
        .resolve("control_token")
        .await
        .expect("resolve secret")
        .expect("secret present");
    assert_eq!(resolved.expose(), SYNTHETIC_SECRET);
    restored
        .checkpoint_and_close()
        .await
        .expect("close restored");
}

#[tokio::test]
async fn inspect_readonly_reads_uncheckpointed_wal_without_touching_data_dir() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("wal-data");
    {
        let storage = open_explicit(&data_dir).await;
        storage.checkpoint_and_close().await.expect("close");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let mut connection =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&database_path))
            .await
            .expect("open raw sqlite");
    sea_orm::sqlx::raw_sql(
        "PRAGMA wal_autocheckpoint = 0; \
         UPDATE meta SET value = '5' WHERE key = 'schema_version';",
    )
    .execute(&mut connection)
    .await
    .expect("commit uncheckpointed WAL update");

    let wal_path = PathBuf::from(format!("{}-wal", database_path.display()));
    let wal_len = std::fs::metadata(&wal_path).expect("wal sidecar").len();
    assert!(wal_len > 0, "live WAL must hold the uncheckpointed commit");
    let snapshot_before = directory_snapshot(&data_dir);

    let inspection = SolenStorage::inspect_readonly(&data_dir).await;
    assert_eq!(
        inspection.status,
        StorageInspectionStatus::SchemaVersionTooNew
    );
    assert_eq!(inspection.schema_version, Some(5));
    assert_eq!(
        inspection.expected_schema_version,
        crate::CURRENT_SCHEMA_VERSION
    );
    assert!(!inspection.is_healthy());
    assert_eq!(
        directory_snapshot(&data_dir),
        snapshot_before,
        "WAL-aware inspection must not modify any byte, file, or mtime in data_dir"
    );

    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_reports_corrupted_for_corrupt_wal_snapshot() {
    let root = TempDir::new().expect("tempdir");
    let live_dir = root.path().join("live-data");
    {
        let storage = open_explicit(&live_dir).await;
        storage.checkpoint_and_close().await.expect("close");
    }
    let live_db = live_dir.join(solen_core::DATABASE_FILENAME);
    let mut connection =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&live_db))
            .await
            .expect("open raw sqlite");
    sea_orm::sqlx::raw_sql(
        "PRAGMA wal_autocheckpoint = 0; \
         UPDATE meta SET value = '5' WHERE key = 'schema_version';",
    )
    .execute(&mut connection)
    .await
    .expect("commit uncheckpointed WAL update");
    let live_wal = PathBuf::from(format!("{}-wal", live_db.display()));
    let mut wal_bytes = std::fs::read(&live_wal).expect("read live wal");
    if let Some(byte) = wal_bytes.get_mut(60) {
        *byte = !*byte;
    }

    let corrupt_dir = root.path().join("corrupt-wal-data");
    std::fs::create_dir_all(&corrupt_dir).expect("create corrupt dir");
    std::fs::copy(&live_db, corrupt_dir.join(solen_core::DATABASE_FILENAME)).expect("copy main db");
    std::fs::write(corrupt_dir.join("solen.db-wal"), &wal_bytes).expect("write corrupt wal");
    let corrupt_snapshot_before = directory_snapshot(&corrupt_dir);

    let inspection = SolenStorage::inspect_readonly(&corrupt_dir).await;
    assert_eq!(inspection.status, StorageInspectionStatus::Corrupted);
    assert_eq!(inspection.schema_version, None);
    assert!(inspection.detail.is_some());
    assert!(!inspection.is_healthy());
    assert_eq!(
        directory_snapshot(&corrupt_dir),
        corrupt_snapshot_before,
        "corrupt WAL inspection must not modify data_dir"
    );

    let garbage_dir = root.path().join("garbage-wal-data");
    std::fs::create_dir_all(&garbage_dir).expect("create garbage dir");
    std::fs::copy(&live_db, garbage_dir.join(solen_core::DATABASE_FILENAME))
        .expect("copy main db for garbage wal");
    std::fs::write(
        garbage_dir.join("solen.db-wal"),
        b"synthetic-corrupt-wal-bytes",
    )
    .expect("write garbage wal");
    let garbage = SolenStorage::inspect_readonly(&garbage_dir).await;
    assert_eq!(garbage.status, StorageInspectionStatus::Corrupted);
    assert!(!garbage.is_healthy());

    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn checkpoint_and_close_truncates_wal_and_leaves_no_sidecars() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("close-data");
    let storage = open_explicit(&data_dir).await;
    storage
        .put(
            "control_token",
            &SecretValue::new(SYNTHETIC_SECRET),
            1_700_000_000,
        )
        .await
        .expect("put secret");
    storage.checkpoint_and_close().await.expect("close");

    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    for suffix in ["-wal", "-shm"] {
        let path = PathBuf::from(format!("{}{}", database_path.display(), suffix));
        let clean = match std::fs::metadata(&path) {
            Ok(meta) => meta.len() == 0,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(err) => panic!("metadata for {suffix}: {err}"),
        };
        assert!(
            clean,
            "sidecar {suffix} must be absent or truncated after clean close"
        );
    }
}
