use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, Row as _, SqliteConnection, sqlite::SqliteConnectOptions};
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
    let too_new = crate::CURRENT_SCHEMA_VERSION.saturating_add(1);
    sea_orm::sqlx::raw_sql("PRAGMA wal_autocheckpoint = 0;")
        .execute(&mut connection)
        .await
        .expect("disable autocheckpoint");
    sea_orm::sqlx::query("UPDATE meta SET value = ? WHERE key = 'schema_version'")
        .bind(too_new.to_string())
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
    assert_eq!(inspection.schema_version, Some(too_new));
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
    let too_new = crate::CURRENT_SCHEMA_VERSION.saturating_add(1);
    sea_orm::sqlx::raw_sql("PRAGMA wal_autocheckpoint = 0;")
        .execute(&mut connection)
        .await
        .expect("disable autocheckpoint");
    sea_orm::sqlx::query("UPDATE meta SET value = ? WHERE key = 'schema_version'")
        .bind(too_new.to_string())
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

const TEST_WAL_HEADER_BYTES: usize = 32;
const TEST_WAL_FRAME_HEADER_BYTES: usize = 24;

async fn exec_raw(connection: &mut SqliteConnection, sql: &'static str) {
    sea_orm::sqlx::raw_sql(sql)
        .execute(&mut *connection)
        .await
        .expect("execute raw sqlite");
}

async fn commit_schema_version(connection: &mut SqliteConnection, version: &str) {
    let result = sea_orm::sqlx::query("UPDATE meta SET value = ? WHERE key = 'schema_version'")
        .bind(version.to_owned())
        .execute(&mut *connection)
        .await
        .expect("commit schema_version update");
    assert_eq!(result.rows_affected(), 1, "schema_version row must exist");
}

async fn live_schema_version(connection: &mut SqliteConnection) -> String {
    let row = sea_orm::sqlx::query("SELECT value FROM meta WHERE key = 'schema_version'")
        .fetch_one(&mut *connection)
        .await
        .expect("read live schema_version");
    row.try_get(0).expect("schema_version text")
}

async fn assert_live_integrity_ok(connection: &mut SqliteConnection) {
    let row = sea_orm::sqlx::query("PRAGMA integrity_check(1);")
        .fetch_one(&mut *connection)
        .await
        .expect("live integrity_check");
    let verdict: String = row.try_get(0).expect("integrity verdict");
    assert!(
        verdict.eq_ignore_ascii_case("ok"),
        "live integrity_check reported: {verdict}"
    );
}

async fn run_wal_checkpoint(
    connection: &mut SqliteConnection,
    pragma: &'static str,
) -> (i64, i64, i64) {
    let row = sea_orm::sqlx::query(pragma)
        .fetch_one(&mut *connection)
        .await
        .expect("wal_checkpoint");
    (
        row.try_get(0).expect("busy"),
        row.try_get(1).expect("log frames"),
        row.try_get(2).expect("checkpointed frames"),
    )
}

fn wal_frame_size(wal_bytes: &[u8]) -> usize {
    let page_size_bytes: [u8; 4] = wal_bytes
        .get(8..12)
        .expect("WAL header page size")
        .try_into()
        .expect("page size is four bytes");
    let page_size =
        usize::try_from(u32::from_be_bytes(page_size_bytes)).expect("page size fits usize");
    page_size
        .checked_add(TEST_WAL_FRAME_HEADER_BYTES)
        .expect("frame size fits usize")
}

fn matching_salt_frame_count(wal_bytes: &[u8], frame_size: usize) -> usize {
    let salt1_bytes: [u8; 4] = wal_bytes
        .get(16..20)
        .expect("WAL header salt-1")
        .try_into()
        .expect("salt-1 is four bytes");
    let salt2_bytes: [u8; 4] = wal_bytes
        .get(20..24)
        .expect("WAL header salt-2")
        .try_into()
        .expect("salt-2 is four bytes");
    let header_salt = (
        u32::from_be_bytes(salt1_bytes),
        u32::from_be_bytes(salt2_bytes),
    );
    let Some(frame_body) = wal_bytes.get(TEST_WAL_HEADER_BYTES..) else {
        return 0;
    };
    let mut count = 0usize;
    for frame in frame_body.chunks_exact(frame_size) {
        let Some(salt1) = frame
            .get(8..12)
            .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
        else {
            break;
        };
        let Some(salt2) = frame
            .get(12..16)
            .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
        else {
            break;
        };
        if (u32::from_be_bytes(salt1), u32::from_be_bytes(salt2)) != header_salt {
            break;
        }
        count = count.saturating_add(1);
    }
    count
}

fn write_wal_case(root: &Path, name: &str, db_bytes: &[u8], wal_bytes: &[u8]) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("create WAL case directory");
    std::fs::write(dir.join(solen_core::DATABASE_FILENAME), db_bytes).expect("write case database");
    std::fs::write(dir.join("solen.db-wal"), wal_bytes).expect("write case WAL");
    dir
}

async fn assert_corrupt_wal_case(dir: &Path, label: &str) {
    let snapshot_before = directory_snapshot(dir);
    let inspection = SolenStorage::inspect_readonly(dir).await;
    assert_eq!(
        inspection.status,
        StorageInspectionStatus::Corrupted,
        "{label}: {inspection:?}"
    );
    assert_eq!(inspection.schema_version, None, "{label}");
    assert!(!inspection.is_healthy(), "{label}");
    assert!(inspection.detail.is_some(), "{label}");
    assert_eq!(
        directory_snapshot(dir),
        snapshot_before,
        "{label}: corrupt WAL inspection must not modify data_dir"
    );
}

fn flip_wal_byte(wal: &mut [u8], offset: usize, label: &str) {
    let byte = wal
        .get_mut(offset)
        .unwrap_or_else(|| panic!("{label}: WAL offset {offset} out of range"));
    *byte = !*byte;
}

async fn open_live_wal_connection(database_path: &Path) -> SqliteConnection {
    let mut connection =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(database_path))
            .await
            .expect("open raw sqlite");
    let journal_row = sea_orm::sqlx::query("PRAGMA journal_mode = WAL;")
        .fetch_one(&mut connection)
        .await
        .expect("enable WAL journal mode");
    let journal_mode: String = journal_row.try_get(0).expect("journal mode text");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    exec_raw(&mut connection, "PRAGMA wal_autocheckpoint = 0;").await;
    let (busy, _, _) =
        run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(TRUNCATE);").await;
    assert_eq!(busy, 0, "initial TRUNCATE checkpoint must not be busy");
    connection
}

async fn assert_inspect_unchanged(
    data_dir: &Path,
    expected_status: StorageInspectionStatus,
    expected_version: Option<u32>,
    label: &str,
) {
    let snapshot_before = directory_snapshot(data_dir);
    let inspection = SolenStorage::inspect_readonly(data_dir).await;
    assert_eq!(inspection.status, expected_status, "{label}");
    assert_eq!(inspection.schema_version, expected_version, "{label}");
    assert_eq!(
        directory_snapshot(data_dir),
        snapshot_before,
        "{label}: inspection must leave data_dir unchanged"
    );
}

async fn assert_initial_wal_generation(connection: &mut SqliteConnection, data_dir: &Path) {
    let cur = crate::CURRENT_SCHEMA_VERSION;
    let too_new = cur.saturating_add(1);
    let cur_s = cur.to_string();
    let new_s = too_new.to_string();
    let commits = [
        (
            new_s.as_str(),
            StorageInspectionStatus::SchemaVersionTooNew,
            Some(too_new),
        ),
        (cur_s.as_str(), StorageInspectionStatus::Healthy, Some(cur)),
        ("3", StorageInspectionStatus::NeedsMigration, Some(3)),
        (cur_s.as_str(), StorageInspectionStatus::Healthy, Some(cur)),
        ("3", StorageInspectionStatus::NeedsMigration, Some(3)),
        (cur_s.as_str(), StorageInspectionStatus::Healthy, Some(cur)),
    ];
    for (version, expected_status, expected_version) in commits {
        commit_schema_version(connection, version).await;
        assert_eq!(live_schema_version(connection).await, version);
        assert_live_integrity_ok(connection).await;
        assert_inspect_unchanged(
            data_dir,
            expected_status,
            expected_version,
            &format!("uncheckpointed version {version}"),
        )
        .await;
    }
}

async fn assert_reused_commit_state(
    connection: &mut SqliteConnection,
    wal_path: &Path,
    version: &str,
    expected_matching_frames: usize,
) -> Vec<u8> {
    commit_schema_version(connection, version).await;
    assert_eq!(live_schema_version(connection).await, version);
    assert_live_integrity_ok(connection).await;
    let wal = std::fs::read(wal_path).expect("read reused WAL");
    let frame_size = wal_frame_size(&wal);
    let six_frame_wal_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(6).expect("six frames fit usize"))
        .expect("WAL length fits usize");
    assert_eq!(
        wal.len(),
        six_frame_wal_len,
        "reused WAL keeps six physical frames"
    );
    assert_eq!(
        matching_salt_frame_count(&wal, frame_size),
        expected_matching_frames,
        "unexpected current-generation frame count for schema version {version}"
    );
    wal
}

#[tokio::test]
async fn inspect_readonly_accepts_restart_reused_wal_generations() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("reused-wal-data");
    {
        let storage = open_explicit(&data_dir).await;
        storage.checkpoint_and_close().await.expect("close");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = PathBuf::from(format!("{}-wal", database_path.display()));
    let mut connection = open_live_wal_connection(&database_path).await;
    assert_initial_wal_generation(&mut connection, &data_dir).await;

    let checkpointed = run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(RESTART);").await;
    assert_eq!(
        checkpointed,
        (0, 6, 6),
        "RESTART checkpoint must report six checkpointed frames"
    );

    let cur = crate::CURRENT_SCHEMA_VERSION;
    let too_new = cur.saturating_add(1);
    let cur_s = cur.to_string();
    let new_s = too_new.to_string();
    // First commit after RESTART reuses frame 0 of the six-frame physical WAL file.
    assert_reused_commit_state(&mut connection, &wal_path, &new_s, 1).await;
    assert_inspect_unchanged(
        &data_dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(too_new),
        "reused frame 0",
    )
    .await;

    // Second commit after RESTART writes frame 1 while frames 2..5 stay stale.
    assert_reused_commit_state(&mut connection, &wal_path, &cur_s, 2).await;
    assert_inspect_unchanged(
        &data_dir,
        StorageInspectionStatus::Healthy,
        Some(cur),
        "reused frames 0..1",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_rejects_corrupted_current_generation_wal_frames() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("corrupt-reused-wal-data");
    {
        let storage = open_explicit(&data_dir).await;
        storage.checkpoint_and_close().await.expect("close");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = PathBuf::from(format!("{}-wal", database_path.display()));
    let mut connection = open_live_wal_connection(&database_path).await;
    assert_initial_wal_generation(&mut connection, &data_dir).await;
    let checkpointed = run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(RESTART);").await;
    assert_eq!(checkpointed, (0, 6, 6));

    // The main database was checkpointed at current schema version, so a corrupt current-generation
    // frame must fail closed instead of falling back to that Healthy older checkpoint.
    let too_new_s = crate::CURRENT_SCHEMA_VERSION.saturating_add(1).to_string();
    let wal_bytes = assert_reused_commit_state(&mut connection, &wal_path, &too_new_s, 1).await;
    let db_bytes = std::fs::read(&database_path).expect("read reused main db");
    let live_snapshot = directory_snapshot(&data_dir);
    let payload_offset = TEST_WAL_HEADER_BYTES
        .checked_add(TEST_WAL_FRAME_HEADER_BYTES)
        .and_then(|offset| offset.checked_add(8))
        .expect("payload offset within reused WAL");
    let checksum_offset = TEST_WAL_HEADER_BYTES
        .checked_add(16)
        .expect("frame checksum offset within reused WAL");

    let mut tampered_payload = wal_bytes.clone();
    flip_wal_byte(&mut tampered_payload, payload_offset, "tampered payload");
    let dir = write_wal_case(
        root.path(),
        "corrupt-current-payload",
        &db_bytes,
        &tampered_payload,
    );
    assert_corrupt_wal_case(&dir, "tampered current-generation payload").await;

    let mut tampered_checksum = wal_bytes.clone();
    flip_wal_byte(&mut tampered_checksum, checksum_offset, "tampered checksum");
    let dir = write_wal_case(
        root.path(),
        "corrupt-current-checksum",
        &db_bytes,
        &tampered_checksum,
    );
    assert_corrupt_wal_case(&dir, "tampered current-generation checksum").await;

    let mut bad_magic = wal_bytes.clone();
    flip_wal_byte(&mut bad_magic, 0, "corrupt header magic");
    let dir = write_wal_case(root.path(), "corrupt-header-magic", &db_bytes, &bad_magic);
    assert_corrupt_wal_case(&dir, "corrupted WAL header magic").await;

    let mut bad_header_checksum = wal_bytes.clone();
    flip_wal_byte(&mut bad_header_checksum, 24, "corrupt header checksum");
    let dir = write_wal_case(
        root.path(),
        "corrupt-header-checksum",
        &db_bytes,
        &bad_header_checksum,
    );
    assert_corrupt_wal_case(&dir, "corrupted WAL header checksum").await;

    let mut appended_half_frame = wal_bytes.clone();
    appended_half_frame.extend_from_slice(&[0u8; 12]);
    let dir = write_wal_case(
        root.path(),
        "corrupt-half-frame",
        &db_bytes,
        &appended_half_frame,
    );
    assert_corrupt_wal_case(&dir, "appended truncated half frame").await;

    assert_eq!(
        directory_snapshot(&data_dir),
        live_snapshot,
        "live data_dir must remain untouched by all corruption probes"
    );
    connection.close().await.expect("close raw sqlite");
}

fn test_frame_offset(frame_size: usize, index: usize) -> usize {
    TEST_WAL_HEADER_BYTES
        .checked_add(
            frame_size
                .checked_mul(index)
                .expect("frame offset multiplication fits"),
        )
        .expect("frame offset fits usize")
}

#[derive(Clone, Copy)]
enum TestWalChecksumOrder {
    LittleEndian,
    BigEndian,
}

impl TestWalChecksumOrder {
    fn from_wal(wal: &[u8]) -> Self {
        let magic_bytes: [u8; 4] = wal
            .get(0..4)
            .expect("WAL magic")
            .try_into()
            .expect("magic is four bytes");
        match u32::from_be_bytes(magic_bytes) {
            0x377f_0682 => Self::LittleEndian,
            0x377f_0683 => Self::BigEndian,
            other => panic!("unexpected WAL magic {other:#x}"),
        }
    }

    const fn read_word(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::LittleEndian => u32::from_le_bytes(bytes),
            Self::BigEndian => u32::from_be_bytes(bytes),
        }
    }
}

fn test_wal_checksum(
    order: TestWalChecksumOrder,
    data: &[u8],
    mut s0: u32,
    mut s1: u32,
) -> (u32, u32) {
    for chunk in data.chunks_exact(8) {
        let x_bytes: [u8; 4] = chunk
            .get(0..4)
            .expect("checksum x")
            .try_into()
            .expect("x is four bytes");
        let y_bytes: [u8; 4] = chunk
            .get(4..8)
            .expect("checksum y")
            .try_into()
            .expect("y is four bytes");
        let x = order.read_word(x_bytes);
        let y = order.read_word(y_bytes);
        s0 = s0.wrapping_add(x).wrapping_add(s1);
        s1 = s1.wrapping_add(y).wrapping_add(s0);
    }
    (s0, s1)
}

fn test_frame_checksum(wal: &[u8], frame_size: usize, index: usize) -> (u32, u32) {
    let start = test_frame_offset(frame_size, index);
    let checksum_start = start.checked_add(16).expect("checksum start fits");
    let checksum_end = start.checked_add(24).expect("checksum end fits");
    let raw = wal
        .get(checksum_start..checksum_end)
        .expect("frame checksum bytes");
    let ck0: [u8; 4] = raw
        .get(0..4)
        .expect("ck0")
        .try_into()
        .expect("ck0 is four bytes");
    let ck1: [u8; 4] = raw
        .get(4..8)
        .expect("ck1")
        .try_into()
        .expect("ck1 is four bytes");
    (u32::from_be_bytes(ck0), u32::from_be_bytes(ck1))
}

/// Rewrites `slot_index` as an uncommitted current-generation frame (`db_size == 0`) carrying
/// the template frame's page number, salt, and payload with a valid running checksum.
fn test_write_uncommitted_frame(
    wal: &mut [u8],
    frame_size: usize,
    slot_index: usize,
    template_index: usize,
    previous_checksum: (u32, u32),
) {
    let order = TestWalChecksumOrder::from_wal(wal);
    let template_start = test_frame_offset(frame_size, template_index);
    let template_end = template_start
        .checked_add(frame_size)
        .expect("template end fits");
    let template = wal
        .get(template_start..template_end)
        .expect("template frame")
        .to_vec();
    let slot_start = test_frame_offset(frame_size, slot_index);
    let slot_end = slot_start.checked_add(frame_size).expect("slot end fits");
    let slot = wal.get_mut(slot_start..slot_end).expect("slot frame");
    slot.copy_from_slice(&template);
    slot.get_mut(4..8)
        .expect("db_size field")
        .copy_from_slice(&[0_u8, 0, 0, 0]);
    let payload: Vec<u8> = slot
        .get(TEST_WAL_FRAME_HEADER_BYTES..)
        .expect("frame payload")
        .to_vec();
    let (mid0, mid1) = test_wal_checksum(
        order,
        slot.get(0..8).expect("frame header prefix"),
        previous_checksum.0,
        previous_checksum.1,
    );
    let (ck0, ck1) = test_wal_checksum(order, &payload, mid0, mid1);
    slot.get_mut(16..20)
        .expect("frame checksum-1")
        .copy_from_slice(&ck0.to_be_bytes());
    slot.get_mut(20..24)
        .expect("frame checksum-2")
        .copy_from_slice(&ck1.to_be_bytes());
}

#[tokio::test]
async fn inspect_readonly_trims_uncommitted_current_frames_before_stale_tail() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("uncommitted-trailing-wal-data");
    {
        let storage = open_explicit(&data_dir).await;
        storage.checkpoint_and_close().await.expect("close");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = PathBuf::from(format!("{}-wal", database_path.display()));
    let mut connection = open_live_wal_connection(&database_path).await;
    assert_initial_wal_generation(&mut connection, &data_dir).await;
    let checkpointed = run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(RESTART);").await;
    assert_eq!(checkpointed, (0, 6, 6));
    let db_bytes = std::fs::read(&database_path).expect("read checkpointed main db");

    let cur = crate::CURRENT_SCHEMA_VERSION;
    let too_new = cur.saturating_add(1);
    let cur_s = cur.to_string();
    let new_s = too_new.to_string();
    // Committed too-new in frame 0, uncommitted current-gen frame in slot 1, old-salt tail in 2..5.
    let wal_v5 = assert_reused_commit_state(&mut connection, &wal_path, &new_s, 1).await;
    let frame_size = wal_frame_size(&wal_v5);
    let frame0_checksum = test_frame_checksum(&wal_v5, frame_size, 0);
    let mut uncommitted_v5 = wal_v5.clone();
    test_write_uncommitted_frame(&mut uncommitted_v5, frame_size, 1, 0, frame0_checksum);
    let dir = write_wal_case(
        root.path(),
        "uncommitted-then-stale-v5",
        &db_bytes,
        &uncommitted_v5,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(too_new),
        "committed too-new followed by uncommitted current frame and stale tail",
    )
    .await;

    // Committed current in frames 0..1, uncommitted current-gen frame in slot 2, old-salt tail in 3..5.
    let wal_v4 = assert_reused_commit_state(&mut connection, &wal_path, &cur_s, 2).await;
    let frame1_checksum = test_frame_checksum(&wal_v4, frame_size, 1);
    let mut uncommitted_v4 = wal_v4.clone();
    test_write_uncommitted_frame(&mut uncommitted_v4, frame_size, 2, 1, frame1_checksum);
    let dir = write_wal_case(
        root.path(),
        "uncommitted-then-stale-v4",
        &db_bytes,
        &uncommitted_v4,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Healthy,
        Some(cur),
        "committed current followed by uncommitted current frame and stale tail",
    )
    .await;

    // Bad checksum in the uncommitted current-generation frame must fail closed.
    let mut corrupt_checksum = uncommitted_v4.clone();
    let checksum_offset = test_frame_offset(frame_size, 2)
        .checked_add(16)
        .expect("checksum offset fits");
    flip_wal_byte(
        &mut corrupt_checksum,
        checksum_offset,
        "corrupt uncommitted checksum",
    );
    let dir = write_wal_case(
        root.path(),
        "corrupt-uncommitted-checksum",
        &db_bytes,
        &corrupt_checksum,
    );
    assert_corrupt_wal_case(&dir, "uncommitted frame with bad checksum").await;

    // Tampered payload of the uncommitted current-generation frame must fail closed too.
    let mut corrupt_payload = uncommitted_v4.clone();
    let payload_offset = test_frame_offset(frame_size, 2)
        .checked_add(TEST_WAL_FRAME_HEADER_BYTES)
        .and_then(|offset| offset.checked_add(8))
        .expect("payload offset fits");
    flip_wal_byte(
        &mut corrupt_payload,
        payload_offset,
        "corrupt uncommitted payload",
    );
    let dir = write_wal_case(
        root.path(),
        "corrupt-uncommitted-payload",
        &db_bytes,
        &corrupt_payload,
    );
    assert_corrupt_wal_case(&dir, "uncommitted frame with bad payload").await;

    connection.close().await.expect("close raw sqlite");
}
