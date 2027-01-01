use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection as _, Row as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::config::StorageConfig;
use solen_core::ports::StorageInspectionStatus;
use tempfile::TempDir;

use super::{read_wal_index_summary, sidecar_path};
use crate::{MasterKeySource, SolenStorage, StorageOpenOptions};

const TEST_WAL_HEADER_BYTES: usize = 32;
const TEST_WAL_FRAME_HEADER_BYTES: usize = 24;

fn test_master_key() -> MasterKey {
    MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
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

async fn assert_inspect_unchanged(
    data_dir: &Path,
    expected_status: StorageInspectionStatus,
    expected_version: Option<u32>,
    label: &str,
) {
    let snapshot_before = directory_snapshot(data_dir);
    let inspection = SolenStorage::inspect_readonly(data_dir).await;
    assert_eq!(
        inspection.status, expected_status,
        "{label}: unexpected inspection {inspection:?}"
    );
    assert_eq!(
        inspection.schema_version, expected_version,
        "{label}: unexpected schema version {inspection:?}"
    );
    assert_eq!(
        directory_snapshot(data_dir),
        snapshot_before,
        "{label}: inspection must leave data_dir unchanged"
    );
}

fn schema_version_pair() -> (String, String) {
    let cur = crate::CURRENT_SCHEMA_VERSION;
    (cur.to_string(), cur.saturating_add(1).to_string())
}

async fn commit_versions(connection: &mut SqliteConnection, versions: &[&str]) {
    for version in versions {
        commit_schema_version(connection, version).await;
    }
}

async fn prepare_three_frame_generation(data_dir: &Path) -> SqliteConnection {
    {
        let storage = SolenStorage::open_with_options(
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
        .expect("open storage");
        storage.checkpoint_and_close().await.expect("close storage");
    }
    let cur = crate::CURRENT_SCHEMA_VERSION.to_string();
    let too_new = crate::CURRENT_SCHEMA_VERSION.saturating_add(1).to_string();
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let mut connection = open_live_wal_connection(&database_path).await;
    for version in [
        too_new.as_str(),
        cur.as_str(),
        "3",
        cur.as_str(),
        "3",
        cur.as_str(),
    ] {
        commit_schema_version(&mut connection, version).await;
        assert_eq!(live_schema_version(&mut connection).await, version);
        assert_live_integrity_ok(&mut connection).await;
    }
    let checkpointed = run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(RESTART);").await;
    assert_eq!(
        checkpointed,
        (0, 6, 6),
        "RESTART must checkpoint six physical frames"
    );
    for version in [too_new.as_str(), cur.as_str(), too_new.as_str()] {
        commit_schema_version(&mut connection, version).await;
        assert_eq!(live_schema_version(&mut connection).await, version);
        assert_live_integrity_ok(&mut connection).await;
    }
    connection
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

fn header_salt(wal_bytes: &[u8]) -> (u32, u32) {
    let salt1: [u8; 4] = wal_bytes
        .get(16..20)
        .expect("WAL header salt-1")
        .try_into()
        .expect("salt-1 is four bytes");
    let salt2: [u8; 4] = wal_bytes
        .get(20..24)
        .expect("WAL header salt-2")
        .try_into()
        .expect("salt-2 is four bytes");
    (u32::from_be_bytes(salt1), u32::from_be_bytes(salt2))
}

fn matching_salt_frame_count(wal_bytes: &[u8], frame_size: usize) -> usize {
    let header_salt = header_salt(wal_bytes);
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

fn frame_offset(frame_size: usize, index: usize) -> usize {
    TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(index).expect("frame offset fits"))
        .expect("frame offset fits")
}

fn frame_field_offset(frame_size: usize, index: usize, field: usize) -> usize {
    frame_offset(frame_size, index)
        .checked_add(field)
        .expect("frame field offset fits")
}

fn write_wal_case(root: &Path, name: &str, db_bytes: &[u8], wal_bytes: &[u8]) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("create WAL case directory");
    std::fs::write(dir.join(solen_core::DATABASE_FILENAME), db_bytes).expect("write case database");
    std::fs::write(dir.join("solen.db-wal"), wal_bytes).expect("write case WAL");
    dir
}

fn flip_wal_byte(wal: &mut [u8], offset: usize, label: &str) {
    let byte = wal
        .get_mut(offset)
        .unwrap_or_else(|| panic!("{label}: WAL offset {offset} out of range"));
    *byte = !*byte;
}

fn assert_reused_wal_layout(wal_bytes: &[u8]) -> usize {
    let frame_size = wal_frame_size(wal_bytes);
    assert_eq!(frame_size, 4_120, "expected 4096-byte page WAL frames");
    let six_frame_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(6).expect("six frames fit usize"))
        .expect("six-frame WAL length fits");
    assert_eq!(
        wal_bytes.len(),
        six_frame_len,
        "reused WAL keeps six physical frames"
    );
    assert_eq!(matching_salt_frame_count(wal_bytes, frame_size), 3);
    frame_size
}

#[tokio::test]
async fn inspect_readonly_rejects_corrupted_live_shm_wal_salts() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("reused-wal-live-salt-data");
    let connection = prepare_three_frame_generation(&data_dir).await;
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let wal_bytes = std::fs::read(&wal_path).expect("read reused WAL");
    let frame_size = assert_reused_wal_layout(&wal_bytes);
    let too_new = crate::CURRENT_SCHEMA_VERSION.saturating_add(1);
    assert_inspect_unchanged(
        &data_dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(too_new),
        "clean reused WAL",
    )
    .await;

    // Live connection retaining -shm: corrupt salt-2 of each current-generation frame in place.
    for index in 0..3_usize {
        let original = std::fs::read(&wal_path).expect("read live WAL");
        assert_eq!(original, wal_bytes);
        let offset = frame_field_offset(frame_size, index, 12);
        let expected_offset = 44_usize
            .checked_add(index.checked_mul(4_120).expect("salt offset fits"))
            .expect("salt offset fits");
        assert_eq!(offset, expected_offset, "frame {index} salt-2 offset");
        let label = format!("live frame {index} salt-2");
        let mut tampered = original.clone();
        flip_wal_byte(&mut tampered, offset, &label);
        std::fs::write(&wal_path, &tampered).expect("tamper live WAL frame");
        assert_inspect_unchanged(
            &data_dir,
            StorageInspectionStatus::Corrupted,
            None,
            &format!("{label} with live shm"),
        )
        .await;
        std::fs::write(&wal_path, &original).expect("restore live WAL frame");
        assert_inspect_unchanged(
            &data_dir,
            StorageInspectionStatus::SchemaVersionTooNew,
            Some(too_new),
            &format!("live frame {index} restored"),
        )
        .await;
    }
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_rejects_corrupted_wal_salts_without_shm() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("reused-wal-no-shm-salt-data");
    let connection = prepare_three_frame_generation(&data_dir).await;
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let db_bytes = std::fs::read(&database_path).expect("read checkpointed database");
    let wal_bytes = std::fs::read(&wal_path).expect("read reused WAL");
    let frame_size = assert_reused_wal_layout(&wal_bytes);

    for index in 0..3_usize {
        let label = format!("copy frame {index} salt-2");
        let mut tampered = wal_bytes.clone();
        let offset = frame_field_offset(frame_size, index, 12);
        flip_wal_byte(&mut tampered, offset, &label);
        let dir = write_wal_case(
            root.path(),
            &format!("no-shm-salt2-frame-{index}"),
            &db_bytes,
            &tampered,
        );
        assert_inspect_unchanged(
            &dir,
            StorageInspectionStatus::Corrupted,
            None,
            &format!("{label} without shm"),
        )
        .await;
    }

    // Single current-generation v5 frame: a damaged salt-1 must also fail closed.
    let one_frame_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size)
        .expect("one-frame WAL length fits");
    let one_frame_wal = wal_bytes
        .get(..one_frame_len)
        .expect("single frame prefix")
        .to_vec();
    let clean_single = write_wal_case(
        root.path(),
        "single-frame-v5-clean",
        &db_bytes,
        &one_frame_wal,
    );
    assert_inspect_unchanged(
        &clean_single,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(crate::CURRENT_SCHEMA_VERSION.saturating_add(1)),
        "clean single current-generation too-new frame",
    )
    .await;
    let mut tampered_single = one_frame_wal;
    let salt1_offset = frame_field_offset(frame_size, 0, 8);
    assert_eq!(salt1_offset, 40, "frame 0 salt-1 offset");
    flip_wal_byte(&mut tampered_single, salt1_offset, "single frame salt-1");
    let dir = write_wal_case(
        root.path(),
        "single-frame-v5-salt1",
        &db_bytes,
        &tampered_single,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Corrupted,
        None,
        "single current-generation v5 frame with tampered salt-1",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_rejects_current_frame_reappearing_after_stale_tail() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("reappearing-wal-data");
    let connection = prepare_three_frame_generation(&data_dir).await;
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let db_bytes = std::fs::read(&database_path).expect("read checkpointed database");
    let wal_bytes = std::fs::read(&wal_path).expect("read reused WAL");
    let frame_size = wal_frame_size(&wal_bytes);

    // Frames 0..2 carry the current salt; frames 3..5 keep the previous generation's salt pair.
    let stale_salt_start = frame_field_offset(frame_size, 3, 8);
    let stale_salt_end = stale_salt_start
        .checked_add(8)
        .expect("stale salt range fits");
    let stale_salt = wal_bytes
        .get(stale_salt_start..stale_salt_end)
        .expect("stale salt range")
        .to_vec();
    let target_start = frame_field_offset(frame_size, 1, 8);
    let target_end = target_start.checked_add(8).expect("target salt range fits");
    let mut tampered = wal_bytes.clone();
    tampered
        .get_mut(target_start..target_end)
        .expect("frame 1 salt range")
        .copy_from_slice(&stale_salt);

    let dir = write_wal_case(
        root.path(),
        "reappearing-current-frame",
        &db_bytes,
        &tampered,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Corrupted,
        None,
        "current-generation frame reappearing after stale tail",
    )
    .await;

    let clean_dir = write_wal_case(root.path(), "clean-three-frame", &db_bytes, &wal_bytes);
    assert_inspect_unchanged(
        &clean_dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(crate::CURRENT_SCHEMA_VERSION.saturating_add(1)),
        "clean three-frame copy",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}

async fn assert_double_salt_cases_rejected(
    root: &Path,
    frame_size: usize,
    name: &str,
    db_bytes: &[u8],
    wal_bytes: &[u8],
    last_index: usize,
) {
    let label = format!("{name} last current frame {last_index}");
    // (a) Flip one bit in both salts of the last current-generation commit frame.
    let mut double_flipped = wal_bytes.to_vec();
    flip_wal_byte(
        &mut double_flipped,
        frame_field_offset(frame_size, last_index, 8),
        "salt-1",
    );
    flip_wal_byte(
        &mut double_flipped,
        frame_field_offset(frame_size, last_index, 12),
        "salt-2",
    );
    let dir = write_wal_case(
        root,
        &format!("{name}-double-flip"),
        db_bytes,
        &double_flipped,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Corrupted,
        None,
        &format!("{label} both salts flipped"),
    )
    .await;

    // (b) Copy the next stale frame's real old salt pair over both salts.
    let next_index = last_index.checked_add(1).expect("next frame index fits");
    let next_start = frame_field_offset(frame_size, next_index, 8);
    let next_end = next_start.checked_add(8).expect("salt range fits");
    let stale_salt = wal_bytes
        .get(next_start..next_end)
        .expect("next frame salt pair")
        .to_vec();
    let target_start = frame_field_offset(frame_size, last_index, 8);
    let target_end = target_start.checked_add(8).expect("salt range fits");
    let mut stale_pair = wal_bytes.to_vec();
    stale_pair
        .get_mut(target_start..target_end)
        .expect("target frame salt range")
        .copy_from_slice(&stale_salt);
    let dir = write_wal_case(
        root,
        &format!("{name}-stale-salt-pair"),
        db_bytes,
        &stale_pair,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Corrupted,
        None,
        &format!("{label} next frame stale salt pair"),
    )
    .await;

    // The unmodified no-shm snapshot still reports the newer schema version.
    let clean_dir = write_wal_case(root, &format!("{name}-clean"), db_bytes, wal_bytes);
    assert_inspect_unchanged(
        &clean_dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(crate::CURRENT_SCHEMA_VERSION.saturating_add(1)),
        &format!("{label} clean"),
    )
    .await;
}

#[tokio::test]
async fn inspect_readonly_rejects_double_salt_corruption_of_last_committed_frame() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("double-salt-data");
    {
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: data_dir.clone(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage");
        storage.checkpoint_and_close().await.expect("close storage");
    }
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let (cur_s, new_s) = schema_version_pair();
    let mut connection = open_live_wal_connection(&database_path).await;
    commit_versions(&mut connection, &[&new_s, &cur_s, "3", &cur_s, "3", &cur_s]).await;
    assert_eq!(
        run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(RESTART);").await,
        (0, 6, 6)
    );

    commit_schema_version(&mut connection, &new_s).await;
    let wal_after_one = std::fs::read(&wal_path).expect("read WAL after first commit");
    let db_after_one = std::fs::read(&database_path).expect("read db after first commit");
    commit_versions(&mut connection, &[&cur_s, &new_s]).await;
    let wal_after_three = std::fs::read(&wal_path).expect("read WAL after third commit");
    let db_after_three = std::fs::read(&database_path).expect("read db after third commit");
    let frame_size = assert_reused_wal_layout(&wal_after_three);
    assert_eq!(
        wal_frame_size(&wal_after_one),
        frame_size,
        "both snapshots use the same WAL frame size"
    );
    let six_frame_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(6).expect("six frames fit usize"))
        .expect("six-frame WAL length fits");
    assert_eq!(
        wal_after_one.len(),
        six_frame_len,
        "one-commit snapshot keeps six physical frames"
    );
    assert_eq!(
        matching_salt_frame_count(&wal_after_one, frame_size),
        1,
        "one current-generation frame after the first commit"
    );
    assert_eq!(
        matching_salt_frame_count(&wal_after_three, frame_size),
        3,
        "three current-generation frames after the third commit"
    );

    let cases = [
        ("one-commit", &db_after_one, &wal_after_one, 0_usize),
        ("three-commit", &db_after_three, &wal_after_three, 2_usize),
    ];
    for (name, db_bytes, wal_bytes, last_index) in cases {
        assert_double_salt_cases_rejected(
            root.path(),
            frame_size,
            name,
            db_bytes,
            wal_bytes,
            last_index,
        )
        .await;
    }

    let two_frame_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(2).expect("two frames fit"))
        .expect("two-frame WAL length fits");
    let two_frame_wal = wal_after_three
        .get(..two_frame_len)
        .expect("two-frame prefix");
    let dir = write_wal_case(
        root.path(),
        "two-frame-v4-clean",
        &db_after_three,
        two_frame_wal,
    );
    assert_inspect_unchanged(
        &dir,
        StorageInspectionStatus::Healthy,
        Some(crate::CURRENT_SCHEMA_VERSION),
        "complete two-frame current without shm",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_rejects_truncated_empty_wal_with_live_index() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("empty-wal-index-data");
    let mut connection = prepare_three_frame_generation(&data_dir).await;
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let shm_path = sidecar_path(&database_path, "-shm");
    let summary = read_wal_index_summary(&shm_path).expect("live WAL-index header must validate");
    assert_eq!(summary.max_frame, 3, "live index points at three frames");
    let db_bytes = std::fs::read(&database_path).expect("read checkpointed database");

    let empty_dir = write_wal_case(root.path(), "empty-wal-with-index", &db_bytes, &[]);
    std::fs::copy(
        &shm_path,
        sidecar_path(&empty_dir.join(solen_core::DATABASE_FILENAME), "-shm"),
    )
    .expect("copy live WAL-index into empty WAL case");
    assert_inspect_unchanged(
        &empty_dir,
        StorageInspectionStatus::Corrupted,
        None,
        "0-byte WAL with valid index reporting mxFrame=3",
    )
    .await;

    let missing_dir = root.path().join("missing-wal-with-index");
    std::fs::create_dir_all(&missing_dir).expect("create missing WAL case dir");
    std::fs::write(missing_dir.join(solen_core::DATABASE_FILENAME), &db_bytes)
        .expect("write missing WAL case database");
    std::fs::copy(
        &shm_path,
        sidecar_path(&missing_dir.join(solen_core::DATABASE_FILENAME), "-shm"),
    )
    .expect("copy live WAL-index into missing WAL case");
    assert_inspect_unchanged(
        &missing_dir,
        StorageInspectionStatus::Corrupted,
        None,
        "missing WAL with valid index reporting mxFrame=3",
    )
    .await;

    let (busy, _, _) =
        run_wal_checkpoint(&mut connection, "PRAGMA wal_checkpoint(TRUNCATE);").await;
    assert_eq!(busy, 0, "TRUNCATE checkpoint must not be busy");
    let truncated_summary =
        read_wal_index_summary(&shm_path).expect("truncated WAL-index header must validate");
    assert_eq!(
        truncated_summary.max_frame, 0,
        "clean TRUNCATE resets index mxFrame to zero"
    );
    assert_eq!(
        std::fs::metadata(&wal_path).expect("WAL metadata").len(),
        0,
        "clean TRUNCATE leaves an empty WAL file"
    );
    assert_inspect_unchanged(
        &data_dir,
        StorageInspectionStatus::SchemaVersionTooNew,
        Some(crate::CURRENT_SCHEMA_VERSION.saturating_add(1)),
        "clean TRUNCATE empty WAL with mxFrame=0",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}

#[tokio::test]
async fn inspect_readonly_cross_checks_wal_index_header_against_scanned_prefix() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("wal-index-cross-check-data");
    let connection = prepare_three_frame_generation(&data_dir).await;
    let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
    let wal_path = sidecar_path(&database_path, "-wal");
    let shm_path = sidecar_path(&database_path, "-shm");
    let db_bytes = std::fs::read(&database_path).expect("read checkpointed database");
    let wal_bytes = std::fs::read(&wal_path).expect("read reused WAL");
    let frame_size = wal_frame_size(&wal_bytes);
    let summary = read_wal_index_summary(&shm_path).expect("live WAL-index header must validate");
    assert_eq!(summary.salt, header_salt(&wal_bytes));
    assert_eq!(summary.max_frame, 3, "live WAL-index max frame");

    let two_frame_len = TEST_WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(2).expect("two frames fit usize"))
        .expect("two-frame WAL length fits");
    let two_frame_wal = wal_bytes
        .get(..two_frame_len)
        .expect("two frame prefix")
        .to_vec();

    let no_shm_dir = write_wal_case(
        root.path(),
        "two-frame-without-shm",
        &db_bytes,
        &two_frame_wal,
    );
    assert_inspect_unchanged(
        &no_shm_dir,
        StorageInspectionStatus::Healthy,
        Some(crate::CURRENT_SCHEMA_VERSION),
        "two current frames without shm",
    )
    .await;

    let shm_dir = write_wal_case(root.path(), "two-frame-with-shm", &db_bytes, &two_frame_wal);
    let copied_shm = sidecar_path(&shm_dir.join(solen_core::DATABASE_FILENAME), "-shm");
    std::fs::copy(&shm_path, &copied_shm).expect("copy live WAL-index header into case dir");
    assert_inspect_unchanged(
        &shm_dir,
        StorageInspectionStatus::Corrupted,
        None,
        "WAL-index mxFrame exceeding scanned current-generation prefix",
    )
    .await;
    connection.close().await.expect("close raw sqlite");
}
