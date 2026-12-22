//! Online hot backups with post-write integrity verification and strictly read-only inspection.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sea_orm::sqlx::{Connection as _, Row as _, SqliteConnection, sqlite::SqliteConnectOptions};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::ports::{StorageInspection, StorageInspectionStatus};
use tempfile::TempDir;

use crate::lock::restrict_file_permissions_0600;
use crate::migration::CURRENT_SCHEMA_VERSION;

use super::{
    SolenStorage, StorageError, StorageHandles, driver_op_error, open_sqlite_immutable_connection,
};

const WAL_HEADER_BYTES: usize = 32;
const WAL_HEADER_CHECKSUM_BYTES: usize = 24;
const WAL_FRAME_HEADER_BYTES: usize = 24;
const WAL_MAGIC_LITTLE_ENDIAN_SUM: u32 = 0x377f_0682;
const WAL_MAGIC_BIG_ENDIAN_SUM: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;
const WAL_MIN_PAGE_SIZE: u32 = 512;
const WAL_MAX_PAGE_SIZE: u32 = 65_536;

const BACKUP_STAGING_PREFIX: &str = ".solen-backup";
// Per-process monotonic counter combined with the PID and `tempfile` randomness keeps concurrent
// staging paths distinct within and across processes.
static BACKUP_STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl SolenStorage {
    /// Creates an atomic online hot backup at `target` via `VACUUM INTO ?`.
    ///
    /// Refuses empty paths, existing files/directories, NUL bytes, or paths colliding with the
    /// active `solen.db` (or its `-wal` / `-shm` sidecar files). The artifact is written to an
    /// exclusive staging file beside `target`, hardened and reopened read-only for
    /// `PRAGMA integrity_check(1)`, then published with a non-overwriting hard link. Staging runs
    /// in a detached task so cancellation mid-`VACUUM INTO` still removes the staging file only
    /// after `SQLite` has closed it; `target` is published without awaiting, so no cancellation
    /// can interleave with publication.
    ///
    /// # Errors
    /// Returns [`StorageError`] on invalid destination path, `SQLite` backup failure, publish
    /// collision, or post-write integrity verification failure.
    pub async fn backup_to(&self, target: &Path) -> Result<PathBuf, StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Closed);
        }
        let validated = validate_backup_target(self.layout.database_path(), target)?;
        if let Some(parent) = validated.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let staging = reserve_staging_path(&validated)?;
        let staging_utf8 = staging
            .to_str()
            .ok_or_else(|| StorageError::InvalidBackupTarget {
                path: target.to_path_buf(),
                reason: "target path must be valid UTF-8",
            })?
            .to_owned();
        let handles = self.handles.clone();
        let worker_staging = staging.clone();
        let (sender, receiver) =
            tokio::sync::oneshot::channel::<Result<TempBackupGuard, StorageError>>();
        // The detached worker owns the staging cleanup guard until the channel transfers it to
        // the caller. A cancelled caller drops the receiver, so either a failed send returns the
        // armed guard to the worker or the queued guard is dropped with the channel; both unlink
        // the staging file only after `VACUUM INTO` has finished and closed its handle.
        drop(tokio::spawn(async move {
            let guard = TempBackupGuard::new(&worker_staging);
            match write_verified_staging(&handles, &worker_staging, &staging_utf8).await {
                Ok(()) => drop(sender.send(Ok(guard))),
                Err(mut failure) => {
                    guard.fail(&mut failure);
                    drop(sender.send(Err(failure)));
                }
            }
        }));
        let guard = match receiver.await {
            Ok(Ok(guard)) => guard,
            Ok(Err(failure)) => return Err(failure),
            Err(_closed) => {
                return Err(StorageError::Io(io::Error::other(
                    "backup staging worker ended without a result",
                )));
            }
        };
        // No await point between receiving the verified staging file and publishing it.
        match publish_verified_backup(&guard.path, &validated) {
            Ok(()) => {
                drop(guard);
                aster_forge_logging::info!(
                    backup_path = %validated.display(),
                    "completed verified online sqlite hot backup"
                );
                Ok(validated)
            }
            Err(mut failure) => {
                guard.fail(&mut failure);
                Err(failure)
            }
        }
    }

    /// Inspects `<data_dir>/solen.db` strictly read-only with zero filesystem side effects.
    ///
    /// Never creates `data_dir`, `solen.lock`, or `master.key`, never writes `WAL`, and never
    /// runs migrations. When `solen.db` has live `-wal`/`-shm` sidecars the database and `-wal`
    /// sidecar are copied into an isolated system temp directory (without carrying over stale
    /// `-shm` index state) and read through the normal `SQLite` WAL view so un-checkpointed commits
    /// (and corrupt WAL bytes) are observed without touching `data_dir`; otherwise `immutable=1`
    /// reads the single file. Missing data directory or
    /// database file reports [`StorageInspectionStatus::Uninitialized`]; an unreadable,
    /// integrity-failing, or corrupt-WAL snapshot reports [`StorageInspectionStatus::Corrupted`];
    /// otherwise `meta.schema_version` is classified against [`CURRENT_SCHEMA_VERSION`].
    pub async fn inspect_readonly(data_dir: &Path) -> StorageInspection {
        let database_path = data_dir.join(solen_core::DATABASE_FILENAME);
        if !data_dir.is_dir() {
            return inspection_with_detail(
                StorageInspectionStatus::Uninitialized,
                None,
                "data directory does not exist",
            );
        }
        if !database_path.exists() {
            return inspection_with_detail(
                StorageInspectionStatus::Uninitialized,
                None,
                "database file does not exist",
            );
        }
        if !database_path.is_file() {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                "database path is not a regular file",
            );
        }
        if has_wal_sidecar(&database_path) {
            return inspect_wal_snapshot(&database_path).await;
        }
        let mut connection = match open_sqlite_immutable_connection(&database_path).await {
            Ok(connection) => connection,
            Err(err) => {
                return inspection_with_detail(
                    StorageInspectionStatus::Corrupted,
                    None,
                    format!("failed to open database read-only: {err}"),
                );
            }
        };
        let inspection = inspect_open_database(&mut connection).await;
        if let Err(err) = connection.close().await {
            aster_forge_logging::warn!(
                error = %err,
                "failed to close read-only storage inspection connection"
            );
        }
        inspection
    }
}

async fn write_verified_staging(
    handles: &StorageHandles,
    staging: &Path,
    staging_utf8: &str,
) -> Result<(), StorageError> {
    handles
        .writer()
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "VACUUM INTO ?",
            vec![staging_utf8.into()],
        ))
        .await
        .map_err(driver_op_error)?;
    restrict_file_permissions_0600(staging)?;
    verify_backup_artifact(staging).await
}

/// RAII cleanup for this call's exclusive backup staging file; never owns the final target path.
struct TempBackupGuard {
    path: PathBuf,
    armed: bool,
}

impl TempBackupGuard {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    #[cfg(test)]
    fn disarm(mut self) {
        self.armed = false;
    }

    fn fail(mut self, failure: &mut StorageError) {
        self.armed = false;
        remove_failed_backup(&self.path, failure);
    }
}

impl Drop for TempBackupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(err) = remove_backup_file(&self.path) {
            aster_forge_logging::warn!(
                backup_path = %self.path.display(),
                error = %err,
                "failed to delete backup staging file"
            );
        }
    }
}

fn reserve_staging_path(target: &Path) -> io::Result<PathBuf> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let sequence = BACKUP_STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    // `tempfile` creates the reservation exclusively, then `close` removes it so `VACUUM INTO`
    // can create the staging database at a path no concurrent backup call can share.
    let reservation = tempfile::Builder::new()
        .prefix(&format!(
            "{BACKUP_STAGING_PREFIX}.{}.{sequence}.",
            std::process::id()
        ))
        .suffix(".tmp")
        .rand_bytes(8)
        .tempfile_in(parent)?;
    let staging = reservation.path().to_path_buf();
    reservation.close()?;
    match std::fs::symlink_metadata(&staging) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(staging),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "backup staging path unexpectedly exists after reservation",
        )),
        Err(err) => Err(err),
    }
}

/// Publishes a verified staging file with a non-overwriting hard link (atomic on POSIX and NTFS).
/// A `rename` would silently replace a concurrently published or externally placed `target`.
fn publish_verified_backup(staging: &Path, target: &Path) -> Result<(), StorageError> {
    match std::fs::hard_link(staging, target) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            Err(StorageError::InvalidBackupTarget {
                path: target.to_path_buf(),
                reason: "backup destination already exists; specify a fresh file path",
            })
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

fn remove_backup_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_failed_backup(path: &Path, failure: &mut StorageError) {
    if let Err(remove_err) = remove_backup_file(path) {
        aster_forge_logging::warn!(
            backup_path = %path.display(),
            error = %remove_err,
            "failed to delete unverified backup artifact"
        );
        if let StorageError::BackupIntegrity { detail, .. } = failure {
            detail.push_str("; failed to remove unverified backup artifact");
        }
    }
}

fn sidecar_path(database_path: &Path, suffix: &str) -> PathBuf {
    let mut raw = database_path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn has_wal_sidecar(database_path: &Path) -> bool {
    let wal_nonempty = std::fs::metadata(sidecar_path(database_path, "-wal"))
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    let shm_present =
        std::fs::metadata(sidecar_path(database_path, "-shm")).is_ok_and(|meta| meta.is_file());
    wal_nonempty || shm_present
}

/// Reads a consistent WAL-aware snapshot from a temp copy so `data_dir` stays byte-identical.
async fn inspect_wal_snapshot(database_path: &Path) -> StorageInspection {
    let snapshot_dir = match TempDir::new() {
        Ok(dir) => dir,
        Err(err) => {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                format!("failed to create isolated temp directory for WAL inspection: {err}"),
            );
        }
    };
    let copied_db = snapshot_dir.path().join(solen_core::DATABASE_FILENAME);
    if let Err(err) = std::fs::copy(database_path, &copied_db) {
        return inspection_with_detail(
            StorageInspectionStatus::Corrupted,
            None,
            format!("failed to copy database for WAL inspection: {err}"),
        );
    }
    // Only `-wal` is copied: a copied `-shm` carries stale shared-memory index state, so `SQLite`
    // rebuilds it from the validated WAL prefix inside the isolated temp directory.
    let source_wal = sidecar_path(database_path, "-wal");
    match std::fs::metadata(&source_wal) {
        Ok(meta) if meta.is_file() => {
            if let Err(err) = std::fs::copy(&source_wal, sidecar_path(&copied_db, "-wal")) {
                return inspection_with_detail(
                    StorageInspectionStatus::Corrupted,
                    None,
                    format!("failed to copy sqlite sidecar for WAL inspection: {err}"),
                );
            }
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                format!("failed to read sqlite sidecar metadata for WAL inspection: {err}"),
            );
        }
    }
    if let Err(detail) = normalize_copied_wal(&copied_db) {
        return inspection_with_detail(StorageInspectionStatus::Corrupted, None, detail);
    }
    let options = SqliteConnectOptions::new()
        .filename(&copied_db)
        .create_if_missing(false);
    let mut connection = match SqliteConnection::connect_with(&options).await {
        Ok(connection) => connection,
        Err(err) => {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                format!("failed to open WAL snapshot database: {err}"),
            );
        }
    };
    let inspection = inspect_open_database(&mut connection).await;
    if let Err(err) = connection.close().await {
        aster_forge_logging::warn!(
            error = %err,
            "failed to close WAL snapshot inspection connection"
        );
    }
    inspection
}

fn normalize_copied_wal(copied_db: &Path) -> Result<(), String> {
    let wal_path = sidecar_path(copied_db, "-wal");
    let wal_bytes = match std::fs::read(&wal_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed to read WAL snapshot sidecar: {err}")),
    };
    let valid_len = validate_wal_bytes(&wal_bytes)
        .map_err(|reason| format!("corrupted WAL sidecar: {reason}"))?;
    let Some(valid_len) = valid_len else {
        return Ok(());
    };
    if valid_len >= wal_bytes.len() {
        return Ok(());
    }
    // Trim the temp copy to the committed current-generation prefix so the snapshot connection
    // observes exactly the validated WAL view (reused stale tail frames and uncommitted trailing
    // frames are outside `SQLite`'s logical WAL).
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&wal_path)
        .map_err(|err| format!("failed to open WAL snapshot for trimming: {err}"))?;
    let len = u64::try_from(valid_len)
        .map_err(|err| format!("WAL valid prefix length is not representable as u64: {err}"))?;
    file.set_len(len)
        .map_err(|err| format!("failed to trim WAL snapshot to committed frames: {err}"))
}

#[derive(Clone, Copy)]
enum WalChecksumOrder {
    LittleEndian,
    BigEndian,
}

impl WalChecksumOrder {
    const fn from_magic(magic: u32) -> Option<Self> {
        match magic {
            WAL_MAGIC_LITTLE_ENDIAN_SUM => Some(Self::LittleEndian),
            WAL_MAGIC_BIG_ENDIAN_SUM => Some(Self::BigEndian),
            _ => None,
        }
    }

    const fn read_word(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::LittleEndian => u32::from_le_bytes(bytes),
            Self::BigEndian => u32::from_be_bytes(bytes),
        }
    }
}

struct WalHeader {
    order: WalChecksumOrder,
    page_size: u32,
    salt: (u32, u32),
    checksum: (u32, u32),
}

fn parse_wal_header(wal: &[u8]) -> Result<Option<WalHeader>, &'static str> {
    if wal.is_empty() {
        return Ok(None);
    }
    let Some(header) = wal.get(..WAL_HEADER_BYTES) else {
        return Err("WAL header is truncated");
    };
    let magic = read_be_u32(header, 0).ok_or("WAL header magic is unreadable")?;
    let Some(order) = WalChecksumOrder::from_magic(magic) else {
        return Err("WAL header magic is invalid");
    };
    if read_be_u32(header, 4) != Some(WAL_FORMAT_VERSION) {
        return Err("WAL format version is invalid");
    }
    let page_size = read_be_u32(header, 8).ok_or("WAL page size is unreadable")?;
    if !(WAL_MIN_PAGE_SIZE..=WAL_MAX_PAGE_SIZE).contains(&page_size) || !page_size.is_power_of_two()
    {
        return Err("WAL page size is invalid");
    }
    let header_prefix = header
        .get(..WAL_HEADER_CHECKSUM_BYTES)
        .ok_or("WAL header is truncated")?;
    let (ck0, ck1) =
        wal_checksum(header_prefix, order, 0, 0).ok_or("WAL header checksum input is invalid")?;
    if read_be_u32(header, 24) != Some(ck0) || read_be_u32(header, 28) != Some(ck1) {
        return Err("WAL header checksum mismatch");
    }
    let salt1 = read_be_u32(header, 16).ok_or("WAL salt is unreadable")?;
    let salt2 = read_be_u32(header, 20).ok_or("WAL salt is unreadable")?;
    Ok(Some(WalHeader {
        order,
        page_size,
        salt: (salt1, salt2),
        checksum: (ck0, ck1),
    }))
}

/// Strict WAL structural validation returning the committed current-generation prefix length.
///
/// Returns `Ok(None)` for an empty WAL. After `PRAGMA wal_checkpoint(RESTART)` reuses the WAL
/// file, the first frame whose salt differs from the header marks the logical end of the current
/// generation, and later bytes are stale tail frames from the previous generation. Every frame
/// matching the current header salt must carry a nonzero page number and a valid running checksum;
/// any violation is reported as corrupt rather than silently falling back to the last checkpoint.
fn validate_wal_bytes(wal: &[u8]) -> Result<Option<usize>, &'static str> {
    let Some(header) = parse_wal_header(wal)? else {
        return Ok(None);
    };
    let Some(frame_body) = wal.get(WAL_HEADER_BYTES..) else {
        return Ok(Some(0));
    };
    let page_size = usize::try_from(header.page_size)
        .ok()
        .ok_or("WAL page size is invalid")?;
    let frame_size = page_size
        .checked_add(WAL_FRAME_HEADER_BYTES)
        .ok_or("WAL frame size overflow")?;
    if !frame_body.chunks_exact(frame_size).remainder().is_empty() {
        return Err("WAL contains a truncated frame");
    }
    let mut previous = header.checksum;
    let mut committed_frames: usize = 0;
    for (index, frame) in frame_body.chunks_exact(frame_size).enumerate() {
        let frame_header = frame
            .get(..WAL_FRAME_HEADER_BYTES)
            .ok_or("WAL frame header is truncated")?;
        let salt1 = read_be_u32(frame_header, 8).ok_or("WAL frame salt is unreadable")?;
        let salt2 = read_be_u32(frame_header, 12).ok_or("WAL frame salt is unreadable")?;
        if salt1 != header.salt.0 || salt2 != header.salt.1 {
            break;
        }
        let page_number =
            read_be_u32(frame_header, 0).ok_or("WAL frame page number is unreadable")?;
        if page_number == 0 {
            return Err("WAL frame page number is invalid");
        }
        let db_size = read_be_u32(frame_header, 4).ok_or("WAL frame commit size is unreadable")?;
        previous = validate_wal_frame_checksum(frame, frame_header, &header, previous)?;
        if db_size > 0 {
            committed_frames = index
                .checked_add(1)
                .ok_or("WAL committed frame count overflow")?;
        }
    }
    if committed_frames == 0 {
        return Ok(Some(0));
    }
    let frame_bytes = frame_size
        .checked_mul(committed_frames)
        .ok_or("WAL valid frame bytes overflow")?;
    let valid_len = WAL_HEADER_BYTES
        .checked_add(frame_bytes)
        .ok_or("WAL valid prefix length overflow")?;
    Ok(Some(valid_len))
}

fn validate_wal_frame_checksum(
    frame: &[u8],
    frame_header: &[u8],
    header: &WalHeader,
    previous: (u32, u32),
) -> Result<(u32, u32), &'static str> {
    let prefix = frame_header
        .get(..8)
        .ok_or("WAL frame header is truncated")?;
    let page_data = frame
        .get(WAL_FRAME_HEADER_BYTES..)
        .ok_or("WAL frame page data is truncated")?;
    let (mid0, mid1) = wal_checksum(prefix, header.order, previous.0, previous.1)
        .ok_or("WAL frame checksum input is invalid")?;
    let (ck0, ck1) = wal_checksum(page_data, header.order, mid0, mid1)
        .ok_or("WAL frame checksum input is invalid")?;
    if read_be_u32(frame_header, 16) != Some(ck0) || read_be_u32(frame_header, 20) != Some(ck1) {
        return Err("WAL frame checksum mismatch");
    }
    Ok((ck0, ck1))
}

fn wal_checksum(
    data: &[u8],
    order: WalChecksumOrder,
    mut s0: u32,
    mut s1: u32,
) -> Option<(u32, u32)> {
    if !data.chunks_exact(8).remainder().is_empty() {
        return None;
    }
    for chunk in data.chunks_exact(8) {
        let x_bytes: [u8; 4] = chunk.get(0..4)?.try_into().ok()?;
        let y_bytes: [u8; 4] = chunk.get(4..8)?.try_into().ok()?;
        let x = order.read_word(x_bytes);
        let y = order.read_word(y_bytes);
        s0 = s0.wrapping_add(x).wrapping_add(s1);
        s1 = s1.wrapping_add(y).wrapping_add(s0);
    }
    Some((s0, s1))
}

fn read_be_u32(data: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = data.get(start..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn inspection_with_detail(
    status: StorageInspectionStatus,
    schema_version: Option<u32>,
    detail: impl Into<String>,
) -> StorageInspection {
    StorageInspection {
        status,
        schema_version,
        expected_schema_version: CURRENT_SCHEMA_VERSION,
        detail: Some(detail.into()),
    }
}

fn inspection_without_detail(
    status: StorageInspectionStatus,
    schema_version: Option<u32>,
) -> StorageInspection {
    StorageInspection {
        status,
        schema_version,
        expected_schema_version: CURRENT_SCHEMA_VERSION,
        detail: None,
    }
}

async fn inspect_open_database(connection: &mut SqliteConnection) -> StorageInspection {
    match run_integrity_check(connection).await {
        Ok(verdict) if verdict.eq_ignore_ascii_case("ok") => {}
        Ok(verdict) => {
            return inspection_with_detail(
                StorageInspectionStatus::Corrupted,
                None,
                format!("integrity check reported: {verdict}"),
            );
        }
        Err(detail) => {
            return inspection_with_detail(StorageInspectionStatus::Corrupted, None, detail);
        }
    }
    match read_inspected_schema_version(connection).await {
        Ok(Some(version)) if version > CURRENT_SCHEMA_VERSION => inspection_with_detail(
            StorageInspectionStatus::SchemaVersionTooNew,
            Some(version),
            "database schema is newer than this binary supports",
        ),
        Ok(Some(version)) if version < CURRENT_SCHEMA_VERSION => inspection_with_detail(
            StorageInspectionStatus::NeedsMigration,
            Some(version),
            "database schema is older than this binary supports",
        ),
        Ok(Some(version)) => {
            inspection_without_detail(StorageInspectionStatus::Healthy, Some(version))
        }
        Ok(None) => inspection_with_detail(
            StorageInspectionStatus::NeedsMigration,
            None,
            "meta.schema_version is missing",
        ),
        Err(detail) => inspection_with_detail(StorageInspectionStatus::Corrupted, None, detail),
    }
}

async fn run_integrity_check(connection: &mut SqliteConnection) -> Result<String, String> {
    let row = sea_orm::sqlx::query("PRAGMA integrity_check(1);")
        .fetch_one(&mut *connection)
        .await
        .map_err(|err| format!("integrity check failed: {err}"))?;
    row.try_get::<String, _>(0)
        .map_err(|err| format!("integrity check result unreadable: {err}"))
}

async fn read_inspected_schema_version(
    connection: &mut SqliteConnection,
) -> Result<Option<u32>, String> {
    let meta_exists = sea_orm::sqlx::query(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let meta_count: i64 = meta_exists
        .try_get(0)
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    if meta_count == 0 {
        return Ok(None);
    }
    let row = sea_orm::sqlx::query("SELECT value FROM meta WHERE key = ?")
        .bind("schema_version")
        .fetch_optional(&mut *connection)
        .await
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let raw: String = row
        .try_get(0)
        .map_err(|err| format!("schema metadata unreadable: {err}"))?;
    let version = raw
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid meta.schema_version value: {err}"))?;
    Ok(Some(version))
}

/// Verifies a freshly written backup artifact under `PRAGMA integrity_check(1)`; on any
/// failure the suspect artifact is deleted before returning the explicit error.
async fn verify_backup_artifact(path: &Path) -> Result<(), StorageError> {
    match verify_backup_integrity(path).await {
        Ok(()) => Ok(()),
        Err(mut failure) => {
            remove_failed_backup(path, &mut failure);
            Err(failure)
        }
    }
}

async fn verify_backup_integrity(path: &Path) -> Result<(), StorageError> {
    let mut connection = match open_sqlite_immutable_connection(path).await {
        Ok(connection) => connection,
        Err(err) => {
            return Err(StorageError::BackupIntegrity {
                path: path.to_path_buf(),
                detail: format!("backup could not be opened read-only: {err}"),
            });
        }
    };
    let verdict = run_integrity_check(&mut connection).await;
    if let Err(err) = connection.close().await {
        aster_forge_logging::warn!(
            backup_path = %path.display(),
            error = %err,
            "failed to close backup verification connection"
        );
    }
    match verdict {
        Ok(text) if text.eq_ignore_ascii_case("ok") => Ok(()),
        Ok(text) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail: format!("integrity check reported: {text}"),
        }),
        Err(detail) => Err(StorageError::BackupIntegrity {
            path: path.to_path_buf(),
            detail,
        }),
    }
}

fn validate_backup_target(active_db: &Path, target: &Path) -> Result<PathBuf, StorageError> {
    if target.as_os_str().is_empty() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path must not be empty",
        });
    }
    if target.to_string_lossy().contains('\0') {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup target path contains NUL byte",
        });
    }
    if target.exists() {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup destination already exists; specify a fresh file path",
        });
    }
    let resolved_target = crate::resolve_path_without_creating(target)?;
    let resolved_active = crate::resolve_path_without_creating(active_db)?;
    let active_wal = PathBuf::from(format!("{}-wal", resolved_active.display()));
    let active_shm = PathBuf::from(format!("{}-shm", resolved_active.display()));
    let active_journal = PathBuf::from(format!("{}-journal", resolved_active.display()));
    if paths_refer_to_same_file(&resolved_target, &resolved_active)
        || paths_refer_to_same_file(&resolved_target, &active_wal)
        || paths_refer_to_same_file(&resolved_target, &active_shm)
        || paths_refer_to_same_file(&resolved_target, &active_journal)
    {
        return Err(StorageError::InvalidBackupTarget {
            path: target.to_path_buf(),
            reason: "backup destination must not overwrite the active database or WAL sidecars",
        });
    }
    Ok(resolved_target)
}

fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        let normalize = |p: &Path| p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        normalize(left) == normalize(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod backup_tests;
