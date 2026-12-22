//! Read-only WAL structural validation and WAL-index cross-checks for offline storage inspection.

use std::io::{self, Read};
use std::path::Path;

use sea_orm::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
use solen_core::ports::{StorageInspection, StorageInspectionStatus};
use tempfile::TempDir;

use super::{inspect_open_database, inspection_with_detail, sidecar_path};

const WAL_HEADER_BYTES: usize = 32;
const WAL_HEADER_CHECKSUM_BYTES: usize = 24;
const WAL_FRAME_HEADER_BYTES: usize = 24;
const WAL_MAGIC_LITTLE_ENDIAN_SUM: u32 = 0x377f_0682;
const WAL_MAGIC_BIG_ENDIAN_SUM: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;
const WAL_MIN_PAGE_SIZE: u32 = 512;
const WAL_MAX_PAGE_SIZE: u32 = 65_536;
const WAL_INDEX_HEADER_BYTES: usize = 48;
const WAL_INDEX_TWO_HEADERS_BYTES: usize = 96;
const WAL_INDEX_CHECKSUM_BYTES: usize = 40;
const WAL_INDEX_VERSION: u32 = 3_007_000;

/// Valid WAL-index header fields used to cross-check the scanned current-generation prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WalIndexSummary {
    salt: (u32, u32),
    max_frame: u32,
}

/// Reads a consistent WAL-aware snapshot from a temp copy so `data_dir` stays byte-identical.
pub(super) async fn inspect_wal_snapshot(database_path: &Path) -> StorageInspection {
    // Snapshot the WAL-index header before copying the WAL: reading it after the copy could observe
    // a concurrent commit's higher `mxFrame` and misclassify a healthy live WAL as truncated.
    let index_summary = read_wal_index_summary(&sidecar_path(database_path, "-shm"));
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
    if let Err(detail) = normalize_copied_wal(&copied_db, index_summary.as_ref()) {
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

/// Parses the live `-shm` WAL-index header to a consistency summary without writing to `data_dir`.
///
/// Returns `None` for a missing, unreadable, stale, torn, or checksum-invalid header; `SQLite`
/// itself rebuilds an invalid WAL-index, so only a fully validated header may gate corruption.
fn read_wal_index_summary(shm_path: &Path) -> Option<WalIndexSummary> {
    let metadata = std::fs::symlink_metadata(shm_path).ok()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return None;
    }
    let mut file = std::fs::File::open(shm_path).ok()?;
    let mut header_bytes = [0_u8; WAL_INDEX_TWO_HEADERS_BYTES];
    file.read_exact(&mut header_bytes).ok()?;
    parse_wal_index_summary(&header_bytes)
}

fn parse_wal_index_summary(bytes: &[u8]) -> Option<WalIndexSummary> {
    let first = bytes.get(..WAL_INDEX_HEADER_BYTES)?;
    let second = bytes.get(WAL_INDEX_HEADER_BYTES..WAL_INDEX_TWO_HEADERS_BYTES)?;
    if first != second {
        return None;
    }
    if read_ne_u32(first, 0)? != WAL_INDEX_VERSION {
        return None;
    }
    if first.get(12).copied()? != 1 {
        return None;
    }
    let max_frame = read_ne_u32(first, 16)?;
    // WAL-header salts are copied byte-for-byte into `aSalt`, keeping their big-endian encoding
    // while the surrounding header fields and checksum use native byte order.
    let salt = (read_be_u32(first, 32)?, read_be_u32(first, 36)?);
    let stored_checksum = (read_ne_u32(first, 40)?, read_ne_u32(first, 44)?);
    let checksum_input = first.get(..WAL_INDEX_CHECKSUM_BYTES)?;
    let computed = wal_checksum(checksum_input, WalChecksumOrder::native(), 0, 0)?;
    if computed != stored_checksum {
        return None;
    }
    Some(WalIndexSummary { salt, max_frame })
}

fn normalize_copied_wal(
    copied_db: &Path,
    index_summary: Option<&WalIndexSummary>,
) -> Result<(), String> {
    let wal_path = sidecar_path(copied_db, "-wal");
    let wal_bytes = match std::fs::read(&wal_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(summary) = index_summary
                && summary.max_frame > 0
            {
                return Err(
                    "corrupted WAL sidecar: WAL file is missing but the WAL index header reports committed frames"
                        .to_owned(),
                );
            }
            return Ok(());
        }
        Err(err) => return Err(format!("failed to read WAL snapshot sidecar: {err}")),
    };
    let valid_len = validate_wal_bytes(&wal_bytes, index_summary)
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

    const fn native() -> Self {
        if cfg!(target_endian = "little") {
            Self::LittleEndian
        } else {
            Self::BigEndian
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
/// Returns `Ok(None)` for an empty WAL (rejecting a valid WAL-index header that still reports
/// committed frames, which indicates a truncated snapshot). After `PRAGMA wal_checkpoint(RESTART)`
/// reuses the WAL file, both salts of the first frame that differ from the header mark the logical
/// end of the current generation, and later bytes are stale tail frames from the previous
/// generation. Because frame checksums exclude the salts, a double-salt mismatch frame that still
/// continues the current running checksum chain is a current-generation frame with corrupted salts
/// and is reported as corrupt instead of silently trimming the view. A frame that matches only one
/// header salt, a current-generation frame that reappears after that boundary, or a validated
/// `-shm` WAL-index header whose `aSalt` matches and whose `mxFrame` exceeds the contiguous
/// current-generation prefix is also corrupt. Every current-generation frame must carry a nonzero
/// page number and a valid running checksum.
fn validate_wal_bytes(
    wal: &[u8],
    index_summary: Option<&WalIndexSummary>,
) -> Result<Option<usize>, &'static str> {
    let Some(header) = parse_wal_header(wal)? else {
        if let Some(summary) = index_summary
            && summary.max_frame > 0
        {
            return Err("WAL is empty but the WAL index header reports committed frames");
        }
        return Ok(None);
    };
    let Some(frame_body) = wal.get(WAL_HEADER_BYTES..) else {
        check_wal_index_summary(&header, index_summary, 0)?;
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
    let mut current_frames: usize = 0;
    let mut in_stale_tail = false;
    for (index, frame) in frame_body.chunks_exact(frame_size).enumerate() {
        let frame_header = frame
            .get(..WAL_FRAME_HEADER_BYTES)
            .ok_or("WAL frame header is truncated")?;
        let salt1 = read_be_u32(frame_header, 8).ok_or("WAL frame salt is unreadable")?;
        let salt2 = read_be_u32(frame_header, 12).ok_or("WAL frame salt is unreadable")?;
        let matches_salt1 = salt1 == header.salt.0;
        let matches_salt2 = salt2 == header.salt.1;
        if matches_salt1 != matches_salt2 {
            return Err("WAL frame has a contradictory current-generation salt");
        }
        if !matches_salt1 {
            if !in_stale_tail {
                let page_number =
                    read_be_u32(frame_header, 0).ok_or("WAL frame page number is unreadable")?;
                let checksums =
                    compute_wal_frame_checksums(frame, frame_header, &header, previous)?;
                if page_number != 0 && checksums.computed == checksums.stored {
                    return Err(
                        "WAL frame with mismatched salts continues the current checksum chain",
                    );
                }
            }
            in_stale_tail = true;
            continue;
        }
        if in_stale_tail {
            return Err("WAL current-generation frame reappears after stale tail frames");
        }
        current_frames = index
            .checked_add(1)
            .ok_or("WAL current-generation frame count overflow")?;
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
    check_wal_index_summary(&header, index_summary, current_frames)?;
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

fn check_wal_index_summary(
    header: &WalHeader,
    index_summary: Option<&WalIndexSummary>,
    current_frames: usize,
) -> Result<(), &'static str> {
    let Some(summary) = index_summary else {
        return Ok(());
    };
    if summary.salt != header.salt {
        return Ok(());
    }
    let max_frame = usize::try_from(summary.max_frame).unwrap_or(usize::MAX);
    if max_frame > current_frames {
        return Err(
            "WAL index header reports more current-generation frames than the WAL contains",
        );
    }
    Ok(())
}

struct WalFrameChecksums {
    computed: (u32, u32),
    stored: (u32, u32),
}

fn compute_wal_frame_checksums(
    frame: &[u8],
    frame_header: &[u8],
    header: &WalHeader,
    previous: (u32, u32),
) -> Result<WalFrameChecksums, &'static str> {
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
    let stored = (
        read_be_u32(frame_header, 16).ok_or("WAL frame checksum is unreadable")?,
        read_be_u32(frame_header, 20).ok_or("WAL frame checksum is unreadable")?,
    );
    Ok(WalFrameChecksums {
        computed: (ck0, ck1),
        stored,
    })
}

fn validate_wal_frame_checksum(
    frame: &[u8],
    frame_header: &[u8],
    header: &WalHeader,
    previous: (u32, u32),
) -> Result<(u32, u32), &'static str> {
    let checksums = compute_wal_frame_checksums(frame, frame_header, header, previous)?;
    if checksums.computed != checksums.stored {
        return Err("WAL frame checksum mismatch");
    }
    Ok(checksums.computed)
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

fn read_ne_u32(data: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = data.get(start..end)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

#[cfg(test)]
#[path = "wal_tests.rs"]
mod wal_tests;
