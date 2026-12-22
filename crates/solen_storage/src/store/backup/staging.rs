//! Private per-call backup staging, file-identity binding, and ownership-safe cleanup.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};

use crate::StorageError;

const BACKUP_STAGING_PREFIX: &str = ".solen-backup-stage";
pub(super) const STAGE_FILE_NAME: &str = "backup.sqlite";
const HASH_BUFFER_BYTES: usize = 65_536;
// Per-process monotonic counter combined with PID and `tempfile` randomness keeps concurrent
// private staging directories distinct within and across processes.
static BACKUP_STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Strong identity of the verified staging artifact, bound from fingerprinting through publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StagedIdentity {
    len: u64,
    sha256: [u8; 32],
    object: ObjectIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectIdentity {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    // Windows file identity APIs are still unstable in std; the pinned handle (denying
    // rename/delete sharing) plus length + SHA-256 bind the artifact instead.
    #[cfg(not(unix))]
    Portable,
}

impl ObjectIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self::Unix {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Self::Portable
        }
    }
}

/// Creates a fresh private staging directory beside the backup destination.
///
/// `tempfile` performs a single non-recursive `create_dir` per attempt, retrying on collision; on
/// Unix the directory is created with mode `0700`. The returned path is detached from `TempDir`'s
/// recursive auto-cleanup so cleanup always goes through [`StagingGuard`].
pub(super) fn create_private_staging_dir(parent: &Path) -> io::Result<PathBuf> {
    let sequence = BACKUP_STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let prefix = format!("{BACKUP_STAGING_PREFIX}.{}.{sequence}.", std::process::id());
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix).rand_bytes(8);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder.tempdir_in(parent)?;
    Ok(directory.keep())
}

/// Exclusively creates the empty staging file before `SQLite` starts writing into it.
///
/// `create_new(true)` refuses to touch a pre-existing placeholder or foreign hard link. On Windows
/// the returned read/write handle denies rename/delete sharing for the whole staging lifecycle, so
/// no external process can unlink or swap the staging path while this handle is open.
fn create_exclusive_stage_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_SHARE_READ | FILE_SHARE_WRITE only: `SQLite`, read-only verification, and
        // `hard_link` all work with read/write sharing, while rename/delete are rejected.
        options.share_mode(0x0000_0001 | 0x0000_0002);
    }
    options.open(path)
}

/// Opens `path` read-only and computes its full identity fingerprint.
///
/// The handle is returned so callers can keep the verified object pinned while publishing.
pub(super) fn open_and_fingerprint(path: &Path) -> io::Result<(File, StagedIdentity)> {
    let mut file = open_readonly_file(path)?;
    let identity = fingerprint_open_file(&mut file)?;
    Ok((file, identity))
}

fn open_readonly_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Deny concurrent rename/delete while verification and publication hold the handle open.
        options.share_mode(0x0000_0001 | 0x0000_0002);
    }
    options.open(path)
}

fn fingerprint_open_file(file: &mut File) -> io::Result<StagedIdentity> {
    let metadata = file.metadata()?;
    let len = metadata.len();
    let object = ObjectIdentity::from_metadata(&metadata);
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = buffer
            .get(..read)
            .ok_or_else(|| io::Error::other("backup hash buffer range is invalid"))?;
        hasher.update(chunk);
        let read_u64 = u64::try_from(read).map_err(|err| io::Error::other(err.to_string()))?;
        total = total
            .checked_add(read_u64)
            .ok_or_else(|| io::Error::other("backup length overflow while hashing"))?;
    }
    if total != len {
        return Err(io::Error::other(
            "backup file length changed while fingerprinting",
        ));
    }
    Ok(StagedIdentity {
        len,
        sha256: hasher.finalize().into(),
        object,
    })
}

/// Fails closed unless `stage_file` still resolves to the exact fingerprint taken after verification.
pub(super) fn confirm_staged_identity(
    stage_file: &Path,
    target: &Path,
    expected: &StagedIdentity,
) -> Result<(), StorageError> {
    match open_and_fingerprint(stage_file) {
        Ok((_held, actual)) if actual == *expected => Ok(()),
        Ok(_) => Err(identity_error(
            target,
            "staged backup identity changed before publication",
        )),
        Err(err) => Err(identity_error(
            target,
            format!("staged backup identity could not be confirmed before publication: {err}"),
        )),
    }
}

/// Confirms identity and publishes the verified staging file with a non-overwriting hard link.
///
/// `AlreadyExists` maps to [`StorageError::InvalidBackupTarget`] so a concurrently published or
/// externally placed target is never replaced. Any failure leaves cleanup to [`StagingGuard`].
pub(super) fn publish_verified_backup(
    stage_file: &Path,
    target: &Path,
    identity: &StagedIdentity,
    cancelled: &AtomicBool,
) -> Result<(), StorageError> {
    if cancelled.load(Ordering::Acquire) {
        return Err(cancelled_error());
    }
    confirm_staged_identity(stage_file, target, identity)?;
    if cancelled.load(Ordering::Acquire) {
        return Err(cancelled_error());
    }
    match std::fs::hard_link(stage_file, target) {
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

pub(super) fn cancelled_error() -> StorageError {
    StorageError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "backup cancelled before publication",
    ))
}

fn identity_error(target: &Path, detail: impl Into<String>) -> StorageError {
    StorageError::BackupIntegrity {
        path: target.to_path_buf(),
        detail: detail.into(),
    }
}

/// The staging file this call exclusively created, together with the handle pinning it.
struct CreatedStage {
    handle: File,
    object: ObjectIdentity,
}

/// Ownership guard for one call's private staging directory.
///
/// Cleanup only unlinks the staging file after this call exclusively created it (`create_new`)
/// and its current on-disk identity still proves ownership. Unbound pre-existing files are never
/// deleted, and the staging directory is only removed when it is empty and still the directory
/// created for this call.
pub(super) struct StagingGuard {
    stage_dir: PathBuf,
    stage_file: PathBuf,
    dir_identity: Option<ObjectIdentity>,
    created: Option<CreatedStage>,
    file_identity: Option<StagedIdentity>,
    cleaned: bool,
}

impl StagingGuard {
    pub(super) fn begin(stage_dir: &Path, stage_file: &Path) -> Self {
        let dir_identity = std::fs::symlink_metadata(stage_dir)
            .ok()
            .filter(std::fs::Metadata::is_dir)
            .map(|meta| ObjectIdentity::from_metadata(&meta));
        Self {
            stage_dir: stage_dir.to_path_buf(),
            stage_file: stage_file.to_path_buf(),
            dir_identity,
            created: None,
            file_identity: None,
            cleaned: false,
        }
    }

    /// Exclusively creates the empty staging file and freezes its object identity.
    ///
    /// Fails closed with `AlreadyExists` when a foreign file or hard link already occupies the
    /// staging path; in that case the foreign object is left untouched and never marked owned.
    pub(super) fn create_stage_file(&mut self) -> io::Result<()> {
        if self.created.is_some() {
            return Err(io::Error::other(
                "backup staging file was already created for this guard",
            ));
        }
        let handle = create_exclusive_stage_file(&self.stage_file)?;
        let object = ObjectIdentity::from_metadata(&handle.metadata()?);
        self.created = Some(CreatedStage { handle, object });
        Ok(())
    }

    /// Fingerprints the created file through the held handle and binds the expected identity.
    ///
    /// On Unix the staging path must still resolve to the created `(dev, ino)`; on Windows the
    /// no-delete-share handle held here makes rename/replacement fail inside the kernel.
    pub(super) fn fingerprint_created(&mut self) -> io::Result<StagedIdentity> {
        let (identity, created_object) = {
            let created = self.created.as_mut().ok_or_else(|| {
                io::Error::other("backup staging file was not exclusively created")
            })?;
            let identity = fingerprint_open_file(&mut created.handle)?;
            (identity, created.object)
        };
        if identity.object != created_object {
            return Err(io::Error::other(
                "backup staging file object changed while fingerprinting",
            ));
        }
        #[cfg(unix)]
        {
            let path_matches = std::fs::symlink_metadata(&self.stage_file).is_ok_and(|meta| {
                meta.is_file() && ObjectIdentity::from_metadata(&meta) == created_object
            });
            if !path_matches {
                return Err(io::Error::other(
                    "backup staging path no longer refers to the exclusively created file",
                ));
            }
        }
        self.file_identity = Some(identity.clone());
        Ok(identity)
    }

    pub(super) fn fail(&mut self, failure: &mut StorageError) {
        if !self.cleanup()
            && let StorageError::BackupIntegrity { detail, .. } = failure
        {
            detail.push_str("; failed to remove unverified backup artifact");
        }
    }

    fn cleanup(&mut self) -> bool {
        if self.cleaned {
            return true;
        }
        self.cleaned = true;
        let mut fully_cleaned = true;
        let owned_file = self.confirm_cleanup_ownership();
        if owned_file && let Err(err) = remove_file_if_exists(&self.stage_file) {
            fully_cleaned = false;
            aster_forge_logging::warn!(
                backup_path = %self.stage_file.display(),
                error = %err,
                "failed to delete backup staging file"
            );
        }
        if self.directory_is_owned()
            && let Err(err) = std::fs::remove_dir(&self.stage_dir)
        {
            let ignorable = matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            );
            if !ignorable {
                fully_cleaned = false;
                aster_forge_logging::warn!(
                    stage_dir = %self.stage_dir.display(),
                    error = %err,
                    "failed to remove backup staging directory"
                );
            }
        }
        fully_cleaned
    }

    /// Proves the staging path still belongs to the object this call exclusively created, then
    /// releases the pinning handle so the unlink can proceed.
    fn confirm_cleanup_ownership(&mut self) -> bool {
        #[cfg(unix)]
        {
            let Some(created_object) = self.created.as_ref().map(|created| created.object) else {
                return false;
            };
            let path_matches = std::fs::symlink_metadata(&self.stage_file).is_ok_and(|meta| {
                meta.is_file() && ObjectIdentity::from_metadata(&meta) == created_object
            });
            self.created = None;
            path_matches
        }
        #[cfg(not(unix))]
        {
            if self.created.is_none() {
                return false;
            }
            // Bind the content fingerprint from the still-pinned handle before releasing it, then
            // re-open the path and require length + SHA-256 to match before unlinking.
            if self.file_identity.is_none() {
                let Some(created) = self.created.as_mut() else {
                    return false;
                };
                match fingerprint_open_file(&mut created.handle) {
                    Ok(identity) => self.file_identity = Some(identity),
                    Err(err) => {
                        aster_forge_logging::warn!(
                            backup_path = %self.stage_file.display(),
                            error = %err,
                            "failed to fingerprint backup staging file before cleanup"
                        );
                        return false;
                    }
                }
            }
            self.created = None;
            let Some(expected) = self.file_identity.as_ref() else {
                return false;
            };
            staged_file_matches(&self.stage_file, expected)
        }
    }

    fn directory_is_owned(&self) -> bool {
        let Some(expected) = self.dir_identity else {
            return false;
        };
        std::fs::symlink_metadata(&self.stage_dir)
            .is_ok_and(|meta| meta.is_dir() && ObjectIdentity::from_metadata(&meta) == expected)
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[cfg(not(unix))]
fn staged_file_matches(path: &Path, expected: &StagedIdentity) -> bool {
    open_and_fingerprint(path).is_ok_and(|(_held, actual)| actual == *expected)
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
#[path = "staging_tests.rs"]
mod staging_tests;
