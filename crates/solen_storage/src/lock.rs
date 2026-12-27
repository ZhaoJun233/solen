//! Exclusive single-instance filesystem lock (`aster-fs`) and POSIX `0600` permission hardening.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use aster_fs::{FileExt, TryLockError};
use thiserror::Error;

/// Canonical single-instance lock filename under `<data_dir>`.
pub const INSTANCE_LOCK_FILENAME: &str = "solen.lock";

/// Errors raised when acquiring the single-instance lock or hardening sensitive file permissions.
#[derive(Debug, Error)]
pub enum LockError {
    /// Another active Solen instance already holds the exclusive lock (Fail-Closed).
    #[error("solen data directory is already locked by another running instance: '{path}'")]
    AlreadyLocked {
        /// Contended lock file path.
        path: PathBuf,
    },
    /// Underlying filesystem error creating or locking the lock file.
    #[error("failed to acquire instance lock '{path}': {source}")]
    Io {
        /// Lock file path.
        path: PathBuf,
        /// Underlying OS IO error.
        #[source]
        source: io::Error,
    },
}

/// Exclusive single-instance lock guard backed by `aster-fs` advisory/OS file locks.
///
/// Dropping this guard releases the lock cleanly.
#[derive(Debug)]
pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

impl InstanceLock {
    /// Ensures `data_dir` exists and acquires an exclusive non-blocking lock on `<data_dir>/solen.lock`.
    ///
    /// # Errors
    /// Returns [`LockError::AlreadyLocked`] if another process holds the lock, or [`LockError::Io`] on IO failure.
    pub fn acquire(data_dir: &Path) -> Result<Self, LockError> {
        let data_dir = crate::store::paths::data_dir(data_dir).map_err(|source| LockError::Io {
            path: data_dir.to_owned(),
            source,
        })?;
        let path = data_dir.join(INSTANCE_LOCK_FILENAME);
        std::fs::create_dir_all(&data_dir).map_err(|source| LockError::Io {
            path: data_dir.clone(),
            source,
        })?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| LockError::Io {
                path: path.clone(),
                source,
            })?;

        match FileExt::try_lock(&file) {
            Ok(()) => {
                restrict_file_permissions_0600(&path).map_err(|source| LockError::Io {
                    path: path.clone(),
                    source,
                })?;
                Ok(Self { file, path })
            }
            Err(TryLockError::WouldBlock) => Err(LockError::AlreadyLocked { path }),
            Err(TryLockError::Error(source)) => Err(LockError::Io { path, source }),
        }
    }

    /// Returns the locked file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if let Err(err) = FileExt::unlock(&self.file) {
            aster_forge_logging::warn!(
                lock_path = %self.path.display(),
                error = %err,
                "failed to unlock solen instance lock on drop"
            );
        }
    }
}

/// Restricts sensitive runtime files (`solen.db`, `master.key`, backups) to owner read/write (`0600`) on Unix.
///
/// On non-Unix platforms (for example Windows), OS ACLs govern user profile directories so this is a no-op.
///
/// # Errors
/// Returns an [`io::Error`] on Unix when updating file mode fails.
#[cfg(unix)]
pub fn restrict_file_permissions_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// Checks file existence on non-Unix platforms.
///
/// # Errors
/// Returns an error if the file is missing or inaccessible.
#[cfg(not(unix))]
pub fn restrict_file_permissions_0600(path: &Path) -> io::Result<()> {
    std::fs::metadata(path).map(|_| ())
}
