//! Shared `--config` / `SOLEN_CONFIG` resolution and atomic `0600` file writing for the CLI.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::CliError;

/// Default configuration filename resolved relative to the current working directory.
pub(crate) const DEFAULT_CONFIG_FILENAME: &str = "config.toml";

/// Resolves an explicit or environment-provided config path, falling back to `./config.toml`
/// only when that file actually exists.
#[must_use]
pub(crate) fn resolve_config_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        Some(path)
    } else {
        let default = PathBuf::from(DEFAULT_CONFIG_FILENAME);
        default.is_file().then_some(default)
    }
}

/// How [`write_private_atomic`] publishes a prepared temporary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublishMode {
    /// Fail if the destination already exists.
    Exclusive,
    /// Atomically replace an existing destination.
    Replace,
}

/// Returns the default destination path used by `solen init` when no `--config` was supplied.
#[must_use]
pub(crate) fn default_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_FILENAME)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            drop(std::fs::remove_file(path));
        }
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to a sibling temporary file with owner-only (`0600`) permissions, flushes it,
/// and publishes it atomically.
///
/// With [`PublishMode::Exclusive`] an existing destination is never overwritten (returns
/// [`CliError::ConfigExists`]); with [`PublishMode::Replace`] the destination is atomically
/// replaced.
///
/// # Errors
/// Returns [`CliError::Io`] on filesystem failure or [`CliError::ConfigExists`] when
/// [`PublishMode::Exclusive`] finds an existing destination.
pub(crate) fn write_private_atomic(
    path: &Path,
    bytes: &[u8],
    mode: PublishMode,
) -> Result<(), CliError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| CliError::InvalidInput("config path must name a file".to_owned()))?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{sequence}",
        std::process::id()
    ));

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path)?;
    let mut guard = TempFileGuard::new(temp_path);
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    if mode == PublishMode::Replace {
        let source = guard
            .path
            .as_deref()
            .ok_or_else(|| CliError::InvalidInput("temporary path missing".to_owned()))?;
        std::fs::rename(source, path)?;
        drop(guard.disarm());
    } else {
        let source = guard
            .path
            .as_deref()
            .ok_or_else(|| CliError::InvalidInput("temporary path missing".to_owned()))?;
        match std::fs::hard_link(source, path) {
            Ok(()) => {
                if let Some(temp) = guard.disarm() {
                    drop(std::fs::remove_file(temp));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CliError::ConfigExists(path.to_path_buf()));
            }
            Err(error) => return Err(CliError::Io(error)),
        }
    }
    solen_storage::restrict_file_permissions_0600(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PublishMode, resolve_config_path, write_private_atomic};
    use crate::CliError;

    #[test]
    fn atomic_write_creates_without_overwriting_and_replaces_when_allowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("config.toml");
        write_private_atomic(&target, b"first\n", PublishMode::Exclusive).expect("create");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "first\n");
        let refused = write_private_atomic(&target, b"second\n", PublishMode::Exclusive);
        assert!(matches!(refused, Err(CliError::ConfigExists(_))));
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "first\n");
        write_private_atomic(&target, b"second\n", PublishMode::Replace).expect("replace");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "second\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn resolve_config_path_prefers_explicit_and_falls_back_to_default_only_when_present() {
        let explicit = std::path::PathBuf::from("explicit.toml");
        assert_eq!(resolve_config_path(Some(explicit.clone())), Some(explicit));
        let expected = if std::path::Path::new("config.toml").is_file() {
            Some(std::path::PathBuf::from("config.toml"))
        } else {
            None
        };
        assert_eq!(resolve_config_path(None), expected);
    }
}
