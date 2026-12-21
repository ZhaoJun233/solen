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

/// How [`PreparedConfigWrite::publish`] publishes a prepared temporary file.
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

/// Prepares `bytes` in a private (`0600`) sibling temporary file, flushed to disk, without
/// touching `target` until [`PreparedConfigWrite::publish`] is called.
///
/// # Errors
/// Returns [`CliError::Io`] on filesystem failure or [`CliError::InvalidInput`] when `path`
/// does not name a file.
pub(crate) fn prepare_private_atomic(
    path: &Path,
    bytes: &[u8],
) -> Result<PreparedConfigWrite, CliError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| CliError::InvalidInput("config path must name a file".to_owned()))?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_private_dirs(parent)?;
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
    let mut guard = TempFileGuard::new(temp_path.clone());
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    drop(guard.disarm());
    Ok(PreparedConfigWrite {
        temp_path: Some(temp_path),
        target: path.to_path_buf(),
    })
}

fn create_private_dirs(dir: &Path) -> Result<(), CliError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

/// Staged private config file whose target is untouched until published.
pub(crate) struct PreparedConfigWrite {
    temp_path: Option<PathBuf>,
    target: PathBuf,
}

impl PreparedConfigWrite {
    /// Publishes the staged temporary file at its target using `mode`.
    ///
    /// # Errors
    /// Returns [`CliError::Io`] on filesystem failure or [`CliError::ConfigExists`] when
    /// [`PublishMode::Exclusive`] finds an existing destination.
    pub(crate) fn publish(mut self, mode: PublishMode) -> Result<(), CliError> {
        let Some(source) = self.temp_path.clone() else {
            return Err(CliError::InvalidInput(
                "prepared config temporary path is missing".to_owned(),
            ));
        };
        match mode {
            PublishMode::Replace => {
                std::fs::rename(&source, &self.target)?;
                self.temp_path = None;
            }
            PublishMode::Exclusive => match std::fs::hard_link(&source, &self.target) {
                Ok(()) => {
                    std::fs::remove_file(&source)?;
                    self.temp_path = None;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(CliError::ConfigExists(self.target.clone()));
                }
                Err(error) => return Err(CliError::Io(error)),
            },
        }
        solen_storage::restrict_file_permissions_0600(&self.target)?;
        Ok(())
    }

    /// Removes the staged temporary file without touching the target.
    ///
    /// # Errors
    /// Returns [`CliError::Io`] if the temporary file cannot be removed.
    pub(crate) fn abort(mut self) -> Result<(), CliError> {
        match self.temp_path.take() {
            Some(temp) => std::fs::remove_file(temp).map_err(CliError::Io),
            None => Ok(()),
        }
    }
}

impl Drop for PreparedConfigWrite {
    fn drop(&mut self) {
        if let Some(temp) = self.temp_path.take() {
            // Fallback cleanup after an error was already reported; explicit callers use `abort`.
            drop(std::fs::remove_file(temp));
        }
    }
}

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
#[cfg(test)]
pub(crate) fn write_private_atomic(
    path: &Path,
    bytes: &[u8],
    mode: PublishMode,
) -> Result<(), CliError> {
    prepare_private_atomic(path, bytes)?.publish(mode)
}

#[cfg(test)]
mod tests {
    use super::{PublishMode, resolve_config_path, write_private_atomic};
    use crate::CliError;

    #[test]
    fn atomic_write_creates_without_overwriting_and_replaces_when_allowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("nested/conf/config.toml");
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
            let mode = |path: &std::path::Path| {
                std::fs::metadata(path)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777
            };
            assert_eq!(mode(&target), 0o600);
            assert_eq!(mode(&target.parent().expect("parent")), 0o700);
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
