//! Shared `--config` / `SOLEN_CONFIG` resolution and atomic `0600` file writing for the CLI.

use std::ffi::OsStr;
#[cfg(windows)]
use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use solen_core::DATABASE_FILENAME;
use solen_storage::{INSTANCE_LOCK_FILENAME, MASTER_KEY_FILENAME};

use crate::CliError;

/// Default configuration filename resolved relative to the current working directory.
pub(crate) const DEFAULT_CONFIG_FILENAME: &str = "config.toml";

/// Rejects a config target that resolves to `data_dir` itself or to any reserved storage entry
/// (`master.key`, `solen.db*`, `solen.lock`) directly or through relative/symlink/Windows aliases.
///
/// # Errors
/// Returns [`CliError::ConfigPathReserved`] on conflict, [`CliError::ConfigPathAlias`] when a
/// non-verbatim Windows config component ends with a dot or space, or [`CliError::Io`] when path
/// normalization fails (for example an unreadable ancestor).
pub(crate) fn ensure_config_path_not_reserved(
    config_path: &Path,
    data_dir: &Path,
) -> Result<(), CliError> {
    let config_abs = absolute_path(config_path)?;
    let data_abs = absolute_path(data_dir)?;
    // Win32 strips trailing dots/spaces from non-verbatim components before the filesystem sees
    // them, so normalize both sides before comparing reserved names.
    let config_norm = normalize_windows_aliases(&config_abs);
    let data_norm = normalize_windows_aliases(&data_abs);
    // Lexical pass first: catches missing paths and `<reserved file>/child` before touching the OS.
    let config_lex = finalize_platform_path(&lexical_clean(&config_norm));
    let data_lex = finalize_platform_path(&lexical_clean(&data_norm));
    if let Some(reserved) = storage_path_conflict(&config_lex, &data_lex) {
        return Err(reserved_error(config_path, reserved, data_dir));
    }
    // Canonical pass: resolves symlinks, junctions, short names and case aliases on existing parts.
    let config_canon = finalize_platform_path(&canonicalize_for_compare(&config_norm)?);
    let data_canon = finalize_platform_path(&canonicalize_for_compare(&data_norm)?);
    if let Some(reserved) = storage_path_conflict(&config_canon, &data_canon) {
        return Err(reserved_error(config_path, reserved, data_dir));
    }
    if let Some(component) = ambiguous_windows_alias_component(&config_abs) {
        return Err(CliError::ConfigPathAlias {
            config: config_path.to_path_buf(),
            component,
        });
    }
    Ok(())
}

fn reserved_error(config_path: &Path, reserved: PathBuf, data_dir: &Path) -> CliError {
    CliError::ConfigPathReserved {
        config: config_path.to_path_buf(),
        reserved,
        data_dir: data_dir.to_path_buf(),
    }
}

#[cfg(not(windows))]
fn normalize_windows_aliases(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
fn normalize_windows_aliases(path: &Path) -> PathBuf {
    if has_verbatim_prefix(path) {
        return path.to_path_buf();
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                let trimmed = trim_windows_trailing_dot_space(name);
                if trimmed.is_empty() {
                    normalized.push(name);
                } else {
                    normalized.push(trimmed);
                }
            }
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir | Component::CurDir | Component::ParentDir => {
                normalized.push(component.as_os_str());
            }
        }
    }
    normalized
}

#[cfg(windows)]
fn trim_windows_trailing_dot_space(name: &OsStr) -> OsString {
    let Some(text) = name.to_str() else {
        return name.to_os_string();
    };
    OsString::from(text.trim_end_matches(['.', ' ']))
}

#[cfg(windows)]
fn has_verbatim_prefix(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(
                prefix.kind(),
                std::path::Prefix::Verbatim(_)
                    | std::path::Prefix::VerbatimUNC(_, _)
                    | std::path::Prefix::VerbatimDisk(_)
                    | std::path::Prefix::DeviceNS(_)
            )
    )
}

#[cfg(not(windows))]
fn ambiguous_windows_alias_component(_path: &Path) -> Option<String> {
    None
}

#[cfg(windows)]
fn ambiguous_windows_alias_component(path: &Path) -> Option<String> {
    if has_verbatim_prefix(path) {
        return None;
    }
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let Some(text) = name.to_str() else {
            continue;
        };
        if text.trim_end_matches(['.', ' ']) != text {
            return Some(text.to_owned());
        }
    }
    None
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::RootDir => cleaned.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = cleaned.pop();
            }
            Component::Normal(part) => cleaned.push(part),
        }
    }
    cleaned
}

/// Canonicalizes the longest existing ancestor and appends any remaining components lexically.
fn canonicalize_for_compare(absolute: &Path) -> io::Result<PathBuf> {
    let mut probe = absolute.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        let resolved = match std::fs::canonicalize(&probe) {
            Ok(canonical) => Some(canonical),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let last = probe.components().next_back();
                let stepped = match last {
                    Some(Component::Normal(name)) => {
                        suffix.push(name.to_os_string());
                        probe.pop()
                    }
                    Some(Component::ParentDir) => {
                        suffix.push(std::ffi::OsString::from(".."));
                        probe.pop()
                    }
                    Some(Component::CurDir) => probe.pop(),
                    Some(Component::RootDir | Component::Prefix(_)) | None => false,
                };
                if stepped { None } else { Some(probe.clone()) }
            }
            Err(error) => return Err(error),
        };
        let Some(mut resolved) = resolved else {
            continue;
        };
        for part in suffix.iter().rev() {
            if part == ".." {
                let _ = resolved.pop();
            } else {
                resolved.push(part);
            }
        }
        return Ok(resolved);
    }
}

fn storage_path_conflict(config: &Path, data_dir: &Path) -> Option<PathBuf> {
    if config == data_dir {
        return Some(data_dir.to_path_buf());
    }
    let relative = config.strip_prefix(data_dir).ok()?;
    for component in relative.components() {
        if let Component::Normal(name) = component
            && is_reserved_storage_name(name)
        {
            return Some(data_dir.join(name));
        }
    }
    None
}

fn is_reserved_storage_name(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    #[cfg(windows)]
    let name = name.to_ascii_lowercase();
    #[cfg(windows)]
    let name = name.as_str();
    name == MASTER_KEY_FILENAME
        || name == INSTANCE_LOCK_FILENAME
        || name.starts_with(DATABASE_FILENAME)
}

#[cfg(not(windows))]
fn finalize_platform_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
fn finalize_platform_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        text
    };
    PathBuf::from(stripped.to_lowercase())
}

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
