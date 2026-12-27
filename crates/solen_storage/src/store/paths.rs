//! Keep the filesystem and `SQLx` on the same literal filename, including across reconnects.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sea_orm::sqlx::sqlite::SqliteConnectOptions;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};
use solen_core::DATABASE_FILENAME;

use super::{StorageError, driver_op_error};
use crate::{INSTANCE_LOCK_FILENAME, MASTER_KEY_FILENAME, restrict_file_permissions_0600};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or lossy SQLite filesystem path",
    )
}

#[cfg(windows)]
fn invalid_component(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    name.ends_with([' ', '.'])
        || name.contains(['<', '>', ':', '"', '|', '?', '*'])
        || name.chars().any(|c| c < ' ')
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                suffix.chars().count() == 1
                    && suffix.contains(['1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³'])
            })
}

pub(crate) fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path
        .to_str()
        .is_none_or(|s| s.trim().is_empty() || s.contains('\0'))
    {
        return Err(invalid());
    }
    #[cfg(windows)]
    for component in path.components() {
        use std::path::{Component, Prefix};
        match component {
            Component::Normal(name) if invalid_component(name.to_str().ok_or_else(invalid)?) => {
                return Err(invalid());
            }
            Component::Prefix(p)
                if matches!(p.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_)) =>
            {
                return Err(invalid());
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir
            | Component::Normal(_) => {}
        }
    }
    let full = std::path::absolute(path)?;
    let raw = full.to_str().ok_or_else(invalid)?;
    #[cfg(windows)]
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return Ok(PathBuf::from(format!(r"\\{unc}")));
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        return Ok(PathBuf::from(local));
    }
    Ok(PathBuf::from(raw))
}

pub(crate) fn url(path: &Path, mode: &str) -> io::Result<String> {
    let path = absolute(path)?;
    let encoded = path
        .to_str()
        .ok_or_else(invalid)?
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    let url = format!("sqlite://{encoded}?mode={mode}");
    let options = url
        .parse::<SqliteConnectOptions>()
        .map_err(|_err| invalid())?;
    if options.get_filename() != path {
        return Err(invalid());
    }
    Ok(url)
}

fn check_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() != 1 {
                    return Err(invalid());
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(invalid()),
    }
}

pub(super) fn layout(path: &Path) -> io::Result<crate::StorageLayout> {
    Ok(crate::StorageLayout::from_config(
        &solen_core::config::StorageConfig {
            data_dir: data_dir(path)?,
        },
    ))
}

pub(crate) fn data_dir(path: &Path) -> io::Result<PathBuf> {
    let dir = absolute(path)?;
    let db = dir.join(DATABASE_FILENAME);
    url(&db, "rw")?;
    // Replay the old URL parser without ever opening its result. Relative URLs used to
    // decode only the configured part, not percent escapes in the working directory.
    for candidate in [path.join(DATABASE_FILENAME), db.clone()] {
        let raw = candidate.to_str().ok_or_else(invalid)?;
        if raw.contains('%')
            && let Ok(old) = format!("sqlite://{raw}?mode=rwc").parse::<SqliteConnectOptions>()
        {
            let other = old.get_filename();
            if other != candidate && other.try_exists()? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "possible misplaced database; manually verify both locations '{}' and '{}' before starting",
                        db.display(),
                        other.display()
                    ),
                ));
            }
        }
    }
    for name in [
        DATABASE_FILENAME,
        INSTANCE_LOCK_FILENAME,
        MASTER_KEY_FILENAME,
        "solen.db-wal",
        "solen.db-shm",
        "solen.db-journal",
    ] {
        check_file(&dir.join(name))?;
    }
    Ok(dir)
}

#[derive(Clone)]
pub(super) struct ActiveFile {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl ActiveFile {
    pub(super) fn check(&self) -> io::Result<()> {
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_file() {
            return Err(invalid());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (meta.dev(), meta.ino()) != self.identity {
                return Err(io::Error::other("active database file was replaced"));
            }
        }
        Ok(())
    }
}

pub(super) fn prepare_database(path: &Path) -> io::Result<(ActiveFile, String)> {
    let writer_url = url(path, "rw")?;
    // Only initialization may create the file. A recycled writer must never recreate a lost DB.
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    match options.write(true).create_new(true).open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            restrict_file_permissions_0600(path)
        }
        Err(err) => Err(err),
    }?;
    Ok((
        ActiveFile {
            path: path.to_owned(),
            #[cfg(unix)]
            identity: {
                use std::os::unix::fs::MetadataExt as _;
                let meta = fs::symlink_metadata(path)?;
                (meta.dev(), meta.ino())
            },
        },
        writer_url,
    ))
}

pub(super) async fn verify(db: &DatabaseConnection, expected: &Path) -> Result<(), StorageError> {
    let row = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT file FROM pragma_database_list WHERE name='main'",
        ))
        .await
        .map_err(driver_op_error)?
        .ok_or_else(invalid)?;
    let actual: String = row.try_get_by_index(0).map_err(driver_op_error)?;
    if fs::canonicalize(actual)? != fs::canonicalize(expected)?
        || !fs::symlink_metadata(expected)?.is_file()
    {
        return Err(io::Error::other("SQLite opened an unexpected database file").into());
    }
    Ok(())
}
