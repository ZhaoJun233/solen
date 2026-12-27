use super::{Error, LegacyMigrationSpec, MigrationReport, Result};
use sea_orm::{ConnectOptions, DatabaseConnection, SqlxSqliteConnector};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;

pub(super) struct Snapshot {
    tmp: Option<TempDir>,
    source: PathBuf,
    sidecars: [bool; 3],
    before: String,
    copied: String,
}

pub(super) fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Error::OutputDirAlreadyExists),
        Err(e) => Err(e.into()),
    }
}
fn sidecars(source: &Path) -> Result<[bool; 3]> {
    let mut present = [false; 3];
    for (flag, suffix) in present.iter_mut().zip(["-wal", "-journal", "-shm"]) {
        let mut path = source.as_os_str().to_owned();
        path.push(suffix);
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) if suffix == "-shm" => return Err(Error::SourceHasActiveShm),
            Ok(m) if !m.is_file() || m.len() != 0 => {
                return Err(if suffix == "-wal" {
                    Error::SourceHasActiveWal
                } else {
                    Error::SourceHasActiveJournal
                });
            }
            Ok(_) => *flag = true,
        }
    }
    Ok(present)
}

fn digest(path: &Path, mut dest: impl Write) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let data = buf.get(..n).ok_or(Error::File)?;
        hash.update(data);
        dest.write_all(data)?;
    }
    dest.flush()?;
    Ok(hex::encode(hash.finalize()))
}

pub(super) fn private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

pub(super) fn private_dir(parent: &Path, prefix: &str) -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix).rand_bytes(32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir_in(parent)?)
}

pub(super) fn validate_paths(spec: &LegacyMigrationSpec) -> Result<PathBuf> {
    absent(&spec.output_dir)?;
    crate::preflight_legacy_migration(spec).map_err(|_err| Error::InvalidPath)?;
    let source = fs::canonicalize(&spec.source_db)?;
    let root = source.parent().ok_or(Error::InvalidPath)?;
    if std::path::absolute(&spec.output_dir)?
        .to_str()
        .is_none_or(|s| s.contains(['?', '#', '%']))
    {
        return Err(Error::InvalidPath);
    }
    let output = crate::resolve_path_without_creating(&spec.output_dir)?;
    if output.starts_with(root)
        || source.starts_with(&output)
        || spec
            .output_dir
            .components()
            .any(|c| c == Component::ParentDir)
        || !fs::symlink_metadata(&spec.source_db)?.is_file()
    {
        return Err(Error::InvalidPath);
    }
    Ok(source)
}

impl Snapshot {
    pub(super) fn capture(spec: &LegacyMigrationSpec) -> Result<Self> {
        let source = validate_paths(spec)?;
        let sidecars = sidecars(&source)?;
        let before = digest(&source, io::sink())?;
        let parent = std::env::temp_dir();
        let canonical = fs::canonicalize(&parent)?;
        if canonical.starts_with(source.parent().ok_or(Error::InvalidPath)?) {
            return Err(Error::InvalidPath);
        }
        let tmp = private_dir(&parent, ".solen-snapshot-")?;
        let path = tmp.path().join("source-snapshot.db");
        let copied = digest(&source, private_file(&path)?)?;
        let snapshot = Self {
            tmp: Some(tmp),
            source,
            sidecars,
            before,
            copied,
        };
        snapshot.recheck()?;
        if digest(&path, io::sink())? != snapshot.copied {
            return Err(Error::SourceModifiedDuringMigration);
        }
        Ok(snapshot)
    }
    fn recheck(&self) -> Result<String> {
        let after = digest(&self.source, io::sink())
            .map_err(|_err| Error::SourceModifiedDuringMigration)?;
        if self.before != after
            || self.copied != after
            || sidecars(&self.source).map_err(|_err| Error::SourceModifiedDuringMigration)?
                != self.sidecars
        {
            return Err(Error::SourceModifiedDuringMigration);
        }
        Ok(after)
    }
    pub(super) fn verify(self, report: &mut MigrationReport) -> Result<()> {
        report.source_sha256_after = self.recheck()?;

        report.source_sha256_before = self.before;
        report.snapshot_sha256 = self.copied;
        report.source_unchanged = true;
        Ok(())
    }
    pub(super) async fn cleanup(&mut self) -> Result<()> {
        let tmp = self.tmp.take().ok_or(Error::SnapshotCleanupFailed)?;
        // Failed SQLx connects can release the SQLite handle on a worker after
        // the future returns. Keep RAII ownership while waiting for Windows.
        for delay in [5, 10, 20, 40, 80, 160, 320] {
            match fs::remove_dir_all(tmp.path()) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(_err) => tokio::time::sleep(std::time::Duration::from_millis(delay)).await,
            }
        }
        tmp.close().map_err(|_err| Error::SnapshotCleanupFailed)
    }
    pub(super) async fn open(&self) -> Result<DatabaseConnection> {
        let path = self
            .tmp
            .as_ref()
            .ok_or(Error::InvalidPath)?
            .path()
            .join("source-snapshot.db");
        let file = path
            .to_str()
            .filter(|p| !p.contains(['?', '%', '#']))
            .ok_or(Error::InvalidPath)?;
        let mut opts = ConnectOptions::new(format!("sqlite://{file}?mode=ro"));
        opts.sqlx_logging(false)
            .max_connections(1)
            .min_connections(1)
            .map_sqlx_sqlite_pool_opts(|pool| {
                pool.after_connect(|conn, _| {
                    Box::pin(async move {
                        use sea_orm::sqlx::Executor;
                        conn.execute("PRAGMA query_only=ON").await?;
                        conn.execute("PRAGMA trusted_schema=OFF").await?;
                        conn.execute("PRAGMA temp_store=MEMORY").await?;
                        Ok(())
                    })
                })
            });
        Ok(SqlxSqliteConnector::connect(opts).await?)
    }
}
