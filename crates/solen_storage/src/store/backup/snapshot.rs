//! Logical source/backup snapshot digests and monotonic floors bound to one `VACUUM INTO` run.
//!
//! `VACUUM INTO` writes an opaque file whose header fields and `meta` row can be identical across
//! backups with different business data, so verification binds the artifact to the logical content
//! of the source database before and after the copy instead of trusting the staging path alone.

use std::io;

use sea_orm::sqlx::{AssertSqlSafe, Row as _, SqliteConnection};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};
use sha2::{Digest as _, Sha256};

use crate::store::StorageError;

const SCHEMA_DIGEST_DOMAIN: &[u8] = b"solen-backup-schema-ddl-v1";
const LOGICAL_DIGEST_DOMAIN: &[u8] = b"solen-backup-logical-rows-v1";
const META_DIGEST_DOMAIN: &[u8] = b"solen-backup-meta-v1";
const FTS5_SHADOW_SUFFIXES: &[&str] =
    &["_data", "_idx", "_content", "_docsize", "_config", "_stat"];

/// Header and content identity of a Solen database, compared between source and backup artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DatabaseSignature {
    pub(super) application_id: i64,
    pub(super) user_version: i64,
    pub(super) schema_ddl_digest: [u8; 32],
    pub(super) meta_digest: [u8; 32],
    pub(super) logical_digest: [u8; 32],
}

/// Monotonic lower bound of committed business records that any valid backup must preserve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SnapshotFloor {
    pub(super) token_budget_attempts_max_rowid: i64,
    pub(super) conversations_max_rowid: i64,
    pub(super) messages_max_rowid: i64,
    /// Sorted `(attempt_id, quote(actual_tokens))` pairs for all settled budget attempts.
    pub(super) settled_attempts: Vec<(String, String)>,
}

/// Complete logical snapshot read from the live source or a read-only backup artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DatabaseSnapshot {
    pub(super) signature: DatabaseSignature,
    pub(super) floor: SnapshotFloor,
}

enum SnapshotConn<'a> {
    Source(&'a DatabaseConnection),
    Backup(&'a mut SqliteConnection),
}

impl SnapshotConn<'_> {
    async fn query_i64(&mut self, sql: &str) -> Result<i64, String> {
        match self {
            Self::Source(connection) => {
                let row = connection
                    .query_one_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        sql.to_owned(),
                    ))
                    .await
                    .map_err(|err| format!("snapshot query failed: {err}"))?
                    .ok_or_else(|| "snapshot scalar query returned no row".to_owned())?;
                row.try_get_by_index::<i64>(0)
                    .map_err(|err| format!("snapshot scalar value unreadable: {err}"))
            }
            Self::Backup(connection) => {
                let row = sea_orm::sqlx::query(AssertSqlSafe(sql))
                    .fetch_one(&mut **connection)
                    .await
                    .map_err(|err| format!("snapshot query failed: {err}"))?;
                row.try_get::<i64, _>(0)
                    .map_err(|err| format!("snapshot scalar value unreadable: {err}"))
            }
        }
    }

    async fn query_text_rows(
        &mut self,
        sql: &str,
        width: usize,
    ) -> Result<Vec<Vec<String>>, String> {
        match self {
            Self::Source(connection) => {
                let rows = connection
                    .query_all_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        sql.to_owned(),
                    ))
                    .await
                    .map_err(|err| format!("snapshot query failed: {err}"))?;
                let mut collected = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut cells = Vec::with_capacity(width);
                    for index in 0..width {
                        cells.push(
                            row.try_get_by_index::<String>(index)
                                .map_err(|err| format!("snapshot cell unreadable: {err}"))?,
                        );
                    }
                    collected.push(cells);
                }
                Ok(collected)
            }
            Self::Backup(connection) => {
                let rows = sea_orm::sqlx::query(AssertSqlSafe(sql))
                    .fetch_all(&mut **connection)
                    .await
                    .map_err(|err| format!("snapshot query failed: {err}"))?;
                let mut collected = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut cells = Vec::with_capacity(width);
                    for index in 0..width {
                        cells.push(
                            row.try_get::<String, _>(index)
                                .map_err(|err| format!("snapshot cell unreadable: {err}"))?,
                        );
                    }
                    collected.push(cells);
                }
                Ok(collected)
            }
        }
    }
}

/// Reads the complete logical snapshot through the live writer connection.
pub(super) async fn read_source_snapshot(
    connection: &DatabaseConnection,
) -> Result<DatabaseSnapshot, StorageError> {
    let mut snapshot_connection = SnapshotConn::Source(connection);
    read_snapshot(&mut snapshot_connection)
        .await
        .map_err(|detail| {
            StorageError::Io(io::Error::other(format!(
                "source snapshot failed: {detail}"
            )))
        })
}

/// Reads the complete logical snapshot through an immutable read-only backup connection.
pub(super) async fn read_backup_snapshot(
    connection: &mut SqliteConnection,
) -> Result<DatabaseSnapshot, String> {
    let mut snapshot_connection = SnapshotConn::Backup(connection);
    read_snapshot(&mut snapshot_connection).await
}

async fn read_snapshot(connection: &mut SnapshotConn<'_>) -> Result<DatabaseSnapshot, String> {
    let application_id = connection.query_i64("PRAGMA application_id").await?;
    let user_version = connection.query_i64("PRAGMA user_version").await?;

    let meta_rows = connection
        .query_text_rows("SELECT key, value FROM meta ORDER BY key", 2)
        .await?;
    let mut meta_entries = Vec::with_capacity(meta_rows.len());
    for row in meta_rows {
        meta_entries.push((cell(&row, 0)?.to_owned(), cell(&row, 1)?.to_owned()));
    }
    let meta_digest = digest_meta_entries(&meta_entries)?;

    let master_rows = connection
        .query_text_rows(
            "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master \
             WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
            4,
        )
        .await?;
    let mut schema_hasher = Sha256::new();
    schema_hasher.update(SCHEMA_DIGEST_DOMAIN);
    let mut tables = Vec::new();
    let mut virtual_tables = Vec::new();
    for row in &master_rows {
        let kind = cell(row, 0)?;
        let name = cell(row, 1)?;
        let table_name = cell(row, 2)?;
        let ddl = cell(row, 3)?;
        hash_field(&mut schema_hasher, kind.as_bytes())?;
        hash_field(&mut schema_hasher, name.as_bytes())?;
        hash_field(&mut schema_hasher, table_name.as_bytes())?;
        hash_field(&mut schema_hasher, ddl.as_bytes())?;
        if kind == "table" {
            if is_virtual_table_ddl(ddl) {
                virtual_tables.push(name.to_owned());
            } else {
                tables.push(name.to_owned());
            }
        }
    }
    tables.sort();
    let virtual_prefixes = virtual_tables
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect::<Vec<_>>();
    tables.retain(|table| !is_fts5_shadow_table(table, &virtual_prefixes));

    let logical_digest = digest_logical_tables(connection, &tables).await?;

    let has_budget_table = tables.iter().any(|table| table == "token_budget_attempts");
    let token_budget_attempts_max_rowid =
        max_rowid(connection, &tables, "token_budget_attempts").await?;
    let conversations_max_rowid = max_rowid(connection, &tables, "conversations").await?;
    let messages_max_rowid = max_rowid(connection, &tables, "messages").await?;
    let settled_attempts = if has_budget_table {
        read_settled_attempts(connection).await?
    } else {
        Vec::new()
    };

    Ok(DatabaseSnapshot {
        signature: DatabaseSignature {
            application_id,
            user_version,
            schema_ddl_digest: schema_hasher.finalize().into(),
            meta_digest,
            logical_digest,
        },
        floor: SnapshotFloor {
            token_budget_attempts_max_rowid,
            conversations_max_rowid,
            messages_max_rowid,
            settled_attempts,
        },
    })
}

async fn digest_logical_tables(
    connection: &mut SnapshotConn<'_>,
    tables: &[String],
) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(LOGICAL_DIGEST_DOMAIN);
    for table in tables {
        hash_field(&mut hasher, table.as_bytes())?;
        let columns = table_columns(connection, table).await?;
        let column_count = u64::try_from(columns.len())
            .map_err(|err| format!("snapshot column count overflow: {err}"))?;
        hasher.update(column_count.to_le_bytes());
        for column in &columns {
            hash_field(&mut hasher, column.as_bytes())?;
        }
        if columns.is_empty() {
            continue;
        }
        let select_list = columns
            .iter()
            .map(|column| format!("quote({})", quote_identifier(column)))
            .collect::<Vec<_>>()
            .join(", ");
        let order_list = (1..=columns.len())
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {select_list} FROM {} ORDER BY {order_list}",
            quote_identifier(table)
        );
        let rows = connection
            .query_text_rows(&sql, columns.len())
            .await
            .map_err(|err| format!("table '{table}' snapshot failed: {err}"))?;
        for row in rows {
            for value in &row {
                hash_field(&mut hasher, value.as_bytes())?;
            }
        }
    }
    Ok(hasher.finalize().into())
}

async fn table_columns(
    connection: &mut SnapshotConn<'_>,
    table: &str,
) -> Result<Vec<String>, String> {
    let sql = format!(
        "SELECT name FROM pragma_table_info({}) ORDER BY cid",
        quote_literal(table)
    );
    let rows = connection.query_text_rows(&sql, 1).await?;
    let mut columns = Vec::with_capacity(rows.len());
    for row in rows {
        columns.push(cell(&row, 0)?.to_owned());
    }
    Ok(columns)
}

async fn max_rowid(
    connection: &mut SnapshotConn<'_>,
    tables: &[String],
    table: &str,
) -> Result<i64, String> {
    if !tables.iter().any(|name| name == table) {
        return Ok(0);
    }
    let sql = format!(
        "SELECT COALESCE(MAX(rowid), 0) FROM {}",
        quote_identifier(table)
    );
    connection.query_i64(&sql).await
}

async fn read_settled_attempts(
    connection: &mut SnapshotConn<'_>,
) -> Result<Vec<(String, String)>, String> {
    let rows = connection
        .query_text_rows(
            "SELECT attempt_id, quote(actual_tokens) FROM token_budget_attempts \
             WHERE status = 'settled' ORDER BY attempt_id, actual_tokens",
            2,
        )
        .await?;
    let mut settled = Vec::with_capacity(rows.len());
    for row in rows {
        settled.push((cell(&row, 0)?.to_owned(), cell(&row, 1)?.to_owned()));
    }
    settled.sort();
    Ok(settled)
}

fn cell(row: &[String], index: usize) -> Result<&str, String> {
    row.get(index)
        .map(String::as_str)
        .ok_or_else(|| "snapshot row is missing an expected column".to_owned())
}

fn is_virtual_table_ddl(ddl: &str) -> bool {
    ddl.trim_start()
        .to_ascii_uppercase()
        .starts_with("CREATE VIRTUAL TABLE")
}

fn is_fts5_shadow_table(table: &str, virtual_prefixes: &[String]) -> bool {
    let lower = table.to_ascii_lowercase();
    virtual_prefixes.iter().any(|prefix| {
        lower
            .strip_prefix(prefix.as_str())
            .is_some_and(|suffix| FTS5_SHADOW_SUFFIXES.contains(&suffix))
    })
}

fn quote_identifier(name: &str) -> String {
    let mut quoted = String::new();
    quoted.push('"');
    for ch in name.chars() {
        if ch == '"' {
            quoted.push('"');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    quoted
}

fn quote_literal(value: &str) -> String {
    let mut quoted = String::new();
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push('\'');
        }
        quoted.push(ch);
    }
    quoted.push('\'');
    quoted
}

fn hash_field(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), String> {
    let len = u64::try_from(bytes.len())
        .map_err(|err| format!("snapshot field length overflow: {err}"))?;
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
    Ok(())
}

fn digest_meta_entries(entries: &[(String, String)]) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(META_DIGEST_DOMAIN);
    for (key, value) in entries {
        hash_field(&mut hasher, key.as_bytes())?;
        hash_field(&mut hasher, value.as_bytes())?;
    }
    Ok(hasher.finalize().into())
}

/// Rejects a backup whose identity or logical content differs from an expected signature.
#[cfg(test)]
pub(super) fn validate_backup_signature(
    expected: &DatabaseSignature,
    actual: &DatabaseSignature,
) -> Result<(), String> {
    if actual != expected {
        return Err("backup database identity does not match the source database".to_owned());
    }
    Ok(())
}

/// Verifies a backup snapshot against the source snapshots taken before and after `VACUUM INTO`.
///
/// A quiescent source (`pre == post` logically) requires exact logical equality, so any stale
/// artifact with the same length and `meta` row is rejected. When the source changed during
/// `VACUUM INTO`, the backup must stay within the pre/post floor bounds instead of being falsely
/// rejected for missing concurrent commits.
pub(super) fn validate_backup_snapshot(
    pre: &DatabaseSnapshot,
    post: &DatabaseSnapshot,
    backup: &DatabaseSnapshot,
) -> Result<(), String> {
    if pre.signature.application_id != backup.signature.application_id
        || pre.signature.application_id != post.signature.application_id
        || pre.signature.user_version != backup.signature.user_version
        || pre.signature.user_version != post.signature.user_version
    {
        return Err("backup database identity does not match the source database".to_owned());
    }
    let quiescent_source = pre.signature.logical_digest == post.signature.logical_digest;
    if quiescent_source {
        if backup.signature != pre.signature {
            return Err("backup content does not match the quiescent source snapshot".to_owned());
        }
        return Ok(());
    }
    let schema_matches = backup.signature.schema_ddl_digest == pre.signature.schema_ddl_digest
        || backup.signature.schema_ddl_digest == post.signature.schema_ddl_digest;
    if !schema_matches {
        return Err("backup schema does not match the source schema".to_owned());
    }
    for (label, pre_value, post_value, backup_value) in [
        (
            "token_budget_attempts",
            pre.floor.token_budget_attempts_max_rowid,
            post.floor.token_budget_attempts_max_rowid,
            backup.floor.token_budget_attempts_max_rowid,
        ),
        (
            "conversations",
            pre.floor.conversations_max_rowid,
            post.floor.conversations_max_rowid,
            backup.floor.conversations_max_rowid,
        ),
        (
            "messages",
            pre.floor.messages_max_rowid,
            post.floor.messages_max_rowid,
            backup.floor.messages_max_rowid,
        ),
    ] {
        if backup_value < pre_value {
            return Err(format!(
                "backup {label} snapshot is behind the source pre-snapshot floor"
            ));
        }
        if backup_value > post_value {
            return Err(format!(
                "backup {label} snapshot is ahead of the source post-snapshot"
            ));
        }
    }
    for settled in &pre.floor.settled_attempts {
        if backup
            .floor
            .settled_attempts
            .binary_search(settled)
            .is_err()
        {
            return Err(
                "backup is missing a settled token budget attempt committed before backup"
                    .to_owned(),
            );
        }
    }
    Ok(())
}
