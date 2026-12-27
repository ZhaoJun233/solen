use super::{
    Error, Json, MigrationReport, MigrationWarning, Plan, Result, field, json_error, number, text,
};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, QueryResult, Statement};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use solen_core::migration::{
    CORE_TARGET_TABLES, LEGACY_AUX_TABLES, LEGACY_CORE_TABLES, LEGACY_JSON_KEYS,
    OPTIONAL_TARGET_TABLES, RETIRED_META_KEYS, RETIRED_META_PREFIXES, SKIPPED_LEGACY_TABLES,
    SourceTableDisposition, TableMigrationStats, TableStatus,
};
use std::collections::{BTreeMap, BTreeSet};

// A Value map drops identical keys before callers can check identity. Walk the
// original JSON first, using the same ASCII folding as field lookups.
struct Unambiguous;
impl<'de> Deserialize<'de> for Unambiguous {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        decoder.deserialize_any(Self)
    }
}
impl<'de> Visitor<'de> for Unambiguous {
    type Value = Self;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unambiguous JSON metadata")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<Self, M::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key.to_ascii_lowercase()) {
                return Err(de::Error::custom("ambiguous metadata key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> std::result::Result<Self, S::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_unit<E>(self) -> std::result::Result<Self, E> {
        Ok(self)
    }
}
pub(super) fn checked_json(raw: &str, key: &'static str) -> Result<Json> {
    serde_json::from_str::<Unambiguous>(raw).map_err(|_err| json_error(key))?;
    serde_json::from_str(raw).map_err(|_err| json_error(key))
}

pub(super) type Meta = BTreeMap<&'static str, Json>;
pub(super) struct Source<'a> {
    db: &'a DatabaseConnection,
    present: BTreeSet<String>,
}

fn required(table: &str) -> &'static str {
    match table {
        "meta" => "key value",
        "settings" => "json updated_unix",
        "secrets" => "name value",
        "model_providers" => "id priority base_url model_name secret_key_ref protocol is_enabled",
        "conversations" => "id source_key name last_time_unix updated_unix",
        "messages" => {
            "source_key seq role text time_unix sender_name sender_id qq_message_id recalled images archived"
        }
        "members" => "uid name",
        "own_messages" => "message_id text at_unix",
        "own_messages_scoped" => "conversation_key native_message_id text at_unix",
        "member_roles" => "uid group_id role",
        "member_summaries" => "uid scope text override_text updated_unix",
        "episodes" => "scope title summary occurred_unix updated_unix",
        "jargons" => "scope phrase meaning status updated_unix",
        "feishu_webhook_dedup" => "event_key seen_unix",
        _ => "",
    }
}
async fn query(db: &DatabaseConnection, sql: &str) -> Result<Vec<QueryResult>> {
    Ok(db
        .query_all_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await?)
}
async fn first(db: &DatabaseConnection, sql: &str) -> Result<QueryResult> {
    query(db, sql)
        .await?
        .into_iter()
        .next()
        .ok_or(Error::CorruptSourceDatabase)
}

fn initialize_dispositions(report: &mut MigrationReport) {
    for (bucket, tables) in [
        ("core", LEGACY_CORE_TABLES),
        ("auxiliary", LEGACY_AUX_TABLES),
        ("retired", SKIPPED_LEGACY_TABLES),
    ] {
        for &name in tables {
            let reason = match name {
                "members" => "nickname_lookup",
                "member_messages" => "redundant_copy",
                "prompt_templates" => "retired_prompts",
                _ if bucket == "core" => "selective_import",
                _ if name.starts_with("agent_") => "retired_workbench",
                _ if name.starts_with("configuration_") => "retired_cas",
                _ => "retired_plugin_or_archive",
            };
            report.source_tables.insert(
                name.into(),
                SourceTableDisposition {
                    bucket,
                    status: "absent",
                    row_count: 0,
                    reason,
                },
            );
        }
    }
}

pub(super) async fn inspect<'a>(
    db: &'a DatabaseConnection,
    report: &mut MigrationReport,
) -> Result<Source<'a>> {
    if text(
        &first(db, "PRAGMA integrity_check(1)").await?,
        "integrity_check",
    )? != "ok"
    {
        return Err(Error::CorruptSourceDatabase);
    }
    let version = number(&first(db, "PRAGMA user_version").await?, "user_version")?;
    if !(14..=20).contains(&version) {
        return Err(Error::UnsupportedVersion);
    }
    report.source_schema_version =
        u32::try_from(version).map_err(|_err| Error::UnsupportedVersion)?;
    initialize_dispositions(report);
    let mut present = BTreeSet::new();
    let tables = query(db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    ).await?;
    for row in tables {
        let table = text(&row, "name")?;
        let quoted = format!("\"{}\"", table.replace('"', "\"\""));
        let mut columns = BTreeSet::new();
        for info in query(db, &format!("PRAGMA table_info({quoted})")).await? {
            columns.insert(text(&info, "name")?);
        }
        for column in required(&table).split_whitespace() {
            if !columns.contains(column) {
                return Err(Error::MissingRequiredColumn { table, column });
            }
        }
        let count = number(
            &first(db, &format!("SELECT COUNT(*) AS n FROM {quoted}")).await?,
            "n",
        )?
        .unsigned_abs();
        // Optional, typed export only. Never infer an identity from a sidecar or a bare alias.
        if table == "official_aliases" {
            report.source_tables.insert(
                table.clone(),
                SourceTableDisposition {
                    bucket: "auxiliary",
                    status: "present",
                    row_count: count,
                    reason: "official_identity_lookup",
                },
            );
            if ["alias", "app_id", "kind", "openid"]
                .iter()
                .all(|name| columns.contains(*name))
            {
                present.insert(table);
            }
        } else if let Some(disposition) = report.source_tables.get_mut(&table) {
            disposition.row_count = count;
            disposition.status = "present";
            present.insert(table);
        } else {
            report.unknown_tables.insert(table, count);
            report.warnings.push(MigrationWarning {
                code: "unknown_legacy_table",
                scope: "schema".into(),
                detail: count,
            });
        }
    }
    for &target in CORE_TARGET_TABLES.iter().chain(OPTIONAL_TARGET_TABLES) {
        let primary = match target {
            "access_rules" => "member_roles",
            "inbound_dedup" => "feishu_webhook_dedup",
            "memory_facts" => "member_summaries",
            _ => target,
        };
        let status = match target {
            "scheduled_jobs" if !cfg!(feature = "reminders") => TableStatus::FeatureDisabled,
            "conversation_summaries" => TableStatus::Empty,
            _ if present.contains(primary) => TableStatus::Empty,
            _ => TableStatus::SourceAbsent,
        };
        report.target_tables.insert(
            target.into(),
            TableMigrationStats {
                status,
                raw_source_rows: report.source_tables.get(primary).map_or(0, |s| s.row_count),
                ..Default::default()
            },
        );
    }
    Ok(Source { db, present })
}
const PAGE: usize = 256;

impl Source<'_> {
    pub(super) async fn check_message_keys(&self) -> Result<()> {
        if !self.present.contains("messages") {
            return Ok(());
        }
        // Older exports need not declare a primary key. Check actual values in the immutable snapshot.
        let sql = "SELECT 1 FROM messages GROUP BY source_key,seq
                   HAVING count(*) > 1 OR typeof(source_key) != 'text'
                       OR typeof(seq) != 'integer' LIMIT 1";
        if !query(self.db, sql).await?.is_empty() {
            return Err(Error::CorruptSourceDatabase);
        }
        Ok(())
    }

    pub(super) async fn message_page(
        &self,
        after: Option<(String, i64)>,
    ) -> Result<Vec<QueryResult>> {
        if !self.present.contains("messages") {
            return Ok(Vec::new());
        }
        let (filter, params) = match after {
            None => ("", vec![]),
            Some((key, seq)) => (
                "WHERE (source_key,seq) > (?,?)",
                vec![sea_orm::Value::from(key), seq.into()],
            ),
        };
        let sql = format!(
            "SELECT source_key,seq,qq_message_id,recalled,archived
                           FROM messages {filter} ORDER BY source_key,seq LIMIT {PAGE}"
        );
        let statement = Statement::from_sql_and_values(DatabaseBackend::Sqlite, sql, params);
        Ok(self.db.query_all_raw(statement).await?)
    }

    pub(super) async fn bodies(&self, keys: Vec<(String, i64)>) -> Result<Vec<QueryResult>> {
        let count = keys.len();
        if count == 0 {
            return Ok(Vec::new());
        }
        let placeholders = vec!["(?,?)"; count].join(",");
        let params = keys
            .into_iter()
            .flat_map(|(key, seq)| [sea_orm::Value::from(key), seq.into()]);
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                format!(
                    "WITH wanted(source_key,seq) AS (VALUES {placeholders})
            SELECT m.source_key,m.seq,role,text,time_unix,sender_name,sender_id,qq_message_id,images
            FROM wanted JOIN messages m ON m.source_key=wanted.source_key AND m.seq=wanted.seq
            ORDER BY m.source_key,m.seq"
                ),
                params,
            ))
            .await?;
        if rows.len() != count {
            return Err(Error::CorruptSourceDatabase);
        }
        Ok(rows)
    }

    pub(super) async fn scoped_page(&self, offset: u64) -> Result<Vec<QueryResult>> {
        if !self.present.contains("own_messages_scoped") {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT conversation_key,native_message_id,text,at_unix
                           FROM own_messages_scoped ORDER BY conversation_key,native_message_id
                           LIMIT {PAGE} OFFSET {offset}"
        );
        query(self.db, &sql).await
    }
    pub(super) async fn rows(
        &self,
        table: &'static str,
        projection: &'static str,
    ) -> Result<Vec<QueryResult>> {
        if !self.present.contains(table) {
            return Ok(Vec::new());
        }
        let sql = match projection.split_once(" ORDER BY ") {
            Some((fields, order)) => format!("SELECT {fields} FROM {table} ORDER BY {order}"),
            None => format!("SELECT {projection} FROM {table}"),
        };
        query(self.db, &sql).await
    }
    pub(super) async fn metadata(&self, plan: &mut Plan) -> Result<Meta> {
        let mut meta = Meta::new();
        for row in self.rows("meta", "key,value ORDER BY key").await? {
            let name = text(&row, "key")?;
            if name == "startup_count" {
                let n = text(&row, "value")?
                    .parse::<u64>()
                    .map_err(|_err| json_error("startup_count"))?;
                plan.insert(
                    "meta",
                    vec![name.clone().into(), n.to_string().into(), plan.now.into()],
                );
            } else if let Some(&key) = LEGACY_JSON_KEYS.iter().find(|k| **k == name) {
                if key == "scheduler:jobs:v1" && !cfg!(feature = "reminders") {
                    plan.report.meta_keys.feature_disabled_keys.push(name);
                    continue;
                }
                let raw = text(&row, "value")?;
                let value = match key {
                    "unified_memory_snapshot"
                    | "scheduler:jobs:v1"
                    | "configuration_access_roles"
                    | "configuration_conversation_profiles" => checked_json(&raw, key)?,
                    _ => serde_json::from_str(&raw).map_err(|_err| json_error(key))?,
                };
                if !value.is_object()
                    || (key.starts_with("configuration_")
                        && field(&value, "version").as_u64() != Some(1))
                    || meta.insert(key, value).is_some()
                {
                    return Err(json_error(key));
                }
            } else if RETIRED_META_KEYS.contains(&name.as_str())
                || RETIRED_META_PREFIXES.iter().any(|p| name.starts_with(p))
            {
                plan.report.meta_keys.retired_keys.push(name);
                continue;
            } else {
                plan.report.meta_keys.unknown_keys.push(name);
                plan.count("unknown_meta_key_skipped");
                continue;
            }
            plan.report.meta_keys.migrated_keys.push(name);
        }
        let skipped = plan
            .report
            .meta_keys
            .unknown_keys
            .len()
            .saturating_add(plan.report.meta_keys.retired_keys.len())
            .saturating_add(plan.report.meta_keys.feature_disabled_keys.len());
        plan.stats("meta").skipped_rows = skipped as u64;
        for (name, value) in [
            (
                "migrated_from_botagent_schema_version",
                plan.report.source_schema_version.to_string(),
            ),
            ("migrated_at_unix", plan.now.to_string()),
        ] {
            plan.insert("meta", vec![name.into(), value.into(), plan.now.into()]);
        }
        Ok(meta)
    }
    pub(super) async fn settings(&self) -> Result<Json> {
        let rows = self.rows("settings", "json,updated_unix").await?;
        match rows.as_slice() {
            [] => Ok(Json::Null),
            [row] => checked_json(&text(row, "json")?, "settings")
                .ok()
                .filter(Json::is_object)
                .ok_or(Error::InvalidConfig),
            _ => Err(Error::InvalidConfig),
        }
    }
}
pub(super) fn entries<'a>(meta: &'a Meta, key: &'static str, member: &str) -> Result<&'a [Json]> {
    let Some(envelope) = meta.get(key) else {
        return Ok(&[]);
    };
    field(envelope, member)
        .as_array()
        .filter(|items| items.iter().all(Json::is_object))
        .map(Vec::as_slice)
        .ok_or_else(|| json_error(key))
}
