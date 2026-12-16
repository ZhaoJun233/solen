use super::{
    Json, Plan, Result, TableStatus, Value, field, json_error,
    schema::{Meta, entries},
    string,
};
use solen_core::cron::CronExpr;
use std::collections::BTreeSet;
const KEY: &str = "scheduler:jobs:v1";

fn destination(job: &Json, plan: &mut Plan) -> Option<super::LegacyScope> {
    let mut names = BTreeSet::new();
    if job
        .as_object()?
        .keys()
        .any(|k| !names.insert(k.to_ascii_lowercase()))
    {
        return None;
    }
    let mut scope = plan.scope(field(job, "scopeKey").as_str()?)?;
    if scope.key.is_official() {
        return None;
    }
    for name in ["originScopeKey", "deliveryTargetKey"] {
        let v = field(job, name);
        if v.is_null() || v.as_str() == Some("") {
            continue;
        }
        let other = plan.scope(v.as_str()?)?;
        if other.channel != scope.channel
            || scope
                .account
                .as_ref()
                .zip(other.account.as_ref())
                .is_some_and(|(a, b)| a != b)
        {
            return None;
        }
        if name == "deliveryTargetKey" {
            return Some(other);
        }
        if scope.account.is_none() {
            scope.account = other.account;
        }
    }
    Some(scope)
}
fn shanghai_utc(expr: &CronExpr) -> Option<CronExpr> {
    let mut parts = expr.as_str().split_ascii_whitespace();
    let minute = parts.next()?;
    let hour = parts.next()?;
    let date = parts.collect::<Vec<_>>().join(" ");
    if hour == "*" && date == "* * *" {
        return Some(expr.clone());
    }
    let hour = hour.parse::<u8>().ok()?;
    if hour < 8 && date != "* * *" {
        return None;
    }
    let utc = hour.checked_add(16)?.rem_euclid(24);
    CronExpr::parse(&format!("{minute} {utc} {date}")).ok()
}

pub(super) fn convert(meta: &Meta, plan: &mut Plan) -> Result<()> {
    if !meta.contains_key(KEY) {
        return Ok(());
    }
    let items = entries(meta, KEY, "jobs")?;
    let stats = plan.stats("scheduled_jobs");
    stats.status = TableStatus::Empty;
    stats.raw_source_rows = items.len() as u64;
    let mut ids = BTreeSet::new();
    for job in items {
        if field(job, "enabled").as_bool() != Some(true) {
            plan.count("skipped_disabled_jobs");
            continue;
        }
        let Some(dest) = destination(job, plan) else {
            plan.count("skipped_job_target");
            continue;
        };
        let next = field(job, "nextFireUnix").as_i64().unwrap_or_default();
        let (kind, cron, next, enabled) = match string(job, "kind") {
            "once_reminder" if next > plan.now => ("once", None, next, 1_i64),
            "once_reminder" => {
                plan.count("skipped_expired_jobs");
                continue;
            }
            "cron_text" => {
                let raw = string(job, "cronExpr");
                let Some(expr) = CronExpr::parse(raw)
                    .ok()
                    .filter(|c| c.min_interval_secs(plan.now).is_some_and(|v| v >= 60))
                else {
                    plan.count("invalid_cron_skipped");
                    continue;
                };
                let zone = match field(job, "timezoneIana") {
                    Json::Null => "",
                    Json::String(s) => s.trim(),
                    Json::Bool(_) | Json::Number(_) | Json::Array(_) | Json::Object(_) => {
                        return Err(json_error(KEY));
                    }
                };
                let schedule = match zone.to_ascii_lowercase().as_str() {
                    "utc" | "etc/utc" | "etc/gmt" => Some(expr),
                    // Legacy default is Shanghai. Convert only schedules whose entire
                    // recurrence can be represented by a single UTC expression.
                    "" | "asia/shanghai" => {
                        plan.count("cron_timezone_converted_notice");
                        shanghai_utc(&expr)
                    }
                    _ => None,
                };
                if let Some(utc) = schedule {
                    let fire = utc.next_after(plan.now).ok_or_else(|| json_error(KEY))?;
                    ("cron", Some(utc.as_str().to_owned()), fire, 1_i64)
                } else {
                    plan.count("cron_timezone_review_disabled");
                    ("cron", Some(raw.to_owned()), next, 0_i64)
                }
            }
            _ => {
                plan.count("skipped_unsupported_job_kinds");
                continue;
            }
        };
        let id = string(job, "jobId");
        let creator = string(job, "creatorUserId");
        let payload: Json =
            serde_json::from_str(string(job, "payloadJson")).map_err(|_err| json_error(KEY))?;
        let body = string(&payload, "text");
        if id.trim().is_empty()
            || id.len() > 128
            || !ids.insert(id)
            || creator.trim().is_empty()
            || body.trim().is_empty()
        {
            return Err(json_error(KEY));
        }
        let at = |name| field(job, name).as_i64().unwrap_or(plan.now);
        plan.insert(
            "scheduled_jobs",
            vec![
                id.into(),
                dest.key.as_str().into(),
                creator.into(),
                kind.into(),
                Value::String(cron),
                next.into(),
                body.into(),
                enabled.into(),
                Value::BigInt(field(job, "lastFiredUnix").as_i64()),
                at("createdUnix").into(),
                at("updatedUnix").into(),
            ],
        );
    }
    Ok(())
}
