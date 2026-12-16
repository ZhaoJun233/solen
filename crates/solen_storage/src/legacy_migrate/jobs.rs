use super::{
    Json, Plan, Result, TableStatus, Value, field, json_error,
    schema::{Meta, entries},
    string,
};
use solen_core::cron::CronExpr;
use std::collections::BTreeSet;
const KEY: &str = "scheduler:jobs:v1";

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
        let scope = string(job, "scopeKey");
        let target = string(job, "deliveryTargetKey");
        let Some(dest) = plan
            .scope(if target.trim().is_empty() {
                scope
            } else {
                target
            })
            .filter(|s| !s.key.is_official())
        else {
            plan.count("skipped_job_target");
            continue;
        };
        if scope.eq_ignore_ascii_case("workspace:owner") {
            plan.count("skipped_job_target");
            continue;
        }
        let next = field(job, "nextFireUnix").as_i64().unwrap_or_default();
        let (kind, cron, next) = match string(job, "kind") {
            "once_reminder" if next > plan.now => ("once", None, next),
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
                let Some(fire) = expr.next_after(plan.now) else {
                    plan.count("invalid_cron_skipped");
                    continue;
                };
                if !matches!(string(job, "timezoneIana"), "" | "UTC" | "Etc/UTC") {
                    plan.count("cron_timezone_converted_notice");
                }
                ("cron", Some(raw.to_owned()), fire)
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
                Value::BigInt(field(job, "lastFiredUnix").as_i64()),
                at("createdUnix").into(),
                at("updatedUnix").into(),
            ],
        );
    }
    Ok(())
}
