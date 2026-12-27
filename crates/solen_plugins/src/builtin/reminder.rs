use std::sync::Arc;

use super::read_now_unix;
use serde_json::{Value, json};
use solen_core::cron::CronExpr;
use solen_core::error::SolenError;
use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};
use solen_core::ports::{ToolCallContext, ToolOutput};
use uuid::Uuid;

use super::BuiltinToolsProvider;

impl BuiltinToolsProvider {
    pub(super) async fn run_reminder(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        if ctx.conversation_key.is_official() {
            return Err(SolenError::PolicyDenied {
                component: "builtin",
                reason: "official_reminder_forbidden",
            });
        }
        // Security invariant: reject any attempt to operate on a foreign conversation_key.
        if let Some(foreign) = arguments.get("conversation_key").and_then(Value::as_str)
            && foreign != ctx.conversation_key.as_str()
        {
            return Err(SolenError::PolicyDenied {
                component: "builtin.reminder",
                reason: "cross_scope_reminder_forbidden",
            });
        }
        let Some(store) = self.deps.reminder_store.as_ref() else {
            return Err(SolenError::Internal {
                component: "builtin.reminder",
                detail: "reminder store is not configured".to_owned(),
            });
        };
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.reminder",
                detail: "missing 'action' (expected create, list, or cancel)".to_owned(),
            })?;
        let now_unix = read_now_unix(&*self.deps.time_source);

        match action {
            "create"
                if ctx
                    .conversation_key
                    .as_str()
                    .split_once(':')
                    .is_some_and(|(channel, _)| channel.eq_ignore_ascii_case("local")) =>
            {
                Ok(ToolOutput::err_bounded(
                    "Cannot create a reminder. The local CLI cannot receive reminders when due. You can list or cancel existing reminders.",
                    ctx.max_output_bytes,
                ))
            }
            "create" => self.reminder_create(ctx, store, arguments, now_unix).await,
            "list" => {
                let jobs = store
                    .list_jobs_for_conversation(&ctx.conversation_key)
                    .await?;
                let payload = json!({
                    "count": jobs.len(),
                    "reminders": jobs.iter().map(|j| json!({
                        "id": j.id,
                        "kind": j.schedule_kind.as_str(),
                        "cron": j.cron_expr,
                        "next_run_at": j.next_run_at,
                        "text": j.payload_text,
                    })).collect::<Vec<_>>(),
                });
                Ok(ToolOutput::ok_bounded(
                    &payload.to_string(),
                    ctx.max_output_bytes,
                ))
            }
            "cancel" => {
                let job_id = arguments
                    .get("job_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| SolenError::Permanent {
                        component: "builtin.reminder",
                        detail: "missing non-empty 'job_id' for cancel".to_owned(),
                    })?;
                let cancelled = store
                    .cancel_job_for_conversation(&ctx.conversation_key, job_id, now_unix)
                    .await?;
                let text = if cancelled {
                    format!("Cancelled reminder '{job_id}'.")
                } else {
                    format!("Reminder '{job_id}' not found in current conversation.")
                };
                Ok(ToolOutput::ok_bounded(&text, ctx.max_output_bytes))
            }
            other => Err(SolenError::Permanent {
                component: "builtin.reminder",
                detail: format!("unsupported reminder action '{other}'"),
            }),
        }
    }

    async fn reminder_create(
        &self,
        ctx: &ToolCallContext,
        store: &Arc<dyn ReminderStorePort>,
        arguments: &Value,
        now_unix: i64,
    ) -> Result<ToolOutput, SolenError> {
        let text = arguments
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.reminder",
                detail: "missing non-empty 'text' for reminder create".to_owned(),
            })?;
        if text.len() > 1_024 {
            return Err(SolenError::Permanent {
                component: "builtin.reminder",
                detail: "reminder text exceeds 1024 bytes".to_owned(),
            });
        }

        let existing = store
            .list_jobs_for_conversation(&ctx.conversation_key)
            .await?;
        if existing.len() >= self.config.reminders.max_jobs_per_conversation {
            return Err(SolenError::PolicyDenied {
                component: "builtin.reminder",
                reason: "reminder_quota_exceeded",
            });
        }

        let (schedule_kind, cron_expr, next_run_at) = parse_reminder_schedule(
            arguments,
            now_unix,
            self.config.reminders.min_cron_interval_secs,
        )?;

        let job = store
            .create_job(&NewScheduledJob {
                id: format!("rem-{}", Uuid::new_v4()),
                conversation_key: ctx.conversation_key.clone(),
                created_by: ctx.caller_id.clone(),
                schedule_kind,
                cron_expr,
                next_run_at,
                payload_text: text.to_owned(),
                now_unix,
            })
            .await?;
        let out = json!({
            "id": job.id,
            "kind": job.schedule_kind.as_str(),
            "next_run_at": job.next_run_at,
            "cron": job.cron_expr,
        });
        Ok(ToolOutput::ok_bounded(
            &out.to_string(),
            ctx.max_output_bytes,
        ))
    }
}

fn parse_reminder_schedule(
    arguments: &Value,
    now_unix: i64,
    min_cron_interval_secs: u64,
) -> Result<(ScheduleKind, Option<String>, i64), SolenError> {
    let once_at = arguments.get("once_at_unix").and_then(Value::as_i64);
    let cron_raw = arguments
        .get("cron")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (once_at, cron_raw) {
        (Some(ts), None) => {
            if ts <= now_unix {
                return Err(SolenError::Permanent {
                    component: "builtin.reminder",
                    detail: "once_at_unix must be strictly in the future".to_owned(),
                });
            }
            Ok((ScheduleKind::Once, None, ts))
        }
        (None, Some(expr_str)) => {
            let parsed = CronExpr::parse(expr_str).map_err(|err| SolenError::Permanent {
                component: "builtin.reminder",
                detail: format!("invalid 5-field cron expression: {err}"),
            })?;
            // Verify calendar satisfiability first so impossible dates (e.g. Feb 31) return
            // Permanent rather than being misclassified as an interval policy violation.
            let next_ts = parsed
                .next_after(now_unix)
                .ok_or_else(|| SolenError::Permanent {
                    component: "builtin.reminder",
                    detail: "cron expression has no upcoming firing time".to_owned(),
                })?;
            let min_allowed = i64::try_from(min_cron_interval_secs).unwrap_or(300);
            if parsed.min_interval_secs(now_unix).unwrap_or(0) < min_allowed {
                return Err(SolenError::PolicyDenied {
                    component: "builtin.reminder",
                    reason: "reminder_interval_too_short",
                });
            }
            Ok((
                ScheduleKind::Cron,
                Some(parsed.as_str().to_owned()),
                next_ts,
            ))
        }
        (Some(_), Some(_)) => Err(SolenError::Permanent {
            component: "builtin.reminder",
            detail: "specify either 'once_at_unix' or 'cron', not both".to_owned(),
        }),
        (None, None) => Err(SolenError::Permanent {
            component: "builtin.reminder",
            detail: "reminder create requires either 'once_at_unix' or 'cron'".to_owned(),
        }),
    }
}
