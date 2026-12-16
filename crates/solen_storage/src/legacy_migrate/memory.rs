use super::{
    Json, LegacyScope, Plan, Result, Value, field, json_error, number,
    schema::{Meta, Source},
    string, text,
};
use std::collections::BTreeSet;
const KEY: &str = "unified_memory_snapshot";

struct Identity {
    scope: LegacyScope,
    instance: Option<String>,
}
fn agree(current: &mut Option<String>, value: Option<&str>) -> Option<()> {
    if let Some(value) = value {
        if value.contains(char::is_control) || current.as_ref().is_some_and(|s| s != value) {
            return None;
        }
        *current = Some(value.to_owned());
    }
    Some(())
}
fn scope(value: &Json, person: &Json, plan: &mut Plan) -> Option<Identity> {
    let conv = field(value, "conversation");
    let driver = field(value, "driver");
    if !driver.is_null() && !driver.is_object() {
        return None;
    }
    let mut result = if let Some(raw) = value.as_str() {
        plan.scope(raw)?
    } else if let Some(raw) = conv.as_str() {
        plan.scope(raw)?
    } else if conv.is_object() {
        let kind = match field(conv, "kind").as_i64() {
            Some(0) => "local",
            Some(1) => "dm",
            Some(2 | 3) => "group",
            _ => string(conv, "kind"),
        };
        let parsed = LegacyScope::structured(
            string(conv, "platformId"),
            kind,
            string(conv, "nativeTargetId"),
            string(conv, "threadId"),
        )?;
        if parsed.threaded {
            plan.warn("legacy_thread_projected", parsed.key.as_str(), 1);
        }
        parsed
    } else if conv.is_null() {
        plan.scope(field(value, "conversationKey").as_str()?)?
    } else {
        return None;
    };
    // A shorthand is corroborating evidence, never an override of structured identity.
    let mut instance = None;
    for obj in [value, conv, driver, person] {
        if let Some(fields) = obj.as_object() {
            let mut names = BTreeSet::new();
            for (name, v) in fields {
                let lower = name.to_ascii_lowercase();
                if !names.insert(lower.clone()) {
                    return None;
                }
                match lower.as_str() {
                    "platformid"
                        if LegacyScope::structured(v.as_str()?, "group", "check", "")?.channel
                            != result.channel =>
                    {
                        return None;
                    }
                    "accountscope" | "accountid" => agree(&mut result.account, Some(v.as_str()?))?,
                    "instanceid" => agree(&mut instance, Some(v.as_str()?))?,
                    "conversationkey" => {
                        let other = plan.scope(v.as_str()?)?;
                        if other.key != result.key {
                            return None;
                        }
                        agree(&mut result.account, other.account.as_deref())?;
                    }
                    _ => (),
                }
            }
        }
    }
    Some(Identity {
        scope: result,
        instance,
    })
}
fn subject(value: &Json) -> Option<String> {
    let person = field(value, "subject");
    person
        .as_str()
        .or_else(|| field(person, "nativeUserId").as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
fn fact(
    plan: &mut Plan,
    key: &str,
    uid: Option<String>,
    category: &str,
    mut content: String,
    at: i64,
) {
    if content.trim().is_empty() {
        plan.skip("memory_facts", "empty_memory_fact_skipped");
        return;
    }
    content.truncate(content.floor_char_boundary(2048));
    plan.insert(
        "memory_facts",
        vec![
            key.into(),
            Value::String(uid),
            category.into(),
            content.into(),
            at.into(),
        ],
    );
}
fn eligible_targets(
    row: &Json,
    src: &LegacyScope,
    instance: Option<&String>,
    plan: &mut Plan,
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    if field(row, "allowSourceLocal").as_bool() == Some(true) {
        targets.insert(src.key.as_str().to_owned());
    }
    for candidate in field(row, "sharedTargets").as_array().into_iter().flatten() {
        if let Some(Identity {
            scope: target,
            instance: other,
        }) = scope(candidate, &Json::Null, plan)
        {
            if src.channel != target.channel
                || src
                    .account
                    .as_ref()
                    .zip(target.account.as_ref())
                    .is_some_and(|(a, b)| a != b)
                || instance.zip(other.as_ref()).is_some_and(|(a, b)| a != b)
            {
                plan.count("cross_domain_memory_skipped");
                continue;
            }
            if target.key != src.key {
                targets.insert(target.key.as_str().to_owned());
            }
        } else {
            plan.count("invalid_memory_target");
        }
    }
    targets
}
fn unified(meta: &Meta, plan: &mut Plan) -> Result<()> {
    let Some(snapshot) = meta.get(KEY) else {
        return Ok(());
    };
    let state = if field(snapshot, "state").is_null() {
        snapshot
    } else {
        let state = field(snapshot, "state");
        if field(snapshot, "schemaVersion").as_i64() != Some(1)
            || field(snapshot, "revision") != field(state, "revision")
        {
            return Err(json_error(KEY));
        }
        state
    };
    let entries = field(state, "entries")
        .as_array()
        .ok_or_else(|| json_error(KEY))?;
    let suppressions = field(state, "suppressions")
        .as_array()
        .ok_or_else(|| json_error(KEY))?;
    let counts = plan.stats("memory_facts");
    counts.status = super::TableStatus::Empty;
    counts.raw_source_rows = counts.raw_source_rows.saturating_add(entries.len() as u64);
    let mut denied = BTreeSet::new();
    for row in suppressions {
        let person = subject(row).ok_or_else(|| json_error(KEY))?;
        let blocked = field(row, "source");
        if blocked
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("workspace:owner"))
        {
            continue;
        }
        // Never ignore a suppression whose source cannot be reconstructed.
        let src = scope(blocked, field(row, "subject"), plan)
            .ok_or_else(|| json_error(KEY))?
            .scope;
        denied.insert((person, src.key.as_str().to_owned()));
    }
    for row in entries {
        if !field(row, "confirmed")
            .as_bool()
            .ok_or_else(|| json_error(KEY))?
        {
            plan.skip("memory_facts", "unconfirmed_memory_skipped");
            continue;
        }
        let Some(Identity {
            scope: src,
            instance,
        }) = scope(field(row, "source"), field(row, "subject"), plan)
        else {
            plan.skip("memory_facts", "invalid_memory_source");
            continue;
        };
        let person = subject(row).ok_or_else(|| json_error(KEY))?;
        if denied.contains(&(person.clone(), src.key.as_str().to_owned())) {
            plan.skip("memory_facts", "suppressed_memory_skipped");
            continue;
        }
        let item = field(row, "fact");
        let category = match field(item, "category").as_i64() {
            Some(0) => "reply_language",
            Some(1) => "reply_length",
            Some(2) => "explanation_style",
            Some(3) => "timezone",
            Some(4) => "preferred_address",
            Some(5) => "personal_note",
            _ => {
                plan.skip("memory_facts", "unknown_memory_category");
                continue;
            }
        };
        let targets = eligible_targets(row, &src, instance.as_ref(), plan);
        if targets.is_empty() {
            plan.skip("memory_facts", "no_eligible_memory_target");
        }
        for target in targets {
            fact(
                plan,
                &target,
                Some(person.clone()),
                category,
                string(item, "value").into(),
                plan.now,
            );
        }
    }
    Ok(())
}

pub(super) async fn convert(source: &Source<'_>, meta: &Meta, plan: &mut Plan) -> Result<()> {
    for name in ["episodes", "jargons"] {
        if let Some(raw) = plan
            .report
            .source_tables
            .get(name)
            .filter(|d| d.status == "present")
            .map(|d| d.row_count)
        {
            let stats = plan.stats("memory_facts");
            stats.raw_source_rows = stats.raw_source_rows.saturating_add(raw);
            stats.status = super::TableStatus::Empty;
        }
    }
    unified(meta, plan)?;
    for row in source
        .rows(
            "member_summaries",
            "uid,scope,text,override_text,updated_unix ORDER BY scope,uid",
        )
        .await?
    {
        let Some(s) = plan.scope(&text(&row, "scope")?) else {
            plan.skip("memory_facts", "invalid_profile_scope");
            continue;
        };
        let value = text(&row, "override_text")?;
        let body = if value.trim().is_empty() {
            text(&row, "text")?
        } else {
            value
        };
        fact(
            plan,
            s.key.as_str(),
            Some(text(&row, "uid")?),
            "profile",
            body,
            number(&row, "updated_unix")?,
        );
    }
    let episodes=source.rows(
        "episodes",
        "scope,title,summary,occurred_unix,updated_unix ORDER BY scope,occurred_unix,updated_unix,title,summary",
    ).await?;
    for row in episodes {
        let Some(s) = plan.scope(&text(&row, "scope")?) else {
            plan.skip("memory_facts", "invalid_episode_scope");
            continue;
        };
        let body = format!("{}: {}", text(&row, "title")?, text(&row, "summary")?);
        fact(
            plan,
            s.key.as_str(),
            None,
            "episode",
            body,
            number(&row, "updated_unix")?.max(number(&row, "occurred_unix")?),
        );
    }
    for row in source
        .rows(
            "jargons",
            "scope,phrase,meaning,status,updated_unix ORDER BY scope,phrase",
        )
        .await?
    {
        if !matches!(number(&row, "status")?, 1 | 3) {
            plan.skip("memory_facts", "skipped_unconfirmed_jargon");
            continue;
        }
        let Some(s) = plan.scope(&text(&row, "scope")?) else {
            plan.skip("memory_facts", "invalid_jargon_scope");
            continue;
        };
        let body = format!("{}: {}", text(&row, "phrase")?, text(&row, "meaning")?);
        fact(
            plan,
            s.key.as_str(),
            None,
            "jargon",
            body,
            number(&row, "updated_unix")?,
        );
    }
    Ok(())
}
