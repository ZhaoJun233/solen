use super::{
    Json, LegacyScope, Plan, Result,
    env_map::Environment,
    field, number,
    schema::{Meta, Source, entries},
    string, text,
};
use std::collections::BTreeMap;

type Rules = BTreeMap<(String, String), &'static str>;
const LISTS: &[(&str, &str, &str)] = &[
    ("WhitelistGroups", "BOTAGENT_WHITELIST_GROUPS", "group:"),
    ("WhitelistPrivates", "BOTAGENT_WHITELIST_PRIVATES", "dm:"),
    (
        "OfficialWhitelistGroups",
        "BOTAGENT_OFFICIAL_WHITELIST_GROUPS",
        "official:group:",
    ),
    (
        "OfficialWhitelistPrivates",
        "BOTAGENT_OFFICIAL_WHITELIST_PRIVATES",
        "official:dm:",
    ),
    (
        "FeishuWhitelist",
        "BOTAGENT_FEISHU_WHITELIST",
        "feishu:group:",
    ),
    (
        "FeishuWhitelistPrivates",
        "BOTAGENT_FEISHU_WHITELIST_PRIVATES",
        "feishu:dm:",
    ),
];
fn whitelist(settings: &Json, env: &Environment, plan: &mut Plan, rules: &mut Rules) {
    for &(key, name, prefix) in LISTS {
        let private = matches!(prefix, "group:" | "dm:");
        let mut value = string(settings, key).trim();
        if value.is_empty() && private {
            value = string(settings, "MessageWhitelist").trim();
        }
        if value.is_empty() {
            value = env
                .get(name)
                .or_else(|| match prefix {
                    "group:" | "dm:" => env.get("BOTAGENT_WHITELIST"),
                    "feishu:group:" => env.get("BOTAGENT_FEISHU_WHITELIST_GROUPS"),
                    _ => None,
                })
                .unwrap_or_default();
        }
        for id in value
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
            .filter(|s| !s.is_empty())
        {
            if id == "*" {
                if rules.insert(("*".into(), "*".into()), "member").is_none() {
                    plan.count("wildcard_whitelist_migrated_review_recommended");
                }
            } else if id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                && let Some(scope) = plan.scope(&format!("{prefix}{id}"))
            {
                rules.insert((scope.key.as_str().into(), "*".into()), "member");
            } else {
                plan.count("invalid_whitelist_entry");
            }
        }
    }
}
fn valid_user(uid: &str) -> bool {
    !uid.is_empty()
        && uid != "*"
        && uid.len() <= 128
        && !uid.contains(char::is_control)
        && !uid.contains(char::is_whitespace)
}

pub(super) async fn convert(
    source: &Source<'_>,
    meta: &Meta,
    settings: &Json,
    env: &Environment,
    plan: &mut Plan,
) -> Result<()> {
    let mut rules = Rules::new();
    whitelist(settings, env, plan, &mut rules);
    for row in source
        .rows("member_roles", "uid,group_id,role ORDER BY group_id,uid")
        .await?
    {
        let role = match text(&row, "role")?.as_str() {
            "owner" => "owner",
            "admin" => "admin",
            _ => {
                plan.skip("access_rules", "skipped_member_role");
                continue;
            }
        };
        let group = number(&row, "group_id")?;
        let uid = text(&row, "uid")?;
        if group > 0 && valid_user(&uid) {
            rules.insert((format!("group:{group}"), uid), role);
        } else {
            plan.skip("access_rules", "invalid_member_role");
        }
    }
    for row in entries(meta, "configuration_access_roles", "entries")? {
        let role = match field(row, "role").as_i64() {
            Some(4) => "owner",
            Some(3) => "admin",
            Some(1 | 2) => "member",
            _ => {
                plan.count("skipped_access_role");
                continue;
            }
        };
        let key = field(row, "key");
        let user = string(key, "nativeUserId");
        let raw = string(key, "scopeConversationKey");
        // A platform-wide grant cannot be represented by a cross-platform wildcard.
        let Some(scope) = plan.scope(raw).filter(|_| valid_user(user)) else {
            plan.count("invalid_access_role");
            continue;
        };
        let platform = string(key, "platformId");
        if !platform.is_empty()
            && LegacyScope::structured(platform, "group", "check", "")
                .is_none_or(|s| s.channel != scope.channel)
        {
            plan.count("invalid_access_role");
            continue;
        }
        if rules
            .insert((scope.key.as_str().into(), user.into()), role)
            .is_some()
        {
            let stats = plan.stats("access_rules");
            stats.conflict_resolved_rows = stats.conflict_resolved_rows.saturating_add(1);
        }
    }
    for ((scope, principal), role) in rules {
        plan.insert(
            "access_rules",
            vec![scope.into(), principal.into(), role.into(), plan.now.into()],
        );
    }
    Ok(())
}
