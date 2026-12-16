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
fn wildcard(id: &str) -> bool {
    id == "*" || id.eq_ignore_ascii_case("all")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && !wildcard(id)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn numeric(id: &str) -> bool {
    id.trim_start_matches(['+', '-'])
        .bytes()
        .all(|b| b.is_ascii_digit())
}

#[derive(Default)]
struct OfficialAliases {
    app_id: String,
    by_alias: BTreeMap<String, Option<(String, String)>>,
}

impl OfficialAliases {
    async fn load(source: &Source<'_>, settings: &Json, env: &Environment) -> Result<Self> {
        let db = string(settings, "OfficialAppId").trim();
        let app = env.get("BOTAGENT_OFFICIAL_APP_ID").unwrap_or(db);
        let mut aliases = Self::default();
        if app.is_empty()
            || !app.bytes().all(|b| b.is_ascii_digit())
            || (!db.is_empty() && db != app)
        {
            return Ok(aliases);
        }
        aliases.app_id = app.into();
        // Only a unique, typed binding in the source DB can attest a numeric target.
        for row in source
            .rows(
                "official_aliases",
                "CAST(alias AS TEXT) AS alias, CAST(app_id AS TEXT) AS app_id, kind, openid",
            )
            .await?
        {
            let Ok(alias) = text(&row, "alias") else {
                continue;
            };
            let binding = match (
                text(&row, "app_id"),
                text(&row, "kind"),
                text(&row, "openid"),
            ) {
                (Ok(id), Ok(kind), Ok(openid))
                    if id == app
                        && valid_id(&openid)
                        && !numeric(&openid)
                        && matches!(kind.as_str(), "group" | "dm") =>
                {
                    Some((kind, openid))
                }
                _ => None,
            };
            aliases
                .by_alias
                .entry(alias)
                .and_modify(|old| *old = None)
                .or_insert(binding);
        }
        Ok(aliases)
    }

    fn resolve<'a>(&'a self, kind: &str, id: &'a str) -> Option<&'a str> {
        if !valid_id(id) {
            return None;
        }
        if !numeric(id) {
            return Some(id);
        }
        let (bound, openid) = self.by_alias.get(id)?.as_ref()?;
        (bound == kind).then_some(openid)
    }

    fn role_key(&self, scope: &LegacyScope, user: &str, account: &str) -> Option<(String, String)> {
        if !scope.key.is_official() {
            return Some((scope.key.as_str().into(), user.into()));
        }
        if [scope.account.as_deref().unwrap_or_default(), account]
            .iter()
            .any(|id| !id.is_empty() && *id != self.app_id)
        {
            return None;
        }
        let (kind, target) = scope
            .key
            .as_str()
            .strip_prefix("official:")?
            .split_once(':')?;
        let openid = self.resolve(kind, target)?;
        // A group member alias needs group-specific evidence, which the target map lacks.
        let principal = if kind == "dm" {
            self.resolve("dm", user)?
        } else if valid_id(user) && !numeric(user) {
            user
        } else {
            return None;
        };
        let resolved = LegacyScope::structured("official", kind, openid, "")?;
        Some((resolved.key.as_str().into(), principal.into()))
    }
}

fn whitelist(
    settings: &Json,
    env: &Environment,
    plan: &mut Plan,
    rules: &mut Rules,
    aliases: &OfficialAliases,
) {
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
            if wildcard(id) {
                plan.skip(
                    "access_rules",
                    match prefix {
                        "group:" | "dm:" => "private_wildcard_whitelist_not_migrated",
                        "feishu:group:" | "feishu:dm:" => "feishu_wildcard_whitelist_not_migrated",
                        _ => "official_wildcard_whitelist_not_migrated",
                    },
                );
                continue;
            }
            let id = if let Some(kind) = prefix.strip_prefix("official:") {
                let Some(openid) = aliases.resolve(kind.trim_end_matches(':'), id) else {
                    plan.skip("access_rules", "official_alias_unmapped_skipped");
                    continue;
                };
                openid
            } else {
                id
            };
            if valid_id(id)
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
    let aliases = OfficialAliases::load(source, settings, env).await?;
    whitelist(settings, env, plan, &mut rules, &aliases);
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
        let Some(identity) = aliases.role_key(&scope, user, string(key, "accountScope")) else {
            plan.skip("access_rules", "official_alias_unmapped_skipped");
            continue;
        };
        let role = if scope.key.is_official() && matches!(role, "owner" | "admin") {
            plan.count("official_role_demoted_to_member");
            "member"
        } else {
            role
        };
        if rules.insert(identity, role).is_some() {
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
