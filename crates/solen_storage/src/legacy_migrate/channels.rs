//! Channel references must be resolved after the credential allowlist and envelope checks.
use super::{Json, Plan, env_map::Environment, field, string};
use solen_core::config::{
    FeishuConfig, QqOfficialConfig, trusted_feishu_origin, trusted_qq_api_origin,
    trusted_qq_token_origin,
};

fn conflict(plan: &mut Plan, key: &str) {
    plan.warn("legacy_channel_setting_conflict", &format!("{key}:.env"), 1);
}

fn scalar<'a>(
    settings: &'a Json,
    env: &'a Environment,
    plan: &mut Plan,
    key: &str,
    name: &str,
) -> Option<&'a str> {
    let db = string(settings, name).trim();
    if let Some(value) = env.get(key) {
        if !db.is_empty() && db != value {
            conflict(plan, key);
        }
        Some(value)
    } else {
        (!db.is_empty()).then_some(db)
    }
}

fn boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn reference(env: &Environment, plan: &mut Plan, variable: &str, name: &str) -> Option<String> {
    let key = format!("BOTAGENT_{variable}");
    if env.get(&key).is_some() {
        // The value has already been masked. Report competing sources, never compare secrets.
        if plan.secrets.contains_key(name) {
            conflict(plan, &key);
        }
        Some(format!("${{{variable}}}"))
    } else if plan.secrets.contains_key(name) {
        Some(name.into())
    } else {
        plan.warn("feishu_credential_unavailable", name, 1);
        None
    }
}

fn flag(settings: &Json, env: &Environment, plan: &mut Plan, key: &str, name: &str) -> bool {
    let db = field(settings, name);
    let db = db.as_bool().or_else(|| db.as_str().and_then(boolean));
    let flag = env.get(key).and_then(boolean);
    if flag.is_some() && db.is_some() && flag != db {
        conflict(plan, key);
    }
    flag.or(db).unwrap_or(false)
}

fn qq_official(settings: &Json, env: &Environment, plan: &mut Plan) -> QqOfficialConfig {
    if flag(settings, env, plan, "BOTAGENT_OFFICIAL", "OfficialEnabled") {
        plan.count("qq_official_requires_webhook_cutover");
    }
    let sandbox = flag(
        settings,
        env,
        plan,
        "BOTAGENT_OFFICIAL_SANDBOX",
        "OfficialSandbox",
    );
    if sandbox {
        plan.count("qq_official_sandbox_legacy_compat");
    }
    let mut config = QqOfficialConfig {
        enabled: false,
        sandbox,
        app_id: scalar(
            settings,
            env,
            plan,
            "BOTAGENT_OFFICIAL_APP_ID",
            "OfficialAppId",
        )
        .map(str::to_owned),
        // Only an environment presence marker can nominate a new runtime reference.
        client_secret_ref: env
            .get("BOTAGENT_OFFICIAL_APP_SECRET")
            .map(|_| "${QQ_OFFICIAL_CLIENT_SECRET}".to_owned()),
        ..QqOfficialConfig::default()
    };
    if let Some(url) = env.get("BOTAGENT_OFFICIAL_API_BASE") {
        if trusted_qq_api_origin(url, &config) {
            url.clone_into(&mut config.api_base);
        } else {
            plan.warn(
                "untrusted_custom_endpoint_requires_explicit_opt_in",
                "BOTAGENT_OFFICIAL_API_BASE",
                1,
            );
        }
    }
    if let Some(url) = env.get("BOTAGENT_OFFICIAL_TOKEN_URL") {
        if trusted_qq_token_origin(url) {
            url.clone_into(&mut config.token_url);
        } else {
            plan.warn(
                "untrusted_custom_endpoint_requires_explicit_opt_in",
                "BOTAGENT_OFFICIAL_TOKEN_URL",
                1,
            );
        }
    }
    config
}

pub(super) fn resolve(settings: &Json, env: &Environment, plan: &mut Plan) {
    plan.config.channels.qq_official = qq_official(settings, env, plan);
    if flag(settings, env, plan, "BOTAGENT_FEISHU", "FeishuEnabled") {
        plan.count("feishu_requires_webhook_cutover");
    }
    let mut config = FeishuConfig {
        enabled: false,
        app_id: scalar(settings, env, plan, "BOTAGENT_FEISHU_APP_ID", "FeishuAppId")
            .map(str::to_owned),
        ..FeishuConfig::default()
    };
    if let Some(base) = scalar(
        settings,
        env,
        plan,
        "BOTAGENT_FEISHU_API_BASE",
        "FeishuApiBase",
    ) {
        if trusted_feishu_origin(base) {
            base.clone_into(&mut config.api_base);
        } else {
            plan.warn(
                "untrusted_custom_endpoint_requires_explicit_opt_in",
                "FeishuApiBase",
                1,
            );
        }
    }
    config.app_secret_ref = reference(env, plan, "FEISHU_APP_SECRET", "feishuAppSecret");
    config.encrypt_key_ref = reference(env, plan, "FEISHU_ENCRYPT_KEY", "feishuEncryptKey");
    config.verification_token_ref = reference(
        env,
        plan,
        "FEISHU_VERIFICATION_TOKEN",
        "feishuVerificationToken",
    );
    plan.config.channels.feishu = config;
}

#[cfg(test)]
mod tests {
    use super::boolean;
    #[test]
    fn explicit_false_is_not_a_missing_override() {
        assert_eq!(boolean(" FALSE "), Some(false));
        assert_eq!(boolean("0"), Some(false));
        assert_eq!(boolean("1"), Some(true));
        assert_eq!(boolean("  "), None);
        assert_eq!(boolean("present"), None);
    }
}
