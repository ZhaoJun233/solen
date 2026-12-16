use super::{Error, Json, Plan, Result, field, string};
use solen_core::config::{LogLevel, OneBotConnectionMode};
use solen_core::net_policy::{EndpointSchemeKind, validate_static_endpoint_url};
use std::collections::BTreeMap;
use std::path::Path;

const MAPPED: &str = "BOTAGENT_HEALTH_PORT HEALTH_PORT BOTAGENT_DATA_DIR BOTAGENT_VERBOSE BOTAGENT_BASE_URL OPENAI_BASE_URL BOTAGENT_MODEL OPENAI_MODEL BOTAGENT_API_KEY OPENAI_API_KEY BOTAGENT_FAST_MODEL BOTAGENT_FAST_REPLY BOTAGENT_MODEL_TIMEOUT_SECONDS BOTAGENT_QQ_ONEBOT_PROTOCOL BOTAGENT_QQ_ONEBOT_URL BOTAGENT_QQ_ONEBOT_TOKEN BOTAGENT_QQ_UIN BOTAGENT_PERSONA BOTAGENT_CONCURRENCY BOTAGENT_MAX_CONTEXT BOTAGENT_GROUP_INTERJECTION_PROBABILITY BOTAGENT_GROUP_INTERJECTION_COOLDOWN BOTAGENT_GROUP_CONTINUATION_WAIT BOTAGENT_WEB_SEARCH BOTAGENT_SEARCH_MAX_RESULTS BOTAGENT_SEARCH_TIMEOUT BOTAGENT_MCP_ENABLED BOTAGENT_MCP_SERVERS BOTAGENT_ZBA_TOKEN BOTAGENT_PANEL_TOKEN BOTAGENT_WHITELIST BOTAGENT_WHITELIST_GROUPS BOTAGENT_WHITELIST_PRIVATES BOTAGENT_OFFICIAL BOTAGENT_OFFICIAL_APP_ID BOTAGENT_OFFICIAL_APP_SECRET BOTAGENT_OFFICIAL_SANDBOX BOTAGENT_OFFICIAL_API_BASE BOTAGENT_OFFICIAL_TOKEN_URL BOTAGENT_OFFICIAL_WHITELIST_GROUPS BOTAGENT_OFFICIAL_WHITELIST_PRIVATES BOTAGENT_FEISHU_WHITELIST BOTAGENT_FEISHU_WHITELIST_GROUPS BOTAGENT_FEISHU_WHITELIST_PRIVATES BOTAGENT_FEISHU BOTAGENT_FEISHU_APP_ID BOTAGENT_FEISHU_API_BASE BOTAGENT_FEISHU_APP_SECRET BOTAGENT_FEISHU_ENCRYPT_KEY BOTAGENT_FEISHU_VERIFICATION_TOKEN";
const RETIRED: &str = "BOTAGENT_STICKERS BOTAGENT_ENABLE_POKE BOTAGENT_ENABLE_VOICE TTS_ MINIMAX_ BOTAGENT_AGENT BOTAGENT_PANEL_DEPLOY BOTAGENT_HEALTH_REPORT BOTAGENT_DEPLOY_ NAPCAT_ BOTAGENT_FEISHU_LONG_CONNECTION BOTAGENT_OFFICIAL_APP_SECRET_FILE BOTAGENT_OFFICIAL_PLUGINS_DIR BOTAGENT_OFFICIAL_PLUGIN_RELEASE_PREFIX BOTAGENT_OFFICIAL_RELEASES_ROOT";

pub(super) struct Environment(BTreeMap<String, String>);

fn parse_value(raw: &str) -> Result<String> {
    let value = raw.trim();
    if value.contains("$(") || value.contains('`') {
        return Err(Error::InvalidConfig);
    }
    if let Some(quote @ ('\'' | '"')) = value.chars().next() {
        let mut escaped = false;
        for (offset, ch) in value.char_indices().skip(1) {
            if ch == quote && !escaped {
                let (quoted, trailing) = value.split_at(offset.saturating_add(1));
                if !trailing.trim().is_empty() && !trailing.trim().starts_with('#') {
                    return Err(Error::InvalidConfig);
                }
                return if quote == '"' {
                    serde_json::from_str(quoted).map_err(|_err| Error::InvalidConfig)
                } else {
                    Ok(quoted.trim_matches(quote).into())
                };
            }
            escaped = ch == '\\' && !escaped;
        }
        return Err(Error::InvalidConfig);
    }
    Ok(value
        .split_once('#')
        .map_or(value, |(v, _)| v.trim_end())
        .to_owned())
}

pub(super) fn safe_url(url: &str, kind: EndpointSchemeKind) -> bool {
    !url.contains(['?', '#', '\\']) && validate_static_endpoint_url(url, kind).is_ok()
}
impl Environment {
    pub(super) fn load(path: Option<&Path>, plan: &mut Plan) -> Result<Self> {
        let mut values = BTreeMap::new();
        let Some(path) = path else {
            return Ok(Self(values));
        };
        let raw = std::fs::read_to_string(path)?;
        for line in raw
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let (key, raw) = line.split_once('=').ok_or(Error::InvalidConfig)?;
            let key = key.trim();
            if key.is_empty()
                || !key.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || i != 0 && b.is_ascii_digit()
                })
            {
                return Err(Error::InvalidConfig);
            }
            let mut value = parse_value(raw)?;
            if MAPPED.split_whitespace().any(|s| s == key) {
                plan.report.env_mapping.mapped_keys.push(key.to_owned());
                if matches!(
                    key,
                    "BOTAGENT_API_KEY"
                        | "OPENAI_API_KEY"
                        | "BOTAGENT_QQ_ONEBOT_TOKEN"
                        | "BOTAGENT_PANEL_TOKEN"
                        | "BOTAGENT_ZBA_TOKEN"
                        | "BOTAGENT_OFFICIAL_APP_SECRET"
                        | "BOTAGENT_FEISHU_APP_SECRET"
                        | "BOTAGENT_FEISHU_ENCRYPT_KEY"
                        | "BOTAGENT_FEISHU_VERIFICATION_TOKEN"
                ) && !value.trim().is_empty()
                {
                    value = "present".into();
                }
                values.insert(key.into(), value);
            } else if matches!(
                key,
                "TZ" | "BOTAGENT_ZBA_ALLOW_LOOPBACK" | "BOTAGENT_MOOD_TTL"
            ) || RETIRED.split_whitespace().any(|s| key.starts_with(s))
            {
                plan.report.env_mapping.retired_keys.push(key.to_owned());
            } else {
                plan.report.env_mapping.unknown_keys.push(key.to_owned());
                plan.count("unknown_env_key_skipped");
            }
        }
        Ok(Self(values))
    }
    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|v| v.trim()).filter(|v| !v.is_empty())
    }
    pub(super) fn enabled(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
    }
    pub(super) fn bound(
        &self,
        key: &str,
        scale: i64,
        min: i64,
        max: i64,
        plan: &mut Plan,
    ) -> Option<u64> {
        let s = self.get(key)?;
        let Ok(value) = s.parse::<i64>() else {
            plan.warn("invalid_numeric_setting", key, 1);
            return None;
        };
        let n = value.saturating_mul(scale);
        if n < min || n > max {
            plan.warn("setting_clamped", key, 1);
        }
        Some(n.clamp(min, max).unsigned_abs())
    }
    pub(super) fn configure(&self, settings: &Json, plan: &mut Plan) -> Result<()> {
        if let Some(raw) = self
            .get("BOTAGENT_HEALTH_PORT")
            .or_else(|| self.get("HEALTH_PORT"))
        {
            if let Some(port) = raw.parse::<u16>().ok().filter(|v| *v > 0) {
                plan.config.server.port = port;
            } else {
                plan.count("invalid_health_port_defaulted");
            }
        }
        if self.enabled("BOTAGENT_VERBOSE") {
            plan.config.logging.level = LogLevel::Debug;
        }
        if self
            .get("BOTAGENT_PANEL_TOKEN")
            .or_else(|| self.get("BOTAGENT_ZBA_TOKEN"))
            .is_some()
        {
            plan.config.server.control_token_ref = Some("${SOLEN_CONTROL_TOKEN}".into());
            plan.count("rotate_control_token_min_16_bytes");
        }
        let persona = string(settings, "BotPersona");
        if !persona.trim().is_empty() {
            plan.config.engine.system_prompt = persona.into();
        } else if let Some(value) = self.get("BOTAGENT_PERSONA") {
            plan.config.engine.system_prompt = value.into();
        }
        if let Some(n) = self.bound("BOTAGENT_CONCURRENCY", 1, 1, 64, plan) {
            plan.config.engine.max_inflight_turns =
                usize::try_from(n).map_err(|_err| Error::InvalidConfig)?;
        }
        if let Some(n) = self.bound("BOTAGENT_MAX_CONTEXT", 1, 4, 100, plan) {
            plan.config.engine.recent_window_messages =
                usize::try_from(n).map_err(|_err| Error::InvalidConfig)?;
        }
        if let Some(n) = self.bound("BOTAGENT_GROUP_INTERJECTION_PROBABILITY", 1, 0, 20, plan) {
            plan.config.engine.group_interjection_probability =
                u8::try_from(n).map_err(|_err| Error::InvalidConfig)?;
        }
        if let Some(n) = self.bound(
            "BOTAGENT_GROUP_INTERJECTION_COOLDOWN",
            1,
            30,
            i64::from(u32::MAX),
            plan,
        ) {
            plan.config.engine.group_interjection_cooldown_secs =
                u32::try_from(n).map_err(|_err| Error::InvalidConfig)?;
        }
        if let Some(n) = self.bound("BOTAGENT_GROUP_CONTINUATION_WAIT", 1000, 0, 5000, plan) {
            plan.config.engine.group_debounce_ms = n;
        }
        if let Some(n) = self.bound("BOTAGENT_SEARCH_MAX_RESULTS", 1, 1, 20, plan) {
            plan.config.tools.builtin.websearch.max_results =
                usize::try_from(n).map_err(|_err| Error::InvalidConfig)?;
        }
        plan.config.tools.builtin.websearch.enabled = self.enabled("BOTAGENT_WEB_SEARCH");
        plan.config.tools.builtin.websearch.timeout_ms =
            self.bound("BOTAGENT_SEARCH_TIMEOUT", 1000, 1000, 60000, plan);
        self.onebot(plan)?;
        // Never persist the legacy settings blob: it can contain arbitrary plugin credentials.
        for key in ["BotPersona", "FastReply", "FastModel"] {
            let value = field(settings, key);
            if (key == "FastReply" && value.is_boolean())
                || (key != "FastReply" && value.is_string())
            {
                plan.insert(
                    "settings",
                    vec![
                        "*".into(),
                        key.into(),
                        value.to_string().into(),
                        plan.now.into(),
                    ],
                );
            }
        }
        Ok(())
    }
    fn onebot(&self, plan: &mut Plan) -> Result<()> {
        let ob = &mut plan.config.channels.onebot_v11;
        ob.mode = match self
            .get("BOTAGENT_QQ_ONEBOT_PROTOCOL")
            .unwrap_or("ForwardWebSocket")
            .to_ascii_lowercase()
            .as_str()
        {
            "forwardwebsocket" => OneBotConnectionMode::ForwardWs,
            "reversewebsocket" => OneBotConnectionMode::ReverseWs,
            "http" => OneBotConnectionMode::HttpOnly,
            _ => return Err(Error::InvalidConfig),
        };
        ob.self_id = self.get("BOTAGENT_QQ_UIN").map(str::to_owned);
        ob.access_token_ref = self
            .get("BOTAGENT_QQ_ONEBOT_TOKEN")
            .map(|_| "${ONEBOT_ACCESS_TOKEN}".into());
        if let Some(url) = self.get("BOTAGENT_QQ_ONEBOT_URL") {
            let kind = match ob.mode {
                OneBotConnectionMode::HttpOnly => EndpointSchemeKind::Http,
                OneBotConnectionMode::ReverseWs if url.starts_with("http") => {
                    EndpointSchemeKind::Http
                }
                OneBotConnectionMode::ForwardWs | OneBotConnectionMode::ReverseWs => {
                    EndpointSchemeKind::WebSocket
                }
            };
            if !safe_url(url, kind) {
                return Err(Error::InvalidConfig);
            }
            match kind {
                EndpointSchemeKind::Http => ob.http_api_url = Some(url.into()),
                EndpointSchemeKind::WebSocket => ob.ws_url = Some(url.into()),
            }
        }
        ob.enabled = match ob.mode {
            OneBotConnectionMode::ForwardWs | OneBotConnectionMode::HttpOnly => {
                self.get("BOTAGENT_QQ_ONEBOT_URL").is_some()
            }
            OneBotConnectionMode::ReverseWs => ob.access_token_ref.is_some(),
        };
        Ok(())
    }
}
