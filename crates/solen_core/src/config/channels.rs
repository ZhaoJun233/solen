//! IM channel adapter configuration DTOs and Fail-Closed validation.

use serde::{Deserialize, Serialize};

use super::{ConfigError, SolenConfig};
use crate::content::MAX_INLINE_IMAGE_BYTES;
use crate::net_policy::{EndpointSchemeKind, validate_static_endpoint_url};
use crate::redaction::mask_secret_presence;

/// Maximum allowed `WebSocket` / HTTP channel frame size (`16 MiB`).
pub const MAX_CHANNEL_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Default `OneBot` v11 reverse `WebSocket` mount path.
pub const DEFAULT_ONEBOT_REVERSE_WS_PATH: &str = "/channels/onebot/ws";
/// Official `Feishu` long-connection endpoint-discovery path appended to `api_base`.
pub const FEISHU_WS_ENDPOINT_PATH: &str = "/callback/ws/endpoint";
/// Hard ceiling for the `Feishu` long-connection event ACK deadline (`3s`, including write margin).
pub const FEISHU_MAX_ACK_TIMEOUT_MS: u64 = 3_000;

/// Transport connection mode for the `OneBot` v11 channel adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OneBotConnectionMode {
    /// Active outbound client `WebSocket` connection to `NapCat` / `OneBot`.
    #[default]
    ForwardWs,
    /// Passive reverse `WebSocket` server mounted on `solen_control`.
    ReverseWs,
    /// Outbound HTTP API only (no `WebSocket` event loop).
    HttpOnly,
}

/// Static configuration for the `OneBot` v11 (`NapCat`) channel under `[channels.onebot_v11]`.
///
/// Custom `Debug` redacts `access_token_ref` so secrets or reference names never leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OneBotV11Config {
    /// Whether the `OneBot` v11 adapter is active.
    pub enabled: bool,
    /// Transport mode (`forward_ws`, `reverse_ws`, or `http_only`).
    pub mode: OneBotConnectionMode,
    /// Forward `WebSocket` endpoint (`ws://` or `wss://`), required when `mode == forward_ws`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    /// Route path mounted on `solen_control` when `mode == reverse_ws` (default `"/channels/onebot/ws"`).
    pub reverse_ws_path: String,
    /// Optional `OneBot` v11 HTTP API base URL (`http://` or `https://`) for `send_*_msg` and `get_msg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_api_url: Option<String>,
    /// Dual-track secret reference (`${ENV_VAR}` or `secrets` table key) for Bearer/`access_token` auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_ref: Option<String>,
    /// Optional expected bot `self_id` used to drop self-echo messages before first heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_id: Option<String>,
    /// Initial reconnect backoff in milliseconds (`>= 50`, default `1000`).
    pub reconnect_initial_ms: u64,
    /// Maximum reconnect backoff ceiling in milliseconds (`>= reconnect_initial_ms`, default `30000`).
    pub reconnect_max_ms: u64,
    /// Maximum silence/heartbeat interval in seconds before marking the adapter not ready (`>= 5`, default `60`).
    pub heartbeat_timeout_secs: u64,
    /// Hard maximum inbound `WebSocket` frame byte ceiling to prevent OOM (default `1 MiB`).
    pub max_ws_frame_bytes: usize,
    /// Hard maximum HTTP API response body byte ceiling (default `1 MiB`).
    pub max_http_response_bytes: usize,
    /// Per-call HTTP API timeout in milliseconds (`>= 500`, default `10000`).
    pub http_timeout_ms: u64,
    /// Maximum characters per outbound platform message chunk (default `2000`).
    pub max_outbound_chars: usize,
    /// Hard byte limit for on-demand in-memory image fetches (`1..=5 MiB`, default `5 MiB`).
    pub max_image_bytes: usize,
    /// Whether to resolve quoted `reply` segments via `get_msg` when configured (default `true`).
    pub fetch_quote_context: bool,
}

impl Default for OneBotV11Config {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: OneBotConnectionMode::ForwardWs,
            ws_url: None,
            reverse_ws_path: DEFAULT_ONEBOT_REVERSE_WS_PATH.to_owned(),
            http_api_url: None,
            access_token_ref: None,
            self_id: None,
            reconnect_initial_ms: 1_000,
            reconnect_max_ms: 30_000,
            heartbeat_timeout_secs: 60,
            max_ws_frame_bytes: 1024 * 1024,
            max_http_response_bytes: 1024 * 1024,
            http_timeout_ms: 10_000,
            max_outbound_chars: 2_000,
            max_image_bytes: MAX_INLINE_IMAGE_BYTES,
            fetch_quote_context: true,
        }
    }
}

impl std::fmt::Debug for OneBotV11Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneBotV11Config")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("ws_url", &self.ws_url)
            .field("reverse_ws_path", &self.reverse_ws_path)
            .field("http_api_url", &self.http_api_url)
            .field(
                "access_token_ref",
                &mask_secret_presence(self.access_token_ref.as_deref()),
            )
            .field("self_id", &self.self_id)
            .field("reconnect_initial_ms", &self.reconnect_initial_ms)
            .field("reconnect_max_ms", &self.reconnect_max_ms)
            .field("heartbeat_timeout_secs", &self.heartbeat_timeout_secs)
            .field("max_ws_frame_bytes", &self.max_ws_frame_bytes)
            .field("max_http_response_bytes", &self.max_http_response_bytes)
            .field("http_timeout_ms", &self.http_timeout_ms)
            .field("max_outbound_chars", &self.max_outbound_chars)
            .field("max_image_bytes", &self.max_image_bytes)
            .field("fetch_quote_context", &self.fetch_quote_context)
            .finish()
    }
}

/// Ingress transport mode for the `Feishu` channel adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeishuConnectionMode {
    /// Passive HTTP webhook callback mounted on `solen_control`.
    #[default]
    Webhook,
    /// Active outbound `WebSocket` long connection (no webhook route is mounted).
    LongConnection,
}

/// Static `FeishuConfig` webhook / long-connection settings; credentials are resolved only at startup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches in the public TOML schema"
)]
pub struct FeishuConfig {
    /// Enable this platform adapter.
    pub enabled: bool,
    /// Ingress transport (`webhook` or `long_connection`); modes are mutually exclusive.
    pub mode: FeishuConnectionMode,
    /// Literal callback mount path (webhook mode only).
    pub webhook_path: String,
    /// HTTPS API origin.
    pub api_base: String,
    /// Explicitly trust custom HTTPS origins.
    pub allow_custom_endpoints: bool,
    /// Optional HTTPS endpoint that exchanges app credentials for a WSS URL (`long_connection` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_endpoint_url: Option<String>,
    /// Long-connection WSS handshake timeout in milliseconds (`>= 500`, default `10000`).
    pub ws_connect_timeout_ms: u64,
    /// Hard maximum inbound long-connection frame byte ceiling (default `1 MiB`).
    pub ws_max_frame_bytes: usize,
    /// Hard maximum reassembled long-connection message byte ceiling (`>= ws_max_frame_bytes`, default `4 MiB`).
    pub ws_max_message_bytes: usize,
    /// Application-level binary Ping interval in seconds (`>= 5`, default `120`).
    pub ws_ping_interval_secs: u64,
    /// Pong deadline after each Ping in seconds (`>= 1`, default `5`).
    pub ws_pong_timeout_secs: u64,
    /// Event ACK deadline in milliseconds (`<= 3000`, default `2500`).
    pub ws_ack_timeout_ms: u64,
    /// Initial reconnect backoff in milliseconds (`>= 50`, default `1000`).
    pub ws_reconnect_initial_ms: u64,
    /// Maximum reconnect backoff ceiling in milliseconds (`>= ws_reconnect_initial_ms`, default `30000`).
    pub ws_reconnect_max_ms: u64,
    /// Platform application identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Application secret reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_secret_ref: Option<String>,
    /// Event encryption key reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypt_key_ref: Option<String>,
    /// Challenge verification token reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_token_ref: Option<String>,
    /// Optional explicit bot identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_open_id: Option<String>,
    /// Opt in to plaintext verification instead of encryption.
    pub allow_unencrypted_verification_token: bool,
    /// Accepted signature clock skew in seconds.
    pub replay_window_secs: u64,
    /// Whole callback deadline in milliseconds.
    pub webhook_deadline_ms: u64,
    /// URL verification deadline in milliseconds.
    pub challenge_deadline_ms: u64,
    /// Maximum inbound payload size.
    pub max_webhook_body_bytes: usize,
    /// Maximum upstream response size.
    pub max_http_response_bytes: usize,
    /// Upstream request timeout in milliseconds.
    pub http_timeout_ms: u64,
    /// Actor enrichment deadline in milliseconds.
    pub enrichment_timeout_ms: u64,
    /// Chunk character ceiling.
    pub max_outbound_chars: usize,
    /// Single image byte limit.
    pub max_image_bytes: usize,
    /// Image count limit per message.
    pub max_images_per_message: usize,
    /// Resolve same-conversation quotes.
    pub fetch_quote_context: bool,
}
impl Default for FeishuConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: FeishuConnectionMode::Webhook,
            webhook_path: "/channels/feishu/webhook".to_owned(),
            api_base: "https://open.feishu.cn".to_owned(),
            allow_custom_endpoints: false,
            ws_endpoint_url: None,
            ws_connect_timeout_ms: 10_000,
            ws_max_frame_bytes: 1024 * 1024,
            ws_max_message_bytes: 4 * 1024 * 1024,
            ws_ping_interval_secs: 120,
            ws_pong_timeout_secs: 5,
            ws_ack_timeout_ms: 2_500,
            ws_reconnect_initial_ms: 1_000,
            ws_reconnect_max_ms: 30_000,
            app_id: None,
            app_secret_ref: None,
            encrypt_key_ref: None,
            verification_token_ref: None,
            bot_open_id: None,
            allow_unencrypted_verification_token: false,
            replay_window_secs: 300,
            webhook_deadline_ms: 2_500,
            challenge_deadline_ms: 800,
            max_webhook_body_bytes: 262_144,
            max_http_response_bytes: 1_048_576,
            http_timeout_ms: 10_000,
            enrichment_timeout_ms: 3_000,
            max_outbound_chars: 3_000,
            max_image_bytes: 5_242_880,
            max_images_per_message: 4,
            fetch_quote_context: true,
        }
    }
}
impl FeishuConfig {
    /// Resolves the long-connection endpoint-discovery URL (`ws_endpoint_url` or `api_base` + path).
    #[must_use]
    pub fn resolved_ws_endpoint_url(&self) -> String {
        self.ws_endpoint_url.clone().unwrap_or_else(|| {
            format!(
                "{}{FEISHU_WS_ENDPOINT_PATH}",
                self.api_base.trim_end_matches('/')
            )
        })
    }
}
impl std::fmt::Debug for FeishuConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeishuConfig")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field(
                "app_secret_ref",
                &mask_secret_presence(self.app_secret_ref.as_deref()),
            )
            .field(
                "encrypt_key_ref",
                &mask_secret_presence(self.encrypt_key_ref.as_deref()),
            )
            .field(
                "verification_token_ref",
                &mask_secret_presence(self.verification_token_ref.as_deref()),
            )
            .finish_non_exhaustive()
    }
}
/// Static `QqOfficialConfig` webhook settings; credentials are resolved only at startup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches in the public TOML schema"
)]
pub struct QqOfficialConfig {
    /// Enable this platform adapter.
    pub enabled: bool,
    /// Ingress transport; only `webhook` is supported.
    pub mode: String,
    /// Literal callback mount path.
    pub webhook_path: String,
    /// Legacy sandbox compatibility.
    pub sandbox: bool,
    /// HTTPS API origin.
    pub api_base: String,
    /// HTTPS token endpoint.
    pub token_url: String,
    /// Explicitly trust custom HTTPS origins.
    pub allow_custom_endpoints: bool,
    /// Platform application identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Platform client secret reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// Accepted signature clock skew in seconds.
    pub replay_window_secs: u64,
    /// Whole callback deadline in milliseconds.
    pub webhook_deadline_ms: u64,
    /// Maximum passive reply lifetime in seconds.
    pub group_passive_window_secs: u64,
    /// Maximum inbound payload size.
    pub max_webhook_body_bytes: usize,
    /// Maximum upstream response size.
    pub max_http_response_bytes: usize,
    /// Upstream request timeout in milliseconds.
    pub http_timeout_ms: u64,
    /// Actor enrichment deadline in milliseconds.
    pub enrichment_timeout_ms: u64,
    /// Chunk character ceiling.
    pub max_outbound_chars: usize,
    /// Single image byte limit.
    pub max_image_bytes: usize,
    /// Image count limit per message.
    pub max_images_per_message: usize,
    /// Strip outbound links.
    pub strip_links: bool,
    /// Permit outbound Markdown.
    pub enable_markdown: bool,
}
impl Default for QqOfficialConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "webhook".to_owned(),
            webhook_path: "/channels/qq-official/webhook".to_owned(),
            sandbox: false,
            api_base: "https://api.bot.qq.com".to_owned(),
            token_url: "https://api.bot.qq.com/app/getAppAccessToken".to_owned(),
            allow_custom_endpoints: false,
            app_id: None,
            client_secret_ref: None,
            replay_window_secs: 300,
            webhook_deadline_ms: 2_500,
            group_passive_window_secs: 3_600,
            max_webhook_body_bytes: 262_144,
            max_http_response_bytes: 1_048_576,
            http_timeout_ms: 10_000,
            enrichment_timeout_ms: 3_000,
            max_outbound_chars: 1_500,
            max_image_bytes: 5_242_880,
            max_images_per_message: 4,
            strip_links: true,
            enable_markdown: false,
        }
    }
}
impl std::fmt::Debug for QqOfficialConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QqOfficialConfig")
            .field("enabled", &self.enabled)
            .field(
                "client_secret_ref",
                &mask_secret_presence(self.client_secret_ref.as_deref()),
            )
            .finish_non_exhaustive()
    }
}
/// Top-level `[channels]` configuration grouping IM channel adapters and extension slots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChannelsConfig {
    /// Production `OneBot` v11 (`NapCat`) adapter settings.
    pub onebot_v11: OneBotV11Config,
    /// Feishu / Lark Open Platform webhook adapter.
    pub feishu: FeishuConfig,
    /// Reserved extension slot for QQ Official Open Platform (`official:` trust domain).
    pub qq_official: QqOfficialConfig,
}

impl SolenConfig {
    pub(super) fn validate_channels(&self) -> Result<(), ConfigError> {
        validate_onebot_v11(&self.channels.onebot_v11)?;
        let ChannelsConfig {
            onebot_v11: ob,
            feishu: f,
            qq_official: q,
        } = &self.channels;
        let feishu_webhook = f.mode == FeishuConnectionMode::Webhook;
        if feishu_webhook {
            validate_channel_mount_path(&f.webhook_path)?;
        }
        validate_channel_mount_path(&q.webhook_path)?;
        let mut paths = std::collections::BTreeSet::new();
        for (active, path) in [
            (
                ob.enabled && ob.mode == OneBotConnectionMode::ReverseWs,
                &ob.reverse_ws_path,
            ),
            (f.enabled && feishu_webhook, &f.webhook_path),
            (q.enabled, &q.webhook_path),
        ] {
            if active && !paths.insert(path) {
                return Err(invalid_channel("duplicate channel mount"));
            }
        }
        validate_webhooks(f, q, self.engine.inbound_dedup_ttl_secs)
    }
}

fn invalid_channel(detail: &str) -> ConfigError {
    ConfigError::InvalidChannelSetting {
        detail: detail.to_owned(),
    }
}
fn valid_reference(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("${") {
        return rest.strip_suffix('}').is_some_and(|name| {
            !name.is_empty()
                && name.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                })
        });
    }
    !value.is_empty()
        && value.trim() == value
        && value.len() <= 128
        && !value.chars().any(char::is_control)
}
fn validate_origin(url: &str, trusted: &[&str]) -> Result<(), ConfigError> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(invalid_channel("HTTPS endpoint required"));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if validate_static_endpoint_url(url, EndpointSchemeKind::Http).is_err()
        || url.trim() != url
        || rest.contains(['?', '#', '\\'])
        || rest.split('/').any(|s| matches!(s, "." | ".."))
        || (!trusted.is_empty() && !trusted.iter().any(|h| host.eq_ignore_ascii_case(h)))
    {
        return Err(invalid_channel("invalid or untrusted webhook endpoint"));
    }
    Ok(())
}
/// Returns whether an API base is safe to import without custom endpoint opt-in.
#[must_use]
pub fn trusted_feishu_origin(url: &str) -> bool {
    validate_origin(url, &["open.feishu.cn", "open.larksuite.com"]).is_ok()
}

/// Only the legacy sandbox may import the sandbox hostname.
#[must_use]
pub fn trusted_qq_api_origin(url: &str, config: &QqOfficialConfig) -> bool {
    validate_origin(
        url,
        if config.sandbox {
            &[
                "api.bot.qq.com",
                "api.sgroup.qq.com",
                "sandbox.api.sgroup.qq.com",
            ]
        } else {
            &["api.bot.qq.com", "api.sgroup.qq.com"]
        },
    )
    .is_ok()
}

/// Credential exchange has a smaller trust set than message delivery.
#[must_use]
pub fn trusted_qq_token_origin(url: &str) -> bool {
    validate_origin(url, &["api.bot.qq.com", "bots.qq.com"]).is_ok()
}

fn validate_feishu_transport(f: &FeishuConfig) -> Result<(), ConfigError> {
    if !(4_096..=16_777_216).contains(&f.max_http_response_bytes)
        || !(500..=60_000).contains(&f.http_timeout_ms)
        || !(200..=15_000).contains(&f.enrichment_timeout_ms)
        || !(100..=4_000).contains(&f.max_outbound_chars)
        || !(1..=5_242_880).contains(&f.max_image_bytes)
        || !(0..=8).contains(&f.max_images_per_message)
    {
        return Err(invalid_channel("FeishuConfig invalid limit"));
    }
    match f.mode {
        FeishuConnectionMode::Webhook => {
            if !(30..=600).contains(&f.replay_window_secs)
                || !(500..=2_900).contains(&f.webhook_deadline_ms)
                || !(200..=950).contains(&f.challenge_deadline_ms)
                || !(4_096..=1_048_576).contains(&f.max_webhook_body_bytes)
            {
                return Err(invalid_channel(
                    "FeishuConfig invalid webhook mode or limit",
                ));
            }
        }
        FeishuConnectionMode::LongConnection => {
            if f.allow_unencrypted_verification_token
                || !(500..=60_000).contains(&f.ws_connect_timeout_ms)
                || !(4_096..=MAX_CHANNEL_FRAME_BYTES).contains(&f.ws_max_frame_bytes)
                || !(4_096..=MAX_CHANNEL_FRAME_BYTES).contains(&f.ws_max_message_bytes)
                || f.ws_max_message_bytes < f.ws_max_frame_bytes
                || !(5..=300).contains(&f.ws_ping_interval_secs)
                || !(1..=60).contains(&f.ws_pong_timeout_secs)
                || !(500..=FEISHU_MAX_ACK_TIMEOUT_MS).contains(&f.ws_ack_timeout_ms)
                || f.ws_reconnect_initial_ms < 50
                || f.ws_reconnect_max_ms < f.ws_reconnect_initial_ms
            {
                return Err(invalid_channel(
                    "FeishuConfig invalid long_connection mode or limit",
                ));
            }
            if let Some(url) = &f.ws_endpoint_url {
                if f.allow_custom_endpoints {
                    validate_origin(url, &[])?;
                } else if !trusted_feishu_origin(url) {
                    return Err(invalid_channel(
                        "invalid or untrusted Feishu long-connection endpoint",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_feishu(f: &FeishuConfig, ttl: i64) -> Result<(), ConfigError> {
    validate_feishu_transport(f)?;
    if f.allow_custom_endpoints {
        validate_origin(&f.api_base, &[])?;
    } else if !trusted_feishu_origin(&f.api_base) {
        return Err(invalid_channel("invalid or untrusted Feishu endpoint"));
    }
    for value in [
        &f.app_secret_ref,
        &f.encrypt_key_ref,
        &f.verification_token_ref,
    ]
    .into_iter()
    .flatten()
    {
        if !valid_reference(value) {
            return Err(invalid_channel("invalid webhook credential reference"));
        }
    }
    if f.allow_unencrypted_verification_token && f.encrypt_key_ref.is_some() {
        return Err(invalid_channel("plaintext and encrypted modes conflict"));
    }
    let feishu_webhook_credentials_missing = f.mode == FeishuConnectionMode::Webhook
        && if f.allow_unencrypted_verification_token {
            f.verification_token_ref.is_none()
        } else {
            f.encrypt_key_ref.is_none()
        };
    if f.enabled
        && (ttl < 28_800
            || f.app_id.as_deref().is_none_or(|v| v.trim().is_empty())
            || f.app_secret_ref.is_none()
            || feishu_webhook_credentials_missing)
    {
        return Err(invalid_channel("invalid Feishu credentials or retention"));
    }
    Ok(())
}

fn validate_webhooks(f: &FeishuConfig, q: &QqOfficialConfig, ttl: i64) -> Result<(), ConfigError> {
    validate_feishu(f, ttl)?;
    if q.mode != "webhook"
        || !(30..=600).contains(&q.replay_window_secs)
        || !(500..=2_900).contains(&q.webhook_deadline_ms)
        || !(60..=3_600).contains(&q.group_passive_window_secs)
        || !(4_096..=1_048_576).contains(&q.max_webhook_body_bytes)
        || !(4_096..=16_777_216).contains(&q.max_http_response_bytes)
        || !(500..=60_000).contains(&q.http_timeout_ms)
        || !(200..=15_000).contains(&q.enrichment_timeout_ms)
        || !(100..=2_000).contains(&q.max_outbound_chars)
        || !(1..=5_242_880).contains(&q.max_image_bytes)
        || !(0..=8).contains(&q.max_images_per_message)
    {
        return Err(invalid_channel("QqOfficialConfig invalid mode or limit"));
    }
    if q.allow_custom_endpoints {
        validate_origin(&q.api_base, &[])?;
        validate_origin(&q.token_url, &[])?;
    } else if !trusted_qq_api_origin(&q.api_base, q) || !trusted_qq_token_origin(&q.token_url) {
        return Err(invalid_channel("invalid or untrusted QQ endpoint"));
    }
    if let Some(value) = &q.client_secret_ref
        && !valid_reference(value)
    {
        return Err(invalid_channel("invalid webhook credential reference"));
    }
    if q.enabled
        && (ttl < 7200
            || q.app_id.as_deref().is_none_or(|v| v.trim().is_empty())
            || q.client_secret_ref.is_none())
    {
        return Err(invalid_channel("invalid QQ credentials or retention"));
    }
    Ok(())
}
pub(super) fn validate_onebot_v11(ob: &OneBotV11Config) -> Result<(), ConfigError> {
    if ob.reconnect_initial_ms < 50 || ob.reconnect_max_ms < ob.reconnect_initial_ms {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "onebot_v11 reconnect_initial_ms (>= 50) must be <= reconnect_max_ms"
                .to_owned(),
        });
    }
    if ob.heartbeat_timeout_secs < 5 || ob.http_timeout_ms < 500 {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "onebot_v11 heartbeat_timeout_secs >= 5 and http_timeout_ms >= 500 required"
                .to_owned(),
        });
    }
    if ob.max_ws_frame_bytes < 4_096
        || ob.max_ws_frame_bytes > MAX_CHANNEL_FRAME_BYTES
        || ob.max_http_response_bytes < 4_096
        || ob.max_http_response_bytes > MAX_CHANNEL_FRAME_BYTES
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: format!(
                "onebot_v11 frame/http bounds must be in 4096..={MAX_CHANNEL_FRAME_BYTES}"
            ),
        });
    }
    if ob.max_outbound_chars < 100
        || ob.max_outbound_chars > 10_000
        || ob.max_image_bytes == 0
        || ob.max_image_bytes > MAX_INLINE_IMAGE_BYTES
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: format!(
                "onebot_v11 max_outbound_chars (100..=10000) or max_image_bytes (1..={MAX_INLINE_IMAGE_BYTES}) out of range"
            ),
        });
    }
    if let Some(ws_url) = &ob.ws_url {
        validate_static_endpoint_url(ws_url, EndpointSchemeKind::WebSocket).map_err(|err| {
            ConfigError::InvalidChannelSetting {
                detail: format!("onebot_v11.ws_url invalid: {err}"),
            }
        })?;
    }
    if let Some(http_url) = &ob.http_api_url {
        validate_static_endpoint_url(http_url, EndpointSchemeKind::Http).map_err(|err| {
            ConfigError::InvalidChannelSetting {
                detail: format!("onebot_v11.http_api_url invalid: {err}"),
            }
        })?;
    }
    validate_channel_mount_path(&ob.reverse_ws_path)?;
    validate_onebot_enabled_requirements(ob)
}
/// Validate a literal mount disjoint from all control routes.
/// # Errors
/// Returns a static configuration error for dynamic, ambiguous or reserved paths.
pub fn validate_channel_mount_path(path: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/')
        || matches!(
            path,
            "/" | "/healthz" | "/readyz" | "/metrics" | "/web/assets" | "/api" | "/api/v1"
        )
        || path.starts_with("/api/v1/")
        || path.starts_with("/web/assets/")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        || path
            .split('/')
            .skip(1)
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(ConfigError::InvalidChannelSetting {
            detail: "channel mount path must be a non-reserved literal route".to_owned(),
        });
    }
    Ok(())
}

fn validate_onebot_enabled_requirements(ob: &OneBotV11Config) -> Result<(), ConfigError> {
    if !ob.enabled {
        return Ok(());
    }
    match ob.mode {
        OneBotConnectionMode::ForwardWs => {
            if ob
                .ws_url
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail: "onebot_v11.ws_url is required when enabled in forward_ws mode"
                        .to_owned(),
                });
            }
        }
        OneBotConnectionMode::ReverseWs => {
            if ob
                .access_token_ref
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail:
                        "onebot_v11.access_token_ref is required in reverse_ws mode (Fail-Closed)"
                            .to_owned(),
                });
            }
        }
        OneBotConnectionMode::HttpOnly => {
            if ob
                .http_api_url
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(ConfigError::InvalidChannelSetting {
                    detail: "onebot_v11.http_api_url is required when enabled in http_only mode"
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
}
