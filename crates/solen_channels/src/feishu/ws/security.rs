//! Independent WSS security policy and endpoint discovery for the Feishu long connection.
//!
//! The configured HTTPS discovery endpoint and the server-returned signed `wss://` URL have
//! separate trust rules: discovery must use a validated HTTPS origin (no redirects, HTTP 2xx and
//! business `code == 0`), while the WSS URL must use `wss://`, a trusted host (or explicitly
//! opted-in custom endpoints), a public resolved address set, TLS hostname verification and
//! verbatim signed query preservation. Raw URLs, tickets and secrets never enter error strings;
//! the only test escape hatch is a `#[cfg(any(test, feature = "test-support"))]` loopback policy for local mock servers.

use super::super::crypto;
use super::ClientConfig;
use crate::ImageFetchError;
use crate::endpoint_policy::{CustomEndpoints, Endpoint, Purpose};
use crate::media::ImageFetcher;
use aster_forge_http::read_reqwest_body_limited;
use serde_json::Value;
use solen_core::config::{FEISHU_WS_ENDPOINT_PATH, FeishuConfig};
use solen_core::error::SolenError;
use solen_core::net_policy::validate_public_ip;
use solen_core::ports::{SecretStore, SecretValue};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

/// Maximum accepted length of a server-issued signed WebSocket URL.
pub(crate) const MAX_WS_URL_BYTES: usize = 4_096;
/// Maximum accepted endpoint-discovery response body.
pub(crate) const MAX_ENDPOINT_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum resolved addresses attempted per connection.
pub(crate) const MAX_CONNECT_ADDRESSES: usize = 8;
/// Lower bound for server-provided ping intervals (kept testable; static config enforces >= 5).
pub(crate) const MIN_SERVER_INTERVAL_SECS: u64 = 1;
/// Upper bound for server-provided ping / reconnect / nonce intervals in seconds.
pub(crate) const MAX_SERVER_INTERVAL_SECS: u64 = 300;

/// Transport trust mode. Production builds only ever instantiate [`NetworkMode::PublicOnly`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkMode {
    /// Strict production policy: public addresses only, HTTPS discovery, `wss://` + trusted hosts.
    PublicOnly,
    /// Explicit `#[cfg(any(test, feature = "test-support"))]` injection permitting loopback `ws://` mock servers only.
    #[cfg(any(test, feature = "test-support"))]
    LoopbackForTest,
}

/// Network policy applied to endpoint discovery and the long connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkPolicy {
    /// Transport trust mode.
    pub mode: NetworkMode,
    /// Operator opt-in for non-default HTTPS origins and WSS hosts/ports.
    pub allow_custom_endpoints: bool,
}

impl NetworkPolicy {
    /// Strict production policy: trusted Feishu/Lark hosts and default ports only.
    pub(crate) const fn production() -> Self {
        Self {
            mode: NetworkMode::PublicOnly,
            allow_custom_endpoints: false,
        }
    }

    /// Production policy with explicit operator opt-in for custom HTTPS/WSS origins.
    pub(crate) const fn production_custom() -> Self {
        Self {
            mode: NetworkMode::PublicOnly,
            allow_custom_endpoints: true,
        }
    }

    /// Test-only policy accepting loopback mock discovery and plain loopback `ws://`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) const fn loopback_for_test() -> Self {
        Self {
            mode: NetworkMode::LoopbackForTest,
            allow_custom_endpoints: true,
        }
    }

    fn ip_allowed(self, ip: IpAddr) -> bool {
        match self.mode {
            NetworkMode::PublicOnly => validate_public_ip(ip).is_ok(),
            #[cfg(any(test, feature = "test-support"))]
            NetworkMode::LoopbackForTest => ip.is_loopback() || validate_public_ip(ip).is_ok(),
        }
    }
}

/// Validated server-issued WebSocket URL. `raw` is preserved byte-for-byte for the handshake so
/// signed query parameters are never re-encoded.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ValidatedWsUrl {
    /// Original URL string passed through to the WebSocket handshake.
    pub raw: String,
    /// Normalized host used for DNS resolution and TLS hostname verification.
    pub host: String,
    /// Effective TCP port.
    pub port: u16,
    /// Service identifier parsed from the signed query `service_id` (never `device_id`),
    /// carried in application-level Ping frames.
    pub service_id: i32,
}

impl std::fmt::Debug for ValidatedWsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedWsUrl").finish_non_exhaustive()
    }
}

/// Accepted discovery response: validated WSS URL plus the initial dynamic client config.
#[derive(Debug, Clone)]
pub(crate) struct EndpointGrant {
    /// Validated WebSocket URL preserving the signed query string.
    pub ws_url: ValidatedWsUrl,
    /// Server-issued ping/reconnect configuration.
    pub client_config: ClientConfig,
}

fn denied(reason: &'static str) -> SolenError {
    SolenError::PolicyDenied {
        component: "feishu",
        reason,
    }
}

fn transient(detail: &'static str) -> SolenError {
    SolenError::Transient {
        component: "feishu",
        detail: detail.to_owned(),
    }
}

fn cancelled() -> SolenError {
    SolenError::Cancelled {
        component: "feishu",
    }
}

/// Returns `true` for hosts allowed under the built-in Feishu/Lark trust set.
#[must_use]
pub(crate) fn trusted_feishu_ws_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let matches_suffix = |suffix: &str| {
        host == suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    matches_suffix("feishu.cn") || matches_suffix("larksuite.com")
}

/// Validates a server-issued WebSocket URL under `policy` without logging or rewriting it.
///
/// # Errors
/// Returns [`SolenError::PolicyDenied`] for scheme, host, port, path or query violations.
pub(crate) fn validate_ws_url(
    raw: &str,
    policy: NetworkPolicy,
) -> Result<ValidatedWsUrl, SolenError> {
    if raw.is_empty()
        || raw.len() > MAX_WS_URL_BYTES
        || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || raw.contains('#')
        || raw.contains('\\')
    {
        return Err(denied("feishu_ws_url_invalid"));
    }
    let after_scheme = match policy.mode {
        NetworkMode::PublicOnly => raw
            .strip_prefix("wss://")
            .ok_or_else(|| denied("feishu_ws_scheme_rejected"))?,
        #[cfg(any(test, feature = "test-support"))]
        NetworkMode::LoopbackForTest => raw
            .strip_prefix("ws://")
            .or_else(|| raw.strip_prefix("wss://"))
            .ok_or_else(|| denied("feishu_ws_scheme_rejected"))?,
    };
    let authority = after_scheme.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || authority.starts_with(':')
        || authority.ends_with(':')
    {
        return Err(denied("feishu_ws_url_invalid"));
    }
    let url = Url::parse(raw).map_err(|_error| denied("feishu_ws_url_invalid"))?;
    let after_authority = match after_scheme.find(['/', '?']) {
        Some(index) => after_scheme.get(index..).unwrap_or_default(),
        None => "",
    };
    let raw_path = after_authority.split('?').next().unwrap_or_default();
    if !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
        || raw_path.contains("//")
        || raw_path.contains('%')
        || raw_path
            .split('/')
            .skip(1)
            .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(denied("feishu_ws_url_invalid"));
    }
    let host = match url.host().ok_or_else(|| denied("feishu_ws_url_invalid"))? {
        Host::Domain(domain) => {
            let host = domain.to_ascii_lowercase();
            match policy.mode {
                NetworkMode::PublicOnly => {
                    if !policy.allow_custom_endpoints && !trusted_feishu_ws_host(&host) {
                        return Err(denied("feishu_ws_host_untrusted"));
                    }
                }
                #[cfg(any(test, feature = "test-support"))]
                NetworkMode::LoopbackForTest => return Err(denied("feishu_ws_host_untrusted")),
            }
            host
        }
        Host::Ipv4(ip) => {
            validate_ip_literal(ip.into(), policy)?;
            ip.to_string()
        }
        Host::Ipv6(ip) => {
            validate_ip_literal(ip.into(), policy)?;
            ip.to_string()
        }
    };
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| denied("feishu_ws_url_invalid"))?;
    match policy.mode {
        NetworkMode::PublicOnly => {
            if !policy.allow_custom_endpoints && port != 443 {
                return Err(denied("feishu_ws_port_rejected"));
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        NetworkMode::LoopbackForTest => {}
    }
    let service_id = parse_service_id(raw)?;
    Ok(ValidatedWsUrl {
        raw: raw.to_owned(),
        host,
        port,
        service_id,
    })
}

fn validate_ip_literal(ip: IpAddr, policy: NetworkPolicy) -> Result<(), SolenError> {
    match policy.mode {
        NetworkMode::PublicOnly => {
            if !policy.allow_custom_endpoints {
                return Err(denied("feishu_ws_host_untrusted"));
            }
            validate_public_ip(ip).map_err(|_error| denied("feishu_ws_address_rejected"))
        }
        #[cfg(any(test, feature = "test-support"))]
        NetworkMode::LoopbackForTest => {
            if ip.is_loopback() {
                Ok(())
            } else {
                Err(denied("feishu_ws_address_rejected"))
            }
        }
    }
}

fn parse_service_id(raw: &str) -> Result<i32, SolenError> {
    let Some((_, query)) = raw.split_once('?') else {
        return Err(denied("feishu_ws_service_id_missing"));
    };
    let mut found = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key != "service_id" {
            continue;
        }
        if found.is_some()
            || value.is_empty()
            || value.len() > 10
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(denied("feishu_ws_service_id_invalid"));
        }
        let parsed = value
            .parse::<i32>()
            .map_err(|_error| denied("feishu_ws_service_id_invalid"))?;
        if parsed < 0 {
            return Err(denied("feishu_ws_service_id_invalid"));
        }
        found = Some(parsed);
    }
    found.ok_or_else(|| denied("feishu_ws_service_id_missing"))
}

/// Validates that every resolved address is permitted by `policy` (non-empty, all public).
///
/// # Errors
/// Returns [`SolenError::PolicyDenied`] when any address is non-public or the list is empty.
pub(crate) fn validate_resolved_addresses(
    addresses: &[SocketAddr],
    policy: NetworkPolicy,
) -> Result<(), SolenError> {
    if addresses.is_empty() {
        return Err(transient("feishu_ws_dns_empty"));
    }
    for address in addresses {
        if !policy.ip_allowed(address.ip()) {
            return Err(denied("feishu_ws_address_rejected"));
        }
    }
    Ok(())
}

/// Resolves `host:port` and validates every returned address.
///
/// # Errors
/// Returns [`SolenError`] on resolver failure or any non-permitted address.
pub(crate) async fn resolve_ws_addresses(
    host: &str,
    port: u16,
    policy: NetworkPolicy,
) -> Result<Vec<SocketAddr>, SolenError> {
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_error| transient("feishu_ws_dns_failed"))?;
    let addresses: Vec<SocketAddr> = resolved.collect();
    validate_resolved_addresses(&addresses, policy)?;
    Ok(addresses)
}

/// Resolves the configured discovery endpoint URL and validates its origin under `policy`.
///
/// # Errors
/// Returns [`SolenError::PolicyDenied`] for untrusted, non-HTTPS or malformed endpoints.
pub(crate) fn resolve_endpoint_url(
    config: &FeishuConfig,
    policy: NetworkPolicy,
) -> Result<String, SolenError> {
    match policy.mode {
        NetworkMode::PublicOnly => {
            if config.ws_endpoint_url.is_some() {
                let endpoint = Endpoint::parse(
                    &config.resolved_ws_endpoint_url(),
                    Purpose::Feishu,
                    CustomEndpoints(config.allow_custom_endpoints),
                )?;
                Ok(endpoint.base().to_owned())
            } else {
                let endpoint = Endpoint::parse(
                    &config.api_base,
                    Purpose::Feishu,
                    CustomEndpoints(config.allow_custom_endpoints),
                )?;
                Ok(format!("{}{FEISHU_WS_ENDPOINT_PATH}", endpoint.base()))
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        NetworkMode::LoopbackForTest => {
            let raw = config.resolved_ws_endpoint_url();
            let url = Url::parse(&raw).map_err(|_error| denied("feishu_endpoint_url_invalid"))?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path().contains("//")
                || url
                    .path()
                    .split('/')
                    .skip(1)
                    .any(|segment| matches!(segment, "." | ".."))
            {
                return Err(denied("feishu_endpoint_url_invalid"));
            }
            let loopback = match url.host() {
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            if !loopback {
                return Err(denied("feishu_endpoint_untrusted"));
            }
            Ok(raw.trim_end_matches('/').to_owned())
        }
    }
}

/// Resolves the live app secret without caching plaintext in the client structure.
///
/// # Errors
/// Returns [`SolenError::Cancelled`] on shutdown or [`SolenError::PolicyDenied`] when unavailable.
pub(crate) async fn resolve_app_secret(
    store: &dyn SecretStore,
    reference: &str,
    cancel: &CancellationToken,
) -> Result<SecretValue, SolenError> {
    let resolve = store.resolve(reference);
    let resolved = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled()),
        result = resolve => result?,
    };
    resolved
        .filter(|secret| {
            !secret.expose().trim().is_empty() && !secret.expose().chars().any(char::is_control)
        })
        .ok_or_else(|| denied("feishu_ws_secret_unavailable"))
}

fn build_fetcher(policy: NetworkPolicy) -> ImageFetcher {
    match policy.mode {
        NetworkMode::PublicOnly => ImageFetcher::new(),
        #[cfg(any(test, feature = "test-support"))]
        NetworkMode::LoopbackForTest => ImageFetcher::new().with_allow_loopback_for_test(),
    }
}

/// Performs the double-validated discovery POST: HTTP `2xx` and JSON `code == 0` are both required
/// before accepting `data.URL` and `data.ClientConfig`. Redirects are never followed.
///
/// # Errors
/// Returns [`SolenError`] on rejection, transport failure, malformed JSON or invalid URL/config.
pub(crate) async fn fetch_endpoint_grant(
    endpoint_url: &str,
    app_id: &str,
    secret: &SecretValue,
    config: &FeishuConfig,
    policy: NetworkPolicy,
    defaults: ClientConfig,
    cancel: &CancellationToken,
) -> Result<EndpointGrant, SolenError> {
    let url = Url::parse(endpoint_url).map_err(|_error| denied("feishu_endpoint_url_invalid"))?;
    let fetcher = build_fetcher(policy);
    let client = fetcher.build_pinned_client(&url).await.map_err(|error| {
        if matches!(error, ImageFetchError::Policy(_)) {
            denied("feishu_endpoint_untrusted")
        } else {
            transient("feishu_endpoint_unavailable")
        }
    })?;
    let timeout = Duration::from_millis(config.ws_connect_timeout_ms);
    let body = serde_json::json!({
        "AppID": app_id,
        "AppSecret": secret.expose(),
    });
    let request = client
        .post(endpoint_url)
        .timeout(timeout)
        .json(&body)
        .send();
    let response = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled()),
        result = request => result.map_err(|error| {
            if error.is_timeout() {
                SolenError::Timeout { component: "feishu" }
            } else {
                transient("feishu_endpoint_unavailable")
            }
        })?,
    };
    let status = response.status();
    if status.is_redirection() {
        return Err(denied("feishu_endpoint_redirect_rejected"));
    }
    if !status.is_success() {
        return Err(transient("feishu_endpoint_http_status"));
    }
    let limit = config
        .max_http_response_bytes
        .min(MAX_ENDPOINT_RESPONSE_BYTES);
    let bytes = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled()),
        result = read_reqwest_body_limited(response, limit) => {
            result.map_err(|_error| transient("feishu_endpoint_body_failed"))?
        }
    };
    parse_endpoint_response(&bytes, policy, defaults)
}

pub(crate) fn parse_endpoint_response(
    bytes: &[u8],
    policy: NetworkPolicy,
    defaults: ClientConfig,
) -> Result<EndpointGrant, SolenError> {
    let root = crypto::object(bytes).ok_or_else(|| denied("feishu_endpoint_invalid_json"))?;
    if root.get("code").and_then(Value::as_i64) != Some(0) {
        return Err(denied("feishu_endpoint_business_code"));
    }
    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| denied("feishu_endpoint_invalid_data"))?;
    let raw_url = data
        .get("URL")
        .and_then(Value::as_str)
        .filter(|url| !url.is_empty())
        .ok_or_else(|| denied("feishu_endpoint_invalid_data"))?;
    let config_value = data
        .get("ClientConfig")
        .ok_or_else(|| denied("feishu_endpoint_invalid_data"))?;
    let client_config = parse_client_config(config_value, defaults)?;
    let ws_url = validate_ws_url(raw_url, policy)?;
    Ok(EndpointGrant {
        ws_url,
        client_config,
    })
}

fn config_field_i64(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<i64>, SolenError> {
    match object.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| denied("feishu_ws_config_invalid")),
    }
}

fn config_interval(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default_secs: u64,
    min: u64,
    max: u64,
) -> Result<u64, SolenError> {
    let Some(raw) = config_field_i64(object, key)? else {
        return Ok(default_secs);
    };
    let value = u64::try_from(raw).map_err(|_error| denied("feishu_ws_config_invalid"))?;
    if !(min..=max).contains(&value) {
        return Err(denied("feishu_ws_config_invalid"));
    }
    Ok(value)
}

/// Parses `ClientConfig` (`PascalCase` keys from the Go SDK) with bounded interval validation;
/// absent fields keep `defaults`.
///
/// # Errors
/// Returns [`SolenError::PolicyDenied`] for non-object input, wrong types or out-of-range intervals.
pub(crate) fn parse_client_config(
    value: &Value,
    defaults: ClientConfig,
) -> Result<ClientConfig, SolenError> {
    let object = value
        .as_object()
        .ok_or_else(|| denied("feishu_ws_config_invalid"))?;
    let ping_interval_secs = config_interval(
        object,
        "PingInterval",
        defaults.ping_interval_secs,
        MIN_SERVER_INTERVAL_SECS,
        MAX_SERVER_INTERVAL_SECS,
    )?;
    let reconnect_interval_secs = config_interval(
        object,
        "ReconnectInterval",
        defaults.reconnect_interval_secs,
        MIN_SERVER_INTERVAL_SECS,
        MAX_SERVER_INTERVAL_SECS,
    )?;
    let reconnect_nonce_secs = config_interval(
        object,
        "ReconnectNonce",
        defaults.reconnect_nonce_secs,
        0,
        MAX_SERVER_INTERVAL_SECS,
    )?;
    let reconnect_count =
        config_field_i64(object, "ReconnectCount")?.unwrap_or(defaults.reconnect_count);
    Ok(ClientConfig {
        ping_interval_secs,
        reconnect_count,
        reconnect_interval_secs,
        reconnect_nonce_secs,
    })
}

/// Computes reconnection delay in `[ReconnectInterval, ReconnectInterval + ReconnectNonce]` seconds.
#[must_use]
pub(crate) fn reconnect_delay(config: &ClientConfig, seed: u64) -> Duration {
    let interval = config.reconnect_interval_secs.max(1);
    let nonce = config.reconnect_nonce_secs;
    let jitter = if nonce == 0 {
        0
    } else {
        seed.checked_rem(nonce.saturating_add(1)).unwrap_or(0)
    };
    Duration::from_secs(interval.saturating_add(jitter))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn production() -> NetworkPolicy {
        NetworkPolicy::production()
    }

    fn production_custom() -> NetworkPolicy {
        NetworkPolicy::production_custom()
    }

    fn default_config() -> ClientConfig {
        ClientConfig {
            ping_interval_secs: 120,
            reconnect_count: -1,
            reconnect_interval_secs: 5,
            reconnect_nonce_secs: 0,
        }
    }

    #[test]
    fn trusted_hosts_allow_only_official_suffixes() {
        for host in [
            "open.feishu.cn",
            "msg-frontier.feishu.cn",
            "OPEN.LARKSUITE.COM",
            "feishu.cn",
            "larksuite.com",
        ] {
            assert!(trusted_feishu_ws_host(host), "{host}");
        }
        for host in [
            "evilfeishu.cn",
            "open.feishu.cn.evil.example",
            "open.feishu.cn.",
            "example.com",
        ] {
            assert!(!trusted_feishu_ws_host(host), "{host}");
        }
    }

    #[test]
    fn production_wss_url_is_validated_and_preserved_verbatim() {
        let raw = "wss://open.feishu.cn/ws/v2?fpid=1&device_id=dev-1&service_id=12345&ticket=aB%2Fc%3D&access_key=key";
        let validated = validate_ws_url(raw, production()).expect("valid wss url");
        assert_eq!(validated.raw, raw);
        assert!(!format!("{validated:?}").contains("ticket"));
        assert_eq!(validated.host, "open.feishu.cn");
        assert_eq!(validated.port, 443);
        assert_eq!(validated.service_id, 12_345);

        for bad in [
            "ws://open.feishu.cn/ws?service_id=1",
            "http://open.feishu.cn/ws?service_id=1",
            "WSS://open.feishu.cn/ws?service_id=1",
            "wss://evil.example.com/ws?service_id=1",
            "wss://open.feishu.cn.evil.example/ws?service_id=1",
            "wss://user:pass@open.feishu.cn/ws?service_id=1",
            "wss://open.feishu.cn:8443/ws?service_id=1",
            "wss://open.feishu.cn:0/ws?service_id=1",
            "wss://open.feishu.cn/a/../ws?service_id=1",
            "wss://open.feishu.cn//ws?service_id=1",
            "wss://open.feishu.cn/ws?service_id=1#frag",
            "wss://open.feishu.cn/ws?service_id=1\\x",
            "wss://open.feishu.cn/ws?ticket=1",
            "wss://open.feishu.cn/ws?service_id=abc",
            "wss://open.feishu.cn/ws?service_id=1&service_id=2",
            "wss://open.feishu.cn/ws?service_id=99999999999",
            "wss://127.0.0.1/ws?service_id=1",
            "wss://[::1]/ws?service_id=1",
            "wss://open.feishu.cn/ws?service_id=1 ",
            "wss://open.feishu.cn/ws?service_id=1\n",
        ] {
            assert!(validate_ws_url(bad, production()).is_err(), "{bad}");
        }
        assert!(validate_ws_url("", production()).is_err());
        let oversized = format!(
            "wss://open.feishu.cn/ws?service_id=1&t={}",
            "a".repeat(MAX_WS_URL_BYTES)
        );
        assert!(validate_ws_url(&oversized, production()).is_err());
    }

    #[test]
    fn custom_and_loopback_policies_have_explicit_boundaries() {
        let custom = validate_ws_url(
            "wss://custom.example.com:8443/ws?service_id=7",
            production_custom(),
        )
        .expect("custom public host");
        assert_eq!(custom.port, 8443);
        // Custom opt-in still blocks non-public IP literals.
        assert!(
            validate_ws_url("wss://127.0.0.1:8443/ws?service_id=7", production_custom()).is_err()
        );
        assert!(validate_ws_url("wss://10.0.0.1/ws?service_id=7", production_custom()).is_err());
        assert!(
            validate_ws_url(
                "wss://[::ffff:127.0.0.1]/ws?service_id=7",
                production_custom()
            )
            .is_err()
        );

        let loopback = NetworkPolicy::loopback_for_test();
        let ok = validate_ws_url(
            "ws://127.0.0.1:18080/ws?service_id=42&ticket=sign",
            loopback,
        )
        .expect("loopback ws");
        assert_eq!(ok.raw, "ws://127.0.0.1:18080/ws?service_id=42&ticket=sign");
        assert_eq!(ok.host, "127.0.0.1");
        assert_eq!(ok.port, 18_080);
        assert_eq!(ok.service_id, 42);
        assert!(validate_ws_url("ws://93.184.216.34:80/ws?service_id=1", loopback).is_err());
        assert!(validate_ws_url("ws://example.com:80/ws?service_id=1", loopback).is_err());
        assert!(validate_ws_url("http://127.0.0.1:80/ws?service_id=1", loopback).is_err());
    }

    #[test]
    fn resolved_addresses_must_all_be_permitted() {
        let public = SocketAddr::from(([93, 184, 216, 34], 443));
        let private = SocketAddr::from(([10, 0, 0, 1], 443));
        let loopback = SocketAddr::from(([127, 0, 0, 1], 443));
        assert!(validate_resolved_addresses(&[public], production()).is_ok());
        assert!(validate_resolved_addresses(&[public, private], production()).is_err());
        assert!(validate_resolved_addresses(&[public, loopback], production()).is_err());
        assert!(validate_resolved_addresses(&[], production()).is_err());
        assert!(
            validate_resolved_addresses(&[loopback], NetworkPolicy::loopback_for_test()).is_ok()
        );
        assert!(
            validate_resolved_addresses(&[loopback, public], NetworkPolicy::loopback_for_test())
                .is_ok()
        );
    }

    #[test]
    fn endpoint_url_resolution_requires_https_and_trusted_origin() {
        let config = FeishuConfig {
            allow_custom_endpoints: false,
            ..FeishuConfig::default()
        };
        assert_eq!(
            resolve_endpoint_url(&config, production()).expect("default endpoint"),
            "https://open.feishu.cn/callback/ws/endpoint"
        );
        let explicit = FeishuConfig {
            ws_endpoint_url: Some("https://open.larksuite.com/custom/ws".to_owned()),
            ..FeishuConfig::default()
        };
        assert_eq!(
            resolve_endpoint_url(&explicit, production()).expect("explicit endpoint"),
            "https://open.larksuite.com/custom/ws"
        );
        let rejected = FeishuConfig {
            api_base: "http://open.feishu.cn".to_owned(),
            ..FeishuConfig::default()
        };
        assert!(resolve_endpoint_url(&rejected, production()).is_err());
        let untrusted = FeishuConfig {
            api_base: "https://example.com".to_owned(),
            ..FeishuConfig::default()
        };
        assert!(resolve_endpoint_url(&untrusted, production()).is_err());
        let custom = FeishuConfig {
            api_base: "https://example.com".to_owned(),
            allow_custom_endpoints: true,
            ..FeishuConfig::default()
        };
        assert_eq!(
            resolve_endpoint_url(&custom, production_custom()).expect("custom endpoint"),
            "https://example.com/callback/ws/endpoint"
        );
        let loopback = FeishuConfig {
            api_base: "http://127.0.0.1:9000".to_owned(),
            ..FeishuConfig::default()
        };
        assert_eq!(
            resolve_endpoint_url(&loopback, NetworkPolicy::loopback_for_test())
                .expect("loopback endpoint"),
            "http://127.0.0.1:9000/callback/ws/endpoint"
        );
        assert!(resolve_endpoint_url(&loopback, production()).is_err());
        let loopback_evil = FeishuConfig {
            api_base: "http://93.184.216.34:9000".to_owned(),
            ..FeishuConfig::default()
        };
        assert!(resolve_endpoint_url(&loopback_evil, NetworkPolicy::loopback_for_test()).is_err());
    }

    #[test]
    fn endpoint_response_requires_code_zero_url_and_valid_config() {
        let policy = production();
        let defaults = default_config();
        let good = br#"{"code":0,"msg":"ok","data":{"URL":"wss://open.feishu.cn/ws/v2?service_id=99&ticket=t","ClientConfig":{"PingInterval":60,"ReconnectCount":2,"ReconnectInterval":3,"ReconnectNonce":4}}}"#;
        let grant = parse_endpoint_response(good, policy, defaults).expect("valid grant");
        assert_eq!(grant.ws_url.service_id, 99);
        assert_eq!(
            grant.client_config,
            ClientConfig {
                ping_interval_secs: 60,
                reconnect_count: 2,
                reconnect_interval_secs: 3,
                reconnect_nonce_secs: 4,
            }
        );
        let bad_cases: [&[u8]; 6] = [
            br#"{"code":10003,"msg":"invalid","data":{}}"#.as_slice(),
            br#"{"code":0,"data":{"URL":"ws://open.feishu.cn/ws?service_id=1","ClientConfig":{}}}"#
                .as_slice(),
            br#"{"code":0,"data":{"URL":"wss://open.feishu.cn/ws?service_id=1"}}"#.as_slice(),
            br#"{"code":0,"data":{"ClientConfig":{}}}"#.as_slice(),
            br#"{"code":0,"code":0,"data":{}}"#.as_slice(),
            b"not json".as_slice(),
        ];
        for bad in bad_cases {
            assert!(
                parse_endpoint_response(bad, policy, defaults).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn client_config_validation_bounds_and_defaults() {
        let defaults = default_config();
        let parsed = parse_client_config(
            &serde_json::json!({"PingInterval": 1, "ReconnectCount": 0}),
            defaults,
        )
        .expect("partial config");
        assert_eq!(parsed.ping_interval_secs, 1);
        assert_eq!(parsed.reconnect_count, 0);
        assert_eq!(parsed.reconnect_interval_secs, 5);
        assert_eq!(parsed.reconnect_nonce_secs, 0);
        let negative = parse_client_config(
            &serde_json::json!({"ReconnectCount": -1, "ReconnectNonce": 300}),
            defaults,
        )
        .expect("negative count");
        assert_eq!(negative.reconnect_count, -1);
        assert_eq!(negative.reconnect_nonce_secs, 300);
        for bad in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({"PingInterval": 0}),
            serde_json::json!({"PingInterval": 301}),
            serde_json::json!({"PingInterval": 1.5}),
            serde_json::json!({"PingInterval": "60"}),
            serde_json::json!({"ReconnectInterval": 0}),
            serde_json::json!({"ReconnectNonce": -1}),
            serde_json::json!({"ReconnectCount": 1.0}),
            serde_json::json!({"ReconnectCount": "2"}),
        ] {
            assert!(parse_client_config(&bad, defaults).is_err(), "{bad}");
        }
    }

    #[test]
    fn reconnect_delay_keeps_jitter_bounds_and_is_deterministic() {
        let fixed = ClientConfig {
            reconnect_interval_secs: 2,
            reconnect_nonce_secs: 0,
            ..default_config()
        };
        for seed in [0_u64, 1, 99, u64::MAX] {
            assert_eq!(reconnect_delay(&fixed, seed), Duration::from_secs(2));
        }
        let jittered = ClientConfig {
            reconnect_interval_secs: 2,
            reconnect_nonce_secs: 5,
            ..default_config()
        };
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0_u64..40 {
            let delay = reconnect_delay(&jittered, seed);
            assert!(delay >= Duration::from_secs(2));
            assert!(delay <= Duration::from_secs(7));
            assert_eq!(delay, reconnect_delay(&jittered, seed));
            seen.insert(delay);
        }
        assert!(seen.len() > 1, "jitter should vary across seeds");
    }
}
