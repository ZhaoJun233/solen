//! Credential-bearing endpoint validation. Only a configured origin can authorize a first hop.
use solen_core::{error::SolenError, net_policy::validate_public_ip};
use url::{Host, Url};

/// Platform and credential purpose must match, even for built-in domains.
#[derive(Clone, Copy)]
pub enum Purpose {
    /// Feishu auth, messaging and media.
    Feishu,
    /// QQ app secret exchange.
    QqAuth,
    /// QQ messaging.
    QqApi,
    /// Explicit legacy sandbox.
    QqSandbox,
}
/// Validated API base, without trailing slash.
pub struct Endpoint(String);
/// Custom destinations require explicit operator consent.
#[derive(Clone, Copy, Default)]
pub struct CustomEndpoints(pub bool);
fn denied() -> SolenError {
    SolenError::PolicyDenied {
        component: "channels",
        reason: "untrusted_endpoint",
    }
}
impl Endpoint {
    /// # Errors
    /// Rejects ambiguous paths, non-public literals and untrusted origins.
    pub fn parse(
        raw: &str,
        purpose: Purpose,
        allow_custom_endpoints: CustomEndpoints,
    ) -> Result<Self, SolenError> {
        let url = Url::parse(raw).map_err(|_error| denied())?;
        let authority = raw.strip_prefix("https://").ok_or_else(denied)?;
        if raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || raw.contains(['@', '\\', '%', '?', '#'])
            || authority
                .split('/')
                .next()
                .is_none_or(|s| s.is_empty() || s.ends_with(':'))
            || authority
                .strip_suffix('/')
                .unwrap_or(authority)
                .split('/')
                .any(|s| matches!(s, "" | "." | ".."))
            || url.port() == Some(0)
        {
            return Err(denied());
        }
        match url.host().ok_or_else(denied)? {
            Host::Ipv4(ip) => validate_public_ip(ip.into()).map_err(|_error| denied())?,
            Host::Ipv6(ip) => validate_public_ip(ip.into()).map_err(|_error| denied())?,
            Host::Domain(_) => {}
        }
        let origin = url.origin().ascii_serialization();
        match (purpose, origin.as_str()) {
            (Purpose::Feishu, "https://open.feishu.cn" | "https://open.larksuite.com")
            | (Purpose::QqAuth | Purpose::QqApi, "https://api.bot.qq.com") => {}
            (Purpose::QqAuth, "https://bots.qq.com")
            | (Purpose::QqApi, "https://api.sgroup.qq.com")
            | (Purpose::QqSandbox, "https://sandbox.api.sgroup.qq.com") => {
                aster_forge_logging::warn!("legacy_qq_endpoint");
            }
            _ if allow_custom_endpoints.0 => {}
            _ => return Err(denied()),
        }
        Ok(Self(url.as_str().trim_end_matches('/').to_owned()))
    }
    /// Canonical configured base for appending fixed paths and validated identifiers.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.0
    }
    #[cfg(test)]
    pub(crate) fn local(addr: std::net::SocketAddr) -> Self {
        assert!(addr.ip().is_loopback());
        Self(format!("http://{addr}"))
    }
    #[cfg(test)]
    pub(crate) fn test_http_host(host: &str, port: u16) -> Self {
        Self(format!("http://{host}:{port}"))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scopes() {
        for url in ["https://open.feishu.cn", "https://open.larksuite.com/"] {
            assert!(Endpoint::parse(url, Purpose::Feishu, CustomEndpoints(false)).is_ok());
        }
        for url in [
            "https://open.feishu.cn.example.com",
            "https://open.feishu.cn:444",
            "https://api.bot.qq.com",
        ] {
            assert!(Endpoint::parse(url, Purpose::Feishu, CustomEndpoints(false)).is_err());
        }
        assert!(
            Endpoint::parse(
                "https://bots.qq.com",
                Purpose::QqAuth,
                CustomEndpoints(false)
            )
            .is_ok()
        );
        assert!(
            Endpoint::parse(
                "https://bots.qq.com",
                Purpose::QqApi,
                CustomEndpoints(false)
            )
            .is_err()
        );
        assert!(
            Endpoint::parse(
                "https://sandbox.api.sgroup.qq.com",
                Purpose::QqSandbox,
                CustomEndpoints(false)
            )
            .is_ok()
        );
        assert!(
            Endpoint::parse(
                "https://example.com:8443/api",
                Purpose::Feishu,
                CustomEndpoints(true)
            )
            .is_ok()
        );
        for url in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/?secret=x",
            "https://example.com#x",
            "https://example.com/../x",
            "https://example.com/%2e%2e/x",
            "https://example.com//",
            "https://127.0.0.1",
            "https://[::1]",
        ] {
            assert!(
                Endpoint::parse(url, Purpose::Feishu, CustomEndpoints(true)).is_err(),
                "{url}"
            );
        }
    }
}
