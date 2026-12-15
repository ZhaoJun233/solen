//! Pure Layer 0 network SSRF policy: IPv4/IPv6 CIDR filtering and URL scheme/credential checks.
//!
//! Single source of truth shared by Layer 1 crates (`solen_plugins` and `solen_channels`) without
//! introducing any Layer 1 peer dependencies or IO.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// Pure network-policy validation failures (Fail-Closed).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetPolicyError {
    /// Target URL failed basic syntax checks or lacked a host.
    #[error("invalid URL: {detail}")]
    InvalidUrl {
        /// Safe validation reason.
        detail: String,
    },
    /// URL scheme is not permitted for this transport class.
    #[error("disallowed URL scheme '{scheme}'")]
    DisallowedScheme {
        /// Rejected scheme.
        scheme: String,
    },
    /// Redirect attempted an unsafe protocol downgrade (`https` -> `http`).
    #[error("redirect protocol downgrade from https to http is forbidden")]
    DowngradeRedirectBlocked,
    /// URL contained embedded userinfo (`user:pass@host`), rejected Fail-Closed.
    #[error("embedded credentials in URL are forbidden")]
    EmbeddedCredentialsForbidden,
    /// Resolved or literal IP address falls inside a non-public/reserved CIDR range.
    #[error("target IP address {ip} is blocked by SSRF policy")]
    NonPublicIpBlocked {
        /// Blocked IP address.
        ip: IpAddr,
    },
}

/// Validates that an [`IpAddr`] is globally routable public unicast (Fail-Closed).
///
/// Blocks loopback, unspecified, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local / cloud
/// metadata (`169.254.0.0/16`), multicast, reserved, documentation, ULA (`fc00::/7`), IPv6
/// link-local (`fe80::/10`), NAT64 (`64:ff9b::/96`), Teredo, 6to4, and IPv4-mapped IPv6
/// (`::ffff:0:0/96`) unpacked through the same IPv4 rules.
///
/// # Errors
/// Returns [`NetPolicyError::NonPublicIpBlocked`] when `ip` is non-public.
pub const fn validate_public_ip(ip: IpAddr) -> Result<(), NetPolicyError> {
    match ip {
        IpAddr::V4(v4) => {
            if is_non_public_ipv4(v4) {
                Err(NetPolicyError::NonPublicIpBlocked { ip })
            } else {
                Ok(())
            }
        }
        IpAddr::V6(v6) => {
            if is_non_public_ipv6(v6) {
                Err(NetPolicyError::NonPublicIpBlocked { ip })
            } else {
                Ok(())
            }
        }
    }
}

/// Returns `true` if `v4` falls inside any private, loopback, link-local, CGNAT, documentation,
/// benchmarking, multicast, or reserved IPv4 CIDR block.
#[must_use]
pub const fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let [o0, o1, o2, _o3] = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if o0 == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if o0 == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o0 == 100 && (o1 & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o0 == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local + cloud IMDS 169.254.169.254)
    if o0 == 169 && o1 == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if o0 == 172 && o1 >= 16 && o1 <= 31 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) and 192.0.2.0/24 (TEST-NET-1)
    if o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2) {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast)
    if o0 == 192 && o1 == 88 && o2 == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if o0 == 192 && o1 == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if o0 == 198 && (o1 == 18 || o1 == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2) and 203.0.113.0/24 (TEST-NET-3)
    if (o0 == 198 && o1 == 51 && o2 == 100) || (o0 == 203 && o1 == 0 && o2 == 113) {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    o0 >= 224
}

/// Returns `true` if `v6` falls inside any loopback, unspecified, ULA, link-local, NAT64,
/// Teredo, 6to4, documentation, multicast, or IPv4-mapped non-public range.
#[must_use]
pub const fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, _s6, _s7] = v6.segments();
    // Unspecified (::) and loopback (::1)
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }
    // IPv4-mapped (::ffff:0:0/96): unpack and evaluate through IPv4 rules.
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped_v4);
    }
    // Deprecated IPv4-compatible (::/96)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return true;
    }
    // IPv4-translated (::ffff:0:0:0/96)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0 {
        return true;
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if s0 == 0x0064 && s1 == 0xff9b && ((s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) || s2 == 0x0001)
    {
        return true;
    }
    // Discard-only (100::/64)
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return true;
    }
    // Teredo (2001::/32), benchmarking (2001:2::/48), documentation (2001:db8::/32)
    if s0 == 0x2001 && (s1 == 0 || (s1 == 0x0002 && s2 == 0) || s1 == 0x0db8) {
        return true;
    }
    // 6to4 (2002::/16) can embed private IPv4 addresses.
    if s0 == 0x2002 {
        return true;
    }
    // Unique local (fc00::/7)
    if (s0 & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local (fe80::/10) and deprecated site-local (fec0::/10)
    if (s0 & 0xffc0) == 0xfe80 || (s0 & 0xffc0) == 0xfec0 {
        return true;
    }
    // Multicast (ff00::/8)
    (s0 & 0xff00) == 0xff00
}

/// Validates that an HTTP(S) URL scheme is strictly `"http"` or `"https"` (case-insensitive).
///
/// # Errors
/// Returns [`NetPolicyError::DisallowedScheme`] for any other scheme.
pub fn validate_http_scheme(scheme: &str) -> Result<(), NetPolicyError> {
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        Ok(())
    } else {
        Err(NetPolicyError::DisallowedScheme {
            scheme: scheme.to_owned(),
        })
    }
}

/// Validates that a `WebSocket` URL scheme is strictly `"ws"` or `"wss"` (case-insensitive).
///
/// # Errors
/// Returns [`NetPolicyError::DisallowedScheme`] for any other scheme.
pub fn validate_ws_scheme(scheme: &str) -> Result<(), NetPolicyError> {
    if scheme.eq_ignore_ascii_case("ws") || scheme.eq_ignore_ascii_case("wss") {
        Ok(())
    } else {
        Err(NetPolicyError::DisallowedScheme {
            scheme: scheme.to_owned(),
        })
    }
}

/// Validates an HTTP redirect scheme transition, rejecting non-HTTP(S) schemes and `https` -> `http` downgrades.
///
/// # Errors
/// Returns [`NetPolicyError::DisallowedScheme`] or [`NetPolicyError::DowngradeRedirectBlocked`].
pub fn validate_redirect_transition(
    current_scheme: &str,
    next_scheme: &str,
) -> Result<(), NetPolicyError> {
    validate_http_scheme(next_scheme)?;
    if current_scheme.eq_ignore_ascii_case("https") && next_scheme.eq_ignore_ascii_case("http") {
        return Err(NetPolicyError::DowngradeRedirectBlocked);
    }
    Ok(())
}

/// Rejects embedded credentials (`user:pass@host`) in URLs (Fail-Closed).
///
/// # Errors
/// Returns [`NetPolicyError::EmbeddedCredentialsForbidden`] when username or password is present.
pub const fn validate_no_embedded_credentials(
    username: &str,
    password: Option<&str>,
) -> Result<(), NetPolicyError> {
    if !username.is_empty() || password.is_some() {
        Err(NetPolicyError::EmbeddedCredentialsForbidden)
    } else {
        Ok(())
    }
}

/// Pure static URL prefix + authority syntax check for config validation without requiring external URL crates.
///
/// Validates non-empty, no control/whitespace chars, permitted scheme (`http`/`https` or `ws`/`wss`),
/// non-empty authority, and absence of embedded `@` credentials in the authority segment.
///
/// # Errors
/// Returns [`NetPolicyError`] when syntax, scheme, authority, or credential checks fail.
pub fn validate_static_endpoint_url(
    raw: &str,
    transport: EndpointSchemeKind,
) -> Result<(), NetPolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NetPolicyError::InvalidUrl {
            detail: "URL must not be empty".to_owned(),
        });
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(NetPolicyError::InvalidUrl {
            detail: "URL must not contain whitespace or control characters".to_owned(),
        });
    }
    let Some((scheme, remainder)) = trimmed.split_once("://") else {
        return Err(NetPolicyError::InvalidUrl {
            detail: "URL must include '://' scheme separator".to_owned(),
        });
    };
    match transport {
        EndpointSchemeKind::Http => validate_http_scheme(scheme)?,
        EndpointSchemeKind::WebSocket => validate_ws_scheme(scheme)?,
    }
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(NetPolicyError::InvalidUrl {
            detail: "URL missing host authority".to_owned(),
        });
    }
    if authority.contains('@') {
        return Err(NetPolicyError::EmbeddedCredentialsForbidden);
    }
    Ok(())
}

/// Permitted URL scheme family for [`validate_static_endpoint_url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointSchemeKind {
    /// `http://` or `https://`.
    Http,
    /// `ws://` or `wss://`.
    WebSocket,
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        EndpointSchemeKind, NetPolicyError, validate_http_scheme, validate_no_embedded_credentials,
        validate_public_ip, validate_redirect_transition, validate_static_endpoint_url,
        validate_ws_scheme,
    };

    #[test]
    fn blocks_comprehensive_ipv4_and_ipv6_non_public_cidr_matrix() {
        let blocked_ips = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fc00::1".parse().expect("fc00")),
            IpAddr::V6("fd12:3456:789a::1".parse().expect("fd00")),
            IpAddr::V6("fe80::1".parse().expect("fe80")),
            IpAddr::V6("ff02::1".parse().expect("ff02")),
            IpAddr::V6("::ffff:127.0.0.1".parse().expect("v4-mapped loopback")),
            IpAddr::V6("::ffff:169.254.169.254".parse().expect("v4-mapped imds")),
            IpAddr::V6("::ffff:10.0.0.1".parse().expect("v4-mapped rfc1918")),
            IpAddr::V6("64:ff9b::127.0.0.1".parse().expect("nat64")),
            IpAddr::V6("2001:db8::1".parse().expect("doc v6")),
            IpAddr::V6("2002:0a00:0001::1".parse().expect("6to4")),
        ];
        for ip in blocked_ips {
            assert!(
                matches!(
                    validate_public_ip(ip),
                    Err(NetPolicyError::NonPublicIpBlocked { .. })
                ),
                "expected {ip} to be blocked"
            );
        }

        let public_ips = [
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2606:4700:4700::1111".parse().expect("public v6")),
            IpAddr::V6("::ffff:93.184.216.34".parse().expect("v4-mapped public")),
        ];
        for ip in public_ips {
            assert!(
                validate_public_ip(ip).is_ok(),
                "expected public IP {ip} to be allowed"
            );
        }
    }

    #[test]
    fn validates_schemes_redirects_and_embedded_credentials() {
        assert!(validate_http_scheme("https").is_ok());
        assert!(validate_http_scheme("HTTP").is_ok());
        assert!(matches!(
            validate_http_scheme("file"),
            Err(NetPolicyError::DisallowedScheme { .. })
        ));

        assert!(validate_ws_scheme("ws").is_ok());
        assert!(validate_ws_scheme("wss").is_ok());
        assert!(matches!(
            validate_ws_scheme("http"),
            Err(NetPolicyError::DisallowedScheme { .. })
        ));

        assert!(validate_redirect_transition("http", "https").is_ok());
        assert!(validate_redirect_transition("https", "https").is_ok());
        assert_eq!(
            validate_redirect_transition("https", "http"),
            Err(NetPolicyError::DowngradeRedirectBlocked)
        );
        assert!(matches!(
            validate_redirect_transition("https", "ftp"),
            Err(NetPolicyError::DisallowedScheme { .. })
        ));

        assert!(validate_no_embedded_credentials("", None).is_ok());
        assert_eq!(
            validate_no_embedded_credentials("user", None),
            Err(NetPolicyError::EmbeddedCredentialsForbidden)
        );
        assert_eq!(
            validate_no_embedded_credentials("", Some("pass")),
            Err(NetPolicyError::EmbeddedCredentialsForbidden)
        );

        assert!(
            validate_static_endpoint_url("ws://127.0.0.1:3001/ws", EndpointSchemeKind::WebSocket)
                .is_ok()
        );
        assert!(matches!(
            validate_static_endpoint_url(
                "ws://user:pass@127.0.0.1:3001",
                EndpointSchemeKind::WebSocket
            ),
            Err(NetPolicyError::EmbeddedCredentialsForbidden)
        ));
        assert!(matches!(
            validate_static_endpoint_url("http://127.0.0.1:3001", EndpointSchemeKind::WebSocket),
            Err(NetPolicyError::DisallowedScheme { .. })
        ));
    }
}
