//! Default-off `test-support` feature: origin-scoped synthetic HTTP transport routes for
//! daemon-level offline MCP tests.
//!
//! `solen_server` constructs its own `SsrfSafeHttpClient::new()` during startup and MCP hot
//! reload, so integration tests cannot inject a transport directly. Routes registered here
//! intercept only their exact registered origin, and only after the normal SSRF URL/IP/DNS
//! validation has passed. The whole module is compiled out unless `test-support` is enabled
//! (dev-dependencies only), so release binaries never contain a synthetic transport hook.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, RwLock};

use solen_core::ports::BoxFuture;
use url::Url;

use crate::ssrf::{SsrfError, SsrfTestHop, SsrfTestHopReply, TestHttpTransport};

type RouteMap = BTreeMap<String, Arc<dyn TestHttpTransport>>;

static ROUTES: LazyLock<RwLock<RouteMap>> = LazyLock::new(|| RwLock::new(BTreeMap::new()));
static ROUTER: LazyLock<Arc<dyn TestHttpTransport>> =
    LazyLock::new(|| Arc::new(RoutedTestTransport));

fn origin_key(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!("{}://{host}:{port}", url.scheme()))
}

/// Registers (or replaces) the synthetic transport for one exact origin.
///
/// `origin_url` may be any URL sharing the target scheme/host/port; matching uses
/// `scheme://host:port`, so path and query are ignored.
///
/// # Errors
/// Returns [`SsrfError::InvalidUrl`] if `origin_url` is malformed or lacks a host/port.
pub fn register_origin_transport(
    origin_url: &str,
    transport: Arc<dyn TestHttpTransport>,
) -> Result<(), SsrfError> {
    let parsed = Url::parse(origin_url).map_err(|parse_err| SsrfError::InvalidUrl {
        detail: format!("malformed synthetic route URL: {parse_err}"),
    })?;
    let key = origin_key(&parsed).ok_or_else(|| SsrfError::InvalidUrl {
        detail: "synthetic route URL missing host or port".to_owned(),
    })?;
    match ROUTES.write() {
        Ok(mut routes) => {
            routes.insert(key, transport);
            Ok(())
        }
        Err(poisoned) => {
            poisoned.into_inner().insert(key, transport);
            Ok(())
        }
    }
}

/// Removes every registered synthetic route, restoring production transport behavior.
pub fn clear_origin_transports() {
    match ROUTES.write() {
        Ok(mut routes) => routes.clear(),
        Err(poisoned) => poisoned.into_inner().clear(),
    }
}

pub(crate) fn router() -> Arc<dyn TestHttpTransport> {
    Arc::clone(&ROUTER)
}

struct RoutedTestTransport;

impl TestHttpTransport for RoutedTestTransport {
    fn handles(&self, url: &Url) -> bool {
        origin_key(url)
            .is_some_and(|key| ROUTES.read().is_ok_and(|routes| routes.contains_key(&key)))
    }

    fn send_hop(&self, hop: SsrfTestHop) -> BoxFuture<'_, Result<SsrfTestHopReply, SsrfError>> {
        Box::pin(async move {
            let route = origin_key(&hop.url).and_then(|key| {
                ROUTES
                    .read()
                    .ok()
                    .and_then(|routes| routes.get(&key).cloned())
            });
            let transport = route.ok_or_else(|| SsrfError::InvalidUrl {
                detail: "no synthetic transport registered for origin".to_owned(),
            })?;
            transport.send_hop(hop).await
        })
    }
}
