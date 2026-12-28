//! Startup mount-conflict validation and embedded UI smoke tests on the real server boundary.
use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use solen_core::config::SolenConfig;
use solen_storage::{MasterKeySource, SecretCipher, StorageOpenOptions};
use std::collections::BTreeMap;
use tempfile::TempDir;

const TOKEN: &str = "synthetic-control-30001";

fn options() -> StorageOpenOptions {
    let mut vars = BTreeMap::new();
    vars.insert("SOLEN_CONTROL_TOKEN".to_owned(), TOKEN.to_owned());
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(
            MasterKey::new("synthetic-master-key-30001-abcdef0123456789").expect("key"),
        ),
        env_lookup: Some(SecretCipher::map_env_lookup(vars)),
        ..Default::default()
    }
}

fn config(dir: &TempDir) -> SolenConfig {
    let mut config = SolenConfig::default();
    dir.path().clone_into(&mut config.storage.data_dir);
    config.server.port = 0;
    config
}

#[cfg(not(feature = "web-ui"))]
mod headless {
    use super::{SystemClock, TempDir, config, options};
    use reqwest::Client;
    use solen_server::prepare_server_with_config_path;
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn headless_ui_routes_stay_404_and_ui_mount_is_not_reserved() {
        let dir = TempDir::new().expect("tmp");
        let mut cfg = config(&dir);
        cfg.channels.feishu.webhook_path = "/ui".to_owned();
        let server = prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(), None)
            .await
            .expect("headless accepts /ui webhook config");
        let base = format!("http://{}", server.local_addr());
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        let shutdown = server.shutdown_token();
        let task = tokio::spawn(server.run());
        for path in ["/ui", "/ui/", "/web/assets/app-7d1e4b2a.js"] {
            let response = client
                .get(format!("{base}{path}"))
                .send()
                .await
                .expect("response");
            assert_eq!(response.status(), 404, "{path}");
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            assert!(!content_type.contains("text/html"), "{path}");
            let text = response.text().await.expect("body");
            assert!(!text.to_ascii_lowercase().contains("<!doctype"));
        }
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), task)
            .await
            .expect("drain")
            .expect("join")
            .expect("shutdown");
    }
}

#[cfg(feature = "web-ui")]
mod embedded {
    use super::{SystemClock, TempDir, config, options};
    use reqwest::{Client, redirect::Policy};
    use solen_core::config::{ConfigError, SolenConfig};
    use solen_server::{ServerError, prepare_server_with_config_path};
    use std::{path::PathBuf, sync::Arc, time::Duration};
    use tokio_util::sync::CancellationToken;

    fn find_embedded_hashed_js_path() -> String {
        let dist = std::env::var_os("SOLEN_WEB_DIST")
            .filter(|v| !v.is_empty())
            .map_or_else(
                || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../frontend/dist"),
                PathBuf::from,
            );
        let raw =
            std::fs::read_to_string(dist.join("assets-manifest.sha256")).expect("manifest file");
        let rel = raw
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
                line.split_once("  ").map(|(_, path)| path)
            })
            .find(|rel| {
                let is_js = std::path::Path::new(rel)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("js"));
                if !rel.starts_with("assets/") || !is_js {
                    return false;
                }
                let Some((_, name)) = rel.rsplit_once('/') else {
                    return false;
                };
                let Some((stem, _)) = name.rsplit_once('.') else {
                    return false;
                };
                let Some((_, suffix)) = stem.rsplit_once(['-', '.']) else {
                    return false;
                };
                (8..=64).contains(&suffix.len())
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && suffix.bytes().any(|b| b.is_ascii_digit())
            })
            .expect("embedded dist must contain a content-hashed JS asset");
        format!("/web/{rel}")
    }

    async fn assert_conflict(cfg: SolenConfig) {
        let result = Box::pin(prepare_server_with_config_path(
            &cfg,
            Arc::new(SystemClock),
            options(),
            None,
        ))
        .await;
        assert!(
            matches!(
                result,
                Err(ServerError::Config(
                    ConfigError::InvalidChannelSetting { .. }
                ))
            ),
            "expected startup config rejection for conflicting web UI mount"
        );
    }

    #[tokio::test]
    async fn conflicting_channel_mounts_fail_closed_at_startup() {
        let dir = TempDir::new().expect("tmp");
        let mut cfg = config(&dir);
        cfg.channels.feishu.webhook_path = "/ui".to_owned();
        assert_conflict(cfg).await;

        let mut cfg = config(&dir);
        cfg.channels.qq_official.webhook_path = "/ui/nested".to_owned();
        assert_conflict(cfg).await;

        let mut cfg = config(&dir);
        cfg.channels.onebot_v11.reverse_ws_path = "/ui".to_owned();
        assert_conflict(cfg).await;

        let mut cfg = config(&dir);
        cfg.channels.feishu.webhook_path = "/web/assets/extra".to_owned();
        assert_conflict(cfg).await;

        // Non-overlapping mounts remain valid, including names sharing a string prefix.
        let mut cfg = config(&dir);
        cfg.channels.feishu.webhook_path = "/ui-extra".to_owned();
        cfg.channels.onebot_v11.reverse_ws_path = "/channels/onebot/ws".to_owned();
        let server = prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(), None)
            .await
            .expect("non-conflicting mounts accepted");
        let shutdown = server.shutdown_token();
        let task = tokio::spawn(server.run());
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), task)
            .await
            .expect("drain")
            .expect("join")
            .expect("shutdown");
    }

    #[tokio::test]
    async fn embedded_index_and_headers_on_live_server() {
        let dir = TempDir::new().expect("tmp");
        let cfg = config(&dir);
        let server = prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(), None)
            .await
            .expect("prepare");
        let base = format!("http://{}", server.local_addr());
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        let shutdown: CancellationToken = server.shutdown_token();
        let task = tokio::spawn(server.run());

        let redirect = client
            .get(format!("{base}/ui"))
            .send()
            .await
            .expect("redirect");
        assert_eq!(redirect.status(), 308);
        assert_eq!(
            redirect
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok()),
            Some("/ui/")
        );
        assert_eq!(
            redirect
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let index = client
            .get(format!("{base}/ui/"))
            .send()
            .await
            .expect("index");
        assert_eq!(index.status(), 200);
        assert_eq!(
            index
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some(
                "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
            )
        );
        assert_eq!(
            index
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let html = index.text().await.expect("html");
        assert!(html.to_ascii_lowercase().contains("<!doctype html>"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), task)
            .await
            .expect("drain")
            .expect("join")
            .expect("shutdown");
    }

    #[tokio::test]
    async fn embedded_assets_and_api_boundaries_on_live_server() {
        let dir = TempDir::new().expect("tmp");
        let cfg = config(&dir);
        let server = prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(), None)
            .await
            .expect("prepare");
        let base = format!("http://{}", server.local_addr());
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        let shutdown: CancellationToken = server.shutdown_token();
        let task = tokio::spawn(server.run());

        let asset_path = find_embedded_hashed_js_path();
        let asset = client
            .get(format!("{base}{asset_path}"))
            .header("accept-encoding", "gzip")
            .send()
            .await
            .expect("asset");
        assert_eq!(asset.status(), 200);
        assert_eq!(
            asset
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            asset
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );
        let bytes = asset.bytes().await.expect("asset bytes");
        assert_eq!(bytes.get(0..2), Some(&[0x1F, 0x8B][..]));
        assert!(!bytes.is_empty());

        let missing = client
            .get(format!("{base}/web/assets/nope-12345678.js"))
            .send()
            .await
            .expect("missing");
        assert_eq!(missing.status(), 404);
        assert_eq!(
            missing
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let api = client
            .get(format!("{base}/api/v1/status"))
            .send()
            .await
            .expect("api");
        assert_eq!(api.status(), 401);
        assert_eq!(
            api.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
        let health = client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .expect("health");
        assert_eq!(health.status(), 200);

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), task)
            .await
            .expect("drain")
            .expect("join")
            .expect("shutdown");
    }
}
