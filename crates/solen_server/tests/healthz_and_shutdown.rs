//! Integration tests verifying real `solend` startup via `AsterRuntime` on both IPv4 and IPv6
//! loopback addresses, real `SolenStorage` WAL + `aster-fs` lock wiring, live TCP `/healthz`,
//! `/readyz` (real component aggregation), `/metrics`, `/web/assets/*` 404, and deterministic
//! graceful shutdown with `wal_checkpoint(PASSIVE)`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use solen_core::config::{EnvOverrides, PortPolicy, SolenConfig};
use solen_server::prepare_server_with_storage_options;
use solen_storage::{MasterKeySource, StorageOpenOptions};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn test_storage_options() -> StorageOpenOptions {
    let key = MasterKey::new("solen-server-test-master-key-10001-abcdef0123456789")
        .expect("valid test master key");
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(key),
        ..StorageOpenOptions::default()
    }
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to bound solend listener");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write HTTP request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read HTTP response");
    String::from_utf8(response).expect("utf-8 HTTP response")
}

#[tokio::test]
async fn solend_serves_healthz_readyz_metrics_and_shuts_down_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(tmp.path().to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    let mut config = SolenConfig::default();
    // This scenario explicitly exercises the opt-out public scrape endpoint.
    config.server.metrics_require_auth = false;
    let config = config
        .finalize(&env, PortPolicy::AllowEphemeral)
        .expect("ephemeral ipv4 config");
    let server =
        prepare_server_with_storage_options(&config, Arc::new(SystemClock), test_storage_options())
            .await
            .expect("prepare solend ipv4");
    let addr = server.local_addr();
    let shutdown = server.shutdown_token();

    let server_task = tokio::spawn(async move { server.run().await });

    let health = http_get(addr, "/healthz").await;
    assert!(
        health.starts_with("HTTP/1.1 200 OK"),
        "unexpected health response: {health}"
    );
    assert!(
        health
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let (_, body) = health.split_once("\r\n\r\n").expect("HTTP body separator");
    let json: serde_json::Value = serde_json::from_str(body).expect("healthz JSON");
    assert_eq!(
        json.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(
        json.get("service").and_then(serde_json::Value::as_str),
        Some("solend")
    );

    let ready = http_get(addr, "/readyz").await;
    assert!(
        ready.starts_with("HTTP/1.1 200 OK"),
        "unexpected ready response: {ready}"
    );
    let (_, ready_body) = ready.split_once("\r\n\r\n").expect("ready body");
    let ready_json: serde_json::Value = serde_json::from_str(ready_body).expect("readyz json");
    assert_eq!(
        ready_json.pointer("/components/storage"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        ready_json.pointer("/components/providers"),
        Some(&serde_json::json!(true))
    );

    let metrics = http_get(addr, "/metrics").await;
    assert!(
        metrics.starts_with("HTTP/1.1 200 OK"),
        "unexpected metrics response: {metrics}"
    );

    let missing = http_get(addr, "/web/assets/does-not-exist.js").await;
    assert!(
        missing.starts_with("HTTP/1.1 404 Not Found"),
        "missing web asset must return 404, got: {missing}"
    );

    shutdown.cancel();
    let finished = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("solend should shut down cleanly within 5s")
        .expect("server task join");
    assert!(
        finished.is_ok(),
        "graceful shutdown returned error: {finished:?}"
    );
}

#[tokio::test]
async fn solend_binds_ipv6_loopback_and_shuts_down_gracefully() {
    let tmp = TempDir::new().expect("tempdir");
    let env = EnvOverrides {
        bind_host: Some("::1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(tmp.path().to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    let config = SolenConfig::default()
        .finalize(&env, PortPolicy::AllowEphemeral)
        .expect("ephemeral ipv6 config");
    let server =
        prepare_server_with_storage_options(&config, Arc::new(SystemClock), test_storage_options())
            .await
            .expect("prepare solend ipv6");
    let addr = server.local_addr();
    assert!(addr.is_ipv6(), "expected IPv6 bound address, got {addr}");
    let shutdown = server.shutdown_token();

    let server_task = tokio::spawn(async move { server.run().await });

    let health = http_get(addr, "/healthz").await;
    assert!(
        health.starts_with("HTTP/1.1 200 OK"),
        "unexpected IPv6 health response: {health}"
    );

    shutdown.cancel();
    let finished = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("IPv6 solend should shut down cleanly within 5s")
        .expect("IPv6 server task join");
    assert!(
        finished.is_ok(),
        "IPv6 graceful shutdown returned error: {finished:?}"
    );
}
