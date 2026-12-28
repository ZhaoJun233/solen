//! Integration tests verifying real `solend` startup via `AsterRuntime` on both IPv4 and IPv6
//! loopback addresses, real `SolenStorage` WAL + `aster-fs` lock wiring, live TCP `/healthz`,
//! `/readyz` (real component aggregation), `/metrics`, `/web/assets/*` 404, and deterministic
//! graceful shutdown with `wal_checkpoint(TRUNCATE)`.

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
async fn solend_rejects_invalid_provider_routes_before_storage_or_network_io() {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    upstream.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}", upstream.local_addr().expect("address"));
    let valid = r#"{ provider_id = "mock" }"#;
    let blank = r#"{ provider_id = "mock", model = "  " }"#;
    let mixed = format!("{blank}, {valid}");
    let marker = "synthetic-provider-value-10001";
    for (id, base, chain, expected) in [
        (" mock ", url.as_str(), valid, "surrounding whitespace"),
        ("mock", "http://127.0.0.1:bad", valid, "base_url"),
        (
            "mock",
            "https://xn--.example/?tenant=synthetic-provider-value-10001",
            valid,
            "base_url",
        ),
        (
            "mock",
            "https://example.com/?tenant=synthetic-provider-value-10001\"\nbase_url=\"duplicate",
            valid,
            "TOML",
        ),
        (
            "mock",
            &url,
            mixed.as_str(),
            "candidate model must not be blank",
        ),
        ("mock", &url, blank, "candidate model must not be blank"),
    ] {
        let tmp = TempDir::new().expect("tempdir");
        let config = tmp.path().join("config.toml");
        let text = format!(
            r#"
[storage]
data_dir = "data"
[[providers]]
id = "{id}"
kind = "openai_compatible"
base_url = "{base}"
default_model = "default"
api_key_ref = "${{TEST_PROVIDER_KEY}}"
[models]
default = [{chain}]
"#
        );
        std::fs::write(&config, text).expect("config");
        let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_solend"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("SOLEN_") {
                daemon.env_remove(name);
            }
        }
        let result = daemon
            .current_dir(tmp.path())
            .env("TEST_PROVIDER_KEY", marker)
            .arg("--config")
            .arg(&config)
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(Duration::from_secs(10), result)
            .await
            .expect("startup timeout")
            .expect("solend");
        assert!(!out.status.success());
        let output = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!output.contains(marker));
        assert!(output.contains(expected), "{output}");
        assert!(!tmp.path().join("data").exists());
        assert_eq!(
            upstream.accept().expect_err("no upstream IO").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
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
