//! Exercise the daemon entrypoint without mutating the test runner's environment.
use super::{Client, Duration, TOKEN, TempDir, check, json};
use std::net::TcpListener;
use tokio::process::Command;

#[tokio::test]
async fn reload_mcp_uses_startup_overrides() {
    // An omitted port alone would pass validation using the built-in nonzero default.
    for content in ["[storage]\ndata_dir = ''", "[server]\nport = 0"] {
        let dir = TempDir::new().expect("tmp");
        std::fs::write(dir.path().join("config.toml"), content).expect("write config");
        let addr = TcpListener::bind("127.0.0.1:0")
            .expect("reserve port")
            .local_addr()
            .expect("address");
        let mut daemon = Command::new(env!("CARGO_BIN_EXE_solend"))
            .current_dir(dir.path())
            .args(["--config", "config.toml"])
            .env("SOLEN_PORT", addr.port().to_string())
            .env("SOLEN_BIND_HOST", "127.0.0.1")
            .env("SOLEN_DATA_DIR", dir.path().join("data"))
            .env(
                "SOLEN_MASTER_KEY",
                "synthetic-master-key-10001-abcdef0123456789",
            )
            .env("SOLEN_CONTROL_TOKEN", TOKEN)
            .env_remove("SOLEN_CONTROL_TOKEN_REF")
            .env("SOLEN_LOG_LEVEL", "off")
            .kill_on_drop(true)
            .spawn()
            .expect("start solend");
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(daemon.try_wait().expect("daemon status").is_none());
                if client
                    .get(format!("http://{addr}/healthz"))
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("daemon ready");
        let result = check(
            client
                .post(format!("http://{addr}/api/v1/tools/reload-mcp"))
                .bearer_auth(TOKEN),
            200,
        )
        .await;
        daemon.kill().await.expect("stop solend");
        assert_eq!(result.get("reloaded"), Some(&json!(true)));
    }
}
