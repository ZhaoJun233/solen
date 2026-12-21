//! Real loopback RBAC control-plane tests: revocation, restart re-read, and dynamic tool checks.
use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use reqwest::Client;
use serde_json::{Value, json};
use solen_core::config::SolenConfig;
use solen_core::ports::AccessRuleRepo;
use solen_server::{PreparedServer, ServerError, prepare_server_with_config_path};
use solen_storage::{MasterKeySource, SecretCipher, SolenStorage, StorageOpenOptions};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "synthetic-rbac-control-10001";

fn options() -> StorageOpenOptions {
    let mut vars = BTreeMap::new();
    vars.insert("SOLEN_CONTROL_TOKEN".to_owned(), TOKEN.to_owned());
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(
            MasterKey::new("synthetic-rbac-master-10001-abcdef0123456789").expect("key"),
        ),
        env_lookup: Some(SecretCipher::map_env_lookup(vars)),
        ..StorageOpenOptions::default()
    }
}

fn config(dir: &TempDir) -> SolenConfig {
    let mut config = SolenConfig::default();
    dir.path().clone_into(&mut config.storage.data_dir);
    config.server.port = 0;
    config
}

struct Running {
    base: String,
    client: Client,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), ServerError>>,
}

impl Running {
    async fn start(config: &SolenConfig) -> Self {
        let server: PreparedServer =
            prepare_server_with_config_path(config, Arc::new(SystemClock), options(), None)
                .await
                .expect("prepare server");
        let base = format!("http://{}/api/v1", server.local_addr());
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        Self {
            base,
            client,
            shutdown: server.shutdown_token(),
            task: tokio::spawn(server.run()),
        }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), self.task)
            .await
            .expect("drain timeout")
            .expect("join")
            .expect("server shutdown");
    }

    async fn send(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut request = self
            .client
            .request(
                method.parse().expect("method"),
                format!("{}{path}", self.base),
            )
            .bearer_auth(TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status().as_u16();
        let bytes = response.bytes().await.expect("body");
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "single lifecycle scenario shares one loopback daemon across restart assertions"
)]
async fn rbac_control_plane_revokes_persists_restarts_and_verifies_dynamic_tools() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = config(&dir);
    let app = Running::start(&cfg).await;

    let member = json!({
        "scope_key": "group:10001",
        "principal_id": "10001",
        "role": "member",
        "direct_allowlisted": false,
        "allowed_tools": ["memory_write"],
    });
    let (status, body) = app.send("PUT", "/access-rules", Some(member)).await;
    assert_eq!(status, 200);
    assert_eq!(body.get("stored"), Some(&json!(true)));
    let (status, list) = app
        .send("GET", "/access-rules?scope_key=group%3A10001", None)
        .await;
    assert_eq!(status, 200);
    let items = list.get("items").and_then(Value::as_array).expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(
        items.first().expect("first").get("role"),
        Some(&json!("member"))
    );

    // Revoke by replacing the exact rule with an explicit blocked rule.
    let blocked = json!({
        "scope_key": "group:10001",
        "principal_id": "10001",
        "role": "blocked",
        "direct_allowlisted": false,
        "allowed_tools": [],
    });
    let (status, _) = app.send("PUT", "/access-rules", Some(blocked)).await;
    assert_eq!(status, 200);
    app.stop().await;

    // Restart re-reads the persisted blocked rule from storage.
    let app = Running::start(&cfg).await;
    let (status, list) = app
        .send("GET", "/access-rules?scope_key=group%3A10001", None)
        .await;
    assert_eq!(status, 200);
    let items = list.get("items").and_then(Value::as_array).expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(
        items.first().expect("first").get("role"),
        Some(&json!("blocked"))
    );
    assert_eq!(
        items.first().expect("first").get("allowed_tools"),
        Some(&json!([]))
    );

    // Official-scope rules are verified against the live dynamic tool registry.
    let official_read_only = json!({
        "scope_key": "official:group:10001",
        "principal_id": "10001",
        "role": "member",
        "direct_allowlisted": false,
        "allowed_tools": ["fetch_doc"],
    });
    let (status, _) = app
        .send("PUT", "/access-rules", Some(official_read_only))
        .await;
    assert_eq!(status, 200);
    for tools in [json!(["memory_write"]), json!(["unknown_tool_99"])] {
        let rejected = json!({
            "scope_key": "official:group:10001",
            "principal_id": "10001",
            "role": "member",
            "direct_allowlisted": false,
            "allowed_tools": tools,
        });
        let (status, body) = app.send("PUT", "/access-rules", Some(rejected)).await;
        assert_eq!(status, 403);
        assert_eq!(
            body.pointer("/error/code"),
            Some(&json!("official_domain_forbidden"))
        );
    }

    // Delete the exact rule; a second delete reports not found.
    let (status, _) = app
        .send(
            "DELETE",
            "/access-rules?scope_key=group%3A10001&principal_id=10001",
            None,
        )
        .await;
    assert_eq!(status, 200);
    let (status, body) = app
        .send(
            "DELETE",
            "/access-rules?scope_key=group%3A10001&principal_id=10001",
            None,
        )
        .await;
    assert_eq!(status, 404);
    assert_eq!(
        body.pointer("/error/code"),
        Some(&json!("access_rule_not_found"))
    );
    app.stop().await;

    // Offline readers observe the same committed state after shutdown.
    let storage = SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), options())
        .await
        .expect("open offline storage");
    let rules = storage.list_rules().await.expect("list rules");
    assert!(
        rules
            .iter()
            .all(|rule| !(rule.scope_key == "group:10001" && rule.principal_id == "10001"))
    );
    assert!(
        rules
            .iter()
            .any(|rule| rule.scope_key == "official:group:10001" && rule.principal_id == "10001")
    );
    assert!(storage.sync_access_revision().is_some());
    storage
        .checkpoint_and_close()
        .await
        .expect("close offline storage");
}
