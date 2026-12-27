use super::{App, TOKEN, check, config, key, options};
use aster_forge_utils::time::SystemClock;
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};
use solen_core::{
    config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol, SolenConfig},
    policy::PrincipalRole,
    ports::{AccessRule, AccessRuleRepo, ConversationPatch, ConversationRepo, FieldPatch},
};
use solen_engine::TurnOutcome;
use solen_server::prepare_server_with_config_path;
use std::sync::Arc;
use tempfile::TempDir;

pub(super) fn routed_config(dir: &TempDir, url: &str) -> SolenConfig {
    let mut cfg = config(dir);
    cfg.providers.push(ProviderEndpointConfig {
        id: "mock".into(),
        base_url: url.into(),
        default_model: "A".into(),
        api_key_ref: None,
        kind: ProviderProtocol::OpenAiCompatible,
        priority: 1,
        supports_vision: false,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 30,
        timeout_ms: 3000,
    });
    cfg.models.insert(
        "test".into(),
        vec![ModelRouteCandidate {
            provider_id: "mock".into(),
            model: Some("B".into()),
        }],
    );
    cfg
}

async fn model_capture() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<Value>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/v1", listener.local_addr().expect("addr"));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let router = Router::new().route("/v1/chat/completions", post(move |Json(body): Json<Value>| {
        let tx = tx.clone();
        async move {
            tx.send(body.get("model").expect("model").clone()).expect("capture");
            ([("content-type", "text/event-stream")], "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
        }
    }));
    let mock = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    (url, rx, mock)
}

async fn allow_owner(storage: &solen_storage::SolenStorage) {
    storage
        .upsert_rule(&AccessRule {
            scope_key: "local:a".into(),
            principal_id: "owner".into(),
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            allowed_tools: vec![],
            updated_unix: 1,
        })
        .await
        .expect("rule");
}

#[tokio::test]
async fn patch_is_atomic_and_only_explicit_configured_aliases_route() {
    let (url, mut rx, mock) = model_capture().await;
    let dir = TempDir::new().expect("tmp");
    let server = prepare_server_with_config_path(
        &routed_config(&dir, &url),
        Arc::new(SystemClock),
        options(Some(TOKEN)),
        None,
    )
    .await
    .expect("prepare");
    let storage = server.storage().clone();
    allow_owner(&storage).await;
    let engine = server.engine().clone();
    let local = server.local_channel().clone();
    let app = App::run(server);
    let turn = |text| {
        engine.handle_message(
            local
                .build_inbound("a", "owner", "Owner", text, None)
                .expect("inbound"),
            None,
            None,
        )
    };
    let path = "/conversations/local:a";
    assert!(matches!(
        turn("first").await,
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(rx.try_recv(), Ok(json!("A")));
    check(
        app.request("PATCH", path)
            .json(&json!({"model_override":"test"})),
        200,
    )
    .await;
    let before = app.get(path, 200).await;
    assert_eq!(before.pointer("/model_override"), Some(&json!("test")));
    for alias in ["missing", "default"] {
        let error = check(
            app.request("PATCH", path)
                .json(&json!({"model_override":alias,"muted":true,"persona_id":"other"})),
            400,
        )
        .await;
        assert_eq!(
            error.pointer("/error/code"),
            Some(&json!("unknown_model_alias"))
        );
        assert_eq!(error.pointer("/error/kind"), Some(&json!("permanent")));
        assert_eq!(app.get(path, 200).await, before);
        assert!(rx.try_recv().is_err());
    }
    assert!(matches!(
        turn("second").await,
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(rx.try_recv(), Ok(json!("B")));
    check(
        app.request("PATCH", path)
            .json(&json!({"model_override":null})),
        200,
    )
    .await;
    assert!(matches!(
        turn("third").await,
        Ok(TurnOutcome::Replied { .. })
    ));
    assert_eq!(rx.try_recv(), Ok(json!("A")));
    storage
        .patch_conversation(
            &key("local:a"),
            &ConversationPatch {
                model_override: FieldPatch::Set("retired".into()),
                ..Default::default()
            },
        )
        .await
        .expect("seed stale");
    assert_eq!(
        turn("stale")
            .await
            .expect_err("rejected")
            .chat_rejection()
            .expect("known")
            .as_str(),
        "unknown_model_alias"
    );
    assert!(rx.try_recv().is_err());
    app.stop().await;
    mock.abort();
}
