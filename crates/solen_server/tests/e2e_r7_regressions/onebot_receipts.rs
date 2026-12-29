use super::{Fixture, answer};
use crate::support::spawn_router;
use aster_forge_logging::test_support::CapturedLogs;
use axum::{
    Json, Router,
    extract::ws::{Message, WebSocketUpgrade},
    routing::get,
};
use serde_json::{Value, json};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::{OneBotConnectionMode, OneBotV11Config},
    content::ContentBlock,
    policy::{ChatVisibility, PrincipalRole},
    ports::{AccessRule, AccessRuleRepo, ConversationRepo, DeliveryStatus, InboundMessage},
};
use solen_engine::TurnOutcome;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone)]
struct Actions {
    messages: Arc<Mutex<Vec<Value>>>,
    fail_at: usize,
    uncertain: bool,
}
impl Actions {
    fn respond(&self, params: &Value) -> Value {
        let mut actions = self.messages.lock().expect("actions");
        actions.push(params.clone());
        let id = actions.len();
        if id != self.fail_at {
            json!({"status":"ok","retcode":0,"data":{"message_id":id}})
        } else if self.uncertain {
            json!({"status":"async","retcode":1,"data":null})
        } else {
            json!({"status":"failed","retcode":100,"data":null})
        }
    }
    fn router(&self) -> Router {
        let http = self.clone();
        let ws = self.clone();
        Router::new()
            .route(
                "/ws",
                get(move |upgrade: WebSocketUpgrade| async move {
                    upgrade.on_upgrade(move |mut socket| async move {
                        while let Some(Ok(frame)) = socket.recv().await {
                            if let Message::Text(text) = frame {
                                let request: Value = serde_json::from_str(&text).expect("request");
                                let mut response =
                                    ws.respond(request.get("params").expect("params"));
                                response.as_object_mut().expect("object").insert(
                                    "echo".into(),
                                    request.get("echo").expect("echo").clone(),
                                );
                                socket
                                    .send(Message::Text(response.to_string().into()))
                                    .await
                                    .expect("reply");
                            }
                        }
                    })
                }),
            )
            .fallback(move |Json(params): Json<Value>| async move { Json(http.respond(&params)) })
    }
}

fn input(id: &str) -> InboundMessage {
    InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse("group:10001").expect("key"),
        event_id: id.into(),
        platform_msg_id: Some(id.into()),
        sender_id: "10002".into(),
        sender_name: "Member".into(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "private-marker".into(),
        }],
        model_alias: None,
    }
}

#[derive(Clone, Copy)]
enum Transport {
    Http,
    WebSocket,
}

async fn fixture_for(mode: Transport, url: String) -> Fixture {
    let ws = matches!(mode, Transport::WebSocket);
    let mut fixture = Fixture::new(|index, _| {
        if index == 0 {
            answer(&"x".repeat(250))
        } else {
            answer("next")
        }
    })
    .await;
    fixture.config.channels.onebot_v11 = OneBotV11Config {
        enabled: true,
        mode: OneBotConnectionMode::ForwardWs,
        ws_url: Some(format!("{}/ws", url.replace("http://", "ws://"))),
        http_api_url: (!ws).then_some(url),
        self_id: Some("10000".into()),
        max_outbound_chars: 100,
        ..OneBotV11Config::default()
    };
    fixture
}

async fn exercise(actions: Actions, mode: Transport) {
    let Actions {
        fail_at, uncertain, ..
    } = actions;
    let (url, mock) = spawn_router(actions.router()).await;
    let fixture = fixture_for(mode, url).await;
    let confirmed = if fail_at == 0 {
        250
    } else {
        fail_at.saturating_sub(1).saturating_mul(100)
    };
    let prefix = "x".repeat(confirmed);
    for restart in [false, true] {
        let server = fixture.start().await;
        let storage = server.storage().clone();
        let engine = server.engine().clone();
        let channel = server.onebot_channel().expect("channel").clone();
        storage
            .upsert_rule(&AccessRule {
                scope_key: "group:10001".into(),
                principal_id: "*".into(),
                role: PrincipalRole::Member,
                direct_allowlisted: false,
                allowed_tools: vec![],
                updated_unix: 10000,
            })
            .await
            .expect("rule");
        let shutdown = server.shutdown_token();
        let running = tokio::spawn(server.run());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !channel.metrics_snapshot().connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connected");
        let inbound = input(if restart { "10004" } else { "10003" });
        let key = inbound.conversation_key.clone();
        let logs = CapturedLogs::new();
        let result = logs
            .capture_future(engine.handle_message(inbound, None, None))
            .await;
        if restart {
            assert!(matches!(result, Ok(TurnOutcome::Replied { .. })));
            let requests = fixture.requests.lock().expect("requests");
            let request = requests.last().expect("next").to_string();
            assert!(request.contains(&prefix));
            assert!(!request.contains(&format!("{prefix}x")));
        } else {
            assert!(!logs.text().contains("private-marker"));
            let events = logs.events();
            let warnings: Vec<_> = events
                .iter()
                .filter(|event| event.field("stage") == Some("outbound_delivery"))
                .collect();
            assert_eq!(warnings.len(), usize::from(fail_at != 0), "{result:?}");
            if let Some(event) = warnings.first() {
                assert_eq!(event.level, aster_forge_logging::Level::Warn);
            }
            let history = storage.messages_after(&key, 0, 10).await.expect("history");
            if fail_at == 1 && !uncertain {
                assert!(result.is_err() && history.is_empty());
            } else {
                let expected = if uncertain {
                    DeliveryStatus::Uncertain
                } else if fail_at == 0 {
                    DeliveryStatus::Delivered
                } else {
                    DeliveryStatus::PartialDelivered
                };
                assert!(
                    matches!(&result,Ok(TurnOutcome::Replied {reply_text,status,..}) if *status==expected && reply_text==&prefix),
                    "{result:?}"
                );
                if confirmed > 0 {
                    assert_eq!(history.last().expect("assistant").content, prefix);
                }
            }
            let messages = actions.messages.lock().expect("actions");
            assert_eq!(messages.len(), if fail_at == 0 { 3 } else { fail_at });
            for (idx, message) in messages.iter().enumerate() {
                assert_eq!(
                    message.pointer("/message/0/type").and_then(Value::as_str) == Some("reply"),
                    idx == 0
                );
            }
        }
        shutdown.cancel();
        running.await.expect("join").expect("shutdown");
        if confirmed == 0 {
            break;
        }
    }
    mock.abort();
}

#[tokio::test]
async fn http_and_websocket_preserve_only_confirmed_prefix_after_restart() {
    for mode in [Transport::Http, Transport::WebSocket] {
        for (fail_at, uncertain) in [
            (0, false),
            (1, false),
            (2, false),
            (3, false),
            (1, true),
            (2, true),
        ] {
            Box::pin(exercise(
                Actions {
                    messages: Arc::default(),
                    fail_at,
                    uncertain,
                },
                mode,
            ))
            .await;
        }
    }
}
