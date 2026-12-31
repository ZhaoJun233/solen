use std::sync::Arc;

use aster_forge_utils::time::TimeSource;
use chrono::{DateTime, Utc};
use serde_json::json;
use solen_core::channel::ConversationKey;
use solen_core::config::ToolsConfig;
use solen_core::error::ErrorKind;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolProvider};

use super::{BuiltinToolDeps, BuiltinToolsProvider};
use crate::ssrf::SsrfSafeHttpClient;

struct FixedClock(i64);
impl TimeSource for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.0, 0).expect("ts")
    }
}
#[tokio::test]
async fn builtin_tools_provider_rejects_unknown_tool_under_any_feature_set() {
    let provider = BuiltinToolsProvider::new(
        ToolsConfig::default(),
        BuiltinToolDeps {
            http: SsrfSafeHttpClient::new(),
            secret_store: None,
            memory_repo: None,
            #[cfg(feature = "reminders")]
            reminder_store: None,
            time_source: Arc::new(FixedClock(1_000)),
        },
    );
    let ctx = ToolCallContext {
        authorization: None,
        conversation_key: ConversationKey::parse("local:minimal").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "u1".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let err = provider
        .call(&ctx, "nonexistent_tool", json!({}))
        .await
        .expect_err("unknown tool must be denied");
    assert_eq!(err.kind(), ErrorKind::PolicyDenied);
}
#[cfg(all(
    feature = "builtin-websearch",
    feature = "builtin-fetch-doc",
    feature = "builtin-memory-write",
    feature = "reminders"
))]
mod full_features {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::response::Response;
    use axum::routing::{get, post};
    use serde_json::json;
    use solen_core::channel::ConversationKey;
    use solen_core::config::ToolsConfig;
    use solen_core::error::{ErrorKind, SolenError};
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{
        BoxFuture, ConversationSummary, MAX_TOOL_OUTPUT_BYTES, MemoryFact, MemoryRepo,
        NewScheduledJob, ReminderStorePort, ScheduledJob, ToolCallContext, ToolProvider,
    };
    use tokio::net::TcpListener;

    use super::{BuiltinToolDeps, BuiltinToolsProvider, FixedClock};
    use crate::ssrf::SsrfSafeHttpClient;

    #[derive(Default)]
    struct MockRepos {
        facts: Mutex<Vec<MemoryFact>>,
        jobs: Mutex<Vec<ScheduledJob>>,
    }

    impl MemoryRepo for MockRepos {
        fn get_summary<'a>(
            &'a self,
            _key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>> {
            Box::pin(async { Ok(None) })
        }
        fn upsert_summary<'a>(
            &'a self,
            _summary: &'a ConversationSummary,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete_summary<'a>(
            &'a self,
            _key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn write_fact<'a>(
            &'a self,
            fact: &'a MemoryFact,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            let mut copy = fact.clone();
            let mut guard = self.facts.lock().expect("lock");
            let id = i64::try_from(guard.len()).unwrap_or(0).saturating_add(1);
            copy.id = id;
            guard.push(copy);
            Box::pin(async move { Ok(id) })
        }
        fn search_facts<'a>(
            &'a self,
            _scope_key: &'a ConversationKey,
            _query: &'a str,
            _limit: usize,
        ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    impl ReminderStorePort for MockRepos {
        fn create_job<'a>(
            &'a self,
            job: &'a NewScheduledJob,
        ) -> BoxFuture<'a, Result<ScheduledJob, SolenError>> {
            let rec = ScheduledJob {
                id: job.id.clone(),
                conversation_key: job.conversation_key.clone(),
                created_by: job.created_by.clone(),
                schedule_kind: job.schedule_kind,
                cron_expr: job.cron_expr.clone(),
                next_run_at: job.next_run_at,
                payload_text: job.payload_text.clone(),
                enabled: true,
                last_run_at: None,
                created_at: job.now_unix,
                updated_at: job.now_unix,
            };
            self.jobs.lock().expect("lock").push(rec.clone());
            Box::pin(async move { Ok(rec) })
        }
        fn list_jobs_for_conversation<'a>(
            &'a self,
            conversation_key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Vec<ScheduledJob>, SolenError>> {
            let list = self
                .jobs
                .lock()
                .expect("lock")
                .iter()
                .filter(|j| j.enabled && &j.conversation_key == conversation_key)
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }
        fn cancel_job_for_conversation<'a>(
            &'a self,
            conversation_key: &'a ConversationKey,
            job_id: &'a str,
            now_unix: i64,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            let mut found = false;
            for j in self.jobs.lock().expect("lock").iter_mut() {
                if j.enabled && j.id == job_id && &j.conversation_key == conversation_key {
                    j.enabled = false;
                    j.updated_at = now_unix;
                    found = true;
                }
            }
            Box::pin(async move { Ok(found) })
        }
        fn claim_due_jobs(
            &self,
            _now_unix: i64,
            _limit: usize,
        ) -> BoxFuture<'_, Result<Vec<ScheduledJob>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    async fn spawn_mock_web_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/search",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "results": [
                                    {"title": "Solen Docs", "url": "https://example.com/solen", "content": "Lightweight pure bot"}
                                ]
                            })
                            .to_string(),
                        ))
                        .expect("search resp")
                }),
            )
            .route(
                "/page",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/html")
                        .body(Body::from(
                            "<html><body><script>bad()</script><h1>Title</h1><p>Clean body</p></body></html>",
                        ))
                        .expect("html resp")
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });
        (addr, task)
    }

    async fn assert_reminder_tool_guards(provider: &BuiltinToolsProvider, ctx: &ToolCallContext) {
        let dos_cron = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "create", "text": "spam", "cron": "* * * * *"}),
            )
            .await
            .expect_err("1-minute cron violates 300s min interval");
        assert_eq!(dos_cron.kind(), ErrorKind::PolicyDenied);

        // R2 regression: sneaky cron with 06:59 -> 07:00 (60s gap) beyond 24 samples must be blocked.
        let sneaky_cron = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "create", "text": "sneaky", "cron": "0,10,20,30,40,50,59 0,2,4,6,7 * * *"}),
            )
            .await
            .expect_err("sneaky 60s cross-hour cron must be denied");
        assert_eq!(sneaky_cron.kind(), ErrorKind::PolicyDenied);

        // R2 regression: impossible calendar dates must fail as Permanent, not PolicyDenied.
        let impossible_date = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "create", "text": "never", "cron": "0 0 31 2 *"}),
            )
            .await
            .expect_err("Feb 31 must fail as Permanent");
        assert_eq!(impossible_date.kind(), ErrorKind::Permanent);

        // R3 regression: valid leap-day cron ("0 0 29 2 *") must NOT be misclassified as too short.
        let leap_created = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "create", "text": "Leap day check", "cron": "0 0 29 2 *"}),
            )
            .await
            .expect("Feb 29 leap-day cron must succeed");
        assert!(leap_created.content.contains("0 0 29 2 *"));

        let foreign_reminder_err = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "list", "conversation_key": "group:99999"}),
            )
            .await
            .expect_err("cross-scope reminder must be denied");
        assert_eq!(foreign_reminder_err.kind(), ErrorKind::PolicyDenied);

        let created = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "create", "text": "Standup", "cron": "*/15 * * * *"}),
            )
            .await
            .expect("create valid cron reminder");
        let parsed: serde_json::Value = serde_json::from_str(&created.content).expect("json");
        let job_id = parsed
            .get("id")
            .and_then(serde_json::Value::as_str)
            .expect("job id")
            .to_owned();
        let listed = provider
            .call(ctx, "reminder", json!({"action": "list"}))
            .await
            .expect("list reminders");
        assert!(listed.content.contains(&job_id));
        let cancelled = provider
            .call(
                ctx,
                "reminder",
                json!({"action": "cancel", "job_id": job_id}),
            )
            .await
            .expect("cancel reminder");
        assert!(cancelled.content.contains("Cancelled"));
    }

    #[tokio::test]
    async fn builtin_tools_enforce_scope_locking_cron_min_interval_and_html_stripping() {
        let (addr, server_task) = spawn_mock_web_server().await;
        let repos = Arc::new(MockRepos::default());
        let mut cfg = ToolsConfig::default();
        cfg.builtin.websearch.endpoint = Some(format!("http://{addr}/search"));
        let provider = BuiltinToolsProvider::new(
            cfg,
            BuiltinToolDeps {
                http: SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
                secret_store: None,
                memory_repo: Some(Arc::clone(&repos) as Arc<dyn MemoryRepo>),
                reminder_store: Some(Arc::clone(&repos) as Arc<dyn ReminderStorePort>),
                time_source: Arc::new(FixedClock(1_000)),
            },
        );
        assert_eq!(provider.list_tools().len(), 4);

        let ctx = ToolCallContext {
            authorization: None,
            conversation_key: ConversationKey::parse("group:10001").expect("key"),
            caller_role: PrincipalRole::Owner,
            caller_id: "u1".to_owned(),
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
        };

        let official = ToolCallContext {
            conversation_key: ConversationKey::parse("OffIcial:dm:10001").expect("key"),
            ..ctx.clone()
        };
        for name in ["memory_write", "reminder"] {
            let err = provider
                .call(&official, name, json!({}))
                .await
                .expect_err("official write");
            assert_eq!(err.kind(), ErrorKind::PolicyDenied);
        }
        let ws = provider
            .call(&ctx, "websearch", json!({"query": "solen"}))
            .await
            .expect("websearch");
        assert!(ws.content.contains("Solen Docs"));

        let doc = provider
            .call(
                &ctx,
                "fetch_doc",
                json!({"url": format!("http://{addr}/page")}),
            )
            .await
            .expect("fetch_doc");
        assert_eq!(doc.content, "Title\nClean body");

        let memory_hijack_err = provider
            .call(
                &ctx,
                "memory_write",
                json!({"scope_key": "group:99999", "content": "hijack"}),
            )
            .await
            .expect_err("cross-scope memory_write must be denied");
        assert_eq!(memory_hijack_err.kind(), ErrorKind::PolicyDenied);

        // R2 regression: foreign conversation_key parameter symmetry with reminder.
        let conv_hijack_err = provider
            .call(
                &ctx,
                "memory_write",
                json!({"conversation_key": "group:99999", "content": "hijack"}),
            )
            .await
            .expect_err("foreign conversation_key memory_write must be denied");
        assert_eq!(conv_hijack_err.kind(), ErrorKind::PolicyDenied);

        let ok_mem = provider
            .call(
                &ctx,
                "memory_write",
                json!({"content": "Prefers green tea"}),
            )
            .await
            .expect("memory_write");
        assert!(ok_mem.content.contains("Saved memory fact"));
        assert_eq!(
            repos
                .facts
                .lock()
                .expect("lock")
                .first()
                .map(|f| f.scope_key.as_str()),
            Some("group:10001")
        );

        assert_local_reminder_denied(&provider, &ctx, &repos).await;
        assert_reminder_tool_guards(&provider, &ctx).await;
        server_task.abort();
    }

    async fn assert_local_reminder_denied(
        provider: &BuiltinToolsProvider,
        ctx: &ToolCallContext,
        repos: &MockRepos,
    ) {
        let local = ToolCallContext {
            conversation_key: ConversationKey::parse("local:test").expect("key"),
            ..ctx.clone()
        };
        let denied = provider
            .call(
                &local,
                "reminder",
                json!({"action":"create", "channel":"group", "text":"test", "once_at_unix":2000}),
            )
            .await
            .expect("domain error");
        assert!(
            denied.is_error
                && denied.content.contains("local CLI")
                && denied.content.contains("list or cancel")
        );
        let listed = provider
            .call(&local, "reminder", json!({"action":"list"}))
            .await
            .expect("list");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&listed.content)
                .expect("json")
                .get("count"),
            Some(&json!(0))
        );
        repos
            .create_job(&NewScheduledJob {
                id: "legacy".into(),
                conversation_key: local.conversation_key.clone(),
                created_by: local.caller_id.clone(),
                schedule_kind: solen_core::ports::ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 2000,
                payload_text: "test".into(),
                now_unix: 1000,
            })
            .await
            .expect("seed legacy");
        let cancel = json!({"action":"cancel", "job_id":"legacy"});
        let foreign = provider
            .call(ctx, "reminder", cancel.clone())
            .await
            .expect("foreign");
        assert!(foreign.content.contains("not found"));
        let listed = provider
            .call(&local, "reminder", json!({"action":"list"}))
            .await
            .expect("list legacy");
        assert!(listed.content.contains("legacy"));
        let cancelled = provider
            .call(&local, "reminder", cancel)
            .await
            .expect("cancel");
        assert!(cancelled.content.contains("Cancelled"));
        assert!(
            repos
                .list_jobs_for_conversation(&local.conversation_key)
                .await
                .expect("remaining")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn websearch_is_hidden_without_configured_endpoint_and_runtime_still_rejects() {
        for endpoint in [None, Some(String::new()), Some("   \t ".to_owned())] {
            let mut cfg = ToolsConfig::default();
            cfg.builtin.websearch.enabled = true;
            cfg.builtin.websearch.endpoint = endpoint;
            let provider = BuiltinToolsProvider::new(
                cfg,
                BuiltinToolDeps {
                    http: SsrfSafeHttpClient::new(),
                    secret_store: None,
                    memory_repo: None,
                    reminder_store: None,
                    time_source: Arc::new(FixedClock(1_000)),
                },
            );
            assert!(
                !provider
                    .list_tools()
                    .iter()
                    .any(|spec| spec.name.as_str() == "websearch"),
                "websearch must not register without a non-empty endpoint"
            );
            let ctx = ToolCallContext {
                authorization: None,
                conversation_key: ConversationKey::parse("group:10001").expect("key"),
                caller_role: PrincipalRole::Owner,
                caller_id: "u1".to_owned(),
                max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            };
            let err = provider
                .call(&ctx, "websearch", json!({"query": "solen"}))
                .await
                .expect_err("runtime websearch must still reject missing endpoint");
            assert_eq!(err.kind(), ErrorKind::Permanent);
        }

        let mut cfg = ToolsConfig::default();
        cfg.builtin.websearch.enabled = true;
        cfg.builtin.websearch.endpoint = Some("https://example.com/search".to_owned());
        let provider = BuiltinToolsProvider::new(
            cfg,
            BuiltinToolDeps {
                http: SsrfSafeHttpClient::new(),
                secret_store: None,
                memory_repo: None,
                reminder_store: None,
                time_source: Arc::new(FixedClock(1_000)),
            },
        );
        assert!(
            provider
                .list_tools()
                .iter()
                .any(|spec| spec.name.as_str() == "websearch")
        );
    }
}
