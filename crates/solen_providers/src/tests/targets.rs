use super::*;
use crate::budget_test_support::{
    FakeBudget, budget_config, build_router, spawn_router, sse_response, text_request,
};
use solen_core::ports::GenerationFinish;

#[test]
fn invalid_gemini_targets_and_model_conflicts_fail_before_encoding() {
    for suffix in [
        "/models/demo:generateContent?x=%23",
        "/models/demo:generateContent/",
        "/models/other:streamGenerateContent/",
        "?alt=",
        "?alt",
        "?alt=json",
        "?alt=sse&%61lt=%6ason",
        "?alt=json&alt=sse",
    ] {
        assert!(
            crate::wire::encode_request(
                ProviderProtocol::Gemini,
                &format!("https://example.com{suffix}"),
                "demo",
                &text_request(None)
            )
            .is_err()
        );
    }
}

#[test]
fn offline_urls_reject_unparseable_hosts_without_query_values() {
    for (host, valid) in [
        ("example.com", true),
        ("127.0.0.1", true),
        ("[::1]:8080", true),
        ("example.123.", false),
        ("example.0x10", false),
        ("xn--.example", false),
        ("user@example.com", false),
        ("example.com:0", false),
        ("example.com:65536", false),
    ] {
        let ep = endpoint_cfg(
            "mock",
            ProviderProtocol::Gemini,
            format!("https://{host}/?q=synthetic_marker"),
            "test",
            1,
            2,
        );
        let result = crate::validate_provider_urls(&[ep]);
        assert_eq!(result.is_ok(), valid, "{host}");
        assert!(!format!("{result:?}").contains("synthetic_marker"));
    }
}

#[tokio::test]
async fn locked_model_updates_are_atomic_and_match_budget_and_done() {
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = targets.clone();
    let (base, server) = spawn_router(Router::new().fallback(post(move |uri: axum::http::Uri| {
        let seen = seen.clone();
        async move {
            seen.lock().unwrap().push(uri.to_string());
            sse_response("data: {\"candidates\":[{\"finishReason\":\"STOP\",\"content\":{\"parts\":[{\"text\":\"ok\"}]}}],\"usageMetadata\":{\"totalTokenCount\":3}}\n\n")
        }
    }))).await;
    let prefix = format!("{base}/gateway/v1beta");
    let mut endpoint = endpoint_cfg(
        "mock",
        ProviderProtocol::Gemini,
        format!("{prefix}?tenant=demo"),
        "test",
        1,
        2,
    );
    endpoint.api_key_ref = None;
    let clock = Arc::new(VirtualClock::new(0));
    let ledger = Arc::new(FakeBudget::new());
    let mut router = build_router(
        &[endpoint.clone()],
        &["mock"],
        &clock,
        &ledger,
        budget_config(100_000, Some(128), Some(10_000)),
    );
    let candidate = |name: &str| ModelRouteCandidate {
        provider_id: "mock".into(),
        model: Some(name.into()),
    };
    router
        .set_model_route("alias", vec![candidate("second")])
        .unwrap();
    endpoint.base_url = format!("{prefix}/models/test:streamGenerateContent/?tenant=demo");
    assert!(router.register_endpoint(endpoint.clone()).is_err());
    let mut bad = endpoint.clone();
    bad.default_model = "second".into();
    assert!(ProviderRouter::from_config(&[bad], &BTreeMap::new(), None, clock.clone()).is_err());
    let conflict = BTreeMap::from([(
        "default".into(),
        vec![candidate("test"), candidate("second")],
    )]);
    assert!(ProviderRouter::from_config(&[endpoint.clone()], &conflict, None, clock).is_err());
    for (index, name) in ["test", "second", "test"].into_iter().enumerate() {
        if index == 2 {
            router
                .set_model_route("alias", vec![candidate("test")])
                .unwrap();
            router.register_endpoint(endpoint.clone()).unwrap();
            assert!(
                router
                    .set_model_route("alias", vec![candidate("second")])
                    .is_err()
            );
        }
        assert_eq!(ledger.reserves().len(), index);
        assert_eq!(targets.lock().unwrap().len(), index);
        let mut req = text_request(Some(64));
        if index > 0 {
            req.model_alias = "alias".into();
        }
        let sink = CollectingSink::default();
        let response = router
            .complete_stream(&req, Some(&sink), None)
            .await
            .unwrap();
        assert_eq!(response.model, name);
        assert_eq!(ledger.reserves().get(index).unwrap().model, name);
        assert_eq!(
            targets.lock().unwrap().get(index).unwrap().as_str(),
            format!("/gateway/v1beta/models/{name}:streamGenerateContent?tenant=demo&alt=sse")
        );
        assert!(
            matches!(sink.events.lock().unwrap().last(),Some(LlmStreamEvent::Done{model,..}) if model == name)
        );
    }
    server.abort();
}

#[tokio::test]
async fn non_successful_generation_settles_once_without_fallback_even_without_sink() {
    for (reason, expected) in [
        ("length", GenerationFinish::MaxTokens),
        ("content_filter", GenerationFinish::ContentFilter),
        ("new_reason", GenerationFinish::Unknown),
        ("", GenerationFinish::Incomplete),
    ] {
        let (base, server) = spawn_router(Router::new().fallback(post(move || async move {
            Response::builder().header("content-type","text/event-stream").body(Body::from(format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"partial\"}},\"finish_reason\":\"{reason}\"}}]}}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":2}}}}\n\ndata: [DONE]\n\n"))).unwrap()
        }))).await;
        let ledger = Arc::new(FakeBudget::new());
        let providers = ["a", "b"]
            .map(|id| crate::budget_test_support::endpoint_cfg(id, base.clone(), 1, 2, 5000));
        let router = build_router(
            &providers,
            &["a", "b"],
            &Arc::new(VirtualClock::new(0)),
            &ledger,
            budget_config(100_000, Some(128), Some(10_000)),
        );
        let req = text_request(Some(64));
        let generation = router.complete_generation(&req, None, None).await.unwrap();
        assert_eq!(generation.finish, expected);
        assert!(generation.into_complete().is_err());
        assert_eq!(ledger.reserves().len(), 1);
        assert_eq!(ledger.used_tokens(), 5);
        assert!(router.complete(&req).await.is_err());
        assert_eq!(ledger.reserves().len(), 2);
        assert_eq!(ledger.used_tokens(), 10);
        server.abort();
    }
}

#[tokio::test]
async fn json_success_is_not_a_retryable_stream_interruption() {
    let (base, server) = spawn_router(Router::new().fallback(post(|| async {
        Json(serde_json::json!({"candidates":[{"finishReason":"STOP"}]}))
    })))
    .await;
    let ledger = Arc::new(FakeBudget::new());
    let providers = ["a", "b"].map(|id| {
        let mut ep = crate::budget_test_support::endpoint_cfg(id, base.clone(), 1, 2, 5000);
        ep.kind = ProviderProtocol::Gemini;
        ep
    });
    let router = build_router(
        &providers,
        &["a", "b"],
        &Arc::new(VirtualClock::new(0)),
        &ledger,
        budget_config(100_000, Some(128), Some(10_000)),
    );
    assert_eq!(
        router
            .complete(&text_request(Some(64)))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Permanent
    );
    assert_eq!(ledger.reserves().len(), 1);
    server.abort();
}

#[tokio::test]
async fn protocol_paths_preserve_the_original_query_on_the_wire() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(state.clone()).await;
    let query = "api-version=demo&item=a%2Fb%23c%26d&item=x+y&next=/messages";
    let model = "gemini-2.5-flash";
    for (kind, prefix, operation, extra) in [
        (
            ProviderProtocol::OpenAiCompatible,
            "/openai",
            "/chat/completions",
            "",
        ),
        (
            ProviderProtocol::Anthropic,
            "/anthropic",
            "/v1/messages",
            "",
        ),
        (
            ProviderProtocol::Gemini,
            "/gemini",
            "/models/gemini-2.5-flash:streamGenerateContent",
            "&alt=sse",
        ),
    ] {
        for suffix in ["", "/", operation] {
            let endpoint = endpoint_cfg(
                "mock",
                kind,
                format!("{base}{prefix}{suffix}?{query}"),
                model,
                1,
                2,
            );
            let router = make_test_router(
                &[endpoint],
                &BTreeMap::new(),
                "fixture",
                Arc::new(VirtualClock::new(0)),
            );
            router
                .complete(&multimodal_request("default"))
                .await
                .expect("stream");
            assert_eq!(
                state.targets.lock().unwrap().pop().unwrap(),
                format!("{prefix}{operation}?{query}{extra}")
            );
        }
    }
    server.abort();
}

#[test]
fn complete_gemini_operations_and_root_urls_are_stable() {
    use ProviderProtocol::{Anthropic, Gemini, OpenAiCompatible};
    for (kind, input, expected) in [
        (OpenAiCompatible, "", "/chat/completions"),
        (Anthropic, "/v1/", "/v1/messages"),
        (
            Gemini,
            "/v1?x=:generateContent&%61lt=%73se&x=a+b?/",
            "/v1/models/demo:streamGenerateContent?x=:generateContent&%61lt=%73se&x=a+b?/",
        ),
        (
            Gemini,
            "/models/demo:streamGenerateContent/?alt=sse",
            "/models/demo:streamGenerateContent?alt=sse",
        ),
        (Gemini, "", "/models/demo:streamGenerateContent?alt=sse"),
    ] {
        let encoded = crate::wire::encode_request(
            kind,
            &format!("https://example.com{input}"),
            "demo",
            &multimodal_request("default"),
        )
        .unwrap();
        assert_eq!(encoded.url, format!("https://example.com{expected}"));
    }
}
