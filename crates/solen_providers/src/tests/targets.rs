use super::*;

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
            "/models/demo:generateContent?x=%23",
            "/models/demo:generateContent?x=%23",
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
