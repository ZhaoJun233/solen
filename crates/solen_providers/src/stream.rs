//! Per-attempt HTTP dispatch, phase timeouts, and SSE stream decoding (R-M3 / R-M4).

use std::time::Duration;

use aster_forge_http::HttpClient;
use solen_core::config::{ProviderEndpointConfig, ProviderProtocol};
use solen_core::error::SolenError;
use solen_core::ports::{
    CancelTokenPort, LlmRequest, LlmResponse, LlmStreamEvent, LlmStreamSink, SecretValue,
    StreamDeltaState,
};

use crate::sse::SseParser;
use crate::wire::{StreamAccumulator, classify_http_status, encode_request};

/// Component name carried by all provider-phase timeout errors (connect, first byte, read idle).
pub(crate) const TIMEOUT_COMPONENT: &str = "llm_provider";

/// Phase timeout used when a provider endpoint leaves `timeout_ms` unset (`30` seconds).
pub const DEFAULT_STREAM_PHASE_TIMEOUT_MS: u64 = 30_000;

/// Shared sink/delta/cancellation state forwarded through one candidate attempt.
#[derive(Clone, Copy)]
pub(crate) struct StreamTargets<'a> {
    pub(crate) sink: Option<&'a dyn LlmStreamSink>,
    pub(crate) cancel: Option<&'a dyn CancelTokenPort>,
    pub(crate) delta_state: &'a StreamDeltaState,
}

/// Builds the protocol-specific HTTP request without any whole-exchange timeout.
///
/// # Errors
/// Returns [`SolenError::Permanent`] when the provider URL or request payload cannot be encoded.
pub(crate) fn encode_candidate_request(
    client: &HttpClient,
    endpoint: &ProviderEndpointConfig,
    model: &str,
    request: &LlmRequest,
    api_key: Option<&SecretValue>,
) -> Result<reqwest::Request, SolenError> {
    let encoded = encode_request(endpoint.kind, &endpoint.base_url, model, request)?;
    let mut req_builder = client
        .post(&encoded.url)
        .header("accept", "text/event-stream")
        .json(&encoded.body);
    if let Some(secret) = api_key {
        match endpoint.kind {
            ProviderProtocol::OpenAiCompatible => {
                req_builder = req_builder.bearer_auth(secret.expose());
            }
            ProviderProtocol::Anthropic => {
                req_builder = req_builder
                    .header("x-api-key", secret.expose())
                    .header("anthropic-version", "2023-06-01");
            }
            ProviderProtocol::Gemini => {
                // Send Gemini key via header rather than URL query string to prevent URL leakage.
                req_builder = req_builder.header("x-goog-api-key", secret.expose());
            }
        }
    } else if endpoint.kind == ProviderProtocol::Anthropic {
        req_builder = req_builder.header("anthropic-version", "2023-06-01");
    }
    req_builder.build().map_err(|_err| SolenError::Permanent {
        component: "providers",
        detail: format!(
            "failed to construct HTTP request for provider '{}'",
            endpoint.id
        ),
    })
}

/// Dispatches one prepared request and consumes its SSE stream with per-phase timeouts.
///
/// # Errors
/// Returns [`SolenError::Timeout`] when first-byte or read-idle waits exceed the endpoint phase
/// timeout, [`SolenError::Cancelled`] on cancellation, and classified transport/HTTP/stream errors.
pub(crate) async fn dispatch_and_stream(
    client: &HttpClient,
    built_req: reqwest::Request,
    endpoint: &ProviderEndpointConfig,
    model: &str,
    targets: StreamTargets<'_>,
) -> Result<LlmResponse, SolenError> {
    let phase_timeout = phase_timeout(endpoint.timeout_ms);
    let response = await_phase(client.execute(built_req), phase_timeout, targets.cancel)
        .await?
        .map_err(|err| classify_transport_error(&endpoint.id, &err))?;

    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(classify_http_status(&endpoint.id, status));
    }

    read_sse_stream(
        response,
        endpoint.kind,
        endpoint.id.clone(),
        model.to_owned(),
        targets,
        phase_timeout,
    )
    .await
}

fn phase_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(if timeout_ms == 0 {
        DEFAULT_STREAM_PHASE_TIMEOUT_MS
    } else {
        timeout_ms
    })
}

async fn read_sse_stream(
    mut response: reqwest::Response,
    kind: ProviderProtocol,
    provider_id: String,
    model: String,
    targets: StreamTargets<'_>,
    read_idle_timeout: Duration,
) -> Result<LlmResponse, SolenError> {
    let mut parser = SseParser::new();
    let mut acc = StreamAccumulator::new(kind, provider_id.clone(), model);

    while let Some(chunk) = await_phase(response.chunk(), read_idle_timeout, targets.cancel)
        .await?
        .map_err(|err| classify_transport_error(&provider_id, &err))?
    {
        let frames = parser
            .push_bytes(&chunk)
            .map_err(|err| SolenError::Transient {
                component: "providers",
                detail: format!("provider '{provider_id}' SSE framing limit exceeded ({err})"),
            })?;
        for frame in frames {
            let events = acc.consume_frame(&frame)?;
            forward_events(events, &targets);
        }
    }

    let trailing_frames = parser.finish().map_err(|err| SolenError::Transient {
        component: "providers",
        detail: format!("provider '{provider_id}' SSE framing limit exceeded ({err})"),
    })?;
    for frame in trailing_frames {
        let events = acc.consume_frame(&frame)?;
        forward_events(events, &targets);
    }
    let final_events = acc.finish_events();
    forward_events(final_events, &targets);
    Ok(acc.into_response())
}

fn forward_events(events: Vec<LlmStreamEvent>, targets: &StreamTargets<'_>) {
    if let Some(sink) = targets.sink {
        for event in events {
            targets.delta_state.forward(sink, event);
        }
    }
}

/// Awaits one bounded phase (first byte or single stream chunk) with cancellation precedence.
async fn await_phase<F, T>(
    future: F,
    timeout: Duration,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<T, SolenError>
where
    F: std::future::Future<Output = T>,
{
    if cancel.is_some_and(CancelTokenPort::is_cancelled) {
        return Err(SolenError::Cancelled {
            component: "providers",
        });
    }
    tokio::select! {
        biased;
        () = wait_cancelled(cancel) => Err(SolenError::Cancelled {
            component: "providers",
        }),
        () = tokio::time::sleep(timeout) => Err(SolenError::Timeout {
            component: TIMEOUT_COMPONENT,
        }),
        output = future => Ok(output),
    }
}

async fn wait_cancelled(cancel: Option<&dyn CancelTokenPort>) {
    match cancel {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

pub(crate) async fn sleep_cancellable(
    duration: Duration,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<(), SolenError> {
    if cancel.is_some_and(CancelTokenPort::is_cancelled) {
        return Err(SolenError::Cancelled {
            component: "providers",
        });
    }
    if let Some(token) = cancel {
        tokio::select! {
            biased;
            () = token.cancelled() => Err(SolenError::Cancelled {
                component: "providers",
            }),
            () = tokio::time::sleep(duration) => Ok(()),
        }
    } else {
        tokio::time::sleep(duration).await;
        Ok(())
    }
}

fn classify_transport_error(provider_id: &str, err: &reqwest::Error) -> SolenError {
    if err.is_timeout() {
        return SolenError::Timeout {
            component: TIMEOUT_COMPONENT,
        };
    }
    if err.is_connect() {
        return SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' transport failure (connect_error)"),
        };
    }
    if err.is_body() {
        return SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' transport failure (stream_body_error)"),
        };
    }
    if err.is_builder() || err.is_redirect() {
        return SolenError::Permanent {
            component: "providers",
            detail: format!("provider '{provider_id}' request failure (invalid_request)"),
        };
    }
    SolenError::Transient {
        component: "providers",
        detail: format!("provider '{provider_id}' transport failure (io_error)"),
    }
}
