//! Per-attempt HTTP dispatch, phase timeouts, and SSE stream decoding (R-M3 / R-M4).

use std::time::Duration;

use aster_forge_http::HttpClient;
use solen_core::config::{ProviderEndpointConfig, ProviderProtocol};
use solen_core::error::{ChatFailure, SolenError};
use solen_core::ports::{
    CancelTokenPort, LlmGeneration, LlmRequest, LlmStreamEvent, LlmStreamSink, SecretValue,
    StreamDeltaState,
};

use crate::sse::{SseFeedError, SseFrame, SseParseError, SseParser};
use crate::wire::{StreamAccumulator, classify_http_status, encode_request};

/// Component name carried by provider-phase timeout and stream-truncation errors.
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

/// Final serialized wire payload prepared before budget admission and dispatch.
pub(crate) struct PreparedWire {
    pub(crate) url: String,
    pub(crate) body_bytes: Vec<u8>,
}

/// Completed upstream stream: normalized response plus usage total only when fully reported.
pub(crate) struct DispatchedStream {
    pub(crate) generation: LlmGeneration,
    pub(crate) usage_tokens: Option<u64>,
}

/// Only decoded, terminal usage can survive a subsequent payload failure.
#[derive(Debug)]
pub(crate) struct StreamDispatchError {
    pub(crate) error: SolenError,
    pub(crate) usage_tokens: Option<u64>,
}

impl From<SolenError> for StreamDispatchError {
    fn from(error: SolenError) -> Self {
        Self {
            error,
            usage_tokens: None,
        }
    }
}

/// Encodes the final JSON request payload that will be sent upstream.
///
/// # Errors
/// Returns [`SolenError::Permanent`] when the provider URL or request payload cannot be encoded.
pub(crate) fn encode_wire_payload(
    endpoint: &ProviderEndpointConfig,
    model: &str,
    request: &LlmRequest,
) -> Result<PreparedWire, SolenError> {
    let encoded = encode_request(endpoint.kind, &endpoint.base_url, model, request)?;
    let body_bytes =
        serde_json::to_vec(&encoded.body).map_err(|_serialize_err| SolenError::Permanent {
            component: "providers",
            detail: format!(
                "failed to serialize request payload for provider '{}'",
                endpoint.id
            ),
        })?;
    Ok(PreparedWire {
        url: encoded.url,
        body_bytes,
    })
}

/// Builds the protocol-specific HTTP request sending the already-serialized wire payload.
///
/// # Errors
/// Returns [`SolenError::Permanent`] when the HTTP request cannot be constructed.
pub(crate) fn build_http_request(
    client: &HttpClient,
    endpoint: &ProviderEndpointConfig,
    prepared: &PreparedWire,
    api_key: Option<&SecretValue>,
) -> Result<reqwest::Request, SolenError> {
    let mut req_builder = client
        .post(&prepared.url)
        .header("accept", "text/event-stream")
        .header("content-type", "application/json")
        .body(prepared.body_bytes.clone());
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
/// timeout, a retryable `TransportInterrupted` failure when the stream ends before its
/// protocol terminal marker, [`SolenError::Cancelled`] on cancellation, and classified
/// transport/HTTP/stream errors.
pub(crate) async fn dispatch_and_stream(
    client: &HttpClient,
    built_req: reqwest::Request,
    endpoint: &ProviderEndpointConfig,
    model: &str,
    targets: StreamTargets<'_>,
) -> Result<DispatchedStream, StreamDispatchError> {
    let phase_timeout = phase_timeout(endpoint.timeout_ms);
    let response = await_phase(client.execute(built_req), phase_timeout, targets.cancel)
        .await?
        .map_err(|err| classify_transport_error(&endpoint.id, &err))?;

    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(classify_http_status(&endpoint.id, status).into());
    }

    if response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            mime.trim().eq_ignore_ascii_case("application/json")
                || mime.trim().to_ascii_lowercase().ends_with("+json")
        })
    {
        return Err(unexpected_json().into());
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

fn unexpected_json() -> SolenError {
    SolenError::Permanent {
        component: "providers",
        detail: "expected SSE, received JSON".to_owned(),
    }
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
) -> Result<DispatchedStream, StreamDispatchError> {
    let mut parser = SseParser::new();
    let mut acc = StreamAccumulator::new(kind, provider_id.clone(), model);

    let mut pending_prefix = true;
    while let Some(chunk) = await_phase(response.chunk(), read_idle_timeout, targets.cancel)
        .await?
        .map_err(|_read_error| SolenError::Chat(ChatFailure::TransportInterrupted))?
    {
        // Some gateways omit or mislabel Content-Type on a single JSON response.
        if pending_prefix && let Some(first) = chunk.iter().find(|byte| !byte.is_ascii_whitespace())
        {
            pending_prefix = false;
            if matches!(first, b'{' | b'[') {
                return Err(unexpected_json().into());
            }
        }
        feed_sse(&mut parser, &mut acc, Some(&chunk), &targets, &provider_id)?;
    }
    feed_sse(&mut parser, &mut acc, None, &targets, &provider_id)?;
    if !acc.is_terminated() {
        return Err(SolenError::Chat(ChatFailure::TransportInterrupted).into());
    }
    let usage_tokens = acc.complete_usage_total();
    let final_events = acc.finish_events();
    forward_events(final_events, &targets);
    Ok(DispatchedStream {
        generation: acc.into_generation(),
        usage_tokens,
    })
}

pub(crate) fn feed_sse(
    parser: &mut SseParser,
    acc: &mut StreamAccumulator,
    chunk: Option<&[u8]>,
    targets: &StreamTargets<'_>,
    provider_id: &str,
) -> Result<(), StreamDispatchError> {
    let consume = |frame: SseFrame| {
        forward_events(acc.consume_frame(&frame)?, targets);
        Ok(())
    };
    let result = match chunk {
        Some(bytes) => parser.push_bytes_with(bytes, consume),
        None => parser.finish_with(consume),
    };
    result.map_err(|failure| {
        let error = match failure {
            SseFeedError::Parse(SseParseError::InvalidUtf8) => {
                SolenError::Chat(ChatFailure::InvalidStreamEncoding)
            }
            SseFeedError::Consumer(error) => error,
            SseFeedError::Parse(
                err @ (SseParseError::LineTooLong { .. } | SseParseError::FrameTooLarge { .. }),
            ) => {
                return SolenError::Transient {
                    component: "providers",
                    detail: format!("provider '{provider_id}' SSE framing limit exceeded ({err})"),
                }
                .into();
            }
        };
        StreamDispatchError {
            error,
            usage_tokens: if acc.is_terminated() {
                acc.complete_usage_total()
            } else {
                None
            },
        }
    })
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
