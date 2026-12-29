//! `OneBot` v11 HTTP action transport and `get_msg` quote preview lookup.

use std::time::Duration;

use aster_forge_http::{ResponseBodyError, read_reqwest_body_limited};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use solen_core::error::SolenError;
use solen_core::ports::CancelTokenPort;

use super::OneBotV11Channel;
use super::delivery::ActionFailure::{self, CancelledBeforeSend, DefiniteFailure, Uncertain};
use super::envelope::{EnvelopeError, parse_onebot_http_response_classified};
use super::protocol::{extract_quote_preview, message_segments};

impl OneBotV11Channel {
    /// Calls `get_msg` via `OneBot` HTTP API (or active `WebSocket` action) to fetch a quoted
    /// message preview excerpt on demand.
    ///
    /// # Errors
    /// Returns [`SolenError`] if neither HTTP API nor an active WS connection is available or the call fails.
    pub async fn get_msg_preview(&self, message_id: &str) -> Result<Option<String>, SolenError> {
        let id_val = message_id
            .trim()
            .parse::<i64>()
            .map_or_else(|_| Value::String(message_id.to_owned()), Value::from);
        let data = self
            .call_action("get_msg", json!({ "message_id": id_val }))
            .await?;
        let segments =
            data.as_object()
                .and_then(message_segments)
                .ok_or_else(|| SolenError::Permanent {
                    component: "channels",
                    detail: "invalid onebot get_msg response body".to_owned(),
                })?;
        Ok(extract_quote_preview(
            &segments,
            super::MAX_QUOTE_PREVIEW_CHARS,
        ))
    }

    /// Executes an `OneBot` v11 action (`send_group_msg`, `send_private_msg`, `get_msg`), preferring
    /// the configured HTTP API and falling back to the active `WebSocket` connection.
    ///
    /// # Errors
    /// Returns [`SolenError`] on network timeout, non-zero `retcode`, oversized response, or missing transport.
    pub async fn call_action(&self, action: &str, params: Value) -> Result<Value, SolenError> {
        self.call_action_classified(action, params, None)
            .await
            .map_err(ActionFailure::into_error)
    }

    pub(super) async fn call_action_classified(
        &self,
        action: &str,
        params: Value,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<Value, ActionFailure> {
        if let Some(base_url) = self
            .config
            .http_api_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self
                .call_http_action_classified(base_url, action, params, cancel)
                .await;
        }
        self.call_ws_action_classified(action, params, cancel).await
    }

    async fn call_http_action_classified(
        &self,
        base_url: &str,
        action: &str,
        params: Value,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<Value, ActionFailure> {
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(CancelledBeforeSend);
        }
        let trimmed = base_url.trim_end_matches('/');
        let url = format!("{trimmed}/{action}");
        let timeout = Duration::from_millis(self.config.http_timeout_ms.max(500));
        let mut req = self
            .http_client
            .post(&url)
            .timeout(timeout)
            .header(CONTENT_TYPE, "application/json")
            .body(params.to_string());
        let token = tokio::select! {
            biased;
            result = self.resolve_configured_token() => result.map_err(DefiniteFailure)?,
            () = crate::cancelled(cancel) => return Err(CancelledBeforeSend),
        };
        if let Some(token) = token {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(CancelledBeforeSend);
        }
        let response = tokio::select! {
            biased;
            result = req.send() => result.map_err(|err| {
                let error = SolenError::Transient {
                    component: "channels",
                    detail: format!("onebot http action '{action}' transport error: {}", err.is_timeout()),
                };
                if err.is_connect() || err.is_builder() { DefiniteFailure(error) } else { Uncertain(error) }
            })?,
            () = crate::cancelled(cancel) => return Err(ActionFailure::cancelled_in_flight()),
        };
        let status = response.status();
        let body = tokio::select! {
            biased;
            result = read_reqwest_body_limited(response, self.config.max_http_response_bytes) =>
                result.map_err(|err| Uncertain(match err {
                    ResponseBodyError::TooLarge { limit } => SolenError::Permanent {
                        component: "channels",
                        detail: format!("onebot http response exceeded {limit} bytes"),
                    },
                    ResponseBodyError::Read(transport) => SolenError::Transient {
                        component: "channels",
                        detail: format!("onebot http read failed ({:?})", transport.kind()),
                    },
                }))?,
            () = crate::cancelled(cancel) => return Err(ActionFailure::cancelled_in_flight()),
        };
        classify_http_reply(action, status, &body)
    }
}

fn classify_http_reply(
    action: &str,
    status: http::StatusCode,
    body: &[u8],
) -> Result<Value, ActionFailure> {
    if status.is_server_error() || status.as_u16() == 429 {
        let error = SolenError::Transient {
            component: "channels",
            detail: format!(
                "onebot http action '{action}' returned HTTP {}",
                status.as_u16()
            ),
        };
        return Err(if status.is_server_error() {
            Uncertain(error)
        } else {
            DefiniteFailure(error)
        });
    }
    if !status.is_success() {
        return Err(DefiniteFailure(SolenError::Permanent {
            component: "channels",
            detail: format!(
                "onebot http action '{action}' rejected HTTP {}",
                status.as_u16()
            ),
        }));
    }
    parse_onebot_http_response_classified(action, body)
        .map(|resp| resp.data)
        .map_err(|err| {
            let error = SolenError::Permanent {
                component: "channels",
                detail: err.detail(action),
            };
            match err {
                EnvelopeError::Failure(_) => DefiniteFailure(error),
                EnvelopeError::AsyncAccepted | EnvelopeError::Invalid(_) => Uncertain(error),
            }
        })
}
