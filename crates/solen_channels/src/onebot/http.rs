//! `OneBot` v11 HTTP action transport, `get_msg` quote preview lookup, and outbound delivery.

use std::sync::atomic::Ordering;
use std::time::Duration;

use aster_forge_http::{ResponseBodyError, read_reqwest_body_limited};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use solen_core::channel::ChannelKind;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, ChannelOutboundPort, OutboundMessage};

use super::OneBotV11Channel;
use super::envelope::parse_onebot_http_response;
use super::protocol::{
    encode_outbound_segments, extract_quote_preview, message_segments, resolve_outbound_target,
};
use crate::chunking::split_markdown_safe;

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
        if let Some(base_url) = self
            .config
            .http_api_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self.call_http_action(base_url, action, params).await;
        }
        self.call_ws_action(action, params).await
    }

    async fn call_http_action(
        &self,
        base_url: &str,
        action: &str,
        params: Value,
    ) -> Result<Value, SolenError> {
        let trimmed = base_url.trim_end_matches('/');
        let url = format!("{trimmed}/{action}");
        let timeout = Duration::from_millis(self.config.http_timeout_ms.max(500));

        let mut req = self
            .http_client
            .post(&url)
            .timeout(timeout)
            .header(CONTENT_TYPE, "application/json")
            .body(params.to_string());

        if let Some(token) = self.resolve_configured_token().await? {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }

        let response = req.send().await.map_err(|err| SolenError::Transient {
            component: "channels",
            detail: format!(
                "onebot http action '{action}' transport error: {}",
                err.is_timeout()
            ),
        })?;

        let status = response.status();
        let body = read_reqwest_body_limited(response, self.config.max_http_response_bytes)
            .await
            .map_err(|err| match err {
                ResponseBodyError::TooLarge { limit } => SolenError::Permanent {
                    component: "channels",
                    detail: format!("onebot http response exceeded {limit} bytes"),
                },
                ResponseBodyError::Read(transport) => SolenError::Transient {
                    component: "channels",
                    detail: format!("onebot http read failed ({:?})", transport.kind()),
                },
            })?;

        if status.is_server_error() || status.as_u16() == 429 {
            return Err(SolenError::Transient {
                component: "channels",
                detail: format!(
                    "onebot http action '{action}' returned HTTP {}",
                    status.as_u16()
                ),
            });
        }
        if !status.is_success() {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: format!(
                    "onebot http action '{action}' rejected HTTP {}",
                    status.as_u16()
                ),
            });
        }

        let resp = parse_onebot_http_response(action, &body)?;
        Ok(resp.data)
    }
}

impl ChannelOutboundPort for OneBotV11Channel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqPrivate
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let (action, id_field, target_id) = resolve_outbound_target(&message.conversation_key)?;
            let rendered = render_outbound_text(&message.blocks);
            if rendered.trim().is_empty() {
                return Ok(None);
            }
            let chunks = split_markdown_safe(&rendered, self.config.max_outbound_chars);
            let mut first_msg_id: Option<String> = None;

            for (idx, chunk) in chunks.into_iter().enumerate() {
                let reply_ref = if idx == 0 {
                    message.reply_to_message_id.as_deref()
                } else {
                    None
                };
                let segments = encode_outbound_segments(reply_ref, &chunk);
                let mut params = serde_json::Map::new();
                params.insert(id_field.to_owned(), Value::from(target_id));
                params.insert("message".to_owned(), segments);
                let data = self.call_action(action, Value::Object(params)).await?;
                self.metrics.messages_out.fetch_add(1, Ordering::AcqRel);
                if first_msg_id.is_none() {
                    first_msg_id = data.get("message_id").and_then(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
                    });
                }
            }
            Ok(first_msg_id)
        })
    }
}

fn render_outbound_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::with_capacity(blocks.len());
    for block in blocks {
        match block {
            ContentBlock::Text { text } => {
                if !text.is_empty() {
                    parts.push(text.clone());
                }
            }
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => {
                if let Some(p) = preview {
                    parts.push(format!("[quote:{quoted_message_id}] {p}"));
                }
            }
            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => {
                parts.push("[image]".to_owned());
            }
        }
    }
    parts.join("\n")
}
