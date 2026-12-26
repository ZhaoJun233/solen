use std::time::Duration;

use crate::mcp_http::resolve_optional_secret;
use crate::ssrf::SsrfRequest;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use solen_core::error::SolenError;
use solen_core::ports::{ToolCallContext, ToolOutput};

use super::BuiltinToolsProvider;

impl BuiltinToolsProvider {
    pub(super) async fn run_websearch(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        let Some(endpoint) = self
            .config
            .builtin
            .websearch
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(SolenError::Permanent {
                component: "builtin.websearch",
                detail: "websearch endpoint is not configured".to_owned(),
            });
        };
        let query = arguments
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.websearch",
                detail: "missing non-empty 'query' argument".to_owned(),
            })?;
        let requested_max = arguments
            .get("max_results")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(self.config.builtin.websearch.max_results)
            .clamp(1, self.config.builtin.websearch.max_results.clamp(1, 20));

        let api_key = resolve_optional_secret(
            self.config.builtin.websearch.api_key_ref.as_deref(),
            self.deps.secret_store.as_ref(),
        )
        .await?;

        let timeout = Duration::from_millis(
            self.config
                .builtin
                .websearch
                .timeout_ms
                .unwrap_or(self.config.default_timeout_ms)
                .max(1),
        );
        let payload = serde_json::to_vec(&json!({
            "query": query,
            "max_results": requested_max,
        }))
        .map_err(|_ser| SolenError::Internal {
            component: "builtin.websearch",
            detail: "failed to encode websearch JSON request".to_owned(),
        })?;

        let mut req = SsrfRequest::post(endpoint, payload);
        req.timeout = timeout;
        req.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(secret) = api_key {
            let auth =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_hdr| {
                    SolenError::Permanent {
                        component: "builtin.websearch",
                        detail: "websearch api_key contains invalid header bytes".to_owned(),
                    }
                })?;
            req.headers.insert(AUTHORIZATION, auth);
        }

        let resp = self
            .deps
            .http
            .send_buffered(req, 512 * 1024, None)
            .await
            .map_err(|err| err.into_solen_error("builtin.websearch"))?;

        if !resp.status.is_success() {
            let code = resp.status.as_u16();
            return Err(if resp.status.is_server_error() || code == 429 {
                SolenError::Transient {
                    component: "builtin.websearch",
                    detail: format!("websearch upstream returned HTTP {code}"),
                }
            } else {
                SolenError::Permanent {
                    component: "builtin.websearch",
                    detail: format!("websearch upstream rejected request with HTTP {code}"),
                }
            });
        }

        let formatted = format_search_response(&resp.body, requested_max);
        Ok(ToolOutput::ok_bounded(&formatted, ctx.max_output_bytes))
    }
}

fn format_search_response(body: &[u8], max_results: usize) -> String {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return String::from_utf8_lossy(body).into_owned();
    };
    let Some(results) = val.get("results").and_then(Value::as_array) else {
        return val.to_string();
    };
    let mut lines = Vec::new();
    for (idx, item) in results.iter().take(max_results).enumerate() {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("(untitled)");
        let url = item.get("url").and_then(Value::as_str).unwrap_or("");
        let snippet = item
            .get("content")
            .or_else(|| item.get("snippet"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let rank = idx.saturating_add(1);
        lines.push(format!("{rank}. {title}\n   URL: {url}\n   {snippet}"));
    }
    if lines.is_empty() {
        "No search results found.".to_owned()
    } else {
        lines.join("\n")
    }
}
