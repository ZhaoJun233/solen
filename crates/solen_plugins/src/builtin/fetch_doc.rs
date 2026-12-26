use std::time::Duration;

use crate::html::{looks_like_html, strip_html_to_text};
use crate::ssrf::SsrfRequest;
use http::header::CONTENT_TYPE;
use serde_json::Value;
use solen_core::error::SolenError;
use solen_core::ports::{ToolCallContext, ToolOutput};

use super::BuiltinToolsProvider;

impl BuiltinToolsProvider {
    pub(super) async fn run_fetch_doc(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        let url = arguments
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.fetch_doc",
                detail: "missing non-empty 'url' argument".to_owned(),
            })?;
        let timeout = Duration::from_millis(
            self.config
                .builtin
                .fetch_doc
                .timeout_ms
                .unwrap_or(self.config.default_timeout_ms)
                .max(1),
        );
        let mut req = SsrfRequest::get(url);
        req.timeout = timeout;

        let resp = self
            .deps
            .http
            .send_buffered(req, self.config.builtin.fetch_doc.max_response_bytes, None)
            .await
            .map_err(|err| err.into_solen_error("builtin.fetch_doc"))?;

        if !resp.status.is_success() {
            let code = resp.status.as_u16();
            return Err(if resp.status.is_server_error() || code == 429 {
                SolenError::Transient {
                    component: "builtin.fetch_doc",
                    detail: format!("fetch_doc returned HTTP {code}"),
                }
            } else {
                SolenError::Permanent {
                    component: "builtin.fetch_doc",
                    detail: format!("fetch_doc rejected with HTTP {code}"),
                }
            });
        }

        let content_type = resp.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        let raw_text = String::from_utf8_lossy(&resp.body);
        let cleaned = if looks_like_html(content_type, &raw_text) {
            strip_html_to_text(&raw_text)
        } else {
            raw_text.into_owned()
        };
        Ok(ToolOutput::ok_bounded(&cleaned, ctx.max_output_bytes))
    }
}
