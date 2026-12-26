//! Standard Streamable HTTP MCP client over [`SsrfSafeHttpClient`].
//!
//! Implements JSON-RPC 2.0 `initialize`, `notifications/initialized`, `tools/list`, and `tools/call`
//! with compatibility for both `application/json` and bounded `text/event-stream` SSE responses,
//! write-only Bearer authentication (zero secret leakage), and Fail-Closed `allowed_tools` gating.

mod client;
#[cfg(test)]
mod tests;

#[cfg(any(feature = "mcp-stdio", feature = "builtin-websearch", test))]
pub(crate) use client::resolve_optional_secret;
pub use client::{MAX_MCP_HTTP_RESPONSE_BYTES, McpHttpProvider};
#[cfg(feature = "mcp-stdio")]
pub(crate) use client::{extract_jsonrpc_result, parse_mcp_tool_output};
