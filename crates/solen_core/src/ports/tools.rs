//! Tool name, schema, output bounds, provider, and registry ports.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{BoxFuture, CancelTokenPort};
use crate::channel::ConversationKey;
use crate::error::SolenError;
use crate::policy::{ChatVisibility, DirectAllowlist, PrincipalRole, ToolGrant, ToolMutability};

/// Validation failures when constructing or deserializing a [`ToolName`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolNameError {
    /// Tool name was empty or exceeded 64 ASCII characters.
    #[error("tool name must be 1..=64 ASCII characters")]
    InvalidLength,
    /// Tool name contained characters outside `[A-Za-z0-9_.-]` or leading/trailing separators.
    #[error(
        "tool name must use only ASCII [A-Za-z0-9_.-] and start and end with an alphanumeric char"
    )]
    InvalidCharacters,
}

/// Validated canonical tool identifier shared by native Rust tools and MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ToolName(String);

impl TryFrom<String> for ToolName {
    type Error = ToolNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl ToolName {
    /// Validates and constructs a [`ToolName`] (`1..=64` ASCII `[A-Za-z0-9_.-]`, alphanumeric start and end).
    ///
    /// # Errors
    /// Returns [`ToolNameError`] when empty, oversized, or containing disallowed characters or leading/trailing separators.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ToolNameError> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 64 {
            return Err(ToolNameError::InvalidLength);
        }
        let valid_first = s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_last = s
            .bytes()
            .next_back()
            .is_some_and(|b| b.is_ascii_alphanumeric());
        let valid_all = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_first || !valid_last || !valid_all {
            return Err(ToolNameError::InvalidCharacters);
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the validated tool name string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Tool schema descriptor shared by native Rust tools and MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// Validated namespaced ASCII tool identifier (`<= 64` chars).
    pub name: ToolName,
    /// Concise model-facing tool description (`<= 400` chars).
    pub description: String,
    /// JSON Schema describing expected arguments.
    pub input_schema: Value,
    /// Read-only vs mutating classification used by RBAC and concurrency gates.
    pub mutability: ToolMutability,
    /// Per-call timeout ceiling in milliseconds.
    pub timeout_ms: u64,
}

/// Default hard ceiling for a single tool response payload in bytes (`24 KiB`).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;
/// Default per-tool invocation timeout in milliseconds (`15s`).
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 15_000;
/// Hard ceiling for a single tool invocation timeout in milliseconds (`60s`).
pub const MAX_TOOL_TIMEOUT_MS: u64 = 60_000;

/// Policy inputs bound to the tool list exposed to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolAuthorizationContext {
    /// Immutable catalog generation used for authorization.
    pub snapshot_version: u64,
    /// Visibility of the originating turn.
    pub chat_visibility: ChatVisibility,
    /// DM write permission of the caller.
    pub direct_allowlist: DirectAllowlist,
    /// Explicit grant for this tool name.
    pub tool_grant: ToolGrant,
    /// Classification observed at authorization time.
    pub expected_mutability: ToolMutability,
}

/// Context supplied to a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    /// Registries must reject invocations without authorization.
    pub authorization: Option<ToolAuthorizationContext>,
    /// Scoped conversation key (read-only metadata; tools must never override cross-scope).
    pub conversation_key: ConversationKey,
    /// Caller's resolved role.
    pub caller_role: PrincipalRole,
    /// Authenticated caller principal identifier (used for audit/ownership without trusting LLM args).
    pub caller_id: String,
    /// Maximum response byte ceiling enforced by the host.
    pub max_output_bytes: usize,
}

/// Bounded output returned from a tool execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    /// UTF-8 tool response payload (truncated safely if exceeding host cap).
    pub content: String,
    /// Indicates the tool signaled a domain error inside its payload.
    pub is_error: bool,
    /// Indicates host-side truncation occurred.
    pub truncated: bool,
}

/// Truncates `input` at a valid UTF-8 character boundary so the returned string is `<= max_bytes`.
///
/// When truncation occurs and `max_bytes` can fit a marker suffix, appends a concise marker while
/// still keeping the total UTF-8 byte length strictly `<= max_bytes`.
#[must_use]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    const MARKER: &str = "\n[truncated]";
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let content_budget = if max_bytes >= MARKER.len() {
        max_bytes.saturating_sub(MARKER.len())
    } else {
        max_bytes
    };
    let mut out = String::with_capacity(max_bytes);
    for ch in input.chars() {
        let next_len = out.len().saturating_add(ch.len_utf8());
        if next_len > content_budget {
            break;
        }
        out.push(ch);
    }
    if max_bytes >= MARKER.len() {
        out.push_str(MARKER);
    }
    (out, true)
}

impl ToolOutput {
    /// Constructs a successful [`ToolOutput`] enforcing UTF-8-safe byte truncation.
    #[must_use]
    pub fn ok_bounded(raw: &str, max_bytes: usize) -> Self {
        let (content, truncated) = truncate_utf8_bytes(raw, max_bytes);
        Self {
            content,
            is_error: false,
            truncated,
        }
    }

    /// Constructs a tool-error [`ToolOutput`] enforcing UTF-8-safe byte truncation.
    #[must_use]
    pub fn err_bounded(raw: &str, max_bytes: usize) -> Self {
        let (content, truncated) = truncate_utf8_bytes(raw, max_bytes);
        Self {
            content,
            is_error: true,
            truncated,
        }
    }

    /// Re-bounds an existing [`ToolOutput`] so its UTF-8 byte size never exceeds `max_bytes`.
    #[must_use]
    pub fn clamp_bytes(mut self, max_bytes: usize) -> Self {
        if self.content.len() > max_bytes {
            let (content, did_truncate) = truncate_utf8_bytes(&self.content, max_bytes);
            self.content = content;
            self.truncated = self.truncated || did_truncate;
        }
        self
    }
}

/// Single extension abstraction unifying native Rust tools and MCP servers.
pub trait ToolProvider: Send + Sync {
    /// Stable provider identifier (for example `builtin` or `mcp.docs`).
    fn provider_id(&self) -> &str;
    /// Declares all tools exported by this provider.
    fn list_tools(&self) -> &[ToolSpec];
    /// Invokes a named tool with validated JSON arguments.
    fn call<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>>;
    /// Invokes a named tool honoring a cooperative runtime-agnostic cancellation token.
    fn call_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "plugins",
                });
            }
            self.call(ctx, tool_name, arguments).await
        })
    }
    /// Performs a bounded, read-only liveness probe without mutating provider state.
    ///
    /// The default assumes stateless providers are healthy; transport-backed providers override
    /// it. Callers enforce their own outer wall-clock bound around this future.
    fn probe_health(&self) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async { Ok(()) })
    }
    /// Releases transport sessions or child process trees during hot-reload or daemon shutdown.
    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Host-level registry aggregating [`ToolProvider`] backends with policy filtering.
pub trait ToolRegistryPort: Send + Sync {
    /// Lists tools visible to a caller in the given conversation scope.
    fn list_for_scope(&self, key: &ConversationKey, role: PrincipalRole) -> Vec<ToolSpec>;
    /// Lists one consistent generation. Static registries use generation zero.
    fn list_for_scope_versioned(
        &self,
        key: &ConversationKey,
        role: PrincipalRole,
    ) -> (u64, Vec<ToolSpec>) {
        (0, self.list_for_scope(key, role))
    }
    /// Unknown or unavailable tools cannot be granted to official scopes.
    fn lookup_tool_mutability(&self, _tool_name: &str) -> Option<ToolMutability> {
        None
    }
    /// Dispatches a tool invocation after policy and timeout enforcement.
    fn invoke<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>>;
    /// Dispatches a tool invocation honoring an optional runtime-agnostic cancellation token.
    fn invoke_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "plugins",
                });
            }
            self.invoke(ctx, tool_name, arguments).await
        })
    }
    /// Returns the total number of registered tools across all active providers.
    fn tool_count(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TOOL_OUTPUT_BYTES, ToolName, ToolNameError, ToolOutput, truncate_utf8_bytes};

    #[test]
    fn truncate_utf8_bytes_preserves_multibyte_boundaries_and_cap() {
        let short = "hello 世界";
        let (unchanged, truncated) = truncate_utf8_bytes(short, 64);
        assert_eq!(unchanged, short);
        assert!(!truncated);

        // Multi-byte CJK + emoji payload exceeding 24 KiB must truncate cleanly on UTF-8 boundary.
        let large = "你好🚀".repeat(5_000);
        assert!(large.len() > MAX_TOOL_OUTPUT_BYTES);
        let out = ToolOutput::ok_bounded(&large, MAX_TOOL_OUTPUT_BYTES);
        assert!(out.truncated);
        assert!(!out.is_error);
        assert!(out.content.len() <= MAX_TOOL_OUTPUT_BYTES);
        assert!(out.content.ends_with("\n[truncated]"));
        assert!(std::str::from_utf8(out.content.as_bytes()).is_ok());

        // Very small cap below marker length still respects exact byte bound.
        let (tiny, tiny_trunc) = truncate_utf8_bytes("你好世界", 5);
        assert!(tiny_trunc);
        assert!(tiny.len() <= 5);
        assert_eq!(tiny, "你");
    }

    #[test]
    fn tool_name_enforces_charset_and_length_on_parse_and_deserialize() {
        let valid = ToolName::parse("mcp.docs_search-v1").expect("valid tool name");
        assert_eq!(valid.as_str(), "mcp.docs_search-v1");

        assert_eq!(ToolName::parse(""), Err(ToolNameError::InvalidLength));
        assert_eq!(
            ToolName::parse("a".repeat(65)),
            Err(ToolNameError::InvalidLength)
        );
        assert_eq!(
            ToolName::parse("../escape"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("bad name"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("trailing."),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("trailing-"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("trailing_"),
            Err(ToolNameError::InvalidCharacters)
        );
        assert_eq!(
            ToolName::parse("a")
                .expect("single char tool name")
                .as_str(),
            "a"
        );
        assert!(serde_json::from_str::<ToolName>(r#""bad\nname""#).is_err());
        assert!(serde_json::from_str::<ToolName>(r#""trailing.""#).is_err());
        assert!(serde_json::from_str::<ToolName>(r#""valid.tool""#).is_ok());
    }
}
