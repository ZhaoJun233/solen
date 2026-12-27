//! Linux `0600` UDS local IPC and online doctor shared contracts (RFC 0004 §2).
//!
//! One connection carries exactly one JSON `LocalIpcRequest` bounded by
//! [`LOCAL_IPC_MAX_REQUEST_BYTES`]; the server replies with one JSON `LocalIpcResponse` bounded by
//! [`LOCAL_IPC_MAX_RESPONSE_BYTES`] and closes. The transport enforces private directory/socket
//! permissions and `SO_PEERCRED`, while these DTOs freeze the wire shape shared by `solend` and
//! the CLI. Online doctor is read-only diagnostics exposed over the same protected UDS channel
//! and may equally be returned by a protected HTTP control projection; both reuse these DTOs.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::BoxFuture;
use crate::channel::ConversationKey;
use crate::error::SolenError;

/// Private runtime directory name under `<data_dir>` (mode `0700`, owner-checked by the server).
pub const LOCAL_IPC_RUN_DIR_NAME: &str = "run";
/// Socket filename under the private runtime directory (mode `0600`).
pub const LOCAL_IPC_SOCKET_FILENAME: &str = "solen.sock";
/// Private runtime directory permission bits.
pub const LOCAL_IPC_RUN_DIR_MODE: u32 = 0o700;
/// Socket file permission bits.
pub const LOCAL_IPC_SOCKET_MODE: u32 = 0o600;
/// Required conversation key prefix for online local dialogue (RFC 0004 §2.2.2).
pub const LOCAL_IPC_CONVERSATION_PREFIX: &str = "local:";
/// Maximum raw request frame bytes accepted on one UDS connection.
pub const LOCAL_IPC_MAX_REQUEST_BYTES: usize = 65_536;
/// Maximum raw response frame bytes written on one UDS connection.
pub const LOCAL_IPC_MAX_RESPONSE_BYTES: usize = 262_144;
/// Global concurrent turn ceiling across all local sessions.
pub const LOCAL_IPC_MAX_CONCURRENT_TURNS: usize = 8;
/// Bounded waiting queue size before new turns receive the `backpressure` machine code.
pub const LOCAL_IPC_MAX_QUEUED_REQUESTS: usize = 32;
/// Whole-turn wall-clock deadline in milliseconds before the `timeout` machine code.
pub const LOCAL_IPC_TURN_TIMEOUT_MS: u64 = 120_000;
/// Maximum Unicode scalar count of the `<session>` segment after `local:`.
pub const LOCAL_IPC_MAX_SESSION_CHARS: usize = 64;
/// Maximum Unicode scalar count of a logical model alias.
pub const LOCAL_IPC_MAX_MODEL_ALIAS_CHARS: usize = 64;
/// Maximum Unicode scalar count of an optional client request id.
pub const LOCAL_IPC_MAX_REQUEST_ID_CHARS: usize = 128;
/// Maximum UTF-8 byte length of one chat message text.
pub const LOCAL_IPC_MAX_MESSAGE_BYTES: usize = 32_768;
/// Maximum UTF-8 byte length of a backup target path.
pub const LOCAL_IPC_MAX_BACKUP_PATH_BYTES: usize = 4096;

/// Returns `<data_dir>/run`, the private runtime directory required to hold the socket.
#[must_use]
pub fn local_ipc_run_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCAL_IPC_RUN_DIR_NAME)
}

/// Returns the socket path relative to `<data_dir>` (`run/solen.sock`).
#[must_use]
pub fn local_ipc_socket_relative_path() -> PathBuf {
    Path::new(LOCAL_IPC_RUN_DIR_NAME).join(LOCAL_IPC_SOCKET_FILENAME)
}

/// Returns the absolute socket path `<data_dir>/run/solen.sock`.
#[must_use]
pub fn local_ipc_socket_path(data_dir: &Path) -> PathBuf {
    local_ipc_run_dir(data_dir).join(LOCAL_IPC_SOCKET_FILENAME)
}

/// Stable rejection reasons for UDS request validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LocalIpcValidationError {
    /// Conversation key is not `local:<session>` with a bounded safe session segment.
    #[error("conversation key must match local:<session> with ASCII alphanumeric, '-' or '_'")]
    InvalidConversationKey,
    /// Chat message text is empty or whitespace-only.
    #[error("chat message must not be empty")]
    EmptyMessage,
    /// Chat message text exceeds [`LOCAL_IPC_MAX_MESSAGE_BYTES`].
    #[error("chat message exceeds {LOCAL_IPC_MAX_MESSAGE_BYTES} bytes")]
    MessageTooLarge,
    /// Optional logical model alias is empty or uses unsupported characters.
    #[error("model alias is invalid")]
    InvalidModelAlias,
    /// Optional request id is empty or uses unsupported characters.
    #[error("request id is invalid")]
    InvalidRequestId,
    /// Backup target path is not an absolute pure path under the size limit.
    #[error("backup target path must be an absolute pure path without existing components")]
    InvalidBackupTargetPath,
}

impl LocalIpcValidationError {
    /// Returns the stable machine-readable validation code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConversationKey => "invalid_conversation_key",
            Self::EmptyMessage => "empty_message",
            Self::MessageTooLarge => "message_too_large",
            Self::InvalidModelAlias => "invalid_model_alias",
            Self::InvalidRequestId => "invalid_request_id",
            Self::InvalidBackupTargetPath => "invalid_backup_target_path",
        }
    }
}

fn is_session_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')
}

fn is_identifier_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')
}

/// Validates the `<session>` segment of a `local:<session>` conversation key.
///
/// # Errors
/// Returns [`LocalIpcValidationError::InvalidConversationKey`] for empty, oversized, or
/// non-alphanumeric/underscore/hyphen input (including separators and control characters).
pub fn validate_local_session_id(session: &str) -> Result<(), LocalIpcValidationError> {
    let mut count: usize = 0;
    for ch in session.chars() {
        count = count.saturating_add(1);
        if count > LOCAL_IPC_MAX_SESSION_CHARS || !is_session_char(ch) {
            return Err(LocalIpcValidationError::InvalidConversationKey);
        }
    }
    if count == 0 {
        return Err(LocalIpcValidationError::InvalidConversationKey);
    }
    Ok(())
}

/// Validates a full `local:<session>` conversation key and returns the parsed key.
///
/// # Errors
/// Returns [`LocalIpcValidationError::InvalidConversationKey`] when the prefix, session segment,
/// or [`ConversationKey`] invariants fail.
pub fn validate_local_conversation_key(
    raw: &str,
) -> Result<ConversationKey, LocalIpcValidationError> {
    let Some(session) = raw.strip_prefix(LOCAL_IPC_CONVERSATION_PREFIX) else {
        return Err(LocalIpcValidationError::InvalidConversationKey);
    };
    validate_local_session_id(session)?;
    ConversationKey::parse(raw).map_err(|_err| LocalIpcValidationError::InvalidConversationKey)
}

/// Builds `local:<session_id>` from a bare session id after validating it.
///
/// # Errors
/// Returns [`LocalIpcValidationError::InvalidConversationKey`] when the session id is invalid.
pub fn local_conversation_key_for_session(
    session_id: &str,
) -> Result<ConversationKey, LocalIpcValidationError> {
    validate_local_session_id(session_id)?;
    let raw = format!("{LOCAL_IPC_CONVERSATION_PREFIX}{session_id}");
    ConversationKey::parse(raw).map_err(|_err| LocalIpcValidationError::InvalidConversationKey)
}

fn validate_local_model_alias(alias: &str) -> Result<(), LocalIpcValidationError> {
    let count = alias.chars().count();
    if count == 0
        || count > LOCAL_IPC_MAX_MODEL_ALIAS_CHARS
        || !alias.chars().all(is_identifier_char)
    {
        return Err(LocalIpcValidationError::InvalidModelAlias);
    }
    Ok(())
}

fn validate_local_request_id(request_id: &str) -> Result<(), LocalIpcValidationError> {
    let count = request_id.chars().count();
    if count == 0
        || count > LOCAL_IPC_MAX_REQUEST_ID_CHARS
        || !request_id.chars().all(is_identifier_char)
    {
        return Err(LocalIpcValidationError::InvalidRequestId);
    }
    Ok(())
}

const EXPLICIT_EVENT_PREFIX: &str = "local-uds:v2:";

/// Encodes an explicit local request. Neither validated segment permits `:`.
///
/// # Errors
/// Rejects invalid `local:<session>` keys and request identifiers.
pub fn local_ipc_event_id(
    conversation_key: &str,
    request_id: &str,
) -> Result<String, LocalIpcValidationError> {
    validate_local_conversation_key(conversation_key)?;
    validate_local_request_id(request_id)?;
    Ok(format!(
        "{EXPLICIT_EVENT_PREFIX}{conversation_key}:{request_id}"
    ))
}

/// Lookup only. Writing this ambiguous key would reintroduce cross-session collisions.
#[must_use]
pub fn legacy_local_ipc_event_id(event_id: &str) -> Option<String> {
    let (key, request_id) = event_id
        .strip_prefix(EXPLICIT_EVENT_PREFIX)?
        .rsplit_once(':')?;
    validate_local_conversation_key(key).ok()?;
    validate_local_request_id(request_id).ok()?;
    Some(format!("local-uds-{key}-{request_id}"))
}

#[test]
fn explicit_event_ids_separate_legacy_collisions() {
    let first = local_ipc_event_id("local:task", "a-10001").expect("valid pair");
    let second = local_ipc_event_id("local:task-a", "10001").expect("valid pair");
    assert_eq!(first, "local-uds:v2:local:task:a-10001");
    assert_ne!(first, second);
    for id in [first, second] {
        assert_eq!(
            legacy_local_ipc_event_id(&id).as_deref(),
            Some("local-uds-local:task-a-10001")
        );
    }
    assert!(local_ipc_event_id("local:a:b", "c").is_err());
    assert!(local_ipc_event_id("local:a", "b:c").is_err());
    assert!(legacy_local_ipc_event_id("local-uds-instance-1").is_none());
    assert!(legacy_local_ipc_event_id("local-uds:v2:local:a:b:c").is_none());
}

/// Validates an absolute pure Unix backup target path without touching the filesystem.
///
/// # Errors
/// Returns [`LocalIpcValidationError::InvalidBackupTargetPath`] for relative paths, root or
/// trailing slashes, empty/`.`/`..` components, backslashes, control characters, or oversize input.
pub fn validate_local_ipc_backup_target(raw: &str) -> Result<(), LocalIpcValidationError> {
    if raw.is_empty() || raw.len() > LOCAL_IPC_MAX_BACKUP_PATH_BYTES {
        return Err(LocalIpcValidationError::InvalidBackupTargetPath);
    }
    if raw.chars().any(char::is_control) || raw.contains('\\') {
        return Err(LocalIpcValidationError::InvalidBackupTargetPath);
    }
    if !raw.starts_with('/') || raw == "/" || raw.ends_with('/') {
        return Err(LocalIpcValidationError::InvalidBackupTargetPath);
    }
    for component in raw.split('/').skip(1) {
        if component.is_empty() || component == "." || component == ".." {
            return Err(LocalIpcValidationError::InvalidBackupTargetPath);
        }
    }
    Ok(())
}

/// Controlled local chat request; unknown or privileged fields are rejected at deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIpcChatRequest {
    /// Conversation key required to use the `local:<session>` form.
    pub conversation_key: String,
    /// Non-empty bounded user message text.
    pub text: String,
    /// Optional logical model alias configured on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_alias: Option<String>,
    /// Optional client-supplied idempotency/receipt identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl LocalIpcChatRequest {
    /// Validates every field and returns the parsed conversation key.
    ///
    /// # Errors
    /// Returns [`LocalIpcValidationError`] when the conversation key, message, model alias, or
    /// request id violates its frozen bound or charset.
    pub fn validate(&self) -> Result<ConversationKey, LocalIpcValidationError> {
        let key = validate_local_conversation_key(&self.conversation_key)?;
        if self.text.trim().is_empty() {
            return Err(LocalIpcValidationError::EmptyMessage);
        }
        if self.text.len() > LOCAL_IPC_MAX_MESSAGE_BYTES {
            return Err(LocalIpcValidationError::MessageTooLarge);
        }
        if let Some(alias) = &self.model_alias {
            validate_local_model_alias(alias)?;
        }
        if let Some(request_id) = &self.request_id {
            validate_local_request_id(request_id)?;
        }
        Ok(key)
    }
}

/// Stable machine codes for single-request local chat receipts (RFC 0004 §2.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalIpcChatCode {
    /// Request completed with a reply.
    Replied,
    /// Reply was suppressed by conversation settings.
    Suppressed,
    /// Duplicate request id was already handled.
    Duplicate,
    /// Bounded queue was full.
    Backpressure,
    /// Client disconnected or cancellation propagated to the engine.
    Cancelled,
    /// Whole-turn deadline elapsed.
    Timeout,
    /// RBAC or explicit-session policy refused the request.
    PolicyDenied,
    /// Safe error reply delivery was not confirmed.
    SafeErrorDeliveryFailed,
    /// Safe error reply delivery finished without a complete receipt.
    SafeErrorDeliveryIncomplete,
    /// Unexpected internal failure without leaking details.
    InternalError,
}

impl LocalIpcChatCode {
    /// Returns the canonical wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replied => "replied",
            Self::Suppressed => "suppressed",
            Self::Duplicate => "duplicate",
            Self::Backpressure => "backpressure",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::PolicyDenied => "policy_denied",
            Self::SafeErrorDeliveryFailed => "safe_error_delivery_failed",
            Self::SafeErrorDeliveryIncomplete => "safe_error_delivery_incomplete",
            Self::InternalError => "internal_error",
        }
    }
}

/// Single-request local chat receipt; never echoes secrets, tokens, raw external ids, or full input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpcChatResponse {
    /// Machine code for the turn outcome.
    pub code: LocalIpcChatCode,
    /// Final reply text when the outcome produced one.
    pub reply: Option<String>,
    /// Anonymous trace identifier correlated with server logs.
    pub trace_id: String,
    /// Optional machine error code when `code` is not [`LocalIpcChatCode::Replied`].
    pub error_code: Option<String>,
    /// Optional redacted diagnostic detail.
    pub detail: Option<String>,
}

impl LocalIpcChatResponse {
    /// Creates a receipt without reply or error metadata.
    #[must_use]
    pub fn new(code: LocalIpcChatCode, trace_id: impl Into<String>) -> Self {
        Self {
            code,
            reply: None,
            trace_id: trace_id.into(),
            error_code: None,
            detail: None,
        }
    }

    /// Creates a successful [`LocalIpcChatCode::Replied`] receipt.
    #[must_use]
    pub fn replied(reply: impl Into<String>, trace_id: impl Into<String>) -> Self {
        Self {
            reply: Some(reply.into()),
            ..Self::new(LocalIpcChatCode::Replied, trace_id)
        }
    }

    /// Attaches a stable machine error code and redacted detail.
    #[must_use]
    pub fn with_error(mut self, error_code: impl Into<String>, detail: impl Into<String>) -> Self {
        self.error_code = Some(error_code.into());
        self.detail = Some(detail.into());
        self
    }
}

/// Runtime hot-backup request; the server performs all filesystem checks before writing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIpcBackupRequest {
    /// Absolute pure Unix target path validated by [`Self::validate`].
    pub target_path: String,
}

impl LocalIpcBackupRequest {
    /// Validates the target path shape without touching the filesystem.
    ///
    /// # Errors
    /// Returns [`LocalIpcValidationError::InvalidBackupTargetPath`] on invalid paths.
    pub fn validate(&self) -> Result<(), LocalIpcValidationError> {
        validate_local_ipc_backup_target(&self.target_path)
    }
}

/// Runtime hot-backup receipt produced after `VACUUM INTO` and `PRAGMA integrity_check(1)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpcBackupResponse {
    /// Backup path that was written and verified.
    pub target_path: String,
    /// Backup file size in bytes.
    pub size_bytes: u64,
    /// Whether read-only `PRAGMA integrity_check(1)` passed on the written copy.
    pub integrity_verified: bool,
}

/// Protocol-level failure response for malformed, oversized, unauthorized, or failed UDS commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpcErrorResponse {
    /// Stable machine code (never contains secrets or message content).
    pub code: String,
    /// Redacted diagnostic detail.
    pub detail: String,
    /// Anonymous trace identifier correlated with server logs.
    pub trace_id: String,
}

/// Online doctor check status matching the offline `solen doctor` projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnlineDoctorStatus {
    /// Check passed.
    Pass,
    /// Check completed with a non-fatal warning.
    Warn,
    /// Check failed.
    Fail,
    /// Check was skipped (for example probe disabled or daemon offline).
    Skipped,
}

impl OnlineDoctorStatus {
    /// Returns the canonical wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

/// One read-only online doctor check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineDoctorCheck {
    /// Stable check name (for example `mcp` or `model_probe`).
    pub name: String,
    /// Check outcome.
    pub status: OnlineDoctorStatus,
    /// Stable machine-readable check code.
    pub code: String,
    /// Redacted human-readable detail without secrets or raw external ids.
    pub detail: String,
    /// Probe latency in milliseconds when a live probe ran.
    pub latency_ms: Option<u64>,
}

impl OnlineDoctorCheck {
    /// Creates a check without latency metadata.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        status: OnlineDoctorStatus,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status,
            code: code.into(),
            detail: detail.into(),
            latency_ms: None,
        }
    }

    /// Attaches the measured probe latency in milliseconds.
    #[must_use]
    pub fn with_latency_ms(mut self, latency_ms: u64) -> Self {
        self.latency_ms = Some(latency_ms);
        self
    }
}

/// Aggregated status counts for an [`OnlineDoctorReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineDoctorSummary {
    /// Number of passed checks.
    pub pass: usize,
    /// Number of warnings.
    pub warn: usize,
    /// Number of failures.
    pub fail: usize,
    /// Number of skipped checks.
    pub skipped: usize,
}

/// Read-only online doctor report returned by a running daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineDoctorReport {
    /// Running daemon version string.
    pub daemon_version: String,
    /// Report generation Unix timestamp in seconds.
    pub generated_unix: i64,
    /// Individual check results in deterministic order.
    pub checks: Vec<OnlineDoctorCheck>,
    /// Status counts derived from `checks`.
    pub summary: OnlineDoctorSummary,
}

impl OnlineDoctorReport {
    /// Builds a report and derives its summary counts.
    #[must_use]
    pub fn new(
        daemon_version: impl Into<String>,
        generated_unix: i64,
        checks: Vec<OnlineDoctorCheck>,
    ) -> Self {
        let mut summary = OnlineDoctorSummary::default();
        for check in &checks {
            match check.status {
                OnlineDoctorStatus::Pass => summary.pass = summary.pass.saturating_add(1),
                OnlineDoctorStatus::Warn => summary.warn = summary.warn.saturating_add(1),
                OnlineDoctorStatus::Fail => summary.fail = summary.fail.saturating_add(1),
                OnlineDoctorStatus::Skipped => summary.skipped = summary.skipped.saturating_add(1),
            }
        }
        Self {
            daemon_version: daemon_version.into(),
            generated_unix,
            checks,
            summary,
        }
    }

    /// Returns `true` when any check failed.
    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.summary.fail > 0
    }
}

/// Online doctor probe selection; both probes default to enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OnlineDoctorProbeRequest {
    /// Probe configured MCP servers without copying client logic into the CLI.
    pub probe_mcp: bool,
    /// Probe upstream model reachability without triggering billed generation.
    pub probe_models: bool,
}

impl Default for OnlineDoctorProbeRequest {
    fn default() -> Self {
        Self::all()
    }
}

impl OnlineDoctorProbeRequest {
    /// Enables both MCP and non-billable model probes.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            probe_mcp: true,
            probe_models: true,
        }
    }

    /// Disables both probes (health projection only).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            probe_mcp: false,
            probe_models: false,
        }
    }
}

/// Layer 3 server-side port implemented by the composition root using `solen_plugins` and
/// `solen_providers`; the CLI never duplicates MCP client or provider probe logic.
pub trait OnlineDoctorProbePort: Send + Sync {
    /// Runs read-only online probes and returns a redacted report.
    ///
    /// Implementations must not trigger billed model generation and must report probe failures
    /// as failed/warn checks instead of leaking raw provider payloads.
    fn probe<'a>(
        &'a self,
        request: &'a OnlineDoctorProbeRequest,
    ) -> BoxFuture<'a, Result<OnlineDoctorReport, SolenError>>;
}

/// One UDS request frame; exactly one JSON object is read per connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum LocalIpcRequest {
    /// Controlled local dialogue turn.
    Chat(LocalIpcChatRequest),
    /// Runtime hot backup delegation.
    Backup(LocalIpcBackupRequest),
    /// Read-only online doctor probe.
    Doctor(OnlineDoctorProbeRequest),
}

/// One UDS response frame; exactly one JSON object is written per connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum LocalIpcResponse {
    /// Local dialogue receipt.
    Chat(LocalIpcChatResponse),
    /// Hot backup receipt.
    Backup(LocalIpcBackupResponse),
    /// Online doctor report.
    Doctor(OnlineDoctorReport),
    /// Protocol or operation failure.
    Error(LocalIpcErrorResponse),
}

#[cfg(test)]
mod tests {
    use super::{
        LOCAL_IPC_MAX_MESSAGE_BYTES, LOCAL_IPC_MAX_SESSION_CHARS, LocalIpcBackupRequest,
        LocalIpcChatCode, LocalIpcChatRequest, LocalIpcChatResponse, LocalIpcErrorResponse,
        LocalIpcRequest, LocalIpcResponse, LocalIpcValidationError, OnlineDoctorCheck,
        OnlineDoctorProbeRequest, OnlineDoctorReport, OnlineDoctorStatus,
        local_conversation_key_for_session, local_ipc_run_dir, local_ipc_socket_path,
        local_ipc_socket_relative_path, validate_local_conversation_key,
        validate_local_ipc_backup_target, validate_local_session_id,
    };
    use std::path::Path;

    #[test]
    fn socket_paths_match_private_run_directory_layout() {
        let data_dir = Path::new("/synthetic/data");
        assert_eq!(
            local_ipc_run_dir(data_dir),
            Path::new("/synthetic/data/run")
        );
        assert_eq!(
            local_ipc_socket_relative_path(),
            Path::new("run/solen.sock")
        );
        assert_eq!(
            local_ipc_socket_path(data_dir),
            Path::new("/synthetic/data/run/solen.sock")
        );
    }

    #[test]
    fn chat_request_rejects_privileged_and_unknown_fields() {
        let base = r#""conversation_key":"local:cli-default","text":"synthetic-message-10001""#;
        let valid = format!("{{{base}}}");
        assert!(serde_json::from_str::<LocalIpcChatRequest>(&valid).is_ok());
        for field in [
            r#""role":"owner""#,
            r#""sender":"synthetic-sender-10001""#,
            r#""allowed_tools":["memory_write"]"#,
            r#""channel":"qq_private""#,
            r#""principal_id":"synthetic-principal-10001""#,
            r#""conversation_prefix":"official:""#,
        ] {
            let raw = format!("{{{base},{field}}}");
            assert!(
                serde_json::from_str::<LocalIpcChatRequest>(&raw).is_err(),
                "chat request must reject {field}"
            );
        }
        let raw = r#"{"command":"chat","conversation_key":"local:cli-default","text":"hi","role":"owner"}"#;
        assert!(serde_json::from_str::<LocalIpcRequest>(raw).is_err());
        let raw = r#"{"command":"backup","target_path":"/synthetic/backup.db","extra":1}"#;
        assert!(serde_json::from_str::<LocalIpcRequest>(raw).is_err());
        let raw = r#"{"command":"doctor","probe_mcp":true,"unknown":true}"#;
        assert!(serde_json::from_str::<LocalIpcRequest>(raw).is_err());
    }

    #[test]
    fn conversation_key_validation_enforces_prefix_length_and_charset() {
        assert!(validate_local_session_id("cli-default").is_ok());
        assert!(validate_local_conversation_key("local:convA_1").is_ok());
        assert_eq!(
            local_conversation_key_for_session("cli")
                .expect("session key")
                .as_str(),
            "local:cli"
        );
        for raw in [
            "",
            "local:",
            "LOCAL:cli",
            "official:local:cli",
            "local:../escape",
            "local:a/b",
            "local:a\\b",
            "local:a b",
            "local:中文",
            "local:a:b",
            "local:cli\n",
            "group:10001",
        ] {
            assert!(
                validate_local_conversation_key(raw).is_err(),
                "must reject {raw:?}"
            );
        }
        let long = format!("local:{}", "a".repeat(LOCAL_IPC_MAX_SESSION_CHARS));
        assert!(validate_local_conversation_key(&long).is_ok());
        let too_long = format!(
            "local:{}",
            "a".repeat(LOCAL_IPC_MAX_SESSION_CHARS.saturating_add(1))
        );
        assert_eq!(
            validate_local_conversation_key(&too_long),
            Err(LocalIpcValidationError::InvalidConversationKey)
        );
        assert!(local_conversation_key_for_session("local:cli").is_err());
    }

    #[test]
    fn chat_request_validation_bounds_message_alias_and_request_id() {
        let valid = LocalIpcChatRequest {
            conversation_key: "local:cli".into(),
            text: "synthetic message".into(),
            model_alias: Some("default-fast_1.0".into()),
            request_id: Some("req-10001".into()),
        };
        assert!(valid.validate().is_ok());

        let empty = LocalIpcChatRequest {
            text: "   ".into(),
            ..valid.clone()
        };
        assert_eq!(empty.validate(), Err(LocalIpcValidationError::EmptyMessage));

        let oversized = LocalIpcChatRequest {
            text: "a".repeat(LOCAL_IPC_MAX_MESSAGE_BYTES.saturating_add(1)),
            ..valid.clone()
        };
        assert_eq!(
            oversized.validate(),
            Err(LocalIpcValidationError::MessageTooLarge)
        );

        let bad_alias = LocalIpcChatRequest {
            model_alias: Some("bad alias".into()),
            ..valid.clone()
        };
        assert_eq!(
            bad_alias.validate(),
            Err(LocalIpcValidationError::InvalidModelAlias)
        );

        let bad_request_id = LocalIpcChatRequest {
            request_id: Some(String::new()),
            ..valid
        };
        assert_eq!(
            bad_request_id.validate(),
            Err(LocalIpcValidationError::InvalidRequestId)
        );
        assert_eq!(
            LocalIpcValidationError::EmptyMessage.code(),
            "empty_message"
        );
    }

    #[test]
    fn backup_target_validation_rejects_non_pure_or_relative_paths() {
        assert!(validate_local_ipc_backup_target("/var/backups/solen.db").is_ok());
        for raw in [
            "",
            "relative/solen.db",
            "/",
            "/var/backups/",
            "/var//backups/solen.db",
            "/var/../solen.db",
            "/var/./solen.db",
            "/var/back\\ups.db",
            "/var/backup\n.db",
            "C:/synthetic/solen.db",
        ] {
            assert!(
                validate_local_ipc_backup_target(raw).is_err(),
                "must reject {raw:?}"
            );
        }
        let request = LocalIpcBackupRequest {
            target_path: "/synthetic/backup.db".into(),
        };
        assert!(request.validate().is_ok());
    }

    #[test]
    fn chat_codes_serialize_to_frozen_wire_tokens() {
        let cases = [
            (LocalIpcChatCode::Replied, "replied"),
            (LocalIpcChatCode::Suppressed, "suppressed"),
            (LocalIpcChatCode::Duplicate, "duplicate"),
            (LocalIpcChatCode::Backpressure, "backpressure"),
            (LocalIpcChatCode::Cancelled, "cancelled"),
            (LocalIpcChatCode::Timeout, "timeout"),
            (LocalIpcChatCode::PolicyDenied, "policy_denied"),
            (
                LocalIpcChatCode::SafeErrorDeliveryFailed,
                "safe_error_delivery_failed",
            ),
            (
                LocalIpcChatCode::SafeErrorDeliveryIncomplete,
                "safe_error_delivery_incomplete",
            ),
            (LocalIpcChatCode::InternalError, "internal_error"),
        ];
        for (code, token) in cases {
            assert_eq!(code.as_str(), token);
            assert_eq!(
                serde_json::to_value(code).expect("code json"),
                serde_json::json!(token)
            );
        }
    }

    #[test]
    fn request_and_response_envelopes_round_trip_and_reject_unknown_command() {
        let chat_request = LocalIpcRequest::Chat(LocalIpcChatRequest {
            conversation_key: "local:cli".into(),
            text: "synthetic message".into(),
            model_alias: None,
            request_id: Some("req-10001".into()),
        });
        let value = serde_json::to_value(&chat_request).expect("chat request json");
        assert_eq!(value.get("command"), Some(&serde_json::json!("chat")));
        assert_eq!(
            serde_json::from_value::<LocalIpcRequest>(value).expect("chat round trip"),
            chat_request
        );

        let doctor_request = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::all());
        let value = serde_json::to_value(&doctor_request).expect("doctor request json");
        assert_eq!(value.get("command"), Some(&serde_json::json!("doctor")));
        assert_eq!(
            serde_json::from_value::<LocalIpcRequest>(value).expect("doctor round trip"),
            doctor_request
        );

        let reply = LocalIpcResponse::Chat(LocalIpcChatResponse::replied(
            "synthetic reply",
            "trace-10001",
        ));
        let value = serde_json::to_value(&reply).expect("chat response json");
        assert_eq!(value.get("command"), Some(&serde_json::json!("chat")));
        assert_eq!(value.get("code"), Some(&serde_json::json!("replied")));
        assert_eq!(value.get("error_code"), Some(&serde_json::Value::Null));
        assert_eq!(
            serde_json::from_value::<LocalIpcResponse>(value).expect("chat response round trip"),
            reply
        );

        let failure = LocalIpcResponse::Error(LocalIpcErrorResponse {
            code: "request_too_large".into(),
            detail: "request exceeds limit".into(),
            trace_id: "trace-10002".into(),
        });
        let value = serde_json::to_value(&failure).expect("error response json");
        assert_eq!(
            serde_json::from_value::<LocalIpcResponse>(value).expect("error round trip"),
            failure
        );
        assert!(serde_json::from_str::<LocalIpcRequest>(r#"{"command":"unknown"}"#).is_err());
    }

    #[test]
    fn online_doctor_report_derives_summary_and_serializes_checks() {
        let checks = vec![
            OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Pass,
                "mcp_ok",
                "2 servers reachable",
            )
            .with_latency_ms(12),
            OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_skipped",
                "billing generation disabled",
            ),
            OnlineDoctorCheck::new(
                "storage",
                OnlineDoctorStatus::Fail,
                "storage_fail",
                "synthetic failure",
            ),
            OnlineDoctorCheck::new(
                "reminders",
                OnlineDoctorStatus::Skipped,
                "reminders_disabled",
                "feature off",
            ),
        ];
        let report = OnlineDoctorReport::new("0.1.0", 1_700_000_000, checks);
        assert_eq!(report.summary.pass, 1);
        assert_eq!(report.summary.warn, 1);
        assert_eq!(report.summary.fail, 1);
        assert_eq!(report.summary.skipped, 1);
        assert!(report.has_failures());

        let value = serde_json::to_value(&report).expect("doctor report json");
        assert_eq!(
            value.get("daemon_version"),
            Some(&serde_json::json!("0.1.0"))
        );
        let checks = value
            .get("checks")
            .and_then(serde_json::Value::as_array)
            .expect("checks array");
        let first = checks.first().expect("first check");
        assert_eq!(first.get("status"), Some(&serde_json::json!("pass")));
        assert_eq!(first.get("latency_ms"), Some(&serde_json::json!(12)));
        let second = checks.get(1).expect("second check");
        assert_eq!(second.get("latency_ms"), Some(&serde_json::Value::Null));
        assert_eq!(OnlineDoctorStatus::Skipped.as_str(), "skipped");

        let request = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::none());
        let value = serde_json::to_value(&request).expect("probe request json");
        assert_eq!(value.get("probe_mcp"), Some(&serde_json::json!(false)));
        assert_eq!(value.get("probe_models"), Some(&serde_json::json!(false)));
        let parsed: LocalIpcRequest =
            serde_json::from_str(r#"{"command":"doctor"}"#).expect("defaults enabled");
        assert_eq!(
            parsed,
            LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::all())
        );
    }
}
