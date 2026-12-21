//! Three-tier RBAC and Fail-Closed read/write tool access policy (RFC 0002).
//!
//! Security invariants:
//! - `Blocked` principals are always denied.
//! - `official:` conversations never invoke mutating tools and require explicit allowlist grants
//!   even for read-only tools.
//! - Unregistered or ungranted tools fail closed.
//! - `Member` principals may only invoke explicitly granted read-only tools in groups; mutating
//!   tools require `Owner`/`Admin` or an explicitly allowlisted direct-message conversation.

use serde::{Deserialize, Serialize};

use crate::channel::ConversationKey;
use crate::ports::{AccessRule, ToolName};
use crate::redaction::redact_text_shape;

/// Three-tier authorization role plus explicit blocked refusal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    /// Instance owner with full administrative and tool authority in private domains.
    Owner,
    /// Delegated administrator with management and authorized read/write tool access.
    Admin,
    /// Standard group or direct-message participant.
    Member,
    /// Explicitly blocked principal (Fail-Closed).
    Blocked,
}

impl PrincipalRole {
    /// Returns `true` for `Owner` and `Admin`.
    #[must_use]
    pub const fn is_elevated(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Whether a tool performs side effects or state mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolMutability {
    /// Pure read-only inspection or external read-only query.
    ReadOnly,
    /// Writes memory, creates reminders, or mutates external/local state.
    Mutating,
}

/// Whether a conversation is a multi-user group or a 1:1 direct message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatVisibility {
    /// Shared group chat.
    Group,
    /// 1:1 direct message.
    Direct,
}

/// Whether a direct-message conversation is on the explicit write-tool allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectAllowlist {
    /// Explicitly allowlisted direct chat.
    Allowlisted,
    /// Not on the direct-message allowlist.
    NotAllowlisted,
}

/// Whether the requested tool is explicitly enabled and allowed for the current scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolGrant {
    /// Tool is explicitly granted in configuration/policy.
    ExplicitlyAllowed,
    /// Tool is absent from the allowlist (Fail-Closed default).
    NotGranted,
}

/// Whether the requested tool name resolved to a verified entry in the active tool catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolVerification {
    /// Tool name resolved to a verified catalog entry with known mutability.
    Verified,
    /// Tool name could not be verified; callers must never infer read or write capability.
    Unverified,
}

/// Input parameters for evaluating a single tool invocation against Solen's RBAC policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolAccessRequest<'a> {
    /// Target conversation scope key.
    pub conversation_key: &'a ConversationKey,
    /// Resolved principal role for this conversation.
    pub role: PrincipalRole,
    /// Group vs direct chat context.
    pub chat_visibility: ChatVisibility,
    /// Direct-message allowlist status (relevant only when `chat_visibility == Direct`).
    pub direct_allowlist: DirectAllowlist,
    /// Tool read-only vs mutating classification.
    pub tool_mutability: ToolMutability,
    /// Whether the tool is explicitly enabled for this scope.
    pub tool_grant: ToolGrant,
    /// Whether the tool name was verified against the active catalog.
    pub tool_verification: ToolVerification,
}

/// Machine-readable reason why a tool request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDenyReason {
    /// Principal is explicitly blocked.
    BlockedPrincipal,
    /// Tool name could not be verified against the active catalog (Fail-Closed).
    UnverifiedTool,
    /// Mutating tools are never permitted inside the isolated `official:` trust domain.
    OfficialDomainMutatingForbidden,
    /// Read-only tools inside `official:` require an explicit allowlist grant.
    OfficialDomainRequiresExplicitGrant,
    /// Tool is not on the explicit allowlist (Fail-Closed).
    ToolNotGranted,
    /// Mutating tools require `Owner`/`Admin` or an allowlisted direct message.
    MutatingRequiresElevatedRole,
}

/// Outcome of evaluating [`ToolAccessRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolAccessDecision {
    /// Tool invocation is permitted.
    Allow,
    /// Tool invocation is rejected with an explicit reason.
    Deny(ToolDenyReason),
}

/// Pure, Fail-Closed policy evaluator for tool invocations.
#[must_use]
pub fn evaluate_tool_access(request: &ToolAccessRequest<'_>) -> ToolAccessDecision {
    if request.role == PrincipalRole::Blocked {
        return ToolAccessDecision::Deny(ToolDenyReason::BlockedPrincipal);
    }

    if request.conversation_key.is_official() {
        // Never infer mutability for an unknown tool inside the official domain.
        if request.tool_verification == ToolVerification::Unverified {
            return ToolAccessDecision::Deny(ToolDenyReason::UnverifiedTool);
        }
        if request.tool_mutability == ToolMutability::Mutating {
            return ToolAccessDecision::Deny(ToolDenyReason::OfficialDomainMutatingForbidden);
        }
        return match request.tool_grant {
            ToolGrant::ExplicitlyAllowed => ToolAccessDecision::Allow,
            ToolGrant::NotGranted => {
                ToolAccessDecision::Deny(ToolDenyReason::OfficialDomainRequiresExplicitGrant)
            }
        };
    }

    if request.tool_grant == ToolGrant::NotGranted
        || request.tool_verification == ToolVerification::Unverified
    {
        return ToolAccessDecision::Deny(ToolDenyReason::ToolNotGranted);
    }

    match (request.role, request.tool_mutability) {
        (PrincipalRole::Owner | PrincipalRole::Admin, _)
        | (PrincipalRole::Member, ToolMutability::ReadOnly) => ToolAccessDecision::Allow,
        (PrincipalRole::Member, ToolMutability::Mutating) => {
            if request.chat_visibility == ChatVisibility::Direct
                && request.direct_allowlist == DirectAllowlist::Allowlisted
            {
                ToolAccessDecision::Allow
            } else {
                ToolAccessDecision::Deny(ToolDenyReason::MutatingRequiresElevatedRole)
            }
        }
        (PrincipalRole::Blocked, _) => ToolAccessDecision::Deny(ToolDenyReason::BlockedPrincipal),
    }
}

/// Maximum UTF-8 byte length of an access-rule scope key.
pub const MAX_ACCESS_RULE_SCOPE_BYTES: usize = 256;
/// Maximum Unicode scalar count of an access-rule principal identifier.
pub const MAX_ACCESS_RULE_PRINCIPAL_CHARS: usize = 128;
/// Maximum number of explicitly granted tools in one access rule.
pub const MAX_ACCESS_RULE_TOOLS: usize = 64;
/// Fixed label emitted for an unverified or unknown tool in redacted audit records.
pub const UNKNOWN_AUDIT_TOOL: &str = "<unknown>";

impl ToolDenyReason {
    /// Returns the stable `snake_case` machine identifier used in structured audit records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedPrincipal => "blocked_principal",
            Self::UnverifiedTool => "unverified_tool",
            Self::OfficialDomainMutatingForbidden => "official_domain_mutating_forbidden",
            Self::OfficialDomainRequiresExplicitGrant => "official_domain_requires_explicit_grant",
            Self::ToolNotGranted => "tool_not_granted",
            Self::MutatingRequiresElevatedRole => "mutating_requires_elevated_role",
        }
    }
}

/// Static access-rule validation failure with a stable control-plane machine code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleValidationError {
    /// Scope key was empty, oversized, or not a valid conversation key / global `*`.
    #[error("scope_key must be a valid conversation key or '*' within 256 bytes")]
    InvalidScopeKey,
    /// Principal identifier was empty, oversized, or contained whitespace or control chars.
    #[error("principal_id must be 1..=128 characters without whitespace or control characters")]
    InvalidPrincipalId,
    /// More than 64 tools were listed.
    #[error("allowed_tools must contain at most 64 entries")]
    TooManyTools,
    /// A listed tool name violates canonical tool-name syntax.
    #[error("allowed_tools contains an invalid tool name")]
    InvalidToolName,
    /// Official trust-domain scopes only permit `Member` or `Blocked` roles.
    #[error("official scopes require member or blocked roles")]
    OfficialDomainRoleForbidden,
    /// Official trust-domain scopes cannot be direct-allowlisted.
    #[error("official scopes cannot be direct-allowlisted")]
    OfficialDomainDirectAllowlistForbidden,
    /// The global `*` scope cannot be direct-allowlisted.
    #[error("global '*' scope cannot be direct-allowlisted")]
    GlobalAllowlistForbidden,
    /// An official-scope tool is not registered or not classified read-only.
    #[error("official scopes require registered read-only tools")]
    OfficialDomainToolNotReadOnly,
}

impl RuleValidationError {
    /// Returns the stable control-plane machine code matching existing API errors.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidScopeKey
            | Self::InvalidPrincipalId
            | Self::TooManyTools
            | Self::InvalidToolName => "invalid_request",
            Self::OfficialDomainRoleForbidden
            | Self::OfficialDomainDirectAllowlistForbidden
            | Self::OfficialDomainToolNotReadOnly => "official_domain_forbidden",
            Self::GlobalAllowlistForbidden => "global_allowlist_forbidden",
        }
    }
}

/// Validates a `(scope_key, principal_id)` pair used by rule list/delete lookups.
///
/// Mirrors `solen_control` semantics: scope must parse as [`ConversationKey`] (`"*"` is valid) and
/// stay within 256 bytes; principal must be 1..=128 non-whitespace non-control characters.
///
/// # Errors
/// Returns [`RuleValidationError::InvalidScopeKey`] or [`RuleValidationError::InvalidPrincipalId`].
pub fn validate_rule_key(scope_key: &str, principal_id: &str) -> Result<(), RuleValidationError> {
    if scope_key.len() > MAX_ACCESS_RULE_SCOPE_BYTES || ConversationKey::parse(scope_key).is_err() {
        return Err(RuleValidationError::InvalidScopeKey);
    }
    if !(1..=MAX_ACCESS_RULE_PRINCIPAL_CHARS).contains(&principal_id.chars().count())
        || principal_id
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(RuleValidationError::InvalidPrincipalId);
    }
    Ok(())
}

/// Validates static RBAC rule constraints (scope, principal, role, allowlist, tool count and names).
///
/// Dynamic tool registration is intentionally out of scope; callers managing `official:` scopes
/// must also run [`validate_official_tools`] (or fail closed when tools cannot be verified).
///
/// # Errors
/// Returns the first [`RuleValidationError`] violation in deterministic order.
pub fn validate_access_rule_fields(
    scope_key: &str,
    principal_id: &str,
    role: PrincipalRole,
    direct_allowlist: DirectAllowlist,
    allowed_tools: &[String],
) -> Result<(), RuleValidationError> {
    let direct_allowlisted = direct_allowlist == DirectAllowlist::Allowlisted;
    validate_rule_key(scope_key, principal_id)?;
    if allowed_tools.len() > MAX_ACCESS_RULE_TOOLS {
        return Err(RuleValidationError::TooManyTools);
    }
    if allowed_tools
        .iter()
        .any(|tool| ToolName::parse(tool).is_err())
    {
        return Err(RuleValidationError::InvalidToolName);
    }
    let official = ConversationKey::parse(scope_key).is_ok_and(|key| key.is_official());
    if official {
        if role.is_elevated() {
            return Err(RuleValidationError::OfficialDomainRoleForbidden);
        }
        if direct_allowlisted {
            return Err(RuleValidationError::OfficialDomainDirectAllowlistForbidden);
        }
    } else if scope_key == "*" && direct_allowlisted {
        return Err(RuleValidationError::GlobalAllowlistForbidden);
    }
    Ok(())
}

/// Validates an [`AccessRule`] against static RBAC constraints.
///
/// # Errors
/// Returns [`RuleValidationError`] when any invariant fails.
pub fn validate_access_rule(rule: &AccessRule) -> Result<(), RuleValidationError> {
    let direct_allowlist = if rule.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    validate_access_rule_fields(
        &rule.scope_key,
        &rule.principal_id,
        rule.role,
        direct_allowlist,
        &rule.allowed_tools,
    )
}

/// Validates that every tool on an `official:` access rule resolves to a registered read-only tool.
///
/// Callers that cannot verify dynamic registration (for example offline tooling without a tool
/// registry) must fail closed instead of skipping this check.
///
/// # Errors
/// Returns [`RuleValidationError::OfficialDomainToolNotReadOnly`] when any tool is unknown or not
/// classified [`ToolMutability::ReadOnly`].
pub fn validate_official_tools(
    allowed_tools: &[String],
    lookup_mutability: impl Fn(&str) -> Option<ToolMutability>,
) -> Result<(), RuleValidationError> {
    if allowed_tools
        .iter()
        .any(|name| lookup_mutability(name) != Some(ToolMutability::ReadOnly))
    {
        return Err(RuleValidationError::OfficialDomainToolNotReadOnly);
    }
    Ok(())
}

/// Enforcement layer for two-layer RBAC auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RbacAuditStage {
    /// Engine precheck before dispatching a tool call.
    Precheck,
    /// Plugin or registry execution-time verification.
    Execution,
}

impl RbacAuditStage {
    /// Returns the stable `snake_case` stage label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Precheck => "precheck",
            Self::Execution => "execution",
        }
    }
}

/// Structured, redacted RBAC audit record shared by engine precheck and plugin execution layers.
///
/// Never contains message bodies, tool arguments, raw platform identifiers, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RbacAuditRecord {
    /// Enforcement layer that emitted this record.
    pub stage: RbacAuditStage,
    /// Stable machine-readable denial or enforcement reason.
    pub reason: &'static str,
    /// Verified canonical tool name, or [`UNKNOWN_AUDIT_TOOL`] when unknown or unverified.
    pub verified_tool: String,
    /// Verified mutability classification; `None` when unverified (never guessed).
    pub mutability: Option<ToolMutability>,
    /// Caller role resolved before policy evaluation.
    pub caller_role: PrincipalRole,
    /// Display-redacted conversation scope shape (never the raw key).
    pub redacted_scope: String,
}

impl RbacAuditRecord {
    /// Creates a redacted audit record with an unverified tool placeholder and no mutability claim.
    #[must_use]
    pub fn new(
        stage: RbacAuditStage,
        reason: &'static str,
        caller_role: PrincipalRole,
        conversation_key: &ConversationKey,
    ) -> Self {
        Self {
            stage,
            reason,
            verified_tool: UNKNOWN_AUDIT_TOOL.to_owned(),
            mutability: None,
            caller_role,
            redacted_scope: redact_text_shape(conversation_key.as_str()),
        }
    }

    /// Records a verified canonical tool name and its verified mutability classification.
    ///
    /// Invalid or non-canonical tool names are replaced with [`UNKNOWN_AUDIT_TOOL`] and leave
    /// `mutability` unset so audit logs never echo untrusted text or guess write capability.
    #[must_use]
    pub fn with_verified_tool(mut self, tool_name: &str, mutability: ToolMutability) -> Self {
        match ToolName::parse(tool_name) {
            Ok(valid) => {
                valid.as_str().clone_into(&mut self.verified_tool);
                self.mutability = Some(mutability);
            }
            Err(_err) => {
                UNKNOWN_AUDIT_TOOL.clone_into(&mut self.verified_tool);
                self.mutability = None;
            }
        }
        self
    }

    /// Serializes the record to a JSON object for structured redacted logging.
    #[must_use]
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ChatVisibility, DirectAllowlist, PrincipalRole, ToolAccessDecision, ToolAccessRequest,
        ToolDenyReason, ToolGrant, ToolMutability, ToolVerification, evaluate_tool_access,
    };
    use crate::channel::ConversationKey;

    #[test]
    fn blocked_principal_is_always_denied() {
        let key = ConversationKey::parse("group:10001").expect("key");
        let decision = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &key,
            role: PrincipalRole::Blocked,
            chat_visibility: ChatVisibility::Direct,
            direct_allowlist: DirectAllowlist::Allowlisted,
            tool_mutability: ToolMutability::ReadOnly,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            tool_verification: ToolVerification::Verified,
        });
        assert_eq!(
            decision,
            ToolAccessDecision::Deny(ToolDenyReason::BlockedPrincipal)
        );
    }

    #[test]
    fn official_domain_forbids_mutating_and_requires_explicit_grant() {
        let official = ConversationKey::parse("official:group:10001").expect("official key");

        let mutating = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &official,
            role: PrincipalRole::Owner,
            chat_visibility: ChatVisibility::Direct,
            direct_allowlist: DirectAllowlist::Allowlisted,
            tool_mutability: ToolMutability::Mutating,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            tool_verification: ToolVerification::Verified,
        });
        assert_eq!(
            mutating,
            ToolAccessDecision::Deny(ToolDenyReason::OfficialDomainMutatingForbidden)
        );

        let ungranted_read = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &official,
            role: PrincipalRole::Member,
            chat_visibility: ChatVisibility::Group,
            direct_allowlist: DirectAllowlist::NotAllowlisted,
            tool_mutability: ToolMutability::ReadOnly,
            tool_grant: ToolGrant::NotGranted,
            tool_verification: ToolVerification::Verified,
        });
        assert_eq!(
            ungranted_read,
            ToolAccessDecision::Deny(ToolDenyReason::OfficialDomainRequiresExplicitGrant)
        );

        let granted_read = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &official,
            role: PrincipalRole::Member,
            chat_visibility: ChatVisibility::Group,
            direct_allowlist: DirectAllowlist::NotAllowlisted,
            tool_mutability: ToolMutability::ReadOnly,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            tool_verification: ToolVerification::Verified,
        });
        assert_eq!(granted_read, ToolAccessDecision::Allow);
    }

    #[test]
    fn official_domain_unverified_tool_never_assumes_mutating_reason() {
        let official = ConversationKey::parse("official:group:10001").expect("official key");
        for role in [
            PrincipalRole::Owner,
            PrincipalRole::Admin,
            PrincipalRole::Member,
        ] {
            let decision = evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &official,
                role,
                chat_visibility: ChatVisibility::Group,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::Mutating,
                tool_grant: ToolGrant::NotGranted,
                tool_verification: ToolVerification::Unverified,
            });
            assert_eq!(
                decision,
                ToolAccessDecision::Deny(ToolDenyReason::UnverifiedTool)
            );
        }
        assert_eq!(ToolDenyReason::UnverifiedTool.as_str(), "unverified_tool");

        let group = ConversationKey::parse("group:10001").expect("group key");
        let ungranted_unverified = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &group,
            role: PrincipalRole::Member,
            chat_visibility: ChatVisibility::Group,
            direct_allowlist: DirectAllowlist::NotAllowlisted,
            tool_mutability: ToolMutability::Mutating,
            tool_grant: ToolGrant::NotGranted,
            tool_verification: ToolVerification::Unverified,
        });
        assert_eq!(
            ungranted_unverified,
            ToolAccessDecision::Deny(ToolDenyReason::ToolNotGranted)
        );
        let granted_unverified = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &group,
            role: PrincipalRole::Owner,
            chat_visibility: ChatVisibility::Direct,
            direct_allowlist: DirectAllowlist::Allowlisted,
            tool_mutability: ToolMutability::ReadOnly,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            tool_verification: ToolVerification::Unverified,
        });
        assert_eq!(
            granted_unverified,
            ToolAccessDecision::Deny(ToolDenyReason::ToolNotGranted)
        );
    }

    #[test]
    fn private_domain_enforces_three_tier_read_write_separation() {
        let group = ConversationKey::parse("group:10001").expect("group key");
        let dm = ConversationKey::parse("dm:10001").expect("dm key");

        // Owner/Admin can execute granted mutating tools in groups.
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &group,
                role: PrincipalRole::Admin,
                chat_visibility: ChatVisibility::Group,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::Mutating,
                tool_grant: ToolGrant::ExplicitlyAllowed,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Allow
        );

        // Even Owner fails closed on an ungranted tool.
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &group,
                role: PrincipalRole::Owner,
                chat_visibility: ChatVisibility::Group,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::ReadOnly,
                tool_grant: ToolGrant::NotGranted,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Deny(ToolDenyReason::ToolNotGranted)
        );

        // Group member can use explicitly granted read-only tools, but not mutating tools.
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &group,
                role: PrincipalRole::Member,
                chat_visibility: ChatVisibility::Group,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::ReadOnly,
                tool_grant: ToolGrant::ExplicitlyAllowed,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Allow
        );
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &group,
                role: PrincipalRole::Member,
                chat_visibility: ChatVisibility::Group,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::Mutating,
                tool_grant: ToolGrant::ExplicitlyAllowed,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Deny(ToolDenyReason::MutatingRequiresElevatedRole)
        );

        // Direct-message member requires explicit direct allowlist for mutating tools.
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &dm,
                role: PrincipalRole::Member,
                chat_visibility: ChatVisibility::Direct,
                direct_allowlist: DirectAllowlist::NotAllowlisted,
                tool_mutability: ToolMutability::Mutating,
                tool_grant: ToolGrant::ExplicitlyAllowed,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Deny(ToolDenyReason::MutatingRequiresElevatedRole)
        );
        assert_eq!(
            evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &dm,
                role: PrincipalRole::Member,
                chat_visibility: ChatVisibility::Direct,
                direct_allowlist: DirectAllowlist::Allowlisted,
                tool_mutability: ToolMutability::Mutating,
                tool_grant: ToolGrant::ExplicitlyAllowed,
                tool_verification: ToolVerification::Verified,
            }),
            ToolAccessDecision::Allow
        );
    }
}

#[cfg(test)]
mod rule_validation_and_audit_tests {
    use super::{
        DirectAllowlist, MAX_ACCESS_RULE_TOOLS, PrincipalRole, RbacAuditRecord, RbacAuditStage,
        RuleValidationError, ToolDenyReason, ToolMutability, UNKNOWN_AUDIT_TOOL,
        validate_access_rule, validate_access_rule_fields, validate_official_tools,
        validate_rule_key,
    };
    use crate::channel::ConversationKey;
    use crate::ports::AccessRule;

    const ALLOWED: DirectAllowlist = DirectAllowlist::Allowlisted;
    const NOT_ALLOWED: DirectAllowlist = DirectAllowlist::NotAllowlisted;

    #[test]
    fn rule_key_validation_matches_control_limits() {
        assert!(validate_rule_key("group:10001", "*").is_ok());
        assert!(validate_rule_key("*", "10001").is_ok());
        assert_eq!(
            validate_rule_key("", "10001"),
            Err(RuleValidationError::InvalidScopeKey)
        );
        assert_eq!(
            validate_rule_key("x".repeat(257).as_str(), "10001"),
            Err(RuleValidationError::InvalidScopeKey)
        );
        assert_eq!(
            validate_rule_key("group:10001", "bad principal"),
            Err(RuleValidationError::InvalidPrincipalId)
        );
        assert_eq!(
            validate_rule_key("group:10001", "bad\nprincipal"),
            Err(RuleValidationError::InvalidPrincipalId)
        );
        assert_eq!(
            validate_rule_key("group:10001", &"p".repeat(129)),
            Err(RuleValidationError::InvalidPrincipalId)
        );
        assert_eq!(
            RuleValidationError::InvalidScopeKey.code(),
            "invalid_request"
        );
    }

    #[test]
    fn access_rule_static_constraints_match_control_semantics() {
        assert!(
            validate_access_rule_fields(
                "group:10001",
                "10001",
                PrincipalRole::Member,
                NOT_ALLOWED,
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_access_rule_fields(
                "OFFICIAL:group:10001",
                "10001",
                PrincipalRole::Member,
                NOT_ALLOWED,
                &["memory_write".to_owned()]
            )
            .is_ok()
        );
        assert_eq!(
            validate_access_rule_fields(
                "official:group:10001",
                "10001",
                PrincipalRole::Owner,
                NOT_ALLOWED,
                &[]
            ),
            Err(RuleValidationError::OfficialDomainRoleForbidden)
        );
        assert_eq!(
            validate_access_rule_fields(
                "official:group:10001",
                "10001",
                PrincipalRole::Member,
                ALLOWED,
                &[]
            ),
            Err(RuleValidationError::OfficialDomainDirectAllowlistForbidden)
        );
        assert_eq!(
            validate_access_rule_fields("*", "*", PrincipalRole::Member, ALLOWED, &[]),
            Err(RuleValidationError::GlobalAllowlistForbidden)
        );
        assert_eq!(
            validate_access_rule_fields(
                "group:10001",
                "10001",
                PrincipalRole::Member,
                NOT_ALLOWED,
                &["bad tool".to_owned()]
            ),
            Err(RuleValidationError::InvalidToolName)
        );
        let too_many = vec!["tool".to_owned(); MAX_ACCESS_RULE_TOOLS + 1];
        assert_eq!(
            validate_access_rule_fields(
                "group:10001",
                "10001",
                PrincipalRole::Member,
                NOT_ALLOWED,
                &too_many
            ),
            Err(RuleValidationError::TooManyTools)
        );
        assert_eq!(
            RuleValidationError::OfficialDomainRoleForbidden.code(),
            "official_domain_forbidden"
        );
        assert_eq!(
            RuleValidationError::GlobalAllowlistForbidden.code(),
            "global_allowlist_forbidden"
        );
    }

    #[test]
    fn official_tool_registration_check_is_fail_closed() {
        let rule = AccessRule {
            scope_key: "official:group:10001".to_owned(),
            principal_id: "10001".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec!["fetch_doc".to_owned()],
            updated_unix: 100,
        };
        assert!(validate_access_rule(&rule).is_ok());
        assert!(
            validate_official_tools(&rule.allowed_tools, |name| {
                (name == "fetch_doc").then_some(ToolMutability::ReadOnly)
            })
            .is_ok()
        );
        assert_eq!(
            validate_official_tools(&rule.allowed_tools, |_name| None),
            Err(RuleValidationError::OfficialDomainToolNotReadOnly)
        );
        assert_eq!(
            validate_official_tools(&rule.allowed_tools, |_name| Some(ToolMutability::Mutating)),
            Err(RuleValidationError::OfficialDomainToolNotReadOnly)
        );
    }

    #[test]
    fn audit_record_is_structured_and_redacts_scope_and_untrusted_tools() {
        let key = ConversationKey::parse("group:10001").expect("synthetic scope");
        let unknown = RbacAuditRecord::new(
            RbacAuditStage::Precheck,
            ToolDenyReason::ToolNotGranted.as_str(),
            PrincipalRole::Member,
            &key,
        );
        assert_eq!(unknown.verified_tool, UNKNOWN_AUDIT_TOOL);
        assert_eq!(unknown.mutability, None);
        let value = unknown.to_json_value();
        assert_eq!(value.get("stage"), Some(&serde_json::json!("precheck")));
        assert_eq!(
            value.get("reason"),
            Some(&serde_json::json!("tool_not_granted"))
        );
        assert_eq!(
            value.get("redacted_scope"),
            Some(&serde_json::json!("<redacted chars=11 bytes=11>"))
        );
        assert!(!value.to_string().contains("group:10001"));

        let verified = unknown
            .clone()
            .with_verified_tool("mcp.docs_search", ToolMutability::ReadOnly);
        assert_eq!(verified.verified_tool, "mcp.docs_search");
        assert_eq!(verified.mutability, Some(ToolMutability::ReadOnly));
        assert_eq!(
            verified.to_json_value().get("stage"),
            Some(&serde_json::json!("precheck"))
        );

        let invalid = unknown
            .clone()
            .with_verified_tool("bad tool\nleak", ToolMutability::Mutating);
        assert_eq!(invalid.verified_tool, UNKNOWN_AUDIT_TOOL);
        assert_eq!(invalid.mutability, None);
        assert_eq!(RbacAuditStage::Execution.as_str(), "execution");
    }
}
