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
}

/// Machine-readable reason why a tool request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDenyReason {
    /// Principal is explicitly blocked.
    BlockedPrincipal,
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

    if request.tool_grant == ToolGrant::NotGranted {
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

#[cfg(test)]
mod tests {
    use super::{
        ChatVisibility, DirectAllowlist, PrincipalRole, ToolAccessDecision, ToolAccessRequest,
        ToolDenyReason, ToolGrant, ToolMutability, evaluate_tool_access,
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
        });
        assert_eq!(granted_read, ToolAccessDecision::Allow);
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
            }),
            ToolAccessDecision::Allow
        );
    }
}
