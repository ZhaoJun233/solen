//! Five-channel trust boundary types and conversation key invariants.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Prefix reserved strictly for QQ Official Open Platform conversations.
pub const OFFICIAL_CHANNEL_PREFIX: &str = "official:";
/// Canonical source key for the isolated personal owner workbench.
pub const OWNER_WORKSPACE_KEY: &str = "workspace:owner";

/// Supported Solen message and workspace channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// QQ private protocol via `OneBot` v11 (`NapCat`).
    QqPrivate,
    /// QQ Official Open Platform (strictly isolated from private whitelist/ledger).
    QqOfficial,
    /// Feishu / Lark Open Platform (`WebSocket` and signed Webhook).
    Feishu,
    /// Synthetic local sandbox channel.
    Local,
    /// Isolated personal owner workbench (`workspace:owner`).
    OwnerWorkspace,
}

impl ChannelKind {
    /// Returns the stable machine-readable channel identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QqPrivate => "qq_private",
            Self::QqOfficial => "qq_official",
            Self::Feishu => "feishu",
            Self::Local => "local",
            Self::OwnerWorkspace => "owner_workspace",
        }
    }
}

/// Validation failures when constructing a [`ConversationKey`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConversationKeyError {
    /// Key was empty or whitespace-only.
    #[error("conversation key must not be empty")]
    Empty,
    /// Key contained ASCII control characters or newlines.
    #[error("conversation key must not contain control characters")]
    ControlCharacters,
}

/// Validated canonical key identifying a single conversation scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConversationKey(String);

impl ConversationKey {
    /// Validates and constructs a [`ConversationKey`].
    ///
    /// # Errors
    /// Returns [`ConversationKeyError`] when empty or containing control characters.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ConversationKeyError> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(ConversationKeyError::Empty);
        }
        if trimmed.chars().any(char::is_control) {
            return Err(ConversationKeyError::ControlCharacters);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the raw canonical key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the conversation belongs to the isolated QQ Official trust domain.
    #[must_use]
    pub fn is_official(&self) -> bool {
        self.0.starts_with(OFFICIAL_CHANNEL_PREFIX)
    }

    /// Returns `true` if the conversation is the personal owner workbench.
    #[must_use]
    pub fn is_owner_workspace(&self) -> bool {
        self.0 == OWNER_WORKSPACE_KEY
    }
}

#[cfg(test)]
mod tests {
    use super::{ChannelKind, ConversationKey, ConversationKeyError, OWNER_WORKSPACE_KEY};

    #[test]
    fn official_prefix_is_isolated() {
        let official = ConversationKey::parse("official:group:10001");
        assert!(official.is_ok());
        if let Ok(key) = official {
            assert!(key.is_official());
            assert!(!key.is_owner_workspace());
        }

        let private_group = ConversationKey::parse("group:10001");
        assert!(private_group.is_ok());
        if let Ok(key) = private_group {
            assert!(!key.is_official());
        }
    }

    #[test]
    fn owner_workspace_and_invalid_keys() {
        let workspace = ConversationKey::parse(OWNER_WORKSPACE_KEY);
        assert!(workspace.is_ok());
        if let Ok(key) = workspace {
            assert!(key.is_owner_workspace());
            assert!(!key.is_official());
        }

        assert_eq!(
            ConversationKey::parse("   "),
            Err(ConversationKeyError::Empty)
        );
        assert_eq!(
            ConversationKey::parse("group:10001\nfake"),
            Err(ConversationKeyError::ControlCharacters)
        );
        assert_eq!(ChannelKind::OwnerWorkspace.as_str(), "owner_workspace");
    }
}
