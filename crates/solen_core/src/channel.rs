//! Multi-channel trust boundary types and conversation key invariants.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Prefix reserved strictly for QQ Official Open Platform conversations.
pub const OFFICIAL_CHANNEL_PREFIX: &str = "official:";

/// Supported Solen Bot messaging channels (workbench channel retired per RFC 0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// QQ private protocol via `OneBot` v11 (`NapCat`).
    QqPrivate,
    /// QQ Official Open Platform (strictly isolated from private whitelist and memory).
    QqOfficial,
    /// Feishu / Lark Open Platform (`WebSocket` and signed Webhook).
    Feishu,
    /// Synthetic local CLI / test sandbox channel.
    Local,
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
        }
    }

    /// Returns `true` when this channel requires the `official:` trust-domain prefix.
    #[must_use]
    pub const fn requires_official_prefix(self) -> bool {
        matches!(self, Self::QqOfficial)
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

    /// Checks whether this key is permitted on the given [`ChannelKind`] (Fail-Closed).
    #[must_use]
    pub fn matches_channel_trust_domain(&self, channel: ChannelKind) -> bool {
        self.is_official() == channel.requires_official_prefix()
    }
}

#[cfg(test)]
mod tests {
    use super::{ChannelKind, ConversationKey, ConversationKeyError};

    #[test]
    fn official_prefix_is_strictly_isolated() {
        let official = ConversationKey::parse("official:group:10001").expect("official key");
        assert!(official.is_official());
        assert!(official.matches_channel_trust_domain(ChannelKind::QqOfficial));
        assert!(!official.matches_channel_trust_domain(ChannelKind::QqPrivate));
        assert!(!official.matches_channel_trust_domain(ChannelKind::Feishu));
        assert!(!official.matches_channel_trust_domain(ChannelKind::Local));

        let private_group = ConversationKey::parse("group:10001").expect("private key");
        assert!(!private_group.is_official());
        assert!(private_group.matches_channel_trust_domain(ChannelKind::QqPrivate));
        assert!(private_group.matches_channel_trust_domain(ChannelKind::Feishu));
        assert!(private_group.matches_channel_trust_domain(ChannelKind::Local));
        assert!(!private_group.matches_channel_trust_domain(ChannelKind::QqOfficial));
    }

    #[test]
    fn rejects_empty_and_control_character_keys() {
        assert_eq!(
            ConversationKey::parse("   "),
            Err(ConversationKeyError::Empty)
        );
        assert_eq!(
            ConversationKey::parse("group:10001\nfake"),
            Err(ConversationKeyError::ControlCharacters)
        );
        assert_eq!(ChannelKind::QqPrivate.as_str(), "qq_private");
        assert_eq!(ChannelKind::QqOfficial.as_str(), "qq_official");
        assert_eq!(ChannelKind::Feishu.as_str(), "feishu");
        assert_eq!(ChannelKind::Local.as_str(), "local");
    }
}
