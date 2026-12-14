//! Display-layer privacy redaction helpers (storage keeps canonical keys untouched).

/// Replaces sensitive or non-ASCII message text with a shape-preserving summary marker.
#[must_use]
pub fn redact_text_shape(input: &str) -> String {
    let char_count = input.chars().count();
    let byte_count = input.len();
    format!("<redacted chars={char_count} bytes={byte_count}>")
}

/// Masks a secret token for safe operational display without revealing its value.
#[must_use]
pub fn mask_secret_presence(secret: Option<&str>) -> &'static str {
    match secret {
        Some(value) if !value.trim().is_empty() => "<configured>",
        Some(_) | None => "<unset>",
    }
}

#[cfg(test)]
mod tests {
    use super::{mask_secret_presence, redact_text_shape};

    #[test]
    fn redacts_content_without_leaking_payload() {
        let masked = redact_text_shape("synthetic-message-10001");
        assert!(!masked.contains("synthetic"));
        assert_eq!(masked, "<redacted chars=23 bytes=23>");
        assert_eq!(mask_secret_presence(Some("tok-123")), "<configured>");
        assert_eq!(mask_secret_presence(Some("   ")), "<unset>");
        assert_eq!(mask_secret_presence(None), "<unset>");
    }
}
