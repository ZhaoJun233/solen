//! Lightweight on-demand multimodal content blocks (text, quote reference, bounded image).
//!
//! Per RFC 0002, images are passed through in memory with a strict size cap and never persisted
//! into a local media library; audio ASR/TTS is intentionally excluded from the core runtime.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum allowed inline image payload size in bytes (`5 MiB`).
pub const MAX_INLINE_IMAGE_BYTES: usize = 5 * 1024 * 1024;

/// Validation errors when constructing or deserializing a [`BoundedImage`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContentError {
    /// Image payload was empty.
    #[error("inline image payload must not be empty")]
    EmptyImage,
    /// Image payload exceeded [`MAX_INLINE_IMAGE_BYTES`].
    #[error("inline image payload of {actual_bytes} bytes exceeds limit of {max_bytes} bytes")]
    ImageTooLarge {
        /// Actual byte length.
        actual_bytes: usize,
        /// Configured hard maximum.
        max_bytes: usize,
    },
    /// MIME type was missing, not `image/<subtype>`, or contained invalid/control characters.
    #[error("unsupported image MIME type '{mime_type}'")]
    InvalidImageMimeType {
        /// Rejected MIME type string.
        mime_type: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBoundedImage {
    mime_type: String,
    bytes: Vec<u8>,
}

/// Memory-bounded inline image payload validated against [`MAX_INLINE_IMAGE_BYTES`].
///
/// Deserialization routes strictly through [`BoundedImage::new`] via `#[serde(try_from)]`
/// so untrusted payloads cannot bypass MIME, non-empty, or `5 MiB` hard bounds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawBoundedImage")]
pub struct BoundedImage {
    mime_type: String,
    bytes: Vec<u8>,
}

impl TryFrom<RawBoundedImage> for BoundedImage {
    type Error = ContentError;

    fn try_from(raw: RawBoundedImage) -> Result<Self, Self::Error> {
        Self::new(raw.mime_type, raw.bytes)
    }
}

impl std::fmt::Debug for BoundedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedImage")
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

fn is_valid_image_subtype(subtype: &str) -> bool {
    !subtype.is_empty()
        && subtype.len() <= 64
        && subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'))
}

impl BoundedImage {
    /// Validates MIME type and size invariants and constructs a [`BoundedImage`].
    ///
    /// # Errors
    /// Returns [`ContentError`] when empty, oversized, or carrying an invalid/non-image MIME type.
    pub fn new(mime_type: impl Into<String>, bytes: Vec<u8>) -> Result<Self, ContentError> {
        let raw_mime = mime_type.into();
        if raw_mime.chars().any(char::is_control) {
            return Err(ContentError::InvalidImageMimeType {
                mime_type: "<control-chars>".to_owned(),
            });
        }
        let mime = raw_mime.trim().to_ascii_lowercase();
        let valid_mime = mime
            .strip_prefix("image/")
            .is_some_and(is_valid_image_subtype);
        if !valid_mime {
            return Err(ContentError::InvalidImageMimeType { mime_type: mime });
        }
        if bytes.is_empty() {
            return Err(ContentError::EmptyImage);
        }
        if bytes.len() > MAX_INLINE_IMAGE_BYTES {
            return Err(ContentError::ImageTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: MAX_INLINE_IMAGE_BYTES,
            });
        }
        Ok(Self {
            mime_type: mime,
            bytes,
        })
    }

    /// Returns the normalized lowercase image MIME type (for example `image/png`).
    #[must_use]
    pub fn mime_type(&self) -> &str {
        &self.mime_type
    }

    /// Returns the raw validated image bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Normalized multimodal content segment carried through Solen's message pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    /// Plain UTF-8 text segment.
    Text {
        /// Message text content.
        text: String,
    },
    /// Reference to a quoted or replied-to platform message.
    QuoteRef {
        /// Platform-native identifier of the quoted message.
        quoted_message_id: String,
        /// Optional bounded preview excerpt.
        preview: Option<String>,
    },
    /// Remote image reference awaiting SSRF-guarded bounded fetch before model dispatch.
    ImageRef {
        /// Remote HTTPS URL.
        url: String,
        /// Optional declared MIME type hint.
        mime_type: Option<String>,
    },
    /// Validated in-memory image ready for multimodal model passthrough.
    Image {
        /// Size-bounded image payload.
        image: BoundedImage,
    },
}

#[cfg(test)]
mod tests {
    use super::{BoundedImage, ContentBlock, ContentError, MAX_INLINE_IMAGE_BYTES};

    #[test]
    fn bounded_image_enforces_mime_subtype_and_size_limits() {
        let ok = BoundedImage::new("IMAGE/PNG", vec![1_u8, 2, 3]).expect("valid png");
        assert_eq!(ok.mime_type(), "image/png");
        assert_eq!(ok.bytes().len(), 3);
        let debug_str = format!("{ok:?}");
        assert!(debug_str.contains("byte_len: 3"));

        assert!(BoundedImage::new("image/svg+xml", vec![1_u8]).is_ok());

        assert_eq!(
            BoundedImage::new("text/plain", vec![1_u8]),
            Err(ContentError::InvalidImageMimeType {
                mime_type: "text/plain".to_owned(),
            })
        );
        assert!(matches!(
            BoundedImage::new("image/png\r\n", vec![1_u8]),
            Err(ContentError::InvalidImageMimeType { .. })
        ));
        assert!(matches!(
            BoundedImage::new("image/png bad", vec![1_u8]),
            Err(ContentError::InvalidImageMimeType { .. })
        ));
        assert_eq!(
            BoundedImage::new("image/png", Vec::new()),
            Err(ContentError::EmptyImage)
        );
        let oversized = vec![0_u8; MAX_INLINE_IMAGE_BYTES.saturating_add(1)];
        assert_eq!(
            BoundedImage::new("image/jpeg", oversized),
            Err(ContentError::ImageTooLarge {
                actual_bytes: MAX_INLINE_IMAGE_BYTES.saturating_add(1),
                max_bytes: MAX_INLINE_IMAGE_BYTES,
            })
        );
    }

    #[test]
    fn deserialize_blocks_invalid_empty_and_oversized_images() {
        let valid_json = r#"{"mime_type":"IMAGE/WEBP","bytes":[1,2,3]}"#;
        let decoded: BoundedImage = serde_json::from_str(valid_json).expect("valid image json");
        assert_eq!(decoded.mime_type(), "image/webp");
        assert_eq!(decoded.bytes(), &[1_u8, 2, 3]);

        // Reject invalid MIME + empty bytes.
        assert!(
            serde_json::from_str::<BoundedImage>(r#"{"mime_type":"text/html","bytes":[]}"#)
                .is_err()
        );
        // Reject control chars in MIME subtype.
        assert!(
            serde_json::from_str::<BoundedImage>(r#"{"mime_type":"image/png\r\n","bytes":[1]}"#)
                .is_err()
        );
        // Reject unknown fields.
        assert!(
            serde_json::from_str::<BoundedImage>(
                r#"{"mime_type":"image/png","bytes":[1],"extra":true}"#
            )
            .is_err()
        );
        // Reject oversized ContentBlock::Image (> 5 MiB).
        let oversized_val = serde_json::json!({
            "type": "image",
            "image": {
                "mime_type": "image/png",
                "bytes": vec![0_u8; MAX_INLINE_IMAGE_BYTES.saturating_add(1)]
            }
        });
        assert!(serde_json::from_value::<ContentBlock>(oversized_val).is_err());
    }

    #[test]
    fn content_block_round_trips_json() {
        let block = ContentBlock::QuoteRef {
            quoted_message_id: "msg-10001".to_owned(),
            preview: Some("hello".to_owned()),
        };
        let encoded = serde_json::to_string(&block).expect("serialize block");
        let decoded: ContentBlock = serde_json::from_str(&encoded).expect("deserialize block");
        assert_eq!(decoded, block);
    }
}
