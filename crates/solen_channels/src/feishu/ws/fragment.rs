//! Bounded per-connection reassembly of Feishu fragmented event frames.
//!
//! Each fragmented message is keyed by `message_id` with zero-based `seq` and total `sum` headers.
//! Buffers are capped per message, per connection and by a total wait deadline so a hostile or
//! stuck peer cannot exhaust memory; expired or rejected entries are dropped deterministically.

use super::super::pbbp2::{Frame, HEADER_MESSAGE_ID, HEADER_SEQ, HEADER_SUM};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Maximum fragments accepted for one fragmented message.
pub const MAX_FRAGMENTS_PER_MESSAGE: usize = 256;
/// Maximum incomplete fragmented messages buffered per connection.
pub const MAX_PENDING_MESSAGES: usize = 32;
/// Total wait deadline for one fragmented message before its fragments are discarded.
pub const FRAGMENT_TTL: Duration = Duration::from_secs(10);

/// Fragment rejection reasons; messages carry only static labels and limits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FragmentError {
    /// Required fragment header was absent, malformed or outside protocol bounds.
    #[error("fragment header rejected: {field}")]
    InvalidHeader {
        /// Static header label.
        field: &'static str,
    },
    /// Assembled or single-frame payload exceeds the configured message ceiling.
    #[error("fragment message exceeds limit of {limit} bytes")]
    MessageTooLarge {
        /// Message byte ceiling.
        limit: usize,
    },
    /// Duplicate `seq` carried different bytes or the same `message_id` changed `sum`.
    #[error("fragment conflicts with buffered fragments")]
    Conflict,
    /// Incomplete message count reached its connection cap.
    #[error("too many pending fragmented messages (limit {limit})")]
    TooManyPending {
        /// Pending message ceiling.
        limit: usize,
    },
    /// Total buffered fragment bytes reached the connection cap.
    #[error("pending fragment bytes exceeded limit of {limit} bytes")]
    PendingBytesLimit {
        /// Connection-wide buffered byte ceiling.
        limit: usize,
    },
    /// `sum` exceeds the per-message fragment cap.
    #[error("fragment count exceeds limit of {limit}")]
    TooManyFragments {
        /// Per-message fragment ceiling.
        limit: usize,
    },
}

/// Reassembly bounds configured from the long-connection frame/message ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentLimits {
    /// Maximum reassembled message payload bytes.
    pub max_message_bytes: usize,
    /// Maximum incomplete messages per connection.
    pub max_pending_messages: usize,
    /// Maximum fragments per message.
    pub max_fragments_per_message: usize,
    /// Total wait deadline per incomplete message.
    pub ttl: Duration,
}

impl FragmentLimits {
    /// Builds default pending/fragment caps with the given message byte ceiling.
    #[must_use]
    pub const fn new(max_message_bytes: usize) -> Self {
        Self {
            max_message_bytes,
            max_pending_messages: MAX_PENDING_MESSAGES,
            max_fragments_per_message: MAX_FRAGMENTS_PER_MESSAGE,
            ttl: FRAGMENT_TTL,
        }
    }
}

struct Pending {
    sum: u32,
    parts: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
    updated: Instant,
}

/// Per-connection fragment reassembler without interior locking (driven by the session loop).
pub struct FragmentReassembler {
    limits: FragmentLimits,
    pending: BTreeMap<String, Pending>,
    total_bytes: usize,
    total_limit: usize,
}

impl FragmentReassembler {
    /// Creates an empty reassembler bounded by `limits`.
    #[must_use]
    pub fn new(limits: FragmentLimits) -> Self {
        Self {
            limits,
            pending: BTreeMap::new(),
            total_bytes: 0,
            total_limit: limits
                .max_pending_messages
                .saturating_mul(limits.max_message_bytes),
        }
    }

    /// Drops incomplete messages whose last update is at least `ttl` old; returns dropped count.
    pub fn expire(&mut self, now: Instant) -> usize {
        let ttl = self.limits.ttl;
        let before = self.pending.len();
        let mut removed_bytes = 0_usize;
        self.pending.retain(|_, entry| {
            let expired = now.saturating_duration_since(entry.updated) >= ttl;
            if expired {
                removed_bytes = removed_bytes.saturating_add(entry.bytes);
            }
            !expired
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        before.saturating_sub(self.pending.len())
    }

    /// Number of incomplete messages currently buffered.
    #[cfg(test)]
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Total payload bytes currently buffered across incomplete messages.
    #[cfg(test)]
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Feeds one data frame into reassembly.
    ///
    /// Returns `Ok(None)` when more fragments are required, `Ok(Some(frame))` with the completed
    /// frame (metadata and headers from the completing frame, payload concatenated in `seq` order)
    /// or `Err` after dropping the conflicting/oversized message state.
    ///
    /// # Errors
    /// Returns [`FragmentError`] for malformed headers, conflicts or exceeded limits.
    pub fn push(&mut self, frame: Frame, now: Instant) -> Result<Option<Frame>, FragmentError> {
        self.expire(now);
        let Some((message_id, sum, seq)) = parse_fragment_headers(&frame, &self.limits)? else {
            let len = frame.payload.as_ref().map_or(0, Vec::len);
            if len > self.limits.max_message_bytes {
                return Err(FragmentError::MessageTooLarge {
                    limit: self.limits.max_message_bytes,
                });
            }
            return Ok(Some(frame));
        };
        let payload = frame.payload.clone().unwrap_or_default();
        if payload.len() > self.limits.max_message_bytes {
            self.discard(&message_id);
            return Err(FragmentError::MessageTooLarge {
                limit: self.limits.max_message_bytes,
            });
        }
        if sum == 1 {
            if self.pending.contains_key(&message_id) {
                self.discard(&message_id);
                return Err(FragmentError::Conflict);
            }
            let mut completed = frame;
            completed.payload = Some(payload);
            return Ok(Some(completed));
        }
        self.push_fragmented(frame, &message_id, sum, seq, payload, now)
    }

    fn push_fragmented(
        &mut self,
        frame: Frame,
        message_id: &str,
        sum: u32,
        seq: u32,
        payload: Vec<u8>,
        now: Instant,
    ) -> Result<Option<Frame>, FragmentError> {
        if let Some(existing) = self.pending.get(message_id) {
            if existing.sum != sum {
                self.discard(message_id);
                return Err(FragmentError::Conflict);
            }
            if let Some(buffered) = existing.parts.get(&seq) {
                if buffered == &payload {
                    return Ok(None);
                }
                self.discard(message_id);
                return Err(FragmentError::Conflict);
            }
        } else if self.pending.len() >= self.limits.max_pending_messages {
            return Err(FragmentError::TooManyPending {
                limit: self.limits.max_pending_messages,
            });
        }
        let existing_bytes = self.pending.get(message_id).map_or(0, |entry| entry.bytes);
        let Some(next_bytes) = existing_bytes.checked_add(payload.len()) else {
            self.discard(message_id);
            return Err(FragmentError::MessageTooLarge {
                limit: self.limits.max_message_bytes,
            });
        };
        if next_bytes > self.limits.max_message_bytes {
            self.discard(message_id);
            return Err(FragmentError::MessageTooLarge {
                limit: self.limits.max_message_bytes,
            });
        }
        let other_bytes = self.total_bytes.saturating_sub(existing_bytes);
        let Some(next_total) = other_bytes.checked_add(next_bytes) else {
            self.discard(message_id);
            return Err(FragmentError::PendingBytesLimit {
                limit: self.total_limit,
            });
        };
        if next_total > self.total_limit {
            self.discard(message_id);
            return Err(FragmentError::PendingBytesLimit {
                limit: self.total_limit,
            });
        }

        let entry = self
            .pending
            .entry(message_id.to_owned())
            .or_insert_with(|| Pending {
                sum,
                parts: BTreeMap::new(),
                bytes: 0,
                updated: now,
            });
        entry.bytes = next_bytes;
        entry.updated = now;
        entry.parts.insert(seq, payload);
        self.total_bytes = next_total;

        let Some(entry) = self.pending.get(message_id) else {
            return Ok(None);
        };
        if entry.parts.len() != usize::try_from(sum).unwrap_or(usize::MAX) {
            return Ok(None);
        }
        let Some(mut entry) = self.pending.remove(message_id) else {
            return Ok(None);
        };
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
        let mut assembled = Vec::with_capacity(entry.bytes);
        for index in 0..sum {
            let Some(part) = entry.parts.remove(&index) else {
                return Err(FragmentError::Conflict);
            };
            assembled.extend_from_slice(&part);
        }
        if assembled.len() != entry.bytes || assembled.len() > self.limits.max_message_bytes {
            return Err(FragmentError::MessageTooLarge {
                limit: self.limits.max_message_bytes,
            });
        }
        let mut completed = frame;
        completed.payload = Some(assembled);
        Ok(Some(completed))
    }

    fn discard(&mut self, message_id: &str) {
        if let Some(entry) = self.pending.remove(message_id) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
        }
    }
}

fn parse_fragment_headers(
    frame: &Frame,
    limits: &FragmentLimits,
) -> Result<Option<(String, u32, u32)>, FragmentError> {
    let sum_header = frame.header(HEADER_SUM).map(str::to_owned);
    let seq_header = frame.header(HEADER_SEQ).map(str::to_owned);
    let (Some(sum_raw), Some(seq_raw)) = (sum_header, seq_header) else {
        if frame.header(HEADER_SUM).is_some() || frame.header(HEADER_SEQ).is_some() {
            return Err(FragmentError::InvalidHeader {
                field: "sum_seq_pair",
            });
        }
        return Ok(None);
    };
    let message_id = frame
        .header(HEADER_MESSAGE_ID)
        .filter(|id| valid_message_id(id))
        .ok_or(FragmentError::InvalidHeader {
            field: "message_id",
        })?
        .to_owned();
    let sum = parse_decimal(&sum_raw).ok_or(FragmentError::InvalidHeader { field: "sum" })?;
    let seq = parse_decimal(&seq_raw).ok_or(FragmentError::InvalidHeader { field: "seq" })?;
    if sum == 0 || seq >= sum {
        return Err(FragmentError::InvalidHeader { field: "seq" });
    }
    if usize::try_from(sum).unwrap_or(usize::MAX) > limits.max_fragments_per_message {
        return Err(FragmentError::TooManyFragments {
            limit: limits.max_fragments_per_message,
        });
    }
    Ok(Some((message_id, sum, seq)))
}

fn parse_decimal(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn valid_message_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feishu::pbbp2::{FRAME_METHOD_DATA, Header};

    fn frame(
        message_id: Option<&str>,
        sum: Option<&str>,
        seq: Option<&str>,
        payload: &[u8],
    ) -> Frame {
        let mut headers = vec![Header::new("type", "event")];
        if let Some(id) = message_id {
            headers.push(Header::new(HEADER_MESSAGE_ID, id));
        }
        if let Some(sum) = sum {
            headers.push(Header::new(HEADER_SUM, sum));
        }
        if let Some(seq) = seq {
            headers.push(Header::new(HEADER_SEQ, seq));
        }
        Frame {
            seq_id: 9,
            log_id: 10,
            service: 1,
            method: FRAME_METHOD_DATA,
            headers,
            payload: Some(payload.to_vec()),
            ..Frame::default()
        }
    }

    #[test]
    fn single_and_sum_one_frames_complete_immediately() {
        let mut reassembler = FragmentReassembler::new(FragmentLimits::new(1024));
        let now = Instant::now();
        let plain = frame(None, None, None, b"hello");
        assert_eq!(
            reassembler.push(plain.clone(), now),
            Ok(Some(plain.clone()))
        );
        let single = frame(Some("m-1"), Some("1"), Some("0"), b"world");
        assert_eq!(
            reassembler.push(single.clone(), now),
            Ok(Some(single.clone()))
        );
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(reassembler.total_bytes(), 0);
        // Single-fragment frame with an existing pending entry for the same id conflicts.
        let part0 = frame(Some("m-2"), Some("2"), Some("0"), b"a");
        assert_eq!(reassembler.push(part0, now), Ok(None));
        let conflict = frame(Some("m-2"), Some("1"), Some("0"), b"b");
        assert_eq!(
            reassembler.push(conflict, now),
            Err(FragmentError::Conflict)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn out_of_order_fragments_complete_with_completing_frame_metadata() {
        let mut reassembler = FragmentReassembler::new(FragmentLimits::new(1024));
        let now = Instant::now();
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("3"), Some("2"), b"c"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("3"), Some("0"), b"a"), now),
            Ok(None)
        );
        assert_eq!(reassembler.total_bytes(), 2);
        let completing = frame(Some("m-1"), Some("3"), Some("1"), b"b");
        let mut expected = completing.clone();
        expected.payload = Some(b"abc".to_vec());
        assert_eq!(reassembler.push(completing, now), Ok(Some(expected)));
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(reassembler.total_bytes(), 0);
    }

    #[test]
    fn duplicate_same_fragment_is_idempotent_and_conflict_clears_state() {
        let mut reassembler = FragmentReassembler::new(FragmentLimits::new(1024));
        let now = Instant::now();
        let part = frame(Some("m-1"), Some("2"), Some("0"), b"x");
        assert_eq!(reassembler.push(part.clone(), now), Ok(None));
        assert_eq!(reassembler.push(part, now), Ok(None));
        assert_eq!(reassembler.total_bytes(), 1);
        let diverging = frame(Some("m-1"), Some("2"), Some("0"), b"y");
        assert_eq!(
            reassembler.push(diverging, now),
            Err(FragmentError::Conflict)
        );
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(reassembler.total_bytes(), 0);
        // Conflicting sum drops the pending message as well.
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("2"), Some("0"), b"x"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("3"), Some("1"), b"x"), now),
            Err(FragmentError::Conflict)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn malformed_headers_and_bounds_are_rejected() {
        let mut reassembler = FragmentReassembler::new(FragmentLimits::new(8));
        let now = Instant::now();
        assert_eq!(
            reassembler.push(frame(None, Some("2"), Some("0"), b"a"), now),
            Err(FragmentError::InvalidHeader {
                field: "message_id"
            })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), None, Some("0"), b"a"), now),
            Err(FragmentError::InvalidHeader {
                field: "sum_seq_pair"
            })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("2"), None, b"a"), now),
            Err(FragmentError::InvalidHeader {
                field: "sum_seq_pair"
            })
        );
        assert_eq!(
            reassembler.push(frame(Some("m 1"), Some("2"), Some("0"), b"a"), now),
            Err(FragmentError::InvalidHeader {
                field: "message_id"
            })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("0"), Some("0"), b"a"), now),
            Err(FragmentError::InvalidHeader { field: "seq" })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("2"), Some("2"), b"a"), now),
            Err(FragmentError::InvalidHeader { field: "seq" })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("x"), Some("0"), b"a"), now),
            Err(FragmentError::InvalidHeader { field: "sum" })
        );
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("257"), Some("0"), b"a"), now),
            Err(FragmentError::TooManyFragments {
                limit: MAX_FRAGMENTS_PER_MESSAGE
            })
        );
        // Single frame payload above message ceiling.
        assert_eq!(
            reassembler.push(frame(None, None, None, b"123456789"), now),
            Err(FragmentError::MessageTooLarge { limit: 8 })
        );
        // Aggregate across fragments above message ceiling drops pending state.
        assert_eq!(
            reassembler.push(frame(Some("m-2"), Some("2"), Some("0"), b"12345"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.push(frame(Some("m-2"), Some("2"), Some("1"), b"6789"), now),
            Err(FragmentError::MessageTooLarge { limit: 8 })
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn pending_count_total_bytes_and_expiry_are_bounded() {
        let limits = FragmentLimits {
            max_message_bytes: 16,
            max_pending_messages: 2,
            max_fragments_per_message: 4,
            ttl: Duration::from_millis(50),
        };
        let mut reassembler = FragmentReassembler::new(limits);
        let start = Instant::now();
        assert_eq!(
            reassembler.push(frame(Some("m-1"), Some("2"), Some("0"), b"a"), start),
            Ok(None)
        );
        assert_eq!(
            reassembler.push(frame(Some("m-2"), Some("2"), Some("0"), b"b"), start),
            Ok(None)
        );
        assert_eq!(
            reassembler.push(frame(Some("m-3"), Some("2"), Some("0"), b"c"), start),
            Err(FragmentError::TooManyPending { limit: 2 })
        );
        let later = start + Duration::from_millis(60);
        assert_eq!(reassembler.expire(later), 2);
        assert_eq!(reassembler.pending_count(), 0);
        assert_eq!(reassembler.total_bytes(), 0);
        assert_eq!(
            reassembler.push(frame(Some("m-3"), Some("2"), Some("0"), b"c"), later),
            Ok(None)
        );
        // Expiry also runs opportunistically at the start of push.
        let expired = later + Duration::from_millis(60);
        assert_eq!(
            reassembler.push(frame(Some("m-4"), Some("2"), Some("0"), b"d"), expired),
            Ok(None)
        );
        assert_eq!(reassembler.pending_count(), 1);
    }
}
