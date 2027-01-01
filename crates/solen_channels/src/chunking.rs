//! Platform-safe outbound message chunking with Markdown fenced code-block awareness.

/// Minimum supported chunk size so fence close/reopen markers always fit cleanly.
pub const MIN_CHUNK_CHARS: usize = 32;
/// Target maximum bubbles for `OneBot` natural paragraph splitting.
pub(crate) const ONEBOT_MAX_REPLY_BUBBLES: usize = 4;

/// A single outbound chunk with metadata indicating whether it starts a new natural paragraph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundPiece {
    pub(crate) text: String,
    pub(crate) is_new_paragraph: bool,
}

struct Fence {
    marker: char,
    source_len: usize,
    opening: String,
    closing: String,
}

fn marker_run(line: &str) -> Option<(char, usize, &str)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len().saturating_sub(trimmed.len()) > 3 {
        return None;
    }
    let marker = trimmed.chars().next()?;
    if !matches!(marker, '`' | '~') {
        return None;
    }
    let rest = trimmed.trim_start_matches(marker);
    let len = trimmed.len().saturating_sub(rest.len());
    (len >= 3).then_some((marker, len, rest))
}

impl Fence {
    fn open(line: &str, limit: usize) -> Option<(Self, &str)> {
        let (marker, source_len, info) = marker_run(line)?;
        if marker == '`' && info.contains('`') {
            return None;
        }
        // Keep at least half of every fresh chunk for payload, even for adversarial markers.
        // Match the source closer against the ORIGINAL length, not the compact rendering.
        let budget = (limit / 2).saturating_sub(2);
        let len = if source_len <= budget / 2 {
            source_len
        } else {
            3
        };
        let closing: String = std::iter::repeat_n(marker, len).collect();
        let (opening, overflow) =
            if line.chars().count().saturating_add(len) <= budget && len == source_len {
                (line.to_owned(), "")
            } else if info.chars().count().saturating_add(len.saturating_mul(2)) <= budget {
                (format!("{closing}{info}"), "")
            } else {
                // Long info strings cannot be repeated on every chunk. Preserve them once as text.
                (closing.clone(), info)
            };
        Some((
            Self {
                marker,
                source_len,
                opening,
                closing,
            },
            overflow,
        ))
    }

    fn closes(&self, line: &str) -> bool {
        marker_run(line).is_some_and(|(marker, len, rest)| {
            marker == self.marker && len >= self.source_len && rest.trim().is_empty()
        })
    }
}

struct Chunks {
    limit: usize,
    output: Vec<String>,
    current: String,
    used: usize,
    fence: Option<Fence>,
}

impl Chunks {
    fn push_line(&mut self, line: &str, count: usize) {
        if !self.current.is_empty() {
            self.current.push('\n');
            self.used = self.used.saturating_add(1);
        }
        self.current.push_str(line);
        self.used = self.used.saturating_add(count);
    }

    fn remaining(&self) -> usize {
        let reserved = self
            .fence
            .as_ref()
            .map_or(0, |f| f.closing.len().saturating_add(1));
        self.limit
            .saturating_sub(self.used)
            .saturating_sub(reserved)
            .saturating_sub(usize::from(!self.current.is_empty()))
    }

    fn flush(&mut self) {
        if self.current.is_empty() {
            return;
        }
        if let Some(fence) = &self.fence {
            self.current.push('\n');
            self.current.push_str(&fence.closing);
        }
        self.output.push(std::mem::take(&mut self.current));
        self.used = 0;
    }

    fn continue_chunk(&mut self) {
        self.flush();
        if let Some(fence) = &self.fence {
            self.current.push_str(&fence.opening);
            self.used = fence.opening.chars().count();
        }
    }

    fn content(&mut self, line: &str) {
        let mut count = line.chars().count();
        let mut chars = line.chars();
        let fresh = self
            .fence
            .as_ref()
            .is_some_and(|f| self.current == f.opening);
        // A blank line still needs a separator, even when saturating subtraction reports zero.
        let full = self.used.saturating_add(
            self.fence
                .as_ref()
                .map_or(0, |f| f.closing.len().saturating_add(1)),
        ) >= self.limit;
        if full || (count > self.remaining() && !fresh) {
            self.continue_chunk();
        }
        while count > self.remaining() {
            // Every fresh chunk has space for payload. Never flush in a retry-only loop.
            let take = self.remaining();
            let part: String = chars.by_ref().take(take).collect();
            self.push_line(&part, take);
            count = count.saturating_sub(take);
            self.continue_chunk();
        }
        self.push_line(chars.as_str(), count);
    }

    fn line(&mut self, line: &str) {
        if self.fence.as_ref().is_some_and(|f| f.closes(line)) {
            if let Some(fence) = self.fence.take() {
                self.push_line(&fence.closing, fence.closing.len());
            }
        } else if self.fence.is_none()
            && let Some((fence, overflow)) = Fence::open(line, self.limit)
        {
            let width = fence.opening.chars().count();
            if width.saturating_add(1).saturating_add(fence.closing.len()) > self.remaining() {
                self.flush();
            }
            self.push_line(&fence.opening, width);
            self.fence = Some(fence);
            if !overflow.is_empty() {
                self.content(overflow);
            }
        } else {
            self.content(line);
        }
    }
}

/// Splits `text` into chunks of at most `max_chars` Unicode scalar values (minimum 32),
/// closing and reopening Markdown fences around split code blocks.
#[must_use]
pub fn split_markdown_safe(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(MIN_CHUNK_CHARS);
    if text.is_empty() {
        return Vec::new();
    }
    if text.chars().count() <= limit {
        return vec![text.to_owned()];
    }
    let mut chunks = Chunks {
        limit,
        output: Vec::new(),
        current: String::new(),
        used: 0,
        fence: None,
    };
    for line in text.split('\n') {
        chunks.line(line);
    }
    chunks.flush();
    chunks.output
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn split_outer_paragraphs(normalized: &str) -> Vec<String> {
    let mut paragraphs = Vec::new();
    let mut current = String::new();
    let mut fence: Option<(char, usize)> = None;

    for line in normalized.split('\n') {
        if let Some((open_marker, open_len)) = fence {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(line);
            if marker_run(line).is_some_and(|(m, len, rest)| {
                m == open_marker && len >= open_len && rest.trim().is_empty()
            }) {
                fence = None;
            }
            continue;
        }
        if line.trim().is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((marker, len, info)) = marker_run(line)
            && !(marker == '`' && info.contains('`'))
        {
            fence = Some((marker, len));
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(line);
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    paragraphs
}

fn plain_pieces(chunks: Vec<String>) -> Vec<OutboundPiece> {
    chunks
        .into_iter()
        .map(|text| OutboundPiece {
            text,
            is_new_paragraph: false,
        })
        .collect()
}

/// Splits `text` into natural paragraph bubbles outside Markdown code fences, capped at
/// `max_bubbles` unless full-text hard chunking already exceeds `max_bubbles` (in which case it
/// falls back to `split_markdown_safe` without dropping characters).
#[must_use]
pub(crate) fn split_natural_paragraphs(
    text: &str,
    max_bubbles: usize,
    max_chars: usize,
) -> Vec<OutboundPiece> {
    if text.is_empty() {
        return Vec::new();
    }
    let normalized = normalize_newlines(text);
    let mut paragraphs = split_outer_paragraphs(&normalized);
    if paragraphs.len() <= 1 || max_bubbles <= 1 {
        return plain_pieces(split_markdown_safe(&normalized, max_chars));
    }

    let full_hard = split_markdown_safe(&normalized, max_chars);
    if full_hard.len() > max_bubbles {
        return plain_pieces(full_hard);
    }

    // Cap to at most `max_bubbles` candidate paragraphs before measuring per-paragraph hard splits.
    if paragraphs.len() > max_bubbles {
        let tail = paragraphs
            .drain(max_bubbles.saturating_sub(1)..)
            .collect::<Vec<_>>()
            .join("\n\n");
        paragraphs.push(tail);
    }

    loop {
        let split_candidates: Vec<Vec<String>> = paragraphs
            .iter()
            .map(|para| split_markdown_safe(para, max_chars))
            .collect();
        let total: usize = split_candidates.iter().map(Vec::len).sum();
        if total <= max_bubbles || paragraphs.len() <= 1 {
            if total > max_bubbles {
                return plain_pieces(full_hard);
            }
            let mut pieces = Vec::with_capacity(total);
            for (para_idx, chunks) in split_candidates.into_iter().enumerate() {
                for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
                    pieces.push(OutboundPiece {
                        text: chunk,
                        is_new_paragraph: para_idx > 0 && chunk_idx == 0,
                    });
                }
            }
            return pieces;
        }
        let Some(tail) = paragraphs.pop() else {
            return plain_pieces(full_hard);
        };
        if let Some(prev) = paragraphs.last_mut() {
            prev.push_str("\n\n");
            prev.push_str(&tail);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ONEBOT_MAX_REPLY_BUBBLES, OutboundPiece, split_markdown_safe, split_natural_paragraphs,
    };

    #[test]
    fn short_message_is_returned_unchanged() {
        let chunks = split_markdown_safe("hello solen", 100);
        assert_eq!(chunks, vec!["hello solen".to_owned()]);
        assert!(split_markdown_safe("", 100).is_empty());
    }

    #[test]
    fn splits_long_code_fence_with_balanced_close_and_reopen_markers() {
        let text = "Intro line\n```rust\nfn line_one() {}\nfn line_two() {}\nfn line_three() {}\nfn line_four() {}\n```\nOutro";
        let chunks = split_markdown_safe(text, 55);
        assert!(
            chunks.len() >= 2,
            "expected multiple chunks, got {chunks:?}"
        );
        for chunk in &chunks {
            assert!(
                chunk.chars().count() <= 55,
                "chunk exceeded 55 chars: {chunk:?}"
            );
            let fence_lines = chunk
                .lines()
                .filter(|line| line.trim_start().starts_with("```"))
                .count();
            assert_eq!(
                fence_lines % 2,
                0,
                "unbalanced markdown fences in chunk: {chunk:?}"
            );
        }
        assert!(chunks.iter().any(|c| c.contains("```rust")));
        assert!(chunks.iter().any(|c| c.contains("Outro")));
    }

    #[test]
    fn oversized_markers_make_progress_and_preserve_payload() {
        for marker in ["`", "~"] {
            for (limit, len, size) in [
                (2000, 1000, 1005),
                (32, 15, 93),
                (32, 16, 130),
                (32, 4096, 510),
            ] {
                let text = format!("{}\n{}", marker.repeat(len), "x".repeat(size));
                let chunks = split_markdown_safe(&text, limit);
                assert!(!chunks.is_empty());
                assert!(chunks.len() <= size / (limit / 2) + 1);
                assert_eq!(chunks.concat().matches('x').count(), size);
                for chunk in chunks {
                    assert!(chunk.chars().count() <= limit);
                    assert_eq!(
                        chunk
                            .lines()
                            .filter(|s| s.starts_with(&marker.repeat(3)))
                            .count(),
                        2
                    );
                }
            }
        }
    }

    #[test]
    fn oversized_info_is_preserved_once_inside_balanced_fences() {
        for marker in ["```", "~~~"] {
            let info = "rust_extra_tag_".repeat(4);
            let text = format!("{marker}{info}\nfn main() {{}}\n{marker}");
            let chunks = split_markdown_safe(&text, 40);
            assert!(chunks.len() >= 2);
            for chunk in &chunks {
                assert!(chunk.chars().count() <= 40);
                assert_eq!(chunk.lines().filter(|s| s.starts_with(marker)).count(), 2);
                assert!(chunk.starts_with(marker) && chunk.ends_with(marker));
            }
            assert_eq!(
                chunks.concat().replace(marker, "").replace('\n', ""),
                format!("{info}fn main() {{}}")
            );
        }
    }

    #[test]
    fn blank_line_after_full_chunk_never_overflows_the_limit() {
        for text in [
            format!("{}\n\nend", "x".repeat(32)),
            format!("```\n{}\n\n```", "x".repeat(24)),
        ] {
            let chunks = split_markdown_safe(&text, 32);
            assert!(chunks.iter().all(|chunk| chunk.chars().count() <= 32));
            assert_eq!(
                chunks.concat().matches('x').count(),
                text.matches('x').count()
            );
        }
    }

    #[test]
    fn splits_single_long_multibyte_line_safely() {
        let text = "你好世界🚀".repeat(40);
        let chunks = split_markdown_safe(&text, 40);
        assert!(chunks.len() >= 5);
        for chunk in &chunks {
            assert!(chunk.chars().count() <= 40);
        }
        assert_eq!(chunks.concat(), text);
    }

    #[test]
    fn natural_paragraphs_split_on_blank_lines_and_mark_new_paragraphs() {
        let pieces = split_natural_paragraphs("First\n\nSecond\n\nThird", 4, 100);
        assert_eq!(
            pieces,
            vec![
                OutboundPiece {
                    text: "First".to_owned(),
                    is_new_paragraph: false,
                },
                OutboundPiece {
                    text: "Second".to_owned(),
                    is_new_paragraph: true,
                },
                OutboundPiece {
                    text: "Third".to_owned(),
                    is_new_paragraph: true,
                },
            ]
        );
        assert!(split_natural_paragraphs("", 4, 100).is_empty());
        assert_eq!(
            split_natural_paragraphs("Single paragraph", 4, 100),
            vec![OutboundPiece {
                text: "Single paragraph".to_owned(),
                is_new_paragraph: false,
            }]
        );
    }

    #[test]
    fn natural_paragraphs_cap_candidates_and_tail_merge_within_bubble_limit() {
        let six = "P1\n\nP2\n\nP3\n\nP4\n\nP5\n\nP6";
        let pieces = split_natural_paragraphs(six, ONEBOT_MAX_REPLY_BUBBLES, 100);
        assert_eq!(pieces.len(), 4);
        assert_eq!(
            pieces.iter().map(|p| p.text.as_str()).collect::<Vec<_>>(),
            vec!["P1", "P2", "P3", "P4\n\nP5\n\nP6"]
        );
        assert_eq!(
            pieces
                .iter()
                .map(|p| p.is_new_paragraph)
                .collect::<Vec<_>>(),
            vec![false, true, true, true]
        );

        // 4 paragraphs where the last one hard-splits into 2 chunks: tail-merges to fit <= 4.
        let p1 = "a".repeat(40);
        let p2 = "b".repeat(40);
        let p3 = "c".repeat(40);
        let p4 = "d".repeat(150);
        let joined = format!("{p1}\n\n{p2}\n\n{p3}\n\n{p4}");
        assert!(split_markdown_safe(&joined, 100).len() <= 4);
        let merged = split_natural_paragraphs(&joined, 4, 100);
        assert_eq!(merged.len(), 4);
        assert!(merged.iter().all(|p| p.text.chars().count() <= 100));
        assert_eq!(
            merged
                .iter()
                .map(|p| p.is_new_paragraph)
                .collect::<Vec<_>>(),
            vec![false, true, false, false]
        );
        let all_payload: String = merged.iter().map(|p| p.text.as_str()).collect();
        assert_eq!(all_payload.matches('a').count(), 40);
        assert_eq!(all_payload.matches('b').count(), 40);
        assert_eq!(all_payload.matches('c').count(), 40);
        assert_eq!(all_payload.matches('d').count(), 150);
    }

    #[test]
    fn natural_paragraphs_fall_back_to_hard_split_when_exceeding_max_bubbles() {
        let text = format!("{}\n\n{}", "x".repeat(220), "y".repeat(220));
        let hard = split_markdown_safe(&text, 100);
        assert!(hard.len() > 4);
        let pieces = split_natural_paragraphs(&text, 4, 100);
        assert_eq!(pieces.len(), hard.len());
        assert!(pieces.iter().all(|p| !p.is_new_paragraph));
        assert_eq!(pieces.into_iter().map(|p| p.text).collect::<Vec<_>>(), hard);
    }

    #[test]
    fn natural_paragraphs_respect_markdown_fences_crlf_indent_and_unicode() {
        // Blank line inside 4-backtick fence, shorter closer, tilde inside backtick, and indented code.
        let text = "Intro 🚀\r\n\r\n````rust\r\n    let x = 1;\r\n\r\n```\r\n~~~\r\n````\r\n\r\nOutro 你好";
        let pieces = split_natural_paragraphs(text, 4, 200);
        assert_eq!(pieces.len(), 3);
        assert_eq!(pieces.first().map(|p| p.text.as_str()), Some("Intro 🚀"));
        assert_eq!(
            pieces.get(1).map(|p| p.text.as_str()),
            Some("````rust\n    let x = 1;\n\n```\n~~~\n````")
        );
        assert_eq!(pieces.get(2).map(|p| p.text.as_str()), Some("Outro 你好"));
        assert_eq!(
            pieces
                .iter()
                .map(|p| p.is_new_paragraph)
                .collect::<Vec<_>>(),
            vec![false, true, true]
        );

        // Unclosed fence protects remaining blank lines to EOF.
        let unclosed = "Header\n\n```py\nx = 1\n\ny = 2";
        let unclosed_pieces = split_natural_paragraphs(unclosed, 4, 200);
        assert_eq!(unclosed_pieces.len(), 2);
        assert_eq!(
            unclosed_pieces.get(1).map(|p| p.text.as_str()),
            Some("```py\nx = 1\n\ny = 2")
        );

        // Full-chunk paragraph boundary never overflows max_chars.
        let boundary = format!("{}\n\n{}", "你".repeat(100), "好".repeat(100));
        let boundary_pieces = split_natural_paragraphs(&boundary, 4, 100);
        assert_eq!(boundary_pieces.len(), 2);
        assert!(
            boundary_pieces
                .iter()
                .all(|p| p.text.chars().count() <= 100)
        );
        assert!(boundary_pieces.get(1).is_some_and(|p| p.is_new_paragraph));
    }
}
