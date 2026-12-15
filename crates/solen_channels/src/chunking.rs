//! Platform-safe outbound message chunking with Markdown fenced code-block awareness.

/// Minimum supported chunk size so fence close/reopen markers always fit cleanly.
pub const MIN_CHUNK_CHARS: usize = 32;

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

#[cfg(test)]
mod tests {
    use super::split_markdown_safe;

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
}
