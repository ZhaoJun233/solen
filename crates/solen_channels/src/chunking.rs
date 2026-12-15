//! Platform-safe outbound message chunking with Markdown fenced code-block awareness.
//!
//! Splits long replies within platform character limits while preserving UTF-8 boundaries and
//! automatically closing/reopening active Markdown code fences (` ``` ` / ` ~~~ `) across chunks.

/// Minimum supported chunk size so fence close/reopen markers always fit cleanly.
pub const MIN_CHUNK_CHARS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveFence {
    marker_char: char,
    marker_len: usize,
    opening_line: String,
}

impl ActiveFence {
    fn closing_line(&self) -> String {
        std::iter::repeat_n(self.marker_char, self.marker_len).collect()
    }
}

/// Splits `text` into platform-safe chunks of at most `max_chars` Unicode scalar values,
/// respecting Markdown fenced code blocks across chunk boundaries.
#[must_use]
pub fn split_markdown_safe(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(MIN_CHUNK_CHARS);
    if text.is_empty() {
        return Vec::new();
    }
    if text.chars().count() <= limit {
        return vec![text.to_owned()];
    }

    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_chars: usize = 0;
    let mut active_fence: Option<ActiveFence> = None;

    for raw_line in text.split('\n') {
        let fence_after = next_fence_state(active_fence.as_ref(), raw_line);
        let close_overhead = active_fence
            .as_ref()
            .map_or(0, |f| f.marker_len.saturating_add(1));
        let sep_len = usize::from(!current.is_empty());
        let line_chars = raw_line.chars().count();

        // Check if appending this line still leaves room to close any open fence.
        let post_close_overhead = fence_after
            .as_ref()
            .map_or(0, |f| f.marker_len.saturating_add(1));
        let needed = current_chars
            .saturating_add(sep_len)
            .saturating_add(line_chars)
            .saturating_add(post_close_overhead);

        if needed <= limit {
            if sep_len == 1 {
                current.push('\n');
                current_chars = current_chars.saturating_add(1);
            }
            current.push_str(raw_line);
            current_chars = current_chars.saturating_add(line_chars);
            active_fence = fence_after;
            continue;
        }

        // Flush existing non-empty chunk before placing this line.
        if !current.is_empty() {
            flush_chunk(&mut chunks, &mut current, active_fence.as_ref());
            current_chars = reopen_fence(&mut current, active_fence.as_ref(), limit);
        }

        let fresh_sep = usize::from(!current.is_empty());
        let fresh_needed = current_chars
            .saturating_add(fresh_sep)
            .saturating_add(line_chars)
            .saturating_add(post_close_overhead);

        if fresh_needed <= limit {
            if fresh_sep == 1 {
                current.push('\n');
                current_chars = current_chars.saturating_add(1);
            }
            current.push_str(raw_line);
            current_chars = current_chars.saturating_add(line_chars);
            active_fence = fence_after;
            continue;
        }

        // Single line itself exceeds the remaining chunk budget; split safely on char boundaries.
        let _ = close_overhead;
        let mut remaining_chars = raw_line.chars().peekable();
        while remaining_chars.peek().is_some() {
            let line_sep = usize::from(!current.is_empty());
            let reserved_close = active_fence
                .as_ref()
                .map_or(0, |f| f.marker_len.saturating_add(1));
            let available = limit
                .saturating_sub(current_chars)
                .saturating_sub(line_sep)
                .saturating_sub(reserved_close);
            if available == 0 {
                flush_chunk(&mut chunks, &mut current, active_fence.as_ref());
                current_chars = reopen_fence(&mut current, active_fence.as_ref(), limit);
                continue;
            }
            if line_sep == 1 {
                current.push('\n');
                current_chars = current_chars.saturating_add(1);
            }
            let mut taken: usize = 0;
            while taken < available {
                let Some(ch) = remaining_chars.next() else {
                    break;
                };
                current.push(ch);
                taken = taken.saturating_add(1);
                current_chars = current_chars.saturating_add(1);
            }
            if remaining_chars.peek().is_some() {
                flush_chunk(&mut chunks, &mut current, active_fence.as_ref());
                current_chars = reopen_fence(&mut current, active_fence.as_ref(), limit);
            }
        }
        active_fence = fence_after;
    }

    if !current.is_empty() {
        chunks.push(current);
    }

    chunks
}

fn flush_chunk(chunks: &mut Vec<String>, current: &mut String, active_fence: Option<&ActiveFence>) {
    if let Some(fence) = active_fence {
        current.push('\n');
        current.push_str(&fence.closing_line());
    }
    chunks.push(std::mem::take(current));
}

fn reopen_fence(current: &mut String, active_fence: Option<&ActiveFence>, limit: usize) -> usize {
    let Some(fence) = active_fence else {
        return 0;
    };
    let reopen_chars = fence.opening_line.chars().count();
    let close_chars = fence.marker_len.saturating_add(1);
    if reopen_chars.saturating_add(close_chars).saturating_add(2) <= limit {
        current.push_str(&fence.opening_line);
        reopen_chars
    } else {
        let minimal: String = std::iter::repeat_n(fence.marker_char, fence.marker_len).collect();
        current.push_str(&minimal);
        fence.marker_len
    }
}

fn next_fence_state(current: Option<&ActiveFence>, line: &str) -> Option<ActiveFence> {
    let mut leading_spaces: usize = 0;
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch == ' ' && leading_spaces < 3 {
            leading_spaces = leading_spaces.saturating_add(1);
            let _ = chars.next();
        } else {
            break;
        }
    }

    let first = *chars.peek()?;
    if first != '`' && first != '~' {
        return current.cloned();
    }
    let mut marker_len: usize = 0;
    while let Some(&ch) = chars.peek() {
        if ch == first {
            marker_len = marker_len.saturating_add(1);
            let _ = chars.next();
        } else {
            break;
        }
    }
    if marker_len < 3 {
        return current.cloned();
    }
    let rest: String = chars.collect();

    if let Some(open) = current {
        if open.marker_char == first && marker_len >= open.marker_len && rest.trim().is_empty() {
            None
        } else {
            Some(open.clone())
        }
    } else {
        // CommonMark backtick fences cannot contain backticks in the info string.
        if first == '`' && rest.contains('`') {
            return None;
        }
        let mut opening = String::new();
        for _ in 0..marker_len {
            opening.push(first);
        }
        opening.push_str(rest.trim_end());
        Some(ActiveFence {
            marker_char: first,
            marker_len,
            opening_line: opening,
        })
    }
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
                "chunk exceeded 55 chars ({}): {chunk:?}",
                chunk.chars().count()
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
