//! Pure, linear-time HTML-to-plain-text extractor for `fetch_doc`.
//!
//! Strips `<script>`, `<style>`, `<noscript>`, `<svg>`, comments, and markup tags without regexes
//! (immune to `ReDoS`), decodes common HTML entities, and normalizes whitespace.

/// Extracts readable plain text from an HTML document.
#[must_use]
pub fn strip_html_to_text(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(html.len().min(32 * 1024));
    let mut idx = 0;

    while idx < len {
        let Some(&ch) = bytes.get(idx) else {
            break;
        };
        if ch == b'<' {
            // HTML comment `<!-- ... -->`
            if starts_with_bytes(bytes, idx, b"<!--") {
                idx = find_subslice(bytes, idx.saturating_add(4), b"-->")
                    .map_or(len, |pos| pos.saturating_add(3));
                continue;
            }
            // Extract tag name to detect block elements and skipped containers.
            let tag_start = idx.saturating_add(1);
            let tag_end = find_tag_end(bytes, tag_start);
            let raw_tag = html.get(tag_start..tag_end).unwrap_or("");
            let trimmed_tag = raw_tag.trim_start();
            let is_closing = trimmed_tag.starts_with('/');
            let name_src = trimmed_tag.trim_start_matches('/');
            let tag_name: String = name_src
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();

            idx = if tag_end < len {
                tag_end.saturating_add(1)
            } else {
                len
            };

            if !is_closing
                && matches!(
                    tag_name.as_str(),
                    "script" | "style" | "noscript" | "svg" | "head"
                )
            {
                let close_marker = format!("</{tag_name}");
                if let Some(close_pos) =
                    find_ascii_case_insensitive(bytes, idx, close_marker.as_bytes())
                {
                    let end_close =
                        find_tag_end(bytes, close_pos.saturating_add(close_marker.len()));
                    idx = if end_close < len {
                        end_close.saturating_add(1)
                    } else {
                        len
                    };
                } else {
                    // Unclosed script/style tag: discard remainder fail-closed.
                    idx = len;
                }
                continue;
            }

            if matches!(
                tag_name.as_str(),
                "p" | "br"
                    | "div"
                    | "li"
                    | "tr"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "section"
                    | "article"
                    | "blockquote"
                    | "pre"
            ) {
                out.push('\n');
            }
            continue;
        }

        // Advance to next `<` and decode entities in the text run.
        let next_lt = bytes
            .get(idx..)
            .and_then(|slice| slice.iter().position(|&b| b == b'<'))
            .map_or(len, |rel| idx.saturating_add(rel));
        if let Some(text_run) = html.get(idx..next_lt) {
            decode_entities_into(text_run, &mut out);
        }
        idx = next_lt;
    }

    normalize_whitespace(&out)
}

/// Heuristic check for whether a payload looks like HTML based on content-type or leading markup.
#[must_use]
pub fn looks_like_html(content_type: Option<&str>, body: &str) -> bool {
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("text/html") || lower.contains("application/xhtml") {
            return true;
        }
        if lower.contains("text/plain")
            || lower.contains("text/markdown")
            || lower.contains("application/json")
        {
            return false;
        }
    }
    let trimmed = body.trim_start();
    trimmed
        .get(..15)
        .is_some_and(|head| head.to_ascii_lowercase().starts_with("<!doctype html"))
        || trimmed
            .get(..5)
            .is_some_and(|head| head.to_ascii_lowercase().starts_with("<html"))
}

fn starts_with_bytes(haystack: &[u8], offset: usize, needle: &[u8]) -> bool {
    haystack
        .get(offset..)
        .is_some_and(|slice| slice.starts_with(needle))
}

fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    let slice = haystack.get(start..)?;
    slice
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start.saturating_add(rel))
}

fn find_ascii_case_insensitive(
    haystack: &[u8],
    start: usize,
    lower_needle: &[u8],
) -> Option<usize> {
    if lower_needle.is_empty() {
        return Some(start);
    }
    let slice = haystack.get(start..)?;
    slice
        .windows(lower_needle.len())
        .position(|w| w.eq_ignore_ascii_case(lower_needle))
        .map(|rel| start.saturating_add(rel))
}

fn find_tag_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return i;
        }
        i = i.saturating_add(1);
    }
    bytes.len()
}

fn decode_entities_into(text: &str, out: &mut String) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'&'
            && let Some(semi_rel) = bytes
                .get(i.saturating_add(1)..)
                .and_then(|rest| rest.iter().take(12).position(|&c| c == b';'))
        {
            let entity_start = i.saturating_add(1);
            let entity_end = entity_start.saturating_add(semi_rel);
            if let Some(entity) = text.get(entity_start..entity_end)
                && let Some(decoded) = decode_single_entity(entity)
            {
                out.push_str(&decoded);
                i = entity_end.saturating_add(1);
                continue;
            }
        }
        if let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
}

fn decode_single_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_owned()),
        "lt" => Some("<".to_owned()),
        "gt" => Some(">".to_owned()),
        "quot" => Some("\"".to_owned()),
        "apos" | "#39" => Some("'".to_owned()),
        "nbsp" => Some(" ".to_owned()),
        other => {
            let num_str = other.strip_prefix('#')?;
            let code = if let Some(hex) = num_str
                .strip_prefix('x')
                .or_else(|| num_str.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num_str.parse::<u32>().ok()?
            };
            char::from_u32(code).map(|c| c.to_string())
        }
    }
}

fn normalize_whitespace(raw: &str) -> String {
    let mut lines = Vec::new();
    for line in raw.lines() {
        let collapsed: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            lines.push(collapsed);
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{looks_like_html, strip_html_to_text};

    #[test]
    fn strips_scripts_styles_comments_tags_and_decodes_entities() {
        let html = r#"<!DOCTYPE html>
<html>
  <head><title>Ignored Title</title><style>body { color: red; }</style></head>
  <body>
    <!-- secret comment -->
    <h1>Solen &amp; Docs</h1>
    <script>alert("xss");</script>
    <p>Hello &lt;world&gt; &quot;2026&quot; &#x27;ok&#x27;!</p>
    <div>Line&nbsp;Two</div>
  </body>
</html>"#;
        assert!(looks_like_html(Some("text/html; charset=utf-8"), html));
        assert!(!looks_like_html(Some("text/markdown"), "# Hello"));
        let text = strip_html_to_text(html);
        assert_eq!(text, "Solen & Docs\nHello <world> \"2026\" 'ok'!\nLine Two");
        assert!(!text.contains("alert"));
        assert!(!text.contains("color: red"));
        assert!(!text.contains("secret comment"));
    }
}
