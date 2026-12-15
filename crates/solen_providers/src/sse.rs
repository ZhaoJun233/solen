//! Incremental Server-Sent Events (SSE) frame parser supporting arbitrary TCP chunk boundaries.

/// Single parsed SSE frame (`event` type + joined `data` payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// Optional `event:` field value.
    pub event: Option<String>,
    /// Joined `data:` lines separated by `\n`.
    pub data: String,
}

/// Streaming byte-to-frame SSE parser that avoids unsafe indexing or string slicing.
#[derive(Debug, Default)]
pub struct SseParser {
    pending_bytes: Vec<u8>,
    current_event: Option<String>,
    current_data: Vec<String>,
}

impl SseParser {
    /// Creates an empty incremental parser.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_bytes: Vec::new(),
            current_event: None,
            current_data: Vec::new(),
        }
    }

    /// Feeds raw bytes from an HTTP response chunk and returns all complete SSE frames.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<SseFrame> {
        self.pending_bytes.extend_from_slice(chunk);
        let mut frames = Vec::new();

        while let Some(newline_pos) = self.pending_bytes.iter().position(|byte| *byte == b'\n') {
            let mut line_bytes: Vec<u8> = self.pending_bytes.drain(..=newline_pos).collect();
            // Strip trailing `\n` and optional preceding `\r`.
            if line_bytes.last() == Some(&b'\n') {
                let _ = line_bytes.pop();
            }
            if line_bytes.last() == Some(&b'\r') {
                let _ = line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(frame) = self.process_line(&line) {
                frames.push(frame);
            }
        }

        frames
    }

    /// Flushes any trailing buffered line/frame when the HTTP body reaches EOF.
    pub fn finish(&mut self) -> Vec<SseFrame> {
        let mut frames = Vec::new();
        if !self.pending_bytes.is_empty() {
            let mut trailing = std::mem::take(&mut self.pending_bytes);
            if trailing.last() == Some(&b'\r') {
                let _ = trailing.pop();
            }
            let line = String::from_utf8_lossy(&trailing);
            if let Some(frame) = self.process_line(&line) {
                frames.push(frame);
            }
        }
        if let Some(frame) = self.flush_frame() {
            frames.push(frame);
        }
        frames
    }

    fn process_line(&mut self, line: &str) -> Option<SseFrame> {
        if line.is_empty() {
            return self.flush_frame();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((name, rest)) => (name, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.current_event = Some(raw_value.to_owned());
            }
            "data" => {
                self.current_data.push(raw_value.to_owned());
            }
            _ => {}
        }
        None
    }

    fn flush_frame(&mut self) -> Option<SseFrame> {
        if self.current_data.is_empty() {
            self.current_event = None;
            return None;
        }
        let data = self.current_data.join("\n");
        self.current_data.clear();
        let event = self.current_event.take();
        Some(SseFrame { event, data })
    }
}

#[cfg(test)]
mod tests {
    use super::{SseFrame, SseParser};

    #[test]
    fn parses_split_chunks_crlf_and_multiline_data() {
        let mut parser = SseParser::new();
        assert!(
            parser
                .push_bytes(b": keep-alive\r\nevent: content")
                .is_empty()
        );
        let first =
            parser.push_bytes(b"_block_delta\r\ndata: {\"a\":1}\r\ndata: {\"b\":2}\r\n\r\n");
        assert_eq!(
            first,
            vec![SseFrame {
                event: Some("content_block_delta".to_owned()),
                data: "{\"a\":1}\n{\"b\":2}".to_owned(),
            }]
        );

        let second = parser.push_bytes(b"data: [DONE]");
        assert!(second.is_empty());
        assert_eq!(
            parser.finish(),
            vec![SseFrame {
                event: None,
                data: "[DONE]".to_owned(),
            }]
        );
    }
}
