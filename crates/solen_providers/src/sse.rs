//! Incremental Server-Sent Events (SSE) frame parser supporting arbitrary TCP chunk boundaries
//! with hard per-line and per-frame byte limits to prevent unbounded memory growth.

use thiserror::Error;

/// Default hard byte ceiling for a single unterminated SSE line (`256 KiB`).
pub const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
/// Default hard byte ceiling for accumulated `event:` + `data:` payload in one SSE frame (`1 MiB`).
pub const MAX_SSE_FRAME_BYTES: usize = 1024 * 1024;

/// Failure returned when a stream violates the SSE encoding or framing bounds.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SseParseError {
    /// A complete line, including the final unterminated line, was not valid UTF-8.
    #[error("invalid UTF-8 in SSE line")]
    InvalidUtf8,
    /// A single SSE line exceeded `max_bytes` without a newline terminator.
    #[error("SSE line exceeded maximum length of {max_bytes} bytes")]
    LineTooLong {
        /// Configured hard per-line byte ceiling.
        max_bytes: usize,
    },
    /// Accumulated `event:`/`data:` lines in one SSE frame exceeded `max_bytes`.
    #[error("SSE frame exceeded maximum size of {max_bytes} bytes")]
    FrameTooLarge {
        /// Configured hard per-frame byte ceiling.
        max_bytes: usize,
    },
}

/// Distinguishes invalid wire data from a failure processing an already decoded frame.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum SseFeedError<E> {
    /// SSE framing or decoding failed.
    #[error(transparent)]
    Parse(#[from] SseParseError),
    /// The consumer rejected a frame; subsequent bytes were not processed.
    #[error("SSE consumer failed")]
    Consumer(E),
}

impl SseFeedError<std::convert::Infallible> {
    fn into_parse_error(self) -> SseParseError {
        match self {
            Self::Parse(error) => error,
            Self::Consumer(never) => match never {},
        }
    }
}

/// Single parsed SSE frame (`event` type + joined `data` payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// Optional `event:` field value.
    pub event: Option<String>,
    /// Joined `data:` lines separated by `\n`.
    pub data: String,
}

/// Streaming byte-to-frame SSE parser that enforces hard line and frame bounds without indexing.
#[derive(Debug)]
pub struct SseParser {
    pending_bytes: Vec<u8>,
    current_event: Option<String>,
    current_data: Vec<String>,
    current_frame_bytes: usize,
    max_line_bytes: usize,
    max_frame_bytes: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates an empty incremental parser with default byte limits
    /// ([`MAX_SSE_LINE_BYTES`] and [`MAX_SSE_FRAME_BYTES`]).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_limits(MAX_SSE_LINE_BYTES, MAX_SSE_FRAME_BYTES)
    }

    /// Creates an empty incremental parser with explicit per-line and per-frame byte caps.
    #[must_use]
    pub const fn with_limits(max_line_bytes: usize, max_frame_bytes: usize) -> Self {
        Self {
            pending_bytes: Vec::new(),
            current_event: None,
            current_data: Vec::new(),
            current_frame_bytes: 0,
            max_line_bytes,
            max_frame_bytes,
        }
    }

    /// Feeds raw bytes from an HTTP response chunk and returns all complete SSE frames.
    ///
    /// # Errors
    /// Rejects invalid UTF-8 and framing limit breaches. Use [`Self::push_bytes_with`] to retain
    /// completed frames preceding an error in the same chunk.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseFrame>, SseParseError> {
        let mut frames = Vec::new();
        self.push_bytes_with(chunk, |frame| {
            frames.push(frame);
            Ok(())
        })
        .map_err(SseFeedError::into_parse_error)?;
        Ok(frames)
    }

    /// Delivers each complete frame before examining the next line, regardless of chunk boundaries.
    ///
    /// # Errors
    /// Stops on the first invalid line, limit breach, or consumer error.
    pub fn push_bytes_with<E>(
        &mut self,
        chunk: &[u8],
        mut on_frame: impl FnMut(SseFrame) -> Result<(), E>,
    ) -> Result<(), SseFeedError<E>> {
        let mut segments = chunk.split(|byte| *byte == b'\n').peekable();

        while let Some(segment) = segments.next() {
            let is_complete_line = segments.peek().is_some();
            if self.pending_bytes.len().saturating_add(segment.len()) > self.max_line_bytes {
                self.reset();
                return Err(SseParseError::LineTooLong {
                    max_bytes: self.max_line_bytes,
                }
                .into());
            }
            if !is_complete_line {
                self.pending_bytes.extend_from_slice(segment);
            } else if let Some(frame) = self.complete_line(segment)? {
                on_frame(frame).map_err(SseFeedError::Consumer)?;
            }
        }
        Ok(())
    }

    /// Flushes any trailing buffered line/frame when the HTTP body reaches EOF.
    ///
    /// # Errors
    /// Rejects invalid UTF-8 or an oversized trailing frame.
    pub fn finish(&mut self) -> Result<Vec<SseFrame>, SseParseError> {
        let mut frames = Vec::new();
        self.finish_with(|frame| {
            frames.push(frame);
            Ok(())
        })
        .map_err(SseFeedError::into_parse_error)?;
        Ok(frames)
    }

    /// Validates the final line and delivers any remaining frame at EOF.
    ///
    /// # Errors
    /// Returns the first trailing parse or consumer error.
    pub fn finish_with<E>(
        &mut self,
        mut on_frame: impl FnMut(SseFrame) -> Result<(), E>,
    ) -> Result<(), SseFeedError<E>> {
        if !self.pending_bytes.is_empty()
            && let Some(frame) = self.complete_line(&[])?
        {
            on_frame(frame).map_err(SseFeedError::Consumer)?;
        }
        if let Some(frame) = self.flush_frame() {
            on_frame(frame).map_err(SseFeedError::Consumer)?;
        }
        Ok(())
    }

    fn complete_line(&mut self, segment: &[u8]) -> Result<Option<SseFrame>, SseParseError> {
        let mut pending = std::mem::take(&mut self.pending_bytes);
        let bytes = if pending.is_empty() {
            segment
        } else {
            pending.extend_from_slice(segment);
            pending.as_slice()
        };
        let Ok(line) = std::str::from_utf8(bytes.strip_suffix(b"\r").unwrap_or(bytes)) else {
            self.reset();
            return Err(SseParseError::InvalidUtf8);
        };
        let frame = self.process_line(line)?;
        pending.clear();
        self.pending_bytes = pending;
        Ok(frame)
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SseFrame>, SseParseError> {
        if line.is_empty() {
            return Ok(self.flush_frame());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((name, rest)) => (name, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => {
                let prev_len = self.current_event.as_ref().map_or(0, String::len);
                let next_bytes = self
                    .current_frame_bytes
                    .saturating_sub(prev_len)
                    .saturating_add(raw_value.len());
                if next_bytes > self.max_frame_bytes {
                    self.reset();
                    return Err(SseParseError::FrameTooLarge {
                        max_bytes: self.max_frame_bytes,
                    });
                }
                self.current_frame_bytes = next_bytes;
                self.current_event = Some(raw_value.to_owned());
            }
            "data" => {
                let sep_len = usize::from(!self.current_data.is_empty());
                let next_bytes = self
                    .current_frame_bytes
                    .saturating_add(sep_len)
                    .saturating_add(raw_value.len());
                if next_bytes > self.max_frame_bytes {
                    self.reset();
                    return Err(SseParseError::FrameTooLarge {
                        max_bytes: self.max_frame_bytes,
                    });
                }
                self.current_frame_bytes = next_bytes;
                self.current_data.push(raw_value.to_owned());
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_frame(&mut self) -> Option<SseFrame> {
        self.current_frame_bytes = 0;
        if self.current_data.is_empty() {
            self.current_event = None;
            return None;
        }
        let data = self.current_data.join("\n");
        self.current_data.clear();
        let event = self.current_event.take();
        Some(SseFrame { event, data })
    }

    fn reset(&mut self) {
        self.pending_bytes.clear();
        self.current_event = None;
        self.current_data.clear();
        self.current_frame_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SSE_FRAME_BYTES, MAX_SSE_LINE_BYTES, SseFrame, SseParseError, SseParser};

    #[test]
    fn parses_split_chunks_crlf_and_multiline_data() {
        let mut parser = SseParser::new();
        assert!(
            parser
                .push_bytes(b": keep-alive\r\nevent: content")
                .expect("valid partial chunk")
                .is_empty()
        );
        let first = parser
            .push_bytes(b"_block_delta\r\ndata: {\"a\":1}\r\ndata: {\"b\":2}\r\n\r\n")
            .expect("valid frame");
        assert_eq!(
            first,
            vec![SseFrame {
                event: Some("content_block_delta".to_owned()),
                data: "{\"a\":1}\n{\"b\":2}".to_owned(),
            }]
        );

        let second = parser.push_bytes(b"data: [DONE]").expect("trailing data");
        assert!(second.is_empty());
        assert_eq!(
            parser.finish().expect("finish"),
            vec![SseFrame {
                event: None,
                data: "[DONE]".to_owned(),
            }]
        );
    }

    #[test]
    fn consumer_rejection_stops_before_later_bytes_and_applies_at_eof() {
        let mut parser = SseParser::new();
        let mut seen = Vec::new();
        let result = parser.push_bytes_with(b"data: one\n\ndata: two\n\ndata: \xff\n\n", |frame| {
            seen.push(frame.data);
            if seen.len() == 2 { Err("stop") } else { Ok(()) }
        });
        assert_eq!(seen, ["one", "two"]);
        assert_eq!(result, Err(super::SseFeedError::Consumer("stop")));
        assert!(parser.push_bytes(b"data: tail").unwrap().is_empty());
        assert_eq!(
            parser.finish_with(|frame| Err(frame.data)),
            Err(super::SseFeedError::Consumer("tail".to_owned()))
        );
        assert!(parser.finish().unwrap().is_empty());
    }

    #[test]
    fn invalid_utf8_rejects_the_entire_line_and_clears_the_pending_frame() {
        for bytes in [b"a\xffb".as_slice(), b"\xf0\x9f\xa6"] {
            for (split, eof) in [(false, false), (true, false), (true, true)] {
                let mut parser = SseParser::new();
                let prefix = b"event: private\ndata: private\ndata: ";
                let mut line = Vec::new();
                if split {
                    assert!(parser.push_bytes(prefix).unwrap().is_empty());
                } else {
                    line.extend_from_slice(prefix);
                }
                line.extend_from_slice(bytes);
                let error = if eof {
                    assert!(parser.push_bytes(&line).unwrap().is_empty());
                    parser.finish().unwrap_err()
                } else {
                    line.push(b'\n');
                    parser.push_bytes(&line).unwrap_err()
                };
                assert_eq!(error, SseParseError::InvalidUtf8);
                assert_eq!(error.to_string(), "invalid UTF-8 in SSE line");
                assert_eq!(
                    parser.push_bytes(b"data: ok\n\n").unwrap(),
                    [SseFrame {
                        event: None,
                        data: "ok".into()
                    }]
                );
            }
        }
    }

    #[test]
    fn rejects_unbounded_line_without_newline_and_unbounded_frame_accumulation() {
        // Adversarial case 1: 8 x 1 MiB 'A' chunks without '\n' must fail immediately.
        let mut line_parser = SseParser::new();
        let one_mib_no_newline = vec![b'A'; 1024 * 1024];
        let err = line_parser
            .push_bytes(&one_mib_no_newline)
            .expect_err("must reject 1 MiB unterminated line");
        assert_eq!(
            err,
            SseParseError::LineTooLong {
                max_bytes: MAX_SSE_LINE_BYTES
            }
        );

        // Adversarial case 2: 4096 x 1 KiB `data:` lines without blank separator must fail.
        let mut frame_parser = SseParser::new();
        let mut line = Vec::with_capacity(1040);
        line.extend_from_slice(b"data: ");
        line.extend(std::iter::repeat_n(b'x', 1024));
        line.push(b'\n');

        let mut hit_err = None;
        for _ in 0..4096 {
            if let Err(err) = frame_parser.push_bytes(&line) {
                hit_err = Some(err);
                break;
            }
        }
        assert_eq!(
            hit_err,
            Some(SseParseError::FrameTooLarge {
                max_bytes: MAX_SSE_FRAME_BYTES
            })
        );
    }
}
