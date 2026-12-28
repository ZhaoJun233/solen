//! Shared newline/EOF JSON framing for the Linux `0600` UDS local IPC channel (RFC 0004 §2).
//!
//! One connection carries exactly one bounded request frame and one bounded response frame. The
//! codec lives in `solen_channels` so `solen_server` and `solen_cli` never duplicate wire rules
//! or JSON size limits.

use std::fmt;
use std::io;

use serde::Serialize;
use solen_core::ports::{
    LOCAL_IPC_MAX_REQUEST_BYTES, LOCAL_IPC_MAX_RESPONSE_BYTES, LocalIpcRequest, LocalIpcResponse,
};
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum chunk size requested from the socket while probing for a frame delimiter.
const FRAME_READ_CHUNK_BYTES: usize = 1024;

/// Outcome of reading one bounded newline- or EOF-delimited frame.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameReadOutcome {
    /// Complete frame body without the trailing delimiter.
    Frame {
        /// Raw JSON body bytes.
        body: Vec<u8>,
        /// `true` when EOF terminated the frame instead of a newline delimiter.
        eof_terminated: bool,
    },
    /// Connection reached EOF before any frame byte arrived.
    EmptyEof,
    /// Frame body exceeded the caller-supplied byte ceiling.
    TooLarge,
}

/// Wire framing and JSON codec failures for local IPC frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalIpcWireError {
    /// Encoded or decoded frame exceeded the frozen byte ceiling.
    TooLarge {
        /// Maximum allowed body bytes.
        limit: usize,
    },
    /// JSON serialization failed.
    Encode(String),
    /// Frame bytes were not a valid `LocalIpcRequest` or `LocalIpcResponse`.
    InvalidJson,
}

impl fmt::Display for LocalIpcWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "local IPC frame exceeds {limit} bytes"),
            Self::Encode(detail) => write!(f, "local IPC frame encoding failed: {detail}"),
            Self::InvalidJson => {
                f.write_str("local IPC frame is not a valid JSON request or response")
            }
        }
    }
}

impl std::error::Error for LocalIpcWireError {}

/// Client-side failures when talking to a running daemon over the local UDS socket.
#[derive(Debug)]
pub enum LocalIpcClientError {
    /// Connecting to the socket failed.
    Connect(io::Error),
    /// The whole connect/write/read exchange exceeded the caller deadline.
    Timeout,
    /// Reading or writing the socket failed after connecting.
    Io(io::Error),
    /// A request or response frame exceeded the frozen byte ceiling.
    TooLarge,
    /// The daemon closed the connection without a valid response frame.
    InvalidResponse,
}

impl LocalIpcClientError {
    /// Returns `true` when the socket has no listener (daemon not running).
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Connect(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
        )
    }
}

impl fmt::Display for LocalIpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(err) => write!(f, "cannot connect to local IPC socket: {err}"),
            Self::Timeout => f.write_str("local IPC request timed out"),
            Self::Io(err) => write!(f, "local IPC socket IO failed: {err}"),
            Self::TooLarge => f.write_str("local IPC frame exceeds the protocol byte limit"),
            Self::InvalidResponse => {
                f.write_str("local IPC daemon closed without a valid response")
            }
        }
    }
}

impl std::error::Error for LocalIpcClientError {}

struct BoundedFrame {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for BoundedFrame {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_frame<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, LocalIpcWireError> {
    let mut frame = BoundedFrame {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut frame, value).map_err(|err| {
        if err.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            LocalIpcWireError::TooLarge { limit }
        } else {
            LocalIpcWireError::Encode(err.to_string())
        }
    })?;
    frame.bytes.push(b'\n');
    Ok(frame.bytes)
}

/// Bind the server-generated trace to the reply, independent of client request IDs.
#[must_use]
pub fn reply_target(delivery_id: &str, trace_id: &str) -> String {
    format!("local-uds-in-{delivery_id}:{trace_id}")
}

pub(crate) fn preflight_reply(
    message: &solen_core::ports::OutboundMessage,
) -> Result<(), solen_core::error::SolenError> {
    use solen_core::error::{ChatFailure, SolenError};
    use solen_core::ports::LocalIpcChatResponse;
    let Some(target) = message
        .reply_to_message_id
        .as_deref()
        .and_then(|id| id.strip_prefix("local-uds-in-"))
    else {
        return Ok(());
    };
    let invalid = || SolenError::Internal {
        component: "local_ipc",
        detail: "invalid reply envelope".into(),
    };
    let (_, trace) = target.split_once(':').ok_or_else(invalid)?;
    let [solen_core::content::ContentBlock::Text { text }] = message.blocks.as_slice() else {
        return Err(invalid());
    };
    if text.len() > LOCAL_IPC_MAX_RESPONSE_BYTES {
        return Err(SolenError::Chat(ChatFailure::ResponseTooLarge));
    }
    let response = LocalIpcResponse::Chat(LocalIpcChatResponse::replied(text, trace));
    encode_response_frame(&response)
        .map(|_| ())
        .map_err(|error| match error {
            LocalIpcWireError::TooLarge { .. } => SolenError::Chat(ChatFailure::ResponseTooLarge),
            LocalIpcWireError::Encode(_) | LocalIpcWireError::InvalidJson => invalid(),
        })
}

/// Encodes one [`LocalIpcRequest`] as a bounded newline-terminated frame.
///
/// # Errors
/// Returns [`LocalIpcWireError::TooLarge`] when the JSON body exceeds
/// `LOCAL_IPC_MAX_REQUEST_BYTES`, or [`LocalIpcWireError::Encode`] on serializer failure.
pub fn encode_request_frame(request: &LocalIpcRequest) -> Result<Vec<u8>, LocalIpcWireError> {
    encode_frame(request, LOCAL_IPC_MAX_REQUEST_BYTES)
}

/// Encodes one [`LocalIpcResponse`] as a bounded newline-terminated frame.
///
/// # Errors
/// Returns [`LocalIpcWireError::TooLarge`] when the JSON body exceeds
/// `LOCAL_IPC_MAX_RESPONSE_BYTES`, or [`LocalIpcWireError::Encode`] on serializer failure.
pub fn encode_response_frame(response: &LocalIpcResponse) -> Result<Vec<u8>, LocalIpcWireError> {
    encode_frame(response, LOCAL_IPC_MAX_RESPONSE_BYTES)
}

/// Decodes a request body, enforcing `deny_unknown_fields` and the frozen request byte ceiling.
///
/// # Errors
/// Returns [`LocalIpcWireError::TooLarge`] or [`LocalIpcWireError::InvalidJson`].
pub fn decode_request_body(body: &[u8]) -> Result<LocalIpcRequest, LocalIpcWireError> {
    if body.len() > LOCAL_IPC_MAX_REQUEST_BYTES {
        return Err(LocalIpcWireError::TooLarge {
            limit: LOCAL_IPC_MAX_REQUEST_BYTES,
        });
    }
    serde_json::from_slice(body).map_err(|_err| LocalIpcWireError::InvalidJson)
}

/// Decodes a response body, enforcing the frozen response byte ceiling.
///
/// # Errors
/// Returns [`LocalIpcWireError::TooLarge`] or [`LocalIpcWireError::InvalidJson`].
pub fn decode_response_body(body: &[u8]) -> Result<LocalIpcResponse, LocalIpcWireError> {
    if body.len() > LOCAL_IPC_MAX_RESPONSE_BYTES {
        return Err(LocalIpcWireError::TooLarge {
            limit: LOCAL_IPC_MAX_RESPONSE_BYTES,
        });
    }
    serde_json::from_slice(body).map_err(|_err| LocalIpcWireError::InvalidJson)
}

/// Reads one bounded frame delimited by `\n` or EOF.
///
/// Reads at most `max_bytes + 1` frame bytes; once the body would exceed `max_bytes`, returns
/// [`FrameReadOutcome::TooLarge`] without buffering unbounded input.
///
/// # Errors
/// Propagates underlying socket read errors.
pub async fn read_bounded_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<FrameReadOutcome> {
    let mut body = Vec::new();
    let mut chunk = [0_u8; FRAME_READ_CHUNK_BYTES];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            if body.is_empty() {
                return Ok(FrameReadOutcome::EmptyEof);
            }
            if body.last() == Some(&b'\r') {
                let _removed = body.pop();
            }
            return Ok(FrameReadOutcome::Frame {
                body,
                eof_terminated: true,
            });
        }
        let Some(segment) = chunk.get(..read) else {
            return Err(io::Error::other(
                "frame reader returned an invalid byte count",
            ));
        };
        for &byte in segment {
            if byte == b'\n' {
                if body.last() == Some(&b'\r') {
                    let _removed = body.pop();
                }
                return Ok(FrameReadOutcome::Frame {
                    body,
                    eof_terminated: false,
                });
            }
            if body.len() >= max_bytes {
                return Ok(FrameReadOutcome::TooLarge);
            }
            body.push(byte);
        }
    }
}

/// Sends one request frame over a Unix domain socket and reads one response frame.
///
/// The entire connect/write/read exchange is bounded by `timeout`.
///
/// # Errors
/// Returns [`LocalIpcClientError`] on connect, timeout, IO, size, or response decode failure.
#[cfg(unix)]
pub async fn send_local_ipc_request(
    path: &std::path::Path,
    request: &LocalIpcRequest,
    timeout: Duration,
) -> Result<LocalIpcResponse, LocalIpcClientError> {
    let frame = encode_request_frame(request).map_err(|err| match err {
        LocalIpcWireError::TooLarge { .. } => LocalIpcClientError::TooLarge,
        LocalIpcWireError::Encode(_) | LocalIpcWireError::InvalidJson => {
            LocalIpcClientError::InvalidResponse
        }
    })?;
    let exchange = async move {
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(LocalIpcClientError::Connect)?;
        stream
            .write_all(&frame)
            .await
            .map_err(LocalIpcClientError::Io)?;
        stream.flush().await.map_err(LocalIpcClientError::Io)?;
        let body = match read_bounded_frame(&mut stream, LOCAL_IPC_MAX_RESPONSE_BYTES)
            .await
            .map_err(LocalIpcClientError::Io)?
        {
            FrameReadOutcome::Frame { body, .. } => body,
            FrameReadOutcome::EmptyEof => return Err(LocalIpcClientError::InvalidResponse),
            FrameReadOutcome::TooLarge => return Err(LocalIpcClientError::TooLarge),
        };
        decode_response_body(&body).map_err(|_err| LocalIpcClientError::InvalidResponse)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_elapsed| LocalIpcClientError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::{
        FrameReadOutcome, LocalIpcClientError, decode_request_body, decode_response_body,
        encode_request_frame, encode_response_frame, read_bounded_frame,
    };
    use solen_core::ports::{
        LOCAL_IPC_MAX_REQUEST_BYTES, LocalIpcChatCode, LocalIpcChatRequest, LocalIpcChatResponse,
        LocalIpcRequest, LocalIpcResponse,
    };
    use tokio::io::AsyncWriteExt as _;

    #[test]
    fn reply_preflight_includes_escaping_and_trace_but_not_delimiter() {
        use solen_core::content::ContentBlock;
        use solen_core::ports::{LOCAL_IPC_MAX_RESPONSE_BYTES, OutboundMessage};
        let trace = "uds-10001-1";
        let empty = LocalIpcResponse::Chat(LocalIpcChatResponse::replied("", trace));
        let body = serde_json::to_vec(&empty).unwrap();
        let room = LOCAL_IPC_MAX_RESPONSE_BYTES.saturating_sub(body.len());
        let mut reply = OutboundMessage {
            conversation_key: solen_core::channel::ConversationKey::parse("local:cli").unwrap(),
            reply_to_message_id: Some(super::reply_target("fixture", trace)),
            blocks: vec![ContentBlock::Text {
                text: "a".repeat(room),
            }],
        };
        super::preflight_reply(&reply).unwrap();
        reply.blocks = vec![ContentBlock::Text {
            text: format!("{}\"", "a".repeat(room.saturating_sub(1))),
        }];
        assert_eq!(
            super::preflight_reply(&reply).unwrap_err().chat_failure(),
            Some(solen_core::error::ChatFailure::ResponseTooLarge)
        );
        reply.reply_to_message_id = None;
        super::preflight_reply(&reply).unwrap();
    }

    fn chat_request(text: impl Into<String>) -> LocalIpcRequest {
        LocalIpcRequest::Chat(LocalIpcChatRequest {
            conversation_key: "local:cli".to_owned(),
            text: text.into(),
            model_alias: None,
            request_id: None,
        })
    }

    #[tokio::test]
    async fn frames_round_trip_with_newline_and_eof_delimiters() {
        let request = chat_request("synthetic-message-10001");
        let frame = encode_request_frame(&request).expect("encode request");
        assert_eq!(frame.last(), Some(&b'\n'));
        let mut reader = frame.as_slice();
        let outcome = read_bounded_frame(&mut reader, LOCAL_IPC_MAX_REQUEST_BYTES)
            .await
            .expect("read newline frame");
        let FrameReadOutcome::Frame {
            body,
            eof_terminated,
        } = outcome
        else {
            panic!("expected frame");
        };
        assert!(!eof_terminated);
        assert_eq!(decode_request_body(&body).expect("decode"), request);

        let response = LocalIpcResponse::Chat(LocalIpcChatResponse::replied(
            "synthetic-reply-10001",
            "trace-10001",
        ));
        let frame = encode_response_frame(&response).expect("encode response");
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.expect("write frame");
            server.shutdown().await.expect("shutdown");
        });
        let outcome = read_bounded_frame(&mut client, 262_144)
            .await
            .expect("read response");
        let FrameReadOutcome::Frame {
            body,
            eof_terminated,
        } = outcome
        else {
            panic!("expected frame");
        };
        assert!(!eof_terminated);
        assert_eq!(decode_response_body(&body).expect("decode"), response);
        writer.await.expect("join");

        let raw = b"{\"command\":\"doctor\"}";
        let mut eof_reader = raw.as_slice();
        let outcome = read_bounded_frame(&mut eof_reader, 1024)
            .await
            .expect("read eof frame");
        let FrameReadOutcome::Frame {
            body,
            eof_terminated,
        } = outcome
        else {
            panic!("expected frame");
        };
        assert!(eof_terminated);
        assert_eq!(
            decode_request_body(&body).expect("decode"),
            request_doctor()
        );
    }

    fn request_doctor() -> LocalIpcRequest {
        LocalIpcRequest::Doctor(solen_core::ports::OnlineDoctorProbeRequest::all())
    }

    #[tokio::test]
    async fn frame_reader_reports_empty_eof_and_oversized_bodies() {
        let mut empty: &[u8] = b"";
        assert_eq!(
            read_bounded_frame(&mut empty, 8).await.expect("empty"),
            FrameReadOutcome::EmptyEof
        );
        let mut oversized = b"123456789\n".as_slice();
        assert_eq!(
            read_bounded_frame(&mut oversized, 8)
                .await
                .expect("oversized"),
            FrameReadOutcome::TooLarge
        );
        let mut boundary = b"12345678\n".as_slice();
        assert_eq!(
            read_bounded_frame(&mut boundary, 8)
                .await
                .expect("boundary"),
            FrameReadOutcome::Frame {
                body: b"12345678".to_vec(),
                eof_terminated: false,
            }
        );
        let mut empty_line = b"\n".as_slice();
        assert_eq!(
            read_bounded_frame(&mut empty_line, 8)
                .await
                .expect("empty line"),
            FrameReadOutcome::Frame {
                body: Vec::new(),
                eof_terminated: false,
            }
        );
    }

    #[test]
    fn codec_rejects_unknown_privileged_fields_and_oversized_messages() {
        let raw =
            br#"{"command":"chat","conversation_key":"local:cli","text":"hi","role":"owner"}"#;
        assert!(decode_request_body(raw).is_err());
        let oversized = chat_request("a".repeat(LOCAL_IPC_MAX_REQUEST_BYTES.saturating_add(1)));
        assert!(matches!(
            encode_request_frame(&oversized),
            Err(super::LocalIpcWireError::TooLarge { .. })
        ));
        let too_large_body = vec![b'a'; LOCAL_IPC_MAX_REQUEST_BYTES.saturating_add(1)];
        assert!(decode_request_body(&too_large_body).is_err());
        let error = LocalIpcResponse::Error(solen_core::ports::LocalIpcErrorResponse {
            code: "invalid_request".to_owned(),
            detail: "synthetic".to_owned(),
            trace_id: "trace-10001".to_owned(),
        });
        let encoded = encode_response_frame(&error).expect("encode");
        let Some(body) = encoded.as_slice().strip_suffix(b"\n") else {
            panic!("response frame must end with newline");
        };
        assert!(matches!(
            decode_response_body(body),
            Ok(LocalIpcResponse::Error(_))
        ));
        assert_eq!(
            serde_json::to_string(&LocalIpcChatCode::PolicyDenied).expect("code"),
            "\"policy_denied\""
        );
    }

    #[test]
    fn client_error_classifies_only_missing_listener_as_unavailable() {
        let missing =
            LocalIpcClientError::Connect(std::io::Error::from(std::io::ErrorKind::NotFound));
        let refused = LocalIpcClientError::Connect(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        ));
        let denied = LocalIpcClientError::Connect(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ));
        assert!(missing.is_unavailable());
        assert!(refused.is_unavailable());
        assert!(!denied.is_unavailable());
        assert!(!LocalIpcClientError::Timeout.is_unavailable());
        assert!(!LocalIpcClientError::InvalidResponse.is_unavailable());
    }
}
