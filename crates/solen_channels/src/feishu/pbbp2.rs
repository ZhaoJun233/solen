//! Zero-dependency protobuf wire codec for the Feishu long-connection `pbbp2.Frame` contract.
//!
//! S2 selection rationale: the locked offline dependency graph contains no `prost`/`prost-types`
//! and no `protoc`/`build.rs` step, while `pbbp2` needs only varint and length-delimited handling
//! for fixed fields. This safe Rust codec (no `unsafe`, no slicing) keeps `Cargo.lock` unchanged,
//! adds zero licenses or binary weight, and enforces proto2 required-field presence plus hard
//! length caps on every decoded frame, header and string.

use thiserror::Error;
/// Hard wire ceiling for a single frame (`16 MiB`), mirroring the channel frame policy.
pub const ABSOLUTE_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of `Header` entries accepted in one frame.
pub const MAX_FRAME_HEADERS: usize = 64;
/// Maximum UTF-8 byte length of `Header.key`.
pub const MAX_HEADER_KEY_BYTES: usize = 256;
/// Maximum UTF-8 byte length of `Header.value`.
pub const MAX_HEADER_VALUE_BYTES: usize = 4_096;
/// Maximum byte length of optional frame metadata strings (`payload_encoding`, `payload_type`, `LogIDNew`).
pub const MAX_FRAME_STRING_BYTES: usize = 1_024;
/// Maximum protobuf field number (`2^29 - 1`).
const MAX_FIELD_NUMBER: u32 = 536_870_911;
const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;
/// `pbbp2.Frame.service`/`method` value for control frames.
pub const FRAME_METHOD_CONTROL: i32 = 0;
/// `pbbp2.Frame.method` value for data frames.
pub const FRAME_METHOD_DATA: i32 = 1;
/// Standard `pbbp2.Header.key` selecting the message kind.
pub const HEADER_TYPE: &str = "type";
/// Standard `pbbp2.Header.key` carrying the event fragment message identifier.
pub const HEADER_MESSAGE_ID: &str = "message_id";
/// Standard `pbbp2.Header.key` carrying total fragment count.
pub const HEADER_SUM: &str = "sum";
/// Standard `pbbp2.Header.key` carrying the zero-based fragment index.
pub const HEADER_SEQ: &str = "seq";
/// Standard `pbbp2.Header.key` carrying the server trace identifier.
pub const HEADER_TRACE_ID: &str = "trace_id";
/// Header appended to event ACK frames with handler milliseconds elapsed.
pub const HEADER_BIZ_RT: &str = "biz_rt";
/// `pbbp2.Header` type value for application-level Ping control frames.
pub const MSG_TYPE_PING: &str = "ping";
/// `pbbp2.Header` type value for application-level Pong control frames.
pub const MSG_TYPE_PONG: &str = "pong";
/// `pbbp2.Header` type value for event data frames.
pub const MSG_TYPE_EVENT: &str = "event";
/// `pbbp2.Header` type value for card callback data frames.
pub const MSG_TYPE_CARD: &str = "card";

/// Safe wire failure; messages carry only static field names and numeric limits, never payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Pbbp2Error {
    /// Frame exceeds the caller limit (clamped to [`ABSOLUTE_MAX_FRAME_BYTES`]).
    #[error("pbbp2 frame exceeds limit of {limit} bytes")]
    FrameTooLarge {
        /// Effective byte ceiling.
        limit: usize,
    },
    /// A known field exceeded its dedicated length cap.
    #[error("pbbp2 field '{field}' exceeds limit of {limit} bytes")]
    FieldTooLarge {
        /// Static field name.
        field: &'static str,
        /// Field-specific ceiling.
        limit: usize,
    },
    /// Input ended mid-tag, mid-varint or mid-length-delimited payload.
    #[error("pbbp2 frame truncated in field '{field}'")]
    Truncated {
        /// Static field name.
        field: &'static str,
    },
    /// Varint exceeded ten bytes, used a tenth byte above `1`, or shifted past 64 bits.
    #[error("pbbp2 invalid varint in field '{field}'")]
    InvalidVarint {
        /// Static field name.
        field: &'static str,
    },
    /// Field tag used field number `0` or one above the protobuf maximum.
    #[error("pbbp2 invalid field tag")]
    InvalidTag,
    /// Wire type 3, 4, 6 or 7 is unsupported by this codec.
    #[error("pbbp2 unsupported wire type {wire_type}")]
    UnsupportedWireType {
        /// Rejected wire type nibble.
        wire_type: u8,
    },
    /// A known field number arrived with an unexpected wire type.
    #[error("pbbp2 wire type mismatch for field '{field}'")]
    WireTypeMismatch {
        /// Static field name.
        field: &'static str,
    },
    /// A proto2 required field was absent from the wire message.
    #[error("pbbp2 required field '{field}' is missing")]
    MissingRequiredField {
        /// Static field name.
        field: &'static str,
    },
    /// String field bytes were not valid UTF-8.
    #[error("pbbp2 invalid UTF-8 in field '{field}'")]
    InvalidUtf8 {
        /// Static field name.
        field: &'static str,
    },
    /// `int32` value was outside the sign-extended 64-bit encoding range.
    #[error("pbbp2 integer overflow in field '{field}'")]
    IntegerOverflow {
        /// Static field name.
        field: &'static str,
    },
    /// Header repetition exceeded [`MAX_FRAME_HEADERS`].
    #[error("pbbp2 header count exceeds limit of {limit}")]
    TooManyHeaders {
        /// Header ceiling.
        limit: usize,
    },
}

/// One `pbbp2.Header` key/value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Header key (field 1).
    pub key: String,
    /// Header value (field 2).
    pub value: String,
}

impl Header {
    /// Builds a header from string-like inputs.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// Nine-field `pbbp2.Frame` message (field numbers match official `pbbp2.pb.go`).
///
/// Required fields (`SeqID`=1, `LogID`=2, `service`=3, `method`=4) are non-optional after decode;
/// repeated singular occurrences use deterministic protobuf last-value-wins semantics and repeated
/// headers append in wire order. Unknown fields are validated then skipped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frame {
    /// Required `SeqID` (field 1, `uint64`).
    pub seq_id: u64,
    /// Required `LogID` (field 2, `uint64`).
    pub log_id: u64,
    /// Required `service` (field 3, `int32`).
    pub service: i32,
    /// Required `method` (field 4, `int32`; `0` = control, `1` = data).
    pub method: i32,
    /// Repeated `headers` (field 5).
    pub headers: Vec<Header>,
    /// Optional `payload_encoding` (field 6).
    pub payload_encoding: Option<String>,
    /// Optional `payload_type` (field 7).
    pub payload_type: Option<String>,
    /// Optional `payload` bytes (field 8).
    pub payload: Option<Vec<u8>>,
    /// Optional `LogIDNew` (field 9).
    pub log_id_new: Option<String>,
}

impl Frame {
    /// Returns the first header value matching `key`, if present.
    #[must_use]
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.key == key)
            .map(|header| header.value.as_str())
    }

    /// Replaces the first matching header value or appends a new header.
    pub fn set_header(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        if let Some(header) = self.headers.iter_mut().find(|header| header.key == key) {
            header.value = value;
        } else {
            self.headers.push(Header { key, value });
        }
    }

    /// Returns `true` when `method == 0` (control frame).
    #[must_use]
    pub const fn is_control(&self) -> bool {
        self.method == FRAME_METHOD_CONTROL
    }

    /// Returns `true` when `method == 1` (data frame).
    #[must_use]
    pub const fn is_data(&self) -> bool {
        self.method == FRAME_METHOD_DATA
    }

    /// Encodes this frame with the given byte ceiling.
    ///
    /// # Errors
    /// Returns [`Pbbp2Error`] when headers, field caps or the frame limit are exceeded.
    pub fn encode(&self, max_bytes: usize) -> Result<Vec<u8>, Pbbp2Error> {
        encode_frame(self, max_bytes)
    }

    /// Decodes a frame under the given byte ceiling.
    ///
    /// # Errors
    /// Returns [`Pbbp2Error`] for oversized, truncated, malformed or incomplete input.
    pub fn decode(bytes: &[u8], max_bytes: usize) -> Result<Self, Pbbp2Error> {
        decode_frame(bytes, max_bytes)
    }
}

/// Encodes `frame` into deterministic protobuf wire bytes (field order 1..=9, header order kept).
///
/// # Errors
/// Returns [`Pbbp2Error`] when the frame or any nested field exceeds its hard limit.
pub fn encode_frame(frame: &Frame, max_bytes: usize) -> Result<Vec<u8>, Pbbp2Error> {
    let limit = max_bytes.min(ABSOLUTE_MAX_FRAME_BYTES);
    let mut writer = Writer::new(limit);
    writer.field_varint(1, frame.seq_id, "SeqID")?;
    writer.field_varint(2, frame.log_id, "LogID")?;
    writer.field_varint(3, encode_int32(frame.service), "service")?;
    writer.field_varint(4, encode_int32(frame.method), "method")?;
    if frame.headers.len() > MAX_FRAME_HEADERS {
        return Err(Pbbp2Error::TooManyHeaders {
            limit: MAX_FRAME_HEADERS,
        });
    }
    for header in &frame.headers {
        validate_header(header)?;
        let encoded = encode_header(header)?;
        writer.field_bytes(5, &encoded, "headers")?;
    }
    if let Some(value) = &frame.payload_encoding {
        writer.field_string(6, value, "payload_encoding")?;
    }
    if let Some(value) = &frame.payload_type {
        writer.field_string(7, value, "payload_type")?;
    }
    if let Some(payload) = &frame.payload {
        writer.field_bytes(8, payload, "payload")?;
    }
    if let Some(value) = &frame.log_id_new {
        writer.field_string(9, value, "log_id_new")?;
    }
    Ok(writer.out)
}

/// Decodes protobuf wire bytes into a [`Frame`] under `max_bytes` (clamped to the hard ceiling).
///
/// # Errors
/// Returns [`Pbbp2Error`] for oversized, truncated, malformed or incomplete input.
pub fn decode_frame(bytes: &[u8], max_bytes: usize) -> Result<Frame, Pbbp2Error> {
    let limit = max_bytes.min(ABSOLUTE_MAX_FRAME_BYTES);
    if bytes.len() > limit {
        return Err(Pbbp2Error::FrameTooLarge { limit });
    }
    let mut cursor = Cursor::new(bytes);
    let mut seq_id = None;
    let mut log_id = None;
    let mut service = None;
    let mut method = None;
    let mut headers = Vec::new();
    let mut payload_encoding = None;
    let mut payload_type = None;
    let mut payload = None;
    let mut log_id_new = None;

    while !cursor.rest.is_empty() {
        let (field, wire) = read_tag(&mut cursor, "frame")?;
        match field {
            1 => {
                expect_wire("SeqID", wire, WIRE_VARINT)?;
                seq_id = Some(cursor.varint("SeqID")?);
            }
            2 => {
                expect_wire("LogID", wire, WIRE_VARINT)?;
                log_id = Some(cursor.varint("LogID")?);
            }
            3 => {
                expect_wire("service", wire, WIRE_VARINT)?;
                service = Some(decode_int32(cursor.varint("service")?, "service")?);
            }
            4 => {
                expect_wire("method", wire, WIRE_VARINT)?;
                method = Some(decode_int32(cursor.varint("method")?, "method")?);
            }
            5 => {
                expect_wire("headers", wire, WIRE_LEN)?;
                if headers.len() >= MAX_FRAME_HEADERS {
                    return Err(Pbbp2Error::TooManyHeaders {
                        limit: MAX_FRAME_HEADERS,
                    });
                }
                let raw = cursor.length_delimited("headers", limit)?;
                headers.push(decode_header(raw)?);
            }
            6 => {
                expect_wire("payload_encoding", wire, WIRE_LEN)?;
                payload_encoding = Some(cursor.string("payload_encoding", MAX_FRAME_STRING_BYTES)?);
            }
            7 => {
                expect_wire("payload_type", wire, WIRE_LEN)?;
                payload_type = Some(cursor.string("payload_type", MAX_FRAME_STRING_BYTES)?);
            }
            8 => {
                expect_wire("payload", wire, WIRE_LEN)?;
                payload = Some(cursor.length_delimited("payload", limit)?.to_vec());
            }
            9 => {
                expect_wire("log_id_new", wire, WIRE_LEN)?;
                log_id_new = Some(cursor.string("log_id_new", MAX_FRAME_STRING_BYTES)?);
            }
            _ => skip_field(&mut cursor, wire, limit)?,
        }
    }

    Ok(Frame {
        seq_id: seq_id.ok_or(Pbbp2Error::MissingRequiredField { field: "SeqID" })?,
        log_id: log_id.ok_or(Pbbp2Error::MissingRequiredField { field: "LogID" })?,
        service: service.ok_or(Pbbp2Error::MissingRequiredField { field: "service" })?,
        method: method.ok_or(Pbbp2Error::MissingRequiredField { field: "method" })?,
        headers,
        payload_encoding,
        payload_type,
        payload,
        log_id_new,
    })
}

fn validate_header(header: &Header) -> Result<(), Pbbp2Error> {
    if header.key.len() > MAX_HEADER_KEY_BYTES {
        return Err(Pbbp2Error::FieldTooLarge {
            field: "key",
            limit: MAX_HEADER_KEY_BYTES,
        });
    }
    if header.value.len() > MAX_HEADER_VALUE_BYTES {
        return Err(Pbbp2Error::FieldTooLarge {
            field: "value",
            limit: MAX_HEADER_VALUE_BYTES,
        });
    }
    Ok(())
}

fn encode_header(header: &Header) -> Result<Vec<u8>, Pbbp2Error> {
    validate_header(header)?;
    let mut writer = Writer::new(
        MAX_HEADER_KEY_BYTES
            .saturating_add(MAX_HEADER_VALUE_BYTES)
            .saturating_add(32),
    );
    writer.field_bytes(1, header.key.as_bytes(), "key")?;
    writer.field_bytes(2, header.value.as_bytes(), "value")?;
    Ok(writer.out)
}

fn decode_header(bytes: &[u8]) -> Result<Header, Pbbp2Error> {
    let limit = MAX_HEADER_KEY_BYTES
        .saturating_add(MAX_HEADER_VALUE_BYTES)
        .saturating_add(32);
    let mut cursor = Cursor::new(bytes);
    let mut key = None;
    let mut value = None;
    while !cursor.rest.is_empty() {
        let (field, wire) = read_tag(&mut cursor, "header")?;
        match field {
            1 => {
                expect_wire("key", wire, WIRE_LEN)?;
                key = Some(cursor.string("key", MAX_HEADER_KEY_BYTES)?);
            }
            2 => {
                expect_wire("value", wire, WIRE_LEN)?;
                value = Some(cursor.string("value", MAX_HEADER_VALUE_BYTES)?);
            }
            _ => skip_field(&mut cursor, wire, limit)?,
        }
    }
    Ok(Header {
        key: key.ok_or(Pbbp2Error::MissingRequiredField {
            field: "Header.key",
        })?,
        value: value.ok_or(Pbbp2Error::MissingRequiredField {
            field: "Header.value",
        })?,
    })
}

fn encode_int32(value: i32) -> u64 {
    // proto2 int32 negatives are sign-extended to a ten-byte varint.
    u64::from_ne_bytes(i64::from(value).to_ne_bytes())
}

fn decode_int32(value: u64, field: &'static str) -> Result<i32, Pbbp2Error> {
    if let Ok(positive) = i32::try_from(value) {
        return Ok(positive);
    }
    let signed = i64::from_ne_bytes(value.to_ne_bytes());
    i32::try_from(signed).map_err(|_error| Pbbp2Error::IntegerOverflow { field })
}

fn expect_wire(field: &'static str, actual: u8, expected: u8) -> Result<(), Pbbp2Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(Pbbp2Error::WireTypeMismatch { field })
    }
}

fn read_tag(cursor: &mut Cursor<'_>, field: &'static str) -> Result<(u32, u8), Pbbp2Error> {
    let tag = cursor.varint(field)?;
    let number =
        u32::try_from(tag.checked_shr(3).unwrap_or(0)).map_err(|_error| Pbbp2Error::InvalidTag)?;
    if number == 0 || number > MAX_FIELD_NUMBER {
        return Err(Pbbp2Error::InvalidTag);
    }
    let wire = u8::try_from(tag & 7).map_err(|_error| Pbbp2Error::InvalidTag)?;
    Ok((number, wire))
}

fn skip_field(cursor: &mut Cursor<'_>, wire: u8, remaining_limit: usize) -> Result<(), Pbbp2Error> {
    match wire {
        WIRE_VARINT => {
            cursor.varint("unknown")?;
            Ok(())
        }
        WIRE_I64 => cursor.skip_bytes(8, "unknown"),
        WIRE_LEN => {
            cursor.length_delimited("unknown", remaining_limit)?;
            Ok(())
        }
        WIRE_I32 => cursor.skip_bytes(4, "unknown"),
        other => Err(Pbbp2Error::UnsupportedWireType { wire_type: other }),
    }
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn varint(&mut self, field: &'static str) -> Result<u64, Pbbp2Error> {
        let mut out = 0_u64;
        let mut shift = 0_u32;
        for index in 0_u8..10 {
            let Some((&byte, rest)) = self.rest.split_first() else {
                return Err(Pbbp2Error::Truncated { field });
            };
            self.rest = rest;
            if index == 9 && byte > 1 {
                return Err(Pbbp2Error::InvalidVarint { field });
            }
            let part = u64::from(byte & 0x7f)
                .checked_shl(shift)
                .ok_or(Pbbp2Error::InvalidVarint { field })?;
            out |= part;
            if byte & 0x80 == 0 {
                return Ok(out);
            }
            shift = shift
                .checked_add(7)
                .ok_or(Pbbp2Error::InvalidVarint { field })?;
        }
        Err(Pbbp2Error::InvalidVarint { field })
    }

    fn length_delimited(
        &mut self,
        field: &'static str,
        max: usize,
    ) -> Result<&'a [u8], Pbbp2Error> {
        let raw = self.varint(field)?;
        let len = usize::try_from(raw).map_err(|_error| Pbbp2Error::IntegerOverflow { field })?;
        if len > max {
            return Err(Pbbp2Error::FieldTooLarge { field, limit: max });
        }
        let Some((chunk, rest)) = self.rest.split_at_checked(len) else {
            return Err(Pbbp2Error::Truncated { field });
        };
        self.rest = rest;
        Ok(chunk)
    }

    fn string(&mut self, field: &'static str, max: usize) -> Result<String, Pbbp2Error> {
        let chunk = self.length_delimited(field, max)?;
        std::str::from_utf8(chunk)
            .map(str::to_owned)
            .map_err(|_error| Pbbp2Error::InvalidUtf8 { field })
    }

    fn skip_bytes(&mut self, len: usize, field: &'static str) -> Result<(), Pbbp2Error> {
        let Some((_, rest)) = self.rest.split_at_checked(len) else {
            return Err(Pbbp2Error::Truncated { field });
        };
        self.rest = rest;
        Ok(())
    }
}

struct Writer {
    out: Vec<u8>,
    limit: usize,
}

impl Writer {
    fn new(limit: usize) -> Self {
        Self {
            out: Vec::new(),
            limit,
        }
    }

    fn reserve(&self, extra: usize, field: &'static str) -> Result<(), Pbbp2Error> {
        let total = self
            .out
            .len()
            .checked_add(extra)
            .ok_or(Pbbp2Error::FrameTooLarge { limit: self.limit })?;
        if total > self.limit {
            return Err(Pbbp2Error::FieldTooLarge {
                field,
                limit: self.limit,
            });
        }
        Ok(())
    }

    fn byte(&mut self, value: u8, field: &'static str) -> Result<(), Pbbp2Error> {
        self.reserve(1, field)?;
        self.out.push(value);
        Ok(())
    }

    fn bytes(&mut self, data: &[u8], field: &'static str) -> Result<(), Pbbp2Error> {
        self.reserve(data.len(), field)?;
        self.out.extend_from_slice(data);
        Ok(())
    }

    fn varint(&mut self, mut value: u64, field: &'static str) -> Result<(), Pbbp2Error> {
        loop {
            let low = u8::try_from(value & 0x7f)
                .map_err(|_error| Pbbp2Error::IntegerOverflow { field })?;
            value = value.checked_shr(7).unwrap_or(0);
            if value == 0 {
                return self.byte(low, field);
            }
            self.byte(low | 0x80, field)?;
        }
    }

    fn field_varint(
        &mut self,
        field_number: u32,
        value: u64,
        field: &'static str,
    ) -> Result<(), Pbbp2Error> {
        self.tag(field_number, WIRE_VARINT, field)?;
        self.varint(value, field)
    }

    fn field_bytes(
        &mut self,
        field_number: u32,
        data: &[u8],
        field: &'static str,
    ) -> Result<(), Pbbp2Error> {
        self.tag(field_number, WIRE_LEN, field)?;
        let len = u64::try_from(data.len()).map_err(|_error| Pbbp2Error::FieldTooLarge {
            field,
            limit: self.limit,
        })?;
        self.varint(len, field)?;
        self.bytes(data, field)
    }

    fn field_string(
        &mut self,
        field_number: u32,
        value: &str,
        field: &'static str,
    ) -> Result<(), Pbbp2Error> {
        if value.len() > MAX_FRAME_STRING_BYTES {
            return Err(Pbbp2Error::FieldTooLarge {
                field,
                limit: MAX_FRAME_STRING_BYTES,
            });
        }
        self.field_bytes(field_number, value.as_bytes(), field)
    }

    fn tag(
        &mut self,
        field_number: u32,
        wire_type: u8,
        field: &'static str,
    ) -> Result<(), Pbbp2Error> {
        let shifted = u64::from(field_number)
            .checked_shl(3)
            .ok_or(Pbbp2Error::InvalidTag)?;
        self.varint(shifted | u64::from(wire_type), field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Official-shape golden frame: all nine fields present, two headers.
    fn golden_frame() -> Frame {
        Frame {
            seq_id: 1,
            log_id: 2,
            service: 3,
            method: FRAME_METHOD_DATA,
            headers: vec![
                Header::new("type", "event"),
                Header::new("message_id", "m-1"),
            ],
            payload_encoding: Some("plain".to_owned()),
            payload_type: Some("json".to_owned()),
            payload: Some(b"{}".to_vec()),
            log_id_new: Some("log-9".to_owned()),
        }
    }

    const GOLDEN: &[u8] = &[
        0x08, 0x01, // SeqID = 1
        0x10, 0x02, // LogID = 2
        0x18, 0x03, // service = 3
        0x20, 0x01, // method = 1
        0x2A, 0x0D, 0x0A, 0x04, b't', b'y', b'p', b'e', 0x12, 0x05, b'e', b'v', b'e', b'n', b't',
        0x2A, 0x11, 0x0A, 0x0A, b'm', b'e', b's', b's', b'a', b'g', b'e', b'_', b'i', b'd', 0x12,
        0x03, b'm', b'-', b'1', 0x32, 0x05, b'p', b'l', b'a', b'i', b'n', 0x3A, 0x04, b'j', b's',
        b'o', b'n', 0x42, 0x02, b'{', b'}', 0x4A, 0x05, b'l', b'o', b'g', b'-', b'9',
    ];

    #[test]
    fn golden_vector_decodes_and_reencodes_identically() {
        let decoded = decode_frame(GOLDEN, 1024).expect("golden decode");
        assert_eq!(decoded, golden_frame());
        let encoded = encode_frame(&decoded, 1024).expect("golden encode");
        assert_eq!(encoded.as_slice(), GOLDEN);
        assert_eq!(decoded.header("type"), Some("event"));
        assert_eq!(decoded.header("message_id"), Some("m-1"));
        assert!(decoded.is_data());
        assert!(!decoded.is_control());
    }

    #[test]
    fn ping_frame_golden_uses_service_field_and_no_payload() {
        let frame = Frame {
            seq_id: 0,
            log_id: 0,
            service: 123_456,
            method: FRAME_METHOD_CONTROL,
            headers: vec![Header::new(HEADER_TYPE, MSG_TYPE_PING)],
            ..Frame::default()
        };
        let encoded = frame.encode(4096).expect("encode ping");
        let expected = [
            0x08, 0x00, // SeqID = 0
            0x10, 0x00, // LogID = 0
            0x18, 0xC0, 0xC4, 0x07, // service = 123456
            0x20, 0x00, // method = 0
            0x2A, 0x0C, 0x0A, 0x04, b't', b'y', b'p', b'e', 0x12, 0x04, b'p', b'i', b'n', b'g',
        ];
        assert_eq!(encoded.as_slice(), expected);
        let decoded = Frame::decode(&encoded, 4096).expect("decode ping");
        assert_eq!(decoded, frame);
        assert!(decoded.is_control());
    }

    #[test]
    fn missing_required_fields_are_rejected() {
        // Each case carries only the other three required fields plus a minimal header.
        let cases: [(&[u8], &'static str); 4] = [
            (&[0x10, 0x02, 0x18, 0x03, 0x20, 0x01], "SeqID"),
            (&[0x08, 0x01, 0x18, 0x03, 0x20, 0x01], "LogID"),
            (&[0x08, 0x01, 0x10, 0x02, 0x20, 0x01], "service"),
            (&[0x08, 0x01, 0x10, 0x02, 0x18, 0x03], "method"),
        ];
        for (bytes, field) in cases {
            assert_eq!(
                decode_frame(bytes, 1024),
                Err(Pbbp2Error::MissingRequiredField { field }),
                "{field}"
            );
        }
        let header_missing_key = [
            0x08, 0x01, 0x10, 0x02, 0x18, 0x00, 0x20, 0x01, 0x2A, 0x04, 0x12, 0x02, b'o', b'k',
        ];
        assert_eq!(
            decode_frame(&header_missing_key, 1024),
            Err(Pbbp2Error::MissingRequiredField {
                field: "Header.key"
            })
        );
        let header_missing_value = [
            0x08, 0x01, 0x10, 0x02, 0x18, 0x00, 0x20, 0x01, 0x2A, 0x04, 0x0A, 0x02, b'o', b'k',
        ];
        assert_eq!(
            decode_frame(&header_missing_value, 1024),
            Err(Pbbp2Error::MissingRequiredField {
                field: "Header.value"
            })
        );
    }

    #[test]
    fn truncated_varint_and_payload_are_rejected() {
        let frame = golden_frame();
        let full = frame.encode(1024).expect("encode");
        for cut in 1..full.len() {
            let prefix = full.get(..cut).expect("prefix");
            if let Ok(frame) = decode_frame(prefix, 1024) {
                // Only prefixes ending on a complete field boundary may decode.
                let reencoded = frame.encode(1024).expect("reencode prefix");
                assert_eq!(reencoded.as_slice(), prefix);
            }
        }
        let last = full.len().saturating_sub(1);
        assert!(
            decode_frame(full.get(..last).expect("last"), 1024).is_err(),
            "truncated final log_id_new string must fail"
        );
        assert_eq!(
            decode_frame(&[0x08], 1024),
            Err(Pbbp2Error::Truncated { field: "SeqID" })
        );
        // Continuation bit set at end of input.
        assert_eq!(
            decode_frame(&[0x08, 0x80], 1024),
            Err(Pbbp2Error::Truncated { field: "SeqID" })
        );
        // Payload declares 5 bytes but only 1 follows.
        let bad_payload = [
            0x08, 0x01, 0x10, 0x02, 0x18, 0x00, 0x20, 0x01, 0x42, 0x05, 0x00,
        ];
        assert_eq!(
            decode_frame(&bad_payload, 1024),
            Err(Pbbp2Error::Truncated { field: "payload" })
        );
    }

    #[test]
    fn varint_overflow_and_tenth_byte_rules_are_enforced() {
        let mut ten_bytes = vec![0x08];
        ten_bytes.extend_from_slice(&[0xff; 9]);
        ten_bytes.push(0x02);
        assert_eq!(
            decode_frame(&ten_bytes, 1024),
            Err(Pbbp2Error::InvalidVarint { field: "SeqID" })
        );
        let mut eleven_bytes = vec![0x08];
        eleven_bytes.extend_from_slice(&[0xff; 10]);
        eleven_bytes.push(0x01);
        assert_eq!(
            decode_frame(&eleven_bytes, 1024),
            Err(Pbbp2Error::InvalidVarint { field: "SeqID" })
        );
        // Maximum u64 value is accepted.
        let mut max_u64 = vec![0x08];
        max_u64.extend_from_slice(&[0xff; 9]);
        max_u64.push(0x01);
        max_u64.extend_from_slice(&[0x10, 0x00, 0x18, 0x00, 0x20, 0x00]);
        let decoded = decode_frame(&max_u64, 1024).expect("max u64");
        assert_eq!(decoded.seq_id, u64::MAX);
    }

    #[test]
    fn int32_negative_roundtrips_and_out_of_range_fails() {
        let frame = Frame {
            seq_id: 1,
            log_id: 2,
            service: -1,
            method: i32::MIN,
            ..Frame::default()
        };
        let encoded = frame.encode(1024).expect("encode negative");
        // Negative int32 uses a ten-byte varint per proto2.
        assert_eq!(
            encoded.get(..5),
            Some([0x08, 0x01, 0x10, 0x02, 0x18].as_slice())
        );
        assert_eq!(
            encoded.get(5..15),
            Some([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01].as_slice())
        );
        let decoded = Frame::decode(&encoded, 1024).expect("decode negative");
        assert_eq!(decoded.service, -1);
        assert_eq!(decoded.method, i32::MIN);

        // Positive int32 overflow encoded as u64.
        let overflow = [
            0x08, 0x01, 0x10, 0x02, 0x18, 0x80, 0x80, 0x80, 0x80, 0x10, 0x20, 0x00,
        ];
        assert_eq!(
            decode_frame(&overflow, 1024),
            Err(Pbbp2Error::IntegerOverflow { field: "service" })
        );
        // u64::MAX sign-extends to -1 and is accepted.
        let mut minus_one = vec![0x08, 0x01, 0x10, 0x02, 0x18];
        minus_one.extend_from_slice(&[0xff; 9]);
        minus_one.push(0x01);
        minus_one.extend_from_slice(&[0x20, 0x00]);
        let decoded = decode_frame(&minus_one, 1024).expect("minus one");
        assert_eq!(decoded.service, -1);
    }

    #[test]
    fn wire_type_mismatch_and_unsupported_wire_types_fail() {
        // SeqID as length-delimited.
        let mismatch = [0x0A, 0x01, 0x00];
        assert_eq!(
            decode_frame(&mismatch, 1024),
            Err(Pbbp2Error::WireTypeMismatch { field: "SeqID" })
        );
        // Known field tagged with unsupported group wire type 3.
        let group = [0x0B, 0x00];
        assert_eq!(
            decode_frame(&group, 1024),
            Err(Pbbp2Error::WireTypeMismatch { field: "SeqID" })
        );
        // Unknown field (15) with unsupported wire type 6.
        let bad_wire = [0x08, 0x01, 0x10, 0x02, 0x18, 0x00, 0x20, 0x00, 0x7E];
        assert_eq!(
            decode_frame(&bad_wire, 1024),
            Err(Pbbp2Error::UnsupportedWireType { wire_type: 6 })
        );
        // Field number zero.
        assert_eq!(decode_frame(&[0x00], 1024), Err(Pbbp2Error::InvalidTag));
        // Field number beyond 2^29 - 1.
        let huge_field = [0x80, 0x80, 0x80, 0x80, 0x10, 0x00];
        assert_eq!(decode_frame(&huge_field, 1024), Err(Pbbp2Error::InvalidTag));
    }

    #[test]
    fn invalid_utf8_and_header_limits_are_rejected() {
        let mut bad = vec![
            0x08, 0x01, 0x10, 0x02, 0x18, 0x00, 0x20, 0x00, 0x3A, 0x01, 0xFF,
        ];
        assert_eq!(
            decode_frame(&bad, 1024),
            Err(Pbbp2Error::InvalidUtf8 {
                field: "payload_type"
            })
        );
        bad.truncate(0);
        assert!(decode_frame(&[], 1024).is_err());

        let oversized_key = Frame {
            seq_id: 1,
            log_id: 2,
            headers: vec![Header::new(
                "k".repeat(MAX_HEADER_KEY_BYTES.saturating_add(1)),
                "v",
            )],
            ..Frame::default()
        };
        assert_eq!(
            oversized_key.encode(1024),
            Err(Pbbp2Error::FieldTooLarge {
                field: "key",
                limit: MAX_HEADER_KEY_BYTES
            })
        );
        let oversized_value = Frame {
            seq_id: 1,
            log_id: 2,
            headers: vec![Header::new(
                "k",
                "v".repeat(MAX_HEADER_VALUE_BYTES.saturating_add(1)),
            )],
            ..Frame::default()
        };
        assert_eq!(
            oversized_value.encode(1024),
            Err(Pbbp2Error::FieldTooLarge {
                field: "value",
                limit: MAX_HEADER_VALUE_BYTES
            })
        );
        let too_many = Frame {
            seq_id: 1,
            log_id: 2,
            headers: (0..=MAX_FRAME_HEADERS)
                .map(|i| Header::new(format!("k{i}"), "v"))
                .collect(),
            ..Frame::default()
        };
        assert_eq!(
            too_many.encode(1024 * 64),
            Err(Pbbp2Error::TooManyHeaders {
                limit: MAX_FRAME_HEADERS
            })
        );
    }

    #[test]
    fn out_of_order_duplicates_unknown_and_empty_payload_are_deterministic() {
        // Fields out of order: method, SeqID, LogID, service; duplicate SeqID last-wins;
        // unknown fields of every supported wire type skipped; empty payload stays present.
        let bytes = [
            0x20, 0x01, // method = 1
            0x08, 0x01, // SeqID = 1 (overwritten next)
            0x78, 0x2A, // unknown field 15 varint
            0x10, 0x02, // LogID = 2
            0x82, 0x01, 0x02, 0xAA, 0xBB, // unknown field 16 len-delimited
            0x18, 0x03, // service = 3
            0x89, 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, // unknown field 17 fixed64
            0x08, 0x09, // SeqID = 9 (last wins)
            0x95, 0x01, 0x01, 0x02, 0x03, 0x04, // unknown field 18 fixed32
            0x42, 0x00, // payload = Some(empty)
        ];
        let decoded = decode_frame(&bytes, 2048).expect("decode flexible");
        assert_eq!(decoded.seq_id, 9);
        assert_eq!(decoded.log_id, 2);
        assert_eq!(decoded.service, 3);
        assert_eq!(decoded.method, 1);
        assert_eq!(decoded.payload, Some(Vec::new()));
        assert_eq!(decoded.payload_encoding, None);
        assert_eq!(decoded.payload_type, None);
        assert_eq!(decoded.log_id_new, None);
        let reencoded = decoded.encode(2048).expect("reencode");
        assert_eq!(Frame::decode(&reencoded, 2048).expect("decode"), decoded);
    }

    #[test]
    fn frame_and_field_size_limits_are_enforced() {
        let frame = golden_frame();
        assert_eq!(
            frame.encode(56),
            Err(Pbbp2Error::FieldTooLarge {
                field: "payload",
                limit: 56
            })
        );
        let encoded = frame.encode(1024).expect("encode");
        assert_eq!(
            decode_frame(&encoded, 10),
            Err(Pbbp2Error::FrameTooLarge { limit: 10 })
        );
        // Caller limit above the absolute ceiling is clamped.
        assert_eq!(
            decode_frame(
                &vec![0_u8; ABSOLUTE_MAX_FRAME_BYTES.saturating_add(1)],
                usize::MAX
            ),
            Err(Pbbp2Error::FrameTooLarge {
                limit: ABSOLUTE_MAX_FRAME_BYTES
            })
        );
        let long_string = Frame {
            seq_id: 1,
            log_id: 2,
            payload_type: Some("x".repeat(MAX_FRAME_STRING_BYTES.saturating_add(1))),
            ..Frame::default()
        };
        assert_eq!(
            long_string.encode(16 * 1024),
            Err(Pbbp2Error::FieldTooLarge {
                field: "payload_type",
                limit: MAX_FRAME_STRING_BYTES
            })
        );
    }

    #[test]
    fn pseudo_random_inputs_never_panic_and_never_accept_incomplete_inputs() {
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        for len in 0..256_usize {
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                bytes.push(u8::try_from(state.checked_shr(56).unwrap_or(0)).unwrap_or(0));
            }
            let result = decode_frame(&bytes, 4096);
            if let Ok(frame) = result {
                let reencoded = frame.encode(4096).expect("reencode valid frame");
                assert_eq!(Frame::decode(&reencoded, 4096).expect("redecode"), frame);
            }
        }
    }
}
