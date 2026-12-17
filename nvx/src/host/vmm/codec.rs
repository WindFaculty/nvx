//! The minimal protobuf and ttrpc encodings of the management RPC client.

use super::MemoryState;

/// The ttrpc message type of a client request.
pub(super) const MESSAGE_TYPE_REQUEST: u8 = 1;
/// The ttrpc message type of a server response.
pub(super) const MESSAGE_TYPE_RESPONSE: u8 = 2;

/// The maximum ttrpc message payload that the client accepts, matching `mesh_rpc`.
pub(super) const MAX_MESSAGE_SIZE: usize = 0xff_ffff;

/// The size of a ttrpc message header: a length, a stream ID, a type, and flags.
pub(super) const HEADER_LEN: usize = 10;

/// An error from decoding a management RPC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DecodeError(pub(super) &'static str);

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for DecodeError {}

/// A decoded protobuf field value.
enum Value<'a> {
    /// A varint.
    Varint(u64),
    /// Length-delimited bytes.
    Bytes(&'a [u8]),
    /// A fixed 64-bit value, which this client skips.
    Fixed64,
    /// A fixed 32-bit value, which this client skips.
    Fixed32,
}

/// A protobuf message field cursor.
struct Cursor<'a> {
    /// The bytes left to read.
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// Returns a cursor over `bytes`.
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Reads one varint.
    fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let (&byte, rest) = self
                .bytes
                .split_first()
                .ok_or(DecodeError("truncated varint"))?;
            self.bytes = rest;
            if shift == 63 && byte > 1 {
                return Err(DecodeError("varint overflows 64 bits"));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 64 {
                return Err(DecodeError("varint overflows 64 bits"));
            }
        }
    }

    /// Reads `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        if count > self.bytes.len() {
            return Err(DecodeError("truncated field"));
        }
        let (head, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(head)
    }

    /// Reads a length-delimited field.
    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let length = self.varint()?;
        let length = usize::try_from(length).map_err(|_| DecodeError("field length overflows"))?;
        self.take(length)
    }

    /// Reads the next field, returning its number and value.
    fn next(&mut self) -> Result<Option<(u32, Value<'a>)>, DecodeError> {
        if self.bytes.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = u32::try_from(key >> 3).map_err(|_| DecodeError("field number overflows"))?;
        if field == 0 {
            return Err(DecodeError("field number is zero"));
        }
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed64
            }
            2 => Value::Bytes(self.bytes()?),
            5 => {
                self.take(4)?;
                Value::Fixed32
            }
            _ => return Err(DecodeError("unsupported protobuf wire type")),
        };
        Ok(Some((field, value)))
    }
}

/// Appends a protobuf varint to `out`.
fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value > 0x7f {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Appends a field key to `out`.
fn push_key(out: &mut Vec<u8>, field: u32, wire_type: u8) {
    push_varint(out, u64::from(field) << 3 | u64::from(wire_type));
}

/// Appends a length-delimited field to `out`.
fn push_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    push_key(out, field, 2);
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Appends a nonzero varint field to `out`.
fn push_u64(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        push_key(out, field, 0);
        push_varint(out, value);
    }
}

/// Encodes a `mesh_rpc` request payload for `service` and `method`.
pub(super) fn encode_request(
    service: &str,
    method: &str,
    payload: &[u8],
    timeout_nano: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    if !service.is_empty() {
        push_bytes(&mut out, 1, service.as_bytes());
    }
    if !method.is_empty() {
        push_bytes(&mut out, 2, method.as_bytes());
    }
    if !payload.is_empty() {
        push_bytes(&mut out, 3, payload);
    }
    push_u64(&mut out, 4, timeout_nano);
    out
}

/// Encodes a ttrpc message header and payload.
pub(super) fn encode_message(stream_id: u32, message_type: u8, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("the request payload fits in 32 bits");
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.push(message_type);
    out.push(0);
    out.extend_from_slice(payload);
    out
}

/// Encodes a `SetExpansionPluggedRequest`.
pub(super) fn encode_set_expansion_plugged_request(bytes: u64) -> Vec<u8> {
    let mut out = Vec::new();
    push_u64(&mut out, 1, bytes);
    out
}

/// Checks a response message header and returns its payload length.
pub(super) fn decode_header(header: &[u8; HEADER_LEN]) -> Result<usize, DecodeError> {
    let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let stream_id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let message_type = header[8];
    let flags = header[9];
    if length > MAX_MESSAGE_SIZE {
        return Err(DecodeError("response message too long"));
    }
    if stream_id != 1 {
        return Err(DecodeError("unexpected response stream id"));
    }
    if message_type != MESSAGE_TYPE_RESPONSE {
        return Err(DecodeError("unexpected response message type"));
    }
    if flags != 0 {
        return Err(DecodeError("unexpected response flags"));
    }
    Ok(length)
}

/// A status returned by the management server.
pub(super) struct Status {
    /// The status code.
    pub(super) code: i32,
    /// The server's message.
    pub(super) message: String,
}

/// A decoded `mesh_rpc` response payload.
pub(super) enum Reply<'a> {
    /// The server returned an error status.
    Status(Status),
    /// The server returned a response payload.
    Payload(&'a [u8]),
}

/// Decodes a `google.rpc.Status` message.
fn decode_status(bytes: &[u8]) -> Result<Status, DecodeError> {
    let mut cursor = Cursor::new(bytes);
    let mut code = 0i32;
    let mut message = String::new();
    while let Some((field, value)) = cursor.next()? {
        match (field, value) {
            (1, Value::Varint(value)) => code = value as i32,
            (2, Value::Bytes(bytes)) => {
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| DecodeError("status message is not UTF-8"))?;
                message.push_str(text);
            }
            _ => {}
        }
    }
    Ok(Status { code, message })
}

/// Decodes a `mesh_rpc` response payload.
pub(super) fn decode_response(bytes: &[u8]) -> Result<Reply<'_>, DecodeError> {
    let mut cursor = Cursor::new(bytes);
    let mut reply = None;
    while let Some((field, value)) = cursor.next()? {
        match (field, value) {
            (1, Value::Bytes(data)) => {
                reply = Some(Reply::Status(decode_status(data)?));
            }
            (2, Value::Bytes(data)) => {
                reply = Some(Reply::Payload(data));
            }
            _ => {}
        }
    }
    reply.ok_or(DecodeError("response has neither status nor payload"))
}

/// Decodes a `vmservice.MemoryState` message.
pub(super) fn decode_memory_state(bytes: &[u8]) -> Result<MemoryState, DecodeError> {
    let mut cursor = Cursor::new(bytes);
    let mut state = MemoryState::default();
    while let Some((field, value)) = cursor.next()? {
        if let Value::Varint(value) = value {
            match field {
                1 => state.capacity_bytes = value,
                2 => state.active_bytes = value,
                3 => state.plugged_bytes = value,
                _ => {}
            }
        }
    }
    Ok(state)
}
