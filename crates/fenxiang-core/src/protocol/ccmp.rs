use crate::protocol::{ProtocolError, ProtocolResult};

pub const MAX_EA: i32 = 0x0fff_ffff;
pub const MAX_INPUT: usize = 1024 * 1024;
pub const MAX_CONTROL_PAYLOAD: usize = 65536;
pub const MAX_CONTROL_METADATA: usize = 4096;

/// One plain EA/TLV frame: kind plus raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcmpFrame {
    pub kind: i32,
    pub body: Vec<u8>,
}

impl CcmpFrame {
    pub fn new(kind: i32, body: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            body: body.into(),
        }
    }
}

/// One 0x7f control envelope: header value, metadata frame, payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcmpControlFrame {
    pub header: i32,
    pub metadata: CcmpFrame,
    pub payload: Vec<u8>,
}

impl CcmpControlFrame {
    pub fn new(header: i32, metadata: CcmpFrame, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            header,
            metadata,
            payload: payload.into(),
        }
    }
}

/// Encodes one integer as an EA sequence: low seven bits per byte, bit 7 set on the final byte.
pub fn encode_ea(mut value: i32) -> ProtocolResult<Vec<u8>> {
    if !(0..=MAX_EA).contains(&value) {
        return Err(ProtocolError::ccmp("EA value must fit in 28 bits"));
    }

    let mut result = Vec::with_capacity(4);
    loop {
        let group = value & 0x7f;
        value >>= 7;
        result.push((group | if value == 0 { 0x80 } else { 0 }) as u8);
        if value == 0 {
            return Ok(result);
        }
    }
}

/// Decodes one EA integer at `offset`.
///
/// Returns `Ok(None)` when more input bytes are required, and an error when no
/// terminator appears within four bytes.
pub fn decode_ea(data: &[u8], offset: usize) -> ProtocolResult<Option<(i32, usize)>> {
    let mut value: i32 = 0;
    for index in 0..4 {
        if offset + index >= data.len() {
            return Ok(None);
        }
        let b = data[offset + index];
        value |= ((b & 0x7f) as i32) << (7 * index);
        if (b & 0x80) != 0 {
            return Ok(Some((value, offset + index + 1)));
        }
    }
    Err(ProtocolError::ccmp(
        "EA integer has no terminator within four bytes",
    ))
}

/// Encodes one complete plain EA/TLV frame.
pub fn encode_frame(frame: &CcmpFrame) -> ProtocolResult<Vec<u8>> {
    if frame.body.len() > MAX_INPUT {
        return Err(ProtocolError::ccmp("CCMP payload exceeds local limit"));
    }

    let kind = encode_ea(frame.kind)?;
    let body_len = encode_ea(frame.body.len() as i32)?;
    let mut result = Vec::with_capacity(kind.len() + body_len.len() + frame.body.len());
    result.extend_from_slice(&kind);
    result.extend_from_slice(&body_len);
    result.extend_from_slice(&frame.body);
    Ok(result)
}

/// Decodes exactly one complete plain EA/TLV frame.
pub fn decode_frame(data: &[u8]) -> ProtocolResult<CcmpFrame> {
    let (kind, mut cursor) = decode_ea(data, 0)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated CCMP frame kind"))?;
    let (length, next) = decode_ea(data, cursor)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated CCMP frame length"))?;
    cursor = next;
    let length = length as usize;
    if length > MAX_INPUT {
        return Err(ProtocolError::ccmp(
            "Declared CCMP payload exceeds local limit",
        ));
    }
    if cursor + length > data.len() {
        return Err(ProtocolError::incomplete("Truncated CCMP frame payload"));
    }
    if cursor + length != data.len() {
        return Err(ProtocolError::ccmp("Trailing bytes after CCMP payload"));
    }
    Ok(CcmpFrame::new(kind, data[cursor..cursor + length].to_vec()))
}

/// Reflected CRC-16/IBM: polynomial 0xa001, initial zero, no final XOR.
pub fn crc16_ibm(data: &[u8]) -> u16 {
    let mut value: u32 = 0;
    for &b in data {
        value ^= b as u32;
        for _ in 0..8 {
            value = (value >> 1) ^ if (value & 1) == 1 { 0xa001 } else { 0 };
        }
    }
    value as u16
}

/// Encodes one complete 0x7f control envelope including its CRC.
pub fn encode_control_frame(frame: &CcmpControlFrame) -> ProtocolResult<Vec<u8>> {
    if frame.payload.len() > MAX_CONTROL_PAYLOAD {
        return Err(ProtocolError::ccmp("Control payload exceeds local limit"));
    }
    if frame.metadata.body.len() > MAX_CONTROL_METADATA {
        return Err(ProtocolError::ccmp(
            "Control metadata exceeds local limit",
        ));
    }

    let header = encode_ea(frame.header)?;
    let metadata = encode_frame(&frame.metadata)?;
    let payload_length = encode_ea(frame.payload.len() as i32)?;
    let mut prefix = Vec::with_capacity(
        1 + header.len() + metadata.len() + payload_length.len() + frame.payload.len(),
    );
    prefix.push(0x7f);
    prefix.extend_from_slice(&header);
    prefix.extend_from_slice(&metadata);
    prefix.extend_from_slice(&payload_length);
    prefix.extend_from_slice(&frame.payload);

    let crc = crc16_ibm(&prefix);
    let mut result = Vec::with_capacity(prefix.len() + 2);
    result.extend_from_slice(&prefix);
    result.push((crc & 0xff) as u8);
    result.push((crc >> 8) as u8);
    Ok(result)
}

/// Decodes exactly one complete 0x7f control envelope, including CRC.
pub fn decode_control_frame(data: &[u8]) -> ProtocolResult<CcmpControlFrame> {
    if data.len() < 7 {
        return Err(ProtocolError::incomplete("Truncated control envelope"));
    }
    if data.len() > MAX_CONTROL_PAYLOAD + MAX_CONTROL_METADATA + 20 {
        return Err(ProtocolError::ccmp("Control frame exceeds local limit"));
    }
    if data[0] != 0x7f {
        return Err(ProtocolError::ccmp("Invalid control magic"));
    }

    let prefix = &data[..data.len() - 2];
    let mut cursor = 1usize;

    let (header, next) = decode_ea(prefix, cursor)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated control header"))?;
    cursor = next;
    let (mode, next) = decode_ea(prefix, cursor)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated control metadata kind"))?;
    cursor = next;
    let (metadata_size, next) = decode_ea(prefix, cursor)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated control metadata length"))?;
    cursor = next;
    let metadata_size = metadata_size as usize;
    if metadata_size > MAX_CONTROL_METADATA {
        return Err(ProtocolError::ccmp(
            "Control metadata exceeds local limit",
        ));
    }

    let end_metadata = cursor + metadata_size;
    if end_metadata > prefix.len() {
        return Err(ProtocolError::incomplete("Truncated control metadata"));
    }
    let metadata = prefix[cursor..end_metadata].to_vec();
    cursor = end_metadata;

    let (payload_size, next) = decode_ea(prefix, cursor)?
        .ok_or_else(|| ProtocolError::incomplete("Truncated control payload length"))?;
    cursor = next;
    let payload_size = payload_size as usize;
    if payload_size > MAX_CONTROL_PAYLOAD {
        return Err(ProtocolError::ccmp("Control payload exceeds local limit"));
    }

    let end_payload = cursor + payload_size;
    if end_payload > prefix.len() {
        return Err(ProtocolError::incomplete("Truncated control payload"));
    }
    if end_payload != prefix.len() {
        return Err(ProtocolError::ccmp(
            "Trailing bytes after control payload",
        ));
    }

    let expected_crc = (data[data.len() - 2] as u16) | ((data[data.len() - 1] as u16) << 8);
    if crc16_ibm(prefix) != expected_crc {
        return Err(ProtocolError::ccmp("Control CRC mismatch"));
    }

    Ok(CcmpControlFrame::new(
        header,
        CcmpFrame::new(mode, metadata),
        prefix[cursor..end_payload].to_vec(),
    ))
}

/// Strict incremental decoder for fragmented control envelopes.
#[derive(Debug, Clone)]
pub struct ControlFrameDecoder {
    max_payload: usize,
    max_frames: usize,
    buffer: Vec<u8>,
    count: usize,
    failed: bool,
}

impl ControlFrameDecoder {
    pub fn new(max_payload: usize, max_frames: usize) -> ProtocolResult<Self> {
        if max_payload > 65536 {
            return Err(ProtocolError::ccmp(
                "Invalid local control payload limit",
            ));
        }
        if !(1..=65536).contains(&max_frames) {
            return Err(ProtocolError::ccmp(
                "Invalid local control frame count limit",
            ));
        }
        Ok(Self {
            max_payload,
            max_frames,
            buffer: Vec::new(),
            count: 0,
            failed: false,
        })
    }

    pub fn feed(&mut self, chunk: &[u8]) -> ProtocolResult<Vec<CcmpControlFrame>> {
        if self.failed {
            return Err(ProtocolError::ccmp("Control stream previously failed"));
        }
        let result = (|| -> ProtocolResult<Vec<CcmpControlFrame>> {
            if chunk.len() + self.buffer.len() > MAX_INPUT {
                return Err(ProtocolError::ccmp(
                    "Control input batch exceeds local limit",
                ));
            }
            self.buffer.extend_from_slice(chunk);

            let data = self.buffer.clone();
            let mut frames = Vec::new();
            let mut cursor = 0usize;
            while cursor < data.len() {
                let start = cursor;
                if data[start] != 0x7f {
                    return Err(ProtocolError::ccmp("Invalid control magic"));
                }

                let (header, header_end) = match decode_ea(&data, start + 1)? {
                    Some(v) => v,
                    None => break,
                };
                let (mode, mode_end) = match decode_ea(&data, header_end)? {
                    Some(v) => v,
                    None => break,
                };
                let (metadata_size, metadata_size_end) = match decode_ea(&data, mode_end)? {
                    Some(v) => v,
                    None => break,
                };
                if metadata_size as usize > MAX_CONTROL_METADATA {
                    return Err(ProtocolError::ccmp(
                        "Control metadata exceeds local limit",
                    ));
                }
                let metadata_end = metadata_size_end + metadata_size as usize;
                if metadata_end > data.len() {
                    break;
                }

                let (payload_size, payload_size_end) =
                    match decode_ea(&data, metadata_end)? {
                        Some(v) => v,
                        None => break,
                    };
                if payload_size as usize > self.max_payload {
                    return Err(ProtocolError::ccmp(
                        "Control payload exceeds local limit",
                    ));
                }

                let end = payload_size_end + payload_size as usize + 2;
                if end > data.len() {
                    break;
                }
                if self.count + frames.len() >= self.max_frames {
                    return Err(ProtocolError::ccmp(
                        "Control frame count exceeds local limit",
                    ));
                }

                let _ = (header, mode);
                frames.push(decode_control_frame(&data[start..end])?);
                cursor = end;
            }

            if cursor > 0 {
                self.buffer.drain(..cursor);
            }
            self.count += frames.len();
            Ok(frames)
        })();

        if result.is_err() {
            self.failed = true;
            self.buffer.clear();
        }
        result
    }

    pub fn finish(&mut self) -> ProtocolResult<()> {
        if self.failed {
            return Err(ProtocolError::ccmp("Control stream previously failed"));
        }
        if !self.buffer.is_empty() {
            self.failed = true;
            self.buffer.clear();
            return Err(ProtocolError::incomplete(
                "Control stream ended inside an envelope",
            ));
        }
        Ok(())
    }
}

/// Strict incremental decoder for plain EA/TLV frames.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    max_payload: usize,
    max_frames: usize,
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new(max_payload: usize, max_frames: usize) -> ProtocolResult<Self> {
        if max_payload > MAX_INPUT {
            return Err(ProtocolError::ccmp("Invalid local payload limit"));
        }
        if !(1..=65536).contains(&max_frames) {
            return Err(ProtocolError::ccmp(
                "Invalid local frame count limit",
            ));
        }
        Ok(Self {
            max_payload,
            max_frames,
            buffer: Vec::new(),
        })
    }

    pub fn feed(&mut self, chunk: &[u8]) -> ProtocolResult<Vec<CcmpFrame>> {
        if chunk.len() + self.buffer.len() > MAX_INPUT + 8 {
            return Err(ProtocolError::ccmp(
                "CCMP input batch exceeds local limit",
            ));
        }
        self.buffer.extend_from_slice(chunk);

        let data = self.buffer.clone();
        let mut frames = Vec::new();
        let mut cursor = 0usize;
        while cursor < data.len() {
            let (kind, kind_end) = match decode_ea(&data, cursor)? {
                Some(v) => v,
                None => break,
            };
            let (length, body) = match decode_ea(&data, kind_end)? {
                Some(v) => v,
                None => break,
            };
            if length < 0 || length as usize > self.max_payload {
                return Err(ProtocolError::ccmp(
                    "Declared CCMP payload exceeds local limit",
                ));
            }
            let end = body + length as usize;
            if end > data.len() {
                break;
            }
            if frames.len() >= self.max_frames {
                return Err(ProtocolError::ccmp(
                    "CCMP frame count exceeds local limit",
                ));
            }
            frames.push(CcmpFrame::new(kind, data[body..end].to_vec()));
            cursor = end;
        }

        if cursor > 0 {
            self.buffer.drain(..cursor);
        }
        Ok(frames)
    }

    pub fn finish(&mut self) -> ProtocolResult<()> {
        if !self.buffer.is_empty() {
            return Err(ProtocolError::incomplete(
                "CCMP stream ended inside a header or payload",
            ));
        }
        Ok(())
    }
}
