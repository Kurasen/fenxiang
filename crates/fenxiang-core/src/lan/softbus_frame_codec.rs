//! Port of Fenxiang.Core.Lan.SoftBusFrameCodec.cs.
//!
//! SPDX-License-Identifier: MIT
//! Clean-room implementation, BCL only.

use crate::lan::LanError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Frame magic, stored little-endian as `CE FA BE BA`.
pub const MAGIC: u32 = 0xBABEFACE;

/// Size of the fixed frame header in bytes.
pub const HEADER_SIZE: usize = 24;

/// Maximum accepted payload size (4 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// TrustEngine module id.
pub const MODULE_TRUST_ENGINE: i32 = 1;

/// AuthSDK module id.
pub const MODULE_AUTH_SDK: i32 = 3;

/// AuthConnection module id.
pub const MODULE_AUTH_CONNECTION: i32 = 5;

/// DeviceInfo module id.
pub const MODULE_DEVICE_INFO: i32 = 6;

/// CloseAck module id.
pub const MODULE_CLOSE_ACK: i32 = 7;

/// A decoded OpenHarmony SoftBus length-prefixed frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftBusFrame {
    pub module: i32,
    pub seq: i64,
    pub flag: i32,
    pub payload: Vec<u8>,
}

/// Encodes a frame as a 24-byte little-endian header followed by the raw
/// payload bytes.
pub fn encode(module: i32, seq: i64, flag: i32, payload: &[u8]) -> Result<Vec<u8>, LanError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(LanError::argument_out_of_range(
            "The SoftBus payload exceeds the 4 MiB limit.",
            "payload",
            payload.len(),
        ));
    }

    let mut frame = vec![0u8; HEADER_SIZE + payload.len()];
    frame[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    frame[4..8].copy_from_slice(&module.to_le_bytes());
    frame[8..16].copy_from_slice(&seq.to_le_bytes());
    frame[16..20].copy_from_slice(&flag.to_le_bytes());
    frame[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    frame[HEADER_SIZE..].copy_from_slice(payload);
    Ok(frame)
}

/// Encodes a UTF-8 JSON frame. NStackX-style callers terminate JSON with a NUL
/// byte, matching observed device traffic.
pub fn encode_json(module: i32, seq: i64, flag: i32, json: &str, append_nul: bool) -> Vec<u8> {
    let json_bytes = json.as_bytes();
    if !append_nul {
        return encode(module, seq, flag, json_bytes).expect("short JSON payload fits limit");
    }

    let mut payload = Vec::with_capacity(json_bytes.len() + 1);
    payload.extend_from_slice(json_bytes);
    payload.push(0);
    encode(module, seq, flag, &payload).expect("short JSON payload fits limit")
}

/// Tries to decode one frame from `buffer`.
///
/// Returns `Ok(None)` when fewer than a complete header/frame are available;
/// `Ok(Some((frame, consumed_bytes)))` when a frame was decoded.
pub fn try_decode(buffer: &[u8]) -> Result<Option<(SoftBusFrame, usize)>, LanError> {
    if buffer.len() < HEADER_SIZE {
        return Ok(None);
    }

    let magic = u32::from_le_bytes(buffer[0..4].try_into().unwrap());
    if magic != MAGIC {
        return Err(LanError::invalid_data(format!(
            "Invalid SoftBus frame magic 0x{:08X}.",
            magic
        )));
    }

    let data_length = u32::from_le_bytes(buffer[20..24].try_into().unwrap());
    if data_length > MAX_PAYLOAD_BYTES as u32 {
        return Err(LanError::invalid_data(format!(
            "SoftBus payload length {} exceeds the 4 MiB limit.",
            data_length
        )));
    }

    let total_length = HEADER_SIZE + data_length as usize;
    if buffer.len() < total_length {
        return Ok(None);
    }

    let frame = SoftBusFrame {
        module: i32::from_le_bytes(buffer[4..8].try_into().unwrap()),
        seq: i64::from_le_bytes(buffer[8..16].try_into().unwrap()),
        flag: i32::from_le_bytes(buffer[16..20].try_into().unwrap()),
        payload: buffer[HEADER_SIZE..total_length].to_vec(),
    };
    Ok(Some((frame, total_length)))
}

/// Reads exactly one frame from `stream`. A clean EOF at the start of a header
/// yields `Ok(None)`.
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<Option<SoftBusFrame>, LanError> {
    let mut header = [0u8; HEADER_SIZE];
    let mut header_read = 0usize;
    while header_read < HEADER_SIZE {
        let read = stream
            .read(&mut header[header_read..])
            .await
            .map_err(|e| LanError::io(e.to_string()))?;
        if read == 0 {
            if header_read == 0 {
                return Ok(None);
            }
            return Err(LanError::end_of_stream("Truncated SoftBus frame header."));
        }
        header_read += read;
    }

    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    if magic != MAGIC {
        return Err(LanError::invalid_data(format!(
            "Invalid SoftBus frame magic 0x{:08X}.",
            magic
        )));
    }

    let data_length = u32::from_le_bytes(header[20..24].try_into().unwrap());
    if data_length > MAX_PAYLOAD_BYTES as u32 {
        return Err(LanError::invalid_data(format!(
            "SoftBus payload length {} exceeds the 4 MiB limit.",
            data_length
        )));
    }

    let mut payload = vec![0u8; data_length as usize];
    let mut payload_read = 0usize;
    while payload_read < payload.len() {
        let read = stream
            .read(&mut payload[payload_read..])
            .await
            .map_err(|e| LanError::io(e.to_string()))?;
        if read == 0 {
            return Err(LanError::end_of_stream(
                "Truncated SoftBus frame payload.",
            ));
        }
        payload_read += read;
    }

    Ok(Some(SoftBusFrame {
        module: i32::from_le_bytes(header[4..8].try_into().unwrap()),
        seq: i64::from_le_bytes(header[8..16].try_into().unwrap()),
        flag: i32::from_le_bytes(header[16..20].try_into().unwrap()),
        payload,
    }))
}

/// Encodes and writes exactly one frame to `stream`.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    stream: &mut W,
    module: i32,
    seq: i64,
    flag: i32,
    payload: &[u8],
) -> Result<(), LanError> {
    let frame = encode(module, seq, flag, payload)?;
    stream
        .write_all(&frame)
        .await
        .map_err(|e| LanError::io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let payload = vec![0x01, 0x02, 0x03, 0xFE, 0xFF];
        let encoded = encode(MODULE_DEVICE_INFO, 0x1122334455667788, 0x1234, &payload).unwrap();

        assert_eq!(encoded[0], 0xCE, "magic byte 0");
        assert_eq!(encoded[1], 0xFA, "magic byte 1");
        assert_eq!(encoded[2], 0xBE, "magic byte 2");
        assert_eq!(encoded[3], 0xBA, "magic byte 3");

        assert_eq!(
            i32::from_le_bytes(encoded[4..8].try_into().unwrap()),
            MODULE_DEVICE_INFO,
            "module is little-endian"
        );
        assert_eq!(
            i64::from_le_bytes(encoded[8..16].try_into().unwrap()),
            0x1122334455667788,
            "seq is little-endian"
        );
        assert_eq!(
            i32::from_le_bytes(encoded[16..20].try_into().unwrap()),
            0x1234,
            "flag is little-endian"
        );
        assert_eq!(
            u32::from_le_bytes(encoded[20..24].try_into().unwrap()),
            payload.len() as u32,
            "data length is little-endian"
        );

        let (frame, consumed) = try_decode(&encoded)
            .expect("valid frame")
            .expect("encoded frame should decode");
        assert_eq!(
            HEADER_SIZE + payload.len(),
            consumed,
            "consumed bytes"
        );
        assert_eq!(frame.module, MODULE_DEVICE_INFO, "module");
        assert_eq!(frame.seq, 0x1122334455667788, "seq");
        assert_eq!(frame.flag, 0x1234, "flag");
        assert_eq!(frame.payload, payload, "payload");
    }

    #[test]
    fn encode_json_appends_nul() {
        const JSON: &str = "{\"deviceId\":\"abc\"}";
        let encoded = encode_json(MODULE_TRUST_ENGINE, 9, 0, JSON, true);
        let (frame, _) = try_decode(&encoded)
            .expect("valid frame")
            .expect("JSON frame should decode");
        assert_eq!(
            frame.payload.len(),
            JSON.as_bytes().len() + 1,
            "JSON payload includes NUL"
        );
        assert_eq!(frame.payload[frame.payload.len() - 1], 0x00, "NUL terminator");
        assert_eq!(
            String::from_utf8(frame.payload[..frame.payload.len() - 1].to_vec()).unwrap(),
            JSON,
            "JSON body"
        );
    }

    #[tokio::test]
    async fn read_write_multiple_frames_and_eof() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let first_payload = vec![0x10, 0x20];
        let second_payload = vec![0x30, 0x40, 0x50];

        write_frame_async(&mut writer, MODULE_AUTH_SDK, 42, 1, &first_payload)
            .await
            .unwrap();
        write_frame_async(&mut writer, MODULE_AUTH_CONNECTION, -7, 2, &second_payload)
            .await
            .unwrap();
        drop(writer);

        let first = read_frame_async(&mut reader)
            .await
            .unwrap()
            .expect("first frame");
        assert_eq!(first.module, MODULE_AUTH_SDK, "first module");
        assert_eq!(first.seq, 42, "first seq");
        assert_eq!(first.flag, 1, "first flag");
        assert_eq!(first.payload, first_payload, "first payload");

        let second = read_frame_async(&mut reader)
            .await
            .unwrap()
            .expect("second frame");
        assert_eq!(second.module, MODULE_AUTH_CONNECTION, "second module");
        assert_eq!(second.seq, -7, "second seq");
        assert_eq!(second.flag, 2, "second flag");
        assert_eq!(second.payload, second_payload, "second payload");

        let eof = read_frame_async(&mut reader)
            .await
            .unwrap();
        assert!(eof.is_none(), "EOF returns None");
    }

    fn build_header(data_length: u32) -> Vec<u8> {
        let mut header = vec![0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        header[20..24].copy_from_slice(&data_length.to_le_bytes());
        header
    }

    #[test]
    fn try_decode_invalid_magic_throws() {
        let mut header = build_header(0);
        header[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        let err = try_decode(&header).unwrap_err();
        assert!(matches!(err, LanError::InvalidData(_)), "invalid magic");
        assert_eq!(err.to_string(), "Invalid SoftBus frame magic 0xDEADBEEF.");
    }

    #[test]
    fn try_decode_oversized_data_length_throws() {
        let header = build_header(MAX_PAYLOAD_BYTES as u32 + 1);
        let err = try_decode(&header).unwrap_err();
        assert!(
            matches!(err, LanError::InvalidData(_)),
            "oversized data length"
        );
    }
}
