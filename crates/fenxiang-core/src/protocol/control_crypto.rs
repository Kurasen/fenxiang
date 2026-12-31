use crate::auth::{AuthKeyBundle, AuthKeyLoader};
use crate::protocol::ccmp::{
    decode_control_frame, decode_frame, encode_control_frame, encode_frame, CcmpControlFrame,
    CcmpFrame, FrameDecoder,
};
use crate::protocol::{hex_upper, ProtocolError, ProtocolResult};
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const VERSION_OFFER: [u8; 5] = [1, 2, 3, 4, 5];

fn map_auth_error(err: crate::auth::AuthError) -> ProtocolError {
    ProtocolError::Argument(err.to_string())
}

/// AES-CFB128 with 128-bit full-block feedback, matching `control.aes_cfb128`.
pub fn aes_cfb128(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    decrypt: bool,
) -> ProtocolResult<Vec<u8>> {
    if key.len() != 16 && key.len() != 32 {
        return Err(ProtocolError::argument(
            "AES-CFB128 requires a 16- or 32-byte key",
            "key",
        ));
    }
    if iv.len() != 16 {
        return Err(ProtocolError::argument(
            "AES-CFB128 requires a 16-byte IV",
            "iv",
        ));
    }
    if data.len() >= 1024 {
        return Err(ProtocolError::argument(
            "Control payload exceeds the local 1023-byte limit",
            "data",
        ));
    }

    enum Cipher {
        A128(Aes128),
        A256(Aes256),
    }
    let cipher = if key.len() == 16 {
        Cipher::A128(Aes128::new(GenericArray::from_slice(key)))
    } else {
        Cipher::A256(Aes256::new(GenericArray::from_slice(key)))
    };

    let mut feedback = iv.to_vec();
    let mut result = vec![0u8; data.len()];
    let mut offset = 0usize;
    while offset < data.len() {
        let count = std::cmp::min(16, data.len() - offset);
        let mut mask = GenericArray::clone_from_slice(&feedback[..16]);
        match &cipher {
            Cipher::A128(c) => c.encrypt_block(&mut mask),
            Cipher::A256(c) => c.encrypt_block(&mut mask),
        }
        for i in 0..count {
            result[offset + i] = data[offset + i] ^ mask[i];
        }

        feedback.clear();
        feedback.resize(16, 0);
        if decrypt {
            feedback[..count].copy_from_slice(&data[offset..offset + count]);
        } else {
            feedback[..count].copy_from_slice(&result[offset..offset + count]);
        }
        offset += 16;
    }

    Ok(result)
}

/// Decodes the inner TLV records of a control payload.
pub fn decode_records(payload: &[u8]) -> ProtocolResult<Vec<CcmpFrame>> {
    let mut decoder = FrameDecoder::new(1023, 64)?;
    let result = decoder.feed(payload)?;
    decoder.finish()?;
    Ok(result)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> ProtocolResult<Vec<u8>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|e| ProtocolError::crypto(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Decodes plaintext, mode-1, or negotiated mode-2 control payload.
pub fn decrypt_control_payload(
    packet: &CcmpControlFrame,
    keys: &AuthKeyBundle,
    context32: Option<&[u8]>,
) -> ProtocolResult<Vec<u8>> {
    if packet.metadata.kind == 0 && packet.metadata.body.is_empty() {
        return Ok(packet.payload.clone());
    }

    if packet.metadata.kind == 2 {
        let context = match context32 {
            Some(c) if c.len() == 32 => c,
            _ => {
                return Err(ProtocolError::unsupported(
                    "Mode 2 requires a negotiated 32-byte context",
                ))
            }
        };

        let metadata = decode_records(&packet.metadata.body).map_err(|e| {
            ProtocolError::unsupported(format!("Malformed mode-2 sender metadata: {}", e))
        })?;

        if metadata.len() != 1 || metadata[0].kind != 1 || metadata[0].body.len() != 16 {
            return Err(ProtocolError::unsupported(
                "Mode 2 requires one inner type-1 16-byte seed",
            ));
        }

        let seed16 = &metadata[0].body;
        let key = hmac_sha256(&seed16[..8], context)?;
        return aes_cfb128(&packet.payload, &key, seed16, true);
    }

    if packet.metadata.kind != 1 {
        return Err(ProtocolError::unsupported(
            "Only plaintext and verified AES modes 1 and 2 are supported",
        ));
    }

    let records = decode_records(&packet.metadata.body).map_err(|e| {
        ProtocolError::unsupported(format!("Malformed mode-1 sender metadata: {}", e))
    })?;

    if records.len() != 1 || records[0].kind != 1 || records[0].body.len() != 8 {
        return Err(ProtocolError::unsupported(
            "Unsupported mode-1 sender metadata",
        ));
    }

    let (mode_key, mode_iv) =
        AuthKeyLoader::derive_stream(keys, &records[0].body).map_err(map_auth_error)?;
    aes_cfb128(&packet.payload, &mode_key, &mode_iv, true)
}

/// Encodes mode-1: Auth3 plus an 8-byte sender key.
pub fn encode_mode_one_control(
    plain: &[u8],
    keys: &AuthKeyBundle,
    sender8: &[u8],
    header_value: i32,
) -> ProtocolResult<Vec<u8>> {
    if sender8.len() != 8 {
        return Err(ProtocolError::argument(
            "Mode-1 sender must contain eight bytes",
            "sender8",
        ));
    }

    let (key, iv) = AuthKeyLoader::derive_stream(keys, sender8).map_err(map_auth_error)?;
    let encrypted = aes_cfb128(plain, &key, &iv, false)?;
    let metadata = CcmpFrame::new(1, encode_frame(&CcmpFrame::new(1, sender8))?);
    encode_control_frame(&CcmpControlFrame::new(
        header_value,
        metadata,
        encrypted,
    ))
}

/// Encodes mode-2: 32-byte context plus a fresh 16-byte seed.
pub fn encode_mode_two_control(
    plain: &[u8],
    context32: &[u8],
    seed16: &[u8],
    header_value: i32,
) -> ProtocolResult<Vec<u8>> {
    if context32.len() != 32 || seed16.len() != 16 {
        return Err(ProtocolError::argument_plain(
            "Mode 2 requires a 32-byte context and a 16-byte seed",
        ));
    }
    if plain.is_empty() {
        return Err(ProtocolError::argument(
            "Native Mode2 encrypt helper rejects empty plaintext",
            "plain",
        ));
    }

    let key = hmac_sha256(&seed16[..8], context32)?;
    let ciphertext = aes_cfb128(plain, &key, seed16, false)?;
    let metadata = CcmpFrame::new(2, encode_frame(&CcmpFrame::new(1, seed16))?);
    encode_control_frame(&CcmpControlFrame::new(header_value, metadata, ciphertext))
}

/// Builds the captured initial 1/3/5 query reply.
pub fn build_initial_response(
    request: &CcmpControlFrame,
    local_summary6: &[u8],
    keys: &AuthKeyBundle,
    sender8: &[u8],
) -> ProtocolResult<Vec<u8>> {
    if request.header != 0
        || request.metadata.kind != 0
        || !request.metadata.body.is_empty()
    {
        return Err(ProtocolError::unsupported(
            "Initial request must use verified plaintext metadata",
        ));
    }
    if local_summary6.len() != 6 {
        return Err(ProtocolError::argument(
            "Summary must contain six bytes",
            "localSummary6",
        ));
    }
    if sender8.len() != 8 {
        return Err(ProtocolError::argument(
            "Sender must contain eight bytes",
            "sender8",
        ));
    }

    let incoming = decode_records(&request.payload)?;
    let mut required: Vec<i32> = incoming
        .iter()
        .filter(|r| matches!(r.kind, 1 | 3 | 5))
        .map(|r| r.kind)
        .collect();
    required.sort();
    if required != [1, 3, 5] {
        return Err(ProtocolError::unsupported(
            "Initial query is missing required 1/3/5 records",
        ));
    }

    let mut reply = Vec::new();
    for item in &incoming {
        if matches!(item.kind, 1 | 5) && item.body.len() != 1 {
            return Err(ProtocolError::unsupported("Unexpected scalar query length"));
        }
        if item.kind == 1 {
            reply.push(CcmpFrame::new(2, vec![0x04]));
        } else if item.kind == 3 {
            if item.body.is_empty() || item.body.len() > 64 {
                return Err(ProtocolError::unsupported(
                    "Unexpected peer-summary query length",
                ));
            }
            let summary_hex = hex_upper(local_summary6);
            reply.push(CcmpFrame::new(4, summary_hex.into_bytes()));
        } else if item.kind == 5 {
            reply.push(CcmpFrame::new(6, vec![0x00]));
        }
    }

    let plain = join_frames(&reply)?;
    encode_mode_one_control(&plain, keys, sender8, 0)
}

/// Builds the captured type-12 version reply, selecting version 4.
pub fn build_supported_version_response(
    request: &CcmpControlFrame,
    keys: &AuthKeyBundle,
    sender8: &[u8],
) -> ProtocolResult<Vec<u8>> {
    if request.header != 0
        || request.metadata.kind != 0
        || !request.metadata.body.is_empty()
    {
        return Err(ProtocolError::unsupported(
            "Version offer must use the captured plaintext envelope",
        ));
    }
    let records = decode_records(&request.payload)?;
    let offer = records.iter().find(|r| r.kind == 11);
    let has_v4 = offer
        .map(|o| o.body.contains(&0x04))
        .unwrap_or(false);
    if !has_v4 {
        return Err(ProtocolError::unsupported(
            "Version offer must include supported protocol version 4",
        ));
    }

    let plain = encode_frame(&CcmpFrame::new(12, vec![0x04]))?;
    encode_mode_one_control(&plain, keys, sender8, 0)
}

/// Concatenates complete encoded frames.
pub fn join_frames(frames: &[CcmpFrame]) -> ProtocolResult<Vec<u8>> {
    let mut out = Vec::new();
    for frame in frames {
        out.extend_from_slice(&encode_frame(frame)?);
    }
    Ok(out)
}

// Keep constants/functions referenced for API parity.
pub fn decode_frame_compat(data: &[u8]) -> ProtocolResult<CcmpFrame> {
    decode_frame(data)
}

pub fn decode_control_frame_compat(data: &[u8]) -> ProtocolResult<CcmpControlFrame> {
    decode_control_frame(data)
}

pub fn version_offer() -> [u8; 5] {
    VERSION_OFFER
}
