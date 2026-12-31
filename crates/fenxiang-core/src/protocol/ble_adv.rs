use crate::protocol::{hex_lower, ProtocolError, ProtocolResult};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const BLE_LEGACY_MAX_PAYLOAD: usize = 31;
pub const SUMMARY_BYTES: usize = 6;
pub const MAX_NAME_UTF8_BYTES: usize = BLE_LEGACY_MAX_PAYLOAD - 6; // 25

const FRAME_PASSIVE: u8 = 0x0E;
const FRAME_AUX_NAME: u8 = 0x0F;
const FRAME_AUX_SECURE: u8 = 0x1E;

const AD_TYPE_MANUFACTURER: u8 = 0xFF;
const AD_TYPE_SERVICE_DATA16: u8 = 0x16;

const COMPANY_LO: u8 = 0x7D;
const COMPANY_HI: u8 = 0x02;
const FE35_LO: u8 = 0x35;
const FE35_HI: u8 = 0xFE;

const RECORD_TYPE_SUMMARY: i32 = 0;
const RECORD_TYPE_NAME: i32 = 2;
const RECORD_TYPE_SECURE: i32 = 7;

const PASSIVE_METADATA: [u8; 8] = [0x50, 0xf8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
const ACTIVE_WAKE_METADATA: [u8; 8] = [0x90, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];

/// One advertising instance for the Intel HCI broadcaster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdvInstance {
    /// 1-based instance id (1 = 0x0E adv + 0x0F scan rsp; 2 = 0x1E adv).
    pub instance_id: i32,
    /// Raw advertising AD section bytes (includes the leading AD length byte).
    pub advertising: Vec<u8>,
    /// Raw scan-response AD section bytes (includes the leading AD length byte).
    pub scan_response: Vec<u8>,
}

/// The two-instance advertisement configuration handed to the HCI broadcaster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdvertisementConfig {
    pub instances: Vec<BleAdvInstance>,
    pub summary6: Vec<u8>,
    pub device_name: String,
    pub active_wake: bool,
    pub public_key_sha256_hex: String,
}

/// Passive 0x0E discovery frame.
pub fn build_passive_adv_frame(summary6: &[u8]) -> ProtocolResult<Vec<u8>> {
    build_adv_frame(&PASSIVE_METADATA, summary6)
}

/// Active wake 0x0E frame (D-018).
pub fn build_active_wake_adv_frame(summary6: &[u8]) -> ProtocolResult<Vec<u8>> {
    build_adv_frame(&ACTIVE_WAKE_METADATA, summary6)
}

fn build_adv_frame(metadata: &[u8], summary6: &[u8]) -> ProtocolResult<Vec<u8>> {
    if metadata.len() != 8 {
        return Err(ProtocolError::argument(
            "0x0E metadata must be 8 bytes",
            "metadata",
        ));
    }
    if summary6.len() != SUMMARY_BYTES {
        return Err(ProtocolError::argument(
            format!("summary must be {} bytes", SUMMARY_BYTES),
            "summary6",
        ));
    }

    let mut frame = vec![0u8; 1 + 8 + 1 + SUMMARY_BYTES];
    frame[0] = FRAME_PASSIVE;
    frame[1..9].copy_from_slice(metadata);
    frame[9] = ((RECORD_TYPE_SUMMARY << 5) | SUMMARY_BYTES as i32) as u8;
    frame[10..16].copy_from_slice(summary6);
    Ok(frame)
}

/// 0x0F device-name scan-response frame (FE35 Service Data).
pub fn build_name_scan_response_frame(device_name: &str) -> ProtocolResult<Vec<u8>> {
    let name_bytes = encode_name(Some(device_name));
    encode_aux_frame(FRAME_AUX_NAME, RECORD_TYPE_NAME, &name_bytes)
}

/// 0x1E public-key fingerprint frame (FE35 Service Data).
pub fn build_secure_frame(public_spki: &[u8]) -> ProtocolResult<Vec<u8>> {
    if public_spki.len() < 16 {
        return Err(ProtocolError::argument(
            "public key must contain at least the 16-byte HMAC key",
            "publicSpki",
        ));
    }

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&public_spki[..16])
        .map_err(|e| ProtocolError::crypto(e.to_string()))?;
    mac.update(public_spki);
    let digest = mac.finalize().into_bytes();
    encode_aux_frame(FRAME_AUX_SECURE, RECORD_TYPE_SECURE, &digest[..20])
}

fn encode_aux_frame(marker: u8, kind: i32, data: &[u8]) -> ProtocolResult<Vec<u8>> {
    if data.len() > 31 {
        return Err(ProtocolError::argument(
            "record data must fit a five-bit byte length",
            "data",
        ));
    }

    let mut frame = vec![0u8; 2 + data.len()];
    frame[0] = marker;
    frame[1] = ((kind << 5) | data.len() as i32) as u8;
    frame[2..].copy_from_slice(data);
    Ok(frame)
}

pub fn build_passive_adv_raw_section(summary6: &[u8]) -> ProtocolResult<Vec<u8>> {
    let frame = build_passive_adv_frame(summary6)?;
    build_raw_section(AD_TYPE_MANUFACTURER, &manufacturer_payload(&frame))
}

pub fn build_active_wake_adv_raw_section(summary6: &[u8]) -> ProtocolResult<Vec<u8>> {
    let frame = build_active_wake_adv_frame(summary6)?;
    build_raw_section(AD_TYPE_MANUFACTURER, &manufacturer_payload(&frame))
}

pub fn build_name_raw_section(device_name: &str) -> ProtocolResult<Vec<u8>> {
    let frame = build_name_scan_response_frame(device_name)?;
    build_raw_section(AD_TYPE_SERVICE_DATA16, &service_data_payload(&frame))
}

pub fn build_secure_raw_section(public_spki: &[u8]) -> ProtocolResult<Vec<u8>> {
    let frame = build_secure_frame(public_spki)?;
    build_raw_section(AD_TYPE_SERVICE_DATA16, &service_data_payload(&frame))
}

fn manufacturer_payload(adv_frame: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; 2 + adv_frame.len()];
    payload[0] = COMPANY_LO;
    payload[1] = COMPANY_HI;
    payload[2..].copy_from_slice(adv_frame);
    payload
}

fn service_data_payload(inner_frame: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; 2 + inner_frame.len()];
    payload[0] = FE35_LO;
    payload[1] = FE35_HI;
    payload[2..].copy_from_slice(inner_frame);
    payload
}

fn build_raw_section(ad_type: u8, payload: &[u8]) -> ProtocolResult<Vec<u8>> {
    if payload.len() + 2 > BLE_LEGACY_MAX_PAYLOAD {
        return Err(ProtocolError::argument(
            format!(
                "advertising section exceeds the {}-byte BLE limit",
                BLE_LEGACY_MAX_PAYLOAD
            ),
            "payload",
        ));
    }

    let mut raw = vec![0u8; payload.len() + 2];
    raw[0] = (payload.len() + 1) as u8;
    raw[1] = ad_type;
    raw[2..].copy_from_slice(payload);
    Ok(raw)
}

/// Builds the dual-instance configuration for the Intel HCI broadcaster.
pub fn build_config(
    summary6: &[u8],
    device_name: &str,
    public_spki: &[u8],
    active_wake: bool,
) -> ProtocolResult<BleAdvertisementConfig> {
    let adv_raw = if active_wake {
        build_active_wake_adv_raw_section(summary6)?
    } else {
        build_passive_adv_raw_section(summary6)?
    };
    let name_raw = build_name_raw_section(device_name)?;
    let secure_raw = build_secure_raw_section(public_spki)?;

    let instances = vec![
        BleAdvInstance {
            instance_id: 1,
            advertising: adv_raw,
            scan_response: name_raw,
        },
        BleAdvInstance {
            instance_id: 2,
            advertising: secure_raw,
            scan_response: vec![0u8; 10],
        },
    ];

    let sha = Sha256::digest(public_spki);
    Ok(BleAdvertisementConfig {
        instances,
        summary6: summary6.to_vec(),
        device_name: device_name.to_string(),
        active_wake,
        public_key_sha256_hex: hex_lower(&sha),
    })
}

/// Parses raw AD sections into manufacturer and 16-bit service data payloads.
pub fn parse_ad_sections<'a, I>(sections: I) -> (u16, Vec<u8>, Vec<Vec<u8>>)
where
    I: IntoIterator<Item = Option<&'a [u8]>>,
{
    let mut company_id: u16 = 0;
    let mut manufacturer_payload: Vec<u8> = Vec::new();
    let mut manufacturer_found = false;
    let mut service_data16_payloads: Vec<Vec<u8>> = Vec::new();

    for section in sections.into_iter().flatten() {
        let mut cursor = 0usize;
        while cursor < section.len() {
            let length = section[cursor] as usize;
            if length == 0 {
                break;
            }

            let payload_start = cursor + 2;
            let payload_length = length - 1;
            if payload_start + payload_length > section.len() {
                break;
            }

            let ad_type = section[cursor + 1];
            if ad_type == AD_TYPE_MANUFACTURER && payload_length >= 2 && !manufacturer_found {
                company_id = (section[payload_start] as u16)
                    | ((section[payload_start + 1] as u16) << 8);
                manufacturer_payload =
                    section[payload_start + 2..payload_start + payload_length].to_vec();
                manufacturer_found = true;
            } else if ad_type == AD_TYPE_SERVICE_DATA16 && payload_length >= 2 {
                service_data16_payloads
                    .push(section[payload_start..payload_start + payload_length].to_vec());
            }

            cursor += length + 1;
        }
    }

    (company_id, manufacturer_payload, service_data16_payloads)
}

fn encode_name(device_name: Option<&str>) -> Vec<u8> {
    let source = device_name.unwrap_or("");

    let filtered: String = source.chars().filter(|&ch| !ch.is_control()).collect();
    let mut text = filtered.trim().to_string();
    if text.is_empty() {
        text = "Fenxiang".to_string();
    }

    let mut truncated = String::new();
    let mut used_bytes = 0usize;
    for rune in text.chars() {
        let rune_bytes = rune.len_utf8();
        if used_bytes + rune_bytes > MAX_NAME_UTF8_BYTES {
            break;
        }
        truncated.push(rune);
        used_bytes += rune_bytes;
    }

    let mut result = truncated;
    if result.is_empty() {
        result = "H".to_string();
    }
    result.into_bytes()
}
