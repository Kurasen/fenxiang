//! Port of Fenxiang.Core.Lan.CoapDiscoveryCodec.cs.
//!
//! SPDX-License-Identifier: MIT
//! Clean-room implementation, BCL only.

use crate::lan::LanError;
use crate::protocol::hex_upper;
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use std::net::IpAddr;
use std::time::SystemTime;

/// Default CoAP discovery port.
pub const DEFAULT_PORT: i32 = 5684;

/// Device type value reported by a PC.
pub const DEVICE_TYPE_PC: i32 = 12;

/// Capability bit indicating that sharing is supported.
pub const SHARE_CAPABILITY_BIT: i64 = 256;

/// Capability bitmap advertised by this client by default.
pub const DEFAULT_LOCAL_CAPABILITY_BITS: i64 = 455;

const COAP_HEADER: u8 = 0x50; // Version 1, NON, token length 0.
const CONFIRMABLE_HEADER: u8 = 0x42; // Version 1, CON, token length 2.
const COAP_POST: u8 = 0x02;
const PAYLOAD_MARKER: u8 = 0xFF;
const URI_HOST_OPTION_NUMBER: i32 = 3;
const URI_PATH_OPTION_NUMBER: i32 = 11;
const CONTENT_FORMAT_OPTION_NUMBER: i32 = 12;
const CONTENT_FORMAT_APPLICATION_JSON: i32 = 50;
const DISCOVER_URI_PATH: &str = "device_discover";

/// A peer discovered through the LAN CoAP discovery exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub wlan_ip: String,
    pub port: i32,
    pub device_type: i32,
    pub capability_bits: i64,
    pub last_seen_utc: SystemTime,
}

/// Optional parameters for [`build_discover_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverOptions {
    pub capability_bits: i64,
    pub device_type: i32,
    pub listen_port: i32,
    pub seq_no: i32,
    pub announce_mode: bool,
}

impl Default for DiscoverOptions {
    fn default() -> Self {
        Self {
            capability_bits: DEFAULT_LOCAL_CAPABILITY_BITS,
            device_type: DEVICE_TYPE_PC,
            listen_port: DEFAULT_PORT,
            seq_no: 1,
            announce_mode: true,
        }
    }
}

/// Result of decoding a CoAP discovery datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDiscover {
    pub peer: LanDiscoveredPeer,
    pub is_confirmable: bool,
    pub message_id: u16,
}

/// Builds a CoAP NON POST /device_discover request carrying the JSON
/// discovery body.
pub fn build_discover_packet(
    device_id: &str,
    device_name: &str,
    local_wlan_ip: &str,
    message_id: u16,
    options: &DiscoverOptions,
) -> Result<Vec<u8>, LanError> {
    if options.listen_port < 1 || options.listen_port > u16::MAX as i32 {
        return Err(LanError::argument_out_of_range(
            "The listen port must be between 1 and 65535.",
            "listenPort",
            options.listen_port,
        ));
    }

    let (device_id_json, udid) = normalize_device_id(device_id);
    let summary_hex = compute_summary_hex(&udid);

    let payload = build_json_payload(
        &device_id_json,
        device_name,
        local_wlan_ip,
        options.capability_bits,
        options.device_type,
        options.listen_port,
        options.seq_no,
        options.announce_mode,
        &summary_hex,
    );

    let mut datagram = Vec::with_capacity(64 + payload.len());
    datagram.push(if options.announce_mode {
        COAP_HEADER
    } else {
        CONFIRMABLE_HEADER
    });
    datagram.push(COAP_POST);
    datagram.push((message_id >> 8) as u8);
    datagram.push((message_id & 0xFF) as u8);

    if !options.announce_mode {
        // Confirmable response: fixed two-byte token.
        datagram.push(0x11);
        datagram.push(0x22);
    }

    if options.announce_mode {
        // Option 3 (Uri-Host) from option number 0, then Uri-Path (delta 8).
        write_option(
            &mut datagram,
            URI_HOST_OPTION_NUMBER,
            local_wlan_ip.as_bytes(),
        );
        write_option(
            &mut datagram,
            URI_PATH_OPTION_NUMBER - URI_HOST_OPTION_NUMBER,
            DISCOVER_URI_PATH.as_bytes(),
        );
    } else {
        // Option 11 (Uri-Path) from option number 0.
        write_option(
            &mut datagram,
            URI_PATH_OPTION_NUMBER,
            DISCOVER_URI_PATH.as_bytes(),
        );
    }

    // Option 12 (Content-Format) follows option 11; value 50 = application/json.
    write_option(
        &mut datagram,
        CONTENT_FORMAT_OPTION_NUMBER - URI_PATH_OPTION_NUMBER,
        &[0x00, CONTENT_FORMAT_APPLICATION_JSON as u8],
    );

    datagram.push(PAYLOAD_MARKER);
    datagram.extend_from_slice(&payload);
    Ok(datagram)
}

/// Builds the empty CoAP ACK for a confirmable message.
pub fn build_ack_packet(message_id: u16) -> Vec<u8> {
    vec![
        0x60,
        0x00,
        (message_id >> 8) as u8,
        (message_id & 0xFF) as u8,
    ]
}

/// Tries to decode a CoAP discovery datagram. Malformed or unexpected input
/// yields `None` instead of an error.
pub fn try_parse_discover_packet(
    datagram: &[u8],
    remote_ip: Option<IpAddr>,
) -> Option<ParsedDiscover> {
    if datagram.len() < 4 {
        return None;
    }

    let first_byte = datagram[0];
    if (first_byte >> 6) != 1 {
        // Only CoAP version 1 is understood.
        return None;
    }

    let is_confirmable = ((first_byte >> 4) & 0x03) == 0;
    let message_id = ((datagram[2] as u16) << 8) | datagram[3] as u16;

    let token_length = (first_byte & 0x0F) as usize;
    if token_length > 8 {
        // Token lengths 9-15 are reserved by RFC 7252.
        return None;
    }

    let mut offset = 4 + token_length;
    if offset > datagram.len() {
        return None;
    }

    let mut payload: &[u8] = &[];
    let mut payload_marker_found = false;
    let mut option_number: i32 = 0;

    while offset < datagram.len() {
        let option_header = datagram[offset];
        offset += 1;
        if option_header == PAYLOAD_MARKER {
            payload = &datagram[offset..];
            payload_marker_found = true;
            break;
        }

        let (delta, next) = read_option_field(datagram, offset, option_header >> 4)?;
        offset = next;
        let (length, next) = read_option_field(datagram, offset, option_header & 0x0F)?;
        offset = next;

        option_number += delta;
        if option_number > u16::MAX as i32 {
            return None;
        }

        if length as usize > datagram.len() - offset {
            return None;
        }

        offset += length as usize;
    }

    if !payload_marker_found || payload.is_empty() {
        return None;
    }

    payload = trim_payload(payload);
    if payload.is_empty() {
        return None;
    }

    let root: Value = serde_json::from_slice(payload).ok()?;
    let root = root.as_object()?;

    let device_id = get_string(root, &["deviceId"])?;
    if device_id.trim().is_empty() {
        return None;
    }

    let device_name = get_string(root, &["devicename", "deviceName"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let wlan_ip = get_string(root, &["wlanIp", "wlanip"]);
    let effective_wlan_ip = match wlan_ip {
        Some(ip) if !ip.trim().is_empty() => ip.trim().to_string(),
        _ => remote_ip.map(|ip| ip.to_string()).unwrap_or_default(),
    };

    let raw_device_type = get_int64(root, &["type"]);
    let device_type = if raw_device_type >= i32::MIN as i64 && raw_device_type <= i32::MAX as i64 {
        raw_device_type as i32
    } else {
        0
    };

    let mut port = DEFAULT_PORT;
    let mut service_data_port = None;
    if let Some(service_data) = try_get_property(root, &["serviceData"])
        .and_then(|v| v.as_str())
    {
        if let Some(parsed) = try_parse_service_data_port(service_data) {
            service_data_port = Some(parsed);
        }
    }
    if let Some(parsed) = service_data_port {
        port = parsed;
    } else {
        let port_value = get_int64(root, &["port"]);
        if port_value > 0 && port_value <= u16::MAX as i64 {
            port = port_value as i32;
        }
    }

    let capability_bits = get_capability_bits(root);

    // The C# implementation catches every exception; all failure paths above
    // already return None, so no additional catch is required here.
    Some(ParsedDiscover {
        peer: LanDiscoveredPeer {
            device_id: device_id.trim().to_string(),
            device_name,
            wlan_ip: effective_wlan_ip,
            port,
            device_type,
            capability_bits,
            last_seen_utc: SystemTime::now(),
        },
        is_confirmable,
        message_id,
    })
}

fn build_json_payload(
    device_id: &str,
    device_name: &str,
    local_wlan_ip: &str,
    capability_bits: i64,
    device_type: i32,
    listen_port: i32,
    seq_no: i32,
    announce_mode: bool,
    summary_hex: &str,
) -> Vec<u8> {
    let device_id_quoted = json_quote(device_id);
    let device_name_quoted = json_quote(device_name);
    let service_data_quoted = json_quote(&format!("port:{},", listen_port));
    let extend_quoted = json_quote(&format!(
        "summary:{},nbVer:9,OH:1,icon:1,abl:31,rssi:-58",
        summary_hex
    ));
    let wlan_ip_quoted = json_quote(local_wlan_ip);
    let coap_uri_quoted = json_quote(&format!("coap://{}/device_discover", local_wlan_ip));
    let mode = if announce_mode { 1 } else { 10 };
    format!(
        "{{\"deviceId\":{},\"devicename\":{},\"type\":{},\"hicomversion\":\"\",\"mode\":{},\"deviceHash\":\"\",\"serviceData\":{},\"extendServiceData\":{},\"wlanIp\":{},\"capabilityBitmap\":[{}],\"bType\":5,\"seqNo\":{},\"coapUri\":{}}}",
        device_id_quoted,
        device_name_quoted,
        device_type,
        mode,
        service_data_quoted,
        extend_quoted,
        wlan_ip_quoted,
        capability_bits,
        seq_no,
        coap_uri_quoted
    )
    .into_bytes()
}

fn json_quote(value: &str) -> String {
    serde_json::to_string(value).expect("JSON string serialization cannot fail")
}

/// NStackX expects the `deviceId` JSON value to be a serialized UDID object.
/// Plain ids are wrapped as `{"UDID":"..."}`; ids that already start with `{`
/// are treated as pre-serialized and used unchanged.
fn normalize_device_id(device_id: &str) -> (String, String) {
    if device_id.starts_with('{') {
        return (device_id.to_string(), extract_udid(device_id));
    }

    (
        format!("{{\"UDID\":\"{}\"}}", dotnet_default_json_escape(device_id)),
        device_id.to_string(),
    )
}

fn extract_udid(device_id_json: &str) -> String {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(device_id_json) {
        if let Some(Value::String(s)) = map.get("UDID") {
            return s.clone();
        }
        for (key, value) in &map {
            if key.eq_ignore_ascii_case("UDID") {
                if let Value::String(s) = value {
                    return s.clone();
                }
            }
        }
    }
    device_id_json.to_string()
}

/// Matches System.Text.Json's default (non-relaxed) JavaScriptEncoder used by
/// `JsonSerializer.Serialize(new { UDID = deviceId })` in the C# source.
fn dotnet_default_json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            '<' | '>' | '&' | '\'' | '+' => {
                out.push_str(&format!("\\u{:04X}", ch as u32));
            }
            c if (c as u32) <= 0x7F => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04X}", unit));
                }
            }
        }
    }
    out
}

fn compute_summary_hex(udid: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(udid.as_bytes());
    let digest = hasher.finalize();
    hex_upper(&digest)
}

/// Extracts the `port:<number>` entry from an NStackX `serviceData` value such
/// as `"port:36011,"`.
fn try_parse_service_data_port(service_data: &str) -> Option<i32> {
    if service_data.is_empty() {
        return None;
    }

    const MARKER: &str = "port:";
    let lower = service_data.to_ascii_lowercase();
    let marker_index = lower.find(MARKER)?;
    let start = marker_index + MARKER.len();
    let bytes = service_data.as_bytes();
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }

    if end == start {
        return None;
    }

    // The number must terminate at a separator or the end of the value.
    if end < bytes.len() {
        let terminator = bytes[end] as char;
        if terminator != ',' && terminator != ';' && terminator != ' ' {
            return None;
        }
    }

    let parsed: i32 = service_data[start..end].parse().ok()?;
    if !(1..=u16::MAX as i32).contains(&parsed) {
        return None;
    }
    Some(parsed)
}

fn write_option(datagram: &mut Vec<u8>, delta: i32, value: &[u8]) {
    let length = value.len() as i32;

    let (delta_nibble, delta_extension, delta_extension_bytes) = if delta < 13 {
        (delta, 0, 0)
    } else if delta < 269 {
        (13, delta - 13, 1)
    } else {
        (14, delta - 269, 2)
    };

    let (length_nibble, length_extension, length_extension_bytes) = if length < 13 {
        (length, 0, 0)
    } else if length < 269 {
        (13, length - 13, 1)
    } else {
        (14, length - 269, 2)
    };

    datagram.push(((delta_nibble << 4) | length_nibble) as u8);

    if delta_extension_bytes == 1 {
        datagram.push(delta_extension as u8);
    } else if delta_extension_bytes == 2 {
        datagram.push((delta_extension >> 8) as u8);
        datagram.push(delta_extension as u8);
    }

    if length_extension_bytes == 1 {
        datagram.push(length_extension as u8);
    } else if length_extension_bytes == 2 {
        datagram.push((length_extension >> 8) as u8);
        datagram.push(length_extension as u8);
    }

    datagram.extend_from_slice(value);
}

fn read_option_field(datagram: &[u8], offset: usize, nibble: u8) -> Option<(i32, usize)> {
    match nibble {
        13 => {
            if offset >= datagram.len() {
                return None;
            }
            Some((datagram[offset] as i32 + 13, offset + 1))
        }
        14 => {
            if offset + 1 >= datagram.len() {
                return None;
            }
            let value = (((datagram[offset] as i32) << 8) | datagram[offset + 1] as i32) + 269;
            Some((value, offset + 2))
        }
        15 => None,
        _ => Some((nibble as i32, offset)),
    }
}

fn trim_payload(mut payload: &[u8]) -> &[u8] {
    while let Some(&last) = payload.last() {
        if last != 0 && last != b' ' && last != b'\r' && last != b'\n' && last != b'\t' {
            break;
        }
        payload = &payload[..payload.len() - 1];
    }
    payload
}

fn get_capability_bits(root: &Map<String, Value>) -> i64 {
    let Some(element) = try_get_property(root, &["capabilityBitmap", "capabilityBitMap"]) else {
        return 0;
    };

    if let Value::Array(items) = element {
        for item in items {
            let value = to_int64(item);
            if value != 0 {
                return value;
            }
        }
        return 0;
    }

    to_int64(element)
}

fn get_string(root: &Map<String, Value>, names: &[&str]) -> Option<String> {
    let element = try_get_property(root, names)?;
    match element {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn get_int64(root: &Map<String, Value>, names: &[&str]) -> i64 {
    match try_get_property(root, names) {
        Some(element) => to_int64(element),
        None => 0,
    }
}

fn to_int64(element: &Value) -> i64 {
    match element {
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                return v;
            }
            if let Some(v) = n.as_u64() {
                if v <= i64::MAX as u64 {
                    return v as i64;
                }
            }
            0
        }
        Value::String(s) => parse_int64_invariant(s).unwrap_or(0),
        _ => 0,
    }
}

fn parse_int64_invariant(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let start = if bytes[0] == b'+' || bytes[0] == b'-' {
        1
    } else {
        0
    };
    if start >= bytes.len() || !bytes[start..].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

fn try_get_property<'a>(root: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for name in names {
        if let Some(value) = root.get(*name) {
            return Some(value);
        }
    }

    // Fall back to a case-insensitive scan to tolerate vendor casing.
    for (key, value) in root {
        for name in names {
            if key.eq_ignore_ascii_case(name) {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    fn extract_payload_json(packet: &[u8]) -> &[u8] {
        let needle = b"{\"deviceId\"";
        let index = packet
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("payload JSON present");
        &packet[index..]
    }

    fn build_raw_coap_packet(json: &str) -> Vec<u8> {
        let payload = json.as_bytes();
        let mut datagram = vec![0u8; 5 + payload.len()];
        datagram[0] = 0x50;
        datagram[1] = 0x02;
        datagram[2] = 0x00;
        datagram[3] = 0x01;
        datagram[4] = 0xFF;
        datagram[5..].copy_from_slice(payload);
        datagram
    }

    fn parse_json(packet: &[u8]) -> Value {
        serde_json::from_slice(extract_payload_json(packet)).expect("valid JSON payload")
    }

    #[test]
    fn discover_packet_header_options_and_payload_are_rfc7252() {
        let packet = build_discover_packet(
            "header-device",
            "name",
            "10.1.2.3",
            0x0102,
            &DiscoverOptions::default(),
        )
        .unwrap();

        assert_eq!(packet[0], 0x50, "CoAP version 1, NON, TKL 0");
        assert_eq!(packet[1], 0x02, "POST code");
        assert_eq!(packet[2], 0x01, "message id high byte");
        assert_eq!(packet[3], 0x02, "message id low byte");

        assert_eq!(packet[4], 0x38, "Uri-Host option header (delta 3, length 8)");
        assert_eq!(&packet[5..13], b"10.1.2.3", "Uri-Host value");

        assert_eq!(
            packet[13], 0x8D,
            "Uri-Path option header (delta 8, length 15 extended)"
        );
        assert_eq!(packet[14], 0x02, "Uri-Path extended length (15 - 13)");
        assert_eq!(&packet[15..30], b"device_discover", "Uri-Path value");

        assert_eq!(
            packet[30], 0x12,
            "Content-Format option header (delta 1, length 2)"
        );
        assert_eq!(packet[31], 0x00, "Content-Format high byte");
        assert_eq!(packet[32], 0x32, "Content-Format low byte (50 = application/json)");
        assert_eq!(packet[33], 0xFF, "payload marker");

        let json = String::from_utf8(packet[34..].to_vec()).unwrap();
        assert!(json.contains("\"mode\":1"), "announce mode is 1");
        assert!(
            json.contains("\"capabilityBitmap\":[455]"),
            "JSON capability array"
        );
        assert!(
            json.contains("\"hicomversion\":\"\""),
            "empty hicomversion"
        );

        let parsed = try_parse_discover_packet(&packet, None)
            .expect("announce packet should parse");
        assert_eq!(parsed.is_confirmable, false, "NON announce is not confirmable");
        assert_eq!(parsed.message_id, 0x0102, "parsed message id");
    }

    #[test]
    fn discover_packet_contains_nstackx_fields() {
        let packet = build_discover_packet(
            "nstackx-device",
            "名称",
            "10.1.2.3",
            0x0102,
            &DiscoverOptions::default(),
        )
        .unwrap();

        let root = parse_json(&packet);
        let root = root.as_object().unwrap();

        assert_eq!(
            root.get("deviceId").and_then(|v| v.as_str()),
            Some("{\"UDID\":\"nstackx-device\"}"),
            "plain device id is wrapped as a UDID object"
        );
        assert_eq!(
            root.get("deviceHash").and_then(|v| v.as_str()),
            Some(""),
            "deviceHash is empty"
        );
        assert_eq!(
            root.get("hicomversion").and_then(|v| v.as_str()),
            Some(""),
            "hicomversion is empty"
        );
        assert_eq!(
            root.get("mode").and_then(|v| v.as_i64()),
            Some(1),
            "announce mode"
        );
        assert_eq!(
            root.get("serviceData").and_then(|v| v.as_str()),
            Some("port:5684,"),
            "serviceData default port"
        );

        let extend = root
            .get("extendServiceData")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            extend.starts_with("summary:"),
            "extendServiceData starts with summary"
        );
        assert!(
            extend.ends_with(",nbVer:9,OH:1,icon:1,abl:31,rssi:-58"),
            "extendServiceData NStackX suffix"
        );

        let comma = extend.find(',').unwrap();
        assert!(comma > "summary:".len(), "summary separator");
        let summary = &extend["summary:".len()..comma];
        assert_eq!(summary.len(), 40, "summary is a SHA-1 hex string");
        assert!(
            summary.chars().all(|c| c.is_ascii_hexdigit()),
            "summary is hexadecimal"
        );

        assert_eq!(root.get("bType").and_then(|v| v.as_i64()), Some(5), "bType");
        assert_eq!(
            root.get("seqNo").and_then(|v| v.as_i64()),
            Some(1),
            "default seqNo"
        );
        assert_eq!(
            root.get("coapUri").and_then(|v| v.as_str()),
            Some("coap://10.1.2.3/device_discover"),
            "coapUri"
        );
    }

    #[test]
    fn discover_packet_custom_listen_port_and_seq_no() {
        let options = DiscoverOptions {
            listen_port: 36011,
            seq_no: 7,
            ..Default::default()
        };
        let packet = build_discover_packet(
            "custom-port-device",
            "Custom",
            "192.168.1.9",
            3,
            &options,
        )
        .unwrap();

        let root = parse_json(&packet);
        let root = root.as_object().unwrap();
        assert_eq!(
            root.get("serviceData").and_then(|v| v.as_str()),
            Some("port:36011,"),
            "custom listen port"
        );
        assert_eq!(
            root.get("seqNo").and_then(|v| v.as_i64()),
            Some(7),
            "custom seqNo"
        );
    }

    #[test]
    fn discover_packet_response_mode_uses_con_and_ack() {
        let options = DiscoverOptions {
            listen_port: 36011,
            announce_mode: false,
            ..Default::default()
        };
        let packet = build_discover_packet(
            "response-device",
            "Responder",
            "10.1.2.3",
            0x3344,
            &options,
        )
        .unwrap();

        assert_eq!(packet[0], 0x42, "CoAP version 1, CON, TKL 2");
        assert_eq!(packet[1], 0x02, "POST code");
        assert_eq!(packet[2], 0x33, "message id high byte");
        assert_eq!(packet[3], 0x44, "message id low byte");
        assert_eq!(packet[4], 0x11, "token byte 0");
        assert_eq!(packet[5], 0x22, "token byte 1");

        assert_eq!(
            packet[6], 0xBD,
            "Uri-Path option header (delta 11, length 15 extended)"
        );
        assert_eq!(packet[7], 0x02, "Uri-Path extended length (15 - 13)");
        assert_eq!(&packet[8..23], b"device_discover", "Uri-Path value");

        assert_eq!(packet[23], 0x12, "Content-Format option header");
        assert_eq!(packet[24], 0x00, "Content-Format high byte");
        assert_eq!(packet[25], 0x32, "Content-Format low byte (50)");
        assert_eq!(packet[26], 0xFF, "payload marker");

        let root = parse_json(&packet);
        let root = root.as_object().unwrap();
        assert_eq!(
            root.get("mode").and_then(|v| v.as_i64()),
            Some(10),
            "response mode is 10"
        );
        assert_eq!(
            root.get("serviceData").and_then(|v| v.as_str()),
            Some("port:36011,"),
            "response port"
        );

        let parsed = try_parse_discover_packet(&packet, None)
            .expect("response packet should parse");
        assert!(parsed.is_confirmable, "CON response is confirmable");
        assert_eq!(parsed.message_id, 0x3344, "response message id");
        assert_eq!(
            build_ack_packet(0x3344),
            vec![0x60, 0x00, 0x33, 0x44],
            "ACK packet"
        );
    }

    #[test]
    fn port_parsed_from_service_data() {
        let packet = build_raw_coap_packet(
            "{\"deviceId\":\"peer-service-port\",\"devicename\":\"Svc\",\"type\":12,\"wlanIp\":\"10.0.0.9\",\"serviceData\":\"port:36011,\",\"port\":9999,\"capabilityBitmap\":[455]}",
        );
        let parsed = try_parse_discover_packet(&packet, None)
            .expect("serviceData port packet should parse");
        assert_eq!(
            parsed.peer.port, 36011,
            "serviceData port wins over port field"
        );
    }

    #[test]
    fn discover_packet_round_trip_chinese_name_default_port() {
        const DEVICE_ID: &str = "test-device-01";
        const DEVICE_NAME: &str = "测试设备·分享";

        let packet = build_discover_packet(
            DEVICE_ID,
            DEVICE_NAME,
            "192.168.1.50",
            0x4A2B,
            &DiscoverOptions::default(),
        )
        .unwrap();

        let parsed = try_parse_discover_packet(&packet, None)
            .expect("packet should parse");
        let peer = parsed.peer;
        assert_eq!(
            peer.device_id, "{\"UDID\":\"test-device-01\"}",
            "device id is the wrapped UDID object"
        );
        assert_eq!(peer.device_name, DEVICE_NAME, "Chinese device name");
        assert_eq!(peer.wlan_ip, "192.168.1.50", "wlan ip");
        assert_eq!(peer.port, DEFAULT_PORT, "default port");
        assert_eq!(peer.device_type, DEVICE_TYPE_PC, "PC device type");
        assert_eq!(
            peer.capability_bits, DEFAULT_LOCAL_CAPABILITY_BITS,
            "default capability bits"
        );
        assert!(
            SystemTime::now()
                .duration_since(peer.last_seen_utc)
                .map(|d| d < Duration::from_secs(60))
                .unwrap_or(false),
            "last seen is current"
        );
    }

    #[test]
    fn capability_bitmap_accepts_array_and_scalar() {
        let array_packet = build_raw_coap_packet(
            "{\"deviceId\":\"peer-array\",\"devicename\":\"Array\",\"type\":12,\"wlanIp\":\"10.0.0.2\",\"capabilityBitmap\":[455]}",
        );
        let array_parsed = try_parse_discover_packet(&array_packet, None)
            .expect("array capability bitmap should parse");
        assert_eq!(
            array_parsed.peer.capability_bits, 455,
            "array capability bits"
        );

        let scalar_packet = build_raw_coap_packet(
            "{\"deviceId\":\"peer-scalar\",\"devicename\":\"Scalar\",\"type\":12,\"wlanIp\":\"10.0.0.3\",\"capabilityBitmap\":455}",
        );
        let scalar_parsed = try_parse_discover_packet(&scalar_packet, None)
            .expect("scalar capability bitmap should parse");
        assert_eq!(
            scalar_parsed.peer.capability_bits, 455,
            "scalar capability bits"
        );
    }

    #[test]
    fn wlan_ip_falls_back_to_remote_address() {
        let packet = build_raw_coap_packet(
            "{\"deviceId\":\"peer-fallback\",\"devicename\":\"Fallback\",\"type\":12,\"wlanIp\":\"\",\"capabilityBitmap\":[256]}",
        );
        let remote = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 7));
        let parsed = try_parse_discover_packet(&packet, Some(remote))
            .expect("packet with empty wlanIp should parse");
        assert_eq!(
            parsed.peer.wlan_ip, "192.168.50.7",
            "wlan ip falls back to remote address"
        );
        assert_eq!(parsed.peer.port, DEFAULT_PORT, "port defaults to 5684");
    }

    #[test]
    fn malformed_packets_return_none_without_throwing() {
        assert!(
            try_parse_discover_packet(&[], None).is_none(),
            "empty datagram"
        );
        assert!(
            try_parse_discover_packet(b"GET / HTTP/1.1\r\nHost: example\r\n\r\n", None).is_none(),
            "non-CoAP datagram"
        );
        assert!(
            try_parse_discover_packet(&[0x50, 0x02, 0x00, 0x01], None).is_none(),
            "CoAP header without payload"
        );
        assert!(
            try_parse_discover_packet(&build_raw_coap_packet("{not-json"), None).is_none(),
            "malformed JSON payload"
        );
        let valid = build_discover_packet(
            "id",
            "name",
            "10.0.0.5",
            7,
            &DiscoverOptions::default(),
        )
        .unwrap();
        assert!(
            try_parse_discover_packet(&valid[..12], None).is_none(),
            "truncated datagram"
        );
        assert!(
            try_parse_discover_packet(&[0x50, 0x02, 0x00, 0x01, 0xFF, 0xFF, 0xFE], None)
                .is_none(),
            "invalid UTF-8 JSON payload"
        );
    }
}
