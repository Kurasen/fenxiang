// SPDX-License-Identifier: MIT
// Clean-room implementation of SoftBus ConnPktHead, AuthDataHead, and P2P JSON framing.

use crate::modem::{json_object, JsonValue, ModemError};
use serde_json::{Map, Value};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Parsed 24-byte SoftBus `ConnPktHead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SoftBusConnHeader {
    pub magic: u32,
    pub module: i32,
    pub seq: i64,
    pub flag: i32,
    pub len: u32,
}

/// Parsed 24-byte SoftBus `AuthDataHead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SoftBusAuthHeader {
    pub data_type: u32,
    pub module: i32,
    pub seq: i64,
    pub flag: i32,
    pub len: u32,
}

/// Parsed `KEY_CONTENT_TYPE = 1 (GO_INFO)` offer returned by a peer GO.
/// Its `Display`/`ToString` deliberately redacts SSID, passphrase, and MACs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pGoOffer {
    pub ssid: String,
    pub go_bssid: String,
    pub passphrase: String,
    pub frequency_mhz: i32,
    pub mode: String,
    pub go_ip: String,
    pub go_mac: String,
    pub go_port: i32,
    pub gc_ip: String,
    pub expect_dhcp: bool,
}

impl fmt::Display for P2pGoOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "P2pGoOffer {{ GoIp = {}, GoPort = {}, GcIp = {}, FrequencyMhz = {}, Mode = {}, ExpectDhcp = {}, credentials = redacted }}",
            self.go_ip,
            self.go_port,
            self.gc_ip,
            self.frequency_mhz,
            self.mode,
            csharp_bool(self.expect_dhcp)
        )
    }
}

pub const MAGIC: u32 = 0xBABEFACE;
pub const CONN_HEAD_SIZE: usize = 24;
pub const AUTH_HEAD_SIZE: usize = 24;
pub const TDC_DATA_HEAD_SIZE: usize = 16;
pub const MAX_PACKET_SIZE: i32 = 16 * 1024 * 1024;

pub const MODULE_TRUST_ENGINE: i32 = 1;
pub const MODULE_AUTH_CONNECTION: i32 = 5;
pub const MODULE_SESSION: i32 = 6;
pub const MODULE_AUTH_CHANNEL: i32 = 8;
pub const MODULE_AUTH_MSG: i32 = 9;
pub const MODULE_CONNECTION: i32 = 11;
pub const MODULE_DEVICE_AUTH: i32 = 14;
pub const MODULE_P2P_LINK: i32 = 15;
pub const MODULE_P2P_LISTEN: i32 = 16;

pub const CONN_HIGH: i32 = 3;
pub const FLAG_REQUEST: u32 = 0;
pub const FLAG_REPLY: u32 = 1;
pub const FLAG_BR: u32 = 2;
pub const FLAG_BYTES: u32 = 0;

pub const ROUTE_TYPE_WIFI_STA: i32 = 1;
pub const ROUTE_TYPE_WIFI_P2P: i32 = 2;
pub const CODE_OPEN_CHANNEL: i32 = 1;
pub const CODE_VERIFY_P2P: i32 = 3;
pub const LNN_PROTOCOL_IP: i32 = 4; // (1L << 2)

pub const P2P_CMD_DISCONNECT_V1_REQ: i32 = 5;
pub const P2P_CMD_CONN_V1_REQ: i32 = 8;
pub const P2P_CMD_CONN_V1_RESP: i32 = 9;
pub const P2P_CMD_CTRL_CHL_HANDSHAKE: i32 = 13;
pub const P2P_CMD_FORCE_DISCONNECT_V1_REQ: i32 = 32;

pub const P2P_CONTENT_TYPE_GO_INFO: i32 = 1;
pub const P2P_CONTENT_TYPE_GC_INFO: i32 = 2;
pub const P2P_CONTENT_TYPE_RESULT: i32 = 3;

pub const P2P_ROLE_GO: i32 = 2;
pub const P2P_ROLE_GC: i32 = 3;
pub const P2P_ROLE_NONE: i32 = 5;
pub const DEFAULT_GC_CHANNEL_LIST_5G: &str =
    "36##40##44##48##149##153##157##161##165";

pub const DATA_TYPE_DEVICE_INFO: u32 = 0xFFFF0002;
pub const DATA_TYPE_DEVICE_ID: u32 = 0xFFFF0003;
pub const DATA_TYPE_CONNECTION: u32 = 0xFFFF0004;
pub const DATA_TYPE_CLOSE_ACK: u32 = 0xFFFF0005;

fn csharp_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn build_json(entries: Vec<(&str, JsonValue)>) -> String {
    json_object(entries)
}

fn int(value: i32) -> JsonValue {
    JsonValue::Int(value as i64)
}

/// Packs a 24-byte `ConnPktHead` followed by `payload`.
pub fn pack_conn_frame(module: i32, seq: i64, flag: i32, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; CONN_HEAD_SIZE + payload.len()];
    buf[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&module.to_le_bytes());
    buf[8..16].copy_from_slice(&seq.to_le_bytes());
    buf[16..20].copy_from_slice(&flag.to_le_bytes());
    buf[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    buf[CONN_HEAD_SIZE..].copy_from_slice(payload);
    buf
}

/// Unpacks and validates a 24-byte `ConnPktHead`.
pub fn try_unpack_conn_header(header24: &[u8]) -> Option<SoftBusConnHeader> {
    if header24.len() < CONN_HEAD_SIZE {
        return None;
    }

    let magic = u32::from_le_bytes(header24[0..4].try_into().unwrap());
    let module = i32::from_le_bytes(header24[4..8].try_into().unwrap());
    let seq = i64::from_le_bytes(header24[8..16].try_into().unwrap());
    let flag = i32::from_le_bytes(header24[16..20].try_into().unwrap());
    let len = u32::from_le_bytes(header24[20..24].try_into().unwrap());
    if magic != MAGIC || len > MAX_PACKET_SIZE as u32 {
        return None;
    }

    Some(SoftBusConnHeader {
        magic,
        module,
        seq,
        flag,
        len,
    })
}

/// Packs a Classic BT / BLE `MODULE_DEVICE_AUTH` frame wrapping an `AuthDataHead`.
pub fn pack_br_auth_frame(
    conn_seq: i64,
    data_type: u32,
    auth_module: i32,
    auth_seq: i64,
    auth_flag: i32,
    body: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; CONN_HEAD_SIZE + AUTH_HEAD_SIZE + body.len()];
    buf[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&MODULE_DEVICE_AUTH.to_le_bytes());
    buf[8..16].copy_from_slice(&conn_seq.to_le_bytes());
    buf[16..20].copy_from_slice(&CONN_HIGH.to_le_bytes());
    buf[20..24].copy_from_slice(&((AUTH_HEAD_SIZE + body.len()) as u32).to_le_bytes());

    buf[CONN_HEAD_SIZE..CONN_HEAD_SIZE + 4].copy_from_slice(&data_type.to_le_bytes());
    buf[CONN_HEAD_SIZE + 4..CONN_HEAD_SIZE + 8]
        .copy_from_slice(&auth_module.to_le_bytes());
    buf[CONN_HEAD_SIZE + 8..CONN_HEAD_SIZE + 16].copy_from_slice(&auth_seq.to_le_bytes());
    buf[CONN_HEAD_SIZE + 16..CONN_HEAD_SIZE + 20].copy_from_slice(&auth_flag.to_le_bytes());
    buf[CONN_HEAD_SIZE + 20..CONN_HEAD_SIZE + 24]
        .copy_from_slice(&(body.len() as u32).to_le_bytes());
    buf[CONN_HEAD_SIZE + AUTH_HEAD_SIZE..].copy_from_slice(body);
    buf
}

/// Unpacks an `AuthDataHead` and slices its body out of a connection frame payload.
pub fn try_unpack_auth_data<'a>(
    conn_payload: &'a [u8],
) -> Option<(SoftBusAuthHeader, &'a [u8])> {
    if conn_payload.len() < AUTH_HEAD_SIZE {
        return None;
    }

    let data_type = u32::from_le_bytes(conn_payload[0..4].try_into().unwrap());
    let module = i32::from_le_bytes(conn_payload[4..8].try_into().unwrap());
    let seq = i64::from_le_bytes(conn_payload[8..16].try_into().unwrap());
    let flag = i32::from_le_bytes(conn_payload[16..20].try_into().unwrap());
    let len = u32::from_le_bytes(conn_payload[20..24].try_into().unwrap());
    if len > (conn_payload.len() - AUTH_HEAD_SIZE) as u32 {
        return None;
    }

    let header = SoftBusAuthHeader {
        data_type,
        module,
        seq,
        flag,
        len,
    };
    let body = &conn_payload[AUTH_HEAD_SIZE..AUTH_HEAD_SIZE + len as usize];
    Some((header, body))
}

/// Builds the `MODULE_P2P_LINK (15)` `CMD_CONN_V1_REQ` JSON (NO trailing NUL).
pub fn build_p2p_conn_v1_request_json(
    go_mac: &str,
    peer_p2p_mac: &str,
    go_ip: &str,
    go_auth_port: i32,
    ssid: &str,
    passphrase: &str,
    freq_mhz: i32,
) -> String {
    let group_config = format!("{}\n{}\n{}\n{}\n1", ssid, go_mac, passphrase, freq_mhz);
    build_json(vec![
        ("KEY_VERSION", int(2)),
        ("KEY_COMMAND_TYPE", int(P2P_CMD_CONN_V1_REQ)),
        ("KEY_CONTENT_TYPE", int(P2P_CONTENT_TYPE_GO_INFO)),
        ("KEY_ROLE", int(P2P_ROLE_GO)),
        ("KEY_EXPECTED_ROLE", int(P2P_ROLE_GO)),
        ("KEY_MAC", JsonValue::Str(go_mac.to_string())),
        ("KEY_GO_MAC", JsonValue::Str(go_mac.to_string())),
        ("KEY_GC_MAC", JsonValue::Str(peer_p2p_mac.to_string())),
        ("KEY_GO_IP", JsonValue::Str(go_ip.to_string())),
        ("KEY_GC_IP", JsonValue::Str(String::new())),
        ("KEY_GO_PORT", int(go_auth_port)),
        ("KEY_GROUP_CONFIG", JsonValue::Str(group_config)),
        ("KEY_BRIDGE_SUPPORTED", JsonValue::Bool(false)),
        ("KEY_SELF_WIFI_CONFIG", JsonValue::Str(String::new())),
    ])
}

/// Builds a `MODULE_P2P_LINK (15)` `CMD_CONN_V1_REQ (8)` with
/// `KEY_CONTENT_TYPE = 2 (GC_INFO)` to request the peer to become GO (NO trailing NUL).
pub fn build_p2p_conn_v1_gc_request_json(
    local_wlan_mac: &str,
    station_frequency: i32,
    gc_channel_list: Option<&str>,
) -> String {
    let channel_list = match gc_channel_list {
        Some(value) if !value.trim().is_empty() => value,
        _ => DEFAULT_GC_CHANNEL_LIST_5G,
    };
    build_json(vec![
        ("KEY_VERSION", int(2)),
        ("KEY_COMMAND_TYPE", int(P2P_CMD_CONN_V1_REQ)),
        ("KEY_CONTENT_TYPE", int(P2P_CONTENT_TYPE_GC_INFO)),
        ("KEY_ROLE", int(P2P_ROLE_NONE)),
        ("KEY_EXPECTED_ROLE", int(P2P_ROLE_GC)),
        ("KEY_MAC", JsonValue::Str(local_wlan_mac.to_string())),
        ("KEY_GC_MAC", JsonValue::Str(local_wlan_mac.to_string())),
        ("KEY_GO_MAC", JsonValue::Str(String::new())),
        (
            "KEY_GC_CHANNEL_LIST",
            JsonValue::Str(channel_list.to_string()),
        ),
        ("KEY_STATION_FREQUENCY", int(station_frequency)),
        ("KEY_WIDE_BAND_SUPPORTED", JsonValue::Bool(true)),
        ("KEY_BRIDGE_SUPPORTED", JsonValue::Bool(false)),
        ("KEY_SELF_WIFI_CONFIG", JsonValue::Str(String::new())),
    ])
}

/// Builds a `MODULE_P2P_LINK (15)` `CMD_CONN_V1_RESP (9)` result notice (NO trailing NUL).
pub fn build_p2p_conn_v1_result_json(local_mac: &str, local_ip: &str, result: i32) -> String {
    build_json(vec![
        ("KEY_VERSION", int(2)),
        ("KEY_COMMAND_TYPE", int(P2P_CMD_CONN_V1_RESP)),
        ("KEY_CONTENT_TYPE", int(P2P_CONTENT_TYPE_RESULT)),
        ("KEY_RESULT", int(result)),
        ("KEY_MAC", JsonValue::Str(local_mac.to_string())),
        ("KEY_IP", JsonValue::Str(local_ip.to_string())),
    ])
}

/// Builds a `MODULE_P2P_LINK (15)` `CMD_DISCONNECT_V1_REQ (5)` JSON (NO trailing NUL).
pub fn build_p2p_disconnect_v1_request_json(local_mac: &str) -> String {
    build_json(vec![
        ("KEY_COMMAND_TYPE", int(P2P_CMD_DISCONNECT_V1_REQ)),
        ("KEY_MAC", JsonValue::Str(local_mac.to_string())),
    ])
}

/// Builds a `MODULE_P2P_LINK (15)` `CMD_FORCE_DISCONNECT_V1_REQ (32)` JSON (NO trailing NUL).
pub fn build_p2p_force_disconnect_v1_request_json(local_mac: &str) -> String {
    build_json(vec![
        (
            "KEY_COMMAND_TYPE",
            int(P2P_CMD_FORCE_DISCONNECT_V1_REQ),
        ),
        ("KEY_MAC", JsonValue::Str(local_mac.to_string())),
    ])
}

/// Builds a `MODULE_P2P_LINK (15)` `CMD_CTRL_CHL_HANDSHAKE (13)` JSON (NO trailing NUL).
pub fn build_p2p_ctrl_chl_handshake_json(local_mac: &str, local_ip: &str) -> String {
    build_json(vec![
        (
            "KEY_COMMAND_TYPE",
            int(P2P_CMD_CTRL_CHL_HANDSHAKE),
        ),
        ("KEY_MAC", JsonValue::Str(local_mac.to_string())),
        ("KEY_IP", JsonValue::Str(local_ip.to_string())),
    ])
}

/// Parses a `CMD_CONN_V1_RESP (9)` / `GO_INFO (1)` JSON response from a peer GO.
pub fn try_parse_p2p_go_offer(json: &str) -> Option<P2pGoOffer> {
    if json.trim().is_empty() {
        return None;
    }

    let root: Value = serde_json::from_str(json).ok()?;
    let root = root.as_object()?;

    let cmd = get_optional_int32(root, "KEY_COMMAND_TYPE");
    let content_type = get_optional_int32(root, "KEY_CONTENT_TYPE");
    if cmd != Some(P2P_CMD_CONN_V1_RESP) || content_type != Some(P2P_CONTENT_TYPE_GO_INFO) {
        return None;
    }

    let group_config = get_optional_string(root, "KEY_GROUP_CONFIG");
    let group_config = match group_config {
        Some(value) if !value.trim().is_empty() => value,
        _ => return None,
    };

    let parts: Vec<&str> = group_config.split('\n').collect();
    if parts.len() < 4 {
        return None;
    }

    let ssid = parts[0].trim();
    let go_bssid = parts[1].trim();
    let passphrase = parts[2];
    let freq_text = parts[3].trim();
    let mode = if parts.len() >= 5 {
        parts[4].trim()
    } else {
        ""
    };
    if ssid.is_empty() || passphrase.is_empty() {
        return None;
    }

    let freq_mhz = parse_i32_invariant(freq_text).unwrap_or(0);

    let go_ip_raw = get_optional_string(root, "KEY_GO_IP")
        .or_else(|| get_optional_string(root, "KEY_IP"))
        .unwrap_or_default();
    let go_ip_trimmed = go_ip_raw.trim();
    let parsed_go_ip = Ipv4Addr::from_str(go_ip_trimmed).ok()?;

    let go_mac = get_optional_string(root, "KEY_GO_MAC")
        .or_else(|| get_optional_string(root, "KEY_MAC"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let go_port = get_optional_int32(root, "KEY_GO_PORT").unwrap_or(0);
    let gc_ip = get_optional_string(root, "KEY_GC_IP")
        .unwrap_or_default()
        .trim()
        .to_string();
    let expect_dhcp = mode == "1" || gc_ip.trim().is_empty();

    Some(P2pGoOffer {
        ssid: ssid.to_string(),
        go_bssid: go_bssid.to_string(),
        passphrase: passphrase.to_string(),
        frequency_mhz: freq_mhz,
        mode: mode.to_string(),
        go_ip: parsed_go_ip.to_string(),
        go_mac,
        go_port,
        gc_ip,
        expect_dhcp,
    })
}

fn get_optional_string(root: &Map<String, Value>, prop: &str) -> Option<String> {
    let val = root.get(prop)?;
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn get_optional_int32(root: &Map<String, Value>, prop: &str) -> Option<i32> {
    let val = root.get(prop)?;
    match val {
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                if v >= i32::MIN as i64 && v <= i32::MAX as i64 {
                    return Some(v as i32);
                }
            }
            if let Some(v) = n.as_u64() {
                if v <= i32::MAX as u64 {
                    return Some(v as i32);
                }
            }
            None
        }
        Value::String(s) => parse_i32_invariant(s),
        _ => None,
    }
}

fn parse_i32_invariant(text: &str) -> Option<i32> {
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
    trimmed.parse::<i32>().ok()
}

/// Builds the `MODULE_P2P_LISTEN (16)` `CODE_VERIFY_P2P (3)` JSON (NO trailing NUL).
pub fn build_verify_p2p_request_json(
    go_ip: &str,
    local_session_port: i32,
    peer_p2p_ip: &str,
) -> String {
    build_json(vec![
        ("CODE", int(CODE_VERIFY_P2P)),
        ("P2P_IP", JsonValue::Str(go_ip.to_string())),
        ("P2P_PORT", int(local_session_port)),
        ("PEER_IP", JsonValue::Str(peer_p2p_ip.to_string())),
        ("PROTOCOL_TYPE", int(LNN_PROTOCOL_IP)),
    ])
}

/// Builds the TDC `CODE_OPEN_CHANNEL` request JSON.
pub fn build_tdc_open_channel_json(
    session_name: &str,
    local_uuid: &str,
    channel_key32: &[u8],
    route_type: i32,
    pkg_name: &str,
) -> Result<String, ModemError> {
    if channel_key32.len() != 32 {
        return Err(ModemError::argument(
            "Channel key must be 32 bytes.",
            "channelKey32",
        ));
    }

    Ok(build_json(vec![
        ("CODE", int(CODE_OPEN_CHANNEL)),
        ("API_VERSION", int(2)),
        ("FIRST_DATA_SIZE", int(0)),
        ("BUS_NAME", JsonValue::Str(session_name.to_string())),
        ("CLIENT_BUS_NAME", JsonValue::Str(session_name.to_string())),
        ("GROUP_ID", JsonValue::Str(String::new())),
        ("UID", int(0)),
        ("PID", int(1000)),
        ("SESSION_KEY", JsonValue::Str(base64_encode(channel_key32))),
        ("MTU_SIZE", int(65536)),
        ("TRANS_CAPABILITY", int(0)),
        ("PKG_NAME", JsonValue::Str(pkg_name.to_string())),
        ("AUTH_STATE", JsonValue::Str(String::new())),
        ("ROUTE_TYPE", int(route_type)),
        ("BUSINESS_TYPE", int(2)),
        ("AUTO_CLOSE_TIME", int(0)),
        ("TRANS_FLAGS", int(0)),
        ("MIGRATE_OPTION", int(0)),
        ("MY_HANDLE_ID", int(-1)),
        ("PEER_HANDLE_ID", int(-1)),
        ("USER_ID", int(100)),
        ("ACCOUNT_ID", JsonValue::Str("ohosAnonymousUid".to_string())),
        ("DEVICE_ID", JsonValue::Str(local_uuid.to_string())),
    ]))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn br_auth_frame_pack_and_unpack_and_json_has_no_trailing_nul() {
        let body = b"{\"TECmd\":\"retAuthInfo\"}";
        let frame = pack_br_auth_frame(
            2,
            DATA_TYPE_DEVICE_ID,
            MODULE_TRUST_ENGINE,
            608105234,
            0,
            body,
        );

        let conn = try_unpack_conn_header(&frame).expect("unpack conn head");
        assert_eq!(conn.module, MODULE_DEVICE_AUTH, "conn module");
        assert_eq!(conn.seq, 2, "conn seq");
        let auth_slice = &frame[CONN_HEAD_SIZE..CONN_HEAD_SIZE + conn.len as usize];
        let (auth, unpacked_body) =
            try_unpack_auth_data(auth_slice).expect("unpack auth head");
        assert_eq!(auth.data_type, DATA_TYPE_DEVICE_ID, "auth dataType");
        assert_eq!(auth.module, MODULE_TRUST_ENGINE, "auth module");
        assert_eq!(unpacked_body, body, "unpacked body");

        let synthetic_go_mac = ["02", "aa", "bb", "cc", "dd", "01"].join(":");
        let synthetic_peer_mac = ["02", "aa", "bb", "cc", "dd", "02"].join(":");
        let p2p_json = build_p2p_conn_v1_request_json(
            &synthetic_go_mac,
            &synthetic_peer_mac,
            "192.168.137.1",
            40744,
            "DIRECT-ABC-FX",
            "Pass1234",
            5745,
        );
        let verify_json =
            build_verify_p2p_request_json("192.168.137.1", 40742, "192.168.137.71");
        assert!(!p2p_json.ends_with('\0'), "P2P JSON must not end with NUL");
        assert!(
            !verify_json.ends_with('\0'),
            "VerifyP2P JSON must not end with NUL"
        );
        assert!(
            p2p_json.contains("\"KEY_COMMAND_TYPE\":8"),
            "P2P command type"
        );
        assert!(verify_json.contains("\"CODE\":3"), "VerifyP2P code");
    }

    #[test]
    fn p2p_gc_request_disconnect_and_go_offer_parse() {
        let synthetic_wlan_mac = ["02", "cc", "dd", "ee", "ff", "01"].join(":");
        let synthetic_go_bssid = ["02", "cc", "dd", "ee", "ff", "02"].join(":");

        let gc_req = build_p2p_conn_v1_gc_request_json(&synthetic_wlan_mac, -1, None);
        assert!(
            !gc_req.ends_with('\0'),
            "GC request JSON must not end with NUL"
        );
        assert!(
            gc_req.contains("\"KEY_COMMAND_TYPE\":8"),
            "GC req cmd=8"
        );
        assert!(
            gc_req.contains("\"KEY_CONTENT_TYPE\":2"),
            "GC req contentType=2"
        );
        assert!(gc_req.contains("\"KEY_ROLE\":5"), "GC req role=5 (NONE)");
        assert!(
            gc_req.contains("\"KEY_EXPECTED_ROLE\":3"),
            "GC req expectedRole=3 (GC)"
        );

        let result_json =
            build_p2p_conn_v1_result_json(&synthetic_wlan_mac, "192.168.49.20", 0);
        assert!(
            !result_json.ends_with('\0'),
            "Result JSON must not end with NUL"
        );
        assert!(
            result_json.contains("\"KEY_COMMAND_TYPE\":9"),
            "Result cmd=9"
        );
        assert!(
            result_json.contains("\"KEY_CONTENT_TYPE\":3"),
            "Result contentType=3"
        );
        assert!(
            result_json.contains("\"KEY_RESULT\":0"),
            "Result=0"
        );

        let disc_json = build_p2p_disconnect_v1_request_json(&synthetic_wlan_mac);
        assert!(
            !disc_json.ends_with('\0'),
            "Disconnect JSON must not end with NUL"
        );
        assert!(
            disc_json.contains("\"KEY_COMMAND_TYPE\":5"),
            "Disconnect cmd=5"
        );

        let force_disc_json =
            build_p2p_force_disconnect_v1_request_json(&synthetic_wlan_mac);
        assert!(
            !force_disc_json.ends_with('\0'),
            "ForceDisconnect JSON must not end with NUL"
        );
        assert!(
            force_disc_json.contains("\"KEY_COMMAND_TYPE\":32"),
            "ForceDisconnect cmd=32"
        );

        // 4-part GROUP_CONFIG (real Mate 80 format -> ExpectDhcp == false when KEY_GC_IP is provided)
        let static_offer_json = build_json(vec![
            ("KEY_VERSION", int(2)),
            ("KEY_COMMAND_TYPE", int(9)),
            ("KEY_CONTENT_TYPE", int(1)),
            ("KEY_GO_IP", JsonValue::Str("192.168.49.1".into())),
            ("KEY_GO_PORT", int(39667)),
            ("KEY_GO_MAC", JsonValue::Str(synthetic_go_bssid.clone())),
            ("KEY_GC_IP", JsonValue::Str("192.168.49.20".into())),
            (
                "KEY_GROUP_CONFIG",
                JsonValue::Str(format!(
                    "DIRECT-TEST-GO\n{}\nSecretPass1\n5180",
                    synthetic_go_bssid
                )),
            ),
        ]);

        let static_offer =
            try_parse_p2p_go_offer(&static_offer_json).expect("parse 4-part GO offer");
        assert_eq!(static_offer.ssid, "DIRECT-TEST-GO", "staticOffer SSID");
        assert_eq!(
            static_offer.passphrase, "SecretPass1",
            "staticOffer passphrase"
        );
        assert_eq!(static_offer.frequency_mhz, 5180, "staticOffer freq");
        assert_eq!(static_offer.go_ip, "192.168.49.1", "staticOffer GoIp");
        assert_eq!(static_offer.go_port, 39667, "staticOffer GoPort");
        assert_eq!(static_offer.gc_ip, "192.168.49.20", "staticOffer GcIp");
        assert!(
            !static_offer.expect_dhcp,
            "4-part offer with GC IP should not expect DHCP"
        );

        let redacted = static_offer.to_string();
        assert!(
            !redacted.contains("DIRECT-TEST-GO"),
            "ToString must redact SSID"
        );
        assert!(
            !redacted.contains("SecretPass1"),
            "ToString must redact passphrase"
        );
        assert!(
            !redacted.to_lowercase().contains(&synthetic_go_bssid.to_lowercase()),
            "ToString must redact BSSID"
        );

        // 5-part GROUP_CONFIG with mode=1 -> ExpectDhcp == true
        let dhcp_offer_json = build_json(vec![
            ("KEY_VERSION", int(2)),
            ("KEY_COMMAND_TYPE", int(9)),
            ("KEY_CONTENT_TYPE", int(1)),
            ("KEY_GO_IP", JsonValue::Str("192.168.49.1".into())),
            ("KEY_GO_PORT", int(39667)),
            ("KEY_GC_IP", JsonValue::Str("192.168.49.20".into())),
            (
                "KEY_GROUP_CONFIG",
                JsonValue::Str(format!(
                    "DIRECT-DHCP-GO\n{}\nSecretPass2\n5745\n1",
                    synthetic_go_bssid
                )),
            ),
        ]);
        let dhcp_offer =
            try_parse_p2p_go_offer(&dhcp_offer_json).expect("parse 5-part DHCP GO offer");
        assert!(dhcp_offer.expect_dhcp, "mode=1 offer should expect DHCP");
        assert_eq!(dhcp_offer.mode, "1", "mode=1 parsed");

        // Invalid offer (wrong content type) must fail cleanly
        let bad_json =
            "{\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":3,\"KEY_RESULT\":0}";
        assert!(
            try_parse_p2p_go_offer(bad_json).is_none(),
            "result packet must not parse as GO offer"
        );
    }
}
