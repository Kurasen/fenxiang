// SPDX-License-Identifier: MIT
// Clean-room implementation of the HarmonyOS dmodem wire protocol verified on hardware.

use crate::modem::ModemError;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Parsed cellular interface metadata delivered by `unsolId=1` (1332 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModemCellularNetInfo {
    pub protocol: String,
    pub interface_name: String,
    pub ipv4_address: String,
    pub ipv4_dns_servers: Vec<String>,
    pub mtu: i32,
}

pub const RECEIVER_DCMS: i32 = 2;
pub const RECEIVER_DCP_RSP: i32 = 3;
pub const RECEIVER_DCP_REQ: i32 = 4;
pub const RECEIVER_RIL: i32 = 7;

pub const UNSOL_ID_CELL_DATA_INFO: u16 = 1;
pub const UNSOL_ID_RIL_HAND_SHAKE: u16 = 4;
pub const UNSOL_ID_ROUTE_CONFIG: u16 = 5502;
pub const UNSOL_ID_MODEM_STOPPED: u16 = 14004;
pub const UNSOL_ID_LOGICAL_READY: u16 = 14016;
pub const UNSOL_ID_CELL_DATA_RSP: u16 = 14026;
pub const UNSOL_ID_CELL_DATA_REQ: u16 = 14027;

pub const DEFAULT_MTU: i32 = 1400;
pub const MIN_MTU: i32 = 1280;
pub const MAX_MTU: i32 = 1500;

const CELL_INFO_PROTOCOL_OFFSET: usize = 316;
const CELL_INFO_IFACE_OFFSET: usize = 396;
const CELL_INFO_ADDRESSES_OFFSET: usize = 476;
const CELL_INFO_DNS_OFFSET: usize = 556;
const CELL_INFO_MTU_OFFSET: usize = 796;
const CELL_INFO_SLOT_LENGTH: usize = 80;

/// Returns true only when `profile_name` and `profile_xml` match a manual
/// WPA2-PSK/AES `DIRECT-*` profile created by older versions of Fenxiang.
pub fn is_stale_fenxiang_direct_profile(
    profile_name: Option<&str>,
    profile_xml: Option<&str>,
) -> bool {
    let Some(profile_name) = profile_name else {
        return false;
    };
    if profile_name.trim().is_empty() || !profile_name.starts_with("DIRECT-") {
        return false;
    }

    let Some(profile_xml) = profile_xml else {
        return false;
    };
    if profile_xml.trim().is_empty() {
        return false;
    }

    let lower = profile_xml.to_lowercase();
    lower.contains("<connectionmode>manual</connectionmode>")
        && lower.contains("<authentication>wpa2psk</authentication>")
        && lower.contains("<encryption>aes</encryption>")
}

/// Formats a byte count into a human-readable traffic string using B/KB/MB/GB.
pub fn format_traffic_bytes(bytes: i64) -> String {
    if bytes <= 0 {
        return "0 B".to_string();
    }
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    if bytes < 1024 * 1024 {
        return format!("{:.1} KB", bytes as f64 / 1024.0);
    }
    if bytes < 1024i64 * 1024 * 1024 {
        return format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0));
    }
    format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// True when `frame` is the 84-byte capability negotiate request.
pub fn is_capability_negotiate_request(frame: &[u8]) -> bool {
    frame.len() == 84 && i32::from_le_bytes(frame[12..16].try_into().unwrap()) == 1
}

/// True when `frame` is the 620-byte RIL handshake request (`unsolId=4`).
pub fn is_ril_handshake_request(frame: &[u8]) -> bool {
    frame.len() == 620
        && i32::from_le_bytes(frame[12..16].try_into().unwrap()) == RECEIVER_RIL
        && u16::from_le_bytes(frame[22..24].try_into().unwrap()) == UNSOL_ID_RIL_HAND_SHAKE
}

/// True when `frame` is the 288-byte `unsolId=14016` LogicalState ready event.
pub fn is_logical_ready(frame: &[u8]) -> bool {
    frame.len() == 288
        && i32::from_le_bytes(frame[12..16].try_into().unwrap()) == RECEIVER_DCP_RSP
        && u16::from_le_bytes(frame[22..24].try_into().unwrap()) == UNSOL_ID_LOGICAL_READY
}

/// Builds the exact 48-byte DCMS capability negotiate response (`payloadLen=28`).
pub fn build_capability_negotiate_response() -> Vec<u8> {
    let mut resp = vec![0u8; 48];
    resp[12..16].copy_from_slice(&RECEIVER_DCMS.to_le_bytes());
    resp[16..20].copy_from_slice(&28i32.to_le_bytes());
    resp[20] = 0x01;
    resp[21] = 0x1A; // 26 = 28 - 2
    resp[22] = 129; // 0x81 = CapNegResp
    resp[23] = 0x18; // 24 = 28 - 4
    resp[24..28].copy_from_slice(&1i32.to_le_bytes()); // result = 1
    resp[28..32].copy_from_slice(&17i32.to_le_bytes()); // deviceType = 17 (tablet)
    resp[32..36].copy_from_slice(&1i32.to_le_bytes()); // peerModemId = 1
    resp[36..40].copy_from_slice(&1i32.to_le_bytes()); // result = 1
    resp[40..44].copy_from_slice(&1i32.to_le_bytes()); // cap flag
    resp[44..48].copy_from_slice(&1i32.to_le_bytes()); // cap flag
    resp
}

/// Builds the 620-byte RIL handshake reply (`R1`) by swapping modem and device IDs.
pub fn build_ril_handshake_reply(ril_req620: &[u8]) -> Result<Vec<u8>, ModemError> {
    if ril_req620.len() < 620 {
        return Err(ModemError::argument(
            format!("Expected at least 620 bytes, got {}.", ril_req620.len()),
            "rilReq620",
        ));
    }

    let total_len = ril_req620.len() as i32;
    let mut reply = ril_req620.to_vec();
    reply[12..16].copy_from_slice(&RECEIVER_RIL.to_le_bytes());
    reply[16..20].copy_from_slice(&(total_len - 20).to_le_bytes());
    reply[20..22].copy_from_slice(&0u16.to_le_bytes());
    reply[22..24].copy_from_slice(&UNSOL_ID_RIL_HAND_SHAKE.to_le_bytes());
    reply[288..292].copy_from_slice(&(total_len - 292).to_le_bytes());

    // Swap [24..28] <-> [28..32].
    let tmp4: [u8; 4] = reply[24..28].try_into().unwrap();
    let other4: [u8; 4] = reply[28..32].try_into().unwrap();
    reply[24..28].copy_from_slice(&other4);
    reply[28..32].copy_from_slice(&tmp4);

    // Swap [32..160] <-> [160..288].
    let mut tmp128 = [0u8; 128];
    tmp128.copy_from_slice(&reply[32..160]);
    let right: [u8; 128] = reply[160..288].try_into().unwrap();
    reply[32..160].copy_from_slice(&right);
    reply[160..288].copy_from_slice(&tmp128);

    // Swap inner [292..420] <-> [420..548].
    tmp128.copy_from_slice(&reply[292..420]);
    let inner_right: [u8; 128] = reply[420..548].try_into().unwrap();
    reply[292..420].copy_from_slice(&inner_right);
    reply[420..548].copy_from_slice(&tmp128);

    Ok(reply)
}

/// Builds the 296-byte `unsolId=14027` cellular data activation/deactivation request.
pub fn build_cellular_data_request(is_active: bool) -> Vec<u8> {
    let mut msg = vec![0u8; 296];
    msg[12..16].copy_from_slice(&RECEIVER_DCP_REQ.to_le_bytes());
    msg[16..20].copy_from_slice(&276i32.to_le_bytes());
    msg[20..24].copy_from_slice(&((UNSOL_ID_CELL_DATA_REQ as u32) << 16).to_le_bytes());
    msg[288..292].copy_from_slice(&8i32.to_le_bytes());
    msg[292] = if is_active { 1 } else { 0 };
    msg
}

/// Builds the 342-byte `unsolId=5502` route configuration request for the user channel.
pub fn build_route_config_request(
    ril_req620: &[u8],
    client_p2p_ip: &str,
) -> Result<Vec<u8>, ModemError> {
    if ril_req620.len() < 288 {
        return Err(ModemError::argument(
            format!("Expected at least 288 bytes, got {}.", ril_req620.len()),
            "rilReq620",
        ));
    }

    let parsed = Ipv4Addr::from_str(client_p2p_ip.trim()).ok().or_else(|| {
        // IPAddress.TryParse tolerates surrounding whitespace and canonical
        // dotted-quad input; reject everything that is not IPv4.
        Ipv4Addr::from_str(client_p2p_ip).ok()
    });
    let Some(parsed) = parsed else {
        return Err(ModemError::argument(
            "Client P2P IP must be a valid IPv4 address.",
            "clientP2pIp",
        ));
    };

    let mut msg = vec![0u8; 342];
    msg[12..16].copy_from_slice(&RECEIVER_DCP_REQ.to_le_bytes());
    msg[16..20].copy_from_slice(&322i32.to_le_bytes());
    msg[20..22].copy_from_slice(&1u16.to_le_bytes());
    msg[22..24].copy_from_slice(&UNSOL_ID_ROUTE_CONFIG.to_le_bytes());
    msg[24..28].copy_from_slice(&1i32.to_le_bytes());
    msg[28..32].copy_from_slice(&0i32.to_le_bytes());

    msg[32..160].copy_from_slice(&ril_req620[160..288]); // dstDeviceId = peer phone
    msg[160..288].copy_from_slice(&ril_req620[32..160]); // srcDeviceId = local PC

    msg[288..292].copy_from_slice(&50i32.to_le_bytes());
    msg[292..296].copy_from_slice(&1i32.to_le_bytes());

    let ip_bytes = parsed.to_string().into_bytes();
    let copy_len = ip_bytes.len().min(16);
    msg[296..296 + copy_len].copy_from_slice(&ip_bytes[..copy_len]);
    msg[312..312 + copy_len].copy_from_slice(&ip_bytes[..copy_len]);
    Ok(msg)
}

/// Parses an `unsolId=14026` cellular data response frame (at least 300 bytes).
pub fn try_parse_cellular_data_response(frame: &[u8]) -> Option<(i32, i32)> {
    if frame.len() < 300
        || u16::from_le_bytes(frame[22..24].try_into().unwrap()) != UNSOL_ID_CELL_DATA_RSP
    {
        return None;
    }

    let op = i32::from_le_bytes(frame[292..296].try_into().unwrap());
    let rsp = i32::from_le_bytes(frame[296..300].try_into().unwrap());
    Some((op, rsp))
}

/// Parses the 94-byte short route configuration acknowledgment frame.
pub fn try_parse_route_ack(frame: &[u8]) -> Option<(i32, i32)> {
    if frame.len() != 94
        || i32::from_le_bytes(frame[12..16].try_into().unwrap()) != RECEIVER_DCP_RSP
        || u16::from_le_bytes(frame[20..22].try_into().unwrap()) != 1
    {
        return None;
    }

    let param = i32::from_le_bytes(frame[86..90].try_into().unwrap());
    let result = i32::from_le_bytes(frame[90..94].try_into().unwrap());
    Some((param, result))
}

/// Parses the 1332-byte `unsolId=1` cellular network metadata frame.
pub fn try_parse_cellular_net_info(frame: &[u8]) -> Option<ModemCellularNetInfo> {
    if frame.len() < CELL_INFO_MTU_OFFSET + 4 {
        return None;
    }
    if i32::from_le_bytes(frame[12..16].try_into().unwrap()) != RECEIVER_RIL
        || u16::from_le_bytes(frame[22..24].try_into().unwrap()) != UNSOL_ID_CELL_DATA_INFO
    {
        return None;
    }

    let protocol = read_ascii_slot(frame, CELL_INFO_PROTOCOL_OFFSET, CELL_INFO_SLOT_LENGTH);
    let iface_name = read_ascii_slot(frame, CELL_INFO_IFACE_OFFSET, CELL_INFO_SLOT_LENGTH);
    let addresses = read_ascii_slot(frame, CELL_INFO_ADDRESSES_OFFSET, CELL_INFO_SLOT_LENGTH);
    let dns_raw = read_ascii_slot(frame, CELL_INFO_DNS_OFFSET, CELL_INFO_SLOT_LENGTH);

    let mut ipv4 = String::new();
    for token in addresses.split(' ') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = Ipv4Addr::from_str(token) {
            ipv4 = ip.to_string();
            break;
        }
    }

    let mut dns_list: Vec<String> = Vec::new();
    for token in dns_raw.split(' ') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = Ipv4Addr::from_str(token) {
            let canonical = ip.to_string();
            if !dns_list.contains(&canonical) {
                dns_list.push(canonical);
            }
        }
    }

    let raw_mtu = i32::from_le_bytes(
        frame[CELL_INFO_MTU_OFFSET..CELL_INFO_MTU_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let mtu = if (MIN_MTU..=MAX_MTU).contains(&raw_mtu) {
        raw_mtu
    } else {
        DEFAULT_MTU
    };

    Some(ModemCellularNetInfo {
        protocol,
        interface_name: iface_name,
        ipv4_address: ipv4,
        ipv4_dns_servers: dns_list,
        mtu,
    })
}

fn read_ascii_slot(frame: &[u8], offset: usize, length: usize) -> String {
    let mut slice = &frame[offset..offset + length];
    if let Some(nul) = slice.iter().position(|&b| b == 0) {
        slice = &slice[..nul];
    }
    // Encoding.ASCII replaces bytes above 0x7F with '?'.
    let mapped: Vec<u8> = slice
        .iter()
        .map(|&b| if b <= 0x7F { b } else { b'?' })
        .collect();
    String::from_utf8_lossy(&mapped).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_neg_resp_exact_48_bytes_layout() {
        let resp = build_capability_negotiate_response();
        assert_eq!(resp.len(), 48, "CapNegResp total length");
        assert_eq!(
            i32::from_le_bytes(resp[12..16].try_into().unwrap()),
            2,
            "receiver=2"
        );
        assert_eq!(
            i32::from_le_bytes(resp[16..20].try_into().unwrap()),
            28,
            "payloadLen=28"
        );
        assert_eq!(&resp[20..24], &[0x01, 0x1A, 0x81, 0x18], "DCMS header");
        assert_eq!(
            i32::from_le_bytes(resp[24..28].try_into().unwrap()),
            1,
            "result=1"
        );
        assert_eq!(
            i32::from_le_bytes(resp[28..32].try_into().unwrap()),
            17,
            "deviceType=17"
        );
        assert_eq!(
            i32::from_le_bytes(resp[32..36].try_into().unwrap()),
            1,
            "peerModemId=1"
        );
    }

    #[test]
    fn ril_handshake_reply_swaps_modem_and_device_ids() {
        let mut req = vec![0u8; 620];
        req[12..16].copy_from_slice(&RECEIVER_RIL.to_le_bytes());
        req[22..24].copy_from_slice(&UNSOL_ID_RIL_HAND_SHAKE.to_le_bytes());
        req[24..28].copy_from_slice(&11i32.to_le_bytes());
        req[28..32].copy_from_slice(&22i32.to_le_bytes());
        req[32] = 0xAA;
        req[160] = 0xBB;
        req[292] = 0xCC;
        req[420] = 0xDD;

        assert!(is_ril_handshake_request(&req), "should detect 620B RIL handshake");
        let reply = build_ril_handshake_reply(&req).unwrap();
        assert_eq!(reply.len(), 620, "reply length");
        assert_eq!(
            i32::from_le_bytes(reply[24..28].try_into().unwrap()),
            22,
            "swapped modemId 24"
        );
        assert_eq!(
            i32::from_le_bytes(reply[28..32].try_into().unwrap()),
            11,
            "swapped modemId 28"
        );
        assert_eq!(reply[32], 0xBB, "swapped outer dst");
        assert_eq!(reply[160], 0xAA, "swapped outer src");
        assert_eq!(reply[292], 0xDD, "swapped inner dst");
        assert_eq!(reply[420], 0xCC, "swapped inner src");
    }

    #[test]
    fn cellular_data_request_and_route_config_request_layout() {
        let on_req = build_cellular_data_request(true);
        let off_req = build_cellular_data_request(false);
        assert_eq!(on_req.len(), 296, "14027 length");
        assert_eq!(
            i32::from_le_bytes(on_req[12..16].try_into().unwrap()),
            4,
            "receiver=4"
        );
        assert_eq!(
            i32::from_le_bytes(on_req[16..20].try_into().unwrap()),
            276,
            "payloadLen=276"
        );
        assert_eq!(
            u32::from_le_bytes(on_req[20..24].try_into().unwrap()),
            14027u32 << 16,
            "unsolId<<16"
        );
        assert_eq!(on_req[292], 1, "isActive=1");
        assert_eq!(off_req[292], 0, "isActive=0");

        let mut ril = vec![0u8; 620];
        let local_netid = b"local-netid";
        let peer_netid = b"peer-netid";
        ril[32..32 + local_netid.len()].copy_from_slice(local_netid);
        ril[160..160 + peer_netid.len()].copy_from_slice(peer_netid);
        let r5502 = build_route_config_request(&ril, "192.168.137.1").unwrap();
        assert_eq!(r5502.len(), 342, "5502 length");
        assert_eq!(
            i32::from_le_bytes(r5502[16..20].try_into().unwrap()),
            322,
            "5502 payloadLen"
        );
        assert_eq!(
            u16::from_le_bytes(r5502[22..24].try_into().unwrap()),
            5502,
            "unsolId=5502"
        );
        assert_eq!(&r5502[32..42], b"peer-netid", "dst netId");
        assert_eq!(&r5502[160..171], b"local-netid", "src netId");
        assert_eq!(&r5502[296..309], b"192.168.137.1", "clientP2pIp slot 1");
        assert_eq!(&r5502[312..325], b"192.168.137.1", "clientRmnetAddr slot 2");
    }

    #[test]
    fn parse_route_ack_and_14026() {
        let mut ack = vec![0u8; 94];
        ack[12..16].copy_from_slice(&RECEIVER_DCP_RSP.to_le_bytes());
        ack[20..22].copy_from_slice(&1u16.to_le_bytes());
        ack[86..90].copy_from_slice(&0i32.to_le_bytes());
        ack[90..94].copy_from_slice(&0i32.to_le_bytes());
        let (param, result) = try_parse_route_ack(&ack).expect("should parse ROUTE_ACK94");
        assert_eq!(param, 0, "route ack param");
        assert_eq!(result, 0, "route ack result");

        let mut rsp14026 = vec![0u8; 300];
        rsp14026[22..24].copy_from_slice(&UNSOL_ID_CELL_DATA_RSP.to_le_bytes());
        rsp14026[292..296].copy_from_slice(&1i32.to_le_bytes());
        rsp14026[296..300].copy_from_slice(&0i32.to_le_bytes());
        let (op, rsp) = try_parse_cellular_data_response(&rsp14026).expect("should parse 14026");
        assert_eq!(op, 1, "14026 op");
        assert_eq!(rsp, 0, "14026 rsp");
    }

    #[test]
    fn parse_cellular_net_info_1332b_extracts_dns_and_mtu() {
        let mut frame = vec![0u8; 1332];
        frame[12..16].copy_from_slice(&RECEIVER_RIL.to_le_bytes());
        frame[22..24].copy_from_slice(&UNSOL_ID_CELL_DATA_INFO.to_le_bytes());
        frame[316..322].copy_from_slice(b"IPV4V6");
        frame[396..402].copy_from_slice(b"rmnet0");
        let addresses = b"10.92.254.109 240e:445:2350:926a:2dbb:f9f4:c12e:4975";
        frame[476..476 + addresses.len()].copy_from_slice(addresses);
        let dns = b"219.146.1.66 219.147.1.66 240e:4e::66 240e:4e:800::66";
        frame[556..556 + dns.len()].copy_from_slice(dns);
        frame[796..800].copy_from_slice(&1400i32.to_le_bytes());

        let info = try_parse_cellular_net_info(&frame)
            .expect("should parse 1332B cellular net info");
        assert_eq!(info.protocol, "IPV4V6", "protocol");
        assert_eq!(info.interface_name, "rmnet0", "interface name");
        assert_eq!(info.ipv4_address, "10.92.254.109", "IPv4 address");
        assert_eq!(info.ipv4_dns_servers.len(), 2, "IPv4 DNS count");
        assert_eq!(info.ipv4_dns_servers[0], "219.146.1.66", "DNS 1");
        assert_eq!(info.ipv4_dns_servers[1], "219.147.1.66", "DNS 2");
        assert_eq!(info.mtu, 1400, "MTU");
    }

    #[test]
    fn format_traffic_bytes_formats_all_ranges() {
        assert_eq!(format_traffic_bytes(-10), "0 B", "negative bytes");
        assert_eq!(format_traffic_bytes(0), "0 B", "zero bytes");
        assert_eq!(format_traffic_bytes(512), "512 B", "bytes range");
        assert_eq!(format_traffic_bytes(1023), "1023 B", "bytes upper bound");
        assert_eq!(format_traffic_bytes(1024), "1.0 KB", "KB lower bound");
        assert_eq!(format_traffic_bytes(1536), "1.5 KB", "KB fraction");
        assert_eq!(
            format_traffic_bytes(1024 * 1024),
            "1.00 MB",
            "MB lower bound"
        );
        assert_eq!(
            format_traffic_bytes((2.5 * 1024.0 * 1024.0) as i64),
            "2.50 MB",
            "MB fraction"
        );
        assert_eq!(
            format_traffic_bytes(1024i64 * 1024 * 1024),
            "1.00 GB",
            "GB lower bound"
        );
        assert_eq!(
            format_traffic_bytes((1.25 * 1024.0 * 1024.0 * 1024.0) as i64),
            "1.25 GB",
            "GB fraction"
        );
    }

    #[test]
    fn is_stale_fenxiang_direct_profile_matches_only_manual_direct_wpa2_profiles() {
        const HIDDEN_XML: &str = r#"<WLANProfile>
  <SSIDConfig><nonBroadcast>true</nonBroadcast></SSIDConfig>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>"#;
        const VISIBLE_XML: &str = r#"<WLANProfile>
  <SSIDConfig><nonBroadcast>false</nonBroadcast></SSIDConfig>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>"#;
        const AUTO_XML: &str = r#"<WLANProfile>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>"#;
        const WPA3_XML: &str = r#"<WLANProfile>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA3SAE</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>"#;

        assert!(
            is_stale_fenxiang_direct_profile(Some("DIRECT-ln-Mate 80"), Some(HIDDEN_XML)),
            "matches hidden manual WPA2PSK/AES DIRECT-*"
        );
        assert!(
            is_stale_fenxiang_direct_profile(Some("DIRECT-qJ-Mate 80"), Some(VISIBLE_XML)),
            "matches visible manual WPA2PSK/AES DIRECT-*"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("C"), Some(HIDDEN_XML)),
            "rejects non-DIRECT SSID"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("HUAWEI Mate 80"), Some(HIDDEN_XML)),
            "rejects normal hotspot SSID"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("DIRECT-ln-Mate 80"), Some(AUTO_XML)),
            "rejects auto-connect profile"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("DIRECT-ln-Mate 80"), Some(WPA3_XML)),
            "rejects non-WPA2PSK profile"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(None, Some(HIDDEN_XML)),
            "rejects null name"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some(""), Some(HIDDEN_XML)),
            "rejects empty name"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("DIRECT-ln-Mate 80"), None),
            "rejects null XML"
        );
        assert!(
            !is_stale_fenxiang_direct_profile(Some("DIRECT-ln-Mate 80"), Some("  ")),
            "rejects blank XML"
        );
    }
}
