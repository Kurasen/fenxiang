use crate::protocol::ccmp::{
    decode_control_frame, decode_ea, encode_ea, encode_frame, CcmpControlFrame, CcmpFrame,
};
use crate::protocol::control_crypto::{
    aes_cfb128, decode_records, encode_mode_two_control,
};
use crate::protocol::{hex_upper, ProtocolError, ProtocolResult};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const GO_INFO_HEADER: i32 = 33;
pub const NOTIFY_START_P2P_TAG: i32 = 9;
pub const MAX_REQUEST_BYTES: usize = 512;
pub const WIFI_ABILITY_HEADER: i32 = 4;

const MAX_SSID_BYTES: usize = 32;
const PASSPHRASE_BYTES: usize = 8;
const MAC_BYTES: usize = 6;
const NEWLINE: u8 = 0x0a;
const MARKER: &[u8] = b"##";
const VERSION_MARKER: &[u8] = b"##version:5##";

const CHANNELS_24_GHZ_TABLE: [i32; 13] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const CHANNELS_5_GHZ_TABLE: [i32; 9] = [36, 40, 44, 48, 149, 153, 157, 161, 165];

const SUPPORT_5G_FLAG: u8 = 0x80;
const PC_FLAG: u8 = 0x40;
const PC_REQUEST_FLAG: u8 = 0x20;

/// Validated GoInfo credentials for an in-memory receive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoInfo {
    pub ssid: Vec<u8>,
    pub passphrase: Vec<u8>,
    pub mac6: Vec<u8>,
    pub ipv4: String,
    pub channel: i32,
    pub port: i32,
}

impl std::fmt::Display for GoInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GoInfo(ssid_bytes={}, passphrase_bytes={}, mac={}, ipv4={}, channel={}, port={})",
            self.ssid.len(),
            self.passphrase.len(),
            crate::protocol::hex_lower(&self.mac6),
            self.ipv4,
            self.channel,
            self.port
        )
    }
}

/// Parsed Wi-Fi ability advertised by the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiAbilityInfo {
    pub common_resource_ability: i32,
    pub channel_type: i32,
    pub properties: Vec<(i32, i32)>,
    pub channels_24_ghz: Vec<i32>,
    pub channels_5_ghz: Vec<i32>,
    pub peer_flags: u8,
}

impl WifiAbilityInfo {
    pub fn is_support_5g(&self) -> bool {
        (self.peer_flags & SUPPORT_5G_FLAG) != 0
    }

    pub fn is_pc(&self) -> bool {
        (self.peer_flags & PC_FLAG) != 0
    }

    pub fn is_pc_request(&self) -> bool {
        (self.peer_flags & PC_REQUEST_FLAG) != 0
    }
}

impl std::fmt::Display for WifiAbilityInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let props: Vec<String> = self
            .properties
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        let ch24: Vec<String> = self.channels_24_ghz.iter().map(|v| v.to_string()).collect();
        let ch5: Vec<String> = self.channels_5_ghz.iter().map(|v| v.to_string()).collect();
        write!(
            f,
            "WifiAbility(common=0x{:x}, chType={}, 5g={}, pc={}, pcReq={}, flags=0x{:02x}, ch24=[{}], ch5=[{}], props=[{}])",
            self.common_resource_ability,
            self.channel_type,
            csharp_bool(self.is_support_5g()),
            csharp_bool(self.is_pc()),
            csharp_bool(self.is_pc_request()),
            self.peer_flags,
            ch24.join(","),
            ch5.join(","),
            props.join(",")
        )
    }
}

fn csharp_bool(v: bool) -> &'static str {
    if v {
        "True"
    } else {
        "False"
    }
}

/// Encodes the NotifyPeerToStartP2P request as a Mode-2 control frame.
pub fn encode_notify_start_p2p_request(
    local_summary6: &[u8],
    context32: &[u8],
    seed16: &[u8],
) -> ProtocolResult<Vec<u8>> {
    if local_summary6.len() != 6 {
        return Err(ProtocolError::argument(
            "Notify-start summary must contain six bytes",
            "localSummary6",
        ));
    }
    check_mode_two_inputs(context32, seed16)?;

    let summary_hex = hex_upper(local_summary6);
    let body = summary_hex.into_bytes();
    let plain = encode_frame(&CcmpFrame::new(NOTIFY_START_P2P_TAG, body))?;
    let wire = encode_mode_two_control(&plain, context32, seed16, GO_INFO_HEADER)?;
    if wire.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::unsupported(
            "Notify-start request exceeds the local request budget",
        ));
    }
    Ok(wire)
}

/// Serializes the legacy GO text exactly like `p2p.encode_go_info`.
pub fn encode_go_info_text(
    ssid: &[u8],
    passphrase: &[u8],
    mac6: &[u8],
    ipv4: Option<&str>,
    channel: i32,
    port: i32,
) -> ProtocolResult<Vec<u8>> {
    let canonical_ipv4 = validate_go_info(ssid, passphrase, mac6, ipv4, channel, port)?;
    let frequency = frequency_for_channel(channel);
    let mac_text = format_mac(mac6);

    let mut out = Vec::new();
    out.extend_from_slice(canonical_ipv4.as_bytes());
    out.extend_from_slice(MARKER);
    out.extend_from_slice(ssid);
    out.push(NEWLINE);
    out.extend_from_slice(mac_text.as_bytes());
    out.push(NEWLINE);
    out.extend_from_slice(passphrase);
    out.push(NEWLINE);
    out.extend_from_slice(frequency.to_string().as_bytes());
    out.extend_from_slice(VERSION_MARKER);
    out.extend_from_slice(port.to_string().as_bytes());
    Ok(out)
}

/// Encodes the full GoInfo request as a header-33 Mode-2 control frame.
#[allow(clippy::too_many_arguments)]
pub fn encode_go_info_request(
    ssid: &[u8],
    passphrase: &[u8],
    mac6: &[u8],
    ipv4: Option<&str>,
    channel: i32,
    port: i32,
    context32: &[u8],
    seed16: &[u8],
) -> ProtocolResult<Vec<u8>> {
    check_mode_two_inputs(context32, seed16)?;
    let text = encode_go_info_text(ssid, passphrase, mac6, ipv4, channel, port)?;
    let plain = encode_frame(&CcmpFrame::new(3, text))?;
    let wire = encode_mode_two_control(&plain, context32, seed16, GO_INFO_HEADER)?;
    if wire.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::unsupported(
            "GoInfo request exceeds the local request budget",
        ));
    }
    Ok(wire)
}

/// Strictly decodes a received header-33 GoInfo frame (plaintext or Mode-2).
pub fn decode_go_info(control_frame_bytes: &[u8], context32: &[u8]) -> ProtocolResult<GoInfo> {
    if context32.len() != 32 {
        return Err(ProtocolError::argument(
            "Mode-2 decoding requires a negotiated 32-byte context",
            "context32",
        ));
    }

    let frame = decode_control_frame(control_frame_bytes)?;
    if frame.header != GO_INFO_HEADER {
        return Err(ProtocolError::unsupported(
            "GoInfo must use the captured header-33 envelope",
        ));
    }

    let plain = decrypt_go_info_payload(&frame, context32)?;
    let records = decode_records(&plain).map_err(|e| {
        ProtocolError::unsupported(format!("Malformed GoInfo TLV records: {}", e))
    })?;

    if records.len() != 1 || records[0].kind != 3 {
        return Err(ProtocolError::unsupported(
            "GoInfo must contain one kind-3 text record",
        ));
    }
    parse_go_info_text(&records[0].body)
}

fn check_mode_two_inputs(context32: &[u8], seed16: &[u8]) -> ProtocolResult<()> {
    if context32.len() != 32 {
        return Err(ProtocolError::argument(
            "GoInfo/notify request requires a 32-byte context",
            "context32",
        ));
    }
    if seed16.len() != 16 {
        return Err(ProtocolError::argument(
            "GoInfo/notify request requires a 16-byte seed",
            "seed16",
        ));
    }
    Ok(())
}

fn decrypt_go_info_payload(frame: &CcmpControlFrame, context32: &[u8]) -> ProtocolResult<Vec<u8>> {
    if frame.metadata.kind == 0 && frame.metadata.body.is_empty() {
        return Ok(frame.payload.clone());
    }
    if frame.metadata.kind != 2 {
        return Err(ProtocolError::unsupported(
            "GoInfo must use plaintext or Mode-2 metadata",
        ));
    }

    let metadata = decode_records(&frame.metadata.body).map_err(|e| {
        ProtocolError::unsupported(format!("Malformed GoInfo Mode-2 metadata: {}", e))
    })?;

    if metadata.len() != 1 || metadata[0].kind != 1 || metadata[0].body.len() != 16 {
        return Err(ProtocolError::unsupported(
            "Mode-2 GoInfo requires one inner type-1 16-byte seed",
        ));
    }

    let seed16 = &metadata[0].body;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&seed16[..8])
        .map_err(|e| ProtocolError::crypto(e.to_string()))?;
    mac.update(context32);
    let key = mac.finalize().into_bytes();
    aes_cfb128(&frame.payload, &key, seed16, true)
}

fn malformed_go_info() -> ProtocolError {
    ProtocolError::unsupported("GoInfo text is malformed")
}

fn parse_go_info_text(text: &[u8]) -> ProtocolResult<GoInfo> {
    let ip_end = match index_of_sequence(text, MARKER, 0) {
        Some(v) if v >= 1 => v,
        _ => return Err(malformed_go_info()),
    };
    let ipv4 = String::from_utf8_lossy(&text[..ip_end]).into_owned();
    let (canonical_ipv4, address) =
        try_parse_ipv4(&ipv4).ok_or_else(malformed_go_info)?;
    if is_forbidden_ipv4(&address) {
        return Err(malformed_go_info());
    }

    let mut cursor = ip_end + MARKER.len();
    let newline = index_of_byte(text, NEWLINE, cursor).ok_or_else(malformed_go_info)?;
    let ssid = text[cursor..newline].to_vec();
    cursor = newline + 1;

    let newline = index_of_byte(text, NEWLINE, cursor).ok_or_else(malformed_go_info)?;
    let mac_text = text[cursor..newline].to_vec();
    cursor = newline + 1;

    let newline = index_of_byte(text, NEWLINE, cursor).ok_or_else(malformed_go_info)?;
    let passphrase = text[cursor..newline].to_vec();
    cursor = newline + 1;

    let suffix = index_of_sequence(text, VERSION_MARKER, cursor).ok_or_else(malformed_go_info)?;
    let frequency_text = &text[cursor..suffix];
    let port_text = &text[suffix + VERSION_MARKER.len()..];

    if ssid.is_empty() || ssid.len() > MAX_SSID_BYTES || contains_delimiter(&ssid) {
        return Err(malformed_go_info());
    }
    let mac6_array =
        try_parse_mac(&mac_text).ok_or_else(malformed_go_info)?;
    if is_forbidden_mac(&mac6_array) {
        return Err(malformed_go_info());
    }
    if passphrase.len() != PASSPHRASE_BYTES || !is_printable_ascii(&passphrase) {
        return Err(malformed_go_info());
    }
    let frequency = try_parse_decimal(frequency_text, true).ok_or_else(malformed_go_info)?;
    let port = try_parse_decimal(port_text, false).ok_or_else(malformed_go_info)?;
    if !(1..=65535).contains(&port) {
        return Err(malformed_go_info());
    }
    let channel = channel_for_frequency(frequency)?;

    Ok(GoInfo {
        ssid,
        passphrase,
        mac6: mac6_array.to_vec(),
        ipv4: canonical_ipv4,
        channel,
        port,
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_go_info(
    ssid: &[u8],
    passphrase: &[u8],
    mac6: &[u8],
    ipv4: Option<&str>,
    channel: i32,
    port: i32,
) -> ProtocolResult<String> {
    if ssid.is_empty() || ssid.len() > MAX_SSID_BYTES {
        return Err(ProtocolError::argument(
            "GO SSID must contain 1..32 bytes",
            "ssid",
        ));
    }
    if passphrase.len() != PASSPHRASE_BYTES {
        return Err(ProtocolError::argument(
            "GO passphrase must contain exactly eight bytes",
            "passphrase",
        ));
    }
    if mac6.len() != MAC_BYTES {
        return Err(ProtocolError::argument(
            "GO MAC must contain six bytes",
            "mac6",
        ));
    }
    if contains_delimiter(ssid) || contains_delimiter(passphrase) {
        return Err(ProtocolError::argument_plain(
            "GO string contains a reserved delimiter",
        ));
    }
    if !is_printable_ascii(passphrase) {
        return Err(ProtocolError::argument(
            "GO passphrase must contain printable ASCII",
            "passphrase",
        ));
    }
    if is_forbidden_mac(mac6) {
        return Err(ProtocolError::argument(
            "GO MAC must be a nonzero unicast address",
            "mac6",
        ));
    }
    let ipv4 = match ipv4 {
        Some(v) => v,
        None => {
            return Err(ProtocolError::Argument(
                "Value cannot be null. (Parameter 'ipv4')".to_string(),
            ))
        }
    };
    let (canonical_ipv4, address) = try_parse_ipv4(ipv4).ok_or_else(|| {
        ProtocolError::argument("GO IPv4 address must be canonical dotted-quad text", "ipv4")
    })?;
    if is_forbidden_ipv4(&address) {
        return Err(ProtocolError::argument(
            "GO IPv4 address cannot be used for a peer listener",
            "ipv4",
        ));
    }
    if !(0..=255).contains(&channel) {
        return Err(ProtocolError::argument(
            "GO channel must fit in one byte",
            "channel",
        ));
    }
    if !(1..=65535).contains(&port) {
        return Err(ProtocolError::argument(
            "GO listener port must fit in a nonzero uint16",
            "port",
        ));
    }
    Ok(canonical_ipv4)
}

fn contains_delimiter(value: &[u8]) -> bool {
    for index in 0..value.len() {
        if matches!(value[index], 0x00 | 0x0a | 0x0d) {
            return true;
        }
        if index + 1 < value.len() && value[index] == b'#' && value[index + 1] == b'#' {
            return true;
        }
    }
    false
}

fn is_printable_ascii(value: &[u8]) -> bool {
    value.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

fn is_forbidden_mac(mac6: &[u8]) -> bool {
    let all_zero = mac6.iter().all(|&b| b == 0);
    all_zero || (mac6[0] & 1) != 0
}

fn is_forbidden_ipv4(address: &[u8; 4]) -> bool {
    (address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0)
        || address[0] == 127
        || (224..=239).contains(&address[0])
}

fn frequency_for_channel(channel: i32) -> i32 {
    if (1..=13).contains(&channel) {
        2407 + (5 * channel)
    } else if (34..=165).contains(&channel) {
        5000 + (5 * channel)
    } else {
        -1
    }
}

fn channel_for_frequency(frequency: i32) -> ProtocolResult<i32> {
    if frequency == -1 {
        return Ok(0);
    }
    if (2407..=2472).contains(&frequency) && (frequency - 2407) % 5 == 0 {
        return Ok((frequency - 2407) / 5);
    }
    if (5170..=5825).contains(&frequency) && (frequency - 5000) % 5 == 0 {
        return Ok((frequency - 5000) / 5);
    }
    Err(malformed_go_info())
}

fn format_mac(mac6: &[u8]) -> String {
    let hex = crate::protocol::hex_lower(mac6);
    let bytes = hex.as_bytes();
    let mut chars = [0u8; 17];
    for index in 0..6 {
        chars[index * 3] = bytes[index * 2];
        chars[index * 3 + 1] = bytes[index * 2 + 1];
        if index < 5 {
            chars[index * 3 + 2] = b':';
        }
    }
    String::from_utf8(chars.to_vec()).unwrap()
}

fn try_parse_mac(text: &[u8]) -> Option<[u8; 6]> {
    if text.len() != 17 {
        return None;
    }
    let mut mac6 = [0u8; 6];
    for index in 0..6 {
        if index < 5 && text[index * 3 + 2] != b':' {
            return None;
        }
        let high = hex_value(text[index * 3]);
        let low = hex_value(text[index * 3 + 1]);
        if high < 0 || low < 0 {
            return None;
        }
        mac6[index] = ((high << 4) | low) as u8;
    }
    Some(mac6)
}

fn hex_value(value: u8) -> i32 {
    if value.is_ascii_digit() {
        (value - b'0') as i32
    } else if (b'a'..=b'f').contains(&value) {
        (value - b'a' + 10) as i32
    } else if (b'A'..=b'F').contains(&value) {
        (value - b'A' + 10) as i32
    } else {
        -1
    }
}

fn try_parse_ipv4(text: &str) -> Option<(String, [u8; 4])> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut address = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 {
            return None;
        }
        if bytes.len() > 1 && bytes[0] == b'0' {
            return None;
        }
        let mut value: i32 = 0;
        for &c in bytes {
            if !c.is_ascii_digit() {
                return None;
            }
            value = (value * 10) + (c - b'0') as i32;
        }
        if value > 255 {
            return None;
        }
        address[index] = value as u8;
    }
    let canonical = format!(
        "{}.{}.{}.{}",
        address[0], address[1], address[2], address[3]
    );
    Some((canonical, address))
}

fn try_parse_decimal(text: &[u8], allow_negative: bool) -> Option<i32> {
    if text.is_empty() {
        return None;
    }
    let negative = text[0] == b'-';
    let mut cursor = 0usize;
    if negative {
        if !allow_negative || text.len() == 1 {
            return None;
        }
        cursor = 1;
    }

    let digits = &text[cursor..];
    if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
        return None;
    }

    let mut magnitude: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        magnitude = (magnitude * 10) + (b - b'0') as i64;
        if magnitude > i32::MAX as i64 {
            return None;
        }
    }
    let value = if negative {
        -(magnitude as i32)
    } else {
        magnitude as i32
    };
    Some(value)
}

fn index_of_byte(data: &[u8], value: u8, start: usize) -> Option<usize> {
    if start >= data.len() {
        return None;
    }
    data[start..].iter().position(|&b| b == value).map(|i| i + start)
}

fn index_of_sequence(data: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    if start >= data.len() || data.len() - start < needle.len() {
        return None;
    }
    (start..=data.len() - needle.len()).find(|&index| &data[index..index + needle.len()] == needle)
}

/// Strictly decodes a received header-4 Wi-Fi ability frame (Mode-2 only).
pub fn decode_wifi_ability(
    control_frame_bytes: &[u8],
    context32: &[u8],
) -> ProtocolResult<WifiAbilityInfo> {
    if context32.len() != 32 {
        return Err(ProtocolError::argument(
            "Mode-2 decoding requires a negotiated 32-byte context",
            "context32",
        ));
    }

    let frame = decode_control_frame(control_frame_bytes)?;
    if frame.header != WIFI_ABILITY_HEADER {
        return Err(ProtocolError::unsupported(
            "WifiAbility must use the header-4 envelope",
        ));
    }

    let plain = decrypt_go_info_payload(&frame, context32)?;
    let outer = decode_records(&plain).map_err(|e| {
        ProtocolError::unsupported(format!("Malformed WifiAbility outer records: {}", e))
    })?;

    if outer.len() != 1 || outer[0].kind != 1 {
        return Err(ProtocolError::unsupported(
            "WifiAbility must contain one kind-1 outer record",
        ));
    }

    let outer_body = &outer[0].body;
    let mut cursor = 0usize;
    let (first, next) = decode_ea(outer_body, cursor)?.ok_or_else(|| {
        ProtocolError::unsupported(
            "WifiAbility outer record is missing its leading property",
        )
    })?;
    cursor = next;

    let (common_resource_ability, channel_type) = if first == 101 {
        let (common, next) = decode_ea(outer_body, cursor)?.ok_or_else(|| {
            ProtocolError::unsupported(
                "WifiAbility is missing the common resource ability",
            )
        })?;
        cursor = next;
        let (channel_type, next) = decode_ea(outer_body, cursor)?.ok_or_else(|| {
            ProtocolError::unsupported("WifiAbility is missing the channel type")
        })?;
        cursor = next;
        (common, channel_type)
    } else {
        (0, first)
    };

    let inner = decode_records(&outer_body[cursor..]).map_err(|e| {
        ProtocolError::unsupported(format!("Malformed WifiAbility inner records: {}", e))
    })?;

    if inner.len() != 1 || inner[0].kind != 3 {
        return Err(ProtocolError::unsupported(
            "WifiAbility must contain one kind-3 inner record",
        ));
    }

    let body = &inner[0].body;
    let mut properties: Vec<(i32, i32)> = Vec::new();
    let mut channels24: Vec<i32> = Vec::new();
    let mut channels5: Vec<i32> = Vec::new();
    let mut has_peer = false;
    let mut peer_flags: u8 = 0;
    let mut inner_cursor = 0usize;

    while inner_cursor < body.len() {
        let (id, next) = decode_ea(body, inner_cursor)?.ok_or_else(|| {
            ProtocolError::unsupported(
                "WifiAbility inner record has a truncated identifier",
            )
        })?;
        inner_cursor = next;

        if id == 13 {
            if inner_cursor + 14 > body.len() || body[inner_cursor] != 0x0d {
                return Err(ProtocolError::unsupported(
                    "WifiAbility peer summary is malformed",
                ));
            }
            peer_flags = body[inner_cursor + 13];
            inner_cursor += 14;
            has_peer = true;
            continue;
        }

        let (value, next) = decode_ea(body, inner_cursor)?.ok_or_else(|| {
            ProtocolError::unsupported("WifiAbility inner record has a truncated value")
        })?;
        inner_cursor = next;
        properties.push((id, value));
        if id == 5 {
            add_channel_bits(value, &CHANNELS_5_GHZ_TABLE, &mut channels5);
        } else if id == 12 {
            add_channel_bits(value, &CHANNELS_24_GHZ_TABLE, &mut channels24);
        }
    }

    if !has_peer {
        return Err(ProtocolError::unsupported(
            "WifiAbility is missing the peer summary record",
        ));
    }

    Ok(WifiAbilityInfo {
        common_resource_ability,
        channel_type,
        properties,
        channels_24_ghz: channels24,
        channels_5_ghz: channels5,
        peer_flags,
    })
}

/// Encodes the header-4 Wi-Fi ability request as a Mode-2 control frame.
#[allow(clippy::too_many_arguments)]
pub fn encode_wifi_ability_request(
    local_summary6: &[u8],
    peer_summary6: &[u8],
    actual_role: i32,
    expect_role: i32,
    prop15_value: i32,
    peer_flags: u8,
    context32: &[u8],
    seed16: &[u8],
    common_resource_ability: i32,
    channel_type: i32,
) -> ProtocolResult<Vec<u8>> {
    if local_summary6.len() != 6 {
        return Err(ProtocolError::argument(
            "Local summary must contain six bytes",
            "localSummary6",
        ));
    }
    if peer_summary6.len() != 6 {
        return Err(ProtocolError::argument(
            "Peer summary must contain six bytes",
            "peerSummary6",
        ));
    }
    check_mode_two_inputs(context32, seed16)?;

    let mut inner = Vec::new();
    for (id, value) in [
        (14, 0),
        (15, prop15_value),
        (1, 0),
        (2, 0),
        (3, 1),
        (4, 1),
        (6, 1),
        (12, 0x1fff),
        (5, 0x1ff),
        (7, 0),
        (9, actual_role),
        (11, 0),
        (10, expect_role),
        (17, 1),
        (18, 0),
    ] {
        write_ea_pair(&mut inner, id, value)?;
    }
    inner.extend_from_slice(&encode_ea(13)?);
    inner.push(0x0d);
    inner.extend_from_slice(local_summary6);
    inner.extend_from_slice(peer_summary6);
    inner.push(peer_flags);

    let inner_frame = encode_frame(&CcmpFrame::new(3, inner))?;

    let mut outer = Vec::new();
    outer.extend_from_slice(&encode_ea(101)?);
    outer.extend_from_slice(&encode_ea(common_resource_ability)?);
    outer.extend_from_slice(&encode_ea(channel_type)?);
    outer.extend_from_slice(&inner_frame);

    let plain = encode_frame(&CcmpFrame::new(1, outer))?;
    encode_mode_two_control(&plain, context32, seed16, WIFI_ABILITY_HEADER)
}

/// Encodes the header-4 AP-conflict acknowledgement as a Mode-2 control frame.
pub fn encode_ap_conflict_ack(context32: &[u8], seed16: &[u8]) -> ProtocolResult<Vec<u8>> {
    check_mode_two_inputs(context32, seed16)?;

    let mut body = Vec::new();
    body.extend_from_slice(&encode_ea(3)?);
    body.extend_from_slice(&encode_ea(2)?);
    let plain = encode_frame(&CcmpFrame::new(2, body))?;
    encode_mode_two_control(&plain, context32, seed16, WIFI_ABILITY_HEADER)
}

/// Best-effort, never-throwing description of a control frame.
pub fn describe_control_frame(control_frame_bytes: &[u8], context32: &[u8]) -> String {
    match describe_control_frame_inner(control_frame_bytes, context32) {
        Ok(text) => text,
        Err(ex) => format!(
            "raw_len={} err={}",
            control_frame_bytes.len(),
            ex.type_name()
        ),
    }
}

fn describe_control_frame_inner(
    control_frame_bytes: &[u8],
    context32: &[u8],
) -> ProtocolResult<String> {
    let frame = decode_control_frame(control_frame_bytes)?;
    let plain = if context32.len() == 32 && frame.metadata.kind == 2 {
        decrypt_go_info_payload(&frame, context32)?
    } else {
        frame.payload.clone()
    };

    let records = match decode_records(&plain) {
        Ok(r) => r,
        Err(e) if e.is_argument_exception() => {
            return Ok(format!(
                "header={} meta={} plain_len={} types=[]",
                frame.header,
                frame.metadata.kind,
                plain.len()
            ));
        }
        Err(e) => return Err(e),
    };

    let type_parts: Vec<String> = records.iter().map(|r| r.kind.to_string()).collect();
    let types = type_parts.join(",");

    if frame.header == WIFI_ABILITY_HEADER {
        let strict_error = match decode_wifi_ability(control_frame_bytes, context32) {
            Ok(ability) => {
                return Ok(format!(
                    "header={} meta={} types=[{}] {}",
                    frame.header, frame.metadata.kind, types, ability
                ));
            }
            Err(ex) if ex.is_argument_exception() => Some(ex.message().to_string()),
            Err(ex) => return Err(ex),
        };

        if strict_error.is_some() && records.len() == 1 && records[0].kind == 2 {
            let eas = collect_eas(&records[0].body);
            return Ok(format!(
                "header={} meta={} types=[{}] plain_len={} ea=[{}]",
                frame.header,
                frame.metadata.kind,
                types,
                plain.len(),
                eas.join(",")
            ));
        }

        if strict_error.is_some() && records.len() == 1 && records[0].kind == 1 {
            let loose = describe_wifi_ability_loose(&records[0].body, strict_error.unwrap());
            return Ok(format!(
                "header={} meta={} types=[{}] plain_len={} {}",
                frame.header,
                frame.metadata.kind,
                types,
                plain.len(),
                loose
            ));
        }
    }

    if frame.header == GO_INFO_HEADER && records.len() == 1 && matches!(records[0].kind, 3 | 10) {
        let info = parse_go_info_text(&records[0].body)?;
        return Ok(format!(
            "header={} meta={} tag={} GoInfo(ipv4={}, channel={}, port={}, ssid_bytes={}, pass_bytes={})",
            frame.header,
            frame.metadata.kind,
            records[0].kind,
            info.ipv4,
            info.channel,
            info.port,
            info.ssid.len(),
            info.passphrase.len()
        ));
    }

    Ok(format!(
        "header={} meta={} plain_len={} types=[{}]",
        frame.header,
        frame.metadata.kind,
        plain.len(),
        types
    ))
}

fn collect_eas(ea_body: &[u8]) -> Vec<String> {
    let mut eas = Vec::new();
    let mut ea_cursor = 0usize;
    while ea_cursor < ea_body.len() {
        let value = match decode_ea(ea_body, ea_cursor) {
            Ok(Some((v, next))) => {
                ea_cursor = next;
                v
            }
            _ => break,
        };
        eas.push(value.to_string());
    }
    eas
}

fn describe_wifi_ability_loose(outer_body: &[u8], strict_err: String) -> String {
    let mut prefix = Vec::new();
    let mut cursor = 0usize;
    let first: Option<i32> = match decode_ea(outer_body, cursor) {
        Ok(Some((v, next))) => {
            cursor = next;
            Some(v)
        }
        _ => None,
    };

    if let Some(value) = first {
        prefix.push(value.to_string());
        if value == 101 {
            for index in 1..3 {
                if cursor >= outer_body.len() && index >= 3 {
                    break;
                }
                if cursor >= outer_body.len() {
                    break;
                }
                match decode_ea(outer_body, cursor) {
                    Ok(Some((v, next))) => {
                        cursor = next;
                        prefix.push(v.to_string());
                    }
                    _ => break,
                }
            }
        }
    }

    let mut inner = Vec::new();
    let mut props = Vec::new();
    if let Ok(records) = decode_records(&outer_body[cursor..]) {
        for record in records {
            if record.kind != 3 {
                continue;
            }
            let body = &record.body;
            let mut inner_cursor = 0usize;
            while inner_cursor < body.len() {
                let id = match decode_ea(body, inner_cursor) {
                    Ok(Some((v, next))) => {
                        inner_cursor = next;
                        v
                    }
                    _ => break,
                };

                if id == 13 {
                    if body.len() - inner_cursor < 14 {
                        inner.push(format!("13=(rem={})", body.len() - inner_cursor));
                        break;
                    }
                    inner.push(format!(
                        "13=(marker=0x{:02x},flags=0x{:02x})",
                        body[inner_cursor],
                        body[inner_cursor + 13]
                    ));
                    inner_cursor += 14;
                    continue;
                }

                match decode_ea(body, inner_cursor) {
                    Ok(Some((value, next))) => {
                        inner_cursor = next;
                        props.push(format!("{}={}", id, value));
                    }
                    _ => {
                        props.push(format!("{}=?", id));
                        break;
                    }
                }
            }
        }
    }

    format!(
        "prefix=[{}] inner=[{}] props=[{}] strict_err={}",
        prefix.join(","),
        inner.join(","),
        props.join(","),
        strict_err
    )
}

fn write_ea_pair(out: &mut Vec<u8>, id: i32, value: i32) -> ProtocolResult<()> {
    out.extend_from_slice(&encode_ea(id)?);
    out.extend_from_slice(&encode_ea(value)?);
    Ok(())
}

fn add_channel_bits(mask: i32, table: &[i32], channels: &mut Vec<i32>) {
    for (index, &channel) in table.iter().enumerate() {
        if (mask & (1 << index)) != 0 {
            channels.push(channel);
        }
    }
}
