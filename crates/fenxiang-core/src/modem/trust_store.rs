// SPDX-License-Identifier: MIT
// Clean-room implementation for communication sharing trust state persistence.

use crate::modem::{decode_hex, ModemError};
use crate::protocol::hex_lower;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Persisted trust state created by a one-time PIN bind with a HarmonyOS phone.
/// Its `Display`/`ToString` deliberately redacts every key, credential, UDID and MAC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ModemTrustState {
    pub updated_at_utc: String,
    pub local_udid: String,
    pub local_device_name: String,
    pub local_account_id: String,
    pub local_token_id: i64,
    pub local_user_id: i32,
    pub local_lnn_cred_id: String,
    pub local_tx_cred_id: String,

    pub peer_device_name: String,
    pub peer_udid: String,
    pub peer_network_id: String,
    pub peer_last_lan_ip: String,
    pub peer_last_lan_port: i32,
    pub peer_bt_mac: String,
    pub peer_p2p_mac: String,
    pub peer_lnn_cred_id: String,
    pub peer_tx_cred_id: String,
    pub peer_access_user_sk_id: i32,
    pub peer_access_app_sk_id: i32,

    pub pin_session_key_hex: String,
    pub lnn_psk_hex: String,
    pub tx_psk_hex: String,
}

impl Default for ModemTrustState {
    fn default() -> Self {
        Self {
            updated_at_utc: String::new(),
            local_udid: String::new(),
            local_device_name: "FenxiangPC".to_string(),
            local_account_id: "ohosAnonymousUid".to_string(),
            local_token_id: 100001,
            local_user_id: 100,
            local_lnn_cred_id: "fenxiang_lnn_cred_001".to_string(),
            local_tx_cred_id: "fenxiang_tx_cred_001".to_string(),

            peer_device_name: String::new(),
            peer_udid: String::new(),
            peer_network_id: String::new(),
            peer_last_lan_ip: String::new(),
            peer_last_lan_port: 0,
            peer_bt_mac: String::new(),
            peer_p2p_mac: String::new(),
            peer_lnn_cred_id: String::new(),
            peer_tx_cred_id: String::new(),
            peer_access_user_sk_id: 0,
            peer_access_app_sk_id: 0,

            pin_session_key_hex: String::new(),
            lnn_psk_hex: String::new(),
            tx_psk_hex: String::new(),
        }
    }
}

impl ModemTrustState {
    /// True when all fields required for router-less Classic BT RFCOMM reconnect are present.
    pub fn is_complete_for_br_connect(&self) -> bool {
        !self.local_udid.trim().is_empty()
            && !self.local_lnn_cred_id.trim().is_empty()
            && !self.peer_lnn_cred_id.trim().is_empty()
            && self.peer_access_user_sk_id > 0
            && is_valid_hex_key32(&self.pin_session_key_hex)
            && Self::try_parse_mac48(Some(&self.peer_bt_mac)).is_some()
    }

    /// True when all fields required for LAN TCP SKId reconnect are present.
    pub fn is_complete_for_lan_connect(&self) -> bool {
        !self.local_udid.trim().is_empty()
            && !self.local_lnn_cred_id.trim().is_empty()
            && !self.peer_lnn_cred_id.trim().is_empty()
            && self.peer_access_user_sk_id > 0
            && is_valid_hex_key32(&self.pin_session_key_hex)
            && !self.peer_last_lan_ip.trim().is_empty()
            && self.peer_last_lan_port > 0
            && self.peer_last_lan_port <= 65535
    }

    /// Parses a colon/dash/bare 48-bit Bluetooth MAC string into a `u64`.
    pub fn try_parse_mac48(mac_text: Option<&str>) -> Option<u64> {
        let mac_text = mac_text?;
        if mac_text.trim().is_empty() {
            return None;
        }

        let hex = mac_text
            .replace(':', "")
            .replace('-', "");
        let hex = hex.trim();
        if hex.chars().count() != 12 {
            return None;
        }
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }

        let value = u64::from_str_radix(hex, 16).ok()?;
        if value == 0 {
            return None;
        }
        Some(value)
    }
}

impl fmt::Display for ModemTrustState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ModemTrustState {{ Peer = {}, HasBt = {}, HasLan = {}, ReadyForBr = {}, secrets = redacted }}",
            self.peer_device_name,
            csharp_bool(ModemTrustState::try_parse_mac48(Some(&self.peer_bt_mac)).is_some()),
            csharp_bool(!self.peer_last_lan_ip.trim().is_empty()),
            csharp_bool(self.is_complete_for_br_connect())
        )
    }
}

fn csharp_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn is_valid_hex_key32(hex: &str) -> bool {
    if hex.trim().is_empty() || hex.chars().count() != 64 {
        return false;
    }
    match decode_hex(hex) {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}

const STATE_FIELD_NAMES: &[&str] = &[
    "updatedAtUtc",
    "localUdid",
    "localDeviceName",
    "localAccountId",
    "localTokenId",
    "localUserId",
    "localLnnCredId",
    "localTxCredId",
    "peerDeviceName",
    "peerUdid",
    "peerNetworkId",
    "peerLastLanIp",
    "peerLastLanPort",
    "peerBtMac",
    "peerP2pMac",
    "peerLnnCredId",
    "peerTxCredId",
    "peerAccessUserSkId",
    "peerAccessAppSkId",
    "pinSessionKeyHex",
    "lnnPskHex",
    "txPskHex",
];

/// Atomic JSON store for [`ModemTrustState`].
#[derive(Debug, Clone)]
pub struct ModemTrustStore {
    file_path: PathBuf,
}

impl ModemTrustStore {
    pub fn new(file_path: &str) -> Result<Self, ModemError> {
        if file_path.trim().is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or whitespace.",
                "filePath",
            ));
        }
        Ok(Self {
            file_path: get_full_path(file_path),
        })
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    pub fn exists(&self) -> bool {
        self.file_path.is_file()
    }

    /// Loads the persisted trust state, or returns `None` when missing or invalid.
    pub fn load(&self) -> Option<ModemTrustState> {
        if !self.exists() {
            return None;
        }

        let bytes = fs::read(&self.file_path).ok()?;
        let mut text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(stripped) = text.strip_prefix('\u{FEFF}') {
            text = stripped.to_string();
        }
        if text.trim().is_empty() {
            return None;
        }

        deserialize_state(&text)
    }

    /// Atomically saves `state` using a temp file and overwrite move.
    pub fn save(&self, state: &mut ModemTrustState) -> Result<(), ModemError> {
        if let Some(dir) = self.file_path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir).map_err(|e| ModemError::io(e.to_string()))?;
            }
        }

        state.updated_at_utc = format_utc_o(SystemTime::now());
        let json = serde_json::to_string_pretty(state)
            .map_err(|e| ModemError::invalid_data(e.to_string()))?;
        let mut temp_os = self.file_path.clone().into_os_string();
        temp_os.push(".tmp-");
        temp_os.push(new_guid_n());
        let temp = PathBuf::from(temp_os);

        let result: std::io::Result<()> = (|| {
            fs::write(&temp, json.as_bytes())?;
            fs::rename(&temp, &self.file_path)?;
            Ok(())
        })();

        // Best-effort cleanup of temporary file.
        if temp.exists() {
            let _ = fs::remove_file(&temp);
        }

        result.map_err(|e| ModemError::io(e.to_string()))
    }

    /// Deletes the trust state file if present.
    pub fn delete(&self) -> Result<(), ModemError> {
        if self.exists() {
            fs::remove_file(&self.file_path)
                .map_err(|e| ModemError::io(e.to_string()))?;
        }
        Ok(())
    }

    /// Generates a unique 64-char uppercase hex UDID prefixed with `FE00`.
    pub fn generate_local_udid() -> String {
        let mut bytes = vec![0u8; 30];
        OsRng.fill_bytes(&mut bytes);
        let mut out = String::with_capacity(64);
        out.push_str("FE00");
        for byte in bytes {
            out.push_str(&format!("{:02X}", byte));
        }
        out
    }
}

fn deserialize_state(json: &str) -> Option<ModemTrustState> {
    let value: Value = serde_json::from_str(json).ok()?;
    let obj = value.as_object()?;
    let mut normalized = Map::new();
    for field in STATE_FIELD_NAMES {
        if let Some((_, field_value)) = obj
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(field))
        {
            normalized.insert((*field).to_string(), field_value.clone());
        }
    }
    serde_json::from_value(Value::Object(normalized)).ok()
}

fn new_guid_n() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn get_full_path(input: &str) -> PathBuf {
    let path = Path::new(input);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn format_utc_o(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_seconds = duration.as_secs() as i64;
    let nanos = duration.subsec_nanos();
    let days = total_seconds.div_euclid(86_400);
    let seconds_of_day = total_seconds.rem_euclid(86_400);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    let fraction7 = nanos / 100;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}+00:00",
        year, month, day, hour, minute, second, fraction7
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

// Keep hex_lower linked for GUID-style lowercase helpers if needed.
#[allow(dead_code)]
fn _unused_hex_lower(bytes: &[u8]) -> String {
    hex_lower(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 16];
            OsRng.fill_bytes(&mut bytes);
            let name: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
            let path = std::env::temp_dir()
                .join("_fenxiang_testtmp")
                .join(name);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn combine(&self, part: &str) -> String {
            self.path.join(part).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn atomic_save_load_delete_and_to_string_redacts_secrets() {
        let tmp = TempDir::new();
        let store = ModemTrustStore::new(&tmp.combine("modem_trust.json")).unwrap();
        assert!(!store.exists(), "store initially absent");
        assert!(store.load().is_none(), "load missing returns null");

        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let key_hex = hex_lower(&key_bytes);
        let synthetic_bt_mac = ["02", "11", "22", "33", "44", "55"].join(":");
        let mut state = ModemTrustState {
            local_udid: ModemTrustStore::generate_local_udid(),
            peer_device_name: "Mate 80".to_string(),
            peer_bt_mac: synthetic_bt_mac.clone(),
            peer_lnn_cred_id: "peer-cred-id".to_string(),
            peer_access_user_sk_id: 1996915956,
            pin_session_key_hex: key_hex.clone(),
            ..Default::default()
        };
        // Keep the local binding mutable for Save's UpdatedAtUtc write.
        let _ = &mut state;
        assert!(state.is_complete_for_br_connect(), "state should be ready for BR");

        let redacted = state.to_string();
        assert!(
            !redacted.to_lowercase().contains(&key_hex.to_lowercase()),
            "ToString must redact key"
        );
        assert!(
            !redacted.to_lowercase().contains("02:11:22"),
            "ToString must redact BT MAC"
        );
        assert!(
            redacted.contains("Mate 80"),
            "ToString should include peer name"
        );

        store.save(&mut state).unwrap();
        assert!(store.exists(), "store exists after save");
        let loaded = store.load().expect("loaded state");
        assert_eq!(loaded.local_udid, state.local_udid, "local UDID persisted");
        assert_eq!(loaded.pin_session_key_hex, key_hex, "key persisted");
        let mac48 = ModemTrustState::try_parse_mac48(Some(&loaded.peer_bt_mac))
            .expect("MAC parse");
        assert_eq!(mac48, 0x021122334455u64, "MAC value");

        store.delete().unwrap();
        assert!(!store.exists(), "store deleted");

        // Keep temp cleanup deterministic even if an assertion early-returns.
        let _ = Duration::from_secs(0);
    }
}
