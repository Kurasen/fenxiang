//! Port of Fenxiang.Core.Modem.

pub mod dmodem_protocol;
pub mod modem_crypto;
pub mod softbus_modem_framing;
pub mod trust_store;

use std::fmt;

/// Error hierarchy mirroring the exceptions thrown by the C# Modem helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModemError {
    Argument(String),
    ArgumentOutOfRange(String),
    InvalidData(String),
    InvalidOperation(String),
    Cryptographic(String),
    Io(String),
}

impl ModemError {
    pub fn argument(message: impl AsRef<str>, param_name: &str) -> Self {
        ModemError::Argument(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    pub fn argument_plain(message: impl Into<String>) -> Self {
        ModemError::Argument(message.into())
    }

    pub fn argument_out_of_range(
        message: impl AsRef<str>,
        param_name: &str,
        actual: impl fmt::Display,
    ) -> Self {
        ModemError::ArgumentOutOfRange(format!(
            "{} (Parameter '{}')\nActual value was {}.",
            message.as_ref(),
            param_name,
            actual
        ))
    }

    pub fn invalid_data(message: impl Into<String>) -> Self {
        ModemError::InvalidData(message.into())
    }

    pub fn invalid_operation(message: impl Into<String>) -> Self {
        ModemError::InvalidOperation(message.into())
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        ModemError::Cryptographic(message.into())
    }

    pub fn io(message: impl Into<String>) -> Self {
        ModemError::Io(message.into())
    }
}

impl fmt::Display for ModemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModemError::Argument(m)
            | ModemError::ArgumentOutOfRange(m)
            | ModemError::InvalidData(m)
            | ModemError::InvalidOperation(m)
            | ModemError::Cryptographic(m)
            | ModemError::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ModemError {}

impl From<std::io::Error> for ModemError {
    fn from(e: std::io::Error) -> Self {
        ModemError::Io(e.to_string())
    }
}

pub(crate) fn json_quote(value: &str) -> String {
    serde_json::to_string(value).expect("JSON string serialization cannot fail")
}

/// Minimal ordered JSON builder used to match System.Text.Json member order.
pub(crate) enum JsonValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Raw(String),
    Array(Vec<JsonValue>),
}

impl JsonValue {
    pub(crate) fn render(&self) -> String {
        match self {
            JsonValue::Str(value) => json_quote(value),
            JsonValue::Int(value) => value.to_string(),
            JsonValue::Bool(value) => {
                if *value {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            JsonValue::Raw(value) => value.clone(),
            JsonValue::Array(items) => {
                let rendered: Vec<String> = items.iter().map(|i| i.render()).collect();
                format!("[{}]", rendered.join(","))
            }
        }
    }
}

pub(crate) fn json_object(fields: Vec<(&str, JsonValue)>) -> String {
    let mut out = String::from("{");
    for (index, (key, value)) in fields.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(key));
        out.push(':');
        out.push_str(&value.render());
    }
    out.push('}');
    out
}

pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>, ModemError> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(ModemError::invalid_data("Hex string has an odd length."));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, ModemError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ModemError::invalid_data(
            "The input is not a valid Hex string.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use crate::ipc::{
        ModemStatusSnapshot, ServiceIpcResponse, ServiceModemDisconnectEvent,
        ServiceStatusSnapshot,
    };

    #[test]
    fn service_ipc_protocol_modem_status_snapshot_round_trip() {
        let disconnect = ServiceModemDisconnectEvent {
            sequence: 3,
            rx_bytes: 8192,
            tx_bytes: 1024,
            duration_seconds: 125,
            peer_device_name: "Mate 80".to_string(),
            reason: Some("已断开通信共享".to_string()),
        };
        let response = ServiceIpcResponse {
            ok: true,
            modem_disconnect: Some(disconnect.clone()),
            status: Some(ServiceStatusSnapshot {
                running: true,
                modem_disconnect_sequence: 3,
                last_modem_disconnect: Some(disconnect),
                modem: Some(ModemStatusSnapshot {
                    state: "connected".to_string(),
                    bound: true,
                    ready_for_bluetooth: true,
                    peer_device_name: "Mate 80".to_string(),
                    transport_mode: "BR+P2P".to_string(),
                    peer_p2p_ip: "192.168.137.71".to_string(),
                    dns_summary: "219.146.1.66, 219.147.1.66".to_string(),
                    mtu: 1400,
                    rx_bytes: 4096,
                    tx_bytes: 2048,
                    message: "已通过蓝牙触发共享网络".to_string(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let json = serde_json::to_string(&response).unwrap();
        let decoded: ServiceIpcResponse = serde_json::from_str(&json).unwrap();
        let decoded_status = decoded.status.as_ref().expect("decoded status");
        let m = decoded_status.modem.as_ref().expect("decoded modem snapshot");
        assert_eq!(m.state, "connected", "modem state");
        assert!(m.bound, "modem bound");
        assert!(m.ready_for_bluetooth, "modem BR ready");
        assert_eq!(m.peer_device_name, "Mate 80", "modem peer name");
        assert_eq!(m.transport_mode, "BR+P2P", "modem transport");
        assert_eq!(m.peer_p2p_ip, "192.168.137.71", "modem gateway");
        assert_eq!(m.mtu, 1400, "modem MTU");
        assert_eq!(m.rx_bytes, 4096, "modem rx");
        assert_eq!(m.tx_bytes, 2048, "modem tx");
        assert_eq!(
            decoded_status.modem_disconnect_sequence, 3,
            "modem disconnect seq"
        );
        let last_disconnect = decoded_status
            .last_modem_disconnect
            .as_ref()
            .expect("last modem disconnect");
        assert_eq!(last_disconnect.rx_bytes, 8192, "last modem disconnect rx");
        assert_eq!(last_disconnect.tx_bytes, 1024, "last modem disconnect tx");
        assert_eq!(
            last_disconnect.duration_seconds, 125,
            "last modem disconnect duration"
        );
        assert_eq!(
            last_disconnect.peer_device_name, "Mate 80",
            "last modem disconnect peer"
        );
        let response_disconnect = decoded
            .modem_disconnect
            .as_ref()
            .expect("response modem disconnect");
        assert_eq!(response_disconnect.sequence, 3, "response modem disconnect seq");
    }
}
