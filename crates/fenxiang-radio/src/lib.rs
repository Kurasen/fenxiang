//! Windows RF proof-of-concept crate for the Fenxiang Rust rewrite.
//!
//! This crate intentionally contains only read-only / probe oriented code:
//! - `hci_probe`: read-only Bluetooth vendor command probing via
//!   `IOCTL_BTH_HCI_VENDOR_COMMAND` (0x410050).
//! - `ble_advertiser`: WinRT `BluetoothLEAdvertisementPublisher` probe.
//! - `wifi_direct`: WinRT `WiFiDirectAdvertisementPublisher` autonomous GO probe.

pub mod ble_advertiser;
pub mod hci_probe;
pub mod wifi_direct;

use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

/// Structured, privacy-safe result of one radio probe.
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub module: &'static str,
    pub status: &'static str,
    pub elapsed_ms: u64,
    pub hresult: Option<u32>,
    pub error_code: Option<u32>,
    pub detail: String,
}

impl ProbeResult {
    pub fn new(module: &'static str) -> Self {
        Self {
            module,
            status: "failed",
            elapsed_ms: 0,
            hresult: None,
            error_code: None,
            detail: String::new(),
        }
    }

    pub fn to_json_line(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"module\":\"");
        out.push_str(self.module);
        out.push_str("\",\"status\":\"");
        out.push_str(self.status);
        out.push_str("\",\"elapsed_ms\":");
        out.push_str(&self.elapsed_ms.to_string());
        out.push_str(",\"hresult\":");
        match self.hresult {
            Some(v) => out.push_str(&format!("\"0x{:08X}\"", v)),
            None => out.push_str("null"),
        }
        out.push_str(",\"error_code\":");
        match self.error_code {
            Some(v) => out.push_str(&format!("\"0x{:08X}\"", v)),
            None => out.push_str("null"),
        }
        out.push_str(",\"detail\":\"");
        for c in self.detail.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push_str("\"}");
        out
    }
}

/// Internal failure shape used by async WinRT probes.
#[derive(Debug)]
pub(crate) struct ProbeFailure {
    pub status: &'static str,
    pub hresult: Option<u32>,
    pub error_code: Option<u32>,
    pub detail: String,
}

impl ProbeFailure {
    pub(crate) fn from_winrt(err: windows::core::Error, context: &str) -> Self {
        let hr = hresult_of(&err);
        let win = win32_of(&err);
        Self {
            status: "failed",
            hresult: Some(hr),
            error_code: Some(win),
            detail: format!("{}_win32={}", context, win),
        }
    }

    pub(crate) fn simple(status: &'static str, error_code: Option<u32>, detail: String) -> Self {
        Self {
            status,
            hresult: None,
            error_code,
            detail,
        }
    }
}

impl From<windows::core::Error> for ProbeFailure {
    fn from(err: windows::core::Error) -> Self {
        Self::from_winrt(err, "windows_error")
    }
}

pub(crate) fn hresult_of(err: &windows::core::Error) -> u32 {
    err.code().0 as u32
}

/// Extracts the raw Win32 error code from a windows-rs error when it is
/// wrapped as `HRESULT_FROM_WIN32`; otherwise returns the HRESULT itself.
pub(crate) fn win32_of(err: &windows::core::Error) -> u32 {
    let hr = err.code().0 as u32;
    if (hr & 0xFFFF_0000) == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

pub(crate) fn init_winrt() -> Result<(), windows::core::Error> {
    match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
        Ok(()) => Ok(()),
        // RPC_E_CHANGED_MODE: COM is already initialized with another model.
        Err(e) if (e.code().0 as u32) == 0x8001_0106 => Ok(()),
        Err(e) => Err(e),
    }
}
