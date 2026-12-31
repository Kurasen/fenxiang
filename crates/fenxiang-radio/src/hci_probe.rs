//! Read-only Bluetooth vendor HCI probe.
//!
//! Mirrors `Fenxiang.Radio/BluetoothVendorProbe.cs`:
//! - `BluetoothFindFirstRadio` / `BluetoothFindNextRadio` / `BluetoothGetRadioInfo`
//! - `DeviceIoControl(IOCTL_BTH_HCI_VENDOR_COMMAND = 0x410050)`
//! - probes only opcode 0xFD53 (Android vendor caps, no payload) and
//!   0xFC1E with subcommand 0x00 (MSFT read supported features)
//! - attempts to enable `SeLoadDriverPrivilege`, recording only the Win32 error
//!   code on failure
//! - never outputs Bluetooth addresses or device names

use std::ffi::c_void;
use std::mem::size_of;
use std::time::Instant;

use windows::core::PCWSTR;
use windows::Win32::Devices::Bluetooth::{
    BluetoothFindFirstRadio, BluetoothFindNextRadio, BluetoothFindRadioClose,
    BluetoothGetRadioInfo, BLUETOOTH_FIND_RADIO_PARAMS, BLUETOOTH_RADIO_INFO,
    HBLUETOOTH_RADIO_FIND,
};
use windows::Win32::Foundation::{CloseHandle, GetLastError, LUID, HANDLE, NO_ERROR};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{hresult_of, win32_of, ProbeResult};

pub const VENDOR_IOCTL: u32 = 0x410050;
pub const OPCODE_ANDROID_VENDOR_CAPS: u16 = 0xFD53;
pub const OPCODE_MSFT_EXTENSION: u16 = 0xFC1E;

/// Builds the vendor command wire buffer exactly like the C# reference:
/// `manufacturer(2 LE) | reserved(3) | match=1 | opcode(2 LE) | plen | payload |
/// 01 | 02 | opcode(2 LE)`.
pub fn build_vendor_command_wire(manufacturer_id: u16, opcode: u16, payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; payload.len() + 13];
    wire[0] = (manufacturer_id & 0xFF) as u8;
    wire[1] = (manufacturer_id >> 8) as u8;
    wire[5] = 1; // MatchAnySinglePattern
    wire[6] = (opcode & 0xFF) as u8;
    wire[7] = (opcode >> 8) as u8;
    wire[8] = payload.len() as u8;
    if !payload.is_empty() {
        wire[9..9 + payload.len()].copy_from_slice(payload);
    }
    let tail = 9 + payload.len();
    wire[tail] = 1;
    wire[tail + 1] = 2;
    wire[tail + 2] = (opcode & 0xFF) as u8;
    wire[tail + 3] = (opcode >> 8) as u8;
    wire
}

/// Parses a standard HCI Command Complete response for 0xFD53:
/// `0e paramLen numPkts opLo opHi status maxAdvtInstances ...`.
pub fn parse_android_vendor_caps(response: &[u8], len: usize) -> Option<(u8, u8)> {
    let len = len.min(response.len());
    if len >= 7 && response[0] == 0x0E {
        Some((response[5], response[6]))
    } else {
        None
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct OwnedToken(HANDLE);

impl Drop for OwnedToken {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct RadioFind(HBLUETOOTH_RADIO_FIND);

impl Drop for RadioFind {
    fn drop(&mut self) {
        unsafe {
            let _ = BluetoothFindRadioClose(self.0);
        }
    }
}

struct PrivilegeGuard {
    token: OwnedToken,
    previous: TOKEN_PRIVILEGES,
}

impl Drop for PrivilegeGuard {
    fn drop(&mut self) {
        let previous = self.previous;
        unsafe {
            let _ = AdjustTokenPrivileges(
                self.token.0,
                false,
                Some(&previous),
                size_of::<TOKEN_PRIVILEGES>() as u32,
                None,
                None,
            );
        }
    }
}

fn enable_load_driver_privilege() -> Result<PrivilegeGuard, u32> {
    unsafe {
        let mut raw_token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        )
        .map_err(|e| win32_of(&e))?;
        let token = OwnedToken(raw_token);

        let mut luid = LUID::default();
        let name: Vec<u16> = "SeLoadDriverPrivilege"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        LookupPrivilegeValueW(None, PCWSTR(name.as_ptr()), &mut luid)
            .map_err(|e| win32_of(&e))?;

        let mut desired = TOKEN_PRIVILEGES::default();
        desired.PrivilegeCount = 1;
        desired.Privileges[0].Luid = luid;
        desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        let mut previous = TOKEN_PRIVILEGES::default();
        let mut returned = 0u32;
        AdjustTokenPrivileges(
            token.0,
            false,
            Some(&desired),
            size_of::<TOKEN_PRIVILEGES>() as u32,
            Some(&mut previous),
            Some(&mut returned),
        )
        .map_err(|e| win32_of(&e))?;

        // AdjustTokenPrivileges can return TRUE while last error is
        // ERROR_NOT_ALL_ASSIGNED; mirror the C# reference check.
        let last = GetLastError();
        if last != NO_ERROR {
            return Err(last.0);
        }

        Ok(PrivilegeGuard { token, previous })
    }
}

struct OpcodeProbe {
    ok: bool,
    hresult: Option<u32>,
    error_code: Option<u32>,
    text: String,
}

fn probe_opcode(
    radio: HANDLE,
    manufacturer_id: u16,
    opcode: u16,
    payload: &[u8],
    label: &str,
) -> OpcodeProbe {
    let wire = build_vendor_command_wire(manufacturer_id, opcode, payload);
    let mut response = [0u8; 255];
    let mut returned = 0u32;

    let result = unsafe {
        DeviceIoControl(
            radio,
            VENDOR_IOCTL,
            Some(wire.as_ptr() as *const c_void),
            wire.len() as u32,
            Some(response.as_mut_ptr() as *mut c_void),
            response.len() as u32,
            Some(&mut returned),
            None,
        )
    };

    match result {
        Err(e) => {
            let hr = hresult_of(&e);
            let win = win32_of(&e);
            OpcodeProbe {
                ok: false,
                hresult: Some(hr),
                error_code: Some(win),
                text: format!("{}=failed_win32={}", label, win),
            }
        }
        Ok(()) => {
            let len = (returned as usize).min(response.len());
            let mut text = format!("{}=ok_len={}_hex={}", label, len, hex_upper(&response[..len]));
            if opcode == OPCODE_ANDROID_VENDOR_CAPS {
                if let Some((status, max_advt)) = parse_android_vendor_caps(&response, len) {
                    text.push_str(&format!("_status=0x{:02X}_max_advt={}", status, max_advt));
                }
            }
            OpcodeProbe {
                ok: true,
                hresult: None,
                error_code: None,
                text,
            }
        }
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Runs the read-only probe. Safe to call on any thread; no radio state is
/// modified and no MAC address or device name is included in the result.
pub fn run_read_only_probe() -> ProbeResult {
    let start = Instant::now();
    let mut result = ProbeResult::new("hci");
    let mut parts: Vec<String> = Vec::new();
    let mut first_hresult: Option<u32> = None;
    let mut first_error: Option<u32> = None;
    let mut record_error = |hr: Option<u32>, code: Option<u32>| {
        if first_hresult.is_none() {
            first_hresult = hr;
        }
        if first_error.is_none() {
            first_error = code;
        }
    };

    let _privilege_guard = match enable_load_driver_privilege() {
        Ok(guard) => {
            parts.push("privilege=enabled".to_string());
            Some(guard)
        }
        Err(code) => {
            parts.push(format!("privilege=failed_win32={}", code));
            None
        }
    };

    let params = BLUETOOTH_FIND_RADIO_PARAMS {
        dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32,
    };
    let mut raw_radio = HANDLE::default();
    let find_result = unsafe { BluetoothFindFirstRadio(&params, &mut raw_radio) };

    let find = match find_result {
        Ok(find) => RadioFind(find),
        Err(e) => {
            let hr = hresult_of(&e);
            let code = win32_of(&e);
            parts.push(format!("radios=0"));
            parts.push(format!("find_first_failed_win32={}", code));
            result.status = "no_radio";
            result.hresult = Some(hr);
            result.error_code = Some(code);
            result.detail = parts.join(";");
            result.elapsed_ms = start.elapsed().as_millis() as u64;
            return result;
        }
    };

    let mut radio_slot = Some(OwnedHandle(raw_radio));
    let mut index = 0u32;
    let mut any_radio = false;

    while let Some(radio) = radio_slot.take() {
        any_radio = true;
        let mut info = BLUETOOTH_RADIO_INFO::default();
        info.dwSize = size_of::<BLUETOOTH_RADIO_INFO>() as u32;
        let info_err = unsafe { BluetoothGetRadioInfo(radio.0, &mut info) };
        if info_err != 0 {
            parts.push(format!("radio{}=get_info_failed_win32={}", index, info_err));
            record_error(None, Some(info_err));
        } else {
            // Only manufacturer / LMP subversion are recorded. Address and
            // name from BLUETOOTH_RADIO_INFO are deliberately ignored.
            parts.push(format!(
                "radio{}=manufacturer=0x{:04X}_lmp_subversion=0x{:04X}",
                index, info.manufacturer, info.lmpSubversion
            ));

            let caps = probe_opcode(
                radio.0,
                info.manufacturer,
                OPCODE_ANDROID_VENDOR_CAPS,
                &[],
                "0xFD53",
            );
            if !caps.ok {
                record_error(caps.hresult, caps.error_code);
            }
            parts.push(caps.text);

            let msft = probe_opcode(
                radio.0,
                info.manufacturer,
                OPCODE_MSFT_EXTENSION,
                &[0x00],
                "0xFC1E/00",
            );
            if !msft.ok {
                record_error(msft.hresult, msft.error_code);
            }
            parts.push(msft.text);
        }

        drop(radio);
        index += 1;

        let mut next = HANDLE::default();
        match unsafe { BluetoothFindNextRadio(find.0, &mut next) } {
            Ok(()) => radio_slot = Some(OwnedHandle(next)),
            Err(_) => break,
        }
    }

    drop(find);

    parts.insert(if any_radio { 1 } else { 0 }, format!("radios={}", index));
    result.status = if any_radio { "ok" } else { "no_radio" };
    result.hresult = first_hresult;
    result.error_code = first_error;
    result.detail = parts.join(";");
    result.elapsed_ms = start.elapsed().as_millis() as u64;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_android_vendor_caps_empty_payload() {
        let wire = build_vendor_command_wire(0x000A, OPCODE_ANDROID_VENDOR_CAPS, &[]);
        assert_eq!(
            wire,
            vec![
                0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x53, 0xFD, 0x00, 0x01, 0x02, 0x53, 0xFD
            ]
        );
    }

    #[test]
    fn wire_msft_subcommand_zero() {
        let wire = build_vendor_command_wire(0x000A, OPCODE_MSFT_EXTENSION, &[0x00]);
        assert_eq!(
            wire,
            vec![
                0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1E, 0xFC, 0x01, 0x00, 0x01, 0x02, 0x1E, 0xFC
            ]
        );
    }

    #[test]
    fn wire_encodes_manufacturer_and_opcode_little_endian() {
        let wire = build_vendor_command_wire(0x1234, 0xABCD, &[0x11, 0x22, 0x33]);
        assert_eq!(wire.len(), 16);
        assert_eq!(&wire[0..2], &[0x34, 0x12]);
        assert_eq!(wire[5], 1);
        assert_eq!(&wire[6..8], &[0xCD, 0xAB]);
        assert_eq!(wire[8], 3);
        assert_eq!(&wire[9..12], &[0x11, 0x22, 0x33]);
        assert_eq!(&wire[12..16], &[0x01, 0x02, 0xCD, 0xAB]);
    }

    #[test]
    fn parse_vendor_caps_command_complete() {
        let response = [0x0E, 0x04, 0x01, 0x53, 0xFD, 0x00, 0x07];
        assert_eq!(parse_android_vendor_caps(&response, response.len()), Some((0x00, 0x07)));
    }

    #[test]
    fn parse_vendor_caps_rejects_short_or_wrong_frame() {
        assert_eq!(parse_android_vendor_caps(&[0x0E, 0x04, 0x01], 3), None);
        assert_eq!(parse_android_vendor_caps(&[0x0F, 0, 0, 0, 0, 0, 0], 7), None);
        assert_eq!(parse_android_vendor_caps(&[0x0E, 0x04, 0x01, 0x53, 0xFD, 0x00, 0x07], 2), None);
    }
}
