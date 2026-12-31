//! Intel modern Bluetooth extended-advertising HCI backend.
//!
//! Mirrors `Fenxiang.Radio/IntelHciAdvertiser.cs`:
//! vendor IOCTL `0x410050`, vendor opcode `0xFC3B`, two advertising
//! instances, high controller handles 8..10 with fallback to 1..3,
//! mode-dependent 100..150 ms / 30..50 ms cadence and `TxPower=0x7F`.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::Mutex;

use fenxiang_core::protocol::ble_adv::{BleAdvertisementConfig, BLE_LEGACY_MAX_PAYLOAD};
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

use crate::ble_advertiser::BleAdvertiser;
use crate::error::{RadioError, RadioFailureReason};
use crate::win32_of;

pub const VENDOR_IOCTL: u32 = 0x410050;
pub const VENDOR_OPCODE: u16 = 0xFC3B;
pub const INTEL_MANUFACTURER: u16 = 2;

pub const PASSIVE_INTERVAL_MIN_UNITS: u16 = 160; // 100 ms
pub const PASSIVE_INTERVAL_MAX_UNITS: u16 = 240; // 150 ms
pub const ACTIVE_WAKE_INTERVAL_MIN_UNITS: u16 = 48; // 30 ms
pub const ACTIVE_WAKE_INTERVAL_MAX_UNITS: u16 = 80; // 50 ms
pub const EVENT_PROPERTIES: u16 = 0x13;
pub const PREFERRED_HIGH_HANDLE_OFFSET: u8 = 7;
pub const TX_POWER_NO_PREFERENCE: u8 = 0x7F;

pub const BACKEND_NAME: &str = "intel_hci";

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

/// Wraps one vendor payload into the `IOCTL_BTH_HCI_VENDOR_COMMAND` wire form.
pub fn wrap_payload(payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; payload.len() + 13];
    wire[0] = 2;
    wire[5] = 1;
    wire[6] = (VENDOR_OPCODE & 0xFF) as u8;
    wire[7] = (VENDOR_OPCODE >> 8) as u8;
    wire[8] = payload.len() as u8;
    wire[9..9 + payload.len()].copy_from_slice(payload);
    let tail = 9 + payload.len();
    wire[tail] = 1;
    wire[tail + 1] = 2;
    wire[tail + 2] = (VENDOR_OPCODE & 0xFF) as u8;
    wire[tail + 3] = (VENDOR_OPCODE >> 8) as u8;
    wire
}

/// Intel modern advertising-parameters command payload (0x36).
pub fn modern_params(
    id: u8,
    interval_min_units: u16,
    interval_max_units: u16,
    sid: u8,
) -> Vec<u8> {
    let mut value = vec![0u8; 28];
    value[0] = 0x36;
    value[1] = 0x20;
    value[2] = 25;
    value[3] = id;
    value[4] = (EVENT_PROPERTIES & 0xFF) as u8;
    value[5] = (EVENT_PROPERTIES >> 8) as u8;
    value[6] = (interval_min_units & 0xFF) as u8;
    value[7] = (interval_min_units >> 8) as u8;
    value[8] = 0;
    value[9] = (interval_max_units & 0xFF) as u8;
    value[10] = (interval_max_units >> 8) as u8;
    value[11] = 0;
    value[12] = 7;
    value[22] = TX_POWER_NO_PREFERENCE;
    value[23] = 1;
    value[25] = 1;
    value[26] = sid & 0x0F;
    value
}

/// Intel modern data command payload (0x37 advertising / 0x38 scan response).
pub fn modern_data(command: u8, id: u8, raw: &[u8]) -> Vec<u8> {
    let mut value = vec![0u8; 38];
    value[0] = command;
    value[1] = 0x20;
    value[2] = (raw.len() + 4) as u8;
    value[3] = id;
    value[4] = 3;
    value[6] = raw.len() as u8;
    value[7..7 + raw.len()].copy_from_slice(raw);
    value
}

/// Intel 0x39 enable command payload.
pub fn enable_payload(id: u8, on: bool) -> Vec<u8> {
    vec![0x39, 0x20, 6, if on { 1 } else { 0 }, 1, id, 0, 0, 0]
}

/// Intel 0x3C remove command payload.
pub fn remove_payload(id: u8) -> Vec<u8> {
    vec![0x3C, 0x20, 1, id]
}

/// Validates an HCI advertisement configuration like `IntelHciAdvertiser.ValidateConfig`.
pub fn validate_config(config: &BleAdvertisementConfig) -> Result<(), RadioError> {
    if config.instances.is_empty() || config.instances.len() > 3 {
        return Err(RadioError::invalid_configuration(
            "Intel advertising requires one to three distinct instances.",
        ));
    }
    if config.summary6.len() != 6 {
        return Err(RadioError::invalid_configuration(
            "The advertisement summary must contain six bytes.",
        ));
    }
    let mut ids = std::collections::HashSet::new();
    for instance in &config.instances {
        if !(1..=3).contains(&instance.instance_id) || !ids.insert(instance.instance_id) {
            return Err(RadioError::invalid_configuration(
                "Advertising instance ids must be distinct values in 1..3.",
            ));
        }
        validate_section(&instance.advertising, "advertising")?;
        validate_section(&instance.scan_response, "scan_response")?;
    }
    Ok(())
}

/// Mirrors the probe's AD-section checks: at most 31 bytes, internally
/// consistent AD records, and only zero padding after the terminator.
pub fn validate_section(section: &[u8], param_name: &str) -> Result<(), RadioError> {
    if section.len() > BLE_LEGACY_MAX_PAYLOAD {
        return Err(RadioError::invalid_configuration(format!(
            "A BLE AD section cannot exceed 31 bytes ({param_name})."
        )));
    }
    let mut i = 0usize;
    while i < section.len() {
        let size = section[i] as usize;
        if size == 0 {
            for &b in &section[i..] {
                if b != 0 {
                    return Err(RadioError::invalid_configuration(format!(
                        "Nonzero bytes follow the AD terminator ({param_name})."
                    )));
                }
            }
            break;
        }
        if i + size + 1 > section.len() {
            return Err(RadioError::invalid_configuration(format!(
                "Malformed BLE AD section ({param_name})."
            )));
        }
        i += size + 1;
    }
    Ok(())
}

/// Parses one HCI Command Complete event for `opcode` at `start..end`.
pub fn try_complete_event(
    data: &[u8],
    start: usize,
    end: usize,
    opcode: u16,
) -> Option<u8> {
    if end > data.len() || start + 6 > end || start >= data.len() {
        return None;
    }
    if data[start] != 0x0E || data[start + 1] < 4 {
        return None;
    }
    if start + 2 + data[start + 1] as usize != end {
        return None;
    }
    if data[start + 3] != (opcode & 0xFF) as u8 || data[start + 4] != (opcode >> 8) as u8 {
        return None;
    }
    Some(data[start + 5])
}

/// Accepts either the raw HCI event returned by the Intel driver or the
/// Windows vendor-event notification envelope, then unwraps the nested
/// modern-control completion event (0x2036/37/38/39/3C).
pub fn decode_response(response: &[u8]) -> Option<u8> {
    let mut start = 0usize;
    let mut end = response.len();
    let outer_status;

    if let Some(status) = try_complete_event(response, 0, end, VENDOR_OPCODE) {
        outer_status = status;
    } else {
        if response.len() < 18 {
            return None;
        }
        let size = u32::from_le_bytes([
            response[8],
            response[9],
            response[10],
            response[11],
        ]);
        if size < 6 || size > (response.len() - 12) as u32 {
            return None;
        }
        start = 12;
        end = start + size as usize;
        outer_status = try_complete_event(response, start, end, VENDOR_OPCODE)?;
    }

    if outer_status != 0 {
        return Some(outer_status);
    }

    let nested = start + 6;
    if nested + 6 > end {
        return None;
    }
    let inner_opcode = (response[nested + 3] as u16) | ((response[nested + 4] as u16) << 8);
    if !matches!(inner_opcode, 0x2036 | 0x2037 | 0x2038 | 0x2039 | 0x203C) {
        return None;
    }
    try_complete_event(response, nested, end, inner_opcode)
}

// ---- Win32 handle newtypes -------------------------------------------------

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

struct RadioFind(HBLUETOOTH_RADIO_FIND);

impl Drop for RadioFind {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = BluetoothFindRadioClose(self.0);
            }
        }
    }
}

struct PrivilegeGuard {
    token: HANDLE,
    previous: TOKEN_PRIVILEGES,
    adjusted: bool,
}

impl Drop for PrivilegeGuard {
    fn drop(&mut self) {
        unsafe {
            if self.adjusted && !self.token.is_invalid() {
                let restore = self.previous;
                let _ = AdjustTokenPrivileges(
                    self.token,
                    false,
                    Some(&restore),
                    size_of::<TOKEN_PRIVILEGES>() as u32,
                    None,
                    None,
                );
            }
            if !self.token.is_invalid() {
                let _ = CloseHandle(self.token);
            }
        }
    }
}

struct Inner {
    find: Option<RadioFind>,
    radio: Option<OwnedHandle>,
    privilege: Option<PrivilegeGuard>,
    owned_instances: Vec<u8>,
    started: bool,
    disposed: bool,
}

impl Inner {
    fn cleanup(&mut self) {
        self.disable_and_remove_owned_instances();
        self.radio = None;
        self.find = None;
        self.privilege = None;
        self.owned_instances.clear();
        self.started = false;
    }

    fn disable_and_remove_owned_instances(&mut self) {
        if self.radio.is_some() {
            let ids = self.owned_instances.clone();
            for id in ids {
                let disabled = self.send(&enable_payload(id, false)).is_ok();
                if disabled {
                    let _ = self.send(&remove_payload(id));
                }
            }
        }
        self.owned_instances.clear();
    }

    fn send(&self, payload: &[u8]) -> Result<(), RadioError> {
        let radio = match &self.radio {
            Some(h) => h.0,
            None => {
                return Err(RadioError::ioctl_failed(
                    "The Bluetooth radio handle is not open.",
                    ERROR_ACCESS_DENIED as i32,
                ))
            }
        };
        let request = wrap_payload(payload);
        let mut response = [0u8; 255];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                radio,
                VENDOR_IOCTL,
                Some(request.as_ptr() as *const c_void),
                request.len() as u32,
                Some(response.as_mut_ptr() as *mut c_void),
                response.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        if let Err(e) = ok {
            let error = win32_of(&e);
            if error == ERROR_ACCESS_DENIED {
                return Err(RadioError::access_denied(
                    "The Bluetooth vendor IOCTL was denied.",
                    error as i32,
                ));
            }
            return Err(RadioError::ioctl_failed(
                format!("DeviceIoControl(0x{:x}) failed (Win32 error {}).", VENDOR_IOCTL, error),
                error as i32,
            ));
        }
        if returned as usize > response.len() {
            return Err(RadioError::ioctl_failed(
                "The Bluetooth driver returned an invalid response length.",
                0,
            ));
        }
        let controller_status = decode_response(&response[..returned as usize]).ok_or_else(|| {
            RadioError::ioctl_failed(
                format!(
                    "The Bluetooth driver returned an unrecognized response to vendor command 0x{:02x}.",
                    payload.first().copied().unwrap_or(0)
                ),
                0,
            )
        })?;
        if controller_status != 0 {
            return Err(RadioError::ioctl_failed(
                format!(
                    "The Bluetooth controller rejected vendor command 0x{:02x} (status 0x{:02x}).",
                    payload.first().copied().unwrap_or(0),
                    controller_status
                ),
                0,
            ));
        }
        Ok(())
    }

    fn try_send_cleanup_command(&self, payload: &[u8]) -> Result<(), RadioError> {
        let radio = match &self.radio {
            Some(h) => h.0,
            None => return Ok(()),
        };
        let request = wrap_payload(payload);
        let mut response = [0u8; 255];
        let mut returned = 0u32;
        let result = unsafe {
            DeviceIoControl(
                radio,
                VENDOR_IOCTL,
                Some(request.as_ptr() as *const c_void),
                request.len() as u32,
                Some(response.as_mut_ptr() as *mut c_void),
                response.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        match result {
            Err(e) => {
                let error = win32_of(&e);
                if error == ERROR_ACCESS_DENIED {
                    return Err(RadioError::access_denied(
                        "The Bluetooth vendor IOCTL was denied.",
                        error as i32,
                    ));
                }
                Ok(())
            }
            Ok(()) => {
                if returned as usize <= response.len() {
                    let _ = decode_response(&response[..returned as usize]);
                }
                Ok(())
            }
        }
    }

    fn try_reclaim_instance(&self, id: u8) {
        let _ = self.try_send_cleanup_command(&enable_payload(id, false));
        let _ = self.try_send_cleanup_command(&remove_payload(id));
    }
}

fn enable_load_driver_privilege(inner: &mut Inner) -> Result<(), RadioError> {
    unsafe {
        let mut luid = LUID::default();
        let name: Vec<u16> = "SeLoadDriverPrivilege"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        LookupPrivilegeValueW(None, PCWSTR(name.as_ptr()), &mut luid).map_err(|e| {
            RadioError::access_denied(
                "The SeLoadDriverPrivilege LUID could not be resolved.",
                win32_of(&e) as i32,
            )
        })?;

        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| {
            RadioError::access_denied(
                "The current process token could not be opened.",
                win32_of(&e) as i32,
            )
        })?;

        let mut desired = TOKEN_PRIVILEGES::default();
        desired.PrivilegeCount = 1;
        desired.Privileges[0].Luid = luid;
        desired.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut returned = 0u32;
        if let Err(e) = AdjustTokenPrivileges(
            token,
            false,
            Some(&desired),
            size_of::<TOKEN_PRIVILEGES>() as u32,
            Some(&mut previous),
            Some(&mut returned),
        ) {
            let _ = CloseHandle(token);
            return Err(RadioError::access_denied(
                "SeLoadDriverPrivilege could not be enabled for the current process.",
                win32_of(&e) as i32,
            ));
        }

        let adjust_error = GetLastError();
        if adjust_error != NO_ERROR {
            let code = adjust_error.0;
            let _ = CloseHandle(token);
            let message = if code == ERROR_NOT_ALL_ASSIGNED {
                "The current Windows token does not hold SeLoadDriverPrivilege; run elevated."
            } else {
                "SeLoadDriverPrivilege was not granted to the current process."
            };
            return Err(RadioError::access_denied(message, code as i32));
        }

        inner.privilege = Some(PrivilegeGuard {
            token,
            previous,
            adjusted: true,
        });
        Ok(())
    }
}

fn select_intel_radio(inner: &mut Inner) -> Result<(), RadioError> {
    let params = BLUETOOTH_FIND_RADIO_PARAMS {
        dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32,
    };
    let mut raw_radio = HANDLE::default();
    let find_result = unsafe { BluetoothFindFirstRadio(&params, &mut raw_radio) };
    let find = match find_result {
        Ok(find) => RadioFind(find),
        Err(e) => {
            let error = win32_of(&e);
            if error == ERROR_ACCESS_DENIED {
                return Err(RadioError::access_denied(
                    "The Bluetooth radio enumeration was denied.",
                    error as i32,
                ));
            }
            return Err(RadioError::new(
                RadioFailureReason::IntelDriverNotFound,
                "No Bluetooth radio was found.",
            ));
        }
    };
    inner.find = Some(find);
    inner.radio = Some(OwnedHandle(raw_radio));

    let mut denied = false;
    loop {
        let current = match &inner.radio {
            Some(h) => h.0,
            None => break,
        };
        let mut info = BLUETOOTH_RADIO_INFO::default();
        info.dwSize = size_of::<BLUETOOTH_RADIO_INFO>() as u32;
        let info_error = unsafe { BluetoothGetRadioInfo(current, &mut info) };
        if info_error == 0 && info.manufacturer == INTEL_MANUFACTURER {
            return Ok(());
        }
        if info_error == ERROR_ACCESS_DENIED {
            denied = true;
        }

        inner.radio = None;
        let find_handle = match &inner.find {
            Some(f) => f.0,
            None => break,
        };
        let mut next = HANDLE::default();
        match unsafe { BluetoothFindNextRadio(find_handle, &mut next) } {
            Ok(()) => inner.radio = Some(OwnedHandle(next)),
            Err(_) => break,
        }
    }

    inner.privilege = None;
    inner.radio = None;
    inner.find = None;
    if denied {
        return Err(RadioError::access_denied(
            "The Bluetooth radio information query was denied.",
            ERROR_ACCESS_DENIED as i32,
        ));
    }
    Err(RadioError::new(
        RadioFailureReason::IntelDriverNotFound,
        "No Intel Bluetooth radio (manufacturer id 2) is installed.",
    ))
}

fn start_instances(
    inner: &mut Inner,
    config: &BleAdvertisementConfig,
    interval_min_units: u16,
    interval_max_units: u16,
    handle_offset: u8,
) -> Result<(), RadioError> {
    let ids: Vec<_> = config.instances.iter().map(|i| i.instance_id).collect();
    for (index, instance) in config.instances.iter().enumerate() {
        let logical = ids[index] as u8;
        let handle = logical.checked_add(handle_offset).ok_or_else(|| {
            RadioError::invalid_configuration("Advertising handle overflow.")
        })?;
        let sid = (logical.wrapping_sub(1)) & 0x0F;

        inner.try_reclaim_instance(handle);
        inner.send(&modern_params(handle, interval_min_units, interval_max_units, sid))?;
        inner.owned_instances.push(handle);
        inner.send(&modern_data(0x37, handle, &instance.advertising))?;
        inner.send(&modern_data(0x38, handle, &instance.scan_response))?;
        inner.send(&enable_payload(handle, true))?;
    }
    Ok(())
}

/// Intel Bluetooth extended-advertising backend.
pub struct IntelHciAdvertiser {
    inner: Mutex<Inner>,
}

impl Default for IntelHciAdvertiser {
    fn default() -> Self {
        Self::new()
    }
}

impl IntelHciAdvertiser {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                find: None,
                radio: None,
                privilege: None,
                owned_instances: Vec::new(),
                started: false,
                disposed: false,
            }),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().map(|s| s.started).unwrap_or(false)
    }

    pub fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        validate_config(config)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RadioError::new(RadioFailureReason::IoctlFailed, "state poisoned"))?;
        if inner.disposed {
            return Err(RadioError::invalid_configuration(
                "IntelHciAdvertiser was disposed.",
            ));
        }
        if inner.started {
            return Err(RadioError::invalid_configuration(
                "Intel HCI advertising is already running.",
            ));
        }

        let result = (|| -> Result<(), RadioError> {
            enable_load_driver_privilege(&mut inner)?;
            select_intel_radio(&mut inner)?;

            let (interval_min, interval_max) = if config.active_wake {
                (ACTIVE_WAKE_INTERVAL_MIN_UNITS, ACTIVE_WAKE_INTERVAL_MAX_UNITS)
            } else {
                (PASSIVE_INTERVAL_MIN_UNITS, PASSIVE_INTERVAL_MAX_UNITS)
            };

            let high = start_instances(
                &mut inner,
                config,
                interval_min,
                interval_max,
                PREFERRED_HIGH_HANDLE_OFFSET,
            );
            if let Err(e) = high {
                if e.reason() == RadioFailureReason::IoctlFailed {
                    inner.disable_and_remove_owned_instances();
                    start_instances(&mut inner, config, interval_min, interval_max, 0)?;
                } else {
                    return Err(e);
                }
            }
            inner.started = true;
            Ok(())
        })();

        if result.is_err() {
            inner.cleanup();
        }
        result
    }

    pub fn try_keepalive(&mut self) -> bool {
        let inner = match self.inner.lock() {
            Ok(s) => s,
            Err(_) => return false,
        };
        if inner.disposed || !inner.started || inner.radio.is_none() || inner.owned_instances.is_empty() {
            return false;
        }
        let ids = inner.owned_instances.clone();
        for id in ids {
            if inner.send(&enable_payload(id, true)).is_err() {
                return false;
            }
        }
        true
    }

    pub fn stop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.cleanup();
        }
    }

    pub fn dispose(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            if inner.disposed {
                return;
            }
            inner.disposed = true;
            inner.cleanup();
        }
    }
}

impl BleAdvertiser for IntelHciAdvertiser {
    fn is_running(&self) -> bool {
        IntelHciAdvertiser::is_running(self)
    }

    fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        IntelHciAdvertiser::start(self, config)
    }

    fn stop(&mut self) {
        IntelHciAdvertiser::stop(self)
    }

    fn try_keepalive(&mut self) -> bool {
        IntelHciAdvertiser::try_keepalive(self)
    }
}

impl Drop for IntelHciAdvertiser {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.disposed = true;
            inner.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_payload_has_expected_envelope() {
        let wire = wrap_payload(&[0x39, 0x20, 6, 1, 1, 0x0A, 0, 0, 0]);
        assert_eq!(wire.len(), 22);
        assert_eq!(wire[0], 2);
        assert_eq!(wire[5], 1);
        assert_eq!(&wire[6..8], &[0x3B, 0xFC]);
        assert_eq!(wire[8], 9);
        assert_eq!(&wire[9..18], &[0x39, 0x20, 6, 1, 1, 0x0A, 0, 0, 0]);
        assert_eq!(&wire[18..22], &[1, 2, 0x3B, 0xFC]);
    }

    #[test]
    fn modern_params_encodes_cadence_and_handle() {
        let params = modern_params(8, ACTIVE_WAKE_INTERVAL_MIN_UNITS, ACTIVE_WAKE_INTERVAL_MAX_UNITS, 0);
        assert_eq!(params.len(), 28);
        assert_eq!(&params[0..4], &[0x36, 0x20, 25, 8]);
        assert_eq!(&params[4..6], &[0x13, 0x00]);
        assert_eq!(&params[6..8], &48u16.to_le_bytes());
        assert_eq!(&params[9..11], &80u16.to_le_bytes());
        assert_eq!(params[12], 7);
        assert_eq!(params[22], TX_POWER_NO_PREFERENCE);
        assert_eq!(params[23], 1);
        assert_eq!(params[25], 1);
        assert_eq!(params[26], 0);
    }

    #[test]
    fn modern_data_encodes_length_and_payload() {
        let raw = [0x02, 0xFF, 0x7D];
        let data = modern_data(0x37, 9, &raw);
        assert_eq!(data.len(), 38);
        assert_eq!(&data[0..5], &[0x37, 0x20, 7, 9, 3]);
        assert_eq!(data[6], 3);
        assert_eq!(&data[7..10], &raw);
    }

    #[test]
    fn enable_and_remove_payloads() {
        assert_eq!(enable_payload(8, true), vec![0x39, 0x20, 6, 1, 1, 8, 0, 0, 0]);
        assert_eq!(enable_payload(8, false), vec![0x39, 0x20, 6, 0, 1, 8, 0, 0, 0]);
        assert_eq!(remove_payload(10), vec![0x3C, 0x20, 1, 10]);
    }

    #[test]
    fn decode_raw_and_enveloped_responses() {
        // Outer 0xFC3B command complete (paramLen 10) wrapping a nested 0x2036.
        let raw = vec![0x0E, 10, 0x01, 0x3B, 0xFC, 0x00, 0x0E, 0x04, 0x01, 0x36, 0x20, 0x00];
        assert_eq!(raw.len(), 12);
        assert_eq!(decode_response(&raw), Some(0));

        // Nonzero outer status short-circuits.
        let mut failed = raw.clone();
        failed[5] = 0x0C;
        assert_eq!(decode_response(&failed), Some(0x0C));

        // Enveloped: 12-byte header + [outer event], nested after outer 6 bytes.
        let mut envelope = vec![0u8; 12];
        envelope.extend_from_slice(&raw);
        let size = raw.len() as u32;
        envelope[8..12].copy_from_slice(&size.to_le_bytes());
        assert_eq!(decode_response(&envelope), Some(0x00));

        // Unrecognized inner opcode is rejected.
        let mut bad = envelope.clone();
        let nested_pos = 12 + 6;
        bad[nested_pos + 3] = 0x99;
        assert_eq!(decode_response(&bad), None);
    }

    #[test]
    fn validate_config_rejects_bad_sections_and_ids() {
        use fenxiang_core::protocol::ble_adv::*;
        let config = build_config(&[1, 2, 3, 4, 5, 6], "Phone", &[7u8; 32], false).unwrap();
        assert!(validate_config(&config).is_ok());

        let mut empty = config.clone();
        empty.instances.clear();
        assert_eq!(
            validate_config(&empty).unwrap_err().reason(),
            RadioFailureReason::InvalidConfiguration
        );

        let mut dup = config.clone();
        dup.instances[1].instance_id = 1;
        assert!(validate_config(&dup).is_err());

        let mut bad_section = config.clone();
        bad_section.instances[0].advertising = vec![0x02, 0xFF, 0x7D, 0x00, 0x01];
        assert!(validate_section(&bad_section.instances[0].advertising, "advertising").is_err());
        assert!(validate_section(&[0x02, 0xFF, 0x7D, 0, 0], "x").is_ok());
        assert!(validate_section(&[0x02, 0xFF], "x").is_err());
    }
}
