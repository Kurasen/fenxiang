//! Universal BLE multi-advertising HCI backend.
//!
//! Mirrors `Fenxiang.Radio/MultiAdvHciAdvertiser.cs`: standard AOSP
//! `0xFD53` capability query plus `0xFD54` `LE_Multi_Advt_Command` over
//! `IOCTL_BTH_HCI_VENDOR_COMMAND` (0x410050).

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
pub const OPCODE_VENDOR_CAPS: u16 = 0xFD53;
pub const OPCODE_MULTI_ADV: u16 = 0xFD54;

pub const SUBCMD_SET_PARAMS: u8 = 0x01;
pub const SUBCMD_SET_ADV_DATA: u8 = 0x02;
pub const SUBCMD_SET_SCAN_RESP: u8 = 0x03;
pub const SUBCMD_SET_ENABLE: u8 = 0x05;

pub const PASSIVE_INTERVAL_MIN_UNITS: u16 = 160; // 100 ms
pub const PASSIVE_INTERVAL_MAX_UNITS: u16 = 240; // 150 ms
pub const ACTIVE_WAKE_INTERVAL_MIN_UNITS: u16 = 48; // 30 ms
pub const ACTIVE_WAKE_INTERVAL_MAX_UNITS: u16 = 80; // 50 ms
pub const ADV_TYPE_CONNECTABLE_SCANNABLE_UNDIRECTED: u8 = 0x00;
pub const OWN_ADDRESS_TYPE_PUBLIC: u8 = 0x00;
pub const ALL_ADV_CHANNELS: u8 = 0x07;
pub const FILTER_ALLOW_ANY: u8 = 0x00;
pub const TX_POWER_ZERO_DBM: u8 = 0x00;

pub const BACKEND_NAME: &str = "multi_adv_hci";

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

pub fn build_set_params_payload(
    instance_id: u8,
    public_address: u64,
    interval_min_units: u16,
    interval_max_units: u16,
) -> Vec<u8> {
    let mut p = vec![0u8; 24];
    p[0] = SUBCMD_SET_PARAMS;
    p[1] = (interval_min_units & 0xFF) as u8;
    p[2] = (interval_min_units >> 8) as u8;
    p[3] = (interval_max_units & 0xFF) as u8;
    p[4] = (interval_max_units >> 8) as u8;
    p[5] = ADV_TYPE_CONNECTABLE_SCANNABLE_UNDIRECTED;
    p[6] = OWN_ADDRESS_TYPE_PUBLIC;
    for i in 0..6 {
        p[7 + i] = ((public_address >> (i * 8)) & 0xFF) as u8;
    }
    p[13] = 0x00; // Direct_Address_Type
    p[20] = ALL_ADV_CHANNELS;
    p[21] = FILTER_ALLOW_ANY;
    p[22] = instance_id;
    p[23] = TX_POWER_ZERO_DBM;
    p
}

pub fn build_set_data_payload(
    subcmd: u8,
    instance_id: u8,
    data: &[u8],
) -> Result<Vec<u8>, RadioError> {
    if data.len() > BLE_LEGACY_MAX_PAYLOAD {
        return Err(RadioError::invalid_configuration(
            "BLE advertising payload exceeds 31 bytes.",
        ));
    }
    let mut p = vec![0u8; 34];
    p[0] = subcmd;
    p[1] = data.len() as u8;
    p[2..2 + data.len()].copy_from_slice(data);
    p[33] = instance_id;
    Ok(p)
}

pub fn build_enable_payload(instance_id: u8, enable: bool) -> Vec<u8> {
    vec![SUBCMD_SET_ENABLE, if enable { 1 } else { 0 }, instance_id]
}

pub fn validate_config(config: &BleAdvertisementConfig) -> Result<(), RadioError> {
    if config.instances.is_empty() {
        return Err(RadioError::invalid_configuration(
            "At least one advertising instance is required.",
        ));
    }
    for inst in &config.instances {
        if inst.instance_id < 1 || inst.instance_id > 254 {
            return Err(RadioError::invalid_configuration(
                "Advertising instance id must be in 1..254.",
            ));
        }
        if inst.advertising.is_empty() || inst.advertising.len() > BLE_LEGACY_MAX_PAYLOAD {
            return Err(RadioError::invalid_configuration(
                "Advertising payload length must be 1..31 bytes.",
            ));
        }
        if inst.scan_response.len() > BLE_LEGACY_MAX_PAYLOAD {
            return Err(RadioError::invalid_configuration(
                "Scan response payload length must be 0..31 bytes.",
            ));
        }
    }
    Ok(())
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
    manufacturer_id: u16,
    radio_address: u64,
    owned_instances: Vec<u8>,
    started: bool,
    disposed: bool,
}

impl Inner {
    fn try_send_vendor(&self, opcode: u16, payload: &[u8]) -> Result<Vec<u8>, u32> {
        let radio = match &self.radio {
            Some(h) => h.0,
            None => return Err(ERROR_ACCESS_DENIED),
        };
        let wire = build_vendor_wire(self.manufacturer_id, opcode, payload);
        let mut buffer = [0u8; 255];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                radio,
                VENDOR_IOCTL,
                Some(wire.as_ptr() as *const c_void),
                wire.len() as u32,
                Some(buffer.as_mut_ptr() as *mut c_void),
                buffer.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        match ok {
            Ok(()) => {
                let len = (returned as usize).min(buffer.len());
                Ok(buffer[..len].to_vec())
            }
            Err(e) => Err(win32_of(&e)),
        }
    }

    fn try_query_max_advt_instances(&self) -> Option<u8> {
        let response = self.try_send_vendor(OPCODE_VENDOR_CAPS, &[]).ok()?;
        if response.len() >= 7
            && response[0] == 0x0E
            && response[3] == (OPCODE_VENDOR_CAPS & 0xFF) as u8
            && response[4] == (OPCODE_VENDOR_CAPS >> 8) as u8
            && response[5] == 0x00
        {
            let max = response[6];
            if max > 0 {
                return Some(max);
            }
        }
        None
    }

    fn send_multi_adv(&self, payload: &[u8], step: &str) -> Result<(), RadioError> {
        match self.try_send_vendor(OPCODE_MULTI_ADV, payload) {
            Err(win32_err) => {
                if win32_err == ERROR_ACCESS_DENIED {
                    return Err(RadioError::access_denied(
                        "Vendor IOCTL access denied.",
                        win32_err as i32,
                    ));
                }
                return Err(RadioError::ioctl_failed(
                    format!("Multi-adv HCI {} IOCTL failed (win32={}).", step, win32_err),
                    win32_err as i32,
                ));
            }
            Ok(response) => {
                if response.len() < 6
                    || response[0] != 0x0E
                    || response[3] != (OPCODE_MULTI_ADV & 0xFF) as u8
                    || response[4] != (OPCODE_MULTI_ADV >> 8) as u8
                {
                    return Err(RadioError::ioctl_failed(
                        format!("Multi-adv HCI {} returned an unrecognized event.", step),
                        0,
                    ));
                }
                if response[5] != 0x00 {
                    return Err(RadioError::ioctl_failed(
                        format!(
                            "Multi-adv HCI {} rejected by controller (status=0x{:02X}).",
                            step, response[5]
                        ),
                        0,
                    ));
                }
                Ok(())
            }
        }
    }

    fn cleanup(&mut self) {
        if self.radio.is_some() {
            let ids = self.owned_instances.clone();
            for id in ids {
                let _ = self.try_send_vendor(OPCODE_MULTI_ADV, &build_enable_payload(id, false));
            }
            self.radio = None;
        }
        self.find = None;
        self.privilege = None;
        self.owned_instances.clear();
        self.started = false;
    }
}

/// Builds the `IOCTL_BTH_HCI_VENDOR_COMMAND` wire buffer for any vendor opcode.
pub fn build_vendor_wire(manufacturer_id: u16, opcode: u16, payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; payload.len() + 13];
    wire[0] = (manufacturer_id & 0xFF) as u8;
    wire[1] = (manufacturer_id >> 8) as u8;
    wire[5] = 1; // MatchAnySinglePattern
    wire[6] = (opcode & 0xFF) as u8;
    wire[7] = (opcode >> 8) as u8;
    wire[8] = payload.len() as u8;
    wire[9..9 + payload.len()].copy_from_slice(payload);
    let tail = 9 + payload.len();
    wire[tail] = 1;
    wire[tail + 1] = 2;
    wire[tail + 2] = (opcode & 0xFF) as u8;
    wire[tail + 3] = (opcode >> 8) as u8;
    wire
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
                "Unable to look up SeLoadDriverPrivilege.",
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
                "Unable to open process token for SeLoadDriverPrivilege.",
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
                "Unable to adjust SeLoadDriverPrivilege.",
                win32_of(&e) as i32,
            ));
        }

        let err = GetLastError();
        if err == NO_ERROR {
            inner.privilege = Some(PrivilegeGuard {
                token,
                previous,
                adjusted: true,
            });
            return Ok(());
        }
        let code = err.0;
        let _ = CloseHandle(token);
        if code == ERROR_NOT_ALL_ASSIGNED {
            return Err(RadioError::access_denied(
                "SeLoadDriverPrivilege is not held by this process.",
                ERROR_ACCESS_DENIED as i32,
            ));
        }
        Ok(())
    }
}

fn select_multi_adv_radio(inner: &mut Inner, required_instances: usize) -> Result<(), RadioError> {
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
                    "Bluetooth radio enumeration denied.",
                    error as i32,
                ));
            }
            return Err(RadioError::new(
                RadioFailureReason::BluetoothUnavailable,
                "No Bluetooth radio found.",
            ));
        }
    };
    inner.find = Some(find);
    inner.radio = Some(OwnedHandle(raw_radio));

    loop {
        if inner.radio.is_none() {
            break;
        }
        let current = inner.radio.as_ref().unwrap().0;
        let mut info = BLUETOOTH_RADIO_INFO::default();
        info.dwSize = size_of::<BLUETOOTH_RADIO_INFO>() as u32;
        if unsafe { BluetoothGetRadioInfo(current, &mut info) } == 0 {
            inner.manufacturer_id = info.manufacturer;
            inner.radio_address = unsafe { info.address.Anonymous.ullLong };
            if let Some(max) = inner.try_query_max_advt_instances() {
                if max as usize >= required_instances {
                    return Ok(());
                }
            }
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

    inner.radio = None;
    inner.find = None;
    Err(RadioError::new(
        RadioFailureReason::IoctlFailed,
        "No Bluetooth radio reporting 0xFD53 multi-advertising support was found.",
    ))
}

/// Universal AOSP multi-advertising HCI backend.
pub struct MultiAdvHciAdvertiser {
    inner: Mutex<Inner>,
}

impl Default for MultiAdvHciAdvertiser {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiAdvHciAdvertiser {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                find: None,
                radio: None,
                privilege: None,
                manufacturer_id: 0,
                radio_address: 0,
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
                "MultiAdvHciAdvertiser was disposed.",
            ));
        }
        if inner.started {
            return Err(RadioError::invalid_configuration(
                "Multi-adv HCI advertising is already running.",
            ));
        }

        let result = (|| -> Result<(), RadioError> {
            enable_load_driver_privilege(&mut inner)?;
            select_multi_adv_radio(&mut inner, config.instances.len())?;

            let (interval_min, interval_max) = if config.active_wake {
                (ACTIVE_WAKE_INTERVAL_MIN_UNITS, ACTIVE_WAKE_INTERVAL_MAX_UNITS)
            } else {
                (PASSIVE_INTERVAL_MIN_UNITS, PASSIVE_INTERVAL_MAX_UNITS)
            };

            for instance in &config.instances {
                let id = u8::try_from(instance.instance_id).map_err(|_| {
                    RadioError::invalid_configuration("Advertising instance id overflow.")
                })?;
                let _ = inner.try_send_vendor(OPCODE_MULTI_ADV, &build_enable_payload(id, false));

                inner.send_multi_adv(
                    &build_set_params_payload(id, inner.radio_address, interval_min, interval_max),
                    "set_params",
                )?;
                inner.send_multi_adv(
                    &build_set_data_payload(SUBCMD_SET_ADV_DATA, id, &instance.advertising)?,
                    "set_adv_data",
                )?;
                if !instance.scan_response.is_empty() {
                    inner.send_multi_adv(
                        &build_set_data_payload(SUBCMD_SET_SCAN_RESP, id, &instance.scan_response)?,
                        "set_scan_rsp",
                    )?;
                }
                inner.send_multi_adv(&build_enable_payload(id, true), "set_enable")?;
                inner.owned_instances.push(id);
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
        if inner.disposed
            || !inner.started
            || inner.radio.is_none()
            || inner.owned_instances.is_empty()
        {
            return false;
        }
        let ids = inner.owned_instances.clone();
        for id in ids {
            if inner
                .send_multi_adv(&build_enable_payload(id, true), "keepalive_enable")
                .is_err()
            {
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

impl BleAdvertiser for MultiAdvHciAdvertiser {
    fn is_running(&self) -> bool {
        MultiAdvHciAdvertiser::is_running(self)
    }

    fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        MultiAdvHciAdvertiser::start(self, config)
    }

    fn stop(&mut self) {
        MultiAdvHciAdvertiser::stop(self)
    }

    fn try_keepalive(&mut self) -> bool {
        MultiAdvHciAdvertiser::try_keepalive(self)
    }
}

impl Drop for MultiAdvHciAdvertiser {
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
    fn set_params_payload_layout() {
        let params = build_set_params_payload(2, 0x1122_3344_5566, 160, 240);
        assert_eq!(params.len(), 24);
        assert_eq!(params[0], SUBCMD_SET_PARAMS);
        assert_eq!(&params[1..5], &[160, 0, 240, 0]);
        assert_eq!(params[5], 0x00);
        assert_eq!(params[6], 0x00);
        assert_eq!(&params[7..13], &[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(params[13], 0);
        assert_eq!(params[20], 0x07);
        assert_eq!(params[21], 0);
        assert_eq!(params[22], 2);
        assert_eq!(params[23], 0);
    }

    #[test]
    fn set_data_and_enable_payloads() {
        let data = build_set_data_payload(SUBCMD_SET_ADV_DATA, 3, &[0xAA, 0xBB]).unwrap();
        assert_eq!(data.len(), 34);
        assert_eq!(data[0], SUBCMD_SET_ADV_DATA);
        assert_eq!(data[1], 2);
        assert_eq!(&data[2..4], &[0xAA, 0xBB]);
        assert_eq!(data[33], 3);

        assert!(build_set_data_payload(SUBCMD_SET_ADV_DATA, 3, &[0u8; 32]).is_err());
        assert_eq!(build_enable_payload(4, true), vec![SUBCMD_SET_ENABLE, 1, 4]);
        assert_eq!(build_enable_payload(4, false), vec![SUBCMD_SET_ENABLE, 0, 4]);
    }

    #[test]
    fn vendor_wire_matches_reference() {
        let wire = build_vendor_wire(0x000A, OPCODE_VENDOR_CAPS, &[]);
        assert_eq!(
            wire,
            vec![0x0A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x53, 0xFD, 0x00, 0x01, 0x02, 0x53, 0xFD]
        );
    }

    #[test]
    fn validate_config_bounds() {
        use fenxiang_core::protocol::ble_adv::*;
        let config = build_config(&[1, 2, 3, 4, 5, 6], "Phone", &[7u8; 32], false).unwrap();
        assert!(validate_config(&config).is_ok());

        let mut bad = config.clone();
        bad.instances[0].instance_id = 0;
        assert_eq!(
            validate_config(&bad).unwrap_err().reason(),
            RadioFailureReason::InvalidConfiguration
        );
        let mut empty_adv = config.clone();
        empty_adv.instances[0].advertising.clear();
        assert!(validate_config(&empty_adv).is_err());
    }
}
