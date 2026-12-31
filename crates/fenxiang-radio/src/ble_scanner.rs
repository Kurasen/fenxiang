//! WinRT BLE share scanner mirroring `Fenxiang.Radio/BleShareScanner.cs`.
//!
//! Parses the `0x027D` manufacturer data `0x0E` TLV summary and the `0xFE35`
//! service data `0x2F` six-byte summary plus the `0x0F` UTF-8 device name.
//! Raw Bluetooth addresses are used only for routing and are never included in
//! public strings.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use windows::core::GUID;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEScanningMode,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, IBuffer};

use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt};

pub const MANUFACTURER_COMPANY_ID: u16 = 0x027D;
pub const DISCOVERY_RECORD_TYPE: u8 = 0x0E;
pub const SERVICE_DATA_DATA_TYPE: u8 = 0x16;
pub const FE35_UUID_LOW: u8 = 0x35;
pub const FE35_UUID_HIGH: u8 = 0xFE;
pub const FE35_SUMMARY_SUBTYPE: u8 = 0x2F;
pub const FE35_NAME_SUBTYPE: u8 = 0x0F;
pub const SUMMARY_BYTES: usize = 6;
pub const MINIMUM_DISCOVERY_RECORD_BYTES: usize = 16;
pub const MAX_MANUFACTURER_DATA_BYTES: usize = 64;
pub const MAX_DEVICE_NAME_CHARACTERS: usize = 48;
pub const MAXIMUM_TIMEOUT_MILLISECONDS: f64 = (u32::MAX as f64) - 1.0;

pub const SHARE_SERVICE_UUID: GUID =
    GUID::from_u128(0x0000_fe35_0000_1000_8000_00805f9b34fb);

/// One Fenxiang share device discovered from its public BLE advertisement.
#[derive(Clone, PartialEq, Eq)]
pub struct DiscoveredShareDevice {
    pub summary_hex: String,
    pub device_name: Option<String>,
    pub has_fe35: bool,
    pub best_rssi_dbm: i32,
    pub seen_count: i32,
    pub(crate) bluetooth_address: u64,
}

impl DiscoveredShareDevice {
    /// Internal routing value used by `BleGattShareClient`.
    pub(crate) fn bluetooth_address(&self) -> u64 {
        self.bluetooth_address
    }
}

impl fmt::Display for DiscoveredShareDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DiscoveredShareDevice {{ SummaryHex = {}, DeviceName = {}, HasFe35 = {}, BestRssiDbm = {}, SeenCount = {} }}",
            self.summary_hex,
            self.device_name.as_deref().unwrap_or("(unknown)"),
            self.has_fe35,
            self.best_rssi_dbm,
            self.seen_count
        )
    }
}

impl fmt::Debug for DiscoveredShareDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredShareDevice")
            .field("summary_hex", &self.summary_hex)
            .field("device_name", &self.device_name)
            .field("has_fe35", &self.has_fe35)
            .field("best_rssi_dbm", &self.best_rssi_dbm)
            .field("seen_count", &self.seen_count)
            .field("bluetooth_address", &"redacted")
            .finish()
    }
}

struct MutableDevice {
    bluetooth_address: u64,
    device_name: Option<String>,
    has_fe35: bool,
    best_rssi_dbm: i32,
    seen_count: i32,
}

impl Default for MutableDevice {
    fn default() -> Self {
        Self {
            bluetooth_address: 0,
            device_name: None,
            has_fe35: false,
            best_rssi_dbm: i32::MIN,
            seen_count: 0,
        }
    }
}

#[derive(Default)]
struct AccumulatorInner {
    devices: HashMap<String, MutableDevice>,
    summary_by_address: HashMap<u64, String>,
    names_by_address: HashMap<u64, String>,
    fe35_addresses: HashSet<u64>,
}

/// Thread-safe scan accumulator; pure logic is exposed for host tests.
pub struct ScanAccumulator {
    inner: Mutex<AccumulatorInner>,
}

impl Default for ScanAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanAccumulator {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AccumulatorInner::default()),
        }
    }

    /// Observes one advertisement using already-extracted raw fields.
    pub fn observe_raw(
        &self,
        address: u64,
        rssi_dbm: i32,
        service_uuids: &[GUID],
        manufacturer_data: &[Vec<u8>],
        data_sections: &[(u8, Vec<u8>)],
    ) {
        let mut has_fe35 = service_uuids
            .iter()
            .any(|uuid| *uuid == SHARE_SERVICE_UUID);
        let fe35_summary = extract_fe35_summary(data_sections);
        if fe35_summary.is_some() {
            has_fe35 = true;
        }
        let nearby = extract_nearby_summary(manufacturer_data);
        let summary_bytes = nearby.or_else(|| fe35_summary.clone());
        let device_name = extract_fe35_device_name(data_sections);

        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if has_fe35 {
            inner.fe35_addresses.insert(address);
        }
        if let Some(name) = &device_name {
            inner.names_by_address.insert(address, name.clone());
        }
        let fe35_seen = has_fe35 || inner.fe35_addresses.contains(&address);
        let known_name = inner.names_by_address.get(&address).cloned();

        if let Some(summary_bytes) = summary_bytes {
            let summary = hex_lower(&summary_bytes);
            inner.summary_by_address.insert(address, summary.clone());

            let device = inner.devices.entry(summary).or_default();
            device.seen_count += 1;
            if rssi_dbm > device.best_rssi_dbm {
                device.best_rssi_dbm = rssi_dbm;
                device.bluetooth_address = address;
            }
            if let Some(name) = device_name {
                device.device_name = Some(name);
            } else if let Some(known) = known_name {
                device.device_name = Some(known);
            }
            device.has_fe35 |= fe35_seen;
            return;
        }

        if device_name.is_some() || has_fe35 {
            if let Some(existing_summary) = inner.summary_by_address.get(&address).cloned() {
                if let Some(known_device) = inner.devices.get_mut(&existing_summary) {
                    if let Some(name) = device_name {
                        known_device.device_name = Some(name);
                    }
                    if fe35_seen {
                        known_device.has_fe35 = true;
                    }
                }
            }
        }
    }

    pub fn has_named_fe35(&self) -> bool {
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        inner.devices.values().any(|device| {
            device.has_fe35
                && device
                    .device_name
                    .as_deref()
                    .map(|n| !n.trim().is_empty())
                    .unwrap_or(false)
        })
    }

    pub fn snapshot(&self) -> Vec<DiscoveredShareDevice> {
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let mut devices: Vec<DiscoveredShareDevice> = inner
            .devices
            .iter()
            .map(|(summary, device)| DiscoveredShareDevice {
                summary_hex: summary.clone(),
                device_name: device.device_name.clone(),
                has_fe35: device.has_fe35,
                best_rssi_dbm: if device.best_rssi_dbm == i32::MIN {
                    0
                } else {
                    device.best_rssi_dbm
                },
                seen_count: device.seen_count,
                bluetooth_address: device.bluetooth_address,
            })
            .collect();
        devices.sort_by(|left, right| {
            right
                .best_rssi_dbm
                .cmp(&left.best_rssi_dbm)
                .then_with(|| left.summary_hex.cmp(&right.summary_hex))
        });
        devices
    }
}

/// In-memory WinRT BLE scanner for the near-field share discovery advertisements.
pub struct BleShareScanner;

impl Default for BleShareScanner {
    fn default() -> Self {
        Self::new()
    }
}

struct WatcherGuard {
    watcher: BluetoothLEAdvertisementWatcher,
    token: i64,
    _handler: TypedEventHandler<
        BluetoothLEAdvertisementWatcher,
        BluetoothLEAdvertisementReceivedEventArgs,
    >,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        let _ = self.watcher.Stop();
        let _ = self.watcher.RemoveReceived(self.token);
    }
}

impl BleShareScanner {
    pub fn new() -> Self {
        Self
    }

    /// Scans for the supplied positive window (or stops 600 ms after the first
    /// named FE35 device when `stop_early_on_fe35` is true).
    pub async fn scan_async(
        &self,
        timeout: Duration,
        stop_early_on_fe35: bool,
    ) -> Result<Vec<DiscoveredShareDevice>, RadioError> {
        validate_timeout(Some(timeout))?;
        self.scan_internal(Some(timeout), stop_early_on_fe35).await
    }

    /// Infinite scan window; returns only via cancellation or stop-early.
    pub async fn scan_infinite(
        &self,
        stop_early_on_fe35: bool,
    ) -> Result<Vec<DiscoveredShareDevice>, RadioError> {
        self.scan_internal(None, stop_early_on_fe35).await
    }

    pub async fn scan_with_timeout(
        &self,
        timeout: Option<Duration>,
        stop_early_on_fe35: bool,
    ) -> Result<Vec<DiscoveredShareDevice>, RadioError> {
        validate_timeout(timeout)?;
        self.scan_internal(timeout, stop_early_on_fe35).await
    }

    async fn scan_internal(
        &self,
        timeout: Option<Duration>,
        stop_early_on_fe35: bool,
    ) -> Result<Vec<DiscoveredShareDevice>, RadioError> {
        init_winrt().map_err(|e| {
            RadioError::with_native(
                RadioFailureReason::BluetoothUnavailable,
                format!(
                    "BLE scanning failed ({}).",
                    describe_hresult("Exception", hresult_of(&e))
                ),
                hresult_of(&e) as i32,
            )
        })?;

        let accumulator = Arc::new(ScanAccumulator::new());
        let first_named = Arc::new(Notify::new());
        let watcher = BluetoothLEAdvertisementWatcher::new().map_err(map_scan_error)?;
        watcher.SetScanningMode(BluetoothLEScanningMode::Active).map_err(map_scan_error)?;
        watcher.SetAllowExtendedAdvertisements(true).map_err(map_scan_error)?;

        let acc_handler = Arc::clone(&accumulator);
        let notify_handler = Arc::clone(&first_named);
        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs,
        >::new(move |_sender, received| {
            if let Ok(received) = received.ok() {
                observe_event(&acc_handler, received);
                if stop_early_on_fe35 && acc_handler.has_named_fe35() {
                    notify_handler.notify_waiters();
                }
            }
            Ok(())
        });

        let token = watcher.Received(&handler).map_err(map_scan_error)?;
        let guard = WatcherGuard {
            watcher,
            token,
            _handler: handler,
        };
        guard.watcher.Start().map_err(map_scan_error)?;

        let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
        if stop_early_on_fe35 {
            if accumulator.has_named_fe35() {
                tokio::time::sleep(Duration::from_millis(600)).await;
            } else {
                let notified = first_named.notified();
                tokio::pin!(notified);
                // Enable before re-checking the accumulator so an event that
                // arrives between the check and the await is not lost.
                notified.as_mut().enable();
                if accumulator.has_named_fe35() {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                } else {
                    match deadline {
                        Some(deadline) => {
                            tokio::select! {
                                _ = tokio::time::sleep_until(deadline) => {}
                                _ = notified => {
                                    tokio::time::sleep(Duration::from_millis(600)).await;
                                }
                            }
                        }
                        None => {
                            notified.await;
                            tokio::time::sleep(Duration::from_millis(600)).await;
                        }
                    }
                }
            }
        } else {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        }

        drop(guard);
        Ok(accumulator.snapshot())
    }
}

fn map_scan_error(err: windows::core::Error) -> RadioError {
    let hr = hresult_of(&err);
    RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        format!(
            "BLE scanning failed ({}).",
            describe_hresult("Exception", hr)
        ),
        hr as i32,
    )
}

fn observe_event(accumulator: &ScanAccumulator, received: &BluetoothLEAdvertisementReceivedEventArgs) {
    let address = match received.BluetoothAddress() {
        Ok(a) => a,
        Err(_) => return,
    };
    let rssi = received.RawSignalStrengthInDBm().unwrap_or(0) as i32;
    let advertisement = match received.Advertisement() {
        Ok(a) => a,
        Err(_) => return,
    };

    let service_uuids: Vec<GUID> = advertisement
        .ServiceUuids()
        .map(|u| u.into_iter().collect())
        .unwrap_or_default();

    let mut manufacturer_data = Vec::new();
    if let Ok(entries) = advertisement.GetManufacturerDataByCompanyId(MANUFACTURER_COMPANY_ID) {
        for manufacturer in entries {
            if let Ok(buffer) = manufacturer.Data() {
                if let Ok(data) = read_buffer(&buffer) {
                    manufacturer_data.push(data);
                }
            }
        }
    }

    let mut data_sections = Vec::new();
    if let Ok(sections) = advertisement.DataSections() {
        for section in sections {
            if let (Ok(data_type), Ok(buffer)) = (section.DataType(), section.Data()) {
                if let Ok(data) = read_buffer(&buffer) {
                    data_sections.push((data_type, data));
                }
            }
        }
    }

    accumulator.observe_raw(address, rssi, &service_uuids, &manufacturer_data, &data_sections);
}

pub(crate) fn read_buffer(buffer: &IBuffer) -> Result<Vec<u8>, windows::core::Error> {
    let length = buffer.Length()? as usize;
    if length == 0 {
        return Ok(Vec::new());
    }
    let mut data = vec![0u8; length];
    let reader = DataReader::FromBuffer(buffer)?;
    reader.ReadBytes(&mut data)?;
    Ok(data)
}

fn validate_timeout(timeout: Option<Duration>) -> Result<(), RadioError> {
    let Some(timeout) = timeout else {
        return Ok(());
    };
    if timeout.is_zero() || timeout.as_secs_f64() * 1000.0 > MAXIMUM_TIMEOUT_MILLISECONDS {
        return Err(RadioError::invalid_configuration(
            "The scan timeout must be positive and within the WinRT timer limit, or infinite.",
        ));
    }
    Ok(())
}

fn extract_nearby_summary(manufacturer_data: &[Vec<u8>]) -> Option<Vec<u8>> {
    for data in manufacturer_data {
        if data.len() > MAX_MANUFACTURER_DATA_BYTES {
            continue;
        }
        if data.len() >= 9 && data[0] == DISCOVERY_RECORD_TYPE {
            if let Some(summary) = extract_tlv_summary(data) {
                return Some(summary);
            }
        }
    }
    None
}

fn extract_tlv_summary(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MINIMUM_DISCOVERY_RECORD_BYTES {
        return None;
    }
    let mut cursor = 9usize;
    while cursor < data.len() {
        let header = data[cursor];
        cursor += 1;
        let record_type = header >> 5;
        let length = (header & 0x1F) as usize;
        if length > data.len().saturating_sub(cursor) {
            return None;
        }
        if length == SUMMARY_BYTES && record_type == 0 {
            return Some(data[cursor..cursor + SUMMARY_BYTES].to_vec());
        }
        cursor += length;
    }
    None
}

fn extract_fe35_summary(data_sections: &[(u8, Vec<u8>)]) -> Option<Vec<u8>> {
    for (data_type, data) in data_sections {
        if *data_type != SERVICE_DATA_DATA_TYPE {
            continue;
        }
        if data.len() >= 12
            && data[0] == FE35_UUID_LOW
            && data[1] == FE35_UUID_HIGH
            && data[2] == FE35_SUMMARY_SUBTYPE
            && data[3] == 0x03
            && data[4] == 0x00
            && data[5] == 0x03
        {
            return Some(data[6..12].to_vec());
        }
    }
    None
}

fn extract_fe35_device_name(data_sections: &[(u8, Vec<u8>)]) -> Option<String> {
    for (data_type, data) in data_sections {
        if *data_type != SERVICE_DATA_DATA_TYPE {
            continue;
        }
        if data.len() < 5
            || data[0] != FE35_UUID_LOW
            || data[1] != FE35_UUID_HIGH
            || data[2] != FE35_NAME_SUBTYPE
        {
            continue;
        }
        let mut end = data.len();
        while end > 4 && (data[end - 1] == 0x00 || data[end - 1] < 0x20) {
            end -= 1;
        }
        if end <= 4 {
            return None;
        }
        let name = String::from_utf8_lossy(&data[4..end]).trim().to_string();
        if name.is_empty() || name.chars().count() > MAX_DEVICE_NAME_CHARACTERS {
            return None;
        }
        if name.chars().any(|c| c.is_control() || c == '\u{FFFD}') {
            return None;
        }
        return Some(name);
    }
    None
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> Vec<u8> {
        vec![1, 2, 3, 4, 5, 6]
    }

    fn passive_manufacturer(summary6: &[u8]) -> Vec<u8> {
        let mut data = vec![0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x06];
        data.extend_from_slice(summary6);
        data
    }

    fn fe35_name_section(name: &str) -> (u8, Vec<u8>) {
        let mut data = vec![FE35_UUID_LOW, FE35_UUID_HIGH, FE35_NAME_SUBTYPE, 0x00];
        data.extend_from_slice(name.as_bytes());
        (SERVICE_DATA_DATA_TYPE, data)
    }

    #[test]
    fn parses_nearby_summary_and_dedups_by_summary() {
        let acc = ScanAccumulator::new();
        let data = passive_manufacturer(&summary());
        acc.observe_raw(0x1111, -70, &[], &[data.clone()], &[]);
        acc.observe_raw(0x1111, -50, &[], &[data], &[]);
        let devices = acc.snapshot();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].summary_hex, "010203040506");
        assert_eq!(devices[0].best_rssi_dbm, -50);
        assert_eq!(devices[0].seen_count, 2);
        assert_eq!(devices[0].bluetooth_address, 0x1111);
        assert!(!devices[0].to_string().contains("1111"));
        assert!(!format!("{:?}", devices[0]).contains("0x1111"));
    }

    #[test]
    fn parses_fe35_summary_and_name_with_late_name_frame() {
        let acc = ScanAccumulator::new();
        let mut fe35_summary = vec![FE35_UUID_LOW, FE35_UUID_HIGH, FE35_SUMMARY_SUBTYPE, 3, 0, 3];
        fe35_summary.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        acc.observe_raw(
            0x2222,
            -40,
            &[SHARE_SERVICE_UUID],
            &[],
            &[(SERVICE_DATA_DATA_TYPE, fe35_summary)],
        );
        assert!(!acc.has_named_fe35());
        acc.observe_raw(0x2222, -45, &[], &[], &[fe35_name_section("ShareLab")]);
        let devices = acc.snapshot();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].summary_hex, "aabbccddeeff");
        assert!(devices[0].has_fe35);
        assert_eq!(devices[0].device_name.as_deref(), Some("ShareLab"));
        assert!(acc.has_named_fe35());
    }

    #[test]
    fn snr_sorts_descending_rssi_then_summary() {
        let acc = ScanAccumulator::new();
        acc.observe_raw(
            1,
            -60,
            &[],
            &[passive_manufacturer(&[1, 1, 1, 1, 1, 1])],
            &[],
        );
        acc.observe_raw(
            2,
            -30,
            &[],
            &[passive_manufacturer(&[2, 2, 2, 2, 2, 2])],
            &[],
        );
        let devices = acc.snapshot();
        assert_eq!(devices[0].summary_hex, "020202020202");
        assert_eq!(devices[1].summary_hex, "010101010101");
    }

    #[test]
    fn invalid_name_and_oversized_manufacturer_are_ignored() {
        let acc = ScanAccumulator::new();
        acc.observe_raw(
            3,
            -50,
            &[],
            &[vec![0x0E; MAX_MANUFACTURER_DATA_BYTES + 1]],
            &[],
        );
        let mut bad_name = fe35_name_section("bad\u{7}name");
        bad_name.1.truncate(4 + 8);
        acc.observe_raw(4, -50, &[], &[], &[bad_name]);
        assert!(acc.snapshot().is_empty());
    }

    #[test]
    fn timeout_validation_matches_winrt_bounds() {
        assert!(validate_timeout(None).is_ok());
        assert!(validate_timeout(Some(Duration::from_millis(1))).is_ok());
        assert!(validate_timeout(Some(Duration::from_millis(0))).is_err());
        assert!(validate_timeout(Some(Duration::from_millis(u32::MAX as u64))).is_err());
    }
}
