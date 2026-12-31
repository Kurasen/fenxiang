//! In-memory lockstep GATT client for the phone-side FE35 share service.
//!
//! Mirrors `Fenxiang.Radio/BleGattShareClient.cs`: connects directly from a
//! Bluetooth address (or a scanned summary), writes requests to 2A00 with
//! response, and waits for 2A01 notifications in strict lockstep.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, Mutex as AsyncMutex};
use windows::core::GUID;
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCharacteristicProperties,
    GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus,
    GattDeviceService, GattValueChangedEventArgs,
};
use windows::Devices::Bluetooth::{BluetoothCacheMode, BluetoothLEDevice};
use windows::Devices::Enumeration::DeviceAccessStatus;
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::DataWriter;

use crate::ble_scanner::{read_buffer, BleShareScanner, DiscoveredShareDevice};
use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt};

pub const SHARE_SERVICE_UUID: GUID = GUID::from_u128(0x0000_fe35_0000_1000_8000_00805f9b34fb);
pub const WRITE_CHARACTERISTIC_UUID: GUID =
    GUID::from_u128(0x0000_2a00_0000_1000_8000_00805f9b34fb);
pub const NOTIFY_CHARACTERISTIC_UUID: GUID =
    GUID::from_u128(0x0000_2a01_0000_1000_8000_00805f9b34fb);

pub const MAX_ATTRIBUTE_BYTES: usize = 512;
pub const MAX_NOTIFICATION_BYTES: usize = 4096;
pub const MAX_PENDING_NOTIFICATIONS: usize = 64;
pub const BLUETOOTH_ADDRESS_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
pub const MAXIMUM_TIMEOUT_MILLISECONDS: f64 = (u32::MAX as f64) - 1.0;

type NotificationResult = Result<Vec<u8>, RadioError>;
type NotificationWaiter = oneshot::Sender<NotificationResult>;

struct NotificationState {
    pending: VecDeque<Vec<u8>>,
    waiter: Option<NotificationWaiter>,
    fault: Option<String>,
}

struct ClientState {
    device: Option<BluetoothLEDevice>,
    service: Option<GattDeviceService>,
    write_characteristic: Option<GattCharacteristic>,
    notify_characteristic: Option<GattCharacteristic>,
    value_changed_token: Option<i64>,
    value_changed_handler: Option<TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>>,
    subscribed: bool,
    disposed: bool,
}

fn map_conn_error(err: windows::core::Error, context: &str) -> RadioError {
    let hr = hresult_of(&err);
    RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        format!("{} ({})", context, describe_hresult("Exception", hr)),
        hr as i32,
    )
}

/// Validates a 48-bit Bluetooth address.
pub fn validate_bluetooth_address(address: u64) -> Result<(), RadioError> {
    if address == 0 || (address & !BLUETOOTH_ADDRESS_MASK) != 0 {
        return Err(RadioError::invalid_configuration(
            "The Bluetooth address must be a valid nonzero 48-bit value.",
        ));
    }
    Ok(())
}

/// Validates a 12-hex-character share summary.
pub fn validate_summary_hex(value: &str) -> Result<(), RadioError> {
    if value.len() != 12 {
        return Err(RadioError::invalid_configuration(
            "The share summary must contain exactly 12 hexadecimal characters.",
        ));
    }
    if !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RadioError::invalid_configuration(
            "The share summary must contain only hexadecimal characters.",
        ));
    }
    Ok(())
}

/// Validates an ATT request length (0..=512 bytes).
pub fn validate_request(request: &[u8]) -> Result<(), RadioError> {
    if request.len() > MAX_ATTRIBUTE_BYTES {
        return Err(RadioError::invalid_configuration(format!(
            "A BLE GATT request cannot exceed {} bytes.",
            MAX_ATTRIBUTE_BYTES
        )));
    }
    Ok(())
}

/// Validates a positive WinRT-compatible timeout.
pub fn validate_timeout(timeout: Duration) -> Result<(), RadioError> {
    if timeout.is_zero() || timeout.as_secs_f64() * 1000.0 > MAXIMUM_TIMEOUT_MILLISECONDS {
        return Err(RadioError::invalid_configuration(
            "The timeout must be positive and within the WinRT timer limit, or infinite.",
        ));
    }
    Ok(())
}

/// In-memory lockstep GATT client for the FE35 share service.
pub struct BleGattShareClient {
    state: Mutex<ClientState>,
    notification: Arc<Mutex<NotificationState>>,
    exchange_gate: AsyncMutex<()>,
    disposed: AtomicBool,
}

impl Default for BleGattShareClient {
    fn default() -> Self {
        Self::new()
    }
}

impl BleGattShareClient {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ClientState {
                device: None,
                service: None,
                write_characteristic: None,
                notify_characteristic: None,
                value_changed_token: None,
                value_changed_handler: None,
                subscribed: false,
                disposed: false,
            }),
            notification: Arc::new(Mutex::new(NotificationState {
                pending: VecDeque::new(),
                waiter: None,
                fault: None,
            })),
            exchange_gate: AsyncMutex::new(()),
            disposed: AtomicBool::new(false),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.state
            .lock()
            .map(|s| {
                s.write_characteristic.is_some()
                    && s.notify_characteristic.is_some()
                    && s.subscribed
            })
            .unwrap_or(false)
    }

    /// Opens the FE35 service, resolves 2A00/2A01, and subscribes to notifications.
    pub async fn connect_async(
        &mut self,
        bluetooth_address: u64,
        timeout: Duration,
    ) -> Result<(), RadioError> {
        validate_timeout(timeout)?;
        validate_bluetooth_address(bluetooth_address)?;
        self.throw_if_disposed()?;
        self.reset_connection();

        init_winrt().map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;

        let started = Instant::now();
        let result = self.connect_inner(bluetooth_address);
        match result {
            Ok(()) => {
                if started.elapsed() >= timeout {
                    self.reset_connection();
                    return Err(RadioError::timeout(
                        "The BLE GATT connection exceeded the requested timeout.",
                    ));
                }
                self.clear_notifications();
                Ok(())
            }
            Err(err) => {
                self.reset_connection();
                if started.elapsed() >= timeout {
                    return Err(RadioError::timeout(
                        "The BLE GATT connection exceeded the requested timeout.",
                    ));
                }
                Err(err)
            }
        }
    }

    fn connect_inner(&mut self, address: u64) -> Result<(), RadioError> {
        let device = BluetoothLEDevice::FromBluetoothAddressAsync(address)
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?
            .join()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;

        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| RadioError::bluetooth_unavailable("GATT client state poisoned."))?;
            state.device = Some(device);
        }
        let device = self.state.lock().unwrap().device.clone().unwrap();

        let access_status = device
            .DeviceAccessInformation()
            .and_then(|info| info.CurrentStatus())
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        if access_status == DeviceAccessStatus::DeniedBySystem
            || access_status == DeviceAccessStatus::DeniedByUser
        {
            return Err(RadioError::access_denied(
                "Access to the BLE target is denied by the system or user.",
                0,
            ));
        }

        let services_result = device
            .GetGattServicesForUuidWithCacheModeAsync(SHARE_SERVICE_UUID, BluetoothCacheMode::Uncached)
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?
            .join()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        let status = services_result
            .Status()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        if status != GattCommunicationStatus::Success {
            return Err(RadioError::bluetooth_unavailable(format!(
                "The FE35 GATT service query returned {}.",
                status.0
            )));
        }

        let mut service: Option<GattDeviceService> = None;
        let services = services_result
            .Services()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        for candidate in services.into_iter() {
            if service.is_none()
                && candidate
                    .Uuid()
                    .map(|u| u == SHARE_SERVICE_UUID)
                    .unwrap_or(false)
            {
                service = Some(candidate);
            } else {
                let _ = candidate.Close();
            }
        }
        let Some(service) = service else {
            return Err(RadioError::bluetooth_unavailable(
                "The BLE target does not expose the FE35 GATT service.",
            ));
        };
        {
            let mut state = self.state.lock().unwrap();
            state.service = Some(service.clone());
        }

        let write_char = get_required_characteristic(&service, WRITE_CHARACTERISTIC_UUID)?;
        let write_props = write_char
            .CharacteristicProperties()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        if write_props.0 & GattCharacteristicProperties::Write.0 == 0 {
            return Err(RadioError::bluetooth_unavailable(
                "The FE35 write characteristic does not support write with response.",
            ));
        }

        let notify_char = get_required_characteristic(&service, NOTIFY_CHARACTERISTIC_UUID)?;
        let notify_props = notify_char
            .CharacteristicProperties()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        let descriptor_value = if notify_props.0 & GattCharacteristicProperties::Notify.0 != 0 {
            GattClientCharacteristicConfigurationDescriptorValue::Notify
        } else if notify_props.0 & GattCharacteristicProperties::Indicate.0 != 0 {
            GattClientCharacteristicConfigurationDescriptorValue::Indicate
        } else {
            return Err(RadioError::bluetooth_unavailable(
                "The FE35 notify characteristic supports neither notify nor indicate.",
            ));
        };

        {
            let mut state = self.state.lock().unwrap();
            state.write_characteristic = Some(write_char);
            state.notify_characteristic = Some(notify_char.clone());
        }

        let notification = Arc::clone(&self.notification);
        let handler = TypedEventHandler::<GattCharacteristic, GattValueChangedEventArgs>::new(
            move |_sender, args| {
                if let Ok(args) = args.ok() {
                    on_value_changed(&notification, args);
                }
                Ok(())
            },
        );
        let token = notify_char
            .ValueChanged(&handler)
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        {
            let mut state = self.state.lock().unwrap();
            state.value_changed_token = Some(token);
            state.value_changed_handler = Some(handler);
        }

        let subscribe_status = notify_char
            .WriteClientCharacteristicConfigurationDescriptorAsync(descriptor_value)
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?
            .join()
            .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
        if subscribe_status != GattCommunicationStatus::Success {
            let _ = notify_char.RemoveValueChanged(token);
            return Err(RadioError::bluetooth_unavailable(format!(
                "The FE35 CCCD subscription returned {}.",
                subscribe_status.0
            )));
        }

        let mut state = self.state.lock().unwrap();
        state.subscribed = true;
        Ok(())
    }

    /// Scans for the given public summary and connects to the strongest match.
    pub async fn connect_by_summary_async(
        &mut self,
        target_summary_hex: &str,
        timeout: Duration,
    ) -> Result<(), RadioError> {
        validate_summary_hex(target_summary_hex)?;
        validate_timeout(timeout)?;
        self.throw_if_disposed()?;

        let scanner = BleShareScanner::new();
        let devices: Vec<DiscoveredShareDevice> = scanner.scan_async(timeout, false).await?;
        let mut best: Option<DiscoveredShareDevice> = None;
        for device in devices {
            if !device
                .summary_hex
                .eq_ignore_ascii_case(target_summary_hex)
            {
                continue;
            }
            match &best {
                Some(current) if device.best_rssi_dbm <= current.best_rssi_dbm => {}
                _ => best = Some(device),
            }
        }
        let match_device = best.ok_or_else(|| {
            RadioError::timeout(
                "No BLE advertisement matched the requested share summary within the scan timeout.",
            )
        })?;
        if match_device.bluetooth_address() == 0 {
            return Err(RadioError::timeout(
                "No BLE advertisement matched the requested share summary within the scan timeout.",
            ));
        }
        self.connect_async(match_device.bluetooth_address(), timeout)
            .await
    }

    /// Connects directly to a previously discovered device when its address is known.
    pub async fn connect_device_async(
        &mut self,
        target: &DiscoveredShareDevice,
        timeout: Duration,
    ) -> Result<(), RadioError> {
        if target.bluetooth_address() != 0 {
            self.connect_async(target.bluetooth_address(), timeout).await
        } else {
            self.connect_by_summary_async(&target.summary_hex, timeout).await
        }
    }

    /// Writes one request to 2A00 with response and awaits the next 2A01
    /// notification payload.
    pub async fn exchange_async(
        &mut self,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, RadioError> {
        validate_request(request)?;
        validate_timeout(timeout)?;
        self.throw_if_disposed()?;
        self.ensure_connected()?;

        let future = async {
            let _gate = self.exchange_gate.lock().await;
            self.ensure_connected()?;
            {
                let mut notes = self
                    .notification
                    .lock()
                    .map_err(|_| RadioError::bluetooth_unavailable("notification state poisoned."))?;
                if let Some(fault) = &notes.fault {
                    return Err(RadioError::bluetooth_unavailable(fault.clone()));
                }
                notes.pending.clear();
            }
            self.write_core_async(request, timeout).await?;
            self.await_notification(timeout).await
        };

        match tokio::time::timeout(timeout, future).await {
            Ok(result) => result,
            Err(_) => Err(RadioError::timeout(
                "The BLE GATT exchange exceeded the requested timeout.",
            )),
        }
    }

    /// Writes one request to 2A00 with response without waiting for a notification.
    pub async fn write_only_async(&mut self, request: &[u8]) -> Result<(), RadioError> {
        validate_request(request)?;
        self.throw_if_disposed()?;
        self.ensure_connected()?;
        let _gate = self.exchange_gate.lock().await;
        self.ensure_connected()?;
        self.write_core_async(request, Duration::from_secs(30)).await
    }

    /// Waits for the next 2A01 notification without writing to 2A00.
    pub async fn receive_next_async(&mut self, timeout: Duration) -> Result<Vec<u8>, RadioError> {
        validate_timeout(timeout)?;
        self.throw_if_disposed()?;
        self.ensure_connected()?;

        let future = async {
            let _gate = self.exchange_gate.lock().await;
            self.ensure_connected()?;
            {
                let notes = self
                    .notification
                    .lock()
                    .map_err(|_| RadioError::bluetooth_unavailable("notification state poisoned."))?;
                if let Some(fault) = &notes.fault {
                    return Err(RadioError::bluetooth_unavailable(fault.clone()));
                }
            }
            self.await_notification(timeout).await
        };
        match tokio::time::timeout(timeout, future).await {
            Ok(result) => result,
            Err(_) => Err(RadioError::timeout(
                "The BLE GATT notification wait exceeded the requested timeout.",
            )),
        }
    }

    async fn write_core_async(&self, request: &[u8], _timeout: Duration) -> Result<(), RadioError> {
        let characteristic = match self.state.lock() {
            Ok(state) => state.write_characteristic.clone(),
            Err(_) => None,
        }
        .ok_or_else(|| {
            RadioError::invalid_configuration("The BLE GATT share client is not connected.")
        })?;

        let writer = DataWriter::new()
            .map_err(|e| map_conn_error(e, "The BLE GATT write failed"))?;
        writer
            .WriteBytes(request)
            .map_err(|e| map_conn_error(e, "The BLE GATT write failed"))?;
        let buffer = writer
            .DetachBuffer()
            .map_err(|e| map_conn_error(e, "The BLE GATT write failed"))?;
        let status = characteristic
            .WriteValueWithOptionAsync(&buffer, windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteOption::WriteWithResponse)
            .map_err(|e| map_conn_error(e, "The BLE GATT write failed"))?
            .join()
            .map_err(|e| map_conn_error(e, "The BLE GATT write failed"))?;
        if status != GattCommunicationStatus::Success {
            return Err(RadioError::bluetooth_unavailable(format!(
                "The BLE GATT write returned {}.",
                status.0
            )));
        }
        Ok(())
    }

    async fn await_notification(&self, _timeout: Duration) -> Result<Vec<u8>, RadioError> {
        let receiver = {
            let mut notes = self
                .notification
                .lock()
                .map_err(|_| RadioError::bluetooth_unavailable("notification state poisoned."))?;
            if let Some(fault) = &notes.fault {
                return Err(RadioError::bluetooth_unavailable(fault.clone()));
            }
            if let Some(data) = notes.pending.pop_front() {
                return Ok(data);
            }
            let (tx, rx) = oneshot::channel();
            notes.waiter = Some(tx);
            rx
        };
        match receiver.await {
            Ok(result) => result,
            Err(_) => Err(RadioError::bluetooth_unavailable(
                "The BLE notification channel was closed.",
            )),
        }
    }

    fn clear_notifications(&self) {
        if let Ok(mut notes) = self.notification.lock() {
            notes.pending.clear();
            notes.waiter = None;
            notes.fault = None;
        }
    }

    fn fail_notification(&self, message: &str) {
        let waiter = match self.notification.lock() {
            Ok(mut notes) => {
                if notes.fault.is_none() {
                    notes.fault = Some(message.to_string());
                }
                notes.waiter.take()
            }
            Err(_) => None,
        };
        if let Some(waiter) = waiter {
            let _ = waiter.send(Err(RadioError::bluetooth_unavailable(message)));
        }
    }

    fn ensure_connected(&self) -> Result<(), RadioError> {
        let connected = self
            .state
            .lock()
            .map(|s| {
                s.write_characteristic.is_some()
                    && s.notify_characteristic.is_some()
                    && s.subscribed
            })
            .unwrap_or(false);
        if connected {
            Ok(())
        } else {
            Err(RadioError::invalid_configuration(
                "The BLE GATT share client is not connected.",
            ))
        }
    }

    fn throw_if_disposed(&self) -> Result<(), RadioError> {
        if self.disposed.load(Ordering::SeqCst) {
            Err(RadioError::invalid_configuration(
                "BleGattShareClient was disposed.",
            ))
        } else {
            Ok(())
        }
    }

    fn reset_connection(&self) {
        let (notify_char, token, service, device) = match self.state.lock() {
            Ok(mut state) => {
                let notify_char = state.notify_characteristic.take();
                state.write_characteristic = None;
                state.value_changed_handler = None;
                let token = state.value_changed_token.take();
                let service = state.service.take();
                let device = state.device.take();
                state.subscribed = false;
                (notify_char, token, service, device)
            }
            Err(_) => return,
        };
        if let (Some(notify), Some(token)) = (notify_char, token) {
            let _ = notify.RemoveValueChanged(token);
        }
        if let Some(service) = service {
            let _ = service.Close();
        }
        if let Some(device) = device {
            let _ = device.Close();
        }
    }

    pub fn dispose(&mut self) {
        if self.disposed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            state.disposed = true;
        }
        self.fail_notification("The BLE GATT client was disposed.");
        let (notify_char, subscribed, token) = match self.state.lock() {
            Ok(mut state) => {
                let notify = state.notify_characteristic.clone();
                let subscribed = state.subscribed;
                let token = state.value_changed_token.take();
                state.subscribed = false;
                (notify, subscribed, token)
            }
            Err(_) => (None, false, None),
        };
        if let (Some(notify), Some(token)) = (notify_char.clone(), token) {
            let _ = notify.RemoveValueChanged(token);
        }
        if subscribed {
            if let Some(notify) = &notify_char {
                let _ = notify
                    .WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue::None,
                    )
                    .and_then(|op| op.join());
            }
        }
        self.reset_connection();
    }
}

impl Drop for BleGattShareClient {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn get_required_characteristic(
    service: &GattDeviceService,
    uuid: GUID,
) -> Result<GattCharacteristic, RadioError> {
    let result = service
        .GetCharacteristicsForUuidWithCacheModeAsync(uuid, BluetoothCacheMode::Uncached)
        .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?
        .join()
        .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
    let status = result
        .Status()
        .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?;
    if status != GattCommunicationStatus::Success {
        return Err(RadioError::bluetooth_unavailable(format!(
            "The GATT characteristic query for {:?} returned {}.",
            uuid, status.0
        )));
    }
    for characteristic in result
        .Characteristics()
        .map_err(|e| map_conn_error(e, "The BLE GATT connection failed"))?
    {
        if characteristic.Uuid().map(|u| u == uuid).unwrap_or(false) {
            return Ok(characteristic);
        }
    }
    Err(RadioError::bluetooth_unavailable(format!(
        "The FE35 service does not expose GATT characteristic {:?}.",
        uuid
    )))
}

fn on_value_changed(notification: &Arc<Mutex<NotificationState>>, args: &GattValueChangedEventArgs) {
    let buffer = match args.CharacteristicValue() {
        Ok(b) => b,
        Err(_) => {
            fail_notification_shared(notification, "The BLE notification callback failed.");
            return;
        }
    };
    let length = match buffer.Length() {
        Ok(l) => l as usize,
        Err(_) => {
            fail_notification_shared(notification, "The BLE notification callback failed.");
            return;
        }
    };
    if length > MAX_NOTIFICATION_BYTES {
        fail_notification_shared(
            notification,
            &format!(
                "A BLE notification exceeded the {}-byte bound.",
                MAX_NOTIFICATION_BYTES
            ),
        );
        return;
    }
    let data = match read_buffer(&buffer) {
        Ok(d) => d,
        Err(_) => {
            fail_notification_shared(notification, "The BLE notification callback failed.");
            return;
        }
    };
    let waiter = match notification.lock() {
        Ok(mut notes) => {
            if notes.fault.is_some() {
                return;
            }
            if let Some(sender) = notes.waiter.take() {
                Some(sender)
            } else {
                if notes.pending.len() >= MAX_PENDING_NOTIFICATIONS {
                    notes.fault = Some("The BLE notification queue overflowed.".to_string());
                    return;
                }
                notes.pending.push_back(data);
                return;
            }
        }
        Err(_) => return,
    };
    if let Some(sender) = waiter {
        let _ = sender.send(Ok(data));
    }
}

fn fail_notification_shared(notification: &Arc<Mutex<NotificationState>>, message: &str) {
    let waiter = match notification.lock() {
        Ok(mut notes) => {
            if notes.fault.is_none() {
                notes.fault = Some(message.to_string());
            }
            notes.waiter.take()
        }
        Err(_) => None,
    };
    if let Some(waiter) = waiter {
        let _ = waiter.send(Err(RadioError::bluetooth_unavailable(message)));
    }
}

// Keep the boxed future alias usable for API consumers that build async helpers.
pub fn spawn_detached<F: Future<Output = ()> + Send + 'static>(future: F) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gatt_uuids_match_server_constants() {
        assert_eq!(
            SHARE_SERVICE_UUID.to_u128(),
            0x0000_fe35_0000_1000_8000_00805f9b34fb
        );
        assert_eq!(
            WRITE_CHARACTERISTIC_UUID.to_u128(),
            0x0000_2a00_0000_1000_8000_00805f9b34fb
        );
        assert_eq!(
            NOTIFY_CHARACTERISTIC_UUID.to_u128(),
            0x0000_2a01_0000_1000_8000_00805f9b34fb
        );
        assert_eq!(
            SHARE_SERVICE_UUID,
            crate::ble_gatt_server::SHARE_SERVICE_UUID
        );
    }

    #[test]
    fn validation_matches_csharp_bounds() {
        assert!(validate_bluetooth_address(1).is_ok());
        assert!(validate_bluetooth_address(0).is_err());
        assert!(validate_bluetooth_address(1u64 << 48).is_err());

        assert!(validate_summary_hex("010203040506").is_ok());
        assert!(validate_summary_hex("ABCDEF123456").is_ok());
        assert!(validate_summary_hex("01020304050").is_err());
        assert!(validate_summary_hex("01020304050g").is_err());

        assert!(validate_request(&[0u8; MAX_ATTRIBUTE_BYTES]).is_ok());
        assert!(validate_request(&[0u8; MAX_ATTRIBUTE_BYTES + 1]).is_err());

        assert!(validate_timeout(Duration::from_millis(1)).is_ok());
        assert!(validate_timeout(Duration::from_millis(0)).is_err());
        assert!(validate_timeout(Duration::from_millis(u32::MAX as u64)).is_err());
    }

    #[tokio::test]
    async fn notification_queue_and_fault_semantics() {
        let client = BleGattShareClient::new();
        fail_notification_shared(&client.notification, "boom");
        assert_eq!(
            client.await_notification(Duration::from_millis(10)).await.unwrap_err().reason(),
            RadioFailureReason::BluetoothUnavailable
        );
        client.clear_notifications();
        client.notification.lock().unwrap().pending.push_back(vec![1, 2, 3]);
        assert_eq!(
            client.await_notification(Duration::from_millis(10)).await.unwrap(),
            vec![1, 2, 3]
        );
    }

    #[tokio::test]
    async fn disconnected_client_rejects_exchange_before_timeout() {
        let mut client = BleGattShareClient::new();
        let err = client
            .exchange_async(&[1, 2], Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.reason(), RadioFailureReason::InvalidConfiguration);
    }
}
