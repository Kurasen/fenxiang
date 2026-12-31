//! In-memory WinRT GATT server for the Fenxiang FE35 share service.
//!
//! Mirrors `Fenxiang.Radio/BleGattShareServer.cs`: exposes 2A00 write and
//! 2A01 notify/read characteristics on the FE35 service, forwards inbound
//! writes to a handler and notifies the subscribed peer. The provider is
//! always stopped in `Stop`/`Drop`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows::core::GUID;
use windows::Devices::Bluetooth::BluetoothError;
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristicProperties, GattLocalCharacteristic,
    GattLocalCharacteristicParameters, GattProtectionLevel, GattServiceProvider,
    GattWriteOption, GattWriteRequestedEventArgs,
};
use windows::Foundation::{Deferral, TypedEventHandler};
use windows::Storage::Streams::DataWriter;

use crate::ble_scanner::read_buffer;
use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt};

pub const SHARE_SERVICE_UUID: GUID = GUID::from_u128(0x0000_fe35_0000_1000_8000_00805f9b34fb);
pub const WRITE_CHARACTERISTIC_UUID: GUID =
    GUID::from_u128(0x0000_2a00_0000_1000_8000_00805f9b34fb);
pub const NOTIFY_CHARACTERISTIC_UUID: GUID =
    GUID::from_u128(0x0000_2a01_0000_1000_8000_00805f9b34fb);

pub const MAX_WRITE_BYTES: usize = 512;
pub const INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR: u8 = 0x0D;
pub const INSUFFICIENT_RESOURCES_PROTOCOL_ERROR: u8 = 0x11;

/// Builds a Bluetooth SIG 16-bit UUID (`0000xxxx-0000-1000-8000-00805f9b34fb`).
pub const fn bluetooth_uuid16(short: u16) -> GUID {
    GUID::from_u128(0x0000_0000_0000_1000_8000_00805f9b34fb | ((short as u128) << 96))
}

/// Public type alias for the async write handler.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub type WriteHandler =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<Option<Vec<u8>>> + Send + Sync>;

struct ServerState {
    provider: Option<GattServiceProvider>,
    write_characteristic: Option<GattLocalCharacteristic>,
    notify_characteristic: Option<GattLocalCharacteristic>,
    write_token: Option<i64>,
    handler: Option<WriteHandler>,
    cancelled: Arc<AtomicBool>,
    started: bool,
    disposed: bool,
}

/// In-memory WinRT GATT server for the FE35 share service.
pub struct BleGattShareServer {
    state: Arc<Mutex<ServerState>>,
}

impl Default for BleGattShareServer {
    fn default() -> Self {
        Self::new()
    }
}

struct DeferralGuard(Option<Deferral>);

impl Drop for DeferralGuard {
    fn drop(&mut self) {
        if let Some(deferral) = self.0.take() {
            let _ = deferral.Complete();
        }
    }
}

fn map_windows_error(err: windows::core::Error) -> RadioError {
    let hr = hresult_of(&err);
    RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        format!(
            "The FE35 GATT server failed ({}).",
            describe_hresult("Exception", hr)
        ),
        hr as i32,
    )
}

/// Validates an inbound write payload length; returns the ATT protocol error
/// code when the value exceeds the 512-byte bound.
pub fn validate_write_value_len(length: usize) -> Result<(), u8> {
    if length > MAX_WRITE_BYTES {
        Err(INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR)
    } else {
        Ok(())
    }
}

impl BleGattShareServer {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ServerState {
                provider: None,
                write_characteristic: None,
                notify_characteristic: None,
                write_token: None,
                handler: None,
                cancelled: Arc::new(AtomicBool::new(false)),
                started: false,
                disposed: false,
            })),
        }
    }

    /// Registers the inbound 2A00 write handler; returns reply bytes for 2A01.
    pub fn set_on_write_received<F, Fut>(&self, handler: F)
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        if let Ok(mut state) = self.state.lock() {
            state.handler = Some(Arc::new(move |bytes| Box::pin(handler(bytes))));
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().map(|s| s.started).unwrap_or(false)
    }

    /// Creates the FE35 provider and characteristics, then starts connectable
    /// and discoverable advertising so a phone can open the inbound link.
    pub async fn start_async(&mut self) -> Result<(), RadioError> {
        init_winrt().map_err(map_windows_error)?;

        {
            let state = self
                .state
                .lock()
                .map_err(|_| RadioError::bluetooth_unavailable("GATT server state poisoned."))?;
            if state.disposed {
                return Err(RadioError::invalid_configuration(
                    "BleGattShareServer was disposed.",
                ));
            }
            if state.started {
                return Err(RadioError::invalid_configuration(
                    "The FE35 GATT server is already running.",
                ));
            }
        }

        let result = (|| -> Result<(GattServiceProvider, GattLocalCharacteristic, GattLocalCharacteristic, i64), RadioError> {
            let provider_result = GattServiceProvider::CreateAsync(SHARE_SERVICE_UUID)
                .map_err(map_windows_error)?
                .join()
                .map_err(map_windows_error)?;
            if provider_result.Error().map_err(map_windows_error)? != BluetoothError::Success {
                return Err(RadioError::new(
                    RadioFailureReason::BluetoothUnavailable,
                    format!(
                        "The FE35 GATT service provider could not be created ({}).",
                        provider_result.Error().map(|e| e.0).unwrap_or(-1)
                    ),
                ));
            }
            let provider = provider_result.ServiceProvider().map_err(map_windows_error)?;

            let write_params = GattLocalCharacteristicParameters::new().map_err(map_windows_error)?;
            write_params
                .SetCharacteristicProperties(GattCharacteristicProperties(
                    GattCharacteristicProperties::Write.0
                        | GattCharacteristicProperties::WriteWithoutResponse.0,
                ))
                .map_err(map_windows_error)?;
            write_params
                .SetReadProtectionLevel(GattProtectionLevel::Plain)
                .map_err(map_windows_error)?;
            write_params
                .SetWriteProtectionLevel(GattProtectionLevel::Plain)
                .map_err(map_windows_error)?;

            let write_result = provider
                .Service()
                .map_err(map_windows_error)?
                .CreateCharacteristicAsync(WRITE_CHARACTERISTIC_UUID, &write_params)
                .map_err(map_windows_error)?
                .join()
                .map_err(map_windows_error)?;
            if write_result.Error().map_err(map_windows_error)? != BluetoothError::Success {
                return Err(RadioError::new(
                    RadioFailureReason::BluetoothUnavailable,
                    "The FE35 2A00 write characteristic could not be created.",
                ));
            }
            let write_characteristic = write_result.Characteristic().map_err(map_windows_error)?;

            let notify_params = GattLocalCharacteristicParameters::new().map_err(map_windows_error)?;
            notify_params
                .SetCharacteristicProperties(GattCharacteristicProperties(
                    GattCharacteristicProperties::Notify.0
                        | GattCharacteristicProperties::Indicate.0,
                ))
                .map_err(map_windows_error)?;
            notify_params
                .SetReadProtectionLevel(GattProtectionLevel::Plain)
                .map_err(map_windows_error)?;
            notify_params
                .SetWriteProtectionLevel(GattProtectionLevel::Plain)
                .map_err(map_windows_error)?;

            let notify_result = provider
                .Service()
                .map_err(map_windows_error)?
                .CreateCharacteristicAsync(NOTIFY_CHARACTERISTIC_UUID, &notify_params)
                .map_err(map_windows_error)?
                .join()
                .map_err(map_windows_error)?;
            if notify_result.Error().map_err(map_windows_error)? != BluetoothError::Success {
                return Err(RadioError::new(
                    RadioFailureReason::BluetoothUnavailable,
                    "The FE35 2A01 notify characteristic could not be created.",
                ));
            }
            let notify_characteristic = notify_result.Characteristic().map_err(map_windows_error)?;

            let state_for_cb = Arc::clone(&self.state);
            let handler = TypedEventHandler::<GattLocalCharacteristic, GattWriteRequestedEventArgs>::new(
                move |_sender, args| {
                    let args = match args.ok() {
                        Ok(args) => args.clone(),
                        Err(_) => return Ok(()),
                    };
                    let state = Arc::clone(&state_for_cb);
                    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                        runtime.spawn(async move {
                            process_write(state, args).await;
                        });
                    } else if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        runtime.block_on(async move {
                            process_write(state, args).await;
                        });
                    }
                    Ok(())
                },
            );
            let token = write_characteristic
                .WriteRequested(&handler)
                .map_err(map_windows_error)?;

            if let Err(err) = provider.StartAdvertising() {
                let _ = write_characteristic.RemoveWriteRequested(token);
                let _ = provider.StopAdvertising();
                return Err(map_windows_error(err));
            }

            Ok((provider, write_characteristic, notify_characteristic, token))
        })();

        let (provider, write_characteristic, notify_characteristic, token) = match result {
            Ok(v) => v,
            Err(err) => return Err(err),
        };

        let mut state = self
            .state
            .lock()
            .map_err(|_| RadioError::bluetooth_unavailable("GATT server state poisoned."))?;
        if state.disposed {
            let _ = write_characteristic.RemoveWriteRequested(token);
            let _ = provider.StopAdvertising();
            return Err(RadioError::invalid_configuration(
                "BleGattShareServer was disposed.",
            ));
        }
        state.provider = Some(provider);
        state.write_characteristic = Some(write_characteristic);
        state.notify_characteristic = Some(notify_characteristic);
        state.write_token = Some(token);
        state.cancelled = Arc::new(AtomicBool::new(false));
        state.started = true;
        Ok(())
    }

    /// Stops advertising, detaches the write handler, and cancels the lifetime
    /// flag seen by in-flight handlers. Safe to call repeatedly.
    pub fn stop(&mut self) {
        let (provider, write_characteristic, token, cancelled) = match self.state.lock() {
            Ok(mut state) => {
                if !state.started {
                    return;
                }
                state.started = false;
                let provider = state.provider.take();
                let write_characteristic = state.write_characteristic.take();
                let token = state.write_token.take();
                state.notify_characteristic = None;
                let cancelled = Arc::clone(&state.cancelled);
                (provider, write_characteristic, token, cancelled)
            }
            Err(_) => return,
        };
        cancelled.store(true, Ordering::SeqCst);
        if let (Some(characteristic), Some(token)) = (write_characteristic, token) {
            let _ = characteristic.RemoveWriteRequested(token);
        }
        if let Some(provider) = provider {
            let _ = provider.StopAdvertising();
        }
    }

    pub fn dispose(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if state.disposed {
                return;
            }
            state.disposed = true;
        }
        self.stop();
    }
}

impl Drop for BleGattShareServer {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.disposed = true;
        }
        self.stop();
    }
}

async fn process_write(state: Arc<Mutex<ServerState>>, args: GattWriteRequestedEventArgs) {
    let deferral = DeferralGuard(args.GetDeferral().ok());
    let session = match args.Session() {
        Ok(s) => s,
        Err(_) => return,
    };
    let request = match args.GetRequestAsync().and_then(|op| op.join()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let option = request.Option().unwrap_or(GattWriteOption::WriteWithoutResponse);
    let length = match request.Value().and_then(|b| b.Length()) {
        Ok(l) => l as usize,
        Err(_) => return,
    };
    if validate_write_value_len(length).is_err() {
        if option == GattWriteOption::WriteWithResponse {
            let _ = request.RespondWithProtocolError(INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR);
        }
        return;
    }
    let request_bytes = match request.Value().and_then(|b| read_buffer(&b)) {
        Ok(bytes) => bytes,
        Err(_) => return,
    };
    let mut responded = false;
    if option == GattWriteOption::WriteWithResponse {
        if request.Respond().is_err() {
            return;
        }
        responded = true;
    }

    let (handler, cancelled, notify_characteristic) = match state.lock() {
        Ok(state) => (
            state.handler.clone(),
            Arc::clone(&state.cancelled),
            state.notify_characteristic.clone(),
        ),
        Err(_) => return,
    };
    let (Some(handler), Some(notify_characteristic)) = (handler, notify_characteristic) else {
        return;
    };
    if cancelled.load(Ordering::SeqCst) {
        return;
    }
    let reply = handler(request_bytes).await;
    let Some(reply) = reply else {
        return;
    };
    if reply.is_empty() || cancelled.load(Ordering::SeqCst) {
        return;
    }
    if notify_async(&notify_characteristic, &session, &reply).is_err() && !responded {
        if option == GattWriteOption::WriteWithResponse {
            let _ = request.RespondWithProtocolError(INSUFFICIENT_RESOURCES_PROTOCOL_ERROR);
        }
    }
    drop(deferral);
}

fn notify_async(
    notify_characteristic: &GattLocalCharacteristic,
    session: &windows::Devices::Bluetooth::GenericAttributeProfile::GattSession,
    reply: &[u8],
) -> Result<(), windows::core::Error> {
    let clients = notify_characteristic.SubscribedClients()?;
    let session_id = session.DeviceId()?.Id()?.to_string_lossy();
    let mut target = None;
    let mut count = 0usize;
    for client in clients.into_iter() {
        if let Ok(device_id) = client.Session().and_then(|s| s.DeviceId()).and_then(|d| d.Id()) {
            if device_id.to_string_lossy() == session_id {
                target = Some(client);
                break;
            }
        }
        count += 1;
    }
    let target = match target {
        Some(t) => t,
        None => {
            let all = notify_characteristic.SubscribedClients()?;
            if all.Size()? != 1 {
                return Ok(());
            }
            let _ = count;
            all.GetAt(0)?
        }
    };
    let writer = DataWriter::new()?;
    writer.WriteBytes(reply)?;
    let buffer = writer.DetachBuffer()?;
    notify_characteristic
        .NotifyValueForSubscribedClientAsync(&buffer, &target)?
        .join()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fe35_and_gatt_uuids_match_csharp_values() {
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
        assert_eq!(bluetooth_uuid16(0xfe35), SHARE_SERVICE_UUID);
        assert_eq!(bluetooth_uuid16(0x2a00), WRITE_CHARACTERISTIC_UUID);
        assert_eq!(bluetooth_uuid16(0x2a01), NOTIFY_CHARACTERISTIC_UUID);
    }

    #[test]
    fn write_value_bound_maps_to_att_protocol_error() {
        assert_eq!(validate_write_value_len(0), Ok(()));
        assert_eq!(validate_write_value_len(MAX_WRITE_BYTES), Ok(()));
        assert_eq!(
            validate_write_value_len(MAX_WRITE_BYTES + 1),
            Err(INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR)
        );
        assert_eq!(INVALID_ATTRIBUTE_LENGTH_PROTOCOL_ERROR, 0x0D);
        assert_eq!(INSUFFICIENT_RESOURCES_PROTOCOL_ERROR, 0x11);
    }

    #[test]
    fn server_starts_not_running_and_handler_is_stored() {
        let mut server = BleGattShareServer::new();
        assert!(!server.is_running());
        server.set_on_write_received(|bytes| async move {
            if bytes.is_empty() {
                None
            } else {
                Some(bytes)
            }
        });
        assert!(server.state.lock().unwrap().handler.is_some());
        server.stop();
    }
}
