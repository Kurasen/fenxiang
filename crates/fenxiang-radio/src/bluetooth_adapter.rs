//! Local Bluetooth adapter helper mirroring
//! `Fenxiang.Radio/BluetoothAdapterHelper.cs`.
//!
//! Privacy boundary: the raw 48-bit Bluetooth address is returned only as the
//! six-byte big-endian value expected by the summary transform. It is never
//! written to a log, and no failure message includes it.

use windows::Devices::Bluetooth::BluetoothAdapter;
use windows::Devices::Radios::RadioState;

use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt};

const BLUETOOTH_ADDRESS_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Converts a WinRT 48-bit Bluetooth address into six big-endian bytes.
pub fn mac6_from_bluetooth_address(address: u64) -> Option<[u8; 6]> {
    if address == 0 || (address & !BLUETOOTH_ADDRESS_MASK) != 0 {
        return None;
    }
    let mut mac6 = [0u8; 6];
    for i in 0..6 {
        mac6[i] = ((address >> (8 * (5 - i))) & 0xFF) as u8;
    }
    Some(mac6)
}

/// Returns the local Bluetooth address as six bytes in wire (big-endian)
/// order, ready for `AuthKeyLoader.TransformSummary`.
pub async fn get_local_bluetooth_mac6() -> Result<[u8; 6], RadioError> {
    init_winrt().map_err(|e| {
        RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            format!(
                "The local Bluetooth adapter could not be queried ({}).",
                describe_hresult("Exception", hresult_of(&e))
            ),
            hresult_of(&e) as i32,
        )
    })?;

    let operation = BluetoothAdapter::GetDefaultAsync().map_err(|e| {
        RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            format!(
                "The local Bluetooth adapter could not be queried ({}).",
                describe_hresult("Exception", hresult_of(&e))
            ),
            hresult_of(&e) as i32,
        )
    })?;
    let adapter = operation.await.map_err(|e| {
        RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            format!(
                "The local Bluetooth adapter could not be queried ({}).",
                describe_hresult("Exception", hresult_of(&e))
            ),
            hresult_of(&e) as i32,
        )
    })?;

    let address = adapter.BluetoothAddress().map_err(|e| {
        RadioError::with_native(
            RadioFailureReason::BluetoothUnavailable,
            format!(
                "The local Bluetooth adapter could not be queried ({}).",
                describe_hresult("Exception", hresult_of(&e))
            ),
            hresult_of(&e) as i32,
        )
    })?;

    mac6_from_bluetooth_address(address).ok_or_else(|| {
        RadioError::new(
            RadioFailureReason::BluetoothUnavailable,
            "The local Bluetooth adapter did not expose a valid 48-bit address.",
        )
    })
}

/// True when a local Bluetooth adapter exists, supports BLE, and its radio
/// reports `RadioState::On`.
pub async fn is_bluetooth_available() -> bool {
    if init_winrt().is_err() {
        return false;
    }
    let adapter = match BluetoothAdapter::GetDefaultAsync() {
        Ok(op) => match op.await {
            Ok(a) => a,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    match adapter.IsLowEnergySupported() {
        Ok(true) => {}
        _ => return false,
    }
    let radio = match adapter.GetRadioAsync() {
        Ok(op) => match op.await {
            Ok(r) => r,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    matches!(radio.State(), Ok(RadioState::On))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac6_is_big_endian_and_validated() {
        let mac = mac6_from_bluetooth_address(0x0011_2233_4455).unwrap();
        assert_eq!(mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(mac6_from_bluetooth_address(0).is_none());
        assert!(mac6_from_bluetooth_address(0x0001_0000_0000_0000).is_none());
        assert!(mac6_from_bluetooth_address(0x0000_FFFF_FFFF_FFFF).is_some());
    }
}
