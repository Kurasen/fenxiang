//! WinRT BLE advertiser probe.
//!
//! Mirrors the relevant portion of `Fenxiang.Radio/WinRtBleAdvertiser.cs`:
//! publishes manufacturer data with company id 0x027D, bridges the
//! `StatusChanged` event into a `tokio::sync::watch` channel, waits up to 3
//! seconds for `Started`, then calls `Stop()` and verifies the stopped state.
//! The WinRT publisher is wrapped in a type whose `Drop` always calls `Stop()`.

use std::time::{Duration, Instant};

use tokio::sync::watch;
use windows::core::Error;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs, BluetoothLEManufacturerData,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::DataWriter;

use crate::{init_winrt, win32_of, ProbeFailure, ProbeResult};

pub const COMPANY_ID: u16 = 0x027D;
pub const BLE_LEGACY_MAX: usize = 31;
pub const TEST_SUMMARY: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

const START_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Passive 0x0E discovery frame used by the C# reference:
/// `0e 50 f8 00 00 00 01 00 01 06 <summary6>`.
pub fn build_passive_adv_frame(summary6: [u8; 6]) -> [u8; 16] {
    let mut frame = [0u8; 16];
    frame[0] = 0x0E;
    frame[1..9].copy_from_slice(&[0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]);
    frame[9] = 0x06;
    frame[10..16].copy_from_slice(&summary6);
    frame
}

/// Test manufacturer payload (inner 0x0E frame, company id is passed separately
/// to `BluetoothLEManufacturerData`).
pub fn build_test_payload() -> Vec<u8> {
    build_passive_adv_frame(TEST_SUMMARY).to_vec()
}

/// Encapsulates a manufacturer payload into a raw AD section including the
/// leading length byte, AD type 0xFF and the little-endian company id.
pub fn build_manufacturer_ad_section(
    company_id: u16,
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let payload_with_company = 2 + payload.len();
    if payload_with_company + 2 > BLE_LEGACY_MAX {
        return Err("advertising section exceeds the 31-byte BLE legacy limit");
    }

    let mut section = Vec::with_capacity(payload_with_company + 2);
    section.push((payload_with_company + 1) as u8);
    section.push(0xFF);
    section.extend_from_slice(&company_id.to_le_bytes());
    section.extend_from_slice(payload);
    Ok(section)
}

#[derive(Clone, Copy, Debug, Default)]
struct BleStatusSnapshot {
    status: i32,
    error: i32,
}

struct BlePublisher {
    inner: BluetoothLEAdvertisementPublisher,
    status_token: Option<i64>,
    _handler: Option<
        TypedEventHandler<
            BluetoothLEAdvertisementPublisher,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        >,
    >,
}

impl Drop for BlePublisher {
    fn drop(&mut self) {
        if let Some(token) = self.status_token.take() {
            let _ = self.inner.RemoveStatusChanged(token);
        }
        let _ = self.inner.Stop();
    }
}

enum WaitFailure {
    Aborted(i32),
    Status(Error),
    ChannelClosed,
}

enum StopOutcome {
    Stopped,
    Aborted(i32),
    Timeout,
    Error(Error),
}

fn stop_outcome_text(outcome: &StopOutcome) -> String {
    match outcome {
        StopOutcome::Stopped => "stop_status=stopped".to_string(),
        StopOutcome::Aborted(code) => format!("stop_status=aborted_error={}", code),
        StopOutcome::Timeout => "stop_status=timeout".to_string(),
        StopOutcome::Error(e) => format!("stop_status=error_win32={}", win32_of(e)),
    }
}

impl BlePublisher {
    fn create(payload: &[u8], tx: watch::Sender<BleStatusSnapshot>) -> Result<Self, Error> {
        let inner = BluetoothLEAdvertisementPublisher::new()?;

        let tx_handler = tx;
        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementPublisher,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            let args = args.ok()?;
            let status = args.Status()?.0;
            let error = args.Error().map(|e| e.0).unwrap_or(0);
            tx_handler.send_replace(BleStatusSnapshot { status, error });
            Ok(())
        });

        let status_token = inner.StatusChanged(&handler)?;
        let publisher = Self {
            inner,
            status_token: Some(status_token),
            _handler: Some(handler),
        };

        let writer = DataWriter::new()?;
        writer.WriteBytes(payload)?;
        let buffer = writer.DetachBuffer()?;
        let manufacturer = BluetoothLEManufacturerData::Create(COMPANY_ID, &buffer)?;
        let advertisement = publisher.inner.Advertisement()?;
        advertisement.ManufacturerData()?.Append(&manufacturer)?;

        Ok(publisher)
    }
}

async fn wait_for_started(
    rx: &mut watch::Receiver<BleStatusSnapshot>,
    publisher: &BluetoothLEAdvertisementPublisher,
) -> Result<(), WaitFailure> {
    loop {
        match publisher.Status() {
            Ok(status) if status == BluetoothLEAdvertisementPublisherStatus::Started => return Ok(()),
            Ok(status) if status == BluetoothLEAdvertisementPublisherStatus::Aborted => {
                let err = rx.borrow().error;
                return Err(WaitFailure::Aborted(err));
            }
            Ok(_) => {}
            Err(e) => return Err(WaitFailure::Status(e)),
        }

        let snapshot = *rx.borrow_and_update();
        if snapshot.status == BluetoothLEAdvertisementPublisherStatus::Started.0 {
            return Ok(());
        }
        if snapshot.status == BluetoothLEAdvertisementPublisherStatus::Aborted.0 {
            return Err(WaitFailure::Aborted(snapshot.error));
        }

        if rx.changed().await.is_err() {
            return Err(WaitFailure::ChannelClosed);
        }
    }
}

async fn stop_and_verify(publisher: &BlePublisher) -> StopOutcome {
    if let Err(e) = publisher.inner.Stop() {
        return StopOutcome::Error(e);
    }

    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        match publisher.inner.Status() {
            Ok(status) if status == BluetoothLEAdvertisementPublisherStatus::Stopped => {
                return StopOutcome::Stopped;
            }
            Ok(status) if status == BluetoothLEAdvertisementPublisherStatus::Aborted => {
                return StopOutcome::Aborted(0);
            }
            Ok(_) => {}
            Err(e) => return StopOutcome::Error(e),
        }

        if Instant::now() >= deadline {
            return StopOutcome::Timeout;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn run_inner() -> Result<String, ProbeFailure> {
    init_winrt().map_err(|e| ProbeFailure::from_winrt(e, "winrt_init"))?;

    let payload = build_test_payload();
    let (tx, mut rx) = watch::channel(BleStatusSnapshot {
        status: BluetoothLEAdvertisementPublisherStatus::Created.0,
        error: 0,
    });

    let publisher =
        BlePublisher::create(&payload, tx).map_err(|e| ProbeFailure::from_winrt(e, "publisher_create"))?;

    publisher
        .inner
        .Start()
        .map_err(|e| ProbeFailure::from_winrt(e, "publisher_start"))?;

    let wait = tokio::time::timeout(START_TIMEOUT, wait_for_started(&mut rx, &publisher.inner)).await;
    match wait {
        Err(_) => {
            let stop = stop_and_verify(&publisher).await;
            return Err(ProbeFailure::simple(
                "timeout",
                None,
                format!("started=false;timeout_ms=3000;{}", stop_outcome_text(&stop)),
            ));
        }
        Ok(Err(WaitFailure::Aborted(code))) => {
            let stop = stop_and_verify(&publisher).await;
            return Err(ProbeFailure::simple(
                "failed",
                Some(code as u32),
                format!(
                    "started=false;publisher_aborted_error={};{}",
                    code,
                    stop_outcome_text(&stop)
                ),
            ));
        }
        Ok(Err(WaitFailure::Status(e))) => {
            let stop = stop_and_verify(&publisher).await;
            let mut failure = ProbeFailure::from_winrt(e, "publisher_status");
            failure.detail.push(';');
            failure.detail.push_str(&stop_outcome_text(&stop));
            return Err(failure);
        }
        Ok(Err(WaitFailure::ChannelClosed)) => {
            let stop = stop_and_verify(&publisher).await;
            return Err(ProbeFailure::simple(
                "failed",
                None,
                format!("started=false;status_watch_closed;{}", stop_outcome_text(&stop)),
            ));
        }
        Ok(Ok(())) => {}
    }

    let stop = stop_and_verify(&publisher).await;
    match stop {
        StopOutcome::Stopped => Ok(format!(
            "company_id=0x{:04X};payload_len={};started=true;stop_status=stopped",
            COMPANY_ID,
            payload.len()
        )),
        StopOutcome::Aborted(code) => Err(ProbeFailure::simple(
            "failed",
            Some(code as u32),
            format!("started=true;stop_status=aborted_error={}", code),
        )),
        StopOutcome::Timeout => Err(ProbeFailure::simple(
            "timeout",
            None,
            "started=true;stop_status=timeout;stop_timeout_ms=2000".to_string(),
        )),
        StopOutcome::Error(e) => {
            let mut failure = ProbeFailure::from_winrt(e, "publisher_stop");
            failure.detail.push_str(";started=true");
            Err(failure)
        }
    }
}

/// Runs the BLE WinRT advertiser probe and returns a structured result.
pub async fn run_ble_probe() -> ProbeResult {
    let start = Instant::now();
    let mut result = ProbeResult::new("ble");
    match run_inner().await {
        Ok(detail) => {
            result.status = "ok";
            result.detail = detail;
        }
        Err(failure) => {
            result.status = failure.status;
            result.hresult = failure.hresult;
            result.error_code = failure.error_code;
            result.detail = failure.detail;
        }
    }
    result.elapsed_ms = start.elapsed().as_millis() as u64;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_frame_matches_reference_layout() {
        let frame = build_passive_adv_frame([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        assert_eq!(
            frame,
            [
                0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x06, 0x01, 0x02, 0x03,
                0x04, 0x05, 0x06
            ]
        );
    }

    #[test]
    fn manufacturer_ad_section_encapsulates_company_id_and_payload() {
        let payload = build_test_payload();
        assert_eq!(payload.len(), 16);
        let section = build_manufacturer_ad_section(COMPANY_ID, &payload).unwrap();
        assert_eq!(
            section,
            vec![
                0x13, 0xFF, 0x7D, 0x02, 0x0E, 0x50, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
                0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
            ]
        );
        assert_eq!(section.len(), 20);
        assert_eq!(&section[2..4], &COMPANY_ID.to_le_bytes());
    }

    #[test]
    fn manufacturer_ad_section_rejects_overlong_payload() {
        let max_ok = vec![0u8; BLE_LEGACY_MAX - 4];
        assert!(build_manufacturer_ad_section(COMPANY_ID, &max_ok).is_ok());
        let too_long = vec![0u8; BLE_LEGACY_MAX - 3];
        assert!(build_manufacturer_ad_section(COMPANY_ID, &too_long).is_err());
    }
}
