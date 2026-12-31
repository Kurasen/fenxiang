//! WinRT BLE advertising backend and Stage 1 probe.
//!
//! Mirrors `Fenxiang.Radio/WinRtBleAdvertiser.cs`:
//! - publishes manufacturer data with company id 0x027D
//! - starts best-effort auxiliary 0x16 / FE35 service-data publishers
//! - the Stage 1 probe bridges `StatusChanged` into a `tokio::sync::watch`
//!   channel, waits up to 3 seconds for `Started`, then calls `Stop()`.
//! The WinRT publisher is wrapped in a type whose `Drop` always calls `Stop()`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use fenxiang_core::protocol::ble_adv::{parse_ad_sections, BleAdvertisementConfig};
use tokio::sync::watch;
use windows::core::Error;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementDataSection, BluetoothLEAdvertisementPublisher,
    BluetoothLEAdvertisementPublisherStatus, BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
    BluetoothLEManufacturerData,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::DataWriter;

use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt, win32_of, ProbeFailure, ProbeResult};

pub const COMPANY_ID: u16 = 0x027D;
pub const BLE_LEGACY_MAX: usize = 31;
pub const TEST_SUMMARY: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
pub const SERVICE_DATA16_DATA_TYPE: u8 = 0x16;
pub const BACKEND_NAME: &str = "winrt_ble";

const START_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// A BLE advertising backend that can start, stop and report one fixed
/// advertisement configuration (mirrors C# `IBleAdvertiser`).
pub trait BleAdvertiser {
    /// True while the backend reports its advertisement as active.
    fn is_running(&self) -> bool;

    /// Stable, secret-free backend identifier for diagnostics.
    fn backend_name(&self) -> &'static str;

    /// Starts advertising from an already-built configuration.
    fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError>;

    /// Stops advertising and releases the backend's radio resources.
    fn stop(&mut self);

    /// Performs a lightweight in-place keepalive. Returns `false` to signal a
    /// full restart.
    fn try_keepalive(&mut self) -> bool {
        false
    }
}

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

/// Extracts the manufacturer payload and every 16-bit service-data payload from
/// the raw AD sections of all advertising instances.
pub fn extract_payloads(
    config: &BleAdvertisementConfig,
) -> Result<(u16, Vec<u8>, Vec<Vec<u8>>), RadioError> {
    if config.instances.is_empty() {
        return Err(RadioError::invalid_configuration(
            "At least one advertising instance is required.",
        ));
    }
    let mut sections: Vec<Option<&[u8]>> = Vec::with_capacity(config.instances.len() * 2);
    for instance in &config.instances {
        sections.push(Some(instance.advertising.as_slice()));
        sections.push(Some(instance.scan_response.as_slice()));
    }
    Ok(parse_ad_sections(sections))
}

fn describe_error(err: &Error) -> String {
    describe_hresult("Exception", hresult_of(err))
}

fn map_start_error(err: Error) -> RadioError {
    RadioError::with_native(
        RadioFailureReason::BluetoothUnavailable,
        format!(
            "The Windows BLE advertisement publisher could not start ({}).",
            describe_error(&err)
        ),
        hresult_of(&err) as i32,
    )
}

/// Owns one WinRT publisher; `Drop` always calls `Stop()`.
struct PublisherHandle {
    publisher: BluetoothLEAdvertisementPublisher,
}

impl PublisherHandle {
    fn new(publisher: BluetoothLEAdvertisementPublisher) -> Self {
        Self { publisher }
    }

    fn try_stop_quietly(&self) {
        let _ = self.publisher.Stop();
    }
}

impl Drop for PublisherHandle {
    fn drop(&mut self) {
        let _ = self.publisher.Stop();
    }
}

struct WinRtState {
    publishers: Vec<PublisherHandle>,
    started: bool,
    disposed: bool,
}

/// Vendor-neutral Windows WinRT BLE advertising backend.
pub struct WinRtBleAdvertiser {
    state: Mutex<WinRtState>,
}

impl Default for WinRtBleAdvertiser {
    fn default() -> Self {
        Self::new()
    }
}

impl WinRtBleAdvertiser {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(WinRtState {
                publishers: Vec::new(),
                started: false,
                disposed: false,
            }),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    pub fn is_running(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.started)
            .unwrap_or(false)
    }

    pub fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        let payloads = extract_payloads(config)?;
        if payloads.1.is_empty() {
            return Err(RadioError::invalid_configuration(
                "The configuration must contain manufacturer data with a non-empty payload.",
            ));
        }

        init_winrt().map_err(map_start_error)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| RadioError::bluetooth_unavailable("WinRT BLE state lock poisoned."))?;
        if state.disposed {
            return Err(RadioError::invalid_configuration(
                "WinRtBleAdvertiser was disposed.",
            ));
        }
        if state.started {
            return Err(RadioError::invalid_configuration(
                "WinRT BLE advertising is already running.",
            ));
        }

        let result = (|| -> Result<Vec<PublisherHandle>, RadioError> {
            let primary_publisher = create_manufacturer_publisher(payloads.0, &payloads.1)
                .map_err(map_start_error)?;
            let primary = PublisherHandle::new(primary_publisher);
            primary
                .publisher
                .Start()
                .map_err(map_start_error)?;
            if primary.publisher.Status().map_err(map_start_error)?
                == BluetoothLEAdvertisementPublisherStatus::Aborted
            {
                return Err(RadioError::new(
                    RadioFailureReason::BluetoothUnavailable,
                    "The Windows BLE advertisement publisher was aborted immediately.",
                ));
            }

            let mut publishers = vec![primary];
            for service_data in &payloads.2 {
                if let Some(auxiliary) = try_start_service_data_publisher(service_data) {
                    publishers.push(PublisherHandle::new(auxiliary));
                }
            }
            Ok(publishers)
        })();

        match result {
            Ok(publishers) => {
                state.publishers = publishers;
                state.started = true;
                Ok(())
            }
            Err(err) => {
                stop_locked(&mut state);
                Err(err)
            }
        }
    }

    /// Checks whether the primary WinRT publisher is still alive (not aborted
    /// or stopped). Returns `false` to trigger a full restart otherwise.
    pub fn try_keepalive(&mut self) -> bool {
        let state = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return false,
        };
        if state.disposed || !state.started || state.publishers.is_empty() {
            return false;
        }
        match state.publishers[0].publisher.Status() {
            Ok(status) => !matches!(
                status,
                BluetoothLEAdvertisementPublisherStatus::Aborted
                    | BluetoothLEAdvertisementPublisherStatus::Stopped
            ),
            Err(_) => false,
        }
    }

    pub fn stop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            stop_locked(&mut state);
        }
    }

    pub fn dispose(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if state.disposed {
                return;
            }
            state.disposed = true;
            stop_locked(&mut state);
        }
    }
}

impl BleAdvertiser for WinRtBleAdvertiser {
    fn is_running(&self) -> bool {
        WinRtBleAdvertiser::is_running(self)
    }

    fn backend_name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        WinRtBleAdvertiser::start(self, config)
    }

    fn stop(&mut self) {
        WinRtBleAdvertiser::stop(self)
    }

    fn try_keepalive(&mut self) -> bool {
        WinRtBleAdvertiser::try_keepalive(self)
    }
}

impl Drop for WinRtBleAdvertiser {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.disposed = true;
            stop_locked(&mut state);
        }
    }
}

fn stop_locked(state: &mut WinRtState) {
    for publisher in state.publishers.drain(..) {
        publisher.try_stop_quietly();
    }
    state.started = false;
}

fn create_manufacturer_publisher(
    company_id: u16,
    payload: &[u8],
) -> Result<BluetoothLEAdvertisementPublisher, Error> {
    let publisher = BluetoothLEAdvertisementPublisher::new()?;
    let writer = DataWriter::new()?;
    writer.WriteBytes(payload)?;
    let buffer = writer.DetachBuffer()?;
    let manufacturer = BluetoothLEManufacturerData::Create(company_id, &buffer)?;
    let advertisement = publisher.Advertisement()?;
    advertisement.ManufacturerData()?.Append(&manufacturer)?;
    Ok(publisher)
}

fn try_start_service_data_publisher(
    payload: &[u8],
) -> Option<BluetoothLEAdvertisementPublisher> {
    let attempt = (|| -> Result<BluetoothLEAdvertisementPublisher, Error> {
        let publisher = BluetoothLEAdvertisementPublisher::new()?;
        let writer = DataWriter::new()?;
        writer.WriteBytes(payload)?;
        let buffer = writer.DetachBuffer()?;
        let section = BluetoothLEAdvertisementDataSection::Create(
            SERVICE_DATA16_DATA_TYPE,
            &buffer,
        )?;
        let advertisement = publisher.Advertisement()?;
        advertisement.DataSections()?.Append(&section)?;
        publisher.Start()?;
        if publisher.Status()? == BluetoothLEAdvertisementPublisherStatus::Aborted {
            let _ = publisher.Stop();
            return Err(Error::from(windows::Win32::Foundation::E_FAIL));
        }
        Ok(publisher)
    })();
    attempt.ok()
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
