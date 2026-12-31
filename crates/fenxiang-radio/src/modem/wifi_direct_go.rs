// SPDX-License-Identifier: MIT
// Dedicated WinRT autonomous Wi-Fi Direct GO host for communication sharing (never uses ICS/Mobile Hotspot).
//
// Port of `Fenxiang.Radio/Modem/ModemWifiDirectGoHost.cs` (MIT, independent
// clean-room implementation). The WinRT publisher, status event handler and
// WLAN handles are owned by RAII wrappers; credentials redact themselves in
// `Debug`/`Display`.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{Error, HSTRING};
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatus,
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs, WiFiDirectError,
};
use windows::Foundation::TypedEventHandler;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{WlanQueryInterface, WLAN_INTF_OPCODE};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::{hresult_of, init_winrt};

use super::wifi_direct_gc::{adapter_if_index, adapter_name, unicast_ipv4, AdapterTable};
use super::{
    check_cancel, format_mac6, hex_upper, is_wifi_direct_description, sleep_cancellable,
    wide_ptr_to_string, wide_slice_to_string, CancelToken, WlanHandle, WlanInterfaceList,
    WlanMemory,
};

pub const DEFAULT_GO_IPV4: &str = "192.168.137.1";
pub const DEFAULT_FREQUENCY_MHZ: i32 = 5745; // Channel 149 (5 GHz)
const PASSPHRASE_LENGTH: usize = 8;
const PASSPHRASE_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const MAX_START_ATTEMPTS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_millis(1200);
const STOP_WAIT: Duration = Duration::from_millis(2000);
const TRANSIENT_SETTLE_TIMEOUT: Duration = Duration::from_millis(3500);
const TRANSIENT_SETTLE_POLL: Duration = Duration::from_millis(200);
const WLAN_CLIENT_VERSION_VISTA: u32 = 2;
const WLAN_INTF_OPCODE_CHANNEL_NUMBER: i32 = 8;
const START_ATTEMPT_MAX_BUDGET: Duration = Duration::from_secs(6);

/// Active Wi-Fi Direct Group Owner metadata for communication sharing.
///
/// `Debug`/`Display` deliberately redact SSID, passphrase and MAC.
#[derive(Clone, PartialEq, Eq)]
pub struct ModemGoInfo {
    pub ssid: String,
    pub passphrase: String,
    pub go_mac: String,
    pub go_ipv4: String,
    pub frequency_mhz: i32,
    pub interface_index: i32,
    pub interface_name: String,
}

impl std::fmt::Display for ModemGoInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModemGoInfo {{ GoIpv4 = {}, FrequencyMhz = {}, InterfaceIndex = {}, credentials = redacted }}",
            self.go_ipv4, self.frequency_mhz, self.interface_index
        )
    }
}

impl std::fmt::Debug for ModemGoInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoError {
    ArgumentOutOfRange {
        param: &'static str,
        message: String,
    },
    Disposed,
    AlreadyRunning,
    Radio(RadioError),
    Platform {
        hresult: u32,
        message: String,
    },
    Cancelled,
}

impl std::fmt::Display for GoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GoError::ArgumentOutOfRange { message, .. } => f.write_str(message),
            GoError::Disposed => {
                f.write_str("Cannot access a disposed object: ModemWifiDirectGoHost.")
            }
            GoError::AlreadyRunning => {
                f.write_str("The modem Wi-Fi Direct GO host is already running.")
            }
            GoError::Radio(err) => write!(f, "{}", err),
            GoError::Platform { message, .. } => f.write_str(message),
            GoError::Cancelled => f.write_str("The operation was canceled."),
        }
    }
}

impl std::error::Error for GoError {}

impl From<RadioError> for GoError {
    fn from(value: RadioError) -> Self {
        GoError::Radio(value)
    }
}

fn platform_error(context: &str, err: Error) -> GoError {
    let hr = hresult_of(&err);
    GoError::Platform {
        hresult: hr,
        message: format!("{} ({})", context, describe_hresult("Exception", hr)),
    }
}

/// Formats a `WiFiDirectError` enum value like C# `ToString()`.
pub(crate) fn wifi_direct_error_to_string(err: WiFiDirectError) -> String {
    match err.0 {
        0 => "Success".to_string(),
        1 => "RadioNotAvailable".to_string(),
        2 => "ResourceInUse".to_string(),
        other => other.to_string(),
    }
}

struct GoPublisher {
    inner: WiFiDirectAdvertisementPublisher,
    status_token: Option<i64>,
    _handler: Option<
        TypedEventHandler<
            WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
        >,
    >,
}

impl GoPublisher {
    fn create(
        ssid: &str,
        passphrase: &str,
        error_slot: Arc<Mutex<Option<String>>>,
    ) -> Result<Self, GoError> {
        let inner = WiFiDirectAdvertisementPublisher::new()
            .map_err(|e| platform_error("Wi-Fi Direct publisher creation failed", e))?;

        let slot = Arc::clone(&error_slot);
        let handler = TypedEventHandler::<
            WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            let args = args.ok()?;
            if let Ok(status) = args.Status() {
                if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                    if let Ok(err) = args.Error() {
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(wifi_direct_error_to_string(err));
                        }
                    }
                }
            }
            Ok(())
        });

        let status_token = inner
            .StatusChanged(&handler)
            .map_err(|e| platform_error("Wi-Fi Direct status handler failed", e))?;

        let publisher = Self {
            inner,
            status_token: Some(status_token),
            _handler: Some(handler),
        };

        let advertisement = publisher
            .inner
            .Advertisement()
            .map_err(|e| platform_error("Wi-Fi Direct advertisement failed", e))?;
        advertisement
            .SetIsAutonomousGroupOwnerEnabled(true)
            .map_err(|e| platform_error("Wi-Fi Direct autonomous GO failed", e))?;
        let legacy = advertisement
            .LegacySettings()
            .map_err(|e| platform_error("Wi-Fi Direct legacy settings failed", e))?;
        legacy
            .SetIsEnabled(true)
            .map_err(|e| platform_error("Wi-Fi Direct legacy enable failed", e))?;
        legacy
            .SetSsid(&HSTRING::from(ssid))
            .map_err(|e| platform_error("Wi-Fi Direct legacy SSID failed", e))?;
        let credential = match legacy.Passphrase() {
            Ok(c) => c,
            Err(_) => {
                return Err(GoError::Radio(RadioError::wifi_direct_failed(
                    "Wi-Fi Direct legacy passphrase object was null.",
                )));
            }
        };
        credential
            .SetPassword(&HSTRING::from(passphrase))
            .map_err(|e| platform_error("Wi-Fi Direct legacy passphrase failed", e))?;

        publisher
            .inner
            .Start()
            .map_err(|e| platform_error("Wi-Fi Direct publisher start failed", e))?;

        Ok(publisher)
    }

    /// Stops the advertisement, waits for the Stopped/Aborted transition,
    /// detaches the status handler and releases the WinRT publisher.
    fn stop_and_detach(mut self) {
        let _ = self.inner.Stop();
        let wait = Instant::now();
        while wait.elapsed() < STOP_WAIT {
            match self.inner.Status() {
                Ok(status)
                    if status == WiFiDirectAdvertisementPublisherStatus::Stopped
                        || status == WiFiDirectAdvertisementPublisherStatus::Aborted =>
                {
                    break;
                }
                Err(_) => break,
                Ok(_) => {}
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Some(token) = self.status_token.take() {
            let _ = self.inner.RemoveStatusChanged(token);
        }
        self._handler = None;
    }
}

impl Drop for GoPublisher {
    fn drop(&mut self) {
        let _ = self.inner.Stop();
        if let Some(token) = self.status_token.take() {
            let _ = self.inner.RemoveStatusChanged(token);
        }
        self._handler = None;
    }
}

struct GoState {
    publisher: Option<GoPublisher>,
    disposed: bool,
}

/// Starts a pure autonomous WinRT Wi-Fi Direct Group Owner (`192.168.137.1`)
/// without touching Windows Mobile Hotspot / ICS so Mode B routing stays clean.
pub struct ModemWifiDirectGoHost {
    sync: Mutex<GoState>,
    publisher_error: Arc<Mutex<Option<String>>>,
}

impl Default for ModemWifiDirectGoHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ModemWifiDirectGoHost {
    pub fn new() -> Self {
        Self {
            sync: Mutex::new(GoState {
                publisher: None,
                disposed: false,
            }),
            publisher_error: Arc::new(Mutex::new(None)),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, GoState> {
        self.sync.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_error(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.publisher_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Starts the autonomous GO and waits until the `192.168.137.1` adapter is up.
    pub async fn start_async(
        &self,
        timeout: Duration,
    ) -> Result<ModemGoInfo, GoError> {
        self.start_async_with_cancel(timeout, None).await
    }

    pub async fn start_async_with_cancel(
        &self,
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<ModemGoInfo, GoError> {
        if timeout.is_zero() {
            return Err(GoError::ArgumentOutOfRange {
                param: "timeout",
                message: "Timeout must be positive.".to_string(),
            });
        }

        init_winrt().map_err(|e| platform_error("WinRT initialization failed", e))?;

        let mut random = [0u8; 3];
        fill_random(&mut random);
        let ssid = format!("DIRECT-{}-FX", hex_upper(&random));
        let passphrase = create_passphrase(PASSPHRASE_LENGTH);
        let overall_sw = Instant::now();

        wait_for_wlan_transient_state_to_settle(
            TRANSIENT_SETTLE_TIMEOUT,
            cancel,
        )
        .await?;

        let mut last_error: Option<GoError> = None;
        for attempt in 1..=MAX_START_ATTEMPTS {
            check_cancel(cancel).map_err(|_| GoError::Cancelled)?;

            let elapsed = overall_sw.elapsed();
            if elapsed >= timeout {
                break;
            }
            let remaining = timeout.saturating_sub(elapsed);
            let attempt_budget = if attempt < MAX_START_ATTEMPTS
                && remaining > START_ATTEMPT_MAX_BUDGET
            {
                START_ATTEMPT_MAX_BUDGET
            } else {
                remaining
            };

            match self
                .start_attempt(&ssid, &passphrase, attempt_budget, cancel)
                .await
            {
                Ok(info) => return Ok(info),
                Err(err) => {
                    let retryable = matches!(
                        &err,
                        GoError::Radio(r) if r.reason() == RadioFailureReason::WifiDirectFailed
                    );
                    if !retryable || attempt >= MAX_START_ATTEMPTS {
                        return Err(err);
                    }
                    last_error = Some(err);
                    self.stop();

                    if timeout.saturating_sub(overall_sw.elapsed()) <= RETRY_DELAY {
                        break;
                    }
                    sleep_cancellable(RETRY_DELAY, cancel)
                        .await
                        .map_err(|_| GoError::Cancelled)?;
                    wait_for_wlan_transient_state_to_settle(
                        TRANSIENT_SETTLE_TIMEOUT,
                        cancel,
                    )
                    .await?;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            GoError::Radio(RadioError::timeout(format!(
                "Wi-Fi Direct GO did not publish {} within timeout.",
                DEFAULT_GO_IPV4
            )))
        }))
    }

    async fn start_attempt(
        &self,
        ssid: &str,
        passphrase: &str,
        attempt_timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<ModemGoInfo, GoError> {
        {
            let mut state = self.lock_state();
            if state.disposed {
                return Err(GoError::Disposed);
            }
            if state.publisher.is_some() {
                return Err(GoError::AlreadyRunning);
            }
            *self.lock_error() = None;
            let publisher = GoPublisher::create(
                ssid,
                passphrase,
                Arc::clone(&self.publisher_error),
            )?;
            state.publisher = Some(publisher);
        }

        let result = self
            .poll_attempt(ssid, passphrase, attempt_timeout, cancel)
            .await;
        if result.is_err() {
            self.stop();
        }
        result
    }

    async fn poll_attempt(
        &self,
        ssid: &str,
        passphrase: &str,
        attempt_timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<ModemGoInfo, GoError> {
        let sw = Instant::now();
        while sw.elapsed() < attempt_timeout {
            check_cancel(cancel).map_err(|_| GoError::Cancelled)?;

            let (status, last_error) = {
                let state = self.lock_state();
                let publisher = match state.publisher.as_ref() {
                    Some(p) => p,
                    None => {
                        return Err(GoError::Radio(RadioError::wifi_direct_failed(
                            "The Wi-Fi Direct publisher was stopped.",
                        )));
                    }
                };
                let status = publisher
                    .inner
                    .Status()
                    .map_err(|e| platform_error("Wi-Fi Direct status query failed", e))?;
                let err = self.lock_error().clone();
                (status, err)
            };

            if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                let err = last_error.unwrap_or_else(|| "unknown".to_string());
                return Err(GoError::Radio(RadioError::wifi_direct_failed(format!(
                    "Wi-Fi Direct GO aborted ({}).",
                    err
                ))));
            }

            if status == WiFiDirectAdvertisementPublisherStatus::Started {
                if let Some(adapter) = try_find_go_adapter() {
                    let freq = Self::query_operating_frequency_mhz(DEFAULT_FREQUENCY_MHZ);
                    return Ok(ModemGoInfo {
                        ssid: ssid.to_string(),
                        passphrase: passphrase.to_string(),
                        go_mac: adapter.mac,
                        go_ipv4: DEFAULT_GO_IPV4.to_string(),
                        frequency_mhz: freq,
                        interface_index: adapter.if_index,
                        interface_name: adapter.if_name,
                    });
                }
            }

            sleep_cancellable(Duration::from_millis(100), cancel)
                .await
                .map_err(|_| GoError::Cancelled)?;
        }

        Err(GoError::Radio(RadioError::timeout(format!(
            "Wi-Fi Direct GO did not publish {} within timeout.",
            DEFAULT_GO_IPV4
        ))))
    }

    /// Stops the autonomous GO advertisement idempotently.
    pub fn stop(&self) {
        let publisher = {
            let mut state = self.lock_state();
            state.publisher.take()
        };
        if let Some(publisher) = publisher {
            publisher.stop_and_detach();
        }
    }

    pub fn dispose(&self) {
        {
            let mut state = self.lock_state();
            if state.disposed {
                return;
            }
            state.disposed = true;
        }
        self.stop();
    }

    /// Queries the active Wi-Fi Direct GO or STA channel frequency in MHz;
    /// falls back to `fallback_mhz`.
    pub fn query_operating_frequency_mhz(fallback_mhz: i32) -> i32 {
        let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
            Ok(h) => h,
            Err(_) => return fallback_mhz,
        };
        let list = match WlanInterfaceList::enumerate(&handle) {
            Some(l) => l,
            None => return fallback_mhz,
        };
        let mut sta_fallback_freq = 0i32;

        for i in 0..list.count() {
            let Some(info) = list.get(i) else { continue };
            if info.isState.0 != 1 {
                continue;
            }
            let guid = info.InterfaceGuid;
            let mut data_ptr: *mut c_void = ptr::null_mut();
            let mut data_size = 0u32;
            let err = unsafe {
                WlanQueryInterface(
                    handle.raw(),
                    &guid,
                    WLAN_INTF_OPCODE(WLAN_INTF_OPCODE_CHANNEL_NUMBER),
                    None,
                    &mut data_size,
                    &mut data_ptr,
                    None,
                )
            };
            let memory = match WlanMemory::new(data_ptr) {
                Some(m) => m,
                None => continue,
            };
            if err != 0 {
                continue;
            }
            if data_size >= 4 {
                let channel = unsafe { ptr::read_unaligned(memory.ptr() as *const i32) };
                let freq = channel_to_frequency_mhz(channel);
                if freq > 0 {
                    let description = wide_slice_to_string(&info.strInterfaceDescription);
                    if is_wifi_direct_description(&description) {
                        return freq;
                    }
                    if sta_fallback_freq == 0 {
                        sta_fallback_freq = freq;
                    }
                }
            }
            drop(memory);
        }

        if sta_fallback_freq > 0 {
            sta_fallback_freq
        } else {
            fallback_mhz
        }
    }

    /// Returns true if any physical (non-Wi-Fi Direct) WLAN adapter is
    /// currently connected to an AP.
    pub fn is_any_sta_connected() -> bool {
        let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
            Ok(h) => h,
            Err(_) => return false,
        };
        let list = match WlanInterfaceList::enumerate(&handle) {
            Some(l) => l,
            None => return false,
        };
        for i in 0..list.count() {
            let Some(info) = list.get(i) else { continue };
            let description = wide_slice_to_string(&info.strInterfaceDescription);
            if is_wifi_direct_description(&description) {
                continue;
            }
            if info.isState.0 == 1 {
                return true;
            }
        }
        false
    }

    /// Reads IPv4 RX/TX byte counters for the `192.168.137.1` virtual GO adapter.
    pub fn try_get_traffic_counters_default() -> Option<(i64, i64)> {
        Self::try_get_traffic_counters(DEFAULT_GO_IPV4)
    }

    /// Reads IPv4 RX/TX byte counters for the active adapter holding `local_ipv4`.
    pub fn try_get_traffic_counters(local_ipv4: &str) -> Option<(i64, i64)> {
        let target: Ipv4Addr = local_ipv4.parse().ok()?;
        let target_bytes = target.octets();
        let table = AdapterTable::load()?;
        let mut current = table.first_ptr();
        while !current.is_null() {
            let adapter = unsafe { &*current };
            if adapter.OperStatus == IfOperStatusUp
                && has_ipv4_address(adapter, target_bytes)
            {
                let index = adapter_if_index(adapter);
                let mut row = MIB_IF_ROW2::default();
                row.InterfaceIndex = index;
                let err = unsafe { GetIfEntry2(&mut row) };
                if err == NO_ERROR {
                    return Some((row.InOctets as i64, row.OutOctets as i64));
                }
            }
            current = adapter.Next;
        }
        None
    }

    /// Reads IPv4 RX/TX byte counters by interface index without requiring
    /// `OperationalStatus.Up` so final totals can still be read if the peer
    /// drops the P2P link before teardown finishes.
    pub fn try_get_traffic_counters_by_interface_index(
        interface_index: i32,
    ) -> Option<(i64, i64)> {
        if interface_index <= 0 {
            return None;
        }
        let mut row = MIB_IF_ROW2::default();
        row.InterfaceIndex = interface_index as u32;
        let err = unsafe { GetIfEntry2(&mut row) };
        if err == NO_ERROR {
            Some((row.InOctets as i64, row.OutOctets as i64))
        } else {
            None
        }
    }
}

impl Drop for ModemWifiDirectGoHost {
    fn drop(&mut self) {
        self.lock_state().disposed = true;
        self.stop();
    }
}

struct GoAdapter {
    mac: String,
    if_index: i32,
    if_name: String,
}

fn has_ipv4_address(adapter: &windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH, target: [u8; 4]) -> bool {
    let mut unicast = adapter.FirstUnicastAddress;
    while !unicast.is_null() {
        let entry = unsafe { &*unicast };
        if let Some(bytes) = unicast_ipv4(&entry.Address) {
            if bytes == target {
                return true;
            }
        }
        unicast = entry.Next;
    }
    false
}

fn try_find_go_adapter() -> Option<GoAdapter> {
    let table = AdapterTable::load()?;
    let go_ip = DEFAULT_GO_IPV4.parse::<Ipv4Addr>().ok()?.octets();
    let mut current = table.first_ptr();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        if adapter.OperStatus == IfOperStatusUp && has_ipv4_address(adapter, go_ip) {
            let mac_len = adapter.PhysicalAddressLength as usize;
            if mac_len == 6 {
                let mut mac6 = [0u8; 6];
                mac6.copy_from_slice(&adapter.PhysicalAddress[..6]);
                if (mac6[0] & 1) == 0 && mac6.iter().any(|&b| b != 0) {
                    return Some(GoAdapter {
                        mac: format_mac6(&mac6),
                        if_index: adapter_if_index(adapter) as i32,
                        if_name: adapter_name(adapter),
                    });
                }
            }
        }
        current = adapter.Next;
    }
    None
}

fn wait_for_wlan_transient_state_to_settle(
    max_wait: Duration,
    cancel: Option<&CancelToken>,
) -> impl std::future::Future<Output = Result<(), GoError>> + '_ {
    async move {
        let sw = Instant::now();
        while sw.elapsed() < max_wait {
            check_cancel(cancel).map_err(|_| GoError::Cancelled)?;
            if !has_transient_wlan_interface() {
                return Ok(());
            }
            let delay = max_wait.saturating_sub(sw.elapsed());
            let step = delay.min(TRANSIENT_SETTLE_POLL);
            if !step.is_zero() {
                sleep_cancellable(step, cancel)
                    .await
                    .map_err(|_| GoError::Cancelled)?;
            }
        }
        Ok(())
    }
}

fn has_transient_wlan_interface() -> bool {
    let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
        Ok(h) => h,
        Err(_) => return false,
    };
    let list = match WlanInterfaceList::enumerate(&handle) {
        Some(l) => l,
        None => return false,
    };
    for i in 0..list.count() {
        let Some(info) = list.get(i) else { continue };
        // 3=disconnecting, 5=associating, 6=discovering, 7=authenticating
        if matches!(info.isState.0, 3 | 5 | 6 | 7) {
            return true;
        }
    }
    false
}

/// Converts an 802.11 channel number to its center frequency in MHz.
pub(crate) fn channel_to_frequency_mhz(channel: i32) -> i32 {
    if (1..=13).contains(&channel) {
        return 2407 + channel * 5;
    }
    if channel == 14 {
        return 2484;
    }
    if channel >= 36 {
        return 5000 + channel * 5;
    }
    0
}

fn fill_random(buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let status = unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 == 0 {
        return true;
    }
    // Best-effort fallback; normally BCryptGenRandom never fails here.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        ^ (std::process::id() as u64).rotate_left(17);
    let mut x = seed | 1;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xFF) as u8;
    }
    false
}

fn create_passphrase(length: usize) -> String {
    let mut out = String::with_capacity(length);
    let bound = PASSPHRASE_ALPHABET.len();
    let limit = 256 - (256 % bound);
    while out.len() < length {
        let mut b = [0u8; 1];
        fill_random(&mut b);
        if (b[0] as usize) >= limit {
            continue;
        }
        out.push(PASSPHRASE_ALPHABET[(b[0] as usize) % bound] as char);
    }
    out
}

// Keep helper referenced so future diagnostics can format adapter names.
#[allow(dead_code)]
fn _adapter_name_ptr(ptr: *const u16) -> String {
    wide_ptr_to_string(ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_to_frequency_matches_reference_table() {
        assert_eq!(channel_to_frequency_mhz(1), 2412);
        assert_eq!(channel_to_frequency_mhz(6), 2437);
        assert_eq!(channel_to_frequency_mhz(13), 2472);
        assert_eq!(channel_to_frequency_mhz(14), 2484);
        assert_eq!(channel_to_frequency_mhz(35), 0);
        assert_eq!(channel_to_frequency_mhz(36), 5180);
        assert_eq!(channel_to_frequency_mhz(149), 5745);
        assert_eq!(channel_to_frequency_mhz(0), 0);
        assert_eq!(channel_to_frequency_mhz(-1), 0);
    }

    #[test]
    fn wifi_direct_error_maps_known_enum_names() {
        assert_eq!(wifi_direct_error_to_string(WiFiDirectError(0)), "Success");
        assert_eq!(
            wifi_direct_error_to_string(WiFiDirectError(1)),
            "RadioNotAvailable"
        );
        assert_eq!(
            wifi_direct_error_to_string(WiFiDirectError(2)),
            "ResourceInUse"
        );
        assert_eq!(wifi_direct_error_to_string(WiFiDirectError(9)), "9");
    }

    #[test]
    fn generated_ssid_and_passphrase_have_expected_shape() {
        let mut random = [0u8; 3];
        fill_random(&mut random);
        let ssid = format!("DIRECT-{}-FX", hex_upper(&random));
        assert!(ssid.starts_with("DIRECT-"));
        assert!(ssid.ends_with("-FX"));
        assert_eq!(ssid.len(), 6 + 1 + 6 + 3);
        assert!(ssid[7..13].chars().all(|c| c.is_ascii_hexdigit()));

        let passphrase = create_passphrase(PASSPHRASE_LENGTH);
        assert_eq!(passphrase.len(), PASSPHRASE_LENGTH);
        assert!(passphrase
            .chars()
            .all(|c| PASSPHRASE_ALPHABET.contains(&(c as u8))));
    }

    #[test]
    fn go_info_display_and_debug_redact_credentials() {
        let ssid = format!("DIRECT-{}-FX", "A1B2C3");
        let passphrase = "Test1234".to_string();
        let mac = format_mac6(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        let info = ModemGoInfo {
            ssid: ssid.clone(),
            passphrase: passphrase.clone(),
            go_mac: mac.clone(),
            go_ipv4: DEFAULT_GO_IPV4.to_string(),
            frequency_mhz: DEFAULT_FREQUENCY_MHZ,
            interface_index: 12,
            interface_name: "Local Area Connection* 10".to_string(),
        };
        let display = info.to_string();
        assert_eq!(
            display,
            "ModemGoInfo { GoIpv4 = 192.168.137.1, FrequencyMhz = 5745, InterfaceIndex = 12, credentials = redacted }"
        );
        let debug = format!("{:?}", info);
        for text in [&display, &debug] {
            assert!(!text.contains(&ssid));
            assert!(!text.contains(&passphrase));
            assert!(!text.contains(&mac));
        }
    }
}
