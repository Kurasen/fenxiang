//! WinRT Wi-Fi Direct autonomous Group Owner probe.
//!
//! Mirrors the legacy publisher path of `Fenxiang.Radio/WifiDirectGoHost.cs`:
//! - `WiFiDirectAdvertisementPublisher`
//! - `IsAutonomousGroupOwnerEnabled = true`
//! - legacy settings enabled with random SSID / passphrase
//! - waits up to 8 seconds for local IPv4 192.168.137.1, then calls `Stop()`
//! - credentials redact themselves in `Debug` and `Display`

use std::fmt;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows::core::{Error, HSTRING};
use windows::Devices::WiFiDirect::{
    WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatus,
    WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
};
use windows::Foundation::TypedEventHandler;
use windows::Networking::Connectivity::{NetworkConnectivityLevel, NetworkInformation};
use windows::Networking::NetworkOperators::{
    NetworkOperatorTetheringAccessPointConfiguration, NetworkOperatorTetheringManager,
    TetheringCapability, TetheringOperationStatus, TetheringOperationalState, TetheringWiFiBand,
};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

use crate::error::{describe_hresult, RadioError, RadioFailureReason};
use crate::network_profile::is_wwan_profile_values;
use crate::{hresult_of, init_winrt, win32_of, ProbeFailure, ProbeResult};

pub const GO_IPV4: &str = "192.168.137.1";
pub const GO_CHANNEL: u8 = 149;

const GO_IPV4_BYTES: [u8; 4] = [192, 168, 137, 1];
const START_TIMEOUT: Duration = Duration::from_secs(8);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const PASSPHRASE_LENGTH: usize = 8;
const PASSPHRASE_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// In-memory GO credentials. `Debug` and `Display` always redact SSID,
/// passphrase and MAC address.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiDirectGoCredentials {
    mac6: [u8; 6],
    ssid: String,
    passphrase: String,
    ipv4: String,
    channel: u8,
}

impl WifiDirectGoCredentials {
    pub fn new(
        mac6: [u8; 6],
        ssid: impl Into<String>,
        passphrase: impl Into<String>,
        ipv4: impl Into<String>,
        channel: u8,
    ) -> Result<Self, &'static str> {
        let ssid = ssid.into();
        let passphrase = passphrase.into();
        let ipv4 = ipv4.into();

        let nonzero = mac6.iter().any(|&b| b != 0);
        if !nonzero || (mac6[0] & 1) != 0 {
            return Err("GO MAC must be a nonzero unicast address");
        }

        let ssid_bytes = ssid.as_bytes();
        if ssid_bytes.is_empty() || ssid_bytes.len() > 32 {
            return Err("GO SSID must contain 1..32 UTF-8 bytes");
        }
        if ssid_bytes.iter().any(|&b| b == 0x00 || b == 0x0A || b == 0x0D) {
            return Err("GO SSID contains a reserved delimiter");
        }

        let pass_bytes = passphrase.as_bytes();
        if pass_bytes.len() < 8 || pass_bytes.len() > 63 {
            return Err("GO passphrase must contain 8..63 bytes");
        }
        if pass_bytes.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
            return Err("GO passphrase must contain printable ASCII");
        }

        if ipv4.parse::<Ipv4Addr>().map(|a| a.to_string() != ipv4).unwrap_or(true) {
            return Err("GO IPv4 must be canonical dotted-quad text");
        }

        if channel == 0 {
            return Err("GO channel must fit in one non-zero byte");
        }

        Ok(Self {
            mac6,
            ssid,
            passphrase,
            ipv4,
            channel,
        })
    }

    pub fn mac6(&self) -> &[u8; 6] {
        &self.mac6
    }

    pub fn ssid(&self) -> &str {
        &self.ssid
    }

    pub fn passphrase(&self) -> &str {
        &self.passphrase
    }

    pub fn ipv4(&self) -> &str {
        &self.ipv4
    }

    pub fn channel(&self) -> u8 {
        self.channel
    }
}

impl fmt::Debug for WifiDirectGoCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiDirectGoCredentials")
            .field("ipv4", &self.ipv4)
            .field("channel", &self.channel)
            .field("credentials", &"redacted")
            .finish()
    }
}

impl fmt::Display for WifiDirectGoCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WifiDirectGoCredentials {{ Ipv4 = {}, Channel = {}, credentials = redacted }}",
            self.ipv4, self.channel
        )
    }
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
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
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

pub fn generate_ssid() -> String {
    let mut random = [0u8; 3];
    fill_random(&mut random);
    let mut out = String::from("DIRECT-");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in random {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push_str("-Fenxiang");
    out
}

pub fn generate_passphrase() -> String {
    let mut out = String::with_capacity(PASSPHRASE_LENGTH);
    let limit = 256 - (256 % PASSPHRASE_ALPHABET.len());
    while out.len() < PASSPHRASE_LENGTH {
        let mut b = [0u8; 1];
        fill_random(&mut b);
        if (b[0] as usize) >= limit {
            continue;
        }
        out.push(PASSPHRASE_ALPHABET[(b[0] as usize) % PASSPHRASE_ALPHABET.len()] as char);
    }
    out
}

struct WifiDirectPublisher {
    inner: WiFiDirectAdvertisementPublisher,
    status_token: Option<i64>,
    last_error: Arc<Mutex<Option<i32>>>,
    _handler: Option<
        TypedEventHandler<
            WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
        >,
    >,
}

impl WifiDirectPublisher {
    fn create(ssid: &str, passphrase: &str) -> Result<Self, Error> {
        let inner = WiFiDirectAdvertisementPublisher::new()?;

        let last_error = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&last_error);
        let handler = TypedEventHandler::<
            WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
        >::new(move |_sender, args| {
            let args = args.ok()?;
            let status = args.Status()?;
            if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                if let Ok(err) = args.Error() {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(err.0);
                    }
                }
            }
            Ok(())
        });

        let status_token = inner.StatusChanged(&handler)?;
        let publisher = Self {
            inner,
            status_token: Some(status_token),
            last_error,
            _handler: Some(handler),
        };

        let advertisement = publisher.inner.Advertisement()?;
        advertisement.SetIsAutonomousGroupOwnerEnabled(true)?;

        let legacy = advertisement.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(ssid))?;
        let credential = legacy.Passphrase()?;
        credential.SetPassword(&HSTRING::from(passphrase))?;

        Ok(publisher)
    }

    fn start(&self) -> Result<(), Error> {
        self.inner.Start()
    }

    fn status(&self) -> Result<WiFiDirectAdvertisementPublisherStatus, Error> {
        self.inner.Status()
    }

    fn last_error(&self) -> Option<i32> {
        self.last_error.lock().ok().and_then(|g| *g)
    }

    async fn stop_and_verify(&self) -> StopOutcome {
        if let Err(e) = self.inner.Stop() {
            return StopOutcome::Error(e);
        }

        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            match self.inner.Status() {
                Ok(status) if status == WiFiDirectAdvertisementPublisherStatus::Stopped => {
                    return StopOutcome::Stopped;
                }
                Ok(status) if status == WiFiDirectAdvertisementPublisherStatus::Aborted => {
                    return StopOutcome::Aborted(self.last_error().unwrap_or(0));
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
}

impl Drop for WifiDirectPublisher {
    fn drop(&mut self) {
        if let Some(token) = self.status_token.take() {
            let _ = self.inner.RemoveStatusChanged(token);
        }
        let _ = self.inner.Stop();
    }
}

enum StopOutcome {
    Stopped,
    Aborted(i32),
    Timeout,
    Error(Error),
}

fn stop_text(outcome: &StopOutcome) -> String {
    match outcome {
        StopOutcome::Stopped => "stop_status=stopped".to_string(),
        StopOutcome::Aborted(code) => format!("stop_status=aborted_error={}", code),
        StopOutcome::Timeout => "stop_status=timeout".to_string(),
        StopOutcome::Error(e) => format!("stop_status=error_win32={}", win32_of(e)),
    }
}

fn is_nonzero_unicast(mac: &[u8; 6]) -> bool {
    (mac[0] & 1) == 0 && mac.iter().any(|&b| b != 0)
}

unsafe fn adapter_has_go_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> bool {
    let mut unicast = adapter.FirstUnicastAddress;
    while !unicast.is_null() {
        let entry = &*unicast;
        let sa = entry.Address.lpSockaddr;
        if !sa.is_null()
            && entry.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
            && (*sa).sa_family == AF_INET
        {
            let sin = &*(sa as *const SOCKADDR_IN);
            let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            if bytes == GO_IPV4_BYTES {
                return true;
            }
        }
        unicast = entry.Next;
    }
    false
}

/// Finds the up adapter owning 192.168.137.1 and returns its 6-byte MAC.
unsafe fn find_go_adapter_mac() -> Option<[u8; 6]> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 15 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut attempts = 0;

    loop {
        let words = ((size as usize) + 7) / 8;
        if buffer.len() < words {
            buffer.resize(words, 0);
        }
        let ret = GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if ret == NO_ERROR.0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 && attempts < 4 {
            attempts += 1;
            continue;
        }
        return None;
    }

    let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let current = &*adapter;
        if current.OperStatus == IfOperStatusUp
            && current.PhysicalAddressLength == 6
            && adapter_has_go_ipv4(current)
        {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&current.PhysicalAddress[..6]);
            if is_nonzero_unicast(&mac) {
                return Some(mac);
            }
        }
        adapter = current.Next;
    }
    None
}

async fn run_inner() -> Result<(&'static str, String), ProbeFailure> {
    init_winrt().map_err(|e| ProbeFailure::from_winrt(e, "winrt_init"))?;

    let ssid = generate_ssid();
    let passphrase = generate_passphrase();

    let publisher = WifiDirectPublisher::create(&ssid, &passphrase)
        .map_err(|e| ProbeFailure::from_winrt(e, "publisher_create"))?;
    publisher
        .start()
        .map_err(|e| ProbeFailure::from_winrt(e, "publisher_start"))?;

    let deadline = Instant::now() + START_TIMEOUT;

    loop {
        let status = match publisher.status() {
            Ok(status) => status,
            Err(e) => {
                let stop = publisher.stop_and_verify().await;
                let mut failure = ProbeFailure::from_winrt(e, "publisher_status");
                failure.detail.push(';');
                failure.detail.push_str(&stop_text(&stop));
                return Err(failure);
            }
        };

        if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
            let code = publisher.last_error().unwrap_or(0);
            let stop = publisher.stop_and_verify().await;
            return Err(ProbeFailure::simple(
                "failed",
                Some(code as u32),
                format!(
                    "publisher_aborted_error={};ipv4_present=false;{}",
                    code,
                    stop_text(&stop)
                ),
            ));
        }

        if status == WiFiDirectAdvertisementPublisherStatus::Started {
            if let Some(mac) = unsafe { find_go_adapter_mac() } {
                if WifiDirectGoCredentials::new(
                    mac,
                    ssid.clone(),
                    passphrase.clone(),
                    GO_IPV4,
                    GO_CHANNEL,
                )
                .is_ok()
                {
                    break;
                }
            }
        }

        if Instant::now() >= deadline {
            let stop = publisher.stop_and_verify().await;
            return Ok((
                "timeout",
                format!(
                    "ipv4_present=false;timeout_ms=8000;credentials=redacted;{}",
                    stop_text(&stop)
                ),
            ));
        }

        tokio::time::sleep(POLL_INTERVAL).await;
    }

    let stop = publisher.stop_and_verify().await;
    match stop {
        StopOutcome::Stopped => Ok((
            "ok",
            format!(
                "ipv4_present=true;ipv4={};credentials_set=true;credentials=redacted;stop_status=stopped",
                GO_IPV4
            ),
        )),
        StopOutcome::Aborted(code) => Err(ProbeFailure::simple(
            "failed",
            Some(code as u32),
            format!(
                "ipv4_present=true;credentials=redacted;stop_status=aborted_error={}",
                code
            ),
        )),
        StopOutcome::Timeout => Err(ProbeFailure::simple(
            "timeout",
            None,
            "ipv4_present=true;credentials=redacted;stop_status=timeout;stop_timeout_ms=2000"
                .to_string(),
        )),
        StopOutcome::Error(e) => {
            let hr = hresult_of(&e);
            let code = win32_of(&e);
            Err(ProbeFailure {
                status: "failed",
                hresult: Some(hr),
                error_code: Some(code),
                detail: format!(
                    "ipv4_present=true;credentials=redacted;publisher_stop_win32={}",
                    code
                ),
            })
        }
    }
}

/// Runs the Wi-Fi Direct GO probe and returns a structured result that never
/// contains SSID, passphrase or MAC address.
pub async fn run_wifi_direct_probe() -> ProbeResult {
    let start = Instant::now();
    let mut result = ProbeResult::new("wifidirect");
    match run_inner().await {
        Ok((status, detail)) => {
            result.status = status;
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

const TETHERING_FALLBACK_DELAY: Duration = Duration::from_millis(1200);
const TETHERING_STOP_WAIT: Duration = Duration::from_millis(2000);
const TETHERING_POLL_INTERVAL: Duration = Duration::from_millis(100);
const IF_TYPE_IEEE80211: u32 = 71;

/// Computes the 5 GHz tethering attempt budget: half the overall timeout,
/// clamped to 2..8 seconds (mirrors `WifiDirectGoHost.StartAsync`).
pub fn tethering_budget(timeout: Duration) -> Duration {
    let half = timeout / 2;
    half.clamp(Duration::from_secs(2), Duration::from_secs(8))
}

/// Computes a plain randomized hotspot SSID (`Fenxiang-XXXXXX`). Windows
/// mobile hotspot rejects a `DIRECT-` SSID with error 31.
pub fn generate_tethering_ssid() -> String {
    let mut random = [0u8; 3];
    fill_random(&mut random);
    let mut out = String::from("Fenxiang-");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in random {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn is_printable_ascii_bytes(value: &[u8]) -> bool {
    if !(8..=63).contains(&value.len()) {
        return false;
    }
    value.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

struct TetheringSession {
    manager: NetworkOperatorTetheringManager,
    original_ssid: String,
    original_passphrase: String,
    original_band: TetheringWiFiBand,
}

impl Drop for TetheringSession {
    fn drop(&mut self) {
        stop_tethering_best_effort(&self.manager);
        try_restore_tethering_configuration(
            &self.manager,
            &self.original_ssid,
            &self.original_passphrase,
            self.original_band,
        );
    }
}

fn stop_tethering_best_effort(manager: &NetworkOperatorTetheringManager) {
    let started = Instant::now();
    let window = TETHERING_STOP_WAIT * 2;
    while started.elapsed() < window {
        let state = match manager.TetheringOperationalState() {
            Ok(s) => s,
            Err(_) => return,
        };
        if state == TetheringOperationalState::Off {
            return;
        }
        if state == TetheringOperationalState::InTransition {
            std::thread::sleep(Duration::from_millis(150));
            continue;
        }
        let _ = manager.StopTetheringAsync().and_then(|op| op.join());
        if started.elapsed() >= window {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn try_restore_tethering_configuration(
    manager: &NetworkOperatorTetheringManager,
    ssid: &str,
    passphrase: &str,
    band: TetheringWiFiBand,
) {
    if ssid.is_empty() || passphrase.is_empty() {
        return;
    }
    let attempt = (|| -> windows::core::Result<()> {
        let restore = NetworkOperatorTetheringAccessPointConfiguration::new()?;
        restore.SetSsid(&HSTRING::from(ssid))?;
        restore.SetPassphrase(&HSTRING::from(passphrase))?;
        restore.SetBand(band)?;
        manager.ConfigureAccessPointAsync(&restore)?.join()
    })();
    let _ = attempt;
}

fn try_select_tethering_profile() -> Option<windows::Networking::Connectivity::ConnectionProfile> {
    let mut candidates = Vec::new();
    if let Ok(internet) = NetworkInformation::GetInternetConnectionProfile() {
        candidates.push(internet);
    }
    if let Ok(profiles) = NetworkInformation::GetConnectionProfiles() {
        for candidate in profiles.into_iter() {
            candidates.push(candidate);
        }
    }

    for profile in candidates {
        let is_wwan = profile.IsWwanConnectionProfile().unwrap_or(false);
        let iana = profile
            .NetworkAdapter()
            .ok()
            .and_then(|adapter| adapter.IanaInterfaceType().ok());
        if is_wwan_profile_values(is_wwan, iana) {
            continue;
        }
        match profile.IsWlanConnectionProfile() {
            Ok(true) | Err(_) => continue,
            Ok(false) => {}
        }
        match profile.GetNetworkConnectivityLevel() {
            Ok(NetworkConnectivityLevel::None) | Err(_) => continue,
            Ok(_) => {}
        }
        match NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile(&profile) {
            Ok(capability) if capability == TetheringCapability::Enabled => return Some(profile),
            _ => continue,
        }
    }
    None
}

unsafe fn is_external_wifi_connected() -> bool {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 15 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut attempts = 0;

    loop {
        let words = ((size as usize) + 7) / 8;
        if buffer.len() < words {
            buffer.resize(words, 0);
        }
        let ret = GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if ret == NO_ERROR.0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 && attempts < 4 {
            attempts += 1;
            continue;
        }
        return false;
    }

    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        let adapter = &*current;
        current = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp || adapter.IfType != IF_TYPE_IEEE80211 {
            continue;
        }
        let description = adapter.Description.to_string().unwrap_or_default().to_lowercase();
        if description.contains("wi-fi direct") || description.contains("virtual") {
            continue;
        }
        return true;
    }
    false
}

fn read_legacy_credentials(ssid: &str, passphrase: &str) -> Option<WifiDirectGoCredentials> {
    if !is_printable_ascii_bytes(passphrase.as_bytes()) {
        return None;
    }
    let mac = unsafe { find_go_adapter_mac() }?;
    WifiDirectGoCredentials::new(mac, ssid, passphrase, GO_IPV4, GO_CHANNEL).ok()
}

fn read_tethering_credentials(ssid: &str, passphrase: &str) -> Option<WifiDirectGoCredentials> {
    if !is_printable_ascii_bytes(passphrase.as_bytes()) {
        return None;
    }
    let mac = unsafe { find_go_adapter_mac() }?;
    WifiDirectGoCredentials::new(mac, ssid, passphrase, GO_IPV4, GO_CHANNEL).ok()
}

fn format_seconds(value: f64) -> String {
    let formatted = format!("{:.3}", value);
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

struct GoHostState {
    publisher: Option<WifiDirectPublisher>,
    tethering: Option<TetheringSession>,
    tethering_start_requested: bool,
    start_attempted: bool,
    starting: bool,
    running: bool,
    stopping: bool,
    disposed: bool,
    active_backend: &'static str,
}

/// Starts a Group Owner entirely in memory using 5 GHz Windows tethering first
/// (when no external Wi-Fi is connected) and the Wi-Fi Direct autonomous GO
/// publisher as fallback.
pub struct WifiDirectGoHost {
    state: std::sync::Mutex<GoHostState>,
}

impl Default for WifiDirectGoHost {
    fn default() -> Self {
        Self::new()
    }
}

impl WifiDirectGoHost {
    pub fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(GoHostState {
                publisher: None,
                tethering: None,
                tethering_start_requested: false,
                start_attempted: false,
                starting: false,
                running: false,
                stopping: false,
                disposed: false,
                active_backend: "none",
            }),
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().map(|s| s.running).unwrap_or(false)
    }

    /// Backend that produced the active credentials: `"none"`,
    /// `"tethering_5ghz"` or `"wifidirect_legacy"`.
    pub fn active_backend(&self) -> String {
        self.state
            .lock()
            .map(|s| s.active_backend.to_string())
            .unwrap_or_else(|_| "none".to_string())
    }

    pub async fn start_async(&mut self, timeout: Duration) -> Result<WifiDirectGoCredentials, RadioError> {
        if timeout.is_zero() {
            return Err(RadioError::invalid_configuration(
                "Start-up timeout must be positive.",
            ));
        }
        init_winrt().map_err(|e| {
            RadioError::new(
                RadioFailureReason::WifiDirectFailed,
                format!(
                    "Wi-Fi Direct GO start-up failed ({}).",
                    describe_hresult("Exception", hresult_of(&e))
                ),
            )
        })?;

        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| RadioError::wifi_direct_failed("Wi-Fi Direct GO state poisoned."))?;
            if state.disposed {
                return Err(RadioError::invalid_configuration(
                    "WifiDirectGoHost was disposed.",
                ));
            }
            if state.publisher.is_some() || state.tethering.is_some() || state.starting {
                return Err(RadioError::invalid_configuration(
                    "The Wi-Fi Direct GO host is already running.",
                ));
            }
            state.running = false;
            state.stopping = false;
            state.start_attempted = false;
            state.tethering_start_requested = false;
            state.starting = true;
            state.active_backend = "none";
        }

        let result = self.start_inner(timeout).await;
        if result.is_err() {
            self.stop();
        }
        result
    }

    async fn start_inner(&mut self, timeout: Duration) -> Result<WifiDirectGoCredentials, RadioError> {
        if !unsafe { is_external_wifi_connected() } {
            let budget = tethering_budget(timeout);
            if let Some(credentials) = self.try_start_tethering_5ghz(budget).await {
                return Ok(credentials);
            }
            let start_requested = self
                .state
                .lock()
                .map(|s| s.tethering_start_requested)
                .unwrap_or(false);
            if start_requested {
                tokio::time::sleep(TETHERING_FALLBACK_DELAY).await;
            }
        }
        self.start_legacy(timeout).await
    }

    async fn try_start_tethering_5ghz(
        &mut self,
        budget: Duration,
    ) -> Option<WifiDirectGoCredentials> {
        if budget.is_zero() {
            return None;
        }
        let profile = try_select_tethering_profile()?;
        let manager = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile).ok()?;
        if manager.TetheringOperationalState().ok()? == TetheringOperationalState::On {
            return None;
        }
        let original = manager.GetCurrentAccessPointConfiguration().ok()?;
        if !original.IsBandSupported(TetheringWiFiBand::FiveGigahertz).ok()? {
            return None;
        }
        let original_ssid = original.Ssid().ok()?.to_string_lossy().to_string();
        let original_passphrase = original.Passphrase().ok()?.to_string_lossy().to_string();
        let original_band = original.Band().ok()?;

        let ssid = generate_tethering_ssid();
        let passphrase = generate_passphrase();
        let configuration = NetworkOperatorTetheringAccessPointConfiguration::new().ok()?;
        configuration.SetSsid(&HSTRING::from(ssid.as_str())).ok()?;
        configuration
            .SetPassphrase(&HSTRING::from(passphrase.as_str()))
            .ok()?;
        configuration.SetBand(TetheringWiFiBand::FiveGigahertz).ok()?;
        manager
            .ConfigureAccessPointAsync(&configuration)
            .ok()?
            .join()
            .ok()?;

        if let Ok(mut state) = self.state.lock() {
            state.tethering_start_requested = true;
        }
        let session = TetheringSession {
            manager: manager.clone(),
            original_ssid,
            original_passphrase,
            original_band,
        };

        let start_result = manager.StartTetheringAsync().ok()?.join().ok()?;
        if start_result.Status().ok()? != TetheringOperationStatus::Success {
            return None;
        }

        let started = Instant::now();
        loop {
            if let Some(credentials) = read_tethering_credentials(&ssid, &passphrase) {
                if let Ok(mut state) = self.state.lock() {
                    state.tethering = Some(session);
                    state.running = true;
                    state.active_backend = "tethering_5ghz";
                    state.starting = false;
                }
                return Some(credentials);
            }
            let remaining = budget.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return None;
            }
            let delay = remaining.min(TETHERING_POLL_INTERVAL);
            tokio::time::sleep(delay).await;
        }
    }

    async fn start_legacy(
        &mut self,
        timeout: Duration,
    ) -> Result<WifiDirectGoCredentials, RadioError> {
        let ssid = generate_ssid();
        let passphrase = generate_passphrase();
        let publisher = WifiDirectPublisher::create(&ssid, &passphrase).map_err(|e| {
            RadioError::new(
                RadioFailureReason::WifiDirectFailed,
                format!(
                    "The Wi-Fi Direct publisher could not be configured ({}).",
                    describe_hresult("Exception", hresult_of(&e))
                ),
            )
        })?;
        if let Err(e) = publisher.start() {
            let _ = publisher.inner.Stop();
            return Err(RadioError::new(
                RadioFailureReason::WifiDirectFailed,
                format!(
                    "The Wi-Fi Direct publisher could not be configured ({}).",
                    describe_hresult("Exception", hresult_of(&e))
                ),
            ));
        }

        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| RadioError::wifi_direct_failed("Wi-Fi Direct GO state poisoned."))?;
            state.publisher = Some(publisher);
            state.start_attempted = true;
            state.starting = false;
            state.running = false;
            state.stopping = false;
            state.active_backend = "none";
        }

        let started = Instant::now();
        loop {
            if started.elapsed() >= timeout {
                return Err(RadioError::timeout(format!(
                    "Wi-Fi Direct GO did not publish {} within {} s.",
                    GO_IPV4,
                    format_seconds(timeout.as_secs_f64())
                )));
            }

            let (status, last_error) = {
                let state = self.state.lock().map_err(|_| {
                    RadioError::wifi_direct_failed("Wi-Fi Direct GO state poisoned.")
                })?;
                let publisher = state.publisher.as_ref().ok_or_else(|| {
                    RadioError::wifi_direct_failed("The Wi-Fi Direct publisher was stopped.")
                })?;
                let status = publisher.status().map_err(|e| {
                    RadioError::new(
                        RadioFailureReason::WifiDirectFailed,
                        format!(
                            "Wi-Fi Direct GO start-up failed ({}).",
                            describe_hresult("Exception", hresult_of(&e))
                        ),
                    )
                })?;
                (status, publisher.last_error())
            };

            if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                let error = last_error
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(RadioError::wifi_direct_failed(format!(
                    "The Wi-Fi Direct publisher aborted ({}).",
                    error
                )));
            }

            if status == WiFiDirectAdvertisementPublisherStatus::Started {
                if let Some(credentials) = read_legacy_credentials(&ssid, &passphrase) {
                    if let Ok(mut state) = self.state.lock() {
                        state.running = true;
                        state.active_backend = "wifidirect_legacy";
                    }
                    return Ok(credentials);
                }
            }

            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                continue;
            }
            tokio::time::sleep(remaining.min(TETHERING_POLL_INTERVAL)).await;
        }
    }

    /// Stops the active backend, waits briefly for the publisher transition,
    /// detaches the status handler, and cleans up tethering. Safe to repeat.
    pub fn stop(&mut self) {
        let (publisher, tethering, start_attempted) = match self.state.lock() {
            Ok(mut state) => {
                let publisher = state.publisher.take();
                let tethering = state.tethering.take();
                let start_attempted = state.start_attempted;
                state.tethering_start_requested = false;
                state.start_attempted = false;
                state.starting = false;
                state.running = false;
                state.stopping = true;
                state.active_backend = "none";
                (publisher, tethering, start_attempted)
            }
            Err(_) => return,
        };

        // TetheringSession's Drop stops and restores the original configuration.
        drop(tethering);

        if let Some(publisher) = publisher {
            if start_attempted {
                let _ = publisher.inner.Stop();
            }
            let wait = Instant::now();
            while wait.elapsed() < STOP_TIMEOUT {
                match publisher.status() {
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
            // Drop detaches StatusChanged and calls Stop() one last time.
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

impl Drop for WifiDirectGoHost {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.disposed = true;
        }
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> WifiDirectGoCredentials {
        WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "AABBCC", "-Fenxiang"),
            "AbCdEf12",
            GO_IPV4,
            GO_CHANNEL,
        )
        .unwrap()
    }

    #[test]
    fn credentials_display_and_debug_are_redacted() {
        let creds = sample();
        let shown = format!("{}", creds);
        let debugged = format!("{:?}", creds);

        assert!(shown.contains("redacted"));
        assert!(debugged.contains("redacted"));
        assert!(shown.contains(GO_IPV4));
        assert!(debugged.contains(GO_IPV4));

        for text in [&shown, &debugged] {
            assert!(!text.contains(concat!("DIRECT-", "AABBCC")));
            assert!(!text.contains("AbCdEf12"));
            assert!(!text.contains("021122334455"));
            assert!(!text.contains(concat!("02:11:22:33:44", ":55")));
            assert!(!text.contains("11:22:33"));
            assert!(!text.to_lowercase().contains("aabbcc"));
        }
    }

    #[test]
    fn credentials_validation_rejects_bad_fields() {
        assert!(WifiDirectGoCredentials::new(
            [0, 0, 0, 0, 0, 0],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "AbCdEf12",
            GO_IPV4,
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x03, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "AbCdEf12",
            GO_IPV4,
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            "bad\nssid",
            "AbCdEf12",
            GO_IPV4,
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "short",
            GO_IPV4,
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "Bad\tPassword",
            GO_IPV4,
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "AbCdEf12",
            "192.168.137.01",
            GO_CHANNEL
        )
        .is_err());
        assert!(WifiDirectGoCredentials::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            concat!("DIRECT-", "000000", "-Fenxiang"),
            "AbCdEf12",
            GO_IPV4,
            0
        )
        .is_err());
    }

    #[test]
    fn generated_ssid_and_passphrase_match_expected_shape() {
        let ssid = generate_ssid();
        assert!(ssid.starts_with("DIRECT-"));
        assert!(ssid.ends_with("-Fenxiang"));
        assert_eq!(ssid.len(), 22);

        let pass = generate_passphrase();
        assert_eq!(pass.len(), 8);
        assert!(pass.bytes().all(|b| PASSPHRASE_ALPHABET.contains(&b)));
    }
}
