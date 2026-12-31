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
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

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
