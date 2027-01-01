// SPDX-License-Identifier: MIT
// Native WLAN STA client (wlanapi.dll) to join a peer phone's Wi-Fi Direct GO SSID (Phone-GO / PC-GC).
//
// Port of `Fenxiang.Radio/Modem/ModemWifiDirectGcClient.cs` (MIT, independent
// clean-room implementation). Temporary WLAN profiles are built in memory and
// never written to disk; fallback profiles are deleted with retries on
// disconnect, static IP changes are rolled back to DHCP, and all WLAN handles
// and allocations are owned by `Drop` wrappers.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fenxiang_core::modem::dmodem_protocol::is_stale_fenxiang_direct_profile;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED,
};
use windows::Win32::NetworkManagement::WiFi::{
    WlanConnect, WlanDeleteProfile, WlanDisconnect, WlanGetProfile, WlanGetProfileList,
    WlanQueryInterface, WlanScan, WlanSetProfile, DOT11_BSS_TYPE, DOT11_SSID,
    WLAN_CONNECTION_MODE, WLAN_CONNECTION_PARAMETERS, WLAN_INTF_OPCODE, WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, IpDadStatePreferred, SOCKADDR_IN,
};

use crate::error::{RadioError, RadioFailureReason};

use super::{
    escape_netsh_arg, format_mac6, hex_upper, is_wifi_direct_description, parse_adapter_guid,
    read_pstr, sleep_cancellable, to_wide, try_run_tool, wide_ptr_to_string,
    wide_slice_to_string, CancelToken, WlanHandle, WlanInterfaceList, WlanMemory,
};

const WLAN_CLIENT_VERSION_VISTA: u32 = 2;
const WLAN_INTERFACE_STATE_CONNECTED: i32 = 1;
const WLAN_INTERFACE_STATE_DISCONNECTED: i32 = 4;
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: i32 = 7;
const WLAN_CONNECTION_MODE_PROFILE: i32 = 0;
const WLAN_CONNECTION_MODE_TEMPORARY_PROFILE: i32 = 1;
const ERROR_NOT_FOUND: u32 = 1168;
const DELETE_PROFILE_MAX_ATTEMPTS: usize = 5;
const DELETE_PROFILE_RETRY_DELAY: Duration = Duration::from_millis(200);
const DOT11_BSS_TYPE_INFRASTRUCTURE: i32 = 1;
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const DISCONNECT_WAIT: Duration = Duration::from_millis(1500);
const PROCESS_TIMEOUT: Duration = Duration::from_millis(5000);
const POST_DISCONNECT_SETTLE: Duration = Duration::from_millis(400);
const PRE_CONNECT_SCAN_WAIT: Duration = Duration::from_millis(500);
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(2500);
const STATIC_IP_DELAY_WHEN_NO_DHCP: Duration = Duration::from_millis(1500);
const STATIC_IP_FALLBACK_DELAY_WHEN_DHCP: Duration = Duration::from_millis(5500);

const EMPTY_GUID: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};

/// Physical (non-Wi-Fi Direct) WLAN adapter metadata.
///
/// `Debug`/`Display` deliberately redact the MAC address.
#[derive(Clone, PartialEq, Eq)]
pub struct ModemWlanAdapterInfo {
    pub interface_guid: GUID,
    pub interface_index: i32,
    pub interface_name: String,
    pub description: String,
    pub mac: String,
    pub is_connected: bool,
}

impl std::fmt::Display for ModemWlanAdapterInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModemWlanAdapterInfo {{ InterfaceName = {}, InterfaceIndex = {}, IsConnected = {}, mac = redacted }}",
            self.interface_name, self.interface_index, self.is_connected
        )
    }
}

impl std::fmt::Debug for ModemWlanAdapterInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Active GC connection metadata after joining a phone's Wi-Fi Direct GO SSID.
///
/// `Debug`/`Display` deliberately redact SSID and MAC.
#[derive(Clone, PartialEq, Eq)]
pub struct ModemGcInfo {
    pub local_ipv4: String,
    pub local_mac: String,
    pub go_ipv4: String,
    pub interface_index: i32,
    pub interface_name: String,
    pub ssid: String,
    pub used_static_ip: bool,
    pub used_temporary_profile: bool,
}

impl std::fmt::Display for ModemGcInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModemGcInfo {{ LocalIpv4 = {}, GoIpv4 = {}, InterfaceIndex = {}, UsedStaticIp = {}, UsedTemporaryProfile = {}, credentials = redacted }}",
            self.local_ipv4,
            self.go_ipv4,
            self.interface_index,
            self.used_static_ip,
            self.used_temporary_profile
        )
    }
}

impl std::fmt::Debug for ModemGcInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcError {
    Argument {
        param: &'static str,
        message: String,
    },
    ArgumentOutOfRange {
        param: &'static str,
        message: String,
    },
    Disposed,
    AlreadyConnected,
    Radio(RadioError),
    Cancelled,
}

impl std::fmt::Display for GcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GcError::Argument { message, .. }
            | GcError::ArgumentOutOfRange { message, .. } => f.write_str(message),
            GcError::Disposed => {
                f.write_str("Cannot access a disposed object: ModemWifiDirectGcClient.")
            }
            GcError::AlreadyConnected => {
                f.write_str("The modem Wi-Fi Direct GC client is already connected.")
            }
            GcError::Radio(err) => write!(f, "{}", err),
            GcError::Cancelled => f.write_str("The operation was canceled."),
        }
    }
}

impl std::error::Error for GcError {}

impl From<RadioError> for GcError {
    fn from(value: RadioError) -> Self {
        GcError::Radio(value)
    }
}

fn from_cancelled(_: super::Cancelled) -> GcError {
    GcError::Cancelled
}

pub(crate) struct AdapterTable {
    buffer: Vec<u64>,
}

impl AdapterTable {
    pub(crate) fn load() -> Option<Self> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST as _skip_any, GET_ADAPTERS_ADDRESSES_FLAGS,
        };
        let _ = std::marker::PhantomData::<GET_ADAPTERS_ADDRESSES_FLAGS>;
        let _ = _skip_any;
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 15 * 1024;
        let mut buffer: Vec<u64> = Vec::new();
        let mut attempts = 0;
        loop {
            let words = ((size as usize) + 7) / 8;
            if buffer.len() < words {
                buffer.resize(words, 0);
            }
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_INET.0 as u32,
                    flags,
                    None,
                    Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut size,
                )
            };
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_BUFFER_OVERFLOW.0 && attempts < 4 {
                attempts += 1;
                continue;
            }
            return None;
        }
        Some(Self { buffer })
    }

    pub(crate) fn first_ptr(&self) -> *const IP_ADAPTER_ADDRESSES_LH {
        self.buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH
    }
}

pub(crate) fn adapter_if_index(adapter: &IP_ADAPTER_ADDRESSES_LH) -> u32 {
    unsafe { adapter.Anonymous1.Anonymous.IfIndex }
}

fn adapter_flags(adapter: &IP_ADAPTER_ADDRESSES_LH) -> u32 {
    unsafe { adapter.Anonymous2.Flags }
}

fn adapter_guid(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<GUID> {
    parse_adapter_guid(&read_pstr(adapter.AdapterName.0 as *const u8))
}

pub(crate) fn adapter_name(adapter: &IP_ADAPTER_ADDRESSES_LH) -> String {
    wide_ptr_to_string(adapter.FriendlyName.0 as *const u16)
}

fn find_adapter_by_guid<'a>(
    table: &'a AdapterTable,
    guid: GUID,
) -> Option<&'a IP_ADAPTER_ADDRESSES_LH> {
    let mut current = table.first_ptr();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        if adapter_guid(adapter) == Some(guid) {
            return Some(adapter);
        }
        current = adapter.Next;
    }
    None
}

pub(crate) fn unicast_ipv4(addr: &windows::Win32::Networking::WinSock::SOCKET_ADDRESS) -> Option<[u8; 4]> {
    if addr.lpSockaddr.is_null() || addr.iSockaddrLength < std::mem::size_of::<SOCKADDR_IN>() as i32 {
        return None;
    }
    let sa = unsafe { &*addr.lpSockaddr };
    if sa.sa_family != AF_INET {
        return None;
    }
    let sin = unsafe { &*(addr.lpSockaddr as *const SOCKADDR_IN) };
    Some(unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() })
}

struct WlanProfileList {
    memory: WlanMemory,
}

impl WlanProfileList {
    fn get(handle: &WlanHandle, guid: GUID) -> Option<Self> {
        let mut list: *mut WLAN_PROFILE_INFO_LIST = ptr::null_mut();
        let err = unsafe { WlanGetProfileList(handle.raw(), &guid, None, &mut list) };
        if err != 0 {
            return None;
        }
        let memory = WlanMemory::new(list as *mut c_void)?;
        Some(Self { memory })
    }

    fn count(&self) -> usize {
        let list = self.memory.cast::<WLAN_PROFILE_INFO_LIST>();
        unsafe { (*list).dwNumberOfItems as usize }
    }

    fn get_at(&self, index: usize) -> Option<&WLAN_PROFILE_INFO> {
        if index >= self.count() {
            return None;
        }
        let base = self.memory.ptr() as *const u8;
        let header_size = std::mem::size_of::<u32>() * 2;
        let item_size = std::mem::size_of::<WLAN_PROFILE_INFO>();
        let offset = header_size.checked_add(index.checked_mul(item_size)?)?;
        unsafe { Some(&*(base.add(offset) as *const WLAN_PROFILE_INFO)) }
    }
}

/// Connects the PC's physical WLAN adapter as a standard WPA2-PSK STA client to
/// a peer phone's autonomous Wi-Fi Direct GO SSID, preferring a disk-less
/// temporary WLAN profile and falling back to a non-hidden profile that is
/// reliably deleted on disconnect.
pub struct ModemWifiDirectGcClient {
    sync: Mutex<GcState>,
}

struct GcState {
    interface_guid: GUID,
    interface_name: String,
    connected_ssid: Option<String>,
    created_profile_name: Option<String>,
    static_ip_applied: bool,
    disposed: bool,
}

impl Default for ModemWifiDirectGcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ModemWifiDirectGcClient {
    pub fn new() -> Self {
        Self {
            sync: Mutex::new(GcState {
                interface_guid: EMPTY_GUID,
                interface_name: String::new(),
                connected_ssid: None,
                created_profile_name: None,
                static_ip_applied: false,
                disposed: false,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, GcState> {
        self.sync.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Finds the primary physical (non-Wi-Fi Direct) WLAN adapter and its MAC/index.
    pub fn try_get_primary_wlan_adapter() -> Option<ModemWlanAdapterInfo> {
        let handle = WlanHandle::open(WLAN_CLIENT_VERSION_VISTA).ok()?;
        let list = WlanInterfaceList::enumerate(&handle)?;
        let table = AdapterTable::load()?;

        for i in 0..list.count() {
            let Some(info) = list.get(i) else { continue };
            let description = wide_slice_to_string(&info.strInterfaceDescription);
            if is_wifi_direct_description(&description) {
                continue;
            }

            let Some(adapter) = find_adapter_by_guid(&table, info.InterfaceGuid) else {
                continue;
            };

            let mac_len = adapter.PhysicalAddressLength as usize;
            if mac_len != 6 {
                continue;
            }
            let mut mac6 = [0u8; 6];
            mac6.copy_from_slice(&adapter.PhysicalAddress[..6]);
            if (mac6[0] & 1) != 0 || mac6.iter().all(|&b| b == 0) {
                continue;
            }

            let if_index = adapter_if_index(adapter) as i32;
            let mac_text = format_mac6(&mac6);
            return Some(ModemWlanAdapterInfo {
                interface_guid: info.InterfaceGuid,
                interface_index: if_index,
                interface_name: adapter_name(adapter),
                description,
                mac: mac_text,
                is_connected: info.isState.0 == WLAN_INTERFACE_STATE_CONNECTED,
            });
        }
        None
    }

    /// Crash/upgrade cleanup helper: deletes any leftover manual WPA2-PSK/AES
    /// `DIRECT-*` WLAN profiles on physical WLAN adapters that are not
    /// currently connected. Never touches normal user Wi-Fi profiles.
    pub fn cleanup_stale_direct_profiles() -> usize {
        let mut deleted = 0usize;
        let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
            Ok(h) => h,
            Err(_) => return 0,
        };
        let interfaces = match WlanInterfaceList::enumerate(&handle) {
            Some(l) => l,
            None => return 0,
        };

        for i in 0..interfaces.count() {
            let info = match interfaces.get(i) {
                Some(info) => info,
                None => continue,
            };
            let description = wide_slice_to_string(&info.strInterfaceDescription);
            if is_wifi_direct_description(&description) {
                continue;
            }
            let guid = info.InterfaceGuid;

            let profiles = match WlanProfileList::get(&handle, guid) {
                Some(p) => p,
                None => continue,
            };
            for j in 0..profiles.count() {
                let profile = match profiles.get_at(j) {
                    Some(p) => p,
                    None => continue,
                };
                let profile_name = wide_slice_to_string(&profile.strProfileName);
                if profile_name.trim().is_empty() || !profile_name.starts_with("DIRECT-") {
                    continue;
                }
                if is_connected_to_ssid(&guid, &profile_name) {
                    continue;
                }

                let name_wide = to_wide(&profile_name);
                let mut xml_ptr = PWSTR::null();
                let mut flags = 0u32;
                let mut granted_access = 0u32;
                let get_err = unsafe {
                    WlanGetProfile(
                        handle.raw(),
                        &guid,
                        PCWSTR(name_wide.as_ptr()),
                        None,
                        &mut xml_ptr as *mut PWSTR,
                        Some(&mut flags),
                        Some(&mut granted_access),
                    )
                };
                let xml_memory = WlanMemory::new(xml_ptr.0 as *mut c_void);
                if get_err != 0 || xml_memory.is_none() {
                    continue;
                }
                let xml = wide_ptr_to_string(xml_ptr.0 as *const u16);
                if is_stale_fenxiang_direct_profile(Some(&profile_name), Some(&xml)) {
                    let del_err = unsafe {
                        WlanDeleteProfile(
                            handle.raw(),
                            &guid,
                            PCWSTR(name_wide.as_ptr()),
                            None,
                        )
                    };
                    if del_err == 0 {
                        deleted += 1;
                    }
                }
                drop(xml_memory);
            }
        }

        deleted
    }

    /// Disconnects any active (non-disconnected) physical WLAN adapter so
    /// switching to the phone's Wi-Fi Direct GO does not compete with another
    /// Wi-Fi hotspot.
    pub async fn disconnect_active_wlan_async(timeout: Duration) -> Result<usize, GcError> {
        Self::disconnect_active_wlan_async_with_cancel(timeout, None).await
    }

    pub async fn disconnect_active_wlan_async_with_cancel(
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<usize, GcError> {
        if timeout.is_zero() {
            return Err(GcError::ArgumentOutOfRange {
                param: "timeout",
                message: "Timeout must be positive.".to_string(),
            });
        }

        let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
            Ok(h) => h,
            Err(_) => return Ok(0),
        };
        let mut disconnected_count = 0usize;
        let active_guids = enumerate_non_disconnected_physical_wlan_guids(&handle);
        if active_guids.is_empty() {
            return Ok(0);
        }

        let mut target_guids: Vec<GUID> = Vec::new();
        for guid in active_guids {
            if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                return Err(GcError::Cancelled);
            }
            let target = guid;
            let err = unsafe { WlanDisconnect(handle.raw(), &target, None) };
            if err == 0 {
                if !target_guids.contains(&target) {
                    target_guids.push(target);
                }
                disconnected_count += 1;
            }
        }

        if target_guids.is_empty() {
            return Ok(disconnected_count);
        }

        let sw = Instant::now();
        while sw.elapsed() < timeout {
            if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                return Err(GcError::Cancelled);
            }
            let remaining = enumerate_non_disconnected_physical_wlan_guids(&handle);
            if !remaining.iter().any(|g| target_guids.contains(g)) {
                break;
            }
            let left = timeout.saturating_sub(sw.elapsed());
            if left.is_zero() {
                break;
            }
            let step = left.min(Duration::from_millis(100));
            if sleep_cancellable(step, cancel).await.is_err() {
                return Err(GcError::Cancelled);
            }
        }

        sleep_cancellable(POST_DISCONNECT_SETTLE, cancel)
            .await
            .map_err(from_cancelled)?;
        Ok(disconnected_count)
    }

    /// Connects the physical WLAN adapter to the phone's GO `ssid` using a
    /// disk-less temporary WPA2-PSK profile (with a persisted non-hidden
    /// profile fallback), and waits for a matching subnet IPv4.
    pub async fn connect(
        &self,
        ssid: &str,
        passphrase: &str,
        expected_go_ipv4: &str,
        suggested_gc_ipv4: Option<&str>,
        expect_dhcp: bool,
        timeout: Duration,
    ) -> Result<ModemGcInfo, GcError> {
        self.connect_with_cancel(
            ssid,
            passphrase,
            expected_go_ipv4,
            suggested_gc_ipv4,
            expect_dhcp,
            timeout,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_cancel(
        &self,
        ssid: &str,
        passphrase: &str,
        expected_go_ipv4: &str,
        suggested_gc_ipv4: Option<&str>,
        expect_dhcp: bool,
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<ModemGcInfo, GcError> {
        if ssid.trim().is_empty() {
            return Err(GcError::Argument {
                param: "ssid",
                message: "Value cannot be null or whitespace. (Parameter 'ssid')".to_string(),
            });
        }
        if passphrase.trim().is_empty() {
            return Err(GcError::Argument {
                param: "passphrase",
                message: "Value cannot be null or whitespace. (Parameter 'passphrase')".to_string(),
            });
        }
        if timeout.is_zero() {
            return Err(GcError::ArgumentOutOfRange {
                param: "timeout",
                message: "Timeout must be positive.".to_string(),
            });
        }
        let Ok(go_ip) = expected_go_ipv4.parse::<Ipv4Addr>() else {
            return Err(GcError::Argument {
                param: "expectedGoIpv4",
                message: "Expected GO IPv4 address is invalid.".to_string(),
            });
        };

        let adapter = match Self::try_get_primary_wlan_adapter() {
            Some(a) => a,
            None => return Err(GcError::Radio(RadioError::wifi_direct_failed("no_physical_wlan_adapter"))),
        };

        {
            let state = self.lock_state();
            if state.disposed {
                return Err(GcError::Disposed);
            }
            if state.connected_ssid.is_some() || state.created_profile_name.is_some() {
                return Err(GcError::AlreadyConnected);
            }
        }

        let go_bytes = go_ip.octets();
        let temp_profile_xml = build_wpa2_profile_xml(ssid, passphrase, true);
        let guid = adapter.interface_guid;

        let result = self
            .connect_inner(
                &adapter,
                guid,
                ssid,
                passphrase,
                go_ip,
                go_bytes,
                suggested_gc_ipv4,
                expect_dhcp,
                timeout,
                &temp_profile_xml,
                cancel,
            )
            .await;

        if result.is_err() {
            self.disconnect();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_inner(
        &self,
        adapter: &ModemWlanAdapterInfo,
        guid: GUID,
        ssid: &str,
        passphrase: &str,
        go_ip: Ipv4Addr,
        go_bytes: [u8; 4],
        suggested_gc_ipv4: Option<&str>,
        expect_dhcp: bool,
        timeout: Duration,
        temp_profile_xml: &str,
        cancel: Option<&CancelToken>,
    ) -> Result<ModemGcInfo, GcError> {
        let sw = Instant::now();
        try_trigger_directed_scan(&guid, ssid);
        sleep_cancellable(PRE_CONNECT_SCAN_WAIT, cancel)
            .await
            .map_err(from_cancelled)?;

        let mut used_temporary_profile = self.issue_wlan_connect(
            &guid,
            &adapter.interface_name,
            ssid,
            passphrase,
            temp_profile_xml,
        )?;
        let mut last_connect_attempt = sw.elapsed();
        let mut l2_connected_at: Option<Instant> = None;
        let mut static_ip_attempted = false;
        let mut static_ip_applied = false;
        let mut static_ip_failed = false;
        let require_exact_static_ip =
            !expect_dhcp && is_valid_same_subnet_host_ip(suggested_gc_ipv4, &go_bytes);
        let exact_target_ip = if require_exact_static_ip {
            suggested_gc_ipv4
                .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        } else {
            None
        };

        while sw.elapsed() < timeout {
            if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                return Err(GcError::Cancelled);
            }

            if is_connected_to_ssid(&guid, ssid) {
                let now = Instant::now();
                if l2_connected_at.is_none() {
                    l2_connected_at = Some(now);
                }

                if require_exact_static_ip && !static_ip_failed {
                    if let Some(exact_ip_target) = exact_target_ip {
                        if let Some(exact_ip) =
                            try_find_preferred_exact_ipv4(adapter.interface_index, exact_ip_target)
                        {
                            return Ok(ModemGcInfo {
                                local_ipv4: exact_ip,
                                local_mac: adapter.mac.clone(),
                                go_ipv4: go_ip.to_string(),
                                interface_index: adapter.interface_index,
                                interface_name: adapter.interface_name.clone(),
                                ssid: ssid.to_string(),
                                used_static_ip: static_ip_applied,
                                used_temporary_profile,
                            });
                        }

                        if !static_ip_attempted {
                            static_ip_attempted = true;
                            let args = static_ip_args(
                                &adapter.interface_name,
                                &exact_ip_target.to_string(),
                            );
                            if try_run_netsh(&args) {
                                static_ip_applied = true;
                                self.lock_state().static_ip_applied = true;
                            } else {
                                static_ip_failed = true;
                            }
                        }

                        sleep_cancellable(POLL_INTERVAL, cancel)
                            .await
                            .map_err(from_cancelled)?;
                        continue;
                    }
                }

                if let Some(local_ip) =
                    try_find_matching_subnet_ipv4(adapter.interface_index, &go_bytes)
                {
                    return Ok(ModemGcInfo {
                        local_ipv4: local_ip,
                        local_mac: adapter.mac.clone(),
                        go_ipv4: go_ip.to_string(),
                        interface_index: adapter.interface_index,
                        interface_name: adapter.interface_name.clone(),
                        ssid: ssid.to_string(),
                        used_static_ip: static_ip_applied,
                        used_temporary_profile,
                    });
                }

                let elapsed_since_l2 = l2_connected_at
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or_default();
                let static_threshold = if expect_dhcp {
                    STATIC_IP_FALLBACK_DELAY_WHEN_DHCP
                } else {
                    STATIC_IP_DELAY_WHEN_NO_DHCP
                };
                if !static_ip_attempted
                    && elapsed_since_l2 >= static_threshold
                    && is_valid_same_subnet_host_ip(suggested_gc_ipv4, &go_bytes)
                {
                    static_ip_attempted = true;
                    if let Some(suggested) = suggested_gc_ipv4 {
                        let args = static_ip_args(&adapter.interface_name, suggested.trim());
                        if try_run_netsh(&args) {
                            static_ip_applied = true;
                            self.lock_state().static_ip_applied = true;
                        }
                    }
                }
            } else {
                l2_connected_at = None;
                if sw.elapsed().saturating_sub(last_connect_attempt) >= CONNECT_RETRY_INTERVAL
                    && try_get_interface_state(&guid) == WLAN_INTERFACE_STATE_DISCONNECTED
                {
                    try_trigger_directed_scan(&guid, ssid);
                    sleep_cancellable(PRE_CONNECT_SCAN_WAIT, cancel)
                        .await
                        .map_err(from_cancelled)?;
                    if let Ok(used_temp) = self.issue_wlan_connect(
                        &guid,
                        &adapter.interface_name,
                        ssid,
                        passphrase,
                        temp_profile_xml,
                    ) {
                        used_temporary_profile = used_temp;
                    }
                    last_connect_attempt = sw.elapsed();
                }
            }

            sleep_cancellable(POLL_INTERVAL, cancel)
                .await
                .map_err(from_cancelled)?;
        }

        Err(GcError::Radio(RadioError::timeout("gc_connect_timeout")))
    }

    fn issue_wlan_connect(
        &self,
        guid: &GUID,
        interface_name: &str,
        ssid: &str,
        passphrase: &str,
        temp_profile_xml: &str,
    ) -> Result<bool, GcError> {
        let handle = WlanHandle::open(WLAN_CLIENT_VERSION_VISTA).map_err(|open_err| {
            GcError::Radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                format!("wlan_open_failed:{}", open_err),
                open_err as i32,
            ))
        })?;

        let temp_wide = to_wide(temp_profile_xml);
        let temp_conn_params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: WLAN_CONNECTION_MODE(WLAN_CONNECTION_MODE_TEMPORARY_PROFILE),
            strProfile: PCWSTR(temp_wide.as_ptr()),
            pDot11Ssid: ptr::null_mut(),
            pDesiredBssidList: ptr::null_mut(),
            dot11BssType: DOT11_BSS_TYPE(DOT11_BSS_TYPE_INFRASTRUCTURE),
            dwFlags: 0,
        };

        let temp_conn_err =
            unsafe { WlanConnect(handle.raw(), guid, &temp_conn_params, None) };
        if temp_conn_err == 0 {
            {
                let mut state = self.lock_state();
                state.interface_guid = *guid;
                state.interface_name = interface_name.to_string();
                state.connected_ssid = Some(ssid.to_string());
                state.created_profile_name = None;
                state.static_ip_applied = false;
            }
            return Ok(true);
        }

        // Fallback if temporary profile mode is rejected: use a non-hidden profile
        // so Windows never leaves a permanent grayed-out hidden entry in the Wi-Fi list.
        let fallback_profile_xml = build_wpa2_profile_xml(ssid, passphrase, false);
        let fallback_wide = to_wide(&fallback_profile_xml);
        let mut reason_code = 0u32;
        let set_err = unsafe {
            WlanSetProfile(
                handle.raw(),
                guid,
                0,
                PCWSTR(fallback_wide.as_ptr()),
                PCWSTR::null(),
                true,
                None,
                &mut reason_code,
            )
        };
        if set_err != 0 {
            return Err(GcError::Radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                format!("wlan_set_profile_failed:{}:{}", set_err, reason_code),
                set_err as i32,
            )));
        }

        {
            let mut state = self.lock_state();
            state.interface_guid = *guid;
            state.interface_name = interface_name.to_string();
            state.connected_ssid = Some(ssid.to_string());
            state.created_profile_name = Some(ssid.to_string());
            state.static_ip_applied = false;
        }

        let ssid_wide = to_wide(ssid);
        let conn_params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: WLAN_CONNECTION_MODE(WLAN_CONNECTION_MODE_PROFILE),
            strProfile: PCWSTR(ssid_wide.as_ptr()),
            pDot11Ssid: ptr::null_mut(),
            pDesiredBssidList: ptr::null_mut(),
            dot11BssType: DOT11_BSS_TYPE(DOT11_BSS_TYPE_INFRASTRUCTURE),
            dwFlags: 0,
        };
        let conn_err = unsafe { WlanConnect(handle.raw(), guid, &conn_params, None) };
        if conn_err != 0 {
            return Err(GcError::Radio(RadioError::with_native(
                RadioFailureReason::WifiDirectFailed,
                format!("wlan_connect_failed:{}", conn_err),
                conn_err as i32,
            )));
        }

        Ok(false)
    }

    /// Restores DHCP (if static IP was set), disconnects only if still attached
    /// to the tracked GO SSID, and deletes any fallback persisted profile with
    /// retries.
    pub fn disconnect(&self) {
        let (guid, if_name, connected_ssid, profile_name, restore_dhcp) = {
            let mut state = self.lock_state();
            let guid = state.interface_guid;
            let if_name = state.interface_name.clone();
            let connected_ssid = state.connected_ssid.take();
            let profile_name = state.created_profile_name.take();
            let restore_dhcp = state.static_ip_applied;
            state.static_ip_applied = false;
            (guid, if_name, connected_ssid, profile_name, restore_dhcp)
        };

        if restore_dhcp && !if_name.trim().is_empty() {
            let _ = try_run_netsh(&dhcp_args(&if_name));
        }

        if guid == EMPTY_GUID || (connected_ssid.is_none() && profile_name.is_none()) {
            return;
        }

        let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
            Ok(h) => h,
            Err(_) => return,
        };

        if let Some(ssid) = connected_ssid.as_deref() {
            if is_connected_to_ssid(&guid, ssid) {
                unsafe {
                    let _ = WlanDisconnect(handle.raw(), &guid, None);
                }
                let wait_sw = Instant::now();
                while wait_sw.elapsed() < DISCONNECT_WAIT && is_connected_to_ssid(&guid, ssid) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }

        if let Some(name) = profile_name.as_deref() {
            let name_wide = to_wide(name);
            for attempt in 0..DELETE_PROFILE_MAX_ATTEMPTS {
                let del_err = unsafe {
                    WlanDeleteProfile(handle.raw(), &guid, PCWSTR(name_wide.as_ptr()), None)
                };
                if del_err == 0 || del_err == ERROR_NOT_FOUND {
                    break;
                }
                if attempt + 1 < DELETE_PROFILE_MAX_ATTEMPTS {
                    std::thread::sleep(DELETE_PROFILE_RETRY_DELAY);
                }
            }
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
        self.disconnect();
    }

    /// Crash-recovery helper: restores DHCP on the primary physical WLAN
    /// adapter only if DHCP is disabled and every non-APIPA IPv4 address on it
    /// lies inside `192.168.49.0/24`.
    pub fn restore_dhcp_if_stuck_on_p2p_static_ip() -> bool {
        let adapter = match Self::try_get_primary_wlan_adapter() {
            Some(a) => a,
            None => return false,
        };
        let table = match AdapterTable::load() {
            Some(t) => t,
            None => return false,
        };
        let nic = match find_adapter_by_guid(&table, adapter.interface_guid) {
            Some(n) => n,
            None => return false,
        };

        if (adapter_flags(nic) & IP_ADAPTER_DHCP_ENABLED) != 0 {
            return false;
        }

        let mut non_apipa: Vec<[u8; 4]> = Vec::new();
        let mut unicast = nic.FirstUnicastAddress;
        while !unicast.is_null() {
            let entry = unsafe { &*unicast };
            if let Some(b) = unicast_ipv4(&entry.Address) {
                if !(b[0] == 169 && b[1] == 254) {
                    non_apipa.push(b);
                }
            }
            unicast = entry.Next;
        }

        if non_apipa.is_empty()
            || !non_apipa
                .iter()
                .all(|b| b[0] == 192 && b[1] == 168 && b[2] == 49)
        {
            return false;
        }

        try_run_netsh(&dhcp_args(&adapter.interface_name))
    }
}

impl Drop for ModemWifiDirectGcClient {
    fn drop(&mut self) {
        self.dispose();
    }
}

/// Builds the exact in-memory WPA2-PSK/AES WLAN profile XML used by the C#
/// reference (`SecurityElement.Escape` for text nodes, uppercase UTF-8 SSID
/// hex, two-space indentation, no trailing newline).
pub(crate) fn build_wpa2_profile_xml(ssid: &str, passphrase: &str, non_broadcast: bool) -> String {
    let escaped_ssid = super::escape_xml(ssid);
    let escaped_key = super::escape_xml(passphrase);
    let ssid_hex = hex_upper(ssid.as_bytes());
    let non_broadcast_text = if non_broadcast { "true" } else { "false" };
    format!(
        "<?xml version=\"1.0\"?>
<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">
  <name>{}</name>
  <SSIDConfig>
    <SSID>
      <hex>{}</hex>
      <name>{}</name>
    </SSID>
    <nonBroadcast>{}</nonBroadcast>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>WPA2PSK</authentication>
        <encryption>AES</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>{}</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>",
        escaped_ssid, ssid_hex, escaped_ssid, non_broadcast_text, escaped_key
    )
}
fn static_ip_args(interface_name: &str, ip: &str) -> String {
    format!(
        "interface ipv4 set address name=\"{}\" static {} 255.255.255.0",
        escape_netsh_arg(interface_name),
        ip
    )
}

fn dhcp_args(interface_name: &str) -> String {
    format!(
        "interface ipv4 set address name=\"{}\" source=dhcp",
        escape_netsh_arg(interface_name)
    )
}

fn try_run_netsh(arguments: &str) -> bool {
    try_run_tool("netsh.exe", arguments, PROCESS_TIMEOUT).success
}

fn try_trigger_directed_scan(target_guid: &GUID, ssid: &str) {
    let ssid_bytes = ssid.as_bytes();
    if ssid_bytes.is_empty() || ssid_bytes.len() > 32 {
        return;
    }
    let mut padded = [0u8; 32];
    padded[..ssid_bytes.len()].copy_from_slice(ssid_bytes);
    let dot11_ssid = DOT11_SSID {
        uSSIDLength: ssid_bytes.len() as u32,
        ucSSID: padded,
    };

    let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
        Ok(h) => h,
        Err(_) => return,
    };
    let target = *target_guid;
    unsafe {
        let _ = WlanScan(
            handle.raw(),
            &target,
            Some(&dot11_ssid as *const DOT11_SSID),
            None,
            None,
        );
    }
}

fn try_get_interface_state(target_guid: &GUID) -> i32 {
    let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
        Ok(h) => h,
        Err(_) => return -1,
    };
    let list = match WlanInterfaceList::enumerate(&handle) {
        Some(l) => l,
        None => return -1,
    };
    for i in 0..list.count() {
        let Some(info) = list.get(i) else { continue };
        if info.InterfaceGuid == *target_guid {
            return info.isState.0;
        }
    }
    -1
}

fn enumerate_non_disconnected_physical_wlan_guids(handle: &WlanHandle) -> Vec<GUID> {
    let mut result = Vec::new();
    let list = match WlanInterfaceList::enumerate(handle) {
        Some(l) => l,
        None => return result,
    };
    for i in 0..list.count() {
        let Some(info) = list.get(i) else { continue };
        let description = wide_slice_to_string(&info.strInterfaceDescription);
        if is_wifi_direct_description(&description) {
            continue;
        }
        if info.isState.0 != WLAN_INTERFACE_STATE_DISCONNECTED {
            result.push(info.InterfaceGuid);
        }
    }
    result
}

fn is_connected_to_ssid(target_guid: &GUID, expected_ssid: &str) -> bool {
    let handle = match WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) {
        Ok(h) => h,
        Err(_) => return false,
    };
    let guid = *target_guid;
    let mut data_ptr: *mut c_void = ptr::null_mut();
    let mut data_size = 0u32;
    let err = unsafe {
        WlanQueryInterface(
            handle.raw(),
            &guid,
            WLAN_INTF_OPCODE(WLAN_INTF_OPCODE_CURRENT_CONNECTION),
            None,
            &mut data_size,
            &mut data_ptr,
            None,
        )
    };
    let memory = match WlanMemory::new(data_ptr) {
        Some(m) => m,
        None => return false,
    };
    if err != 0 || data_size < 556 {
        return false;
    }

    let base = memory.ptr() as *const u8;
    let state = unsafe { ptr::read_unaligned(base as *const i32) };
    if state != WLAN_INTERFACE_STATE_CONNECTED {
        return false;
    }

    let name_units = unsafe { std::slice::from_raw_parts(base.add(8) as *const u16, 256) };
    let profile_name = wide_slice_to_string(name_units);
    if profile_name == expected_ssid {
        return true;
    }

    let ssid_len = unsafe { ptr::read_unaligned(base.add(520) as *const u32) };
    if (1..=32).contains(&ssid_len) {
        let ssid_bytes = unsafe { std::slice::from_raw_parts(base.add(524), ssid_len as usize) };
        let connected_ssid = String::from_utf8_lossy(ssid_bytes);
        if connected_ssid == expected_ssid {
            return true;
        }
    }

    false
}

fn try_find_preferred_exact_ipv4(if_index: i32, exact_ip: Ipv4Addr) -> Option<String> {
    let table = AdapterTable::load()?;
    let target = exact_ip.octets();
    let mut current = table.first_ptr();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        if adapter_if_index(adapter) as i32 == if_index {
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let entry = unsafe { &*unicast };
                if let Some(bytes) = unicast_ipv4(&entry.Address) {
                    if bytes == target && entry.DadState == IpDadStatePreferred {
                        return Some(Ipv4Addr::from(bytes).to_string());
                    }
                }
                unicast = entry.Next;
            }
        }
        current = adapter.Next;
    }
    None
}

fn try_find_matching_subnet_ipv4(if_index: i32, go_bytes: &[u8; 4]) -> Option<String> {
    let table = AdapterTable::load()?;
    let mut current = table.first_ptr();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        if adapter_if_index(adapter) as i32 == if_index {
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let entry = unsafe { &*unicast };
                if let Some(b) = unicast_ipv4(&entry.Address) {
                    if !(b[0] == 169 && b[1] == 254)
                        && b[0] == go_bytes[0]
                        && b[1] == go_bytes[1]
                        && b[2] == go_bytes[2]
                        && b[3] != go_bytes[3]
                    {
                        return Some(Ipv4Addr::from(b).to_string());
                    }
                }
                unicast = entry.Next;
            }
        }
        current = adapter.Next;
    }
    None
}

pub(crate) fn is_valid_same_subnet_host_ip(ip_text: Option<&str>, go_bytes: &[u8; 4]) -> bool {
    let Some(text) = ip_text else { return false };
    if text.trim().is_empty() {
        return false;
    }
    let Ok(ip) = text.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let b = ip.octets();
    b[0] == go_bytes[0]
        && b[1] == go_bytes[1]
        && b[2] == go_bytes[2]
        && (1..=254).contains(&b[3])
        && b[3] != go_bytes[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_xml_matches_expected_wpa2_structure() {
        let xml = build_wpa2_profile_xml("MyNet", "AbCdEf12", true);
        assert!(xml.starts_with("<?xml version=\"1.0\"?>\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"));
        assert!(xml.contains("  <name>MyNet</name>\n"));
        assert!(xml.contains("      <hex>4D794E6574</hex>\n"));
        assert!(xml.contains("      <name>MyNet</name>\n"));
        assert!(xml.contains("    <nonBroadcast>true</nonBroadcast>\n"));
        assert!(xml.contains("  <connectionType>ESS</connectionType>\n"));
        assert!(xml.contains("  <connectionMode>manual</connectionMode>\n"));
        assert!(xml.contains("        <authentication>WPA2PSK</authentication>\n"));
        assert!(xml.contains("        <encryption>AES</encryption>\n"));
        assert!(xml.contains("        <useOneX>false</useOneX>\n"));
        assert!(xml.contains("        <keyType>passPhrase</keyType>\n"));
        assert!(xml.contains("        <protected>false</protected>\n"));
        assert!(xml.contains("        <keyMaterial>AbCdEf12</keyMaterial>\n"));
        assert!(xml.ends_with("</WLANProfile>"));
    }

    #[test]
    fn profile_xml_escapes_xml_special_characters_and_uses_uppercase_utf8_hex() {
        let ssid = "A<&\"'B";
        let key = "p<&\"'>ass";
        let xml = build_wpa2_profile_xml(ssid, key, false);
        assert!(xml.contains("<name>A&lt;&amp;&quot;&apos;B</name>"));
        assert!(xml.contains("<hex>41"));
        let expected_hex = hex_upper(ssid.as_bytes());
        assert!(xml.contains(&format!("<hex>{}</hex>", expected_hex)));
        assert!(xml.contains("<keyMaterial>p&lt;&amp;&quot;&apos;&gt;ass</keyMaterial>"));
        assert!(xml.contains("<nonBroadcast>false</nonBroadcast>"));
    }

    #[test]
    fn profile_xml_hex_is_uppercase_for_non_ascii_utf8() {
        let xml = build_wpa2_profile_xml("网络", "AbCdEf12", true);
        let hex = hex_upper("网络".as_bytes());
        assert_eq!(hex.len(), 12);
        assert_eq!(hex, hex.to_uppercase());
        assert!(xml.contains(&format!("<hex>{}</hex>", hex)));
    }

    #[test]
    fn same_subnet_host_ip_validation() {
        let go = [192, 168, 49, 1];
        assert!(is_valid_same_subnet_host_ip(Some("192.168.49.2"), &go));
        assert!(is_valid_same_subnet_host_ip(Some(" 192.168.49.254 "), &go));
        assert!(!is_valid_same_subnet_host_ip(None, &go));
        assert!(!is_valid_same_subnet_host_ip(Some(""), &go));
        assert!(!is_valid_same_subnet_host_ip(Some("192.168.49.0"), &go));
        assert!(!is_valid_same_subnet_host_ip(Some("192.168.49.255"), &go));
        assert!(!is_valid_same_subnet_host_ip(Some("192.168.49.1"), &go));
        assert!(!is_valid_same_subnet_host_ip(Some("192.168.50.2"), &go));
        assert!(!is_valid_same_subnet_host_ip(Some("not-an-ip"), &go));
    }

    #[test]
    fn netsh_argument_formatting_escapes_quotes_and_builds_static_dhcp_commands() {
        assert_eq!(escape_netsh_arg("  \"Wi\"Fi\"  "), "WiFi");
        assert_eq!(
            static_ip_args("Wi\"Fi", "192.168.49.20"),
            "interface ipv4 set address name=\"WiFi\" static 192.168.49.20 255.255.255.0"
        );
        assert_eq!(
            dhcp_args("WLAN 2"),
            "interface ipv4 set address name=\"WLAN 2\" source=dhcp"
        );
    }

    #[test]
    fn gc_info_display_and_debug_redact_credentials() {
        let ssid = format!("DIRECT-{}", "123456");
        let mac = format_mac6(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        let info = ModemGcInfo {
            local_ipv4: "192.168.49.20".to_string(),
            local_mac: mac.clone(),
            go_ipv4: "192.168.49.1".to_string(),
            interface_index: 7,
            interface_name: "Wi-Fi".to_string(),
            ssid: ssid.clone(),
            used_static_ip: true,
            used_temporary_profile: false,
        };
        let display = info.to_string();
        let debug = format!("{:?}", info);
        assert_eq!(
            display,
            "ModemGcInfo { LocalIpv4 = 192.168.49.20, GoIpv4 = 192.168.49.1, InterfaceIndex = 7, UsedStaticIp = true, UsedTemporaryProfile = false, credentials = redacted }"
        );
        assert!(!display.contains(&ssid));
        assert!(!display.contains(&mac));
        assert!(!debug.contains(&ssid));
        assert!(!debug.contains(&mac));
    }

    #[test]
    fn adapter_info_display_and_debug_redact_mac() {
        let mac = format_mac6(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let info = ModemWlanAdapterInfo {
            interface_guid: EMPTY_GUID,
            interface_index: 3,
            interface_name: "WLAN".to_string(),
            description: "Some adapter".to_string(),
            mac: mac.clone(),
            is_connected: true,
        };
        let display = info.to_string();
        assert_eq!(
            display,
            "ModemWlanAdapterInfo { InterfaceName = WLAN, InterfaceIndex = 3, IsConnected = true, mac = redacted }"
        );
        assert!(!display.contains(&mac));
        assert!(!format!("{:?}", info).contains(&mac));
    }
}
