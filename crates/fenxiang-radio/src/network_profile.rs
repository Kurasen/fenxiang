//! WWAN/cellular adapter identification mirroring
//! `Fenxiang.Radio/WindowsNetworkProfileHelper.cs`.
//!
//! Best-effort WinRT enumeration with a 10-second cache. Returns an empty set
//! on any failure.

use std::collections::HashSet;
#[cfg(windows)]
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows::core::GUID;
use windows::Networking::Connectivity::{ConnectionProfile, NetworkInformation};

pub const CACHE_TTL_MS: u64 = 10_000;

/// Core-compatible adapter GUID bytes (canonical hex order).
pub type AdapterGuid = [u8; 16];

static CACHE: Mutex<Option<(Instant, HashSet<AdapterGuid>)>> = Mutex::new(None);

/// Clears the cached WWAN adapter GUID set so the next lookup refreshes.
pub fn invalidate_cache() {
    if let Ok(mut guard) = CACHE.lock() {
        *guard = None;
    }
}

/// Converts a WinRT GUID into the canonical 16-byte form used by
/// `fenxiang_core::starriver::network_filter`.
pub fn guid_to_bytes(guid: &GUID) -> AdapterGuid {
    guid.to_u128().to_be_bytes()
}

/// Pure predicate mirroring `IsWwanProfile`: WWAN connection profile or an
/// adapter reporting an IANA WWANPP (243) / WWANPP2 (244) interface type.
pub fn is_wwan_profile_values(is_wwan: bool, iana_interface_type: Option<u32>) -> bool {
    is_wwan || matches!(iana_interface_type, Some(243) | Some(244))
}

/// Best-effort enumeration of network adapter GUIDs backing an active
/// WWAN/cellular connection profile.
pub fn get_wwan_adapter_ids() -> HashSet<AdapterGuid> {
    if let Ok(guard) = CACHE.lock() {
        if let Some((cached_at, ids)) = guard.as_ref() {
            if cached_at.elapsed() < Duration::from_millis(CACHE_TTL_MS) {
                return ids.clone();
            }
        }
    }

    let mut ids = HashSet::new();
    if let Ok(profiles) = NetworkInformation::GetConnectionProfiles() {
        for profile in profiles.into_iter() {
            if let Ok(adapter_id) = wwan_adapter_id_for_profile(&profile) {
                if let Some(id) = adapter_id {
                    ids.insert(id);
                }
            }
        }
    }

    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), ids.clone()));
    }
    ids
}

fn wwan_adapter_id_for_profile(profile: &ConnectionProfile) -> Result<Option<AdapterGuid>, ()> {
    let is_wwan = profile.IsWwanConnectionProfile().map_err(|_| ())?;
    let adapter = profile.NetworkAdapter().map_err(|_| ())?;
    let iana = adapter.IanaInterfaceType().ok();
    if !is_wwan_profile_values(is_wwan, iana) {
        return Ok(None);
    }
    let adapter_id = adapter.NetworkAdapterId().map_err(|_| ())?;
    if adapter_id.to_u128() == 0 {
        return Ok(None);
    }
    Ok(Some(guid_to_bytes(&adapter_id)))
}

/// RAII listener for native network topology changes (IP interface and unicast
/// IPv4 address notifications), replacing event-driven `NetworkChange` parity
/// with `Fenxiang.App/Service/ServiceBackgroundRunner.cs:114-122`.
///
/// The callback context is heap-allocated and only released after
/// `CancelMibChangeNotify2` has synchronized with any in-flight callback, so
/// there is no use-after-free window during `Drop`.
pub struct NetworkChangeWatcher {
    #[cfg(windows)]
    context: Option<Box<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(windows)]
    interface_handle: Option<windows::Win32::Foundation::HANDLE>,
    #[cfg(windows)]
    address_handle: Option<windows::Win32::Foundation::HANDLE>,
}

// SAFETY: the callback context is only read by the OS notification callback
// and is released strictly after `CancelMibChangeNotify2` has waited for any
// in-flight callbacks to exit.
unsafe impl Send for NetworkChangeWatcher {}
unsafe impl Sync for NetworkChangeWatcher {}

impl NetworkChangeWatcher {
    /// Registers native topology notifications. Returns the Win32 error code
    /// when registration fails; the caller can fall back to polling.
    pub fn start<F>(callback: F) -> Result<Self, u32>
    where
        F: Fn() + Send + Sync + 'static,
    {
        Self::start_with_callback(Arc::new(callback))
    }

    #[cfg(windows)]
    fn start_with_callback(callback: Arc<dyn Fn() + Send + Sync>) -> Result<Self, u32> {
        use windows::Win32::Foundation::{HANDLE, ERROR_SUCCESS};
        use windows::Win32::NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
        };
        use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC};

        let raw = Box::into_raw(Box::new(callback));
        let context = raw as *const c_void;

        let mut interface_handle = HANDLE::default();
        let iface_err = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_ip_interface_change),
                Some(context),
                0u8,
                &mut interface_handle,
            )
        };
        if iface_err != ERROR_SUCCESS {
            drop(unsafe { Box::from_raw(raw) });
            return Err(iface_err.0);
        }

        let mut address_handle = HANDLE::default();
        let addr_err = unsafe {
            NotifyUnicastIpAddressChange(
                AF_INET,
                Some(on_unicast_address_change),
                Some(context),
                0u8,
                &mut address_handle,
            )
        };
        if addr_err != ERROR_SUCCESS {
            let _ = unsafe { CancelMibChangeNotify2(interface_handle) };
            drop(unsafe { Box::from_raw(raw) });
            return Err(addr_err.0);
        }

        Ok(Self {
            context: Some(unsafe { Box::from_raw(raw) }),
            interface_handle: Some(interface_handle),
            address_handle: Some(address_handle),
        })
    }

    #[cfg(not(windows))]
    fn start_with_callback(_callback: Arc<dyn Fn() + Send + Sync>) -> Result<Self, u32> {
        Ok(Self {})
    }

    #[cfg(windows)]
    fn stop(&mut self) {
        use windows::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;

        if let Some(handle) = self.interface_handle.take() {
            let _ = unsafe { CancelMibChangeNotify2(handle) };
        }
        if let Some(handle) = self.address_handle.take() {
            let _ = unsafe { CancelMibChangeNotify2(handle) };
        }
        // `CancelMibChangeNotify2` waits for in-flight callbacks to finish, so
        // the callback context can now be released safely.
        let _ = self.context.take();
    }
}

#[cfg(windows)]
impl Drop for NetworkChangeWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
unsafe fn invoke_network_change_callback(callercontext: *const c_void) {
    if callercontext.is_null() {
        return;
    }
    let callback = unsafe { &*(callercontext as *const Arc<dyn Fn() + Send + Sync>) };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback()));
}

#[cfg(windows)]
unsafe extern "system" fn on_ip_interface_change(
    callercontext: *const c_void,
    _row: *const windows::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_ROW,
    _notification_type: windows::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    invoke_network_change_callback(callercontext);
}

#[cfg(windows)]
unsafe extern "system" fn on_unicast_address_change(
    callercontext: *const c_void,
    _row: *const windows::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW,
    _notification_type: windows::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    invoke_network_change_callback(callercontext);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wwan_predicate_matrix() {
        assert!(is_wwan_profile_values(true, None));
        assert!(is_wwan_profile_values(false, Some(243)));
        assert!(is_wwan_profile_values(false, Some(244)));
        assert!(!is_wwan_profile_values(false, Some(71)));
        assert!(!is_wwan_profile_values(false, None));
    }

    #[test]
    fn guid_conversion_is_canonical_hex_order() {
        let guid = GUID::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
        assert_eq!(
            guid_to_bytes(&guid),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
    }

    #[test]
    fn invalidate_cache_is_safe() {
        invalidate_cache();
        invalidate_cache();
    }

    #[test]
    fn network_change_watcher_start_and_drop_lifecycle_is_safe() {
        let watcher = NetworkChangeWatcher::start(|| {});
        if let Ok(watcher) = watcher {
            std::thread::sleep(Duration::from_millis(20));
            drop(watcher);
        }
        // A second watcher must register/drop cleanly too (nothing leaked).
        let second = NetworkChangeWatcher::start(|| {});
        drop(second);
    }
}
