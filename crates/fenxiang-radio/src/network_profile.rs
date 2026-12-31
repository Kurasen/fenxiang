//! WWAN/cellular adapter identification mirroring
//! `Fenxiang.Radio/WindowsNetworkProfileHelper.cs`.
//!
//! Best-effort WinRT enumeration with a 10-second cache. Returns an empty set
//! on any failure.

use std::collections::HashSet;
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
}
