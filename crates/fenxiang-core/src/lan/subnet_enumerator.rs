//! Port of Fenxiang.Core.Lan.LanSubnetEnumerator.cs.
//!
//! SPDX-License-Identifier: MIT
//! Clean-room implementation, BCL only.

use crate::lan::LanError;
use std::net::{IpAddr, Ipv4Addr};

/// Describes a physical IPv4 LAN interface together with its subnet mask and
/// directed broadcast address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanInterfaceInfo {
    pub name: String,
    pub local_address: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub broadcast_address: Ipv4Addr,
}

/// Adapter name/description fragments that identify virtual or otherwise
/// non-physical network adapters. Matching is case-insensitive.
const IGNORED_NAME_FRAGMENTS: &[&str] = &[
    "Wi-Fi Direct",
    "Virtual",
    "Hyper-V",
    "vEthernet",
    "WSL",
    "VMware",
    "VirtualBox",
    "TAP",
    "TUN",
    "WireGuard",
    "Wintun",
    "Sing-Box",
    "Clash",
    "Mihomo",
    "Tailscale",
    "ZeroTier",
    "Loopback",
    "Pseudo",
    "WWAN",
    "Mobile Broadband",
    "Cellular",
    "MBIM",
    "手机网络",
    "移动宽带",
    "蜂窝",
];

/// NetworkInterfaceType values for physical LAN adapters.
const PHYSICAL_INTERFACE_TYPES: &[u32] = &[
    6,   // Ethernet
    71,  // Wireless80211
    117, // GigabitEthernet
    62,  // FastEthernetT
    69,  // FastEthernetFx
];

/// Computes the directed broadcast address for an IPv4 address and mask by
/// OR-ing the address with the inverse of the mask, byte by byte.
pub fn compute_directed_broadcast(address: IpAddr, mask: IpAddr) -> Result<IpAddr, LanError> {
    let address = match address {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => {
            return Err(LanError::argument(
                "The address must be an IPv4 address.",
                "address",
            ))
        }
    };
    let mask = match mask {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => {
            return Err(LanError::argument(
                "The subnet mask must be an IPv4 address.",
                "mask",
            ))
        }
    };

    let address_bytes = address.octets();
    let mask_bytes = mask.octets();
    let mut broadcast_bytes = [0u8; 4];
    for i in 0..4 {
        broadcast_bytes[i] = address_bytes[i] | !mask_bytes[i];
    }
    Ok(IpAddr::V4(Ipv4Addr::from(broadcast_bytes)))
}

/// Returns the usable IPv4 addresses of physical LAN interfaces, excluding
/// loopback, APIPA, the Windows mobile-hotspot address and virtual adapters.
/// Interfaces are de-duplicated by local address.
pub fn get_physical_lan_interfaces() -> Vec<LanInterfaceInfo> {
    get_physical_lan_interfaces_impl()
}

#[cfg(windows)]
fn get_physical_lan_interfaces_impl() -> Vec<LanInterfaceInfo> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    /// Owned, 8-byte-aligned buffer for GetAdaptersAddresses. Declared as a
    /// Drop newtype so the native buffer is always released on scope exit.
    struct AdapterAddressesBuffer {
        storage: Vec<u64>,
        byte_len: usize,
    }

    impl AdapterAddressesBuffer {
        fn new(byte_len: usize) -> Self {
            let words = (byte_len + 7) / 8;
            Self {
                storage: vec![0u64; words.max(1)],
                byte_len,
            }
        }

        fn as_mut_ptr(&mut self) -> *mut IP_ADAPTER_ADDRESSES_LH {
            self.storage.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH
        }
    }

    impl Drop for AdapterAddressesBuffer {
        fn drop(&mut self) {
            self.storage.clear();
            self.byte_len = 0;
        }
    }

    let flags = GAA_FLAG_INCLUDE_PREFIX
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut result = Vec::new();
    let mut seen_addresses: Vec<Ipv4Addr> = Vec::new();

    let mut size: u32 = 15 * 1024;
    let mut buffer: Option<AdapterAddressesBuffer> = None;
    for _ in 0..4 {
        let mut candidate = AdapterAddressesBuffer::new(size as usize);
        let status = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                flags,
                None,
                Some(candidate.as_mut_ptr()),
                &mut size,
            )
        };
        if status == ERROR_SUCCESS.0 {
            buffer = Some(candidate);
            break;
        }
        if status == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        // ERROR_NO_DATA or any unexpected failure: return whatever we have (empty).
        return result;
    }

    let Some(mut buffer) = buffer else {
        return result;
    };
    let _ = buffer.byte_len;

    unsafe {
        let mut current = buffer.as_mut_ptr();
        while !current.is_null() {
            let adapter = &*current;
            current = adapter.Next;

            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }
            if !PHYSICAL_INTERFACE_TYPES.contains(&adapter.IfType) {
                continue;
            }

            let name = adapter
                .FriendlyName
                .to_string()
                .unwrap_or_default();
            let description = adapter.Description.to_string().unwrap_or_default();
            if is_ignored_adapter_name(&name) || is_ignored_adapter_name(&description) {
                continue;
            }

            let mut unicast_ptr = adapter.FirstUnicastAddress;
            while !unicast_ptr.is_null() {
                let unicast = &*unicast_ptr;
                unicast_ptr = unicast.Next;

                let socket_address = unicast.Address;
                if socket_address.lpSockaddr.is_null() {
                    continue;
                }
                let sockaddr = &*(socket_address.lpSockaddr as *const SOCKADDR_IN);
                if sockaddr.sin_family != AF_INET {
                    continue;
                }
                let octets = sockaddr.sin_addr.S_un.S_un_b;
                let address = Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4);

                let Some(mask) = prefix_to_mask(unicast.OnLinkPrefixLength) else {
                    continue;
                };
                if mask == Ipv4Addr::UNSPECIFIED {
                    continue;
                }
                if is_ignored_address(address) {
                    continue;
                }
                if seen_addresses.contains(&address) {
                    continue;
                }
                seen_addresses.push(address);

                let broadcast = compute_directed_broadcast(
                    IpAddr::V4(address),
                    IpAddr::V4(mask),
                )
                .ok()
                .and_then(|ip| match ip {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
                result.push(LanInterfaceInfo {
                    name: name.clone(),
                    local_address: address,
                    subnet_mask: mask,
                    broadcast_address: broadcast,
                });
            }
        }
    }

    result
}

#[cfg(not(windows))]
fn get_physical_lan_interfaces_impl() -> Vec<LanInterfaceInfo> {
    // Non-Windows platforms do not expose the same adapter metadata here.
    Vec::new()
}

#[cfg(windows)]
fn prefix_to_mask(prefix_length: u8) -> Option<Ipv4Addr> {
    if prefix_length > 32 {
        return None;
    }
    let mask: u32 = if prefix_length == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_length as u32)
    };
    Some(Ipv4Addr::from(mask.to_be_bytes()))
}

fn is_ignored_adapter_name(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }

    // Reuse the shared whole-token aware cellular/WWAN matcher so short tokens
    // like "LTE"/"4G" can never misfire on a physical adapter name such as
    // "Realtek" ("Rea[lte]k").
    if is_cellular_or_wwan_name(value) {
        return true;
    }

    let lower = value.to_lowercase();
    for fragment in IGNORED_NAME_FRAGMENTS {
        if lower.contains(&fragment.to_lowercase()) {
            return true;
        }
    }
    false
}

fn is_ignored_address(address: Ipv4Addr) -> bool {
    let bytes = address.octets();
    // Loopback (127.0.0.0/8).
    if bytes[0] == 127 {
        return true;
    }
    // Link-local / APIPA (169.254.0.0/16).
    if bytes[0] == 169 && bytes[1] == 254 {
        return true;
    }
    // Windows mobile hotspot gateway (192.168.137.1).
    bytes[0] == 192 && bytes[1] == 168 && bytes[2] == 137 && bytes[3] == 1
}

// --- Port of the subset of StarRiver.NetworkFilter used by the enumerator ---

const CELLULAR_KEYWORDS: &[&str] = &[
    "wwan",
    "mobile broadband",
    "cellular",
    "mbim",
    "gobinet",
    "rmnet",
    "手机网络",
    "移动宽带",
    "蜂窝",
    "数据网络",
    "fibocom",
    "quectel",
    "sierra wireless",
    "aircard",
    "telit",
    "simcom",
    "meig",
    "u-blox",
    "intel(r) xmm",
    "snapdragon x5",
    "snapdragon x6",
    "snapdragon x7",
    "huawei mobile broadband",
    "huawei mobile connect",
    "zte mobile",
    "广和通",
    "移远",
];

const CELLULAR_WHOLE_TOKEN_KEYWORDS: &[&str] = &[
    "lte", "4g", "qmi", "wcdma", "hsdpa", "hspa", "cdma", "umts", "gprs", "evdo", "nr 5g",
    "5g ww", "5g modem",
];

fn is_cellular_or_wwan_name(name: &str) -> bool {
    if name.trim().is_empty() {
        return false;
    }

    let lower = name.to_lowercase();
    for keyword in CELLULAR_KEYWORDS {
        if lower.contains(&keyword.to_lowercase()) {
            return true;
        }
    }
    for token in CELLULAR_WHOLE_TOKEN_KEYWORDS {
        if contains_ascii_token(&lower, &token.to_lowercase()) {
            return true;
        }
    }
    false
}

fn contains_ascii_token(text: &str, token: &str) -> bool {
    let mut search_index = 0usize;
    while let Some(rel) = text[search_index..].find(token) {
        let index = search_index + rel;
        let before = text[..index].chars().next_back();
        let after = text[index + token.len()..].chars().next();
        let before_boundary = before.map(|c| !is_ascii_alphanumeric(c)).unwrap_or(true);
        let after_boundary = after.map(|c| !is_ascii_alphanumeric(c)).unwrap_or(true);
        if before_boundary && after_boundary {
            return true;
        }
        search_index = index + 1;
        if search_index >= text.len() {
            break;
        }
    }
    false
}

fn is_ascii_alphanumeric(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn parse_v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    #[test]
    fn broadcast_24_bits() {
        let broadcast =
            compute_directed_broadcast(parse_v4("192.168.1.10"), parse_v4("255.255.255.0"))
                .unwrap();
        assert_eq!(broadcast.to_string(), "192.168.1.255", "/24 directed broadcast");
    }

    #[test]
    fn broadcast_16_bits() {
        let broadcast =
            compute_directed_broadcast(parse_v4("10.20.30.40"), parse_v4("255.255.0.0")).unwrap();
        assert_eq!(broadcast.to_string(), "10.20.255.255", "/16 directed broadcast");
    }

    #[test]
    fn broadcast_22_bits() {
        let broadcast =
            compute_directed_broadcast(parse_v4("172.16.5.10"), parse_v4("255.255.252.0"))
                .unwrap();
        assert_eq!(broadcast.to_string(), "172.16.7.255", "/22 directed broadcast");
    }

    #[test]
    fn broadcast_rejects_non_ipv4() {
        let err = compute_directed_broadcast(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            parse_v4("255.255.255.0"),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "The address must be an IPv4 address. (Parameter 'address')");

        let err = compute_directed_broadcast(
            parse_v4("10.0.0.1"),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "The subnet mask must be an IPv4 address. (Parameter 'mask')"
        );
    }
}
