// Native HarmonyOS 5/6/7 & iPad StarRiver (5684) Physical Network Filter
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

//! Port of `Fenxiang.Core/StarRiver/NetworkFilter.cs`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// .NET `System.Net.NetworkInformation.NetworkInterfaceType` numeric values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkInterfaceType(pub u32);

impl NetworkInterfaceType {
    pub const UNKNOWN: Self = Self(1);
    pub const ETHERNET: Self = Self(6);
    pub const PPP: Self = Self(23);
    pub const LOOPBACK: Self = Self(24);
    pub const GENERIC_MODEM: Self = Self(48);
    pub const FAST_ETHERNET_T: Self = Self(62);
    pub const FAST_ETHERNET_FX: Self = Self(69);
    pub const WIRELESS80211: Self = Self(71);
    pub const GIGABIT_ETHERNET: Self = Self(117);
    pub const TUNNEL: Self = Self(131);
    pub const WWANPP: Self = Self(243);
    pub const WWANPP2: Self = Self(244);

    // C#-style aliases so ports/tests can use the enum names verbatim.
    #[allow(non_upper_case_globals)]
    pub const Unknown: Self = Self::UNKNOWN;
    #[allow(non_upper_case_globals)]
    pub const Ethernet: Self = Self::ETHERNET;
    #[allow(non_upper_case_globals)]
    pub const Ppp: Self = Self::PPP;
    #[allow(non_upper_case_globals)]
    pub const Loopback: Self = Self::LOOPBACK;
    #[allow(non_upper_case_globals)]
    pub const GenericModem: Self = Self::GENERIC_MODEM;
    #[allow(non_upper_case_globals)]
    pub const FastEthernetT: Self = Self::FAST_ETHERNET_T;
    #[allow(non_upper_case_globals)]
    pub const FastEthernetFx: Self = Self::FAST_ETHERNET_FX;
    #[allow(non_upper_case_globals)]
    pub const Wireless80211: Self = Self::WIRELESS80211;
    #[allow(non_upper_case_globals)]
    pub const GigabitEthernet: Self = Self::GIGABIT_ETHERNET;
    #[allow(non_upper_case_globals)]
    pub const Tunnel: Self = Self::TUNNEL;
    #[allow(non_upper_case_globals)]
    pub const Wwanpp: Self = Self::WWANPP;
    #[allow(non_upper_case_globals)]
    pub const Wwanpp2: Self = Self::WWANPP2;
}

/// 16-byte GUID (parsed from the adapter's `{...}` identifier).
pub type Guid = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalSubnet {
    pub adapter_name: String,
    pub description: String,
    pub interface_type: NetworkInterfaceType,
    pub local_ip: IpAddr,
    pub subnet_mask: IpAddr,
    pub broadcast_ip: IpAddr,
}

const BLOCKED_KEYWORDS: &[&str] = &[
    "sing-tun",
    "singbox",
    "sing_tun",
    "wintun",
    "clash",
    "mihomo",
    "metacubex",
    "nekobox",
    "nekoray",
    "v2ray",
    "shadowsocks",
    "xray",
    "tun2socks",
    "easytier",
    "tailscale",
    "zerotier",
    "wireguard",
    "nordlynx",
    "surfshark",
    "expressvpn",
    "protonvpn",
    "mullvad",
    "warp",
    "cloudflare",
    "atrust",
    "sangfor",
    "easyconnect",
    "anyconnect",
    "fortinet",
    "fortissl",
    "globalprotect",
    "pulse secure",
    "ivanti",
    "array ssl",
    "softether",
    "openvpn",
    "tap-windows",
    "tap0901",
    "vpn",
    "vmware",
    "vmnet",
    "virtualbox",
    "vbox",
    "hyper-v",
    "vethernet",
    "wsl",
    "radmin",
    "hamachi",
    "npcap",
    "loopback",
    "teredo",
    "isatap",
    "6to4",
    "bluetooth device (personal area network)",
    "wan miniport",
    "kernel debug",
    "meta tunnel",
    "flclash",
    "verge",
];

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

const SUBNET_CACHE_TTL_MS: u64 = 5_000;

struct SubnetCache {
    cached_subnets: Option<Vec<PhysicalSubnet>>,
    cached_at: Option<Instant>,
}

fn cache() -> &'static Mutex<SubnetCache> {
    static CACHE: OnceLock<Mutex<SubnetCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(SubnetCache {
            cached_subnets: None,
            cached_at: None,
        })
    })
}

type ExcludedProvider = Arc<dyn Fn() -> HashSet<Guid> + Send + Sync>;

fn excluded_provider() -> &'static Mutex<Option<ExcludedProvider>> {
    static PROVIDER: OnceLock<Mutex<Option<ExcludedProvider>>> = OnceLock::new();
    PROVIDER.get_or_init(|| Mutex::new(None))
}

pub fn set_excluded_adapter_ids_provider(provider: Option<ExcludedProvider>) {
    *excluded_provider().lock().unwrap() = provider;
    invalidate_cache();
}

pub fn invalidate_cache() {
    let mut c = cache().lock().unwrap();
    c.cached_subnets = None;
    c.cached_at = None;
}

/// C# `string.Contains(needle, StringComparison.OrdinalIgnoreCase)`.
fn contains_ignore_case(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let needle_chars: Vec<char> = needle.chars().collect();
    let text_chars: Vec<char> = text.chars().collect();
    if needle_chars.len() > text_chars.len() {
        return false;
    }
    for start in 0..=(text_chars.len() - needle_chars.len()) {
        let mut matched = true;
        for (i, nc) in needle_chars.iter().enumerate() {
            let tc = text_chars[start + i];
            if !chars_eq_ignore_case(tc, *nc) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn chars_eq_ignore_case(a: char, b: char) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    a.to_lowercase().eq(b.to_lowercase())
}

pub fn is_cellular_or_wwan_name(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    if name.trim().is_empty() {
        return false;
    }
    for kw in CELLULAR_KEYWORDS {
        if contains_ignore_case(name, kw) {
            return true;
        }
    }
    for token in CELLULAR_WHOLE_TOKEN_KEYWORDS {
        if contains_ascii_token(name, token) {
            return true;
        }
    }
    false
}

fn contains_ascii_token(text: &str, token: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    for (ci, &(byte_idx, _)) in chars.iter().enumerate() {
        let mut matched = true;
        let mut token_iter = token.chars();
        let mut consumed_bytes = 0usize;
        for nc in token_iter.by_ref() {
            if ci + consumed_bytes >= chars.len() {
                matched = false;
                break;
            }
            let tc = chars[ci + consumed_bytes].1;
            if !chars_eq_ignore_case(tc, nc) {
                matched = false;
                break;
            }
            consumed_bytes += 1;
        }
        if !matched {
            continue;
        }
        let after_idx = ci + consumed_bytes;
        let before_boundary = if ci == 0 {
            true
        } else {
            !is_ascii_alpha_numeric(chars[ci - 1].1)
        };
        let after_boundary = if after_idx >= chars.len() {
            true
        } else {
            !is_ascii_alpha_numeric(chars[after_idx].1)
        };
        if before_boundary && after_boundary {
            let _ = byte_idx;
            return true;
        }
    }
    false
}

fn is_ascii_alpha_numeric(c: char) -> bool {
    matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9')
}

pub fn is_cellular_or_wwan_adapter(
    interface_type: NetworkInterfaceType,
    name: Option<&str>,
    description: Option<&str>,
) -> bool {
    if interface_type == NetworkInterfaceType::WWANPP
        || interface_type == NetworkInterfaceType::WWANPP2
        || interface_type == NetworkInterfaceType::GENERIC_MODEM
    {
        return true;
    }
    is_cellular_or_wwan_name(name) || is_cellular_or_wwan_name(description)
}

pub fn is_usb_tether_name(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    if name.trim().is_empty() {
        return false;
    }
    contains_ignore_case(name, "Remote NDIS")
        || contains_ignore_case(name, "USB NCM")
        || contains_ignore_case(name, "RNDIS")
        || contains_ignore_case(name, "HUAWEI Mobile")
}

pub fn is_vpn_or_virtual_name(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    if name.trim().is_empty() {
        return false;
    }
    if is_cellular_or_wwan_name(Some(name)) {
        return true;
    }
    if is_usb_tether_name(Some(name)) {
        return false;
    }
    if contains_ignore_case(name, "Wi-Fi Direct") {
        return true;
    }
    for kw in BLOCKED_KEYWORDS {
        if contains_ignore_case(name, kw) {
            return true;
        }
    }
    false
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    let b = ip_bytes(ip);
    if b.len() != 4 {
        return false;
    }
    b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

pub fn is_cgnat(ip: IpAddr) -> bool {
    let b = ip_bytes(ip);
    if b.len() != 4 {
        return false;
    }
    b[0] == 100 && (64..=127).contains(&b[1])
}

pub fn is_usable_lan_ipv4(ip: IpAddr) -> bool {
    let IpAddr::V4(_) = ip else { return false };
    let b = ip_bytes(ip);
    if b[0] == 0 || b[0] == 127 {
        return false;
    }
    if b[0] == 169 && b[1] == 254 {
        return false;
    }
    if b[0] == 192 && b[1] == 168 && b[2] == 137 {
        return false;
    }
    if is_fake_ip(ip) {
        return false;
    }
    true
}

pub fn is_usable_lan_mask(mask: IpAddr) -> bool {
    let IpAddr::V4(_) = mask else { return false };
    let b = ip_bytes(mask);
    if b.len() != 4 {
        return false;
    }
    let raw = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    if raw == 0 {
        return false;
    }
    let inv = !raw;
    inv != 0 && (inv & inv.wrapping_add(1)) == 0 && inv >= 3
}

pub fn is_eligible_physical_lan_address(
    interface_type: NetworkInterfaceType,
    name: Option<&str>,
    description: Option<&str>,
    ip: IpAddr,
    mask: IpAddr,
    adapter_id: Option<Guid>,
    excluded_adapter_ids: Option<&HashSet<Guid>>,
) -> bool {
    if let (Some(id), Some(excluded)) = (adapter_id, excluded_adapter_ids) {
        if excluded.contains(&id) {
            return false;
        }
    }

    if is_cellular_or_wwan_adapter(interface_type, name, description) {
        return false;
    }

    if interface_type == NetworkInterfaceType::LOOPBACK
        || interface_type == NetworkInterfaceType::TUNNEL
        || interface_type == NetworkInterfaceType::PPP
    {
        return false;
    }

    if is_vpn_or_virtual_name(name) || is_vpn_or_virtual_name(description) {
        return false;
    }

    let is_lan_type = interface_type == NetworkInterfaceType::WIRELESS80211
        || interface_type == NetworkInterfaceType::ETHERNET
        || interface_type == NetworkInterfaceType::GIGABIT_ETHERNET
        || interface_type == NetworkInterfaceType::FAST_ETHERNET_T
        || interface_type == NetworkInterfaceType::FAST_ETHERNET_FX;
    let is_usb_tether = is_usb_tether_name(name) || is_usb_tether_name(description);
    if !is_lan_type && !is_usb_tether {
        return false;
    }

    if !is_usable_lan_ipv4(ip) || is_cgnat(ip) || !is_usable_lan_mask(mask) {
        return false;
    }

    true
}

pub fn compute_broadcast(ip: IpAddr, mask: IpAddr) -> IpAddr {
    let ib = ip_bytes(ip);
    let mb = ip_bytes(mask);
    let mut bb = [0u8; 4];
    for i in 0..4 {
        bb[i] = ib[i] | !mb[i];
    }
    IpAddr::V4(Ipv4Addr::from(bb))
}

pub fn is_same_subnet(a: IpAddr, b: IpAddr, mask: IpAddr) -> bool {
    let ab = ip_bytes(a);
    let bb = ip_bytes(b);
    let mb = ip_bytes(mask);
    if ab.len() != 4 || bb.len() != 4 || mb.len() != 4 {
        return false;
    }
    for i in 0..4 {
        if (ab[i] & mb[i]) != (bb[i] & mb[i]) {
            return false;
        }
    }
    true
}

pub fn get_active_physical_subnets(max_subnets: usize) -> Vec<PhysicalSubnet> {
    let max_subnets = max_subnets as i64;
    {
        let c = cache().lock().unwrap();
        if let (Some(cached), Some(at)) = (&c.cached_subnets, c.cached_at) {
            if at.elapsed() < Duration::from_millis(SUBNET_CACHE_TTL_MS) {
                if cached.len() as i64 <= max_subnets {
                    return cached.clone();
                }
                let take = max_subnets.max(0) as usize;
                return cached.iter().take(take).cloned().collect();
            }
        }
    }

    let internal_max = std::cmp::max(16, max_subnets) as usize;
    let mut result: Vec<PhysicalSubnet> = Vec::new();
    let mut seen_networks: HashSet<u32> = HashSet::new();

    let excluded_adapter_ids = {
        let provider = excluded_provider().lock().unwrap().clone();
        provider.and_then(|p| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p())).ok()
        })
    };

    let nics = enumerate_network_interfaces();
    'outer: for nic in nics {
        if nic.interface_type == NetworkInterfaceType::UNKNOWN {
            // Not filtered here; the eligibility gate decides.
        }
        for ua in nic.unicast_addresses {
            let ip = ua.address;
            let mask = ua.ipv4_mask;
            let adapter_id = parse_guid(&nic.id);
            if !is_eligible_physical_lan_address(
                nic.interface_type,
                Some(&nic.name),
                Some(&nic.description),
                ip,
                mask,
                adapter_id,
                excluded_adapter_ids.as_ref(),
            ) {
                continue;
            }
            let ib = ip_bytes(ip);
            let mb = ip_bytes(mask);
            let net_id = ((ib[0] & mb[0]) as u32) << 24
                | ((ib[1] & mb[1]) as u32) << 16
                | ((ib[2] & mb[2]) as u32) << 8
                | ((ib[3] & mb[3]) as u32);
            if !seen_networks.insert(net_id) {
                continue;
            }
            let bcast = compute_broadcast(ip, mask);
            result.push(PhysicalSubnet {
                adapter_name: nic.name.clone(),
                description: nic.description.clone(),
                interface_type: nic.interface_type,
                local_ip: ip,
                subnet_mask: mask,
                broadcast_ip: bcast,
            });
            if result.len() >= internal_max {
                break 'outer;
            }
        }
    }

    if internal_max == 16 || result.len() < internal_max {
        let mut c = cache().lock().unwrap();
        c.cached_subnets = Some(result.clone());
        c.cached_at = Some(Instant::now());
    }

    if result.len() as i64 <= max_subnets {
        result
    } else {
        let take = max_subnets.max(0) as usize;
        result.into_iter().take(take).collect()
    }
}

pub fn is_from_local_subnet(remote: IpAddr, subnets: &[PhysicalSubnet]) -> bool {
    if remote.is_loopback() {
        return true;
    }
    for s in subnets {
        if remote == s.local_ip {
            return false;
        }
    }
    for s in subnets {
        if is_same_subnet(remote, s.local_ip, s.subnet_mask) {
            return true;
        }
    }
    false
}

fn parse_guid(text: &str) -> Option<Guid> {
    let hex: Vec<u8> = text
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_digit(16).unwrap() as u8)
        .collect();
    if hex.len() < 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex[i * 2] << 4) | hex[i * 2 + 1];
    }
    Some(out)
}

struct RawNic {
    id: String,
    name: String,
    description: String,
    interface_type: NetworkInterfaceType,
    unicast_addresses: Vec<RawUnicast>,
}

struct RawUnicast {
    address: IpAddr,
    ipv4_mask: IpAddr,
}

#[cfg(windows)]
fn enumerate_network_interfaces() -> Vec<RawNic> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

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

    let flags = GAA_FLAG_INCLUDE_PREFIX
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut result = Vec::new();
    let mut size: u32 = 15 * 1024;
    let mut buffer: Option<AdapterAddressesBuffer> = None;
    for _ in 0..4 {
        let mut candidate = AdapterAddressesBuffer::new(size as usize);
        let status = unsafe {
            GetAdaptersAddresses(0, flags, None, Some(candidate.as_mut_ptr()), &mut size)
        };
        if status == ERROR_SUCCESS.0 {
            buffer = Some(candidate);
            break;
        }
        if status == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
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

            let name = adapter.FriendlyName.to_string().unwrap_or_default();
            let description = adapter.Description.to_string().unwrap_or_default();
            let id = adapter.AdapterName.to_string().unwrap_or_default();
            let if_type = NetworkInterfaceType(adapter.IfType);

            let mut unicasts = Vec::new();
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
                let address =
                    Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4);
                let Some(mask) = prefix_to_mask(unicast.OnLinkPrefixLength) else {
                    continue;
                };
                unicasts.push(RawUnicast {
                    address: IpAddr::V4(address),
                    ipv4_mask: IpAddr::V4(mask),
                });
            }

            result.push(RawNic {
                id,
                name,
                description,
                interface_type: if_type,
                unicast_addresses: unicasts,
            });
        }
    }
    result
}

#[cfg(not(windows))]
fn enumerate_network_interfaces() -> Vec<RawNic> {
    Vec::new()
}
