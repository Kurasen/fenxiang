use fenxiang_core::starriver::network_filter::*;
use std::collections::HashSet;
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn is_cellular_or_wwan_adapter(
    iface: NetworkInterfaceType,
    name: &str,
    description: &str,
) -> bool {
    network_filter_is_cellular(iface, Some(name), Some(description))
}

fn network_filter_is_cellular(
    iface: NetworkInterfaceType,
    name: Option<&str>,
    description: Option<&str>,
) -> bool {
    fenxiang_core::starriver::network_filter::is_cellular_or_wwan_adapter(iface, name, description)
}

#[test]
fn is_cellular_or_wwan_adapter_rejects_wwan_interface_types() {
    let wwan_types = [
        NetworkInterfaceType::Wwanpp,
        NetworkInterfaceType::Wwanpp2,
        NetworkInterfaceType::GenericModem,
    ];

    for ty in wwan_types {
        assert!(
            is_cellular_or_wwan_adapter(ty, "Ethernet", "Ethernet"),
            "{} must be detected as cellular",
            ty.0
        );
        assert!(
            !is_eligible_physical_lan_address(
                ty,
                Some("Ethernet"),
                Some("Ethernet"),
                ip("10.12.34.56"),
                ip("255.255.255.0"),
                None,
                None
            ),
            "{} must be rejected with 10.12.34.56",
            ty.0
        );
        assert!(
            !is_eligible_physical_lan_address(
                ty,
                Some("Ethernet"),
                Some("Ethernet"),
                ip("192.168.1.10"),
                ip("255.255.255.0"),
                None,
                None
            ),
            "{} must be rejected with 192.168.1.10",
            ty.0
        );
    }
}

#[test]
fn is_cellular_or_wwan_name_rejects_cellular_descriptions() {
    let descriptions = [
        "Fibocom L850-GL",
        "Quectel EM05",
        "Generic Mobile Broadband Adapter",
        "HUAWEI Mobile Broadband Module",
        "HUAWEI Mobile Connect - Network Card",
        "手机网络",
        "LTE",
        "移动宽带",
        "蜂窝",
        "Intel(R) XMM 7360",
    ];

    for description in descriptions {
        assert!(
            is_cellular_or_wwan_name(Some(description)),
            "{} must be detected as a cellular name",
            description
        );
    }
}

#[test]
fn is_cellular_or_wwan_adapter_rejects_cellular_descriptions_disguised_as_ethernet() {
    let descriptions = [
        "Fibocom L850-GL",
        "Quectel EM05",
        "Generic Mobile Broadband Adapter",
        "HUAWEI Mobile Broadband Module",
        "HUAWEI Mobile Connect - Network Card",
        "手机网络",
        "LTE",
        "移动宽带",
        "蜂窝",
        "Intel(R) XMM 7360",
    ];

    for description in descriptions {
        assert!(
            !is_eligible_physical_lan_address(
                NetworkInterfaceType::Ethernet,
                Some("Ethernet"),
                Some(description),
                ip("192.168.1.10"),
                ip("255.255.255.0"),
                None,
                None
            ),
            "{} must be rejected even when the interface type is Ethernet",
            description
        );
    }
}

#[test]
fn is_eligible_physical_lan_address_admits_physical_lan_and_usb_tether() {
    assert!(
        is_eligible_physical_lan_address(
            NetworkInterfaceType::Wireless80211,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "Wi-Fi 6E AX210 over 192.168.1.0/24 must be admitted"
    );

    assert!(
        is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Realtek PCIe GbE Family Controller"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "Realtek PCIe GbE over 192.168.1.0/24 must be admitted"
    );

    assert!(
        is_eligible_physical_lan_address(
            NetworkInterfaceType::Wireless80211,
            Some("Intel(R) Wi-Fi 6E AX210 5GHz"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "Wi-Fi 6E AX210 5GHz over 192.168.1.0/24 must be admitted"
    );

    let usb_tether_names = [
        "Remote NDIS based Internet Sharing Device",
        "USB NCM",
        "HUAWEI Mobile USB Tether",
    ];

    for name in usb_tether_names {
        assert!(
            is_eligible_physical_lan_address(
                NetworkInterfaceType::Unknown,
                Some(name),
                None,
                ip("192.168.1.10"),
                ip("255.255.255.0"),
                None,
                None
            ),
            "{} must be admitted as phone USB tethering",
            name
        );
    }
}

#[test]
fn is_usable_lan_mask_rejects_non_usable_masks() {
    assert!(
        !is_usable_lan_mask(ip("255.255.255.254")),
        "/31 mask must be rejected"
    );
    assert!(
        !is_usable_lan_mask(ip("255.255.255.255")),
        "/32 mask must be rejected"
    );
    assert!(
        !is_usable_lan_mask(ip("0.0.0.0")),
        "all-zero mask must be rejected"
    );
    assert!(
        !is_usable_lan_mask(ip("255.0.255.0")),
        "non-contiguous mask must be rejected"
    );
    assert!(
        is_usable_lan_mask(ip("255.255.255.0")),
        "/24 mask must be usable"
    );
}

#[test]
fn is_eligible_physical_lan_address_rejects_bad_lan_addresses() {
    assert!(
        !is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("100.64.10.2"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "CGNAT must be rejected"
    );

    assert!(
        !is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("192.168.137.1"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "SoftAP must be rejected"
    );

    assert!(
        !is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("169.254.1.2"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "APIPA must be rejected"
    );

    assert!(
        !is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("198.18.0.1"),
            ip("255.255.255.0"),
            None,
            None
        ),
        "FakeIP must be rejected"
    );
}

#[test]
fn is_vpn_or_virtual_name_classifies_names() {
    assert!(
        is_vpn_or_virtual_name(Some("Clash")),
        "VPN name must be virtual"
    );
    assert!(
        is_vpn_or_virtual_name(Some("Wintun")),
        "tunnel name must be virtual"
    );
    assert!(
        is_vpn_or_virtual_name(Some("Tailscale")),
        "Tailscale name must be virtual"
    );
    assert!(
        is_vpn_or_virtual_name(Some("Wi-Fi Direct")),
        "Wi-Fi Direct must be virtual"
    );
    assert!(
        is_vpn_or_virtual_name(Some("HUAWEI Mobile Broadband Module")),
        "cellular name must be virtual"
    );
    assert!(
        !is_vpn_or_virtual_name(Some("Remote NDIS based Internet Sharing Device")),
        "USB tether must not be virtual"
    );
    assert!(
        !is_vpn_or_virtual_name(Some("HUAWEI Mobile USB Tether")),
        "USB tether must not be virtual"
    );
    assert!(
        !is_vpn_or_virtual_name(Some("Intel(R) Wi-Fi 6E AX210")),
        "physical LAN name must not be virtual"
    );
}

#[test]
fn is_eligible_physical_lan_address_excluded_adapter_ids_rejects_disguised_wwan() {
    let wwan_id: Guid = [1u8; 16];
    let excluded: HashSet<Guid> = [wwan_id].into_iter().collect();

    assert!(
        !is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            Some(wwan_id),
            Some(&excluded)
        ),
        "a disguised WWAN adapter in the exclusion set must be rejected"
    );

    assert!(
        is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            Some(wwan_id),
            None
        ),
        "the same adapter must be admitted when no exclusion set is supplied"
    );

    let other: HashSet<Guid> = [[2u8; 16]].into_iter().collect();
    assert!(
        is_eligible_physical_lan_address(
            NetworkInterfaceType::Ethernet,
            Some("Intel(R) Wi-Fi 6E AX210"),
            None,
            ip("192.168.1.10"),
            ip("255.255.255.0"),
            Some(wwan_id),
            Some(&other)
        ),
        "the same adapter must be admitted when its id is not excluded"
    );
}
