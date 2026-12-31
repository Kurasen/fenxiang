//! Port of `Fenxiang.Tests/Tests/WinRtBleAdvertiserTests.cs` (all 8 cases)
//! against the Rust `BleAdvertisementBuilder` / `parse_ad_sections` and
//! `WinRtBleAdvertiser::extract_payloads` port.

use fenxiang_core::protocol::ble_adv::*;
use fenxiang_radio::ble_advertiser::{extract_payloads, WinRtBleAdvertiser};
use fenxiang_radio::RadioFailureReason;

fn summary() -> Vec<u8> {
    vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
}

fn public_key() -> Vec<u8> {
    (0u8..32).collect()
}

#[test]
fn win_rt_parse_ad_sections_extracts_manufacturer_payload() {
    let raw = build_passive_adv_raw_section(&summary()).unwrap();
    let (company_id, payload, service) = parse_ad_sections([Some(raw.as_slice())]);
    assert_eq!(company_id, 0x027D, "company id is the little-endian 0x027D");
    assert_eq!(
        payload,
        build_passive_adv_frame(&summary()).unwrap(),
        "manufacturer payload is the inner 0x0E frame without the company id"
    );
    assert_eq!(service.len(), 0, "manufacturer-only section yields no service data");
}

#[test]
fn win_rt_parse_ad_sections_extracts_every_service_data16_payload() {
    let name = build_name_raw_section("ShareLab").unwrap();
    let secure = build_secure_raw_section(&public_key()).unwrap();
    let (company_id, payload, service) =
        parse_ad_sections([Some(name.as_slice()), Some(secure.as_slice())]);
    assert_eq!(company_id, 0, "no company id without manufacturer data");
    assert_eq!(payload.len(), 0, "no manufacturer payload without manufacturer data");
    assert_eq!(service.len(), 2, "both 0x16 sections are collected");
    assert_eq!(service[0], name[2..], "name payload keeps the FE35 UUID");
    assert_eq!(service[1], secure[2..], "fingerprint payload keeps the FE35 UUID");
    assert_eq!(service[0][0], 0x35, "FE35 UUID low byte");
    assert_eq!(service[0][1], 0xFE, "FE35 UUID high byte");
}

#[test]
fn win_rt_parse_ad_sections_full_config_produces_primary_and_auxiliary_payloads() {
    let config = build_config(&summary(), "ShareLab", &public_key(), true).unwrap();
    let mut sections: Vec<Option<&[u8]>> = Vec::new();
    for instance in &config.instances {
        sections.push(Some(instance.advertising.as_slice()));
        sections.push(Some(instance.scan_response.as_slice()));
    }
    let (company_id, payload, service) = parse_ad_sections(sections);
    assert_eq!(company_id, 0x027D, "full config keeps the 0x027D primary");
    assert_eq!(
        payload,
        build_active_wake_adv_frame(&summary()).unwrap(),
        "full config primary is the active-wake 0x0E frame"
    );
    assert_eq!(service.len(), 2, "full config carries two auxiliary FE35 payloads");

    // Also exercise the public WinRtBleAdvertiser::extract_payloads wrapper.
    let (cid, man, svc) = extract_payloads(&config).unwrap();
    assert_eq!((cid, man, svc.len()), (0x027D, payload, 2));
}

#[test]
fn win_rt_parse_ad_sections_concatenated_sections_and_zero_padding() {
    let manufacturer = build_passive_adv_raw_section(&summary()).unwrap();
    let name = build_name_raw_section("ShareLab").unwrap();
    let mut combined = manufacturer;
    combined.extend_from_slice(&name);
    combined.extend_from_slice(&[0x00, 0x00, 0x00]);

    let (company_id, _payload, service) = parse_ad_sections([Some(combined.as_slice())]);
    assert_eq!(company_id, 0x027D, "company id from concatenated records");
    assert_eq!(service.len(), 1, "one service-data record after the manufacturer record");
}

#[test]
fn win_rt_parse_ad_sections_short_or_malformed_records_are_ignored() {
    let short_manufacturer = [0x02u8, 0xFF, 0x7D];
    let short_service = [0x01u8, 0x16];
    let truncated = [0x09u8, 0x16, 0x35, 0xFE];
    let terminator = [0x00u8, 0xFF, 0x00];

    let (company_id, payload, service) = parse_ad_sections([
        Some(short_manufacturer.as_slice()),
        Some(short_service.as_slice()),
        Some(truncated.as_slice()),
        None,
        Some(terminator.as_slice()),
    ]);
    assert_eq!(company_id, 0, "short manufacturer data is ignored");
    assert_eq!(payload.len(), 0, "short manufacturer data has no payload");
    assert_eq!(service.len(), 0, "short or truncated service data is ignored");
}

#[test]
fn win_rt_parse_ad_sections_first_manufacturer_record_wins() {
    let first = [0x05u8, 0xFF, 0x7D, 0x02, 0xAA, 0xBB];
    let second = [0x05u8, 0xFF, 0x34, 0x12, 0xCC, 0xDD];
    let (company_id, payload, _service) =
        parse_ad_sections([Some(first.as_slice()), Some(second.as_slice())]);
    assert_eq!(company_id, 0x027D, "first manufacturer company id wins");
    assert_eq!(payload, vec![0xAA, 0xBB], "first manufacturer payload wins");
}

#[test]
fn win_rt_parse_ad_sections_empty_input_returns_no_payloads() {
    let empty: Vec<Option<&[u8]>> = Vec::new();
    let (company_id, payload, service) = parse_ad_sections(empty);
    assert_eq!(company_id, 0, "no company id");
    assert_eq!(payload.len(), 0, "no manufacturer payload");
    assert_eq!(service.len(), 0, "no service-data payloads");
}

#[test]
fn win_rt_parse_ad_sections_null_input_throws() {
    // Rust has no null iterator; the direct equivalent is passing an empty
    // instance list to ExtractPayloads, which C# rejects with ArgumentException.
    let config = BleAdvertisementConfig {
        instances: Vec::new(),
        summary6: summary(),
        device_name: "ShareLab".to_string(),
        active_wake: false,
        public_key_sha256_hex: String::new(),
    };
    let err = extract_payloads(&config).unwrap_err();
    assert_eq!(err.reason(), RadioFailureReason::InvalidConfiguration);
    assert!(err.message().contains("At least one advertising instance"));

    let advertiser = WinRtBleAdvertiser::new();
    assert_eq!(advertiser.backend_name(), "winrt_ble");
    assert!(!advertiser.is_running());
}
