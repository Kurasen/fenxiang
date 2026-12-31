mod common;

use common::{decode_hex, hex, TempDir};
use fenxiang_core::auth::{AuthError, AuthKeyBundle, AuthKeyLoader};
use std::fs;
use std::path::Path;

const AUTH3_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
const SEED1_HEX: &str = "1112131415161718191a1b1c1d1e1f20";
const SEED2_HEX: &str = "2122232425262728292a2b2c2d2e2f30";
const BASE_KEY_HEX: &str = "3132333435363738393a3b3c3d3e3f40";
const SENDER8_HEX: &str = "0011223344556677";
const MAC_HEX: &str = "aabbccddeeff";

const GOLDEN_KEY_HEX: &str = "4d2bbaf459ecbeb69f83386d3a263aa4";
const GOLDEN_IV_HEX: &str = "c72134cfa7800701f0dc4cc8e2935700";
const GOLDEN_KEY8_HEX: &str = "d3449d3ae6b4bcbd11171e82c54b8097";
const GOLDEN_IV8_HEX: &str = "d8566d109bcff1b4276f59bf2db4df8c";
const GOLDEN_SUMMARY_HEX: &str = "1e8abe676d04";

fn auth3() -> Vec<u8> {
    decode_hex(AUTH3_HEX)
}
fn seed1() -> Vec<u8> {
    decode_hex(SEED1_HEX)
}
fn seed2() -> Vec<u8> {
    decode_hex(SEED2_HEX)
}
fn base_key() -> Vec<u8> {
    decode_hex(BASE_KEY_HEX)
}
fn keys() -> AuthKeyBundle {
    AuthKeyBundle::new(auth3(), seed1(), seed2(), base_key()).unwrap()
}

fn build_ini(excluded: &[&str]) -> String {
    let mut builder = String::from("[Nearby]\r\n");
    if !excluded.contains(&"Auth3") {
        let ascii_hex = hex(&auth3()).to_lowercase();
        let container = hex(ascii_hex.as_bytes()).to_lowercase();
        builder.push_str("Auth3=");
        builder.push_str(&container);
        builder.push_str("\r\n");
    }
    for (name, value) in [
        ("Seed1", seed1()),
        ("Seed2", seed2()),
        ("BaseKey", base_key()),
    ] {
        if !excluded.contains(&name) {
            builder.push_str(name);
            builder.push('=');
            builder.push_str(&hex(&value).to_uppercase());
            builder.push_str("\r\n");
        }
    }
    builder
}

fn write_temp_key(temp: &TempDir, content: &str, file_name: &str) -> String {
    let path = temp.combine(&[file_name]);
    fs::write(&path, content.as_bytes()).unwrap();
    path
}

#[test]
fn load_key_bundle_round_trips_synthetic_blocks() {
    let temp = TempDir::new();
    let path = write_temp_key(&temp, &build_ini(&[]), "share.key");
    let bundle = AuthKeyLoader::load_key_bundle(&path).unwrap();
    assert_eq!(auth3(), bundle.auth3);
    assert_eq!(seed1(), bundle.seed1);
    assert_eq!(seed2(), bundle.seed2);
    assert_eq!(base_key(), bundle.base_key);
}

#[test]
fn load_key_bundle_handles_utf8_bom() {
    let temp = TempDir::new();
    let content = format!("\u{FEFF}{}", build_ini(&[]));
    let path = write_temp_key(&temp, &content, "share.key");
    let bundle = AuthKeyLoader::load_key_bundle(&path).unwrap();
    assert_eq!(auth3(), bundle.auth3);
    assert_eq!(base_key(), bundle.base_key);
}

#[test]
fn load_key_bundle_missing_seed1_throws_format_exception() {
    let temp = TempDir::new();
    let path = write_temp_key(&temp, &build_ini(&["Seed1"]), "share.key");
    assert!(matches!(
        AuthKeyLoader::load_key_bundle(&path),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn load_key_bundle_missing_seed2_throws_format_exception() {
    let temp = TempDir::new();
    let path = write_temp_key(&temp, &build_ini(&["Seed2"]), "share.key");
    assert!(matches!(
        AuthKeyLoader::load_key_bundle(&path),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn load_key_bundle_missing_base_key_throws_format_exception() {
    let temp = TempDir::new();
    let path = write_temp_key(&temp, &build_ini(&["BaseKey"]), "share.key");
    assert!(matches!(
        AuthKeyLoader::load_key_bundle(&path),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn load_key_bundle_invalid_auth3_hex_throws_format_exception() {
    let temp = TempDir::new();
    let mut ini = String::from("[Nearby]\r\n");
    ini.push_str("Auth3=zzzz-not-hex\r\n");
    ini.push_str("Seed1=");
    ini.push_str(&hex(&seed1()).to_uppercase());
    ini.push_str("\r\nSeed2=");
    ini.push_str(&hex(&seed2()).to_uppercase());
    ini.push_str("\r\nBaseKey=");
    ini.push_str(&hex(&base_key()).to_uppercase());
    ini.push_str("\r\n");
    let path = write_temp_key(&temp, &ini, "share.key");
    assert!(matches!(
        AuthKeyLoader::load_key_bundle(&path),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn load_key_bundle_missing_section_throws_format_exception() {
    let temp = TempDir::new();
    let path = write_temp_key(&temp, "[Other]\r\nAuth3=00\r\n", "share.key");
    assert!(matches!(
        AuthKeyLoader::load_key_bundle(&path),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn derive_stream_matches_golden_vector_default_base_key() {
    let (key, iv) = AuthKeyLoader::derive_stream_default(&keys()).unwrap();
    assert_eq!(GOLDEN_KEY_HEX, hex(&key).to_lowercase());
    assert_eq!(GOLDEN_IV_HEX, hex(&iv).to_lowercase());
    assert_eq!(16, key.len());
    assert_eq!(16, iv.len());
}

#[test]
fn derive_stream_eight_byte_sender_matches_golden_vector() {
    let sender = decode_hex(SENDER8_HEX);
    let (key, iv) = AuthKeyLoader::derive_stream(&keys(), &sender).unwrap();
    assert_eq!(GOLDEN_KEY8_HEX, hex(&key).to_lowercase());
    assert_eq!(GOLDEN_IV8_HEX, hex(&iv).to_lowercase());
}

#[test]
fn derive_stream_is_deterministic() {
    let (key1, iv1) = AuthKeyLoader::derive_stream_default(&keys()).unwrap();
    let (key2, iv2) = AuthKeyLoader::derive_stream_default(&keys()).unwrap();
    assert_eq!(key1, key2);
    assert_eq!(iv1, iv2);
}

#[test]
fn derive_stream_rejects_bad_sender_length() {
    assert!(matches!(
        AuthKeyLoader::derive_stream(&keys(), &[0u8; 7]),
        Err(AuthError::Argument(_))
    ));
}

#[test]
fn transform_summary_matches_golden_vector() {
    let mac = decode_hex(MAC_HEX);
    let summary = AuthKeyLoader::transform_summary(&mac, &keys()).unwrap();
    assert_eq!(GOLDEN_SUMMARY_HEX, hex(&summary).to_lowercase());
    assert_eq!(6, summary.len());
}

#[test]
fn transform_summary_is_deterministic() {
    let mac = decode_hex(MAC_HEX);
    let first = AuthKeyLoader::transform_summary(&mac, &keys()).unwrap();
    let second = AuthKeyLoader::transform_summary(&mac, &keys()).unwrap();
    assert_eq!(first, second);
}

#[test]
fn transform_summary_rejects_wrong_mac_length() {
    assert!(matches!(
        AuthKeyLoader::transform_summary(&[0u8; 5], &keys()),
        Err(AuthError::Argument(_))
    ));
    assert!(matches!(
        AuthKeyLoader::transform_summary(&[0u8; 7], &keys()),
        Err(AuthError::Argument(_))
    ));
}

#[test]
fn import_key_file_validates_then_copies() {
    let temp = TempDir::new();
    let source = write_temp_key(&temp, &build_ini(&[]), "import-source.key");
    let app_data = temp.combine(&["appdata"]);
    let target = AuthKeyLoader::import_key_file(&source, Some(&app_data)).unwrap();
    assert!(Path::new(&target).exists());
    assert_eq!(
        Path::new(&app_data).join("auth").join("share.key").to_string_lossy(),
        target
    );
    let loaded = AuthKeyLoader::load_key_bundle(&target).unwrap();
    assert_eq!(auth3(), loaded.auth3);
}

#[test]
fn import_key_file_rejects_invalid_and_writes_nothing() {
    let temp = TempDir::new();
    let source = write_temp_key(&temp, "[Nearby]\r\nAuth3=not-valid\r\n", "bad.key");
    let app_data = temp.combine(&["appdata"]);
    assert!(matches!(
        AuthKeyLoader::import_key_file(&source, Some(&app_data)),
        Err(AuthError::Format(_))
    ));
    assert!(!Path::new(&app_data).join("auth").join("share.key").exists());
}
