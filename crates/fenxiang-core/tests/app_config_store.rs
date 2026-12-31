mod common;

use common::TempDir;
use fenxiang_core::config::{AppConfig, AppConfigStore};
use std::fs;
use std::path::Path;

#[test]
fn app_config_defaults_are_safe() {
    let config = AppConfig::default();
    let expected_save = Path::new(&std::env::var("USERPROFILE").unwrap_or_default())
        .join("Downloads")
        .join("Fenxiang")
        .to_string_lossy()
        .into_owned();
    assert_eq!(expected_save, config.save_directory);
    assert!(!config.device_name.trim().is_empty());
    assert!(config.device_name.as_bytes().len() <= fenxiang_core::config::MAX_DEVICE_NAME_UTF8_BYTES);
    assert!(!config.auto_start);
    assert_eq!(None, config.auth3_key_path);
    assert_eq!(fenxiang_core::config::OPEN_PEER_POLICY, config.peer_policy);
    assert!(config.auto_accept_inbound);
}

#[test]
fn app_config_sanitize_device_name_removes_control_and_limits_bytes() {
    let raw = format!("  He\tllo\r\n  Wor{}  ", "x".repeat(100));
    let sanitized = AppConfig::sanitize_device_name(&raw, 24);
    assert!(!sanitized.is_empty());
    assert!(sanitized.as_bytes().len() <= 24);
    assert!(!sanitized.contains('\t'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));

    let cjk = AppConfig::sanitize_device_name(&"汉".repeat(50), 10);
    assert!(cjk.as_bytes().len() <= 10);
    assert_eq!(cjk, String::from_utf8(cjk.as_bytes().to_vec()).unwrap());

    assert_eq!("Fenxiang", AppConfig::sanitize_device_name("   ", 24));
    assert_eq!("Fenxiang", AppConfig::sanitize_device_name("", 24));
}

#[test]
fn app_config_store_missing_file_returns_defaults() {
    let temp = TempDir::new();
    let store = AppConfigStore::new(Some(&temp.path()));
    let config = store.load();
    assert_eq!(AppConfig::default_save_directory(), config.save_directory);
    assert!(!config.auto_start);
    assert_eq!(None, config.auth3_key_path);
}

#[test]
fn app_config_store_round_trip_preserves_values() {
    let temp = TempDir::new();
    let store = AppConfigStore::new(Some(&temp.path()));
    let mut original = AppConfig {
        save_directory: temp.combine(&["Saved"]),
        device_name: "TestDevice".to_string(),
        auto_start: true,
        auth3_key_path: Some(Path::new("example").join("share.key").to_string_lossy().into_owned()),
        peer_policy: "pinned".to_string(),
        auto_accept_inbound: false,
        ..Default::default()
    };
    store.save(&mut original).unwrap();
    assert!(Path::new(&store.config_path).exists());

    let reloaded = AppConfigStore::new(Some(&temp.path())).load();
    assert_eq!(original.save_directory, reloaded.save_directory);
    assert_eq!(original.device_name, reloaded.device_name);
    assert!(reloaded.auto_start);
    assert_eq!(original.auth3_key_path, reloaded.auth3_key_path);
    assert_eq!(original.peer_policy, reloaded.peer_policy);
    assert!(!reloaded.auto_accept_inbound);
}

#[test]
fn app_config_store_corrupt_json_falls_back_to_defaults() {
    let temp = TempDir::new();
    let store = AppConfigStore::new(Some(&temp.path()));
    fs::create_dir_all(temp.path()).unwrap();
    fs::write(&store.config_path, "{ this is not valid json ]").unwrap();
    let config = store.load();
    assert_eq!(AppConfig::default_save_directory(), config.save_directory);
    assert!(!config.auto_start);
    assert!(config.auto_accept_inbound);
}

#[test]
fn app_config_store_save_is_atomic_no_temp_left_behind() {
    let temp = TempDir::new();
    let store = AppConfigStore::new(Some(&temp.path()));
    let mut config = AppConfig {
        device_name: "Atomic".to_string(),
        ..Default::default()
    };
    store.save(&mut config).unwrap();
    let leftovers: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert_eq!(0, leftovers.len());
    assert!(Path::new(&store.config_path).exists());
}

#[test]
fn app_config_store_default_app_data_dir_under_local_appdata() {
    let dir = AppConfigStore::default_app_data_dir();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    assert!(dir.to_lowercase().starts_with(&local.to_lowercase()));
    assert!(dir.ends_with("Fenxiang"));
}
