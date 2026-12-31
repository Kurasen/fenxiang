mod common;

use common::TempDir;
use fenxiang_core::config::{SharedDataError, SharedDataPaths};
use std::env;
use std::fs;
use std::path::Path;

#[test]
fn shared_data_paths_migrate_copies_config_auth_and_keys() {
    let temp = TempDir::new();
    let user = temp.combine(&["user"]);
    let program = temp.combine(&["program"]);
    fs::create_dir_all(Path::new(&user).join("auth")).unwrap();
    fs::create_dir_all(Path::new(&user).join("keys").join("nested")).unwrap();
    fs::write(Path::new(&user).join("config.json"), "user-config").unwrap();
    fs::write(Path::new(&user).join("auth").join("share.key"), "user-key").unwrap();
    fs::write(Path::new(&user).join("keys").join("device-private.pkcs8.der"), "user-private").unwrap();
    fs::write(Path::new(&user).join("keys").join("nested").join("extra.txt"), "user-extra").unwrap();

    let result = SharedDataPaths::migrate_from_user_data_if_needed(&user, &program).unwrap();
    assert_eq!(program, result.program_data_dir);
    assert_eq!(4, result.copied_count());
    assert_eq!(0, result.skipped_count());
    assert_eq!("user-config", fs::read_to_string(Path::new(&program).join("config.json")).unwrap());
    assert_eq!("user-key", fs::read_to_string(Path::new(&program).join("auth").join("share.key")).unwrap());
    assert_eq!(
        "user-private",
        fs::read_to_string(Path::new(&program).join("keys").join("device-private.pkcs8.der")).unwrap()
    );
    assert_eq!(
        "user-extra",
        fs::read_to_string(Path::new(&program).join("keys").join("nested").join("extra.txt")).unwrap()
    );
    assert!(Path::new(&program).join("keys").is_dir());
}

#[test]
fn shared_data_paths_migrate_does_not_overwrite_existing_destination_files() {
    let temp = TempDir::new();
    let user = temp.combine(&["user"]);
    let program = temp.combine(&["program"]);
    fs::create_dir_all(Path::new(&user).join("auth")).unwrap();
    fs::create_dir_all(Path::new(&user).join("keys")).unwrap();
    fs::create_dir_all(Path::new(&program).join("auth")).unwrap();
    fs::create_dir_all(Path::new(&program).join("keys")).unwrap();

    fs::write(Path::new(&user).join("config.json"), "source-config").unwrap();
    fs::write(Path::new(&user).join("auth").join("share.key"), "source-key").unwrap();
    fs::write(Path::new(&user).join("keys").join("device-private.pkcs8.der"), "source-private").unwrap();
    fs::write(Path::new(&user).join("keys").join("new-public.spki.der"), "source-new").unwrap();

    fs::write(Path::new(&program).join("config.json"), "installed-config").unwrap();
    fs::write(Path::new(&program).join("auth").join("share.key"), "installed-key").unwrap();
    fs::write(Path::new(&program).join("keys").join("device-private.pkcs8.der"), "installed-private").unwrap();

    let result = SharedDataPaths::migrate_from_user_data_if_needed(&user, &program).unwrap();
    assert_eq!(1, result.copied_count());
    assert_eq!(3, result.skipped_count());
    assert_eq!("installed-config", fs::read_to_string(Path::new(&program).join("config.json")).unwrap());
    assert_eq!("installed-key", fs::read_to_string(Path::new(&program).join("auth").join("share.key")).unwrap());
    assert_eq!(
        "installed-private",
        fs::read_to_string(Path::new(&program).join("keys").join("device-private.pkcs8.der")).unwrap()
    );
    assert_eq!(
        "source-new",
        fs::read_to_string(Path::new(&program).join("keys").join("new-public.spki.der")).unwrap()
    );
}

#[test]
fn shared_data_paths_migrate_rejects_unsafe_paths() {
    let temp = TempDir::new();
    let user = temp.combine(&["user"]);
    fs::create_dir_all(&user).unwrap();
    let program = temp.combine(&["program"]);

    assert!(matches!(
        SharedDataPaths::migrate_from_user_data_if_needed("relative-user", &program),
        Err(SharedDataError::InvalidArgument(_))
    ));
    assert!(matches!(
        SharedDataPaths::migrate_from_user_data_if_needed(&user, "relative-program"),
        Err(SharedDataError::InvalidArgument(_))
    ));
    let volume_root = Path::new(&temp.path())
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .unwrap();
    let volume_root = format!("{}\\", volume_root);
    assert!(matches!(
        SharedDataPaths::migrate_from_user_data_if_needed(&user, &volume_root),
        Err(SharedDataError::InvalidArgument(_))
    ));
    assert!(matches!(
        SharedDataPaths::migrate_from_user_data_if_needed(&user, &user),
        Err(SharedDataError::InvalidArgument(_))
    ));
    let nested = temp.combine(&["user", "nested"]);
    assert!(matches!(
        SharedDataPaths::migrate_from_user_data_if_needed(&user, &nested),
        Err(SharedDataError::InvalidArgument(_))
    ));
}

#[test]
fn shared_data_paths_migrate_normalizes_traversal_segments() {
    let temp = TempDir::new();
    let user = temp.combine(&["user"]);
    fs::create_dir_all(&user).unwrap();
    fs::write(Path::new(&user).join("config.json"), "normalized").unwrap();
    let program = temp.combine(&["program", "..", "program"]);
    let user_dotted = temp.combine(&["user", ".", ""]);
    let result = SharedDataPaths::migrate_from_user_data_if_needed(&user_dotted, &program).unwrap();
    assert_eq!(temp.combine(&["program"]), result.program_data_dir);
    assert!(Path::new(&temp.combine(&["program"])).join("config.json").exists());
    assert!(!Path::new(&temp.path()).join("config.json").exists());
}

#[test]
fn shared_data_paths_missing_source_creates_empty_shared_layout() {
    let temp = TempDir::new();
    let user = temp.combine(&["missing-user"]);
    let program = temp.combine(&["program"]);
    let result = SharedDataPaths::migrate_from_user_data_if_needed(&user, &program).unwrap();
    assert_eq!(0, result.copied_count());
    assert_eq!(0, result.skipped_count());
    assert!(Path::new(&program).is_dir());
    assert!(Path::new(&program).join("auth").is_dir());
    assert!(Path::new(&program).join("keys").is_dir());
}

#[test]
fn shared_data_paths_ensure_created_exposes_unified_layout() {
    let temp = TempDir::new();
    let root = temp.combine(&["shared"]);
    let created = SharedDataPaths::ensure_created(Some(&root)).unwrap();
    assert_eq!(root, created);
    assert_eq!(Path::new(&created).join("config.json"), Path::new(&SharedDataPaths::config_path(&created).unwrap()));
    assert_eq!(Path::new(&created).join("auth"), Path::new(&SharedDataPaths::auth_directory(&created).unwrap()));
    assert_eq!(
        Path::new(&created).join("auth").join("share.key"),
        Path::new(&SharedDataPaths::auth_key_path(&created).unwrap())
    );
    assert_eq!(Path::new(&created).join("keys"), Path::new(&SharedDataPaths::keys_directory(&created).unwrap()));
    assert_eq!(Path::new(&created).join("ipc.json"), Path::new(&SharedDataPaths::ipc_path(&created).unwrap()));
    assert_eq!(
        Path::new(&created).join("service.log"),
        Path::new(&SharedDataPaths::service_log_path(&created).unwrap())
    );

    let default_program_data = SharedDataPaths::default_program_data_dir();
    let common_app_data = env::var("PROGRAMDATA").unwrap_or_default();
    assert!(default_program_data.to_lowercase().starts_with(&common_app_data.to_lowercase()));
    assert!(default_program_data.ends_with("Fenxiang"));
}
