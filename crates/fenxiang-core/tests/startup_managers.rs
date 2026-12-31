use fenxiang_core::startup::{
    AutoStartManager, AutoStartStore, ContextMenuManager, ContextMenuStore, MemoryAutoStartStore,
    MemoryContextMenuStore, StartupError,
};

#[test]
fn auto_start_enable_disable_is_idempotent() {
    let manager = AutoStartManager::new(MemoryAutoStartStore::default());
    assert!(!manager.is_enabled().unwrap());
    manager.enable(r"C:\Apps\Fenxiang.exe").unwrap();
    manager.enable(r"C:\Apps\Fenxiang.exe").unwrap();
    assert!(manager.is_enabled().unwrap());
    {
        let entries = manager.store().entries.borrow();
        assert_eq!(1, entries.len());
        assert_eq!(
            "\"C:\\Apps\\Fenxiang.exe\"",
            entries.get(AutoStartManager::<MemoryAutoStartStore>::APP_NAME).unwrap()
        );
    }
    manager.disable().unwrap();
    manager.disable().unwrap();
    assert!(!manager.is_enabled().unwrap());
    assert_eq!(0, manager.store().entries.borrow().len());
}

#[test]
fn auto_start_apply_reconciles_desired_state() {
    let manager = AutoStartManager::new(MemoryAutoStartStore::default());
    manager.apply(true, r"C:\Apps\Fenxiang.exe").unwrap();
    assert!(manager.is_enabled().unwrap());
    manager.apply(false, r"C:\Apps\Fenxiang.exe").unwrap();
    assert!(!manager.is_enabled().unwrap());
}

#[test]
fn auto_start_uses_fixed_app_name() {
    let manager = AutoStartManager::new(MemoryAutoStartStore::default());
    manager.enable(r"C:\Apps\Fenxiang.exe").unwrap();
    assert!(manager.store().entries.borrow().contains_key("Fenxiang"));
}

#[test]
fn auto_start_windows_store_unknown_name_is_disabled() {
    #[cfg(windows)]
    {
        // Read-only probe against an isolated, non-existent temporary subkey:
        // no real HKCU Run value is created or modified.
        let probe_key = format!(
            r"Software\FenxiangRustTests\Probe_{}",
            std::process::id()
        );
        let store = fenxiang_core::startup::WindowsRegistryAutoStartStore::with_run_key_path(&probe_key);
        let probe = format!(
            "Fenxiang_Test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        assert!(!store.is_enabled(&probe).unwrap());
    }
    #[cfg(not(windows))]
    {
        let store = fenxiang_core::startup::WindowsRegistryAutoStartStore::default();
        assert!(!store.is_enabled("Fenxiang_Test_unknown").unwrap());
    }
}

fn executable_path() -> String {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("Fenxiang.App.exe")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn context_menu_enable_creates_label_icon_and_command() {
    let manager = ContextMenuManager::new(MemoryContextMenuStore::default());
    let path = executable_path();
    manager.enable(&path).unwrap();
    assert!(manager.is_enabled().unwrap());
    assert_eq!(
        Some(ContextMenuManager::<MemoryContextMenuStore>::MENU_TEXT.to_string()),
        manager
            .store()
            .get_value(
                ContextMenuManager::<MemoryContextMenuStore>::MENU_KEY_PATH,
                None
            )
            .unwrap()
    );
    assert_eq!(
        Some(format!("\"{}\",0", path)),
        manager
            .store()
            .get_value(
                ContextMenuManager::<MemoryContextMenuStore>::MENU_KEY_PATH,
                Some("Icon")
            )
            .unwrap()
    );
    assert_eq!(
        Some(format!("\"{}\" --shell-send \"%1\"", path)),
        manager
            .store()
            .get_value(
                ContextMenuManager::<MemoryContextMenuStore>::COMMAND_KEY_PATH,
                None
            )
            .unwrap()
    );
}

#[test]
fn context_menu_disable_removes_key_idempotently() {
    let manager = ContextMenuManager::new(MemoryContextMenuStore::default());
    manager.enable(&executable_path()).unwrap();
    manager.disable().unwrap();
    manager.disable().unwrap();
    assert!(!manager.is_enabled().unwrap());
    assert_eq!(
        None,
        manager
            .store()
            .get_value(
                ContextMenuManager::<MemoryContextMenuStore>::COMMAND_KEY_PATH,
                None
            )
            .unwrap()
    );
}

#[test]
fn context_menu_apply_is_idempotent() {
    let manager = ContextMenuManager::new(MemoryContextMenuStore::default());
    let path = executable_path();
    manager.apply(true, &path).unwrap();
    manager.apply(true, &path).unwrap();
    assert!(manager.is_enabled().unwrap());
    assert_eq!(
        Some(format!("\"{}\" --shell-send \"%1\"", path)),
        manager
            .store()
            .get_value(
                ContextMenuManager::<MemoryContextMenuStore>::COMMAND_KEY_PATH,
                None
            )
            .unwrap()
    );
    manager.apply(false, &path).unwrap();
    manager.apply(false, &path).unwrap();
    assert!(!manager.is_enabled().unwrap());
}

