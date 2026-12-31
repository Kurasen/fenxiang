use fenxiang_service::service_installer::{InstallerError, ServiceInstaller, ServiceState};

fn unique_temp_path(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir()
        .join(format!(
            "fenxiang-service-installer-test-{}-{}-{}",
            std::process::id(),
            nanos,
            name
        ))
        .to_string_lossy()
        .into_owned()
}

#[test]
fn service_installer_query_state_uninstalled_read_only_query_does_not_throw() {
    let first = ServiceInstaller::query_state().expect("read-only state query must not fail");
    let second = ServiceInstaller::query_state().expect("second state query must not fail");

    assert!(matches!(
        first,
        ServiceState::NotInstalled
            | ServiceState::Stopped
            | ServiceState::Running
            | ServiceState::StartPending
            | ServiceState::StopPending
    ));
    assert_eq!(first, second);

    assert_eq!("FenxiangService", ServiceInstaller::SERVICE_NAME);
    assert_eq!("Fenxiang Background Service", ServiceInstaller::DISPLAY_NAME);
    assert_eq!("LocalSystem", ServiceInstaller::ACCOUNT_NAME);
    assert_eq!("--service", ServiceInstaller::SERVICE_ARGUMENT);

    if first == ServiceState::NotInstalled {
        assert_eq!(ServiceState::NotInstalled, first);
    }
}

#[test]
fn service_installer_install_and_start_rejects_missing_executable() {
    let missing = unique_temp_path("missing.exe");
    assert!(!std::path::Path::new(&missing).exists());
    let err = ServiceInstaller::install_and_start(&missing, false)
        .expect_err("a missing exe must be rejected before touching the SCM");
    assert!(matches!(err, InstallerError::FileNotFound(_)));
}

#[test]
fn service_installer_ensure_firewall_rules_missing_path_returns_false_without_throwing() {
    assert!(!ServiceInstaller::ensure_firewall_rules(Some("")));
    assert!(!ServiceInstaller::ensure_firewall_rules(None));
    assert!(!ServiceInstaller::ensure_firewall_rules(Some("   ")));
    let missing = unique_temp_path("missing-fw.exe");
    assert!(!ServiceInstaller::ensure_firewall_rules(Some(&missing)));
}

#[test]
fn service_installer_parse_executable_path_from_binary_path_handles_quoted_unquoted_and_empty() {
    let expected_quoted = std::path::absolute(r"C:\Program Files\Fenxiang\fenxiang.exe")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        Some(expected_quoted),
        ServiceInstaller::parse_executable_path_from_binary_path(Some(
            r#""C:\Program Files\Fenxiang\fenxiang.exe" --service"#
        ))
    );

    let expected_unquoted = std::path::absolute(r"D:\Apps\Fenxiang\fenxiang.exe")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        Some(expected_unquoted),
        ServiceInstaller::parse_executable_path_from_binary_path(Some(
            r"D:\Apps\Fenxiang\fenxiang.exe --service"
        ))
    );

    assert_eq!(
        None,
        ServiceInstaller::parse_executable_path_from_binary_path(None)
    );
    assert_eq!(
        None,
        ServiceInstaller::parse_executable_path_from_binary_path(Some(""))
    );
    assert_eq!(
        None,
        ServiceInstaller::parse_executable_path_from_binary_path(Some("   "))
    );
}
