//! Port of `Fenxiang.App/Program.cs` command-line dispatch.

use crate::shell_send_pipe::ShellSendPipe;
use crate::startup_log;
use crate::toast_notifier::NativeToastNotifier;
use fenxiang_core::auth::LocalKeyExtractor;
use fenxiang_core::config::{
    AppConfig, AppConfigStore, SharedDataPaths, MAX_DEVICE_NAME_UTF8_BYTES,
};
use fenxiang_core::ipc::{ServiceIpcClient, ServiceIpcRequest};
use fenxiang_core::lan::coap_discovery_codec::{LanDiscoveredPeer, DEFAULT_PORT};
use fenxiang_core::lan::discovery_service::LanCoapDiscoveryService;
use fenxiang_core::lan::subnet_enumerator::get_physical_lan_interfaces;
use fenxiang_core::startup::ContextMenuManager;
use fenxiang_radio::{ble_advertiser, hci_probe, wifi_direct};
use fenxiang_service::modem_share_engine::ModemShareEngine;
use fenxiang_service::p2p_gc_probe;
use fenxiang_service::service_installer::{ServiceInstaller, ServiceState};
use fenxiang_service::share_send_engine::ShareSendEngine;
use fenxiang_service::windows_service_host::WindowsServiceHost;
use fenxiang_service::background_runner::ServiceBackgroundRunner;
use fenxiang_service::CancellationToken;
use rand::RngCore;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub const USAGE_POC_RADIO: &str = "usage: fenxiang poc-radio [--only hci|ble|wifidirect]";
const USAGE_CLI: &str = "usage: --discover [options] | --send <file...> [options]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn display_version() -> String {
    let raw = env!("CARGO_PKG_VERSION");
    format!("v{}", raw.trim_start_matches(['v', 'V']))
}

// ---------------------------------------------------------------------------
// Pure argument parsers (unit-testable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyArgs {
    pub title: String,
    pub body: String,
    pub open_dir: String,
    pub persistent: bool,
}

pub fn parse_notify_args(args: &[String]) -> NotifyArgs {
    fn get_option<'a>(values: &'a [String], name: &str) -> &'a str {
        let mut i = 0usize;
        while i + 1 < values.len() {
            if values[i] == name {
                return values[i + 1].as_str();
            }
            i += 1;
        }
        ""
    }
    NotifyArgs {
        title: get_option(args, "--title").to_string(),
        body: get_option(args, "--body").to_string(),
        open_dir: get_option(args, "--open").to_string(),
        persistent: args.iter().any(|a| a == "--persistent"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyUpdateArgs {
    pub target: Option<String>,
    pub wait_pid: i32,
    pub reopen_ui: bool,
}

pub fn parse_apply_update_args(args: &[String]) -> Result<ApplyUpdateArgs, CliError> {
    let mut target: Option<String> = None;
    let mut wait_pid = 0i32;
    let mut reopen_ui = false;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--target" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "missing value for --target"));
                }
                i += 1;
                target = Some(args[i].clone());
            }
            "--wait-pid" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "invalid --wait-pid"));
                }
                match args[i + 1].parse::<i32>() {
                    Ok(value) => {
                        wait_pid = value;
                        i += 1;
                    }
                    Err(_) => return Err(CliError::new(2, "invalid --wait-pid")),
                }
            }
            "--reopen-ui" => reopen_ui = true,
            other => {
                if other.starts_with("--") {
                    return Err(CliError::new(2, format!("unknown option: {}", other)));
                }
            }
        }
        i += 1;
    }
    Ok(ApplyUpdateArgs {
        target,
        wait_pid,
        reopen_ui,
    })
}

pub fn parse_probe_lan_args(args: &[String]) -> i32 {
    let mut seconds = 12i32;
    let mut i = 0usize;
    while i + 1 < args.len() {
        if args[i] == "--seconds" {
            if let Ok(parsed) = args[i + 1].parse::<i32>() {
                if parsed > 0 && parsed <= 600 {
                    seconds = parsed;
                }
            }
        }
        i += 1;
    }
    seconds
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDirArgs {
    pub directory_path: Option<String>,
    pub data_dir: Option<String>,
}

pub fn parse_import_dir_args(args: &[String]) -> ImportDirArgs {
    let mut directory_path = None;
    let mut data_dir = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--import-dir" && i + 1 < args.len() {
            i += 1;
            directory_path = Some(args[i].clone());
        } else if args[i] == "--data-dir" && i + 1 < args.len() {
            i += 1;
            data_dir = Some(args[i].clone());
        }
        i += 1;
    }
    ImportDirArgs {
        directory_path,
        data_dir,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pGcArgs {
    pub mode: String,
    pub variant: i32,
    pub seconds: i32,
    pub auth3_path: Option<String>,
}

pub fn parse_p2p_gc_args(args: &[String]) -> Result<P2pGcArgs, CliError> {
    let mut mode = "send".to_string();
    let mut variant = 0i32;
    let mut seconds = 30i32;
    let mut auth3_path: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--mode" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "missing value for --mode"));
                }
                i += 1;
                mode = args[i].clone();
                if mode != "send" && mode != "recv" {
                    return Err(CliError::new(2, "invalid --mode (expected send or recv)"));
                }
            }
            "--variant" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "invalid --variant (expected 0..7)"));
                }
                match args[i + 1].parse::<i32>() {
                    Ok(value) if (0..=7).contains(&value) => {
                        variant = value;
                        i += 1;
                    }
                    _ => return Err(CliError::new(2, "invalid --variant (expected 0..7)")),
                }
            }
            "--seconds" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "invalid --seconds (expected 5..120)"));
                }
                match args[i + 1].parse::<i32>() {
                    Ok(value) if (5..=120).contains(&value) => {
                        seconds = value;
                        i += 1;
                    }
                    _ => return Err(CliError::new(2, "invalid --seconds (expected 5..120)")),
                }
            }
            "--auth3" => {
                if i + 1 >= args.len() {
                    return Err(CliError::new(2, "missing value for --auth3"));
                }
                i += 1;
                auth3_path = Some(args[i].clone());
            }
            other => {
                if other.starts_with("--") {
                    return Err(CliError::new(2, format!("unknown option: {}", other)));
                }
            }
        }
        i += 1;
    }
    Ok(P2pGcArgs {
        mode,
        variant,
        seconds,
        auth3_path,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeModemArgs {
    pub trust_path: Option<String>,
    pub hold_seconds: i32,
}

pub fn parse_probe_modem_args(args: &[String]) -> Result<ProbeModemArgs, CliError> {
    let mut hold_seconds = 10i32;
    let mut trust_path: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--trust" {
            if i + 1 >= args.len() {
                return Err(CliError::new(2, "missing value for --trust"));
            }
            i += 1;
            trust_path = Some(args[i].clone());
        } else if let Ok(parsed) = arg.parse::<i32>() {
            if parsed > 0 && parsed <= 300 {
                hold_seconds = parsed;
            } else {
                return Err(CliError::new(2, format!("unknown option: {}", arg)));
            }
        } else {
            return Err(CliError::new(2, format!("unknown option: {}", arg)));
        }
        i += 1;
    }
    Ok(ProbeModemArgs {
        trust_path,
        hold_seconds,
    })
}

pub fn parse_shell_send_paths(args: &[String]) -> Vec<String> {
    args.iter()
        .skip(1)
        .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))
        .cloned()
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliRunArgs {
    pub command: String,
    pub out_path: Option<String>,
    pub auth3_path: Option<String>,
    pub scan_timeout_ms: i32,
    pub accept_timeout_seconds: i32,
    pub files: Vec<String>,
}

pub fn parse_cli_run_args(args: &[String]) -> Result<CliRunArgs, CliError> {
    let command = args
        .first()
        .cloned()
        .unwrap_or_default();
    if command != "--discover" && command != "--send" {
        return Err(CliError::new(2, USAGE_CLI));
    }
    let mut out_path: Option<String> = None;
    let mut auth3_path: Option<String> = None;
    let mut scan_timeout_ms = 8000i32;
    let mut accept_timeout_seconds = 0i32;
    let mut files: Vec<String> = Vec::new();
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--auth3" => {
                if index + 1 >= args.len() {
                    return Err(CliError::new(2, ""));
                }
                index += 1;
                auth3_path = Some(args[index].clone());
            }
            "--out" => {
                if index + 1 >= args.len() {
                    return Err(CliError::new(2, ""));
                }
                index += 1;
                out_path = Some(args[index].clone());
            }
            "--scan-timeout-ms" => {
                if index + 1 >= args.len() {
                    return Err(CliError::new(2, ""));
                }
                match args[index + 1].parse::<i32>() {
                    Ok(value) if value > 0 => {
                        scan_timeout_ms = value;
                        index += 1;
                    }
                    _ => return Err(CliError::new(2, "")),
                }
            }
            "--accept-timeout-s" => {
                if index + 1 >= args.len() {
                    return Err(CliError::new(2, ""));
                }
                match args[index + 1].parse::<i32>() {
                    Ok(value) if value >= 0 => {
                        accept_timeout_seconds = value;
                        index += 1;
                    }
                    _ => return Err(CliError::new(2, "")),
                }
            }
            other => {
                if other.starts_with("--") {
                    return Err(CliError::new(2, format!("unknown option: {}", other)));
                }
                files.push(other.to_string());
            }
        }
        index += 1;
    }
    Ok(CliRunArgs {
        command,
        out_path,
        auth3_path,
        scan_timeout_ms,
        accept_timeout_seconds,
        files,
    })
}

pub fn parse_poc_radio_only(args: &[String]) -> Result<Option<String>, CliError> {
    if args.first().map(String::as_str) != Some("poc-radio") {
        return Err(CliError::new(2, USAGE_POC_RADIO));
    }
    let mut only: Option<String> = None;
    let mut index = 1usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--only" {
            index += 1;
            match args.get(index) {
                Some(value) => only = Some(value.to_ascii_lowercase()),
                None => return Err(CliError::new(2, USAGE_POC_RADIO)),
            }
        } else if let Some(value) = arg.strip_prefix("--only=") {
            only = Some(value.to_ascii_lowercase());
        } else {
            return Err(CliError::new(2, USAGE_POC_RADIO));
        }
        index += 1;
    }
    if let Some(value) = only.as_deref() {
        if !matches!(value, "hci" | "ble" | "wifidirect") {
            return Err(CliError::new(
                2,
                format!("unknown --only value: {}\n{}", value, USAGE_POC_RADIO),
            ));
        }
    }
    Ok(only)
}

// ---------------------------------------------------------------------------
// Platform helpers (RAII wrappers for Win32 handles / COM)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageBoxKind {
    Info,
    Warning,
    Error,
}

fn message_box(text: &str, caption: &str, kind: MessageBoxKind) {
    #[cfg(windows)]
    {
        win32_cli::message_box(text, caption, kind);
    }
    #[cfg(not(windows))]
    {
        let _ = (text, caption, kind);
    }
}

fn is_administrator() -> bool {
    #[cfg(windows)]
    {
        win32_cli::is_administrator()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn executable_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn relaunch_elevated(args: &[String]) -> i32 {
    #[cfg(windows)]
    {
        win32_cli::relaunch_elevated(args)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        1
    }
}

fn wait_for_process_exit(pid: u32, timeout_ms: u32) {
    #[cfg(windows)]
    {
        win32_cli::wait_for_process_exit(pid, timeout_ms);
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, timeout_ms);
    }
}

#[cfg(windows)]
mod win32_cli {
    use super::{executable_path, MessageBoxKind};
    use windows::core::{PCWSTR, HSTRING, BOOL};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE,
    };
    use windows::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSID, SECURITY_NT_AUTHORITY,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, SW_SHOWNORMAL,
    };

    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x20;
    const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x220;

    struct SidGuard(PSID);

    impl Drop for SidGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }

    struct ProcessHandle(HANDLE);

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn is_administrator() -> bool {
        unsafe {
            let mut sid = PSID::default();
            if AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                2,
                SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )
            .is_err()
            {
                return false;
            }
            let _guard = SidGuard(sid);
            let mut is_member = BOOL(0);
            if CheckTokenMembership(None, sid, &mut is_member).is_err() {
                return false;
            }
            is_member.as_bool()
        }
    }

    pub(super) fn message_box(text: &str, caption: &str, kind: MessageBoxKind) {
        let text_w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let caption_w: Vec<u16> = caption.encode_utf16().chain(std::iter::once(0)).collect();
        let icon = match kind {
            MessageBoxKind::Info => MB_ICONINFORMATION,
            MessageBoxKind::Warning => MB_ICONWARNING,
            MessageBoxKind::Error => MB_ICONERROR,
        };
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR::from_raw(text_w.as_ptr()),
                PCWSTR::from_raw(caption_w.as_ptr()),
                MB_OK | icon,
            );
        }
    }

    pub(super) fn relaunch_elevated(args: &[String]) -> i32 {
        let exe = executable_path();
        if exe.is_empty() {
            return 1;
        }
        let parameters = args
            .iter()
            .map(|arg| format!("\"{}\"", arg.replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(" ");
        let verb = HSTRING::from("runas");
        let file = HSTRING::from(exe.as_str());
        let params = HSTRING::from(parameters.as_str());

        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR::from_raw(verb.as_ptr()),
                PCWSTR::from_raw(file.as_ptr()),
                PCWSTR::from_raw(params.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let raw = result.0 as isize;
        if raw > 32 {
            return 0;
        }
        let last = unsafe { GetLastError() };
        if last == ERROR_CANCELLED {
            return 0;
        }
        1
    }

    pub(super) fn wait_for_process_exit(pid: u32, timeout_ms: u32) {
        unsafe {
            if let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                let _guard = ProcessHandle(handle);
                let _ = WaitForSingleObject(handle, timeout_ms);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Service log helper
// ---------------------------------------------------------------------------

fn write_service_log(event_tag: &str) {
    let program_data = SharedDataPaths::default_program_data_dir();
    let Ok(path) = SharedDataPaths::service_log_path(&program_data) else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let line = format!("{} {}\n", startup_log::utc_now_iso(), event_tag);
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub async fn run(args: Vec<String>) -> i32 {
    if args.first().map(String::as_str) == Some("--version") {
        println!("{}", display_version());
        return 0;
    }

    if args.first().map(String::as_str) == Some("--service") {
        return run_service();
    }

    if args.first().map(String::as_str) == Some("--install-service") {
        return run_install_service(&args);
    }

    if args.first().map(String::as_str) == Some("--uninstall-service") {
        return run_uninstall_service(&args);
    }

    if args.first().map(String::as_str) == Some("--apply-update") {
        return run_apply_update(&args);
    }

    if args.first().map(String::as_str) == Some("--migrate-service") {
        return run_migrate_service(&args);
    }

    if args.first().map(String::as_str) == Some("--updated") {
        let hint = format!("已成功更新至 {}。", display_version());
        return tray_stub(None, is_background_service_available(), Some(&hint));
    }

    if args.first().map(String::as_str) == Some("--notify") {
        return run_notify(&args);
    }

    if args.first().map(String::as_str) == Some("--import-dir") {
        return run_import_dir(&args);
    }

    if args.first().map(String::as_str) == Some("--probe-bt") {
        return run_probe_bt(&args);
    }

    if args.first().map(String::as_str) == Some("--probe-lan") {
        return run_probe_lan(&args).await;
    }

    if args.first().map(String::as_str) == Some("--probe-p2p-gc") {
        return run_probe_p2p_gc(&args).await;
    }

    if args.first().map(String::as_str) == Some("--probe-modem") {
        return run_probe_modem(&args).await;
    }

    if args.first().map(String::as_str) == Some("--shell-send") {
        return run_shell_send(&args);
    }

    if args.first().map(String::as_str) == Some("--auto-setup") {
        return run_auto_setup(&args);
    }

    if args.first().map(String::as_str) == Some("poc-radio") {
        return run_poc_radio(&args).await;
    }

    if args.is_empty() && is_background_service_available() {
        startup_log::write("tray_service_mode");
        return tray_stub(None, true, None);
    }

    if args.is_empty() {
        if !is_administrator() {
            startup_log::write("relaunch_auto_setup");
            return relaunch_elevated(&["--auto-setup".to_string()]);
        }
        return run_auto_setup(&[]);
    }

    if !is_administrator() {
        startup_log::write("relaunch_elevated");
        return relaunch_elevated(&args);
    }

    if args[0] == "--discover" || args[0] == "--send" {
        return run_discover_or_send(&args).await;
    }

    eprintln!("{}", USAGE_CLI);
    2
}

fn run_service() -> i32 {
    let result = WindowsServiceHost::new(|ct| async move {
        if let Err(e) = ServiceBackgroundRunner::run_async(ct).await {
            fenxiang_service::startup_log_write(&format!(
                "service_runner_err:{}",
                e.type_name()
            ));
        }
    })
    .run();
    match result {
        Ok(()) => 0,
        Err(_) => {
            write_service_log("service_host_failed:ServiceHostError");
            1
        }
    }
}

fn run_install_service(args: &[String]) -> i32 {
    if !is_administrator() {
        return relaunch_elevated(args);
    }
    let result = (|| -> Result<(), String> {
        let data_dir =
            SharedDataPaths::ensure_created(None).map_err(|e| e.to_string())?;
        SharedDataPaths::migrate_from_user_data_if_needed(
            &SharedDataPaths::default_user_data_dir(),
            &data_dir,
        )
        .map_err(|e| e.to_string())?;
        let exe = executable_path();
        ServiceInstaller::install_and_start(&exe, false).map_err(|e| e.to_string())?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            startup_log::write("service_install_ok");
            0
        }
        Err(_) => {
            write_service_log("service_install_failed:Error");
            1
        }
    }
}

fn run_uninstall_service(args: &[String]) -> i32 {
    if !is_administrator() {
        return relaunch_elevated(args);
    }
    match ServiceInstaller::stop_and_uninstall() {
        Ok(()) => {
            startup_log::write("service_uninstall_ok");
            0
        }
        Err(_) => {
            write_service_log("service_uninstall_failed:Error");
            1
        }
    }
}

fn run_apply_update(args: &[String]) -> i32 {
    let parsed = match parse_apply_update_args(args) {
        Ok(value) => value,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            return err.code;
        }
    };

    if !is_administrator() {
        return relaunch_elevated(args);
    }

    let target = match parsed.target.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(value) => value.to_string(),
        None => {
            eprintln!(
                "usage: --apply-update --target <path> [--wait-pid <pid>] [--reopen-ui]"
            );
            return 1;
        }
    };

    let result = (|| -> Result<(), String> {
        let target = std::path::absolute(Path::new(&target))
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        let current = executable_path();
        let current_full = std::path::absolute(Path::new(&current))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(current);
        if target.to_lowercase() == current_full.to_lowercase() {
            message_box(
                "更新目标不能是当前正在运行的程序。",
                "Fenxiang 更新",
                MessageBoxKind::Warning,
            );
            return Err(String::new());
        }

        if parsed.wait_pid > 0 {
            wait_for_process_exit(parsed.wait_pid as u32, 5000);
        }

        let was_installed = match ServiceInstaller::query_state() {
            Ok(ServiceState::NotInstalled) => false,
            Ok(_) => true,
            Err(_) => false,
        };

        if was_installed {
            ServiceInstaller::stop_if_running().map_err(|e| e.to_string())?;
            std::thread::sleep(Duration::from_millis(500));
        }

        if let Some(parent) = Path::new(&target).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }

        let staged_path = format!("{}.new.tmp", target);
        let backup_path = format!("{}.bak", target);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let outcome = (|| -> std::io::Result<()> {
                fs::copy(&current_full, &staged_path)?;
                if Path::new(&target).exists() {
                    if Path::new(&backup_path).exists() {
                        fs::remove_file(&backup_path)?;
                    }
                    fs::rename(&target, &backup_path)?;
                }
                fs::rename(&staged_path, &target)?;
                Ok(())
            })();
            if outcome.is_ok() {
                break;
            }
            if Path::new(&backup_path).exists() && !Path::new(&target).exists() {
                let _ = fs::rename(&backup_path, &target);
            }
            let _ = fs::remove_file(&staged_path);
            if attempt >= 15 {
                return Err(outcome.err().map(|e| e.to_string()).unwrap_or_default());
            }
            std::thread::sleep(Duration::from_millis(300));
        }

        let _ = fs::remove_file(&backup_path);

        if was_installed {
            ServiceInstaller::install_and_start(&target, true).map_err(|e| e.to_string())?;
        }

        let _ = ContextMenuManager::create_windows().apply(true, &target);

        write_service_log("update_applied_ok");

        if parsed.reopen_ui {
            let _ = std::process::Command::new(&target)
                .arg("--updated")
                .spawn();
        }
        Ok(())
    })();

    match result {
        Ok(()) => 0,
        Err(message) => {
            if !message.is_empty() {
                write_service_log("update_apply_failed:Error");
                message_box(
                    &format!("更新安装失败：{}", message),
                    "Fenxiang 更新",
                    MessageBoxKind::Error,
                );
            }
            1
        }
    }
}

fn run_migrate_service(args: &[String]) -> i32 {
    let reopen_ui = args.iter().skip(1).any(|a| a == "--reopen-ui");
    if !is_administrator() {
        return relaunch_elevated(args);
    }
    let exe = executable_path();
    let result = (|| -> Result<(), String> {
        ServiceInstaller::install_and_start(&exe, true).map_err(|e| e.to_string())?;
        let _ = ContextMenuManager::create_windows().apply(true, &exe);
        write_service_log("service_migrate_ok");
        if reopen_ui {
            let _ = std::process::Command::new(&exe).arg("--updated").spawn();
        }
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(message) => {
            write_service_log("service_migrate_failed:Error");
            message_box(
                &format!("服务迁移失败：{}", message),
                "Fenxiang",
                MessageBoxKind::Error,
            );
            1
        }
    }
}

fn run_notify(args: &[String]) -> i32 {
    let parsed = parse_notify_args(args);
    if parsed.title.is_empty() && parsed.body.is_empty() {
        return 0;
    }
    let open_dir = if parsed.open_dir.trim().is_empty() {
        None
    } else {
        Some(parsed.open_dir.as_str())
    };
    if NativeToastNotifier::try_show(&parsed.title, &parsed.body, open_dir, parsed.persistent) {
        return 0;
    }
    // Degraded fallback: record the failure without blocking the caller.
    startup_log::write("native_toast_fallback");
    0
}

fn run_probe_bt(args: &[String]) -> i32 {
    if !is_administrator() {
        return relaunch_elevated(args);
    }
    let probe = hci_probe::run_read_only_probe();
    let report = format_bluetooth_probe_report(&probe);
    let program_data = SharedDataPaths::default_program_data_dir();
    let report_path = Path::new(&program_data).join("probe-bt.txt");
    if fs::create_dir_all(&program_data).is_ok() {
        let _ = fs::write(&report_path, report.as_bytes());
    }
    println!("{}", report);
    let quiet = args.iter().skip(1).any(|a| a == "--quiet");
    if !quiet {
        message_box(
            &format!(
                "{}\n(已同步保存到 {})",
                report,
                report_path.display()
            ),
            "Fenxiang 蓝牙只读探测结果",
            MessageBoxKind::Info,
        );
    }
    0
}

fn format_bluetooth_probe_report(probe: &fenxiang_radio::ProbeResult) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("=== Fenxiang Read-Only Bluetooth Vendor Probe ===".to_string());
    lines.push(format!("status: {}", probe.status));
    lines.push(format!("elapsed_ms: {}", probe.elapsed_ms));
    if let Some(hr) = probe.hresult {
        lines.push(format!("hresult: 0x{:08X}", hr));
    }
    if let Some(code) = probe.error_code {
        lines.push(format!("win32: {}", code));
    }
    if !probe.detail.is_empty() {
        lines.push(probe.detail.clone());
    }
    let mut report = lines.join("\n");
    report.push('\n');
    report
}

fn resolve_probe_lan_device_name() -> String {
    let program_data = SharedDataPaths::default_program_data_dir();
    let config = AppConfigStore::new(Some(&program_data)).load();
    if !config.device_name.trim().is_empty() {
        return AppConfig::sanitize_device_name(
            &config.device_name,
            MAX_DEVICE_NAME_UTF8_BYTES,
        );
    }
    let machine = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    if machine.trim().is_empty() {
        "Fenxiang".to_string()
    } else {
        machine
    }
}

fn mask_for_probe(value: Option<&str>) -> String {
    let Some(value) = value else {
        return "(unknown)".to_string();
    };
    if value.trim().is_empty() {
        return "(unknown)".to_string();
    }
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if cleaned.is_empty() {
        return "(unknown)".to_string();
    }
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() <= 4 {
        return format!("{}***", chars[0]);
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}***{}", prefix, suffix)
}

fn format_probe_lan_peer(peer: &LanDiscoveredPeer) -> String {
    format!(
        "  + name={} type={} ip={} port={} capability={}",
        mask_for_probe(Some(peer.device_name.as_str())),
        peer.device_type,
        peer.wlan_ip,
        peer.port,
        peer.capability_bits
    )
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

async fn run_probe_lan(args: &[String]) -> i32 {
    let seconds = parse_probe_lan_args(args);
    let interfaces = get_physical_lan_interfaces();
    let device_name = resolve_probe_lan_device_name();
    let device_id = format!("probe-{}", random_hex(6));

    println!("LAN CoAP probe");
    println!("  device id  : {}", device_id);
    println!("  device name: {}", mask_for_probe(Some(device_name.as_str())));
    println!("  interfaces : {}", interfaces.len());
    for network_interface in &interfaces {
        println!(
            "    {} | {} | mask {} | broadcast {}",
            network_interface.name,
            network_interface.local_address,
            network_interface.subnet_mask,
            network_interface.broadcast_address
        );
    }

    let service = match LanCoapDiscoveryService::new(&device_id, &device_name, DEFAULT_PORT) {
        Ok(service) => Arc::new(service),
        Err(e) => {
            println!("  start failed: LanError: {}", e);
            return 0;
        }
    };
    let reported: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let observed: Arc<Mutex<Vec<LanDiscoveredPeer>>> = Arc::new(Mutex::new(Vec::new()));

    {
        let weak: Weak<LanCoapDiscoveryService> = Arc::downgrade(&service);
        let reported_cb = Arc::clone(&reported);
        let observed_cb = Arc::clone(&observed);
        service.set_peers_changed_handler(move || {
            let Some(service) = weak.upgrade() else {
                return;
            };
            let snapshot = service.get_peers_snapshot();
            let mut fresh: Vec<LanDiscoveredPeer> = Vec::new();
            if let Ok(mut seen) = reported_cb.lock() {
                for peer in snapshot {
                    if seen.insert(peer.device_id.clone()) {
                        fresh.push(peer);
                    }
                }
            }
            if let Ok(mut observed) = observed_cb.lock() {
                for peer in &fresh {
                    observed.push(peer.clone());
                    println!("{}", format_probe_lan_peer(peer));
                }
            }
        });
    }

    let mut start_error = String::new();
    match service.start().await {
        Ok(()) => {
            println!("  probing for {}s ...", seconds);
        }
        Err(e) => {
            start_error = format!("LanError: {}", e);
            println!("  start failed: {}", start_error);
        }
    }

    if start_error.is_empty() {
        tokio::time::sleep(Duration::from_secs(seconds as u64)).await;
    }
    service.stop();

    {
        let snapshot = service.get_peers_snapshot();
        let mut seen = reported.lock().unwrap_or_else(|e| e.into_inner());
        let mut observed_guard = observed.lock().unwrap_or_else(|e| e.into_inner());
        for peer in snapshot {
            if seen.insert(peer.device_id.clone()) {
                observed_guard.push(peer.clone());
                println!("{}", format_probe_lan_peer(&peer));
            }
        }
    }

    let mut peers: Vec<LanDiscoveredPeer> = observed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    peers.sort_by(|a, b| b.last_seen_utc.cmp(&a.last_seen_utc));

    let mut report = String::new();
    report.push_str("Fenxiang LAN CoAP probe\n");
    report.push_str(&format!("generated_utc: {}\n", startup_log::utc_now_iso()));
    report.push_str(&format!("duration_seconds: {}\n", seconds));
    report.push_str(&format!("device_id: {}\n", device_id));
    report.push_str(&format!(
        "device_name: {}\n",
        mask_for_probe(Some(device_name.as_str()))
    ));
    if !start_error.is_empty() {
        report.push_str(&format!("error: {}\n", start_error));
    }
    report.push_str(&format!("interfaces: {}\n", interfaces.len()));
    for network_interface in &interfaces {
        report.push_str(&format!(
            "  {} ip={} mask={} broadcast={}\n",
            network_interface.name,
            network_interface.local_address,
            network_interface.subnet_mask,
            network_interface.broadcast_address
        ));
    }
    report.push_str(&format!("peers: {}\n", peers.len()));
    for peer in &peers {
        report.push_str(&format!(
            "  name={} type={} ip={} port={} capability={} last_seen_utc={}\n",
            mask_for_probe(Some(peer.device_name.as_str())),
            peer.device_type,
            peer.wlan_ip,
            peer.port,
            peer.capability_bits,
            startup_log::format_utc(peer.last_seen_utc)
        ));
    }

    println!();
    print!("{}", report);
    let _ = std::io::stdout().flush();

    let program_data = SharedDataPaths::default_program_data_dir();
    if fs::create_dir_all(&program_data).is_ok() {
        let report_path = Path::new(&program_data).join("probe-lan.txt");
        if fs::write(&report_path, report.as_bytes()).is_ok() {
            println!("report saved: {}", report_path.display());
        }
    }

    0
}

async fn run_probe_p2p_gc(args: &[String]) -> i32 {
    let parsed = match parse_p2p_gc_args(args) {
        Ok(value) => value,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            return err.code;
        }
    };

    let program_data_dir = SharedDataPaths::default_program_data_dir();
    let shared_config = AppConfigStore::new(Some(&program_data_dir)).load();
    let mut config: AppConfig;
    let data_dir: Option<String>;

    if has_auth3_key(&shared_config) {
        config = shared_config;
        data_dir = Some(program_data_dir.clone());
    } else {
        let user_config = AppConfigStore::new(None).load();
        if has_auth3_key(&user_config) {
            config = user_config;
            data_dir = None;
        } else {
            config = AppConfigStore::new(Some(&program_data_dir)).load();
            let keys_dir = SharedDataPaths::keys_directory(&program_data_dir).ok();
            data_dir = keys_dir
                .filter(|dir| Path::new(dir).is_dir())
                .map(|_| program_data_dir.clone());
        }
    }

    if let Some(auth3_path) = parsed.auth3_path.as_deref() {
        if !Path::new(auth3_path).exists() {
            eprintln!("auth3 key file not found");
            return 2;
        }
        config.auth3_key_path = Some(auth3_path.to_string());
    }

    if !has_auth3_key(&config) {
        eprintln!("missing Auth3 key file (use --auth3 <path>)");
        return 2;
    }

    let ct = CancellationToken::new();
    let mut stdout = std::io::stdout();
    match p2p_gc_probe::run_async(
        &config,
        data_dir.as_deref(),
        &parsed.mode,
        parsed.variant,
        parsed.seconds,
        &mut stdout,
        &ct,
    )
    .await
    {
        Ok(code) => code,
        Err(e) if e.is_cancelled() => 1,
        Err(e) => {
            eprintln!("probe_err: {}: {}", e.type_name(), e.message());
            1
        }
    }
}

fn has_auth3_key(config: &AppConfig) -> bool {
    config
        .auth3_key_path
        .as_deref()
        .map(|path| !path.trim().is_empty() && Path::new(path).exists())
        .unwrap_or(false)
}

async fn run_probe_modem(args: &[String]) -> i32 {
    if !is_administrator() {
        eprintln!("error: --probe-modem requires administrator privileges.");
        return 2;
    }
    let parsed = match parse_probe_modem_args(args) {
        Ok(value) => value,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            return err.code;
        }
    };

    let program_data = SharedDataPaths::default_program_data_dir();
    let trust_path = match parsed.trust_path.as_deref() {
        Some(path) => std::path::absolute(Path::new(path))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string()),
        None => SharedDataPaths::modem_trust_path(&program_data)
            .unwrap_or_else(|_| format!("{}\\modem_trust.json", program_data)),
    };

    let device_name = resolve_probe_lan_device_name();
    let trace: Arc<dyn Fn(&str) + Send + Sync> =
        Arc::new(|tag: &str| println!("[modem] {}", tag));
    let engine = match ModemShareEngine::new(&trust_path, Some(trace)) {
        Ok(engine) => engine,
        Err(e) => {
            eprintln!("error: {}", e.type_name());
            return 1;
        }
    };

    let ct = CancellationToken::new();
    let outcome = run_modem_probe_session(
        &engine,
        &device_name,
        parsed.hold_seconds,
        &ct,
    )
    .await;
    let _ = engine.disconnect_async(Some("probe_finished")).await;
    outcome
}

async fn run_modem_probe_session(
    engine: &ModemShareEngine,
    device_name: &str,
    hold_seconds: i32,
    ct: &CancellationToken,
) -> i32 {
    let snap = match engine.connect_async(device_name, true, ct).await {
        Ok(snapshot) => snapshot,
        Err(e) => {
            eprintln!("error: {}", e.type_name());
            return 1;
        }
    };
    if snap.state != "connected" {
        eprintln!(
            "MODEM_MODE_B_FAILED state={} message={}",
            snap.state, snap.message
        );
        return 1;
    }

    println!(
        "MODEM_MODE_B_ACTIVE transport={} peerP2pIp={} dns=\"{}\" mtu={} holdSeconds={}",
        snap.transport_mode, snap.peer_p2p_ip, snap.dns_summary, snap.mtu, hold_seconds
    );
    let _ = std::io::stdout().flush();

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(hold_seconds.max(0) as u64)) => {}
        _ = ct.cancelled() => {}
    }

    let end_snap = engine.get_snapshot();
    println!(
        "MODEM_MODE_B_STATS rxBytes={} txBytes={}",
        end_snap.rx_bytes, end_snap.tx_bytes
    );
    0
}

fn run_import_dir(args: &[String]) -> i32 {
    let parsed = parse_import_dir_args(args);
    let Some(directory_path) = parsed
        .directory_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    else {
        eprintln!("usage: fenxiang --import-dir <directoryPath> [--data-dir <appDataDir>]");
        return 1;
    };

    let result = (|| -> Result<String, String> {
        let resolved_data_dir = match parsed.data_dir.as_deref().filter(|d| !d.trim().is_empty()) {
            Some(data_dir) => std::path::absolute(Path::new(data_dir))
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .into_owned(),
            None => SharedDataPaths::default_program_data_dir(),
        };
        fs::create_dir_all(&resolved_data_dir).map_err(|e| e.to_string())?;

        let destination =
            LocalKeyExtractor::import_from_directory(directory_path, Some(&resolved_data_dir))
                .map_err(|e| e.to_string())?;
        let store = AppConfigStore::new(Some(&resolved_data_dir));
        let mut config = store.load();
        config.auth3_key_path = Some(destination.clone());
        store.save(&mut config).map_err(|e| e.to_string())?;

        if let Ok(ipc_path) = SharedDataPaths::ipc_path(&resolved_data_dir) {
            let mut request = ServiceIpcRequest {
                command: "reload".to_string(),
                ..Default::default()
            };
            let _ = ServiceIpcClient::try_send(&ipc_path, &mut request, 2000);
        }
        Ok(destination)
    })();

    match result {
        Ok(destination) => {
            println!("{}", destination);
            0
        }
        Err(message) => {
            eprintln!("import-dir failed: {}", message);
            1
        }
    }
}

fn run_shell_send(args: &[String]) -> i32 {
    let paths = parse_shell_send_paths(args);
    if paths.is_empty() {
        return 2;
    }

    let program_data = SharedDataPaths::default_program_data_dir();
    if let Ok(ipc_path) = SharedDataPaths::ipc_path(&program_data) {
        let mut request = ServiceIpcRequest {
            command: "enqueue_send".to_string(),
            files: Some(paths.clone()),
            ..Default::default()
        };
        if let Some(response) = ServiceIpcClient::try_send(&ipc_path, &mut request, 800) {
            if response.ok {
                startup_log::write("shell_send_service_ok");
                return 0;
            }
        }
    }

    if ShellSendPipe::try_deliver(&paths, 800) {
        return 0;
    }

    startup_log::write("shell_send_pipe_fallback");
    if !is_administrator() {
        return relaunch_elevated(args);
    }
    tray_stub(Some(paths), false, None)
}

fn run_auto_setup(args: &[String]) -> i32 {
    if !is_administrator() {
        return relaunch_elevated(args);
    }

    match (|| -> Result<(), String> {
        let data_dir = SharedDataPaths::ensure_created(None).map_err(|e| e.to_string())?;
        SharedDataPaths::migrate_from_user_data_if_needed(
            &SharedDataPaths::default_user_data_dir(),
            &data_dir,
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })() {
        Ok(()) => {}
        Err(_) => write_service_log("auto_setup_migrate_failed:Error"),
    }

    let mut service_ready = false;
    let exe = executable_path();
    match ServiceInstaller::install_and_start(&exe, false) {
        Ok(()) => {
            let deadline = Instant::now() + Duration::from_millis(1500);
            loop {
                if is_background_service_available() {
                    service_ready = true;
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
        Err(_) => write_service_log("auto_setup_service_failed:Error"),
    }

    if !service_ready {
        service_ready = is_background_service_available();
    }

    startup_log::write(if service_ready {
        "auto_setup_service_ready"
    } else {
        "auto_setup_standalone_fallback"
    });
    tray_stub(None, service_ready, None)
}

fn is_background_service_available() -> bool {
    if let Ok(state) = ServiceInstaller::query_state() {
        if state == ServiceState::Running || state == ServiceState::StartPending {
            return true;
        }
    }
    let program_data = SharedDataPaths::default_program_data_dir();
    if let Ok(ipc_path) = SharedDataPaths::ipc_path(&program_data) {
        let mut request = ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        };
        if let Some(response) = ServiceIpcClient::try_send(&ipc_path, &mut request, 500) {
            return response.ok;
        }
    }
    false
}

fn try_cleanup_update_temp_directory() {
    let temp_dir = std::env::temp_dir().join("FenxiangUpdate");
    if !temp_dir.is_dir() {
        return;
    }
    let current_exe = std::path::absolute(Path::new(&executable_path()))
        .ok()
        .map(|p| p.to_string_lossy().to_lowercase());
    let Ok(entries) = fs::read_dir(&temp_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let full = std::path::absolute(&path)
            .ok()
            .map(|p| p.to_string_lossy().to_lowercase());
        if full.is_some() && full == current_exe {
            continue;
        }
        let _ = fs::remove_file(path);
    }
}

fn tray_stub(
    shell_send_paths: Option<Vec<String>>,
    service_mode: bool,
    startup_hint: Option<&str>,
) -> i32 {
    try_cleanup_update_temp_directory();
    startup_log::write("tray_stub_stage4b");
    if shell_send_paths.is_some() {
        startup_log::write("tray_shell_send_pending");
    }
    println!(
        "Fenxiang tray mode (tray UI is implemented in Stage 4B; service_mode={})",
        service_mode
    );
    if let Some(hint) = startup_hint {
        println!("{}", hint);
    }
    0
}

async fn run_poc_radio(args: &[String]) -> i32 {
    let only = match parse_poc_radio_only(args) {
        Ok(value) => value,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            return err.code;
        }
    };

    let selected: Vec<&str> = match only.as_deref() {
        None => vec!["hci", "ble", "wifidirect"],
        Some("hci") => vec!["hci"],
        Some("ble") => vec!["ble"],
        Some("wifidirect") => vec!["wifidirect"],
        Some(other) => {
            eprintln!("unknown --only value: {}", other);
            eprintln!("{}", USAGE_POC_RADIO);
            return 2;
        }
    };

    let mut all_ok = true;
    for module in selected {
        let result = match module {
            "hci" => hci_probe::run_read_only_probe(),
            "ble" => ble_advertiser::run_ble_probe().await,
            "wifidirect" => wifi_direct::run_wifi_direct_probe().await,
            _ => unreachable!(),
        };
        println!("{}", result.to_json_line());
        if result.status != "ok" {
            all_ok = false;
        }
    }

    if all_ok {
        0
    } else {
        1
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoverPayload {
    target_count: usize,
    devices: Vec<DiscoverDeviceJson>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoverDeviceJson {
    summary_hex: String,
    device_name: Option<String>,
    has_fe35: bool,
    best_rssi_dbm: i32,
    seen_count: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SendPayload {
    ok: bool,
    target_summary_hex: String,
    file_count: usize,
    total_bytes: i64,
    dfile_percent100: bool,
    stage: String,
    error_code: Option<String>,
}

fn write_json<T: Serialize>(payload: &T, out_path: Option<&str>) -> bool {
    let json = match serde_json::to_string_pretty(payload) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let out_path = out_path.map(str::trim).filter(|p| !p.is_empty());
    let Some(out_path) = out_path else {
        println!("{}", json);
        return true;
    };
    let full = match std::path::absolute(Path::new(out_path)) {
        Ok(path) => path,
        Err(_) => {
            eprintln!("output failed: Error");
            return false;
        }
    };
    if let Some(parent) = full.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::write(&full, json.as_bytes()) {
        Ok(()) => {
            println!("{}", full.display());
            true
        }
        Err(_) => {
            eprintln!("output failed: Error");
            false
        }
    }
}

async fn run_discover_or_send(args: &[String]) -> i32 {
    let parsed = match parse_cli_run_args(args) {
        Ok(value) => value,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            return err.code;
        }
    };

    let store = AppConfigStore::new(None);
    let mut config = store.load();

    if let Some(auth3_path) = parsed
        .auth3_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        if !Path::new(auth3_path).exists() {
            eprintln!("auth3 key file not found");
            return 2;
        }
        config.auth3_key_path = Some(auth3_path.to_string());
    }

    if !has_auth3_key(&config) {
        eprintln!("missing Auth3 key file (use --auth3 <path>)");
        return 2;
    }

    if parsed.command == "--discover" {
        let engine = ShareSendEngine::new(None);
        let ct = CancellationToken::none();
        match engine
            .discover_async(
                &config,
                Duration::from_millis(parsed.scan_timeout_ms as u64),
                &ct,
            )
            .await
        {
            Ok(devices) => {
                let payload = DiscoverPayload {
                    target_count: devices.iter().filter(|d| d.has_fe35).count(),
                    devices: devices
                        .iter()
                        .map(|device| DiscoverDeviceJson {
                            summary_hex: device.summary_hex.clone(),
                            device_name: device.device_name.clone(),
                            has_fe35: device.has_fe35,
                            best_rssi_dbm: device.best_rssi_dbm,
                            seen_count: device.seen_count,
                        })
                        .collect(),
                };
                if write_json(&payload, parsed.out_path.as_deref()) {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                eprintln!("error: {}", e.type_name());
                1
            }
        }
    } else {
        if parsed.files.is_empty() {
            eprintln!("--send requires at least one file");
            return 2;
        }

        let ct = CancellationToken::new();
        if parsed.accept_timeout_seconds > 0 {
            let timeout_token = ct.clone();
            let seconds = parsed.accept_timeout_seconds as u64;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                timeout_token.cancel();
            });
        }

        let sender = ShareSendEngine::new(None);
        let on_status = |status: &str| {
            println!("{}", status);
        };
        match sender
            .send_files_async(&config, &parsed.files, None, Some(&on_status), &ct)
            .await
        {
            Ok(result) => {
                let payload = SendPayload {
                    ok: result.ok,
                    target_summary_hex: result.target_summary_hex.clone(),
                    file_count: result.file_count,
                    total_bytes: result.total_bytes,
                    dfile_percent100: result.dfile_percent100,
                    stage: result.stage.clone(),
                    error_code: result.error_code.clone(),
                };
                let written = write_json(&payload, parsed.out_path.as_deref());
                if written && result.ok {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                eprintln!("error: {}", e.type_name());
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parses_discover_options_and_files() {
        let args = s(&[
            "--discover",
            "--auth3",
            "key.ini",
            "--out",
            "out.json",
            "--scan-timeout-ms",
            "1500",
            "--accept-timeout-s",
            "10",
        ]);
        let parsed = parse_cli_run_args(&args).expect("valid discover args");
        assert_eq!(parsed.command, "--discover");
        assert_eq!(parsed.auth3_path.as_deref(), Some("key.ini"));
        assert_eq!(parsed.out_path.as_deref(), Some("out.json"));
        assert_eq!(parsed.scan_timeout_ms, 1500);
        assert_eq!(parsed.accept_timeout_seconds, 10);
        assert!(parsed.files.is_empty());
    }

    #[test]
    fn parses_send_files_and_rejects_bad_options() {
        let args = s(&["--send", "a.txt", "b.txt", "--accept-timeout-s", "5"]);
        let parsed = parse_cli_run_args(&args).expect("valid send args");
        assert_eq!(parsed.command, "--send");
        assert_eq!(parsed.files, vec!["a.txt".to_string(), "b.txt".to_string()]);
        assert_eq!(parsed.accept_timeout_seconds, 5);

        let bad_timeout = s(&["--discover", "--scan-timeout-ms", "0"]);
        assert_eq!(parse_cli_run_args(&bad_timeout).unwrap_err().code, 2);

        let unknown = s(&["--discover", "--bogus"]);
        let err = parse_cli_run_args(&unknown).unwrap_err();
        assert_eq!(err.code, 2);
        assert!(err.message.contains("unknown option"));

        let bad_command = s(&["--other"]);
        assert_eq!(parse_cli_run_args(&bad_command).unwrap_err().code, 2);
    }

    #[test]
    fn parses_notify_and_shell_send_and_import_dir() {
        let notify = parse_notify_args(&s(&[
            "--notify",
            "--title",
            "T",
            "--body",
            "B",
            "--open",
            "dir",
            "--persistent",
        ]));
        assert_eq!(notify.title, "T");
        assert_eq!(notify.body, "B");
        assert_eq!(notify.open_dir, "dir");
        assert!(notify.persistent);

        let paths = parse_shell_send_paths(&s(&[
            "--shell-send",
            "one.txt",
            "",
            "--flag",
            "two.txt",
        ]));
        assert_eq!(paths, vec!["one.txt".to_string(), "two.txt".to_string()]);

        let import = parse_import_dir_args(&s(&[
            "--import-dir",
            "src",
            "--data-dir",
            "data",
        ]));
        assert_eq!(import.directory_path.as_deref(), Some("src"));
        assert_eq!(import.data_dir.as_deref(), Some("data"));
    }

    #[test]
    fn parses_update_lan_p2p_modem_and_poc_radio_options() {
        let update = parse_apply_update_args(&s(&[
            "--apply-update",
            "--target",
            "app.exe",
            "--wait-pid",
            "42",
            "--reopen-ui",
        ]))
        .expect("valid update args");
        assert_eq!(update.target.as_deref(), Some("app.exe"));
        assert_eq!(update.wait_pid, 42);
        assert!(update.reopen_ui);
        assert_eq!(
            parse_apply_update_args(&s(&["--apply-update", "--wait-pid", "x"]))
                .unwrap_err()
                .code,
            2
        );

        assert_eq!(parse_probe_lan_args(&s(&["--probe-lan"])), 12);
        assert_eq!(
            parse_probe_lan_args(&s(&["--probe-lan", "--seconds", "30"])),
            30
        );
        assert_eq!(
            parse_probe_lan_args(&s(&["--probe-lan", "--seconds", "999"])),
            12
        );

        let p2p = parse_p2p_gc_args(&s(&[
            "--probe-p2p-gc",
            "--mode",
            "recv",
            "--variant",
            "7",
            "--seconds",
            "5",
            "--auth3",
            "k.ini",
        ]))
        .expect("valid p2p args");
        assert_eq!(p2p.mode, "recv");
        assert_eq!(p2p.variant, 7);
        assert_eq!(p2p.seconds, 5);
        assert_eq!(p2p.auth3_path.as_deref(), Some("k.ini"));
        assert_eq!(
            parse_p2p_gc_args(&s(&["--probe-p2p-gc", "--variant", "8"]))
                .unwrap_err()
                .code,
            2
        );

        let modem = parse_probe_modem_args(&s(&[
            "--probe-modem",
            "--trust",
            "trust.json",
            "20",
        ]))
        .expect("valid modem args");
        assert_eq!(modem.trust_path.as_deref(), Some("trust.json"));
        assert_eq!(modem.hold_seconds, 20);

        assert_eq!(
            parse_poc_radio_only(&s(&["poc-radio"])).unwrap(),
            None
        );
        assert_eq!(
            parse_poc_radio_only(&s(&["poc-radio", "--only", "BLE"])).unwrap(),
            Some("ble".to_string())
        );
        assert_eq!(
            parse_poc_radio_only(&s(&["poc-radio", "--only=wifidirect"])).unwrap(),
            Some("wifidirect".to_string())
        );
        assert_eq!(
            parse_poc_radio_only(&s(&["poc-radio", "--only", "nope"]))
                .unwrap_err()
                .code,
            2
        );
    }
}
