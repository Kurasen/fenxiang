//! Port of `Fenxiang.App/Service/ServiceInstaller.cs`.
//!
//! Uses only `advapi32.dll` SCM APIs. Every `SC_HANDLE` is wrapped in an RAII
//! newtype that closes it on drop.

use std::fmt;
use std::mem::size_of;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows::core::{Error as WinError, PCWSTR};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, StartServiceW,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_WIN32_OWN_PROCESS,
};

/// Coarse service state exposed by [`ServiceInstaller::query_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled = 0,
    Stopped = 1,
    Running = 2,
    StartPending = 3,
    StopPending = 4,
}

impl ServiceState {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallerError {
    PlatformNotSupported(String),
    FileNotFound(String),
    InvalidArgument(String),
    Timeout(String),
    Win32 { code: u32, message: String },
    Io(String),
}

impl InstallerError {
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            InstallerError::Win32 { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for InstallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallerError::PlatformNotSupported(m)
            | InstallerError::FileNotFound(m)
            | InstallerError::InvalidArgument(m)
            | InstallerError::Timeout(m)
            | InstallerError::Io(m) => f.write_str(m),
            InstallerError::Win32 { code, message } => {
                write!(f, "{} (win32 error {})", message, code)
            }
        }
    }
}

impl std::error::Error for InstallerError {}

/// Extracts the raw Win32 error code from a `windows` crate error.
pub(crate) fn win32_code(err: &WinError) -> u32 {
    let hr = err.code().0 as u32;
    if (hr & 0xFFFF_0000) == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

fn last_win32_code() -> u32 {
    unsafe { GetLastError().0 }
}

fn win_error(err: WinError, message: &str) -> InstallerError {
    let code = win32_code(&err);
    if code == 0 {
        InstallerError::Win32 {
            code: last_win32_code(),
            message: message.to_string(),
        }
    } else {
        InstallerError::Win32 {
            code,
            message: message.to_string(),
        }
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_CANNOT_ACCEPT_CONTROL: u32 = 1061;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// RAII wrapper for `SC_HANDLE` returned by `OpenSCManagerW`.
pub struct ScManagerHandle(SC_HANDLE);

impl ScManagerHandle {
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ScManagerHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for `SC_HANDLE` returned by `OpenServiceW`/`CreateServiceW`.
pub struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

pub struct ServiceInstaller;

impl ServiceInstaller {
    /// Service key name registered with the SCM.
    pub const SERVICE_NAME: &'static str = "FenxiangService";
    /// Localized display name shown by the Services console.
    pub const DISPLAY_NAME: &'static str = "Fenxiang Background Service";
    /// Account the service runs under.
    pub const ACCOUNT_NAME: &'static str = "LocalSystem";
    /// Command-line switch that starts the process in service mode.
    pub const SERVICE_ARGUMENT: &'static str = "--service";

    const FIREWALL_RULE_NAME: &'static str = "Fenxiang";
    const LAN_FIREWALL_RULE_NAME: &'static str = "Fenxiang LAN 5684";

    /// Creates or updates `FenxiangService` and starts it when it is not
    /// already running.
    pub fn install_and_start(
        exe_path: &str,
        restart_if_running: bool,
    ) -> Result<(), InstallerError> {
        let executable_path = Self::normalize_executable_path(exe_path)?;
        let binary_path = format!("\"{}\" {}", executable_path, Self::SERVICE_ARGUMENT);

        let scm = Self::open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;

        let existing = match Self::open_service_raw(
            scm.raw(),
            Self::SERVICE_NAME,
            SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS
                | SERVICE_QUERY_CONFIG,
        ) {
            Ok(handle) => Some(ServiceHandle(handle)),
            Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST => None,
            Err(err) => {
                return Err(win_error(
                    err,
                    &format!("Unable to open service '{}'.", Self::SERVICE_NAME),
                ))
            }
        };

        let (service, was_existing) = match existing {
            Some(handle) => (handle, true),
            None => {
                let created = Self::create_service(scm.raw(), &binary_path)?;
                (ServiceHandle(created), false)
            }
        };

        // Existing services are reconfigured in place.
        if was_existing {
            let existing_path = Self::query_binary_path_handle(&service.raw())?;
            let path_changed = match existing_path {
                Some(path) => {
                    !path.trim().is_empty() && !path.eq_ignore_ascii_case(&executable_path)
                }
                None => false,
            };
            if restart_if_running || path_changed {
                Self::stop_and_wait(service.raw(), STOP_TIMEOUT)?;
            }
            let display_w = to_wide(Self::DISPLAY_NAME);
            let binary_w = to_wide(&binary_path);
            let account_w = to_wide(Self::ACCOUNT_NAME);
            if let Err(err) = unsafe {
                ChangeServiceConfigW(
                    service.raw(),
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR::from_raw(binary_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::from_raw(account_w.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::from_raw(display_w.as_ptr()),
                )
            } {
                return Err(win_error(
                    err,
                    &format!("Unable to update service '{}'.", Self::SERVICE_NAME),
                ));
            }
        }

        let _ = Self::ensure_firewall_rules(Some(&executable_path));

        if let Err(err) = unsafe { StartServiceW(service.raw(), None) } {
            if win32_code(&err) != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(win_error(
                    err,
                    &format!("Unable to start service '{}'.", Self::SERVICE_NAME),
                ));
            }
        }

        Ok(())
    }

    /// Stops (when needed), waits up to ten seconds, and deletes the service.
    pub fn stop_and_uninstall() -> Result<(), InstallerError> {
        let scm = Self::open_scm(SC_MANAGER_CONNECT)?;
        let raw = match Self::open_service_raw(scm.raw(), Self::SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS)
        {
            Ok(h) => h,
            Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST => return Ok(()),
            Err(err) => {
                return Err(win_error(
                    err,
                    &format!(
                        "Unable to open service '{}' for removal.",
                        Self::SERVICE_NAME
                    ),
                ))
            }
        };
        let service = ServiceHandle(raw);

        Self::stop_and_wait(service.raw(), STOP_TIMEOUT)?;

        if let Err(err) = unsafe { DeleteService(service.raw()) } {
            let code = win32_code(&err);
            if code != ERROR_SERVICE_MARKED_FOR_DELETE && code != ERROR_SERVICE_DOES_NOT_EXIST {
                return Err(win_error(
                    err,
                    &format!("Unable to delete service '{}'.", Self::SERVICE_NAME),
                ));
            }
        }

        Self::remove_firewall_rules();
        Ok(())
    }

    /// Ensures inbound firewall rules for the supplied executable. Missing or
    /// blank paths return `false` without touching the real firewall.
    pub fn ensure_firewall_rules(executable_path: Option<&str>) -> bool {
        let Some(path) = executable_path else {
            return false;
        };
        if path.trim().is_empty() || !Path::new(path).is_file() {
            return false;
        }

        Self::remove_firewall_rules();
        let add_tcp_app = run_netsh(&format!(
            "advfirewall firewall add rule name=\"{}\" dir=in action=allow program=\"{}\" enable=yes profile=any protocol=TCP",
            Self::FIREWALL_RULE_NAME, path
        ));
        let add_udp_app = run_netsh(&format!(
            "advfirewall firewall add rule name=\"{}\" dir=in action=allow program=\"{}\" enable=yes profile=any protocol=UDP",
            Self::FIREWALL_RULE_NAME, path
        ));
        let add_udp_5684 = run_netsh(&format!(
            "advfirewall firewall add rule name=\"{}\" dir=in action=allow enable=yes profile=any protocol=UDP localport=5684",
            Self::LAN_FIREWALL_RULE_NAME
        ));
        let add_tcp_5684 = run_netsh(&format!(
            "advfirewall firewall add rule name=\"{}\" dir=in action=allow enable=yes profile=any protocol=TCP localport=5684",
            Self::LAN_FIREWALL_RULE_NAME
        ));
        add_tcp_app && add_udp_app && add_udp_5684 && add_tcp_5684
    }

    fn remove_firewall_rules() {
        run_netsh(&format!(
            "advfirewall firewall delete rule name=\"{}\"",
            Self::FIREWALL_RULE_NAME
        ));
        run_netsh(&format!(
            "advfirewall firewall delete rule name=\"{}\"",
            Self::LAN_FIREWALL_RULE_NAME
        ));
    }

    /// Read-only service state query; a missing service returns
    /// [`ServiceState::NotInstalled`] instead of failing.
    pub fn query_state() -> Result<ServiceState, InstallerError> {
        let scm = Self::open_scm(SC_MANAGER_CONNECT)?;
        let raw = match Self::open_service_raw(scm.raw(), Self::SERVICE_NAME, SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST => {
                return Ok(ServiceState::NotInstalled)
            }
            Err(err) => {
                return Err(win_error(
                    err,
                    &format!("Unable to query service '{}'.", Self::SERVICE_NAME),
                ))
            }
        };
        let service = ServiceHandle(raw);
        let status = Self::query_status(service.raw())?;
        Ok(map_service_state(status.dwCurrentState.0))
    }

    /// Reads the configured binary path and returns its executable portion.
    pub fn query_binary_path() -> Option<String> {
        let result = (|| -> Result<Option<String>, InstallerError> {
            let scm = Self::open_scm(SC_MANAGER_CONNECT)?;
            let raw =
                match Self::open_service_raw(scm.raw(), Self::SERVICE_NAME, SERVICE_QUERY_CONFIG) {
                    Ok(h) => h,
                    Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST => return Ok(None),
                    Err(err) => {
                        return Err(win_error(
                            err,
                            &format!("Unable to query service '{}'.", Self::SERVICE_NAME),
                        ))
                    }
                };
            let service = ServiceHandle(raw);
            Self::query_binary_path_handle(&service.raw())
        })();
        result.ok().flatten()
    }

    fn query_binary_path_handle(service: &SC_HANDLE) -> Result<Option<String>, InstallerError> {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(*service, None, 0, &mut needed) };
        if needed == 0 {
            return Ok(None);
        }

        let words = ((needed as usize) + 7) / 8;
        let mut buffer: Vec<u64> = vec![0u64; words.max(1)];
        let ptr = buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        if let Err(err) = unsafe { QueryServiceConfigW(*service, Some(ptr), needed, &mut needed) } {
            return Err(win_error(
                err,
                &format!(
                    "QueryServiceConfigW failed for service '{}'.",
                    Self::SERVICE_NAME
                ),
            ));
        }

        let cfg = unsafe { std::ptr::read(ptr) };
        if cfg.lpBinaryPathName.is_null() {
            return Ok(None);
        }
        let text = unsafe { cfg.lpBinaryPathName.to_string() }.ok();
        Ok(Self::parse_executable_path_from_binary_path(text.as_deref()))
    }

    /// Sends `SERVICE_CONTROL_STOP` when running; a missing service is treated
    /// as already stopped.
    pub fn stop_if_running() -> Result<(), InstallerError> {
        let scm = Self::open_scm(SC_MANAGER_CONNECT)?;
        let raw = match Self::open_service_raw(scm.raw(), Self::SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS)
        {
            Ok(h) => h,
            Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST => return Ok(()),
            Err(err) => {
                return Err(win_error(
                    err,
                    &format!("Unable to open service '{}' to stop.", Self::SERVICE_NAME),
                ))
            }
        };
        let service = ServiceHandle(raw);
        Self::stop_and_wait(service.raw(), STOP_TIMEOUT)
    }

    /// Extracts the executable path from a service binary path string.
    pub fn parse_executable_path_from_binary_path(binary_path_name: Option<&str>) -> Option<String> {
        let raw = binary_path_name?;
        if raw.trim().is_empty() {
            return None;
        }

        let trimmed = raw.trim_start();
        let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
            match rest.find('"') {
                Some(end) => &rest[..end],
                None => rest,
            }
        } else {
            match trimmed.find(|c| c == ' ' || c == '\t') {
                Some(space) => &trimmed[..space],
                None => trimmed,
            }
        };

        if candidate.is_empty() || candidate == "\"\"" {
            return None;
        }

        match std::path::absolute(candidate) {
            Ok(full) => Some(full.to_string_lossy().into_owned()),
            Err(_) => Some(candidate.to_string()),
        }
    }

    fn normalize_executable_path(exe_path: &str) -> Result<String, InstallerError> {
        if exe_path.trim().is_empty() {
            return Err(InstallerError::InvalidArgument(
                "The service executable path is not valid.".to_string(),
            ));
        }
        let full = std::path::absolute(exe_path).map_err(|_| {
            InstallerError::InvalidArgument("The service executable path is not valid.".to_string())
        })?;
        if !full.is_file() {
            return Err(InstallerError::FileNotFound(full.to_string_lossy().into_owned()));
        }
        Ok(full.to_string_lossy().into_owned())
    }

    fn open_scm(access: u32) -> Result<ScManagerHandle, InstallerError> {
        match unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) } {
            Ok(handle) => Ok(ScManagerHandle(handle)),
            Err(err) => Err(win_error(
                err,
                "OpenSCManagerW failed; administrator rights are required for service installation.",
            )),
        }
    }

    fn open_service_raw(
        scm: SC_HANDLE,
        service_name: &str,
        access: u32,
    ) -> Result<SC_HANDLE, WinError> {
        let name_w = to_wide(service_name);
        unsafe { OpenServiceW(scm, PCWSTR::from_raw(name_w.as_ptr()), access) }
    }

    fn create_service(scm: SC_HANDLE, binary_path: &str) -> Result<SC_HANDLE, InstallerError> {
        let service_w = to_wide(Self::SERVICE_NAME);
        let display_w = to_wide(Self::DISPLAY_NAME);
        let binary_w = to_wide(binary_path);
        let account_w = to_wide(Self::ACCOUNT_NAME);
        unsafe {
            CreateServiceW(
                scm,
                PCWSTR::from_raw(service_w.as_ptr()),
                PCWSTR::from_raw(display_w.as_ptr()),
                SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR::from_raw(binary_w.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::from_raw(account_w.as_ptr()),
                PCWSTR::null(),
            )
        }
        .map_err(|err| {
            win_error(
                err,
                &format!("Unable to create service '{}'.", Self::SERVICE_NAME),
            )
        })
    }

    fn query_status(service: SC_HANDLE) -> Result<SERVICE_STATUS_PROCESS, InstallerError> {
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut bytes_needed = 0u32;
        let slice = unsafe {
            std::slice::from_raw_parts_mut(
                &mut status as *mut SERVICE_STATUS_PROCESS as *mut u8,
                size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        if let Err(err) = unsafe {
            QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                Some(slice),
                &mut bytes_needed,
            )
        } {
            return Err(win_error(
                err,
                &format!(
                    "QueryServiceStatusEx failed for service '{}'.",
                    Self::SERVICE_NAME
                ),
            ));
        }
        Ok(status)
    }

    fn stop_and_wait(service: SC_HANDLE, timeout: Duration) -> Result<(), InstallerError> {
        let status = Self::query_status(service)?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }

        let started = Instant::now();
        let mut control_sent = false;

        while started.elapsed() < timeout {
            let status = Self::query_status(service)?;
            if status.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }

            if !control_sent && status.dwCurrentState != SERVICE_STOP_PENDING {
                let mut control_status = SERVICE_STATUS::default();
                match unsafe {
                    ControlService(service, SERVICE_CONTROL_STOP, &mut control_status)
                } {
                    Ok(()) => control_sent = true,
                    Err(err) => {
                        let code = win32_code(&err);
                        if code == ERROR_SERVICE_NOT_ACTIVE {
                            return Ok(());
                        }
                        if code != ERROR_SERVICE_CANNOT_ACCEPT_CONTROL {
                            return Err(win_error(
                                err,
                                &format!("Unable to stop service '{}'.", Self::SERVICE_NAME),
                            ));
                        }
                        // START_PENDING: retry until the timeout budget expires.
                    }
                }
            }

            std::thread::sleep(Duration::from_millis(100));
        }

        Err(InstallerError::Timeout(format!(
            "Service '{}' did not stop within {} seconds.",
            Self::SERVICE_NAME,
            timeout.as_secs()
        )))
    }
}

/// Maps an SCM `dwCurrentState` value to the coarse service state.
pub fn map_service_state(current_state: u32) -> ServiceState {
    match current_state {
        1 => ServiceState::Stopped,
        2 => ServiceState::StartPending,
        3 => ServiceState::StopPending,
        4 => ServiceState::Running,
        5 => ServiceState::StartPending,
        6 => ServiceState::StopPending,
        7 => ServiceState::Stopped,
        _ => ServiceState::Stopped,
    }
}

fn run_netsh(arguments: &str) -> bool {
    let system_dir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let netsh_path = Path::new(&system_dir).join("System32").join("netsh.exe");
    let mut command = Command::new(netsh_path);
    use std::os::windows::process::CommandExt;
    command
        .raw_arg(arguments)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if started.elapsed() >= Duration::from_secs(5) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
}
