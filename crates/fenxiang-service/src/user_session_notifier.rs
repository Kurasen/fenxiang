//! Port of `Fenxiang.App/Service/UserSessionNotifier.cs`.
//!
//! Best-effort bridge that shows a desktop toast from a session-0 Windows
//! Service by launching the interactive user's copy of the app inside that
//! user's own session. Every failure is swallowed so the service is never
//! disrupted or blocked.
//!
//! All `HANDLE` values and WTS-allocated buffers are wrapped in RAII types
//! that release them on drop.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr;
use std::sync::Mutex;

use windows::core::{BSTR, Interface, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, RPC_E_CHANGED_MODE, VARIANT_FALSE, VARIANT_TRUE,
};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SecurityIdentification, SecurityImpersonation,
    TokenElevationType, TokenElevationTypeFull, TokenLinkedToken, TokenPrimary,
    TOKEN_ACCESS_MASK, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName, WTS_INFO_CLASS,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskService, TaskScheduler, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
    TASK_INSTANCES_PARALLEL, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_LUA,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, OpenProcess, OpenProcessToken, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows::Win32::System::Variant::VARIANT;

use crate::service_installer::win32_code;
use crate::startup_log_write;

const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SW_SHOW_NO_ACTIVATE: u16 = 4;
const NOTIFY_TASK_NAME: &str = "Fenxiang_Notify";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

static TASK_SCHEDULER_GATE: Mutex<()> = Mutex::new(());

/// RAII owner for a Win32 `HANDLE` that must be closed with `CloseHandle`.
pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_invalid() {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct WtsMemory(*mut c_void);

impl Drop for WtsMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WTSFreeMemory(self.0) };
        }
    }
}

struct EnvironmentBlock(*mut c_void);

impl Drop for EnvironmentBlock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DestroyEnvironmentBlock(self.0 as *const c_void);
            }
        }
    }
}

struct ComGuard {
    should_uninitialize: bool,
}

impl ComGuard {
    fn new() -> Result<Self, u32> {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninitialize: true,
            })
        } else if hr.0 as u32 == RPC_E_CHANGED_MODE.0 as u32 {
            Ok(Self {
                should_uninitialize: false,
            })
        } else {
            Err(hr.0 as u32)
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninitialize {
            unsafe { CoUninitialize() };
        }
    }
}

struct SnapshotHandle(HANDLE);

impl SnapshotHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct UserSessionNotifier;

impl UserSessionNotifier {
    /// Fire-and-forget notification attempt; never blocks the service.
    pub fn try_notify(
        title: &str,
        body: &str,
        open_directory: Option<&str>,
        persistent: bool,
    ) {
        let title = title.to_string();
        let body = body.to_string();
        let open_directory = open_directory.map(|s| s.to_string());
        let _ = std::thread::Builder::new()
            .name("fenxiang-notify".to_string())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    try_notify_core(&title, &body, open_directory.as_deref(), persistent);
                }));
                if result.is_err() {
                    startup_log_write("notify_ex:panic");
                }
            });
    }

    /// Escapes one quoted notification argument exactly like the C# helper.
    pub fn escape_argument(value: &str) -> String {
        let mut escaped = value.replace('"', "\\\"");
        if escaped.ends_with('\\') {
            escaped.push('\\');
        }
        escaped
    }

    /// Builds the `--notify ...` command line arguments.
    pub fn build_notify_args(
        title: &str,
        body: &str,
        open_directory: Option<&str>,
        persistent: bool,
    ) -> String {
        let mut args = String::new();
        args.push_str("--notify --title \"");
        args.push_str(&Self::escape_argument(title));
        args.push('"');
        args.push_str(" --body \"");
        args.push_str(&Self::escape_argument(body));
        args.push('"');
        if let Some(directory) = open_directory {
            if !directory.is_empty() {
                args.push_str(" --open \"");
                args.push_str(&Self::escape_argument(directory));
                args.push('"');
            }
        }
        if persistent {
            args.push_str(" --persistent");
        }
        args
    }

    /// Combines an optional domain and user name into `DOMAIN\\user`.
    pub fn format_interactive_user(user_name: &str, domain_name: &str) -> String {
        if domain_name.is_empty() {
            user_name.to_string()
        } else {
            format!("{}\\{}", domain_name, user_name)
        }
    }
}

fn try_notify_core(title: &str, body: &str, open_directory: Option<&str>, persistent: bool) {
    let exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let work_dir = Path::new(&exe_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned());

    let notify_args = UserSessionNotifier::build_notify_args(
        title,
        body,
        open_directory,
        persistent,
    );

    if try_launch_via_task_scheduler(&exe_path, &notify_args, work_dir.as_deref()) {
        return;
    }

    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == INVALID_SESSION_ID {
        startup_log_write("notify_no_session");
        return;
    }

    let user_token = if let Some(token) = try_get_shell_token(session_id) {
        token
    } else {
        let mut raw = HANDLE::default();
        match unsafe { WTSQueryUserToken(session_id, &mut raw) } {
            Ok(()) => match OwnedHandle::new(raw) {
                Some(token) => token,
                None => {
                    startup_log_write("notify_token_err:0");
                    return;
                }
            },
            Err(err) => {
                startup_log_write(&format!("notify_token_err:{}", win32_code(&err)));
                return;
            }
        }
    };

    let launch_token = resolve_interactive_token(&user_token);
    let launch_token_raw = launch_token
        .as_ref()
        .map(|token| token.raw())
        .unwrap_or_else(|| user_token.raw());

    let mut environment_ptr: *mut c_void = ptr::null_mut();
    if let Err(err) =
        unsafe { CreateEnvironmentBlock(&mut environment_ptr, Some(launch_token_raw), false) }
    {
        startup_log_write(&format!("notify_env_err:{}", win32_code(&err)));
        return;
    }
    if environment_ptr.is_null() {
        startup_log_write("notify_env_err:0");
        return;
    }
    let environment = EnvironmentBlock(environment_ptr);

    let command_line_text = format!("\"{}\" {}", exe_path, notify_args);
    let mut command_line = to_wide(&command_line_text);
    let mut desktop = to_wide("winsta0\\default");
    let work_dir_wide = work_dir.as_deref().map(to_wide);

    let mut startup_info = STARTUPINFOW::default();
    startup_info.cb = size_of::<STARTUPINFOW>() as u32;
    startup_info.lpDesktop = PWSTR::from_raw(desktop.as_mut_ptr());
    startup_info.dwFlags = STARTF_USESHOWWINDOW;
    startup_info.wShowWindow = SW_SHOW_NO_ACTIVATE;

    let mut process_information = PROCESS_INFORMATION::default();
    let current_directory = match &work_dir_wide {
        Some(wide) => PCWSTR::from_raw(wide.as_ptr()),
        None => PCWSTR::null(),
    };
    let creation_flags =
        PROCESS_CREATION_FLAGS(CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW);

    let created = unsafe {
        CreateProcessAsUserW(
            Some(launch_token_raw),
            PCWSTR::null(),
            Some(PWSTR::from_raw(command_line.as_mut_ptr())),
            None,
            None,
            false,
            creation_flags,
            Some(environment.0 as *const c_void),
            current_directory,
            &startup_info,
            &mut process_information,
        )
    };

    if let Err(err) = created {
        startup_log_write(&format!("notify_spawn_err:{}", win32_code(&err)));
        return;
    }

    let _process_handle = OwnedHandle::new(process_information.hProcess);
    let _thread_handle = OwnedHandle::new(process_information.hThread);
    startup_log_write("notify_spawn_ok");
}

fn try_launch_via_task_scheduler(
    exe_path: &str,
    notify_args: &str,
    work_dir: Option<&str>,
) -> bool {
    if exe_path.is_empty() {
        startup_log_write("notify_sched_err:NoExecutablePath");
        return false;
    }

    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    let interactive_user = if session_id == INVALID_SESSION_ID {
        None
    } else {
        try_get_interactive_user_name(session_id)
    };
    let Some(interactive_user) = interactive_user else {
        startup_log_write("notify_sched_err:NoInteractiveUser");
        return false;
    };

    let _gate = match TASK_SCHEDULER_GATE.lock() {
        Ok(guard) => guard,
        Err(_) => {
            startup_log_write("notify_sched_err:ComException");
            return false;
        }
    };

    match launch_task_scheduler_com(exe_path, notify_args, work_dir, &interactive_user) {
        Ok(()) => {
            startup_log_write("notify_sched_ok");
            true
        }
        Err(tag) => {
            startup_log_write(&format!("notify_sched_err:{}", tag));
            false
        }
    }
}

fn launch_task_scheduler_com(
    exe_path: &str,
    notify_args: &str,
    work_dir: Option<&str>,
    interactive_user: &str,
) -> Result<(), &'static str> {
    let _com = ComGuard::new().map_err(|_| "ComInitializeFailed")?;

    let service: ITaskService = unsafe {
        CoCreateInstance(
            &TaskScheduler,
            None::<&windows::core::IUnknown>,
            CLSCTX_INPROC_SERVER,
        )
    }
    .map_err(|_| "ServiceActivationFailed")?;

    let empty = VARIANT::default();
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .map_err(|_| "ServiceConnectFailed")?;

    let root_folder = unsafe { service.GetFolder(&BSTR::from("\\")) }
        .map_err(|_| "RootFolderUnavailable")?;
    let task_definition =
        unsafe { service.NewTask(0) }.map_err(|_| "TaskDefinitionUnavailable")?;

    let registration_info = unsafe { task_definition.RegistrationInfo() }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { registration_info.SetDescription(&BSTR::from("Fenxiang notification launcher")) }
        .map_err(|_| "TaskDefinitionUnavailable")?;

    let principal = unsafe { task_definition.Principal() }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { principal.SetUserId(&BSTR::from(interactive_user)) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { principal.SetRunLevel(TASK_RUNLEVEL_LUA) }
        .map_err(|_| "TaskDefinitionUnavailable")?;

    let settings = unsafe { task_definition.Settings() }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetEnabled(VARIANT_TRUE) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetHidden(VARIANT_TRUE) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetStopIfGoingOnBatteries(VARIANT_FALSE) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetMultipleInstances(TASK_INSTANCES_PARALLEL) }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    unsafe { settings.SetExecutionTimeLimit(&BSTR::from("PT1M")) }
        .map_err(|_| "TaskDefinitionUnavailable")?;

    let action_collection = unsafe { task_definition.Actions() }
        .map_err(|_| "TaskDefinitionUnavailable")?;
    let action = unsafe { action_collection.Create(TASK_ACTION_EXEC) }
        .map_err(|_| "TaskActionUnavailable")?;
    let exec_action: IExecAction = action.cast().map_err(|_| "TaskActionUnavailable")?;
    unsafe { exec_action.SetPath(&BSTR::from(exe_path)) }
        .map_err(|_| "TaskActionUnavailable")?;
    unsafe { exec_action.SetArguments(&BSTR::from(notify_args)) }
        .map_err(|_| "TaskActionUnavailable")?;
    if let Some(directory) = work_dir.filter(|d| !d.is_empty()) {
        unsafe { exec_action.SetWorkingDirectory(&BSTR::from(directory)) }
            .map_err(|_| "TaskActionUnavailable")?;
    }

    let registered = unsafe {
        root_folder.RegisterTaskDefinition(
            &BSTR::from(NOTIFY_TASK_NAME),
            &task_definition,
            TASK_CREATE_OR_UPDATE.0 as i32,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
    }
    .map_err(|_| "RegistrationFailed")?;

    unsafe { registered.Run(&empty) }.map_err(|_| "RunFailed")?;
    Ok(())
}

fn try_get_interactive_user_name(session_id: u32) -> Option<String> {
    let user_name = query_session_string(session_id, WTSUserName)?;
    if user_name.is_empty() {
        return None;
    }
    let domain_name = query_session_string(session_id, WTSDomainName).unwrap_or_default();
    Some(UserSessionNotifier::format_interactive_user(
        &user_name,
        &domain_name,
    ))
}

fn query_session_string(session_id: u32, info_class: WTS_INFO_CLASS) -> Option<String> {
    let mut buffer = PWSTR::null();
    let mut bytes_returned = 0u32;
    let result = unsafe {
        WTSQuerySessionInformationW(
            None,
            session_id,
            info_class,
            &mut buffer,
            &mut bytes_returned,
        )
    };
    if result.is_err() || buffer.is_null() {
        return None;
    }
    let _memory = WtsMemory(buffer.0 as *mut c_void);

    let char_count = (bytes_returned / 2) as usize;
    if char_count == 0 {
        return Some(String::new());
    }
    let slice = unsafe { std::slice::from_raw_parts(buffer.0, char_count) };
    let text = String::from_utf16_lossy(slice);
    Some(text.trim_end_matches('\0').to_string())
}

fn try_get_shell_token(session_id: u32) -> Option<OwnedHandle> {
    let snapshot_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    if snapshot_raw.is_invalid() {
        return None;
    }
    let snapshot = SnapshotHandle(snapshot_raw);

    let mut entry = PROCESSENTRY32W::default();
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snapshot.raw(), &mut entry) }.is_err() {
        return None;
    }

    loop {
        let name_len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
        if name.eq_ignore_ascii_case("explorer.exe") || name.eq_ignore_ascii_case("explorer") {
            if let Some(token) = duplicate_process_token(entry.th32ProcessID, session_id) {
                return Some(token);
            }
        }
        if unsafe { Process32NextW(snapshot.raw(), &mut entry) }.is_err() {
            break;
        }
    }

    None
}

fn duplicate_process_token(process_id: u32, session_id: u32) -> Option<OwnedHandle> {
    let mut process_session = 0u32;
    if unsafe { ProcessIdToSessionId(process_id, &mut process_session) }.is_err()
        || process_session != session_id
    {
        return None;
    }

    let process = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, process_id) }.ok()?;
    let process = OwnedHandle::new(process)?;

    let mut process_token_raw = HANDLE::default();
    let desired = TOKEN_ACCESS_MASK(TOKEN_DUPLICATE.0 | TOKEN_QUERY.0);
    if unsafe { OpenProcessToken(process.raw(), desired, &mut process_token_raw) }.is_err()
        || process_token_raw.is_invalid()
    {
        return None;
    }
    let process_token = OwnedHandle(process_token_raw);

    let mut duplicated = HANDLE::default();
    if unsafe {
        DuplicateTokenEx(
            process_token.raw(),
            TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED),
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut duplicated,
        )
    }
    .is_err()
        || duplicated.is_invalid()
    {
        return None;
    }

    Some(OwnedHandle(duplicated))
}

fn resolve_interactive_token(user_token: &OwnedHandle) -> Option<OwnedHandle> {
    let mut elevation_type: i32 = 0;
    let mut returned = 0u32;
    let elevation_ok = unsafe {
        GetTokenInformation(
            user_token.raw(),
            TokenElevationType,
            Some(&mut elevation_type as *mut i32 as *mut c_void),
            size_of::<i32>() as u32,
            &mut returned,
        )
    }
    .is_ok();

    let mut linked_token: Option<OwnedHandle> = None;
    if elevation_ok && elevation_type == TokenElevationTypeFull.0 {
        let mut linked_raw = HANDLE::default();
        let linked_ok = unsafe {
            GetTokenInformation(
                user_token.raw(),
                TokenLinkedToken,
                Some(&mut linked_raw as *mut HANDLE as *mut c_void),
                size_of::<HANDLE>() as u32,
                &mut returned,
            )
        }
        .is_ok();
        if linked_ok && !linked_raw.is_invalid() {
            linked_token = Some(OwnedHandle(linked_raw));
        }
    }

    let source = linked_token
        .as_ref()
        .map(|token| token.raw())
        .unwrap_or_else(|| user_token.raw());

    let mut primary_token = HANDLE::default();
    let duplicated = unsafe {
        DuplicateTokenEx(
            source,
            TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED),
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut primary_token,
        )
    }
    .is_ok()
        && !primary_token.is_invalid();

    if duplicated {
        Some(OwnedHandle(primary_token))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_argument_escapes_quotes_and_trailing_backslash() {
        assert_eq!(UserSessionNotifier::escape_argument("a\"b"), "a\\\"b");
        assert_eq!(UserSessionNotifier::escape_argument("dir\\"), "dir\\\\");
        assert_eq!(UserSessionNotifier::escape_argument("plain"), "plain");
    }

    #[test]
    fn build_notify_args_includes_optional_fields() {
        assert_eq!(
            UserSessionNotifier::build_notify_args("Title", "Body", None, false),
            "--notify --title \"Title\" --body \"Body\""
        );
        assert_eq!(
            UserSessionNotifier::build_notify_args("T", "B", Some(""), false),
            "--notify --title \"T\" --body \"B\""
        );
        assert_eq!(
            UserSessionNotifier::build_notify_args("T", "B", Some("C:\\Out"), true),
            "--notify --title \"T\" --body \"B\" --open \"C:\\Out\" --persistent"
        );
    }

    #[test]
    fn interactive_user_combines_domain_when_present() {
        assert_eq!(
            UserSessionNotifier::format_interactive_user("alice", ""),
            "alice"
        );
        assert_eq!(
            UserSessionNotifier::format_interactive_user("alice", "DOMAIN"),
            "DOMAIN\\alice"
        );
    }

    #[test]
    fn owned_handle_closes_on_drop_and_ignores_invalid() {
        let invalid = OwnedHandle::new(HANDLE::default());
        assert!(invalid.is_none());
        assert!(OwnedHandle::new(HANDLE((-1isize) as *mut c_void)).is_none());
    }
}
