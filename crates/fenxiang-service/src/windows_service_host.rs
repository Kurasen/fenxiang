//! Port of `Fenxiang.App/Service/WindowsServiceHost.cs`.
//!
//! Native Windows Service host built on `StartServiceCtrlDispatcherW`,
//! `RegisterServiceCtrlHandlerExW` and `SetServiceStatus`.

use std::ffi::c_void;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use windows::core::{Error as WinError, PCWSTR, PWSTR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::service_installer::{win32_code, ServiceInstaller};
use crate::CancellationToken;

const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
const START_PENDING_WAIT_HINT_MS: u32 = 5_000;
const STOP_PENDING_WAIT_HINT_MS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceHostError {
    InvalidState(String),
    Win32 { code: u32, message: String },
}

impl fmt::Display for ServiceHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceHostError::InvalidState(m) => f.write_str(m),
            ServiceHostError::Win32 { code, message } => {
                write!(f, "{} (win32 error {})", message, code)
            }
        }
    }
}

impl std::error::Error for ServiceHostError {}

type MainLoopFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type MainLoopFn =
    Arc<dyn Fn(CancellationToken) -> MainLoopFuture + Send + Sync + 'static>;

struct ControlState {
    status_handle: Option<usize>,
    cancellation: Option<CancellationToken>,
    current_state: u32,
    checkpoint: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    stop_requested: bool,
}

struct HostState {
    main_loop: MainLoopFn,
    control: Mutex<ControlState>,
}

impl HostState {
    fn new_state() -> ControlState {
        ControlState {
            status_handle: None,
            cancellation: None,
            current_state: SERVICE_STOPPED.0,
            checkpoint: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            stop_requested: false,
        }
    }
}

static ACTIVE_HOST: Mutex<Option<Arc<HostState>>> = Mutex::new(None);

fn active_host() -> Option<Arc<HostState>> {
    ACTIVE_HOST.lock().ok().and_then(|guard| guard.clone())
}

struct ActiveHostGuard;

impl Drop for ActiveHostGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = ACTIVE_HOST.lock() {
            *guard = None;
        }
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn handle_to_usize(handle: SERVICE_STATUS_HANDLE) -> usize {
    handle.0 as usize
}

fn win_host_error(err: WinError, message: &str) -> ServiceHostError {
    ServiceHostError::Win32 {
        code: win32_code(&err),
        message: message.to_string(),
    }
}

/// Win32 status transition helper shared by the SCM callbacks and tests.
pub fn service_status_snapshot(
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: windows::Win32::System::Services::ENUM_SERVICE_TYPE(service_type),
        dwCurrentState: SERVICE_STATUS_CURRENT_STATE(current_state),
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: service_specific_exit_code,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    }
}

/// Native Windows Service host.
pub struct WindowsServiceHost {
    state: Arc<HostState>,
}

impl WindowsServiceHost {
    /// Service key name registered with the SCM.
    pub const SERVICE_NAME: &'static str = ServiceInstaller::SERVICE_NAME;

    pub fn new<F, Fut>(main_loop: F) -> Self
    where
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let main_loop: MainLoopFn = Arc::new(move |token| Box::pin(main_loop(token)));
        Self {
            state: Arc::new(HostState {
                main_loop,
                control: Mutex::new(HostState::new_state()),
            }),
        }
    }

    /// Blocks on `StartServiceCtrlDispatcherW` until the SCM stops the service.
    pub fn run(&self) -> Result<(), ServiceHostError> {
        {
            let mut slot = ACTIVE_HOST
                .lock()
                .map_err(|_| ServiceHostError::InvalidState("service host registry poisoned".to_string()))?;
            if slot.is_some() {
                return Err(ServiceHostError::InvalidState(
                    "A WindowsServiceHost is already dispatching in this process.".to_string(),
                ));
            }
            *slot = Some(self.state.clone());
        }
        let _guard = ActiveHostGuard;

        let mut service_name = to_wide(Self::SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR::from_raw(service_name.as_mut_ptr()),
                lpServiceProc: Some(service_main_callback),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];

        match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
            Ok(()) => Ok(()),
            Err(err) => Err(win_host_error(
                err,
                "StartServiceCtrlDispatcherW failed; the process was not started by the Windows Service Control Manager.",
            )),
        }
    }
}

/// One-shot convenience wrapper around [`WindowsServiceHost::run`].
pub fn run_service<F, Fut>(main_loop: F) -> Result<(), ServiceHostError>
where
    F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    WindowsServiceHost::new(main_loop).run()
}

unsafe extern "system" fn service_main_callback(_argc: u32, _argv: *mut PWSTR) {
    let Some(state) = active_host() else {
        return;
    };

    let cancellation = CancellationToken::new();
    if let Ok(mut control) = state.control.lock() {
        control.cancellation = Some(cancellation.clone());
    }

    let service_name = to_wide(ServiceInstaller::SERVICE_NAME);
    let status_handle = match unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR::from_raw(service_name.as_ptr()),
            Some(handle_control),
            None,
        )
    } {
        Ok(handle) if !handle.is_invalid() => handle,
        _ => return,
    };

    if let Ok(mut control) = state.control.lock() {
        control.status_handle = Some(handle_to_usize(status_handle));
        control.current_state = SERVICE_START_PENDING.0;
        control.checkpoint = 1;
        report_status(
            handle_to_usize(status_handle),
            &control,
            SERVICE_START_PENDING.0,
            0,
            1,
            START_PENDING_WAIT_HINT_MS,
        );
    }

    let run_loop = if let Ok(mut control) = state.control.lock() {
        if !control.stop_requested {
            control.current_state = SERVICE_RUNNING.0;
            control.checkpoint = 0;
            report_status(
                handle_to_usize(status_handle),
                &control,
                SERVICE_RUNNING.0,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
            );
            true
        } else {
            false
        }
    } else {
        false
    };

    if run_loop {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    runtime.block_on((state.main_loop)(cancellation.clone()));
                    true
                }
                Err(_) => false,
            }
        }));
        let ok = outcome.unwrap_or(false);
        if !ok {
            if let Ok(mut control) = state.control.lock() {
                control.win32_exit_code = ERROR_SERVICE_SPECIFIC_ERROR;
                control.service_specific_exit_code = 1;
            }
        }
    }

    if let Ok(mut control) = state.control.lock() {
        if let Some(handle) = control.status_handle.take() {
            control.current_state = SERVICE_STOPPED.0;
            control.checkpoint = 0;
            report_status(handle, &control, SERVICE_STOPPED.0, 0, 0, 0);
        }
        control.cancellation = None;
    };
}

unsafe extern "system" fn handle_control(
    control_code: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let Some(state) = active_host() else {
        return 0;
    };

    match control_code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let cancellation = {
                let Ok(mut control) = state.control.lock() else {
                    return 0;
                };
                if control.stop_requested || control.current_state == SERVICE_STOPPED.0 {
                    return 0;
                }
                control.stop_requested = true;
                control.current_state = SERVICE_STOP_PENDING.0;
                control.checkpoint = control.checkpoint.max(1) + 1;
                if let Some(handle) = control.status_handle {
                    report_status(
                        handle,
                        &control,
                        SERVICE_STOP_PENDING.0,
                        0,
                        control.checkpoint,
                        STOP_PENDING_WAIT_HINT_MS,
                    );
                }
                control.cancellation.clone()
            };
            if let Some(token) = cancellation {
                token.cancel();
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => {
            if let Ok(control) = state.control.lock() {
                let accepted = if control.current_state == SERVICE_RUNNING.0 {
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
                } else {
                    0
                };
                if let Some(handle) = control.status_handle {
                    report_status(
                        handle,
                        &control,
                        control.current_state,
                        accepted,
                        control.checkpoint,
                        0,
                    );
                }
            };
            0
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report_status(
    handle: usize,
    control: &ControlState,
    state: u32,
    controls_accepted: u32,
    checkpoint: u32,
    wait_hint: u32,
) {
    let handle = SERVICE_STATUS_HANDLE(handle as *mut c_void);
    if handle.is_invalid() {
        return;
    }
    let status = service_status_snapshot(
        SERVICE_WIN32_OWN_PROCESS.0,
        state,
        controls_accepted,
        control.win32_exit_code,
        control.service_specific_exit_code,
        checkpoint,
        wait_hint,
    );
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_matches_installer() {
        assert_eq!(WindowsServiceHost::SERVICE_NAME, ServiceInstaller::SERVICE_NAME);
    }

    #[test]
    fn status_snapshot_preserves_fields() {
        let status = service_status_snapshot(16, 4, 5, 0, 0, 0, 0);
        assert_eq!(status.dwServiceType.0, 16);
        assert_eq!(status.dwCurrentState.0, 4);
        assert_eq!(status.dwControlsAccepted, 5);
    }
}
