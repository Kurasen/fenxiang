//! Stage 4B minimal Win32 tray for Fenxiang.
//!
//! Owns the named single-instance mutex, a hidden message-only-style window,
//! the `Shell_NotifyIconW` tray icon, the loopback web settings server and the
//! Explorer shell-send pipe listener. Every Win32 handle is wrapped in an RAII
//! newtype and released on drop.

use crate::dialogs;
use crate::shell_send_pipe::{ShellSendIpcServer, ShellSendPipe};
use crate::startup_log;
use crate::web_ui::{self, StartedWebUi, WebBackend};

const TRAY_ICON_ID: u32 = 1;
const WM_TRAY_ICON: u32 = 0x8000 + 1; // WM_APP + 1
const MENU_ID_OPEN: u32 = 1001;
const MENU_ID_MODEM: u32 = 1003;
const MENU_ID_EXIT: u32 = 1004;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModemMenuAction {
    Disconnect,
    Connect,
    Bind,
}

/// Pure menu-label decision for the tray modem entry.
fn modem_menu_action(state: &str, bound: bool) -> ModemMenuAction {
    if state == "connected" || state == "connecting" {
        ModemMenuAction::Disconnect
    } else if bound {
        ModemMenuAction::Connect
    } else {
        ModemMenuAction::Bind
    }
}

fn modem_menu_label(state: &str, bound: bool) -> &'static str {
    match modem_menu_action(state, bound) {
        ModemMenuAction::Disconnect => "断开通信共享",
        ModemMenuAction::Connect => "开启通信共享",
        ModemMenuAction::Bind => "通信共享（未绑定）",
    }
}

pub fn run_tray(
    shell_send_paths: Option<Vec<String>>,
    service_mode: bool,
    startup_hint: Option<&str>,
) -> i32 {
    #[cfg(windows)]
    {
        windows_tray::run(shell_send_paths, service_mode, startup_hint)
    }
    #[cfg(not(windows))]
    {
        let _ = (shell_send_paths, service_mode, startup_hint);
        startup_log::write("tray_platform_unsupported");
        1
    }
}

#[cfg(windows)]
mod windows_tray {
    use super::*;
    use std::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM,
        LRESULT, WPARAM,
    };
    use windows::Win32::Graphics::Gdi::HBRUSH;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CopyIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW,
        LoadCursorW, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenu,
        TranslateMessage, CREATESTRUCTW, GWLP_USERDATA, HICON, HMENU, IDC_ARROW, IDI_APPLICATION,
        IMAGE_ICON, LR_DEFAULTSIZE, MF_STRING, MSG, TPM_NONOTIFY, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND,
        WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NCCREATE, WM_NULL, WM_RBUTTONUP,
        WNDCLASSW, WNDCLASS_STYLES,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // -- RAII handle wrappers ------------------------------------------------

    struct SingleInstanceGuard(HANDLE);

    impl SingleInstanceGuard {
        fn acquire() -> Result<Option<Self>, ()> {
            let name = wide("Local\\Fenxiang_SingleInstance");
            match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
                Ok(handle) => {
                    let already_exists =
                        unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
                    if already_exists {
                        drop(Self(handle));
                        Ok(None)
                    } else {
                        Ok(Some(Self(handle)))
                    }
                }
                Err(_) => Err(()),
            }
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct HwndGuard(HWND);

    impl Drop for HwndGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }

    struct HmenuGuard(HMENU);

    impl Drop for HmenuGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DestroyMenu(self.0);
                }
            }
        }
    }

    struct HiconGuard {
        handle: HICON,
        owned: bool,
    }

    impl HiconGuard {
        fn raw(&self) -> HICON {
            self.handle
        }
    }

    impl Drop for HiconGuard {
        fn drop(&mut self) {
            if self.owned && !self.handle.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(self.handle);
                }
            }
        }
    }

    struct NotifyIconGuard {
        data: NOTIFYICONDATAW,
        visible: bool,
    }

    impl NotifyIconGuard {
        fn add(hwnd: HWND, icon: HICON, callback_message: u32, tip: &str) -> Option<Self> {
            let mut data = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_ICON_ID,
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: callback_message,
                hIcon: icon,
                ..Default::default()
            };
            let tip_units: Vec<u16> = tip.encode_utf16().take(127).collect();
            for (index, unit) in tip_units.iter().enumerate() {
                data.szTip[index] = *unit;
            }
            let added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool();
            if added {
                Some(Self {
                    data,
                    visible: true,
                })
            } else {
                None
            }
        }

        fn re_add(&mut self) {
            let added = unsafe { Shell_NotifyIconW(NIM_ADD, &self.data) }.as_bool();
            if !added {
                let modified = unsafe { Shell_NotifyIconW(NIM_MODIFY, &self.data) }.as_bool();
                self.visible = modified;
            } else {
                self.visible = true;
            }
        }
    }

    impl Drop for NotifyIconGuard {
        fn drop(&mut self) {
            if self.visible {
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &self.data);
                }
                self.visible = false;
            }
        }
    }

    // -- Tray state ----------------------------------------------------------

    struct TrayState {
        // Drop order matters: remove the notification icon while the window
        // still exists, release the icon, then destroy the window.
        notify: Option<NotifyIconGuard>,
        icon: Option<HiconGuard>,
        window: HwndGuard,
        taskbar_created_message: u32,
        web_ui: Option<StartedWebUi>,
        shell_pipe: Option<ShellSendIpcServer>,
        backend: WebBackend,
        runtime: tokio::runtime::Handle,
        settings_url: String,
        _single_instance: SingleInstanceGuard,
    }

    fn load_tray_icon(hinstance: HINSTANCE) -> HiconGuard {
        // Resource id 1 is embedded by build.rs from Fenxiang.App/Assets/app.ico.
        if let Ok(handle) = unsafe {
            LoadImageW(
                Some(hinstance),
                PCWSTR(1 as _),
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE,
            )
        } {
            return HiconGuard {
                handle: HICON(handle.0),
                owned: true,
            };
        }

        // Fallback to the system default application icon (copy so the guard
        // owns what it destroys).
        if let Ok(shared) = unsafe { LoadIconW(None, IDI_APPLICATION) } {
            if let Ok(copy) = unsafe { CopyIcon(shared) } {
                return HiconGuard {
                    handle: copy,
                    owned: true,
                };
            }
            return HiconGuard {
                handle: shared,
                owned: false,
            };
        }
        HiconGuard {
            handle: HICON::default(),
            owned: false,
        }
    }

    fn open_settings_url(state: &TrayState) {
        let _ = dialogs::open_url(&state.settings_url);
    }

    fn handle_command(state: &mut TrayState, hwnd: HWND, command: u32) {
        match command {
            MENU_ID_OPEN => open_settings_url(state),
            MENU_ID_MODEM => {
                let modem = state.backend.modem_status_with_timeout(300);
                match modem_menu_action(&modem.state, modem.bound) {
                    ModemMenuAction::Disconnect => {
                        let backend = state.backend.clone();
                        state.runtime.spawn(async move {
                            let body = match web_ui::modem_disconnect(&backend).await {
                                Ok(status) if !status.message.trim().is_empty() => status.message,
                                Ok(_) => "已断开通信共享。".to_string(),
                                Err(error) => format!("断开通信共享失败：{}", error),
                            };
                            let _ = crate::toast_notifier::NativeToastNotifier::try_show(
                                "Fenxiang", &body, None, false,
                            );
                        });
                    }
                    ModemMenuAction::Connect => {
                        let backend = state.backend.clone();
                        state.runtime.spawn(async move {
                            let body = match web_ui::modem_connect(&backend).await {
                                Ok(status) if !status.message.trim().is_empty() => status.message,
                                Ok(_) => "已开启通信共享。".to_string(),
                                Err(error) => format!("开启通信共享失败：{}", error),
                            };
                            let _ = crate::toast_notifier::NativeToastNotifier::try_show(
                                "Fenxiang", &body, None, false,
                            );
                        });
                    }
                    ModemMenuAction::Bind => {
                        let url = format!("{}#modem", state.settings_url);
                        let _ = dialogs::open_url(&url);
                    }
                }
            }
            MENU_ID_EXIT => unsafe {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            },
            _ => {}
        }
    }

    fn show_context_menu(state: &mut TrayState, hwnd: HWND) {
        let menu = match unsafe { CreatePopupMenu() } {
            Ok(menu) => HmenuGuard(menu),
            Err(_) => return,
        };
        let modem_status = state.backend.modem_status_with_timeout(300);
        let open = wide("打开设置");
        let modem = wide(modem_menu_label(&modem_status.state, modem_status.bound));
        let exit = wide("退出");
        unsafe {
            let _ = AppendMenuW(
                menu.0,
                MF_STRING,
                MENU_ID_OPEN as usize,
                PCWSTR(open.as_ptr()),
            );
            let _ = AppendMenuW(
                menu.0,
                MF_STRING,
                MENU_ID_MODEM as usize,
                PCWSTR(modem.as_ptr()),
            );
            let _ = AppendMenuW(
                menu.0,
                MF_STRING,
                MENU_ID_EXIT as usize,
                PCWSTR(exit.as_ptr()),
            );

            let mut point = windows::Win32::Foundation::POINT::default();
            let _ = GetCursorPos(&mut point);
            let _ = SetForegroundWindow(hwnd);
            let selected = TrackPopupMenu(
                menu.0,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                point.x,
                point.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let command = selected.0 as u32;
            if command != 0 {
                handle_command(state, hwnd, command);
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if message == WM_NCCREATE {
            let create = &*(lparam.0 as *const CREATESTRUCTW);
            let ptr = create.lpCreateParams as isize;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr);
            return LRESULT(1);
        }

        let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;
        if state_ptr.is_null() {
            return DefWindowProcW(hwnd, message, wparam, lparam);
        }
        let state = &mut *state_ptr;

        if state.taskbar_created_message != 0 && message == state.taskbar_created_message {
            if let Some(notify) = state.notify.as_mut() {
                notify.re_add();
            }
            return LRESULT(0);
        }

        match message {
            WM_TRAY_ICON => {
                match lparam.0 as u32 {
                    WM_LBUTTONDBLCLK => open_settings_url(state),
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_context_menu(state, hwnd),
                    _ => {}
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let command = (wparam.0 & 0xffff) as u32;
                handle_command(state, hwnd, command);
                LRESULT(0)
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }

    fn start_shell_pipe(
        backend: &WebBackend,
        runtime: &tokio::runtime::Handle,
    ) -> Option<ShellSendIpcServer> {
        let callback_backend = backend.clone();
        let callback_runtime = runtime.clone();
        match ShellSendIpcServer::new(move |batch: Vec<String>| {
            let backend = callback_backend.clone();
            let runtime = callback_runtime.clone();
            runtime.spawn(async move {
                let _ = web_ui::deliver_files(&backend, batch).await;
            });
        }) {
            Ok(server) => {
                startup_log::write("tray_shell_pipe_ready");
                Some(server)
            }
            Err(_) => {
                startup_log::write("tray_shell_pipe_failed");
                None
            }
        }
    }

    fn deliver_pending_paths(
        backend: &WebBackend,
        runtime: &tokio::runtime::Handle,
        paths: Vec<String>,
    ) {
        if paths.is_empty() {
            return;
        }
        let backend = backend.clone();
        runtime.spawn(async move {
            let _ = web_ui::deliver_files(&backend, paths).await;
        });
    }

    pub(super) fn run(
        shell_send_paths: Option<Vec<String>>,
        service_mode: bool,
        startup_hint: Option<&str>,
    ) -> i32 {
        let _ = service_mode;
        startup_log::write("tray_start");

        let single_instance = match SingleInstanceGuard::acquire() {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                startup_log::write("tray_single_instance_existing");
                if let Some(paths) = shell_send_paths {
                    if !paths.is_empty() {
                        let _ = ShellSendPipe::try_deliver(&paths, 2000);
                    }
                } else {
                    let _ = dialogs::show_message(
                        "Fenxiang",
                        "Fenxiang 已在运行。",
                        dialogs::MessageKind::Info,
                    );
                }
                return 0;
            }
            Err(_) => {
                // Restricted desktops may deny named mutex creation; keep
                // running rather than failing closed, matching the C# tray.
                return 1;
            }
        };

        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle,
            Err(_) => {
                startup_log::write("tray_runtime_missing");
                return 1;
            }
        };

        let backend = WebBackend::production();
        let web_ui = match web_ui::start_web_ui(backend.clone()) {
            Ok(started) => started,
            Err(_) => {
                startup_log::write("tray_web_ui_failed");
                return 1;
            }
        };
        startup_log::write("tray_web_ui_ready");
        let settings_url = web_ui.url.clone();

        let shell_pipe = start_shell_pipe(&backend, &runtime);
        if let Some(paths) = shell_send_paths.as_ref() {
            deliver_pending_paths(&backend, &runtime, paths.clone());
        }
        if let Some(hint) = startup_hint {
            if !hint.trim().is_empty() {
                let _ = crate::toast_notifier::NativeToastNotifier::try_show(
                    "Fenxiang",
                    hint,
                    None,
                    false,
                );
            }
        }

        let hmodule = match unsafe { GetModuleHandleW(None) } {
            Ok(module) => module,
            Err(_) => {
                startup_log::write("tray_module_missing");
                return 1;
            }
        };
        let hinstance = HINSTANCE(hmodule.0);
        let icon = load_tray_icon(hinstance);
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
        let class_name = wide("FenxiangTrayWindowClass");
        let window_title = wide("Fenxiang");
        let taskbar_message = unsafe {
            RegisterWindowMessageW(PCWSTR(wide("TaskbarCreated").as_ptr()))
        };

        let window_class = WNDCLASSW {
            style: WNDCLASS_STYLES(0),
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: icon.raw(),
            hCursor: cursor,
            hbrBackground: HBRUSH::default(),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
        };
        let atom = unsafe { RegisterClassW(&window_class) };
        if atom == 0 {
            startup_log::write("tray_class_failed");
            return 1;
        }

        let state_ptr = Box::into_raw(Box::new(TrayState {
            notify: None,
            icon: Some(icon),
            window: HwndGuard(HWND::default()),
            taskbar_created_message: taskbar_message,
            web_ui: None,
            shell_pipe: None,
            backend,
            runtime: runtime.clone(),
            settings_url,
            _single_instance: single_instance,
        }));

        let hwnd = match unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(window_title.as_ptr()),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(hinstance),
                Some(state_ptr as *const core::ffi::c_void),
            )
        } {
            Ok(hwnd) => hwnd,
            Err(_) => {
                startup_log::write("tray_window_failed");
                unsafe {
                    drop(Box::from_raw(state_ptr));
                }
                return 1;
            }
        };

        unsafe {
            (*state_ptr).window = HwndGuard(hwnd);
            (*state_ptr).web_ui = Some(web_ui);
            (*state_ptr).shell_pipe = shell_pipe;
            let icon_handle = (*state_ptr)
                .icon
                .as_ref()
                .map(|guard| guard.raw())
                .unwrap_or_default();
            (*state_ptr).notify = NotifyIconGuard::add(
                hwnd,
                icon_handle,
                WM_TRAY_ICON,
                "Fenxiang",
            );
            if (*state_ptr).notify.is_none() {
                startup_log::write("tray_notify_icon_failed");
            } else {
                startup_log::write("tray_icon_ready");
            }
        }

        tokio::task::block_in_place(|| {
            let mut message = MSG::default();
            loop {
                let result = unsafe { GetMessageW(&mut message, None, 0, 0) };
                if result.0 <= 0 {
                    break;
                }
                unsafe {
                    let _ = TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        });

        startup_log::write("tray_exit");
        unsafe {
            drop(Box::from_raw(state_ptr));
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modem_menu_label_disconnects_when_connected_or_connecting() {
        assert_eq!(modem_menu_label("connected", true), "断开通信共享");
        assert_eq!(modem_menu_label("connecting", true), "断开通信共享");
        assert_eq!(modem_menu_label("connected", false), "断开通信共享");
        assert_eq!(
            modem_menu_action("connected", true),
            ModemMenuAction::Disconnect
        );
        assert_eq!(
            modem_menu_action("connecting", true),
            ModemMenuAction::Disconnect
        );
    }

    #[test]
    fn modem_menu_label_connects_when_bound_but_not_connected() {
        assert_eq!(modem_menu_label("idle", true), "开启通信共享");
        assert_eq!(modem_menu_label("error", true), "开启通信共享");
        assert_eq!(modem_menu_action("idle", true), ModemMenuAction::Connect);
    }

    #[test]
    fn modem_menu_label_prompts_bind_when_unbound() {
        assert_eq!(modem_menu_label("idle", false), "通信共享（未绑定）");
        assert_eq!(modem_menu_label("", false), "通信共享（未绑定）");
        assert_eq!(modem_menu_action("idle", false), ModemMenuAction::Bind);
    }
}
