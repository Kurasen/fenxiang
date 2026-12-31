//! Pure native Win32 settings window for Fenxiang.
//!
//! Replaces the old loopback web page. Every owned Win32/GDI handle
//! (`HWND`, `HFONT`, `HBRUSH`, `HICON`, `HMENU`, `HANDLE`) is wrapped in a
//! newtype that implements `Drop`, so nothing leaks when the window is
//! destroyed on tray exit. Long-running work runs on Tokio and reports back
//! to the UI thread through `PostMessageW`.

use crate::app_backend::{AppBackend, SettingsRequest, StatusResponse};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const WINDOW_TITLE: &str = "Fenxiang 设置";
pub const BASE_WIDTH: i32 = 740;
pub const BASE_HEIGHT: i32 = 310;
pub const TIMER_REFRESH_ID: usize = 1;
pub const TIMER_REFRESH_MS: u32 = 3000;

// ---------------------------------------------------------------------------
// Pure helpers (unit-testable without opening a window)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayoutRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowLayout {
    pub dpi: u32,
    pub client_width: i32,
    pub client_height: i32,
    pub left_column: LayoutRect,
    pub right_column: LayoutRect,
    pub status_bar: LayoutRect,

    pub title_left: LayoutRect,
    pub label_device: LayoutRect,
    pub edit_device: LayoutRect,
    pub btn_save: LayoutRect,
    pub label_dir: LayoutRect,
    pub edit_dir: LayoutRect,
    pub btn_pick_dir: LayoutRect,
    pub btn_open_dir: LayoutRect,
    pub label_installer: LayoutRect,
    pub edit_installer: LayoutRect,
    pub btn_pick_installer: LayoutRect,
    pub btn_extract: LayoutRect,
    pub hint: LayoutRect,

    pub title_right: LayoutRect,
    pub modem_status: LayoutRect,
    pub btn_modem_connect: LayoutRect,
    pub btn_modem_disconnect: LayoutRect,
    pub btn_modem_unbind: LayoutRect,
    pub mode_line: LayoutRect,
    pub label_pin: LayoutRect,
    pub edit_pin: LayoutRect,
    pub btn_bind_start: LayoutRect,
    pub btn_bind_submit: LayoutRect,
    pub check_autostart: LayoutRect,
    pub check_context_menu: LayoutRect,
    pub check_lan: LayoutRect,

    pub status_text: LayoutRect,
    pub btn_service_action: LayoutRect,
    pub btn_uninstall: LayoutRect,
    pub btn_clear_logs: LayoutRect,
    pub btn_check_update: LayoutRect,
    pub btn_refresh: LayoutRect,
}

pub fn scale_dpi(value: i32, dpi: u32) -> i32 {
    let dpi = if dpi == 0 { 96 } else { dpi };
    ((value as f64) * (dpi as f64) / 96.0).round() as i32
}

fn rect(dpi: u32, x: i32, y: i32, width: i32, height: i32) -> LayoutRect {
    LayoutRect {
        x: scale_dpi(x, dpi),
        y: scale_dpi(y, dpi),
        width: scale_dpi(width, dpi),
        height: scale_dpi(height, dpi),
    }
}

pub fn compute_layout(dpi: u32) -> WindowLayout {
    let dpi = if dpi == 0 { 96 } else { dpi };
    let left_column = rect(dpi, 16, 12, 346, 244);
    let right_column = rect(dpi, 378, 12, 346, 244);
    let status_bar = rect(dpi, 0, 266, 740, 44);

    let row_h = 24;
    let button_w = 50;
    let gap = 6;
    let label_w = 62;
    let edit_x = 16 + label_w + gap;
    let edit_right = 16 + 346;

    let save_x = edit_right - button_w;
    let save_edit_w = save_x - gap - edit_x;

    let last_btn_x = edit_right - button_w;
    let first_btn_x = last_btn_x - gap - button_w;
    let dir_edit_w = first_btn_x - gap - edit_x;

    let status_btn_w = 62;
    let status_btn_gap = 6;
    let status_buttons_total = status_btn_w * 5 + status_btn_gap * 4;
    let status_btn_start = 740 - 16 - status_buttons_total;
    let status_btn_y = 266 + (44 - 26) / 2;

    WindowLayout {
        dpi,
        client_width: scale_dpi(BASE_WIDTH, dpi),
        client_height: scale_dpi(BASE_HEIGHT, dpi),
        left_column,
        right_column,
        status_bar,

        title_left: rect(dpi, 16, 14, 346, 22),
        label_device: rect(dpi, 16, 48, label_w, row_h),
        edit_device: rect(dpi, edit_x, 48, save_edit_w, row_h),
        btn_save: rect(dpi, save_x, 48, button_w, row_h),
        label_dir: rect(dpi, 16, 86, label_w, row_h),
        edit_dir: rect(dpi, edit_x, 86, dir_edit_w, row_h),
        btn_pick_dir: rect(dpi, first_btn_x, 86, button_w, row_h),
        btn_open_dir: rect(dpi, last_btn_x, 86, button_w, row_h),
        label_installer: rect(dpi, 16, 124, label_w, row_h),
        edit_installer: rect(dpi, edit_x, 124, dir_edit_w, row_h),
        btn_pick_installer: rect(dpi, first_btn_x, 124, button_w, row_h),
        btn_extract: rect(dpi, last_btn_x, 124, button_w, row_h),
        hint: rect(dpi, 16, 160, 346, 22),

        title_right: rect(dpi, 378, 14, 346, 22),
        modem_status: rect(dpi, 378, 44, 346, 20),
        btn_modem_connect: rect(dpi, 378, 70, 64, 26),
        btn_modem_disconnect: rect(dpi, 378, 70, 64, 26),
        btn_modem_unbind: rect(dpi, 378 + 70, 70, 56, 26),
        mode_line: rect(dpi, 378, 100, 346, 20),
        label_pin: rect(dpi, 378, 100, 58, 24),
        edit_pin: rect(dpi, 378 + 64, 100, 84, 24),
        btn_bind_start: rect(dpi, 378 + 154, 100, 78, 24),
        btn_bind_submit: rect(dpi, 378 + 238, 100, 56, 24),
        check_autostart: rect(dpi, 378, 152, 240, 24),
        check_context_menu: rect(dpi, 378, 184, 240, 24),
        check_lan: rect(dpi, 378, 216, 240, 24),

        status_text: rect(dpi, 16, 266 + 11, status_btn_start - 16 - 8, 22),
        btn_service_action: rect(dpi, status_btn_start, status_btn_y, status_btn_w, 26),
        btn_uninstall: rect(
            dpi,
            status_btn_start + (status_btn_w + status_btn_gap),
            status_btn_y,
            status_btn_w,
            26,
        ),
        btn_clear_logs: rect(
            dpi,
            status_btn_start + (status_btn_w + status_btn_gap) * 2,
            status_btn_y,
            status_btn_w,
            26,
        ),
        btn_check_update: rect(
            dpi,
            status_btn_start + (status_btn_w + status_btn_gap) * 3,
            status_btn_y,
            status_btn_w,
            26,
        ),
        btn_refresh: rect(
            dpi,
            status_btn_start + (status_btn_w + status_btn_gap) * 4,
            status_btn_y,
            status_btn_w,
            26,
        ),
    }
}

pub fn status_bar_text(
    version: &str,
    service_running: bool,
    has_key: bool,
    last_message: Option<&str>,
) -> String {
    let service = if service_running {
        "运行中"
    } else {
        "未运行"
    };
    let key = if has_key { "已就绪 ✓" } else { "未就绪" };
    let mut text = format!("{} · 服务：{} · 密钥：{}", version, service, key);
    if let Some(message) = last_message.map(str::trim).filter(|m| !m.is_empty()) {
        text.push_str(" · ");
        text.push_str(message);
    }
    text
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModemControlVisibility {
    pub show_connect: bool,
    pub show_disconnect: bool,
    pub show_unbind: bool,
    pub show_pin_row: bool,
    pub pin_enabled: bool,
    pub show_bind_start: bool,
    pub show_bind_submit: bool,
    pub show_mode_line: bool,
}

pub fn modem_control_visibility(state: &str, bound: bool) -> ModemControlVisibility {
    let sharing_active = state == "connected" || state == "connecting";
    let binding = state == "binding" || state == "awaiting_pin";
    let show_pin_row = !bound || binding;
    ModemControlVisibility {
        show_connect: !sharing_active && bound,
        show_disconnect: sharing_active,
        show_unbind: bound,
        show_pin_row,
        pin_enabled: show_pin_row && state != "binding",
        show_bind_start: show_pin_row,
        show_bind_submit: show_pin_row,
        show_mode_line: state == "connected",
    }
}

pub fn files_controls_enabled(modem_state: &str) -> bool {
    modem_state != "connected" && modem_state != "connecting"
}

pub fn modem_state_label(state: &str, bound: bool) -> &'static str {
    match state {
        "connected" => "已连接",
        "connecting" => "连接中",
        "disconnecting" => "断开中",
        "binding" | "awaiting_pin" => "绑定中",
        "error" => "异常",
        _ if bound => "未连接",
        _ => "未绑定",
    }
}

pub fn format_modem_mode_line(
    transport_mode: &str,
    mtu: i32,
    rx_display: &str,
    tx_display: &str,
) -> String {
    let mode = if transport_mode.trim().is_empty() {
        "无"
    } else {
        transport_mode.trim()
    };
    let mtu_text = if mtu > 0 {
        mtu.to_string()
    } else {
        "-".to_string()
    };
    let rx = if rx_display.trim().is_empty() {
        "0 B"
    } else {
        rx_display.trim()
    };
    let tx = if tx_display.trim().is_empty() {
        "0 B"
    } else {
        tx_display.trim()
    };
    format!("{} · MTU {} · ↓ {} / ↑ {}", mode, mtu_text, rx, tx)
}

pub fn service_action_button(service_state: &str, service_running: bool) -> Option<&'static str> {
    if service_running || service_state == "running" || service_state == "start_pending" {
        Some("停止")
    } else if service_state == "stop_pending" || service_state == "stopped" || service_state == "unknown" {
        Some("启动")
    } else if service_state == "not_installed" {
        Some("安装")
    } else {
        Some("启动")
    }
}

pub fn uninstall_button_visible(service_state: &str) -> bool {
    service_state != "not_installed"
}

// ---------------------------------------------------------------------------
// Win32 implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub use windows_impl::SettingsWindow;

#[cfg(not(windows))]
pub struct SettingsWindow;

#[cfg(not(windows))]
impl SettingsWindow {
    pub fn create(_backend: AppBackend, _runtime: tokio::runtime::Handle) -> Option<Self> {
        None
    }

    pub fn show_and_foreground(&self) {}
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use crate::app_backend::SettingsSaveResult;
    use crate::dialogs;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM,
    };
    use windows::Win32::Graphics::Gdi::{
        CreateFontW, CreateSolidBrush, DeleteObject, GetSysColor, SetBkColor, CLEARTYPE_QUALITY,
        CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, DEFAULT_CHARSET, DEFAULT_PITCH, FF_DONTCARE, FW_BOLD,
        FW_NORMAL, HBRUSH, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Controls::{
        InitCommonControlsEx, BST_CHECKED, EM_SETLIMITTEXT, ICC_STANDARD_CLASSES,
        INITCOMMONCONTROLSEX,
    };
    use windows::Win32::UI::HiDpi::{
        AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow,
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus};
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow, GetDlgItem,
        GetSystemMetrics, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, HICON, HMENU,
        IsWindow, KillTimer, LoadCursorW, MoveWindow, PostMessageW, RegisterClassExW,
        SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow,
        BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, CREATESTRUCTW, ES_AUTOHSCROLL,
        ES_NUMBER, GWLP_USERDATA, IDC_ARROW, SM_CXSCREEN,
        SM_CYSCREEN, SW_HIDE, SW_SHOW, SW_SHOWNORMAL, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLORSTATIC,
        WM_NCCREATE, WM_NCDESTROY, WM_SETFONT, WM_TIMER, WNDCLASSEXW, WNDCLASS_STYLES,
        WS_BORDER, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
        WINDOW_EX_STYLE, WINDOW_STYLE,
    };

    const WM_APP_UI_EVENT: u32 = WM_APP + 10;
    const WM_APP_REFRESH: u32 = WM_APP + 11;

    const ID_DEVICE_EDIT: i32 = 101;
    const ID_DEVICE_SAVE: i32 = 102;
    const ID_DIR_EDIT: i32 = 103;
    const ID_DIR_PICK: i32 = 104;
    const ID_DIR_OPEN: i32 = 105;
    const ID_INSTALLER_EDIT: i32 = 106;
    const ID_INSTALLER_PICK: i32 = 107;
    const ID_INSTALLER_EXTRACT: i32 = 108;
    const ID_HINT: i32 = 109;
    const ID_TITLE_LEFT: i32 = 110;
    const ID_LABEL_DEVICE: i32 = 111;
    const ID_LABEL_DIR: i32 = 112;
    const ID_LABEL_INSTALLER: i32 = 113;

    const ID_TITLE_RIGHT: i32 = 120;

    const ID_MODEM_CONNECT: i32 = 201;
    const ID_MODEM_DISCONNECT: i32 = 202;
    const ID_MODEM_UNBIND: i32 = 203;
    const ID_MODEM_STATUS: i32 = 204;
    const ID_MODE_LINE: i32 = 205;
    const ID_PIN_LABEL: i32 = 206;
    const ID_PIN_EDIT: i32 = 207;
    const ID_BIND_START: i32 = 208;
    const ID_BIND_SUBMIT: i32 = 209;

    const ID_CHECK_AUTOSTART: i32 = 301;
    const ID_CHECK_CONTEXT_MENU: i32 = 302;
    const ID_CHECK_LAN: i32 = 303;

    const ID_STATUS_TEXT: i32 = 401;
    const ID_STATUS_SERVICE_ACTION: i32 = 402;
    const ID_STATUS_UNINSTALL: i32 = 403;
    const ID_STATUS_CLEAR_LOGS: i32 = 404;
    const ID_STATUS_CHECK_UPDATE: i32 = 405;
    const ID_STATUS_REFRESH: i32 = 406;

    const LEFT_CONTROL_IDS: [i32; 8] = [
        ID_DIR_EDIT,
        ID_DIR_PICK,
        ID_DIR_OPEN,
        ID_INSTALLER_EDIT,
        ID_INSTALLER_PICK,
        ID_INSTALLER_EXTRACT,
        ID_DEVICE_EDIT,
        ID_DEVICE_SAVE,
    ];

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // -- RAII handle wrappers ------------------------------------------------

    struct OwnedHwnd(HWND);

    impl Drop for OwnedHwnd {
        fn drop(&mut self) {
            if !self.0.is_invalid() && unsafe { IsWindow(Some(self.0)).as_bool() } {
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }

    struct OwnedFont(HFONT);

    impl Drop for OwnedFont {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0 .0));
                }
            }
        }
    }

    struct OwnedBrush(HBRUSH);

    impl Drop for OwnedBrush {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0 .0));
                }
            }
        }
    }

    struct Fonts {
        body: OwnedFont,
        title: OwnedFont,
    }

    fn create_font(dpi: u32, px: i32, bold: bool) -> Option<OwnedFont> {
        let face = wide("Microsoft YaHei UI");
        let height = -scale_dpi(px, dpi).max(1);
        let weight = if bold { FW_BOLD.0 as i32 } else { FW_NORMAL.0 as i32 };
        let font = unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
                PCWSTR(face.as_ptr()),
            )
        };
        if font.is_invalid() {
            None
        } else {
            Some(OwnedFont(font))
        }
    }

    impl Fonts {
        fn new(dpi: u32) -> Option<Self> {
            Some(Self {
                body: create_font(dpi, 14, false)?,
                title: create_font(dpi, 15, true)?,
            })
        }
    }

    // -- Async event queue ---------------------------------------------------

    enum UiEvent {
        Status(StatusResponse),
        StatusAndMessage(StatusResponse, String),
        Message(String),
        FolderPicked(Option<String>),
        InstallerPicked(Option<String>),
    }

    struct UiShared {
        events: Mutex<Vec<UiEvent>>,
        refresh_inflight: AtomicBool,
    }

    impl UiShared {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                refresh_inflight: AtomicBool::new(false),
            }
        }

        fn push(&self, hwnd_raw: isize, event: UiEvent) {
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event);
            }
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(hwnd_raw as *mut c_void)),
                    WM_APP_UI_EVENT,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }

        fn drain(&self) -> Vec<UiEvent> {
            match self.events.lock() {
                Ok(mut guard) => guard.drain(..).collect(),
                Err(_) => Vec::new(),
            }
        }
    }

    struct UiState {
        backend: AppBackend,
        runtime: tokio::runtime::Handle,
        shared: Arc<UiShared>,
        fonts: Fonts,
        brush: OwnedBrush,
        hinstance: HINSTANCE,
        last_status: Option<StatusResponse>,
        last_message: Option<String>,
    }

    pub struct SettingsWindow {
        hwnd: OwnedHwnd,
    }

    impl SettingsWindow {
        pub fn create(backend: AppBackend, runtime: tokio::runtime::Handle) -> Option<Self> {
            unsafe {
                let icc = INITCOMMONCONTROLSEX {
                    dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                    dwICC: ICC_STANDARD_CLASSES,
                };
                let _ = InitCommonControlsEx(&icc);
                let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

                let hmodule = GetModuleHandleW(None).ok()?;
                let hinstance = HINSTANCE(hmodule.0);
                let dpi = GetDpiForSystem().max(96);

                let brush_handle = CreateSolidBrush(COLORREF(GetSysColor(COLOR_BTNFACE)));
                if brush_handle.is_invalid() {
                    return None;
                }
                let brush = OwnedBrush(brush_handle);
                let fonts = Fonts::new(dpi)?;

                let state = Box::new(UiState {
                    backend,
                    runtime,
                    shared: Arc::new(UiShared::new()),
                    fonts,
                    brush,
                    hinstance,
                    last_status: None,
                    last_message: None,
                });
                let brush_raw = state.brush.0;
                let state_ptr = Box::into_raw(state);

                let class_name = wide("FenxiangNativeSettingsWindow");
                let cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();
                let window_class = WNDCLASSEXW {
                    cbSize: size_of::<WNDCLASSEXW>() as u32,
                    style: WNDCLASS_STYLES(0),
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: HICON::default(),
                    hCursor: cursor,
                    hbrBackground: brush_raw,
                    lpszMenuName: PCWSTR::null(),
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    hIconSm: HICON::default(),
                };
                let _ = RegisterClassExW(&window_class);

                let style = window_style();
                let layout = compute_layout(dpi);
                let mut rect = RECT {
                    left: 0,
                    top: 0,
                    right: layout.client_width,
                    bottom: layout.client_height,
                };
                let _ = AdjustWindowRectExForDpi(
                    &mut rect,
                    style,
                    false,
                    WINDOW_EX_STYLE(0),
                    dpi,
                );
                let outer_w = rect.right - rect.left;
                let outer_h = rect.bottom - rect.top;
                let screen_w = GetSystemMetrics(SM_CXSCREEN).max(outer_w);
                let screen_h = GetSystemMetrics(SM_CYSCREEN).max(outer_h);
                let x = (screen_w - outer_w) / 2;
                let y = (screen_h - outer_h) / 2;
                let title = wide(WINDOW_TITLE);

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    style,
                    x,
                    y,
                    outer_w,
                    outer_h,
                    None,
                    None,
                    Some(hinstance),
                    Some(state_ptr as *const c_void),
                ) {
                    Ok(hwnd) => hwnd,
                    Err(_) => {
                        drop(Box::from_raw(state_ptr));
                        return None;
                    }
                };
                let owner = OwnedHwnd(hwnd);

                if create_controls(hwnd, state_ptr).is_none() {
                    return None;
                }
                let actual_dpi = GetDpiForWindow(hwnd).max(96);
                apply_layout(hwnd, actual_dpi);
                Some(Self { hwnd: owner })
            }
        }

        pub fn show_and_foreground(&self) {
            let hwnd = self.hwnd.0;
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
                let _ = BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
                let _ = SetTimer(
                    Some(hwnd),
                    TIMER_REFRESH_ID,
                    TIMER_REFRESH_MS,
                    None,
                );
                let _ = PostMessageW(Some(hwnd), WM_APP_REFRESH, WPARAM(0), LPARAM(0));
            }
        }
    }

    fn window_style() -> WINDOW_STYLE {
        WINDOW_STYLE(WS_CAPTION.0 | WS_SYSMENU.0 | WS_MINIMIZEBOX.0)
    }

    fn create_child(
        parent: HWND,
        class: &str,
        text: &str,
        extra_style: u32,
        id: i32,
        font: HFONT,
        hinstance: HINSTANCE,
    ) -> Option<HWND> {
        let class_w = wide(class);
        let text_w = wide(text);
        let style = WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | extra_style);
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_w.as_ptr()),
                PCWSTR(text_w.as_ptr()),
                style,
                0,
                0,
                0,
                0,
                Some(parent),
                Some(HMENU(id as isize as *mut c_void)),
                Some(hinstance),
                None,
            )
        }
        .ok()?;
        unsafe {
            let _ = SendMessageW(
                hwnd,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
        Some(hwnd)
    }

    fn create_controls(hwnd: HWND, state_ptr: *mut UiState) -> Option<()> {
        let (body, title, hinstance) = unsafe {
            let state = &*state_ptr;
            (state.fonts.body.0, state.fonts.title.0, state.hinstance)
        };
        let edit_style = WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32);
        let button_style = WS_TABSTOP.0;
        let check_style = WS_TABSTOP.0 | (BS_AUTOCHECKBOX as u32);

        // Left column: file transfer settings.
        create_child(hwnd, "STATIC", "文件互传设置", 0, ID_TITLE_LEFT, title, hinstance)?;
        create_child(hwnd, "STATIC", "设备名", 0, ID_LABEL_DEVICE, body, hinstance)?;
        create_child(hwnd, "EDIT", "", edit_style, ID_DEVICE_EDIT, body, hinstance)?;
        create_child(hwnd, "BUTTON", "保存", button_style, ID_DEVICE_SAVE, body, hinstance)?;
        create_child(hwnd, "STATIC", "接收目录", 0, ID_LABEL_DIR, body, hinstance)?;
        create_child(hwnd, "EDIT", "", edit_style, ID_DIR_EDIT, body, hinstance)?;
        create_child(hwnd, "BUTTON", "选择", button_style, ID_DIR_PICK, body, hinstance)?;
        create_child(hwnd, "BUTTON", "打开", button_style, ID_DIR_OPEN, body, hinstance)?;
        create_child(hwnd, "STATIC", "安装包", 0, ID_LABEL_INSTALLER, body, hinstance)?;
        create_child(hwnd, "EDIT", "", edit_style, ID_INSTALLER_EDIT, body, hinstance)?;
        create_child(
            hwnd,
            "BUTTON",
            "选择",
            button_style,
            ID_INSTALLER_PICK,
            body,
            hinstance,
        )?;
        create_child(hwnd, "BUTTON", "提取", button_style, ID_INSTALLER_EXTRACT, body, hinstance)?;
        create_child(
            hwnd,
            "STATIC",
            "通信共享运行中，断开后可管理互传设置",
            0,
            ID_HINT,
            body,
            hinstance,
        )?;

        // Right column: communication sharing and switches.
        create_child(hwnd, "STATIC", "通信共享", 0, ID_TITLE_RIGHT, title, hinstance)?;
        create_child(hwnd, "STATIC", "状态：未绑定", 0, ID_MODEM_STATUS, body, hinstance)?;
        create_child(hwnd, "BUTTON", "开启", button_style, ID_MODEM_CONNECT, body, hinstance)?;
        create_child(hwnd, "BUTTON", "断开", button_style, ID_MODEM_DISCONNECT, body, hinstance)?;
        create_child(hwnd, "BUTTON", "解绑", button_style, ID_MODEM_UNBIND, body, hinstance)?;
        create_child(hwnd, "STATIC", "", 0, ID_MODE_LINE, body, hinstance)?;
        create_child(hwnd, "STATIC", "6 位 PIN", 0, ID_PIN_LABEL, body, hinstance)?;
        let pin = create_child(
            hwnd,
            "EDIT",
            "",
            edit_style | (ES_NUMBER as u32),
            ID_PIN_EDIT,
            body,
            hinstance,
        )?;
        unsafe {
            let _ = SendMessageW(pin, EM_SETLIMITTEXT, Some(WPARAM(6)), Some(LPARAM(0)));
        }
        create_child(
            hwnd,
            "BUTTON",
            "发起绑定",
            button_style,
            ID_BIND_START,
            body,
            hinstance,
        )?;
        create_child(hwnd, "BUTTON", "提交", button_style, ID_BIND_SUBMIT, body, hinstance)?;
        create_child(hwnd, "BUTTON", "开机自启", check_style, ID_CHECK_AUTOSTART, body, hinstance)?;
        create_child(
            hwnd,
            "BUTTON",
            "右键发送",
            check_style,
            ID_CHECK_CONTEXT_MENU,
            body,
            hinstance,
        )?;
        create_child(
            hwnd,
            "BUTTON",
            "局域网单广播",
            check_style,
            ID_CHECK_LAN,
            body,
            hinstance,
        )?;

        // Status bar.
        create_child(hwnd, "STATIC", "", 0, ID_STATUS_TEXT, body, hinstance)?;
        create_child(
            hwnd,
            "BUTTON",
            "启动",
            button_style,
            ID_STATUS_SERVICE_ACTION,
            body,
            hinstance,
        )?;
        create_child(
            hwnd,
            "BUTTON",
            "卸载",
            button_style,
            ID_STATUS_UNINSTALL,
            body,
            hinstance,
        )?;
        create_child(
            hwnd,
            "BUTTON",
            "清日志",
            button_style,
            ID_STATUS_CLEAR_LOGS,
            body,
            hinstance,
        )?;
        create_child(
            hwnd,
            "BUTTON",
            "查更新",
            button_style,
            ID_STATUS_CHECK_UPDATE,
            body,
            hinstance,
        )?;
        create_child(
            hwnd,
            "BUTTON",
            "刷新",
            button_style,
            ID_STATUS_REFRESH,
            body,
            hinstance,
        )?;

        // Initial visibility: unbound modem shows the PIN row only.
        let vis = modem_control_visibility("idle", false);
        set_visible_by_id(hwnd, ID_MODEM_CONNECT, vis.show_connect);
        set_visible_by_id(hwnd, ID_MODEM_DISCONNECT, vis.show_disconnect);
        set_visible_by_id(hwnd, ID_MODEM_UNBIND, vis.show_unbind);
        set_visible_by_id(hwnd, ID_PIN_LABEL, vis.show_pin_row);
        set_visible_by_id(hwnd, ID_PIN_EDIT, vis.show_pin_row);
        set_visible_by_id(hwnd, ID_BIND_START, vis.show_bind_start);
        set_visible_by_id(hwnd, ID_BIND_SUBMIT, vis.show_bind_submit);
        set_visible_by_id(hwnd, ID_MODE_LINE, vis.show_mode_line);
        set_visible_by_id(hwnd, ID_HINT, false);
        Some(())
    }

    fn apply_layout(hwnd: HWND, dpi: u32) {
        let layout = compute_layout(dpi);
        let style = window_style();
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: layout.client_width,
            bottom: layout.client_height,
        };
        unsafe {
            let _ = AdjustWindowRectExForDpi(
                &mut rect,
                style,
                false,
                WINDOW_EX_STYLE(0),
                dpi,
            );
        }
        let outer_w = rect.right - rect.left;
        let outer_h = rect.bottom - rect.top;
        let (screen_w, screen_h) = unsafe {
            (
                GetSystemMetrics(SM_CXSCREEN).max(outer_w),
                GetSystemMetrics(SM_CYSCREEN).max(outer_h),
            )
        };
        let x = (screen_w - outer_w) / 2;
        let y = (screen_h - outer_h) / 2;
        unsafe {
            let _ = MoveWindow(hwnd, x, y, outer_w, outer_h, false);
        }
        let entries = layout_entries(&layout);
        for (id, r) in entries {
            if let Ok(ctl) = unsafe { GetDlgItem(Some(hwnd), id) } {
                unsafe {
                    let _ = MoveWindow(ctl, r.x, r.y, r.width, r.height, true);
                }
            }
        }
    }

    fn layout_entries(layout: &WindowLayout) -> Vec<(i32, LayoutRect)> {
        vec![
            (ID_TITLE_LEFT, layout.title_left),
            (ID_LABEL_DEVICE, layout.label_device),
            (ID_DEVICE_EDIT, layout.edit_device),
            (ID_DEVICE_SAVE, layout.btn_save),
            (ID_LABEL_DIR, layout.label_dir),
            (ID_DIR_EDIT, layout.edit_dir),
            (ID_DIR_PICK, layout.btn_pick_dir),
            (ID_DIR_OPEN, layout.btn_open_dir),
            (ID_LABEL_INSTALLER, layout.label_installer),
            (ID_INSTALLER_EDIT, layout.edit_installer),
            (ID_INSTALLER_PICK, layout.btn_pick_installer),
            (ID_INSTALLER_EXTRACT, layout.btn_extract),
            (ID_HINT, layout.hint),
            (ID_TITLE_RIGHT, layout.title_right),
            (ID_MODEM_STATUS, layout.modem_status),
            (ID_MODEM_CONNECT, layout.btn_modem_connect),
            (ID_MODEM_DISCONNECT, layout.btn_modem_disconnect),
            (ID_MODEM_UNBIND, layout.btn_modem_unbind),
            (ID_MODE_LINE, layout.mode_line),
            (ID_PIN_LABEL, layout.label_pin),
            (ID_PIN_EDIT, layout.edit_pin),
            (ID_BIND_START, layout.btn_bind_start),
            (ID_BIND_SUBMIT, layout.btn_bind_submit),
            (ID_CHECK_AUTOSTART, layout.check_autostart),
            (ID_CHECK_CONTEXT_MENU, layout.check_context_menu),
            (ID_CHECK_LAN, layout.check_lan),
            (ID_STATUS_TEXT, layout.status_text),
            (ID_STATUS_SERVICE_ACTION, layout.btn_service_action),
            (ID_STATUS_UNINSTALL, layout.btn_uninstall),
            (ID_STATUS_CLEAR_LOGS, layout.btn_clear_logs),
            (ID_STATUS_CHECK_UPDATE, layout.btn_check_update),
            (ID_STATUS_REFRESH, layout.btn_refresh),
        ]
    }

    fn control(hwnd: HWND, id: i32) -> Option<HWND> {
        unsafe { GetDlgItem(Some(hwnd), id).ok() }
    }

    fn set_visible(ctl: HWND, visible: bool) {
        unsafe {
            let _ = ShowWindow(ctl, if visible { SW_SHOW } else { SW_HIDE });
        }
    }

    fn set_visible_by_id(hwnd: HWND, id: i32, visible: bool) {
        if let Some(ctl) = control(hwnd, id) {
            set_visible(ctl, visible);
        }
    }

    fn enable_by_id(hwnd: HWND, id: i32, enabled: bool) {
        if let Some(ctl) = control(hwnd, id) {
            unsafe {
                let _ = EnableWindow(ctl, enabled);
            }
        }
    }

    fn set_text(hwnd: HWND, id: i32, text: &str) {
        if let Some(ctl) = control(hwnd, id) {
            let w = wide(text);
            unsafe {
                let _ = SetWindowTextW(ctl, PCWSTR(w.as_ptr()));
            }
        }
    }

    fn get_text(hwnd: HWND, id: i32) -> String {
        let Some(ctl) = control(hwnd, id) else {
            return String::new();
        };
        let len = unsafe { GetWindowTextLengthW(ctl) };
        if len <= 0 {
            return String::new();
        }
        let mut buffer = vec![0u16; (len as usize) + 1];
        let copied = unsafe { GetWindowTextW(ctl, &mut buffer) };
        let copied = copied.max(0) as usize;
        let copied = copied.min(buffer.len());
        String::from_utf16_lossy(&buffer[..copied])
    }

    fn is_checked(hwnd: HWND, id: i32) -> bool {
        let Some(ctl) = control(hwnd, id) else {
            return false;
        };
        let result = unsafe {
            SendMessageW(ctl, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0)))
        };
        result.0 == BST_CHECKED.0 as isize
    }

    fn set_checked(hwnd: HWND, id: i32, checked: bool) {
        let Some(ctl) = control(hwnd, id) else {
            return;
        };
        let state = if checked { BST_CHECKED.0 as usize } else { 0 };
        unsafe {
            let _ = SendMessageW(
                ctl,
                BM_SETCHECK,
                Some(WPARAM(state)),
                Some(LPARAM(0)),
            );
        }
    }

    fn friendly_error(error: &str) -> String {
        match error {
            "invalid_save_directory" => "接收目录不能为空。".to_string(),
            "system_actions_disabled" => "当前模式不支持系统操作。".to_string(),
            "missing_directory" => "请选择目录或安装包。".to_string(),
            "missing_key_source" => "缺少密钥来源。".to_string(),
            "key_content_empty" => "密钥内容为空。".to_string(),
            "service_unavailable" => "后台服务未响应通信共享请求。".to_string(),
            other => other.to_string(),
        }
    }

    fn current_settings_request(hwnd: HWND) -> SettingsRequest {
        SettingsRequest {
            device_name: Some(get_text(hwnd, ID_DEVICE_EDIT)),
            save_directory: Some(get_text(hwnd, ID_DIR_EDIT)),
            auto_start: Some(is_checked(hwnd, ID_CHECK_AUTOSTART)),
            shell_context_menu: Some(is_checked(hwnd, ID_CHECK_CONTEXT_MENU)),
            single_broadcast_prefer_lan: Some(is_checked(hwnd, ID_CHECK_LAN)),
        }
    }

    fn update_status_bar(hwnd: HWND, state: &UiState, status: &StatusResponse) {
        let text = status_bar_text(
            &status.version,
            status.service_running,
            status.has_key,
            state.last_message.as_deref(),
        );
        set_text(hwnd, ID_STATUS_TEXT, &text);
        match service_action_button(&status.service_state, status.service_running) {
            Some(label) => {
                set_visible_by_id(hwnd, ID_STATUS_SERVICE_ACTION, true);
                set_text(hwnd, ID_STATUS_SERVICE_ACTION, label);
            }
            None => set_visible_by_id(hwnd, ID_STATUS_SERVICE_ACTION, false),
        }
        set_visible_by_id(
            hwnd,
            ID_STATUS_UNINSTALL,
            uninstall_button_visible(&status.service_state),
        );
    }

    fn apply_status(hwnd: HWND, state: &mut UiState, status: StatusResponse) {
        let focus = unsafe { GetFocus() };
        let device_focused = control(hwnd, ID_DEVICE_EDIT)
            .map(|ctl| ctl.0 == focus.0)
            .unwrap_or(false);
        let dir_focused = control(hwnd, ID_DIR_EDIT)
            .map(|ctl| ctl.0 == focus.0)
            .unwrap_or(false);

        if !device_focused {
            set_text(hwnd, ID_DEVICE_EDIT, &status.device_name);
        }
        if !dir_focused {
            set_text(hwnd, ID_DIR_EDIT, &status.save_directory);
        }
        set_checked(hwnd, ID_CHECK_AUTOSTART, status.auto_start);
        set_checked(hwnd, ID_CHECK_CONTEXT_MENU, status.shell_context_menu);
        set_checked(hwnd, ID_CHECK_LAN, status.single_broadcast_prefer_lan);

        let files_enabled = files_controls_enabled(&status.modem.state);
        for id in LEFT_CONTROL_IDS {
            enable_by_id(hwnd, id, files_enabled);
        }
        set_visible_by_id(hwnd, ID_HINT, !files_enabled);

        let vis = modem_control_visibility(&status.modem.state, status.modem.bound);
        set_visible_by_id(hwnd, ID_MODEM_CONNECT, vis.show_connect);
        set_visible_by_id(hwnd, ID_MODEM_DISCONNECT, vis.show_disconnect);
        set_visible_by_id(hwnd, ID_MODEM_UNBIND, vis.show_unbind);
        set_visible_by_id(hwnd, ID_PIN_LABEL, vis.show_pin_row);
        set_visible_by_id(hwnd, ID_PIN_EDIT, vis.show_pin_row);
        set_visible_by_id(hwnd, ID_BIND_START, vis.show_bind_start);
        set_visible_by_id(hwnd, ID_BIND_SUBMIT, vis.show_bind_submit);
        set_visible_by_id(hwnd, ID_MODE_LINE, vis.show_mode_line);
        enable_by_id(hwnd, ID_PIN_EDIT, vis.pin_enabled);
        enable_by_id(hwnd, ID_BIND_START, vis.show_bind_start);
        enable_by_id(hwnd, ID_BIND_SUBMIT, vis.show_bind_submit && vis.pin_enabled);

        set_text(
            hwnd,
            ID_MODEM_STATUS,
            &format!(
                "状态：{}",
                modem_state_label(&status.modem.state, status.modem.bound)
            ),
        );
        if vis.show_mode_line {
            set_text(
                hwnd,
                ID_MODE_LINE,
                &format_modem_mode_line(
                    &status.modem.transport_mode,
                    status.modem.mtu,
                    &status.traffic.rx_display,
                    &status.traffic.tx_display,
                ),
            );
        }

        update_status_bar(hwnd, state, &status);
        state.last_status = Some(status);
    }

    fn push_message(hwnd: HWND, state: &mut UiState, message: String) {
        state.last_message = Some(message);
        if let Some(status) = state.last_status.clone() {
            update_status_bar(hwnd, state, &status);
        } else if let Some(ctl) = control(hwnd, ID_STATUS_TEXT) {
            let text = format!("{} · {}", state.backend.version(), state.last_message.clone().unwrap_or_default());
            let w = wide(&text);
            unsafe {
                let _ = SetWindowTextW(ctl, PCWSTR(w.as_ptr()));
            }
        }
    }

    fn spawn_refresh(
        hwnd_raw: isize,
        backend: AppBackend,
        runtime: tokio::runtime::Handle,
        shared: Arc<UiShared>,
        announce: bool,
    ) {
        if shared.refresh_inflight.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared_task = Arc::clone(&shared);
        runtime.spawn(async move {
            let status = tokio::task::spawn_blocking(move || backend.build_status())
                .await
                .ok();
            if let Some(status) = status {
                if announce {
                    shared_task.push(
                        hwnd_raw,
                        UiEvent::StatusAndMessage(status, "状态已刷新。".to_string()),
                    );
                } else {
                    shared_task.push(hwnd_raw, UiEvent::Status(status));
                }
            }
            shared_task.refresh_inflight.store(false, Ordering::SeqCst);
        });
    }

    async fn event_with_fresh_status(backend: AppBackend, message: String) -> UiEvent {
        let status = tokio::task::spawn_blocking(move || backend.build_status())
            .await
            .ok();
        match status {
            Some(status) => UiEvent::StatusAndMessage(status, message),
            None => UiEvent::Message(message),
        }
    }

    fn spawn_save(
        hwnd_raw: isize,
        backend: AppBackend,
        runtime: tokio::runtime::Handle,
        shared: Arc<UiShared>,
        request: SettingsRequest,
    ) {
        runtime.spawn(async move {
            let result: Result<SettingsSaveResult, String> = backend.save_settings(request).await;
            let message = match result {
                Ok(result) => result.message,
                Err(error) => format!("保存失败：{}", friendly_error(&error)),
            };
            let event = event_with_fresh_status(backend, message).await;
            shared.push(hwnd_raw, event);
        });
    }

    fn spawn_service_action(
        hwnd_raw: isize,
        backend: AppBackend,
        runtime: tokio::runtime::Handle,
        shared: Arc<UiShared>,
        action: &'static str,
    ) {
        runtime.spawn(async move {
            let message = match backend.service_action(action).await {
                Ok(message) => message,
                Err(error) => format!("服务操作失败：{}", friendly_error(&error)),
            };
            let event = event_with_fresh_status(backend, message).await;
            shared.push(hwnd_raw, event);
        });
    }

    fn modem_action_message(
        result: &crate::app_backend::ModemActionResult,
        success_default: &str,
        failure_prefix: &str,
    ) -> String {
        let trimmed = result.message.trim();
        if result.ok {
            if trimmed.is_empty() {
                success_default.to_string()
            } else {
                trimmed.to_string()
            }
        } else if !trimmed.is_empty() {
            trimmed.to_string()
        } else if let Some(error) = result.error.as_deref().filter(|e| !e.trim().is_empty()) {
            format!("{}：{}", failure_prefix, friendly_error(error))
        } else {
            format!("{}。", failure_prefix)
        }
    }

    fn spawn_modem_action(
        hwnd_raw: isize,
        backend: AppBackend,
        runtime: tokio::runtime::Handle,
        shared: Arc<UiShared>,
        action: &'static str,
        pin: Option<String>,
        success_default: &'static str,
        failure_prefix: &'static str,
    ) {
        runtime.spawn(async move {
            let result = backend
                .modem_action(action, pin, None, None)
                .await;
            let message = modem_action_message(&result, success_default, failure_prefix);
            let event = event_with_fresh_status(backend, message).await;
            shared.push(hwnd_raw, event);
        });
    }

    unsafe fn handle_command(hwnd: HWND, state: &mut UiState, id: i32) {
        let hwnd_raw = hwnd.0 as isize;
        let backend = state.backend.clone();
        let runtime = state.runtime.clone();
        let shared = Arc::clone(&state.shared);

        match id {
            ID_DEVICE_SAVE => {
                let request = current_settings_request(hwnd);
                spawn_save(hwnd_raw, backend, runtime, shared, request);
            }
            ID_DIR_PICK => {
                runtime.spawn(async move {
                    let path = backend.pick_folder().await;
                    shared.push(hwnd_raw, UiEvent::FolderPicked(path));
                });
            }
            ID_DIR_OPEN => {
                runtime.spawn(async move {
                    let message = match backend.open_receive_dir().await {
                        Ok(message) => message,
                        Err(error) => format!("打开目录失败：{}", friendly_error(&error)),
                    };
                    let event = event_with_fresh_status(backend, message).await;
                    shared.push(hwnd_raw, event);
                });
            }
            ID_INSTALLER_PICK => {
                runtime.spawn(async move {
                    let path = backend.pick_installer().await;
                    shared.push(hwnd_raw, UiEvent::InstallerPicked(path));
                });
            }
            ID_INSTALLER_EXTRACT => {
                let source = get_text(hwnd, ID_INSTALLER_EDIT).trim().to_string();
                if source.is_empty() {
                    push_message(hwnd, state, "请选择华为电脑管家安装包。".to_string());
                    return;
                }
                runtime.spawn(async move {
                    let message = match backend.extract_key(Some(source)).await {
                        Ok(message) => message,
                        Err(error) => format!("提取密钥失败：{}", friendly_error(&error)),
                    };
                    let event = event_with_fresh_status(backend, message).await;
                    shared.push(hwnd_raw, event);
                });
            }
            ID_MODEM_CONNECT => {
                spawn_modem_action(
                    hwnd_raw,
                    backend,
                    runtime,
                    shared,
                    "connect",
                    None,
                    "已开启通信共享。",
                    "开启通信共享失败",
                );
            }
            ID_MODEM_DISCONNECT => {
                spawn_modem_action(
                    hwnd_raw,
                    backend,
                    runtime,
                    shared,
                    "disconnect",
                    None,
                    "已断开通信共享。",
                    "断开通信共享失败",
                );
            }
            ID_MODEM_UNBIND => {
                if !dialogs::show_confirm(
                    "Fenxiang",
                    "确定要解除通信共享绑定吗？解除后下次使用需重新输入连接码。",
                ) {
                    return;
                }
                spawn_modem_action(
                    hwnd_raw,
                    backend,
                    runtime,
                    shared,
                    "unbind",
                    None,
                    "已解除通信共享绑定。",
                    "解除绑定失败",
                );
            }
            ID_BIND_START => {
                spawn_modem_action(
                    hwnd_raw,
                    backend,
                    runtime,
                    shared,
                    "bind",
                    None,
                    "已发起绑定，请输入手机显示的 6 位连接码。",
                    "发起绑定失败",
                );
            }
            ID_BIND_SUBMIT => {
                let pin = get_text(hwnd, ID_PIN_EDIT).trim().to_string();
                if pin.is_empty() {
                    push_message(hwnd, state, "请输入手机显示的 6 位连接码。".to_string());
                    return;
                }
                spawn_modem_action(
                    hwnd_raw,
                    backend,
                    runtime,
                    shared,
                    "bind",
                    Some(pin),
                    "绑定已提交。",
                    "提交连接码失败",
                );
            }
            ID_CHECK_AUTOSTART | ID_CHECK_CONTEXT_MENU | ID_CHECK_LAN => {
                let checked = is_checked(hwnd, id);
                let request = match id {
                    ID_CHECK_AUTOSTART => SettingsRequest {
                        auto_start: Some(checked),
                        ..Default::default()
                    },
                    ID_CHECK_CONTEXT_MENU => SettingsRequest {
                        shell_context_menu: Some(checked),
                        ..Default::default()
                    },
                    _ => SettingsRequest {
                        single_broadcast_prefer_lan: Some(checked),
                        ..Default::default()
                    },
                };
                spawn_save(hwnd_raw, backend, runtime, shared, request);
            }
            ID_STATUS_SERVICE_ACTION => {
                let action = match state.last_status.as_ref() {
                    Some(status) => {
                        if status.service_running
                            || status.service_state == "running"
                            || status.service_state == "start_pending"
                        {
                            "stop"
                        } else if status.service_state == "not_installed" {
                            "install"
                        } else {
                            "start"
                        }
                    }
                    None => "start",
                };
                spawn_service_action(hwnd_raw, backend, runtime, shared, action);
            }
            ID_STATUS_UNINSTALL => {
                if !dialogs::show_confirm("Fenxiang", "确定要停止并卸载后台服务吗？") {
                    return;
                }
                spawn_service_action(hwnd_raw, backend, runtime, shared, "uninstall");
            }
            ID_STATUS_CLEAR_LOGS => {
                let result = backend.clear_logs();
                push_message(hwnd, state, result.message);
            }
            ID_STATUS_CHECK_UPDATE => {
                runtime.spawn(async move {
                    let response = backend.update_check().await;
                    shared.push(hwnd_raw, UiEvent::Message(response.message));
                });
            }
            ID_STATUS_REFRESH => {
                spawn_refresh(hwnd_raw, backend, runtime, shared, true);
            }
            _ => {}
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
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
            return LRESULT(1);
        }

        let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut UiState;
        if state_ptr.is_null() {
            return DefWindowProcW(hwnd, message, wparam, lparam);
        }

        match message {
            WM_NCDESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(state_ptr));
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
            WM_CLOSE => {
                let _ = ShowWindow(hwnd, SW_HIDE);
                let _ = KillTimer(Some(hwnd), TIMER_REFRESH_ID);
                LRESULT(0)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                let state = &*state_ptr;
                let hdc = HDC(wparam.0 as *mut c_void);
                let _ = SetBkColor(hdc, COLORREF(GetSysColor(COLOR_BTNFACE)));
                LRESULT(state.brush.0 .0 as isize)
            }
            WM_APP_UI_EVENT => {
                let state = &mut *state_ptr;
                let events = state.shared.drain();
                for event in events {
                    match event {
                        UiEvent::Status(status) => apply_status(hwnd, state, status),
                        UiEvent::StatusAndMessage(status, message) => {
                            state.last_message = Some(message);
                            apply_status(hwnd, state, status);
                        }
                        UiEvent::Message(message) => {
                            push_message(hwnd, state, message);
                        }
                        UiEvent::FolderPicked(path) => {
                            if let Some(path) = path {
                                set_text(hwnd, ID_DIR_EDIT, &path);
                                let request = current_settings_request(hwnd);
                                let hwnd_raw = hwnd.0 as isize;
                                let backend = state.backend.clone();
                                let runtime = state.runtime.clone();
                                let shared = Arc::clone(&state.shared);
                                spawn_save(hwnd_raw, backend, runtime, shared, request);
                            } else {
                                push_message(hwnd, state, "已取消选择目录。".to_string());
                            }
                        }
                        UiEvent::InstallerPicked(path) => {
                            if let Some(path) = path {
                                set_text(hwnd, ID_INSTALLER_EDIT, &path);
                                push_message(hwnd, state, "已选择安装包。".to_string());
                            } else {
                                push_message(hwnd, state, "已取消选择安装包。".to_string());
                            }
                        }
                    }
                }
                LRESULT(0)
            }
            WM_APP_REFRESH => {
                let state = &*state_ptr;
                spawn_refresh(
                    hwnd.0 as isize,
                    state.backend.clone(),
                    state.runtime.clone(),
                    Arc::clone(&state.shared),
                    false,
                );
                LRESULT(0)
            }
            WM_TIMER => {
                if wparam.0 == TIMER_REFRESH_ID {
                    let state = &*state_ptr;
                    spawn_refresh(
                        hwnd.0 as isize,
                        state.backend.clone(),
                        state.runtime.clone(),
                        Arc::clone(&state.shared),
                        false,
                    );
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = (wparam.0 & 0xffff) as i32;
                let code = ((wparam.0 >> 16) & 0xffff) as u32;
                if code == BN_CLICKED {
                    handle_command(hwnd, &mut *state_ptr, id);
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests (pure logic only; no real window is created)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_scaling_and_layout_are_consistent() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(100, 144), 150);
        assert_eq!(scale_dpi(100, 192), 200);
        assert_eq!(scale_dpi(100, 0), 100);

        let layout96 = compute_layout(96);
        assert_eq!(layout96.client_width, 740);
        assert_eq!(layout96.client_height, 310);
        assert_eq!(layout96.left_column.width, layout96.right_column.width);
        assert_eq!(layout96.left_column.width, 346);
        assert_eq!(layout96.left_column.x, 16);
        assert_eq!(layout96.right_column.x, 378);
        assert_eq!(
            layout96.right_column.x - (layout96.left_column.x + layout96.left_column.width),
            16
        );
        assert_eq!(layout96.status_bar.y, 266);
        assert_eq!(layout96.status_bar.height, 44);
        assert_eq!(
            layout96.status_bar.y + layout96.status_bar.height,
            layout96.client_height
        );
        assert!(layout96.hint.y + layout96.hint.height <= layout96.status_bar.y);
        assert!(
            layout96.check_lan.y + layout96.check_lan.height <= layout96.status_bar.y
        );
        assert!(
            layout96.status_text.x + layout96.status_text.width
                <= layout96.btn_service_action.x
        );
        assert!(layout96.btn_refresh.x + layout96.btn_refresh.width <= 740 - 16);

        let layout192 = compute_layout(192);
        assert_eq!(layout192.client_width, 1480);
        assert_eq!(layout192.client_height, 620);
        assert_eq!(layout192.left_column.width, layout192.right_column.width);
        assert_eq!(layout192.left_column.width, layout96.left_column.width * 2);
        assert_eq!(layout192.status_bar.height, 88);
        assert_eq!(
            layout192.btn_refresh.x + layout192.btn_refresh.width,
            layout96.btn_refresh.x * 2 + layout96.btn_refresh.width * 2
        );
    }

    #[test]
    fn status_bar_text_combines_version_service_key_and_message() {
        assert_eq!(
            status_bar_text("v0.1.0", true, true, None),
            "v0.1.0 · 服务：运行中 · 密钥：已就绪 ✓"
        );
        assert_eq!(
            status_bar_text("v0.1.0", false, false, None),
            "v0.1.0 · 服务：未运行 · 密钥：未就绪"
        );
        assert_eq!(
            status_bar_text("v0.1.0", true, true, Some("设置已保存。")),
            "v0.1.0 · 服务：运行中 · 密钥：已就绪 ✓ · 设置已保存。"
        );
        assert_eq!(
            status_bar_text("v0.1.0", true, true, Some("   ")),
            "v0.1.0 · 服务：运行中 · 密钥：已就绪 ✓"
        );
    }

    #[test]
    fn modem_controls_visibility_matches_binding_and_connection_state() {
        let unbound = modem_control_visibility("idle", false);
        assert!(unbound.show_pin_row);
        assert!(unbound.pin_enabled);
        assert!(unbound.show_bind_start);
        assert!(unbound.show_bind_submit);
        assert!(!unbound.show_connect);
        assert!(!unbound.show_disconnect);
        assert!(!unbound.show_unbind);
        assert!(!unbound.show_mode_line);

        let bound_idle = modem_control_visibility("idle", true);
        assert!(!bound_idle.show_pin_row);
        assert!(!bound_idle.show_bind_start);
        assert!(bound_idle.show_connect);
        assert!(bound_idle.show_unbind);
        assert!(!bound_idle.show_disconnect);
        assert!(!bound_idle.show_mode_line);

        let connected = modem_control_visibility("connected", true);
        assert!(!connected.show_pin_row);
        assert!(connected.show_disconnect);
        assert!(connected.show_unbind);
        assert!(!connected.show_connect);
        assert!(connected.show_mode_line);

        let connecting = modem_control_visibility("connecting", true);
        assert!(connecting.show_disconnect);
        assert!(!connecting.show_mode_line);

        let binding = modem_control_visibility("binding", false);
        assert!(binding.show_pin_row);
        assert!(binding.show_bind_start);
        assert!(!binding.pin_enabled);

        let awaiting_pin = modem_control_visibility("awaiting_pin", false);
        assert!(awaiting_pin.show_pin_row);
        assert!(awaiting_pin.pin_enabled);
    }

    #[test]
    fn files_controls_disabled_only_while_sharing_active() {
        assert!(!files_controls_enabled("connected"));
        assert!(!files_controls_enabled("connecting"));
        assert!(files_controls_enabled("idle"));
        assert!(files_controls_enabled("awaiting_pin"));
        assert!(files_controls_enabled("error"));
    }

    #[test]
    fn service_buttons_and_modem_labels_follow_state() {
        assert_eq!(service_action_button("running", false), Some("停止"));
        assert_eq!(service_action_button("start_pending", false), Some("停止"));
        assert_eq!(service_action_button("stopped", false), Some("启动"));
        assert_eq!(service_action_button("stop_pending", false), Some("启动"));
        assert_eq!(service_action_button("not_installed", false), Some("安装"));
        assert_eq!(service_action_button("stopped", true), Some("停止"));

        assert!(!uninstall_button_visible("not_installed"));
        assert!(uninstall_button_visible("stopped"));
        assert!(uninstall_button_visible("running"));

        assert_eq!(modem_state_label("connected", true), "已连接");
        assert_eq!(modem_state_label("connecting", true), "连接中");
        assert_eq!(modem_state_label("disconnecting", true), "断开中");
        assert_eq!(modem_state_label("binding", false), "绑定中");
        assert_eq!(modem_state_label("awaiting_pin", false), "绑定中");
        assert_eq!(modem_state_label("idle", true), "未连接");
        assert_eq!(modem_state_label("idle", false), "未绑定");
        assert_eq!(modem_state_label("error", false), "异常");
    }

    #[test]
    fn modem_mode_line_formats_transport_mtu_and_traffic() {
        assert_eq!(
            format_modem_mode_line("br", 1500, "1.0 KB", "2.0 KB"),
            "br · MTU 1500 · ↓ 1.0 KB / ↑ 2.0 KB"
        );
        assert_eq!(
            format_modem_mode_line("", 0, "", ""),
            "无 · MTU - · ↓ 0 B / ↑ 0 B"
        );
    }
}
