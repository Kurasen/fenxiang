//! Native Win32 dialogs for the Fenxiang tray and local web settings page.
//!
//! Every COM initialization, shell PIDL and Win32 dialog handle is owned by a
//! small RAII guard that releases it on drop. Unit tests only exercise the pure
//! buffer parsers; no test opens a real dialog.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Info,
    Warning,
    Error,
    Question,
}

/// Parses the multi-string buffer filled by `GetOpenFileNameW` with
/// `OFN_ALLOWMULTISELECT | OFN_EXPLORER`.
///
/// A single selection is stored as one full path. A multiple selection is
/// stored as the directory followed by one or more file names.
pub fn parse_open_file_buffer(buffer: &[u16]) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < buffer.len() {
        if buffer[i] == 0 {
            if i == start {
                if !segments.is_empty() {
                    break;
                }
            } else {
                let text = String::from_utf16_lossy(&buffer[start..i]);
                if !text.is_empty() {
                    segments.push(text);
                }
            }
            start = i + 1;
        }
        i += 1;
    }

    match segments.len() {
        0 => Vec::new(),
        1 => vec![segments.remove(0)],
        _ => {
            let directory = segments.remove(0);
            let base = directory.trim_end_matches(['\\', '/']);
            segments
                .into_iter()
                .map(|name| format!("{}\\{}", base, name.trim_start_matches(['\\', '/'])))
                .collect()
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{parse_open_file_buffer, MessageKind};
    use std::mem::size_of;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{
        CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OPENFILENAMEW, OFN_ALLOWMULTISELECT, OFN_EXPLORER,
        OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
    };
    use windows::Win32::UI::Shell::{
        ShellExecuteW, SHBrowseForFolderW, SHGetPathFromIDListW, BIF_EDITBOX,
        BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDOK, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION,
        MB_ICONWARNING, MB_OK, MB_YESNO, SW_SHOWNORMAL,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// RAII guard for a successful COM apartment initialization.
    struct ComInit {
        should_uninitialize: bool,
    }

    impl ComInit {
        fn new() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            // S_OK (0) and S_FALSE (1) require a matching CoUninitialize.
            // RPC_E_CHANGED_MODE (0x80010106) does not.
            let code = hr.0 as u32;
            Self {
                should_uninitialize: code == 0 || code == 1,
            }
        }
    }

    impl Drop for ComInit {
        fn drop(&mut self) {
            if self.should_uninitialize {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// RAII owner for the shell PIDL allocated by `SHBrowseForFolderW`.
    struct PidlGuard(*mut core::ffi::c_void);

    impl Drop for PidlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(Some(self.0 as *const core::ffi::c_void));
                }
            }
        }
    }

    pub fn pick_files() -> Vec<String> {
        let _com = ComInit::new();
        const BUFFER_LEN: usize = 65_536;
        let mut buffer: Vec<u16> = vec![0u16; BUFFER_LEN];
        let filter: Vec<u16> = "所有文件 (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title = wide("选择要发送的文件");

        let mut ofn = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: HWND::default(),
            lpstrFilter: PCWSTR(filter.as_ptr()),
            lpstrFile: PWSTR(buffer.as_mut_ptr()),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: PCWSTR(title.as_ptr()),
            Flags: OFN_ALLOWMULTISELECT
                | OFN_EXPLORER
                | OFN_FILEMUSTEXIST
                | OFN_PATHMUSTEXIST
                | OFN_NOCHANGEDIR,
            ..Default::default()
        };

        let selected = unsafe { GetOpenFileNameW(&mut ofn) };
        if !selected.as_bool() {
            return Vec::new();
        }
        parse_open_file_buffer(&buffer)
    }

    pub fn pick_installer_file() -> Option<String> {
        let _com = ComInit::new();
        const BUFFER_LEN: usize = 32_768;
        let mut buffer: Vec<u16> = vec![0u16; BUFFER_LEN];
        let filter: Vec<u16> = "安装包 (*.exe;*.zip;*.7z)\0*.exe;*.zip;*.7z\0所有文件 (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title = wide("选择华为电脑管家安装包");

        let mut ofn = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: HWND::default(),
            lpstrFilter: PCWSTR(filter.as_ptr()),
            lpstrFile: PWSTR(buffer.as_mut_ptr()),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: PCWSTR(title.as_ptr()),
            Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            ..Default::default()
        };

        let selected = unsafe { GetOpenFileNameW(&mut ofn) };
        if !selected.as_bool() {
            return None;
        }
        parse_open_file_buffer(&buffer).into_iter().next()
    }

    pub fn pick_folder() -> Option<String> {
        let _com = ComInit::new();
        let title = wide("选择接收文件夹");
        let mut display = vec![0u16; 260];
        let browse = BROWSEINFOW {
            hwndOwner: HWND::default(),
            pszDisplayName: PWSTR(display.as_mut_ptr()),
            lpszTitle: PCWSTR(title.as_ptr()),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
            ..Default::default()
        };

        let pidl = unsafe { SHBrowseForFolderW(&browse) };
        if pidl.is_null() {
            return None;
        }
        let _guard = PidlGuard(pidl as *mut core::ffi::c_void);
        let mut path = [0u16; 260];
        let ok = unsafe { SHGetPathFromIDListW(pidl, &mut path) };
        if !ok.as_bool() {
            return None;
        }
        let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
        if end == 0 {
            return None;
        }
        let text = String::from_utf16_lossy(&path[..end]);
        if text.trim().is_empty() {
            None
        } else {
            Some(text)
        }
    }

    pub fn show_message(title: &str, message: &str, kind: MessageKind) -> bool {
        let title_w = wide(title);
        let message_w = wide(message);
        let icon = match kind {
            MessageKind::Info => MB_ICONINFORMATION,
            MessageKind::Warning => MB_ICONWARNING,
            MessageKind::Error => MB_ICONERROR,
            MessageKind::Question => MB_ICONQUESTION,
        };
        let result = unsafe {
            MessageBoxW(
                None,
                PCWSTR(message_w.as_ptr()),
                PCWSTR(title_w.as_ptr()),
                MB_OK | icon,
            )
        };
        result == IDOK
    }

    pub fn show_confirm(title: &str, message: &str) -> bool {
        let title_w = wide(title);
        let message_w = wide(message);
        let result = unsafe {
            MessageBoxW(
                None,
                PCWSTR(message_w.as_ptr()),
                PCWSTR(title_w.as_ptr()),
                MB_YESNO | MB_ICONQUESTION,
            )
        };
        result == IDYES
    }

    fn shell_execute(operation: &str, target: &str) -> bool {
        let op_w = wide(operation);
        let target_w = wide(target);
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(op_w.as_ptr()),
                PCWSTR(target_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        (result.0 as isize) > 32
    }

    pub fn open_url(url: &str) -> bool {
        shell_execute("open", url)
    }

    pub fn open_directory(path: &str) -> bool {
        shell_execute("open", path)
    }
}

#[cfg(not(windows))]
mod windows_impl {
    use super::MessageKind;

    pub fn pick_files() -> Vec<String> {
        Vec::new()
    }

    pub fn pick_installer_file() -> Option<String> {
        None
    }

    pub fn pick_folder() -> Option<String> {
        None
    }

    pub fn show_message(_title: &str, _message: &str, _kind: MessageKind) -> bool {
        false
    }

    pub fn show_confirm(_title: &str, _message: &str) -> bool {
        false
    }

    pub fn open_url(_url: &str) -> bool {
        false
    }

    pub fn open_directory(_path: &str) -> bool {
        false
    }
}

pub fn pick_files() -> Vec<String> {
    windows_impl::pick_files()
}

pub fn pick_installer_file() -> Option<String> {
    windows_impl::pick_installer_file()
}

pub fn pick_folder() -> Option<String> {
    windows_impl::pick_folder()
}

pub fn show_message(title: &str, message: &str, kind: MessageKind) -> bool {
    windows_impl::show_message(title, message, kind)
}

pub fn show_confirm(title: &str, message: &str) -> bool {
    windows_impl::show_confirm(title, message)
}

pub fn open_url(url: &str) -> bool {
    windows_impl::open_url(url)
}

pub fn open_directory(path: &str) -> bool {
    windows_impl::open_directory(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }

    #[test]
    fn parses_single_selection_buffer() {
        let mut buffer = utf16("C:\\Temp\\one file.txt");
        buffer.extend([0u16; 4]);
        let files = parse_open_file_buffer(&buffer);
        assert_eq!(files, vec!["C:\\Temp\\one file.txt".to_string()]);
    }

    #[test]
    fn parses_multi_selection_directory_and_file_names() {
        let mut buffer = utf16("C:\\Temp\\folder");
        buffer.push(0);
        buffer.extend(utf16("alpha.txt"));
        buffer.push(0);
        buffer.extend(utf16("beta.txt"));
        buffer.push(0);
        buffer.push(0);
        let files = parse_open_file_buffer(&buffer);
        assert_eq!(
            files,
            vec![
                "C:\\Temp\\folder\\alpha.txt".to_string(),
                "C:\\Temp\\folder\\beta.txt".to_string(),
            ]
        );
    }

    #[test]
    fn parses_installer_single_selection_buffer() {
        let mut buffer = utf16(r"C:\Downloads\Huawei\PCManager_setup.exe");
        buffer.extend([0u16; 4]);
        assert_eq!(
            parse_open_file_buffer(&buffer).into_iter().next(),
            Some(r"C:\Downloads\Huawei\PCManager_setup.exe".to_string())
        );
    }

    #[test]
    fn parses_empty_selection_buffer() {
        let buffer = vec![0u16; 4];
        assert!(parse_open_file_buffer(&buffer).is_empty());
        assert!(parse_open_file_buffer(&[]).is_empty());
    }
}
